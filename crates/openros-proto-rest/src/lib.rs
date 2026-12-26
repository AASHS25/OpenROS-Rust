//! RouterOS-compatible HTTP/HTTPS REST API (`/rest/*`) and embedded WebFig UI.
//!
//! Security model mirrors OpenROS `openros-api`:
//! - HTTP Basic Auth verified against [`openros_auth::AuthStore`] (`Policy::RestApi` / `Policy::Web`,
//!   plus `Policy::Write` for `POST`/`PUT`/`PATCH`/`DELETE`).
//! - CSRF protection: browser requests carrying `Origin` or `Cookie` headers MUST include
//!   `X-OpenROS-Request: 1` for state-changing requests.
//! - Optional TLS 1.2/1.3 via `rustls` + `tokio-rustls`.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use openros_auth::{AuthStore, Policy};
use openros_engine::Engine;
use openros_sys::SystemBackend;
use rustls::ServerConfig;
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_HTTP_BYTES: usize = 256 * 1024;

const WEBFIG_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenROS-Rust WebFig</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
  .card{background:#1e293b;border-radius:12px;padding:20px;max-width:900px;margin:0 auto 16px;box-shadow:0 4px 20px rgba(0,0,0,.3)}
  h1{margin:0 0 8px;color:#38bdf8}
  pre{background:#020617;padding:12px;border-radius:8px;overflow:auto;font-size:13px}
  button{background:#0ea5e9;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer;margin-right:8px}
</style>
</head>
<body>
  <div class="card">
    <h1>OpenROS-Rust WebFig</h1>
    <p>Linux 7.3 LTS RouterOS-compatible management console</p>
    <button onclick="load('/rest/system/resource')">Resources</button>
    <button onclick="load('/rest/interface')">Interfaces</button>
    <button onclick="load('/rest/ip/address')">IP Addresses</button>
    <button onclick="load('/rest/ip/route')">Routes</button>
    <button onclick="load('/rest/ip/firewall/filter')">Firewall Filter</button>
  </div>
  <div class="card"><pre id="out">Click a menu above to query /rest/*</pre></div>
<script>
async function load(path){
  const r = await fetch(path, {headers: {'X-OpenROS-Request': '1'}});
  document.getElementById('out').textContent = await r.text();
}
</script>
</body>
</html>
"#;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(&'static str, &'static str)>,
}

impl HttpResponse {
    pub fn json(status: u16, reason: &'static str, value: &JsonValue) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            body: serde_json::to_vec_pretty(value).unwrap_or_default(),
            extra_headers: Vec::new(),
        }
    }

    pub fn html(body: &str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
        }
    }

    pub fn unauthorized() -> Self {
        let mut r = Self::json(
            401,
            "Unauthorized",
            &json!({"error": 401, "message": "Unauthorized"}),
        );
        r.extra_headers
            .push(("WWW-Authenticate", "Basic realm=\"OpenROS-Rust\""));
        r
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// Parse a raw HTTP/1.1 request buffer.
pub fn parse_http_request(raw: &[u8]) -> Option<HttpRequest> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn decode_basic_auth(header: &str) -> Option<(String, String)> {
    let b64 = header.strip_prefix("Basic ")?.trim();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Handle a single REST / WebFig HTTP request against `engine` and `auth`.
pub fn handle_http_request<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> HttpResponse {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    // Embedded WebFig UI
    if matches!(path_only, "/" | "/index.html" | "/webfig" | "/webfig/") && req.method == "GET" {
        return HttpResponse::html(WEBFIG_HTML);
    }

    if !path_only.starts_with("/rest/") {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": 404, "message": "not found"}),
        );
    }

    // Authenticate via HTTP Basic Auth
    let Some(auth_hdr) = req.headers.get("authorization") else {
        return HttpResponse::unauthorized();
    };
    let Some((user, pass)) = decode_basic_auth(auth_hdr) else {
        return HttpResponse::unauthorized();
    };
    let is_write = !matches!(req.method.as_str(), "GET" | "HEAD");
    let actor = {
        let guard = auth.lock().expect("auth mutex poisoned");
        match guard.authenticate(&user, &pass, Policy::RestApi) {
            Ok(canonical) => {
                if is_write && !guard.has_policy(&canonical, Policy::Write) {
                    return HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({"error": 403, "message": "not enough permissions"}),
                    );
                }
                canonical
            }
            Err(_) => return HttpResponse::unauthorized(),
        }
    };

    // CSRF protection for browser requests carrying Origin or Cookie
    if is_write
        && (req.headers.contains_key("origin") || req.headers.contains_key("cookie"))
        && req.headers.get("x-openros-request").map(String::as_str) != Some("1")
    {
        return HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": 403, "message": "missing X-OpenROS-Request: 1 CSRF header"}),
        );
    }

    let menu_path = path_only.trim_start_matches("/rest/").trim_end_matches('/');
    let (cmd, extra_args) = match req.method.as_str() {
        "GET" => (format!("/{menu_path} print"), Vec::new()),
        "PUT" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            (format!("/{menu_path} add"), attrs)
        }
        "POST" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            // RouterOS REST supports POST /rest/system/identity/set or POST /rest/ip/address/add
            if menu_path.ends_with("/print")
                || menu_path.ends_with("/add")
                || menu_path.ends_with("/set")
                || menu_path.ends_with("/remove")
                || menu_path.ends_with("/enable")
                || menu_path.ends_with("/disable")
            {
                (format!("/{menu_path}"), attrs)
            } else {
                (format!("/{menu_path} set"), attrs)
            }
        }
        "DELETE" => {
            // /rest/ip/address/*1 -> /ip/address remove *1
            if let Some((parent, item_id)) = menu_path.rsplit_once('/') {
                (format!("/{parent} remove {item_id}"), Vec::new())
            } else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "DELETE requires item id"}),
                );
            }
        }
        _ => {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": 405, "message": "method not allowed"}),
            );
        }
    };

    let full_cmd = if extra_args.is_empty() {
        cmd
    } else {
        format!("{cmd} {}", extra_args.join(" "))
    };

    let exec_res = {
        let mut guard = engine.lock().expect("engine mutex poisoned");
        guard.execute(&full_cmd, &actor)
    };

    match exec_res {
        Ok(out) => {
            let payload = if out.rows.len() == 1 && out.rows[0].contains_key("ret") {
                json!(out.rows[0])
            } else {
                json!(out.rows)
            };
            let status = if req.method == "PUT" { 201 } else { 200 };
            let reason = if req.method == "PUT" { "Created" } else { "OK" };
            HttpResponse::json(status, reason, &payload)
        }
        Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err})),
    }
}

fn parse_json_attrs(body: &[u8]) -> Result<Vec<String>, ()> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let val: JsonValue = serde_json::from_slice(body).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let mut args = Vec::new();
    for (k, v) in obj {
        let s = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
            JsonValue::Number(n) => n.to_string(),
            _ => continue,
        };
        let quoted = if !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '"') {
            s
        } else {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        };
        args.push(format!("{k}={quoted}"));
    }
    Ok(args)
}

async fn handle_conn<S, B>(
    mut stream: S,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend,
{
    let mut buf = vec![0u8; MAX_HTTP_BYTES];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let resp = match parse_http_request(&buf[..n]) {
        Some(req) => handle_http_request(&req, &engine, &auth),
        None => HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "malformed HTTP request"}),
        ),
    };
    stream.write_all(&resp.to_wire_bytes()).await?;
    stream.flush().await
}

/// Start the async HTTP/HTTPS REST + WebFig server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    tls: Option<Arc<ServerConfig>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let acceptor = tls.map(TlsAcceptor::from);
    eprintln!(
        "openros-rest ({}) listening on {addr}",
        if acceptor.is_some() { "HTTPS" } else { "HTTP" }
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let _ = handle_conn(tls_stream, engine, auth).await;
                }
            } else {
                let _ = handle_conn(stream, engine, auth).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;

    fn basic_hdr(user: &str, pass: &str) -> String {
        let enc = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {enc}")
    }

    #[test]
    fn rest_auth_csrf_crud_and_webfig() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        // 1. WebFig HTML at /webfig/
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp_ui = handle_http_request(&req_ui, &engine, &auth);
        assert_eq!(resp_ui.status, 200);
        assert!(String::from_utf8_lossy(&resp_ui.body).contains("OpenROS-Rust WebFig"));

        // 2. Unauthenticated REST GET -> 401
        let req_noauth = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        assert_eq!(handle_http_request(&req_noauth, &engine, &auth).status, 401);

        // 3. Browser PUT with Origin but without X-OpenROS-Request: 1 -> 403 CSRF
        let mut csrf_hdrs = BTreeMap::new();
        csrf_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        csrf_hdrs.insert("origin".into(), "https://evil.example".into());
        let req_csrf = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: csrf_hdrs,
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_csrf, &engine, &auth).status, 403);

        // 4. Valid PUT with X-OpenROS-Request: 1 -> 201 Created
        let mut ok_hdrs = BTreeMap::new();
        ok_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        ok_hdrs.insert("origin".into(), "https://localhost".into());
        ok_hdrs.insert("x-openros-request".into(), "1".into());
        let req_put = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        let resp_put = handle_http_request(&req_put, &engine, &auth);
        assert_eq!(resp_put.status, 201);
        assert!(String::from_utf8_lossy(&resp_put.body).contains("*1"));

        // 5. GET /rest/ip/address -> 200 with added item
        let req_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs,
            body: Vec::new(),
        };
        let resp_get = handle_http_request(&req_get, &engine, &auth);
        assert_eq!(resp_get.status, 200);
        assert!(String::from_utf8_lossy(&resp_get.body).contains("192.168.88.1/24"));
    }
}
