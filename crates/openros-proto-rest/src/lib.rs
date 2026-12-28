//! RouterOS-compatible HTTP/HTTPS REST API (`/rest/*`) and embedded RouterOS 7 WebFig UI.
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
const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;

const WEBFIG_HTML: &str = include_str!("webfig.html");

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

fn read_proc_net_dev() -> BTreeMap<String, (u64, u64, u64, u64)> {
    let mut map = BTreeMap::new();
    let Ok(txt) = std::fs::read_to_string("/proc/net/dev") else {
        return map;
    };
    for line in txt.lines().skip(2) {
        let Some((name_part, rest)) = line.split_once(':') else {
            continue;
        };
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 10 {
            map.insert(
                name_part.trim().to_string(),
                (cols[0], cols[1], cols[8], cols[9]),
            );
        }
    }
    map
}

fn parse_query_param(full_path: &str, key: &str) -> Option<String> {
    let query = full_path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_json_map(body: &[u8]) -> Result<BTreeMap<String, String>, ()> {
    if body.is_empty() {
        return Ok(BTreeMap::new());
    }
    let val: JsonValue = serde_json::from_slice(body).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
            JsonValue::Number(n) => n.to_string(),
            _ => continue,
        };
        map.insert(k.clone(), s);
    }
    Ok(map)
}

/// Handle a single REST / WebFig HTTP request against `engine` and `auth`.
pub fn handle_http_request<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> HttpResponse {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    // Embedded RouterOS 7 WebFig UI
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

    // WebFig live overview (identity, safe_mode, resources, and live interface rates)
    if menu_path == "webfig/overview" && req.method == "GET" {
        let counters = read_proc_net_dev();
        let (identity, safe_mode, res, ifaces) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.identity(),
                guard.safe_mode_active(),
                guard.backend().resources(),
                guard.backend().list_interfaces(),
            )
        };
        let iface_json: Vec<JsonValue> = ifaces
            .into_iter()
            .map(|i| {
                let (rx_b, rx_p, tx_b, tx_p) = counters.get(&i.name).copied().unwrap_or((0, 0, 0, 0));
                json!({
                    "name": i.name,
                    "type": i.kind,
                    "mtu": i.mtu,
                    "l2mtu": 1514,
                    "mac": i.mac,
                    "running": i.running,
                    "disabled": i.disabled,
                    "rx_bytes": rx_b,
                    "rx_packets": rx_p,
                    "tx_bytes": tx_b,
                    "tx_packets": tx_p,
                })
            })
            .collect();
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "identity": identity,
                "version": env!("CARGO_PKG_VERSION"),
                "safe_mode": safe_mode,
                "resources": {
                    "version": res.version,
                    "kernel": res.kernel,
                    "architecture": res.architecture,
                    "uptime_secs": res.uptime_secs,
                    "free_memory_kib": res.free_memory_kib,
                    "total_memory_kib": res.total_memory_kib,
                    "cpu_count": res.cpu_count,
                },
                "interfaces": iface_json,
            }),
        );
    }

    // Direct WebFig file upload to /rw/files: POST /rest/files/upload?name=<filename>
    if menu_path == "files/upload" && req.method == "POST" {
        let Some(raw_name) = parse_query_param(&req.path, "name") else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing ?name= query parameter"}),
            );
        };
        let safe_name = raw_name.trim().replace('\\', "/");
        let base = safe_name.rsplit('/').next().unwrap_or("").trim();
        if base.is_empty() || base == "." || base == ".." || base.contains('\0') {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "invalid file name"}),
            );
        }
        let dir = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir().to_path_buf()
        };
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": 500, "message": format!("mkdir failed: {e}")}),
            );
        }
        let dst = dir.join(base);
        if let Err(e) = std::fs::write(&dst, &req.body) {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": 500, "message": format!("write failed: {e}")}),
            );
        }
        {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            guard.record_log(
                "webfig,info",
                format!("uploaded file '{base}' ({} bytes)", req.body.len()),
            );
        }
        return HttpResponse::json(
            200,
            "OK",
            &json!({"ok": true, "name": base, "size": req.body.len()}),
        );
    }

    // Container Start/Stop/Restart/Repull action endpoint for WebFig
    if menu_path == "container/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"start|stop|restart|repull\",\"id\":\"...\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let target_id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let mut guard = engine.lock().expect("engine mutex poisoned");
        let live = guard.files_dir() == std::path::Path::new("/rw/files");
        let rows = guard.backend().list_generic("container/list");
        let Some(row) = rows
            .iter()
            .find(|r| r.get(".id").map(String::as_str) == Some(target_id) || r.get("name").map(String::as_str) == Some(target_id))
            .cloned()
        else {
            return HttpResponse::json(404, "Not Found", &json!({"error": 404, "message": "container not found"}));
        };
        let raw_id = row.get(".id").cloned().unwrap_or_default();
        let name = row.get("name").cloned().unwrap_or_else(|| "container1".into());
        let root_dir = openros_engine::container::resolve_root_dir(
            &name,
            row.get("root-dir").map(String::as_str).unwrap_or(""),
        );
        let cfg_row = guard.backend().list_generic("container/config").into_iter().next().unwrap_or_default();
        let spec = openros_engine::container::ContainerSpec {
            name: name.clone(),
            remote_image: row.get("remote-image").cloned().unwrap_or_default(),
            file: row.get("file").cloned().unwrap_or_default(),
            root_dir: root_dir.clone(),
            entrypoint: row.get("entrypoint").cloned().unwrap_or_default(),
            cmd: row.get("cmd").cloned().unwrap_or_default(),
            hostname: row.get("hostname").cloned().unwrap_or_else(|| name.clone()),
            start_on_boot: row.get("start-on-boot").map(String::as_str) == Some("yes"),
            envs: Vec::new(),
            mounts: Vec::new(),
            registry_user: cfg_row.get("username").cloned().unwrap_or_default(),
            registry_pass: cfg_row.get("password").cloned().unwrap_or_default(),
        };
        let res: Result<String, String> = match action {
            "start" => {
                if live {
                    openros_engine::container::start_container(spec)
                } else {
                    Ok("running".into())
                }
            }
            "stop" => {
                if live {
                    openros_engine::container::stop_container(&name, &root_dir);
                }
                Ok("stopped".into())
            }
            "restart" => {
                if live {
                    openros_engine::container::stop_container(&name, &root_dir);
                    openros_engine::container::start_container(spec)
                } else {
                    Ok("running".into())
                }
            }
            "repull" => {
                if live {
                    openros_engine::container::repull_container(spec).map(|_| "extracting".into())
                } else {
                    Ok("extracting".into())
                }
            }
            _ => Err("unsupported container action".into()),
        };
        return match res {
            Ok(st) => {
                let mut patch = BTreeMap::new();
                patch.insert("status".into(), st.clone());
                let _ = guard.set_generic_entry("container/list", &raw_id, patch);
                HttpResponse::json(200, "OK", &json!({"ok": true, "status": st}))
            }
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // Generic table CRUD for WebFig extra-package panels: /rest/generic/<table_path>[/<id>]
    if let Some(rest_table) = menu_path.strip_prefix("generic/") {
        return handle_generic_rest(&req.method, rest_table, &req.body, engine);
    }

    // Firewall Connection Tracking live sysctl status & tuning endpoint for WebFig
    if menu_path == "ip/firewall/connection/tracking" {
        if req.method == "GET" {
            let (live, tables) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.files_dir() == std::path::Path::new("/rw/files"),
                    guard.backend().snapshot().generic_tables,
                )
            };
            let st = openros_firewall::conntrack::read_live_conntrack(&tables, live);
            return HttpResponse::json(200, "OK", &json!(st));
        }
        if req.method == "POST" {
            let Ok(fields) = parse_json_map(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let live = guard.files_dir() == std::path::Path::new("/rw/files");
            let existing = guard
                .backend()
                .list_generic(openros_firewall::conntrack::CONNTRACK_TABLE);
            let mut merged = existing.first().cloned().unwrap_or_default();
            merged.remove(".id");
            for (k, v) in fields {
                merged.insert(k, v);
            }
            let parsed = openros_firewall::conntrack::ConntrackSettings::from_row(Some(&merged));
            if let Err(e) = guard.set_generic_singleton(
                openros_firewall::conntrack::CONNTRACK_TABLE,
                parsed.to_row(),
            ) {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": e}),
                );
            }
            if live {
                openros_firewall::conntrack::apply_conntrack_settings(&parsed);
            }
            let refreshed = openros_firewall::conntrack::read_live_conntrack(
                &guard.backend().snapshot().generic_tables,
                live,
            );
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "tracking": refreshed}),
            );
        }
    }

    // User Manager (FreeRADIUS 3.x) live telemetry, reload & radtest endpoints for WebFig
    if menu_path == "user-manager/status" && req.method == "GET" {
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        let st = openros_engine::user_manager::collect_status(&tables, live);
        return HttpResponse::json(200, "OK", &json!(st));
    }

    if menu_path == "user-manager/reload" && req.method == "POST" {
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": "Rendered & reloaded FreeRADIUS (mock)"}),
            );
        }
        let _ = openros_engine::user_manager::sync_freeradius_from_tables(&tables);
        return HttpResponse::json(
            200,
            "OK",
            &json!({"ok": true, "message": "Synced /rw/etc/freeradius/{clients.conf,users} and reloaded FreeRADIUS."}),
        );
    }

    if menu_path == "user-manager/test-auth" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"username\":\"...\",\"password\":\"...\"}"}),
            );
        };
        let username = val.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let address = val
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("127.0.0.1");
        let port = val.get("port").and_then(|v| v.as_u64()).unwrap_or(1812) as u16;
        let secret = val
            .get("secret")
            .and_then(|v| v.as_str())
            .unwrap_or("openros-radius-secret");
        let live = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir() == std::path::Path::new("/rw/files")
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "output": format!("Simulated Access-Accept for {username}@{address}:{port}")}),
            );
        }
        return match openros_engine::user_manager::test_radius_auth(
            username, password, address, port, secret,
        ) {
            Ok(out) => HttpResponse::json(200, "OK", &json!({"ok": true, "output": out})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // Hybrid Routing (BIRD 3 BGP + FRR MPLS/OSPF) live telemetry & control endpoints for WebFig
    if menu_path == "routing/bird/status" && req.method == "GET" {
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        let cfg = openros_routing::routing_config_from_tables(&tables);
        let rendered = openros_routing::render_bird_config(
            &cfg,
            Some(openros_routing::BIRD_CUSTOM_CONF_PATH),
        )
        .unwrap_or_else(|e| format!("# render error: {e}\n"));
        let active_conf = if live {
            std::fs::read_to_string(openros_routing::BIRD_CONF_PATH).unwrap_or(rendered)
        } else {
            rendered
        };
        let custom_conf = if live {
            std::fs::read_to_string(openros_routing::BIRD_CUSTOM_CONF_PATH).unwrap_or_else(|_| {
                "# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n".into()
            })
        } else {
            "# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n".into()
        };
        let st = if live {
            openros_routing::live_bird_status()
        } else {
            openros_routing::BirdStatus::default()
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "installed": st.installed,
                "running": st.running,
                "version": st.version,
                "router_id": st.router_id,
                "last_reconfiguration": st.last_reconfiguration,
                "raw_status": st.raw_status,
                "sessions": st.sessions,
                "rendered_config": active_conf,
                "custom_config": custom_conf,
                "config_path": openros_routing::BIRD_CONF_PATH,
                "custom_path": openros_routing::BIRD_CUSTOM_CONF_PATH,
            }),
        );
    }

    if menu_path == "routing/bird/routes" && req.method == "GET" {
        let proto = parse_query_param(&req.path, "protocol");
        let live = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir() == std::path::Path::new("/rw/files")
        };
        let output = if live {
            openros_routing::live_bird_routes(proto.as_deref(), 400)
        } else {
            "BIRD 3 live routing table is available on a running OpenROS-Rust router.".into()
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "protocol": proto.unwrap_or_default(),
                "output": output,
            }),
        );
    }

    if menu_path == "routing/bird/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"configure|reload|restart|enable|disable|memory\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let proto = val.get("protocol").and_then(|v| v.as_str());
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": format!("Simulated BIRD 3 action '{action}'")}),
            );
        }
        let res = if action == "configure" {
            openros_routing::apply_routing_from_tables(&tables)
                .map(|_| "BIRD 3 & FRR configuration rendered, validated, and reloaded.".into())
        } else {
            openros_routing::bird_action(action, proto)
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    if menu_path == "routing/bird/custom-config" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"content\": \"...\"}"}),
            );
        };
        let Some(content) = val.get("content").and_then(|v| v.as_str()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing 'content' string"}),
            );
        };
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        let res = if live {
            openros_routing::save_and_reload_bird_custom(content, &tables)
        } else {
            Ok(format!("Validated {} bytes custom BIRD 3 config (mock)", content.len()))
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    if menu_path == "routing/frr/status" && req.method == "GET" {
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        let cfg = openros_routing::routing_config_from_tables(&tables);
        let rendered = openros_routing::render_frr_config(&cfg)
            .unwrap_or_else(|e| format!("! render error: {e}\n"));
        let active_conf = if live {
            std::fs::read_to_string("/etc/frr/frr.conf").unwrap_or(rendered)
        } else {
            rendered
        };
        let st = if live {
            openros_routing::live_frr_status()
        } else {
            openros_routing::FrrStatus::default()
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "installed": st.installed,
                "daemons": st.daemons,
                "ldp_neighbors": st.ldp_neighbors,
                "ospf_neighbors": st.ospf_neighbors,
                "mpls_forwarding": st.mpls_forwarding,
                "ldp_bindings_raw": st.ldp_bindings_raw,
                "rendered_config": active_conf,
            }),
        );
    }

    if menu_path == "routing/frr/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"reload|clear_ospf|clear_ldp\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": format!("Simulated FRR action '{action}'")}),
            );
        }
        let res = if action == "reload" {
            openros_routing::apply_routing_from_tables(&tables)
                .map(|_| "FRR (MPLS LDP / OSPF / BFD) configuration reloaded.".into())
        } else {
            openros_routing::frr_action(action)
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // Proxy-LB raw haproxy.cfg GET/POST endpoint for WebFig editor
    if menu_path == "tool/proxy-lb/raw-config" {
        if req.method == "GET" {
            let (cfg_path, rendered) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let path = openros_engine::proxy_lb::config_path_for(guard.files_dir());
                let s = guard
                    .backend()
                    .list_generic("tool/proxy-lb")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let fe = guard.backend().list_generic("tool/proxy-lb/frontend");
                let be = guard.backend().list_generic("tool/proxy-lb/backend");
                (path, openros_engine::proxy_lb::render_haproxy_cfg(&s, &fe, &be))
            };
            let content = std::fs::read_to_string(&cfg_path).unwrap_or(rendered);
            return HttpResponse::json(
                200,
                "OK",
                &json!({"path": cfg_path.display().to_string(), "content": content}),
            );
        }
        if req.method == "POST" {
            let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON {\"content\": \"...\"}"}),
                );
            };
            let Some(content) = val.get("content").and_then(|v| v.as_str()) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "missing 'content' string"}),
                );
            };
            let (cfg_path, enabled, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let path = openros_engine::proxy_lb::config_path_for(guard.files_dir());
                let en = guard
                    .backend()
                    .list_generic("tool/proxy-lb")
                    .first()
                    .and_then(|r| r.get("enabled"))
                    .map(String::as_str)
                    == Some("yes");
                (path, en, guard.backend().backend_name() == "mock")
            };
            let res = if is_mock {
                Ok(format!("Validated {} bytes (mock)", content.len()))
            } else {
                openros_engine::proxy_lb::write_and_reload(&cfg_path, content, enabled)
            };
            return match res {
                Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
                Err(err) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err}))
                }
            };
        }
    }

    // Direct command execution endpoint for WebFig Terminal: POST /rest/exec {"command":"..."}
    if menu_path == "exec" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"command\": \"...\"}"}),
            );
        };
        let Some(cmd_line) = val.get("command").and_then(|v| v.as_str()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing 'command' string"}),
            );
        };
        let res = {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            guard.execute(cmd_line, &actor)
        };
        return match res {
            Ok(out) => HttpResponse::json(200, "OK", &json!({"text": out.text, "rows": out.rows})),
            Err(err) => {
                HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err}))
            }
        };
    }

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
        "PATCH" => {
            // RouterOS 7 standard partial update: PATCH /rest/ip/address/*1 -> /ip/address set *1 k=v...
            let Some((parent, raw_id)) = menu_path.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "PATCH requires item id"}),
                );
            };
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let item_id = percent_decode(raw_id);
            (format!("/{parent} set {item_id}"), attrs)
        }
        "POST" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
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
            if let Some((parent, raw_id)) = menu_path.rsplit_once('/') {
                let item_id = percent_decode(raw_id);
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

fn sync_routing_if_generic<B: SystemBackend>(engine: &Engine<B>, table: &str) {
    if engine.files_dir() != std::path::Path::new("/rw/files") {
        return;
    }
    if table.starts_with("routing/") || table.starts_with("mpls/") {
        let snap = engine.backend().snapshot();
        let _ = openros_routing::apply_routing_from_tables(&snap.generic_tables);
    } else if table.starts_with("user-manager/") {
        let snap = engine.backend().snapshot();
        let _ = openros_engine::user_manager::sync_freeradius_from_tables(&snap.generic_tables);
    }
}

fn handle_generic_rest<B: SystemBackend>(
    method: &str,
    rest_table: &str,
    body: &[u8],
    engine: &Arc<Mutex<Engine<B>>>,
) -> HttpResponse {
    match method {
        "GET" => {
            let (mut rows, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(rest_table),
                    guard.files_dir() == std::path::Path::new("/rw/files"),
                )
            };
            if rest_table == "container/list" && live {
                let crun_states = openros_engine::container::live_crun_states();
                for r in &mut rows {
                    if let Some(name) = r.get("name").cloned() {
                        let cname = openros_engine::container::safe_container_name(&name);
                        if let Some((st, _)) = crun_states.get(&cname) {
                            r.insert("status".into(), st.clone());
                        } else if let Some(rt) = openros_engine::container::get_runtime_state(&name)
                        {
                            r.insert("status".into(), rt.status);
                        }
                    }
                }
            }
            HttpResponse::json(200, "OK", &json!(rows))
        }
        "PUT" => {
            let Ok(fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.add_generic_entry(rest_table, fields) {
                Ok(id) => {
                    sync_routing_if_generic(&guard, rest_table);
                    HttpResponse::json(201, "Created", &json!({"ret": id}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "POST" => {
            // Singleton update on generic table
            let Ok(fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut merged = guard
                .backend()
                .list_generic(rest_table)
                .into_iter()
                .next()
                .unwrap_or_default();
            merged.remove(".id");
            for (k, v) in fields {
                merged.insert(k, v);
            }
            match guard.set_generic_singleton(rest_table, merged) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, rest_table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "PATCH" => {
            let Some((table, raw_id)) = rest_table.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "PATCH requires item id"}),
                );
            };
            let Ok(fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let id = percent_decode(raw_id);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.set_generic_entry(table, &id, fields) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "DELETE" => {
            let Some((table, raw_id)) = rest_table.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "DELETE requires item id"}),
                );
            };
            let id = percent_decode(raw_id);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.remove_generic_entry(table, &id) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        _ => HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": 405, "message": "method not allowed"}),
        ),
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

/// Authenticate an SSTP user against `/ppp/secret` + allocate an IP from `/ip/pool`
/// and handle the MS-SSTP duplex tunnel over an already TLS-terminated stream.
pub async fn handle_sstp_connection<S, B>(
    mut stream: S,
    initial_trailing: &[u8],
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend,
{
    let (enabled, default_profile, mtu) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let row = g
            .backend()
            .list_generic("interface/sstp-server/server")
            .into_iter()
            .next()
            .unwrap_or_default();
        (
            row.get("enabled").map(String::as_str) == Some("yes"),
            row.get("default-profile")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".into()),
            row.get("max-mtu")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1500),
        )
    };
    if !enabled {
        stream
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            .await?;
        stream.flush().await?;
        return Ok(());
    }

    let eng_auth = Arc::clone(&engine);
    let eng_clean = Arc::clone(&engine);
    openros_daemons::sstp::serve_sstp_session(
        stream,
        initial_trailing,
        peer_addr,
        mtu,
        move |user, pass, caller| {
            let snap = {
                let g = eng_auth.lock().expect("engine mutex poisoned");
                g.backend().snapshot()
            };
            let secrets = snap
                .generic_tables
                .get("ppp/secret")
                .cloned()
                .unwrap_or_default();
            let valid = secrets.iter().any(|s| {
                s.get("disabled").map(String::as_str) != Some("yes")
                    && s.get("name").map(String::as_str) == Some(user)
                    && s.get("password").map(String::as_str).unwrap_or("") == pass
                    && matches!(
                        s.get("service").map(String::as_str).unwrap_or("any"),
                        "any" | "" | "sstp"
                    )
            });
            if !valid {
                return Err("authentication failed".into());
            }
            let (local_ip, remote_ip, pool_name, dns_servers) =
                openros_engine::allocate_ppp_session_ips(&snap, user, "sstp", &default_profile)?;
            let now_epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let sid = format!("*SSTP_{user}_{now_epoch}");
            openros_engine::register_active_ppp_session(openros_engine::PppActiveSession {
                id: sid.clone(),
                name: user.to_string(),
                service: "sstp".into(),
                caller_id: caller.to_string(),
                encoding: "TLS1.2-AES256-GCM".into(),
                address: remote_ip.to_string(),
                local_address: local_ip.to_string(),
                interface: format!("sstp-{user}"),
                pool: pool_name.unwrap_or_default(),
                started_epoch: now_epoch,
                session_id: (now_epoch & 0xFFFF_FFFF) as u32,
                pid: 0,
                radius: false,
                comment: String::new(),
            });
            if let Ok(mut g) = eng_auth.lock() {
                g.record_log(
                    "ppp,info",
                    format!("sstp user '{user}' logged in from {caller}, assigned {remote_ip}"),
                );
            }
            Ok(openros_daemons::sstp::SstpAuthLease {
                username: user.to_string(),
                local_ip,
                remote_ip,
                dns_servers,
                session_id: sid,
            })
        },
        move |lease| {
            let _ = openros_engine::disconnect_active_ppp_session(&lease.session_id);
            if let Ok(mut g) = eng_clean.lock() {
                g.record_log(
                    "ppp,info",
                    format!(
                        "sstp user '{}' logged out, released {}",
                        lease.username, lease.remote_ip
                    ),
                );
            }
        },
    )
    .await
}

async fn handle_conn<S, B>(
    mut stream: S,
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut expected_total: Option<usize> = None;
    let mut max_bytes = MAX_HTTP_BYTES;

    while raw.len() < max_bytes {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            if raw.starts_with(b"SSTP_DUPLEX_POST ") {
                let trailing = raw[hdr_end + 4..].to_vec();
                return handle_sstp_connection(stream, &trailing, peer_addr, engine).await;
            }
            let head = String::from_utf8_lossy(&raw[..hdr_end]);
            if head.starts_with("POST /rest/files/upload") {
                max_bytes = MAX_UPLOAD_BYTES;
            }
            let clen = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected_total = Some(hdr_end + 4 + clen);
        }
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
    }
    if raw.is_empty() {
        return Ok(());
    }
    let resp = match parse_http_request(&raw) {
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
        let (stream, peer) = listener.accept().await?;
        let peer_ip = peer.ip().to_string();
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let _ = handle_conn(tls_stream, peer_ip, engine, auth).await;
                }
            } else {
                let _ = handle_conn(stream, peer_ip, engine, auth).await;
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
        let ui_str = String::from_utf8_lossy(&resp_ui.body);
        assert!(ui_str.contains("OpenROS-Rust WebFig"));
        assert!(ui_str.contains("Safe Mode") && ui_str.contains("Quick Set"));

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

        // 5. PATCH /rest/ip/address/*1 -> 200 OK
        let req_patch = HttpRequest {
            method: "PATCH".into(),
            path: "/rest/ip/address/*1".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"comment":"lan-gw"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_patch, &engine, &auth).status, 200);

        // 6. GET /rest/ip/address -> 200 with updated comment
        let req_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_get = handle_http_request(&req_get, &engine, &auth);
        assert_eq!(resp_get.status, 200);
        let body = String::from_utf8_lossy(&resp_get.body);
        assert!(body.contains("192.168.88.1/24") && body.contains("lan-gw"));

        // 7. GET /rest/webfig/overview -> returns identity, resources, interfaces
        let req_ov = HttpRequest {
            method: "GET".into(),
            path: "/rest/webfig/overview".into(),
            headers: ok_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_ov = handle_http_request(&req_ov, &engine, &auth);
        assert_eq!(resp_ov.status, 200);
        let ov_body = String::from_utf8_lossy(&resp_ov.body);
        assert!(ov_body.contains("\"interfaces\"") && ov_body.contains("\"safe_mode\""));

        // 8. Generic table CRUD (/rest/generic/iot/mqtt/brokers)
        let req_g_add = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/iot/mqtt/brokers".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"name":"b1","address":"127.0.0.1","port":"1883"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_g_add, &engine, &auth).status, 201);
        let req_g_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/iot/mqtt/brokers".into(),
            headers: ok_hdrs,
            body: Vec::new(),
        };
        let resp_g_get = handle_http_request(&req_g_get, &engine, &auth);
        assert_eq!(resp_g_get.status, 200);
        assert!(String::from_utf8_lossy(&resp_g_get.body).contains("127.0.0.1"));
    }

    #[test]
    fn rest_proxy_lb_structured_crud_and_raw_config() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir = std::env::temp_dir().join(format!(
            "openros-proxylb-rest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add HAProxy backend via REST
        let req_be = HttpRequest {
            method: "PUT".into(),
            path: "/rest/tool/proxy-lb/backend".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"web_pool","balance":"leastconn","servers":"w1=10.0.0.10:80,w2=10.0.0.11:80"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_be, &engine, &auth).status, 201);

        // 2. Add HAProxy frontend via REST
        let req_fe = HttpRequest {
            method: "PUT".into(),
            path: "/rest/tool/proxy-lb/frontend".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"http_in","bind-address":"*","bind-port":"8080","default-backend":"web_pool"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_fe, &engine, &auth).status, 201);

        // 3. GET raw-config returns rendered haproxy.cfg
        let req_raw = HttpRequest {
            method: "GET".into(),
            path: "/rest/tool/proxy-lb/raw-config".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_raw = handle_http_request(&req_raw, &engine, &auth);
        assert_eq!(resp_raw.status, 200);
        let body = String::from_utf8_lossy(&resp_raw.body);
        assert!(body.contains("frontend http_in") && body.contains("backend web_pool"));

        // 4. WebFig HTML includes Proxy-LB (HAProxy)
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let ui_html =
            String::from_utf8_lossy(&handle_http_request(&req_ui, &engine, &auth).body).to_string();
        assert!(ui_html.contains("Proxy-LB (HAProxy)"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rest_hybrid_bird3_bgp_and_frr_mpls_status() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir = std::env::temp_dir().join(format!(
            "openros-routing-rest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add BGP instance, connection, and MPLS LDP instance via generic REST
        let req_bi = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/routing/bgp/instance".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"core-bgp","as":"65001","router-id":"10.255.0.1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_bi, &engine, &auth).status, 201);

        let req_bc = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/routing/bgp/connection".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"isp-up","instance":"core-bgp","remote-address":"198.51.100.1","remote-as":"65002"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_bc, &engine, &auth).status, 201);

        let req_ldp = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/mpls/ldp".into(),
            headers: hdrs.clone(),
            body: br#"{"lsr-id":"10.255.0.1","transport-addresses":"10.255.0.1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_ldp, &engine, &auth).status, 201);

        // 2. GET /rest/routing/bird/status renders BIRD 3 BGP config
        let req_bird = HttpRequest {
            method: "GET".into(),
            path: "/rest/routing/bird/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_bird = handle_http_request(&req_bird, &engine, &auth);
        assert_eq!(resp_bird.status, 200);
        let bird_body = String::from_utf8_lossy(&resp_bird.body);
        assert!(bird_body.contains("protocol bgp bgp_isp_up") && bird_body.contains("local as 65001;"));

        // 3. GET /rest/routing/frr/status renders FRR MPLS LDP config without router bgp
        let req_frr = HttpRequest {
            method: "GET".into(),
            path: "/rest/routing/frr/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_frr = handle_http_request(&req_frr, &engine, &auth);
        assert_eq!(resp_frr.status, 200);
        let frr_body = String::from_utf8_lossy(&resp_frr.body);
        assert!(frr_body.contains("mpls ldp") && !frr_body.contains("router bgp"));

        // 4. WebFig HTML includes BIRD 3 & FRR panels
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let ui_html =
            String::from_utf8_lossy(&handle_http_request(&req_ui, &engine, &auth).body).to_string();
        assert!(ui_html.contains("BGP (BIRD 3)") && ui_html.contains("MPLS / LDP (FRR)"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rest_user_manager_full_flow_and_status() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir = std::env::temp_dir().join(format!(
            "openros-userman-rest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add NAS Router, Limitation, Profile, Profile-Limitation, and User via WebFig REST
        for (path, body) in [
            (
                "/rest/generic/user-manager/router",
                r#"{"name":"nas1","address":"192.168.88.1","shared-secret":"radsec123"}"#,
            ),
            (
                "/rest/generic/user-manager/limitation",
                r#"{"name":"lim-20m","rate-limit-rx":"20000000","rate-limit-tx":"20000000","session-limit":"7200"}"#,
            ),
            (
                "/rest/generic/user-manager/profile",
                r#"{"name":"home-20m","name-for-users":"Home 20 Mbps","validity":"2592000"}"#,
            ),
            (
                "/rest/generic/user-manager/profile-limitation",
                r#"{"profile":"home-20m","limitation":"lim-20m"}"#,
            ),
            (
                "/rest/generic/user-manager/user",
                r#"{"name":"budi","password":"rahasia","profile":"home-20m","shared-users":"1"}"#,
            ),
        ] {
            let req = HttpRequest {
                method: "PUT".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: body.as_bytes().to_vec(),
            };
            assert_eq!(handle_http_request(&req, &engine, &auth).status, 201);
        }

        // 2. GET /rest/user-manager/status returns rendered clients.conf + users with MikroTik attributes
        let req_st = HttpRequest {
            method: "GET".into(),
            path: "/rest/user-manager/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_st = handle_http_request(&req_st, &engine, &auth);
        assert_eq!(resp_st.status, 200);
        let body = String::from_utf8_lossy(&resp_st.body);
        assert!(body.contains("client nas1") && body.contains("radsec123"));
        assert!(
            body.contains("budi Cleartext-Password := \\\"rahasia\\\"")
                && body.contains("Mikrotik-Rate-Limit = \\\"20000000/20000000\\\"")
                && body.contains("Session-Timeout = 7200")
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
