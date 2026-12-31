//! RouterOS Binary Sentence API (TCP 8728 & TLS 8729) codec and async `tokio` server.
//!
//! Features:
//! - Variable-length word encoding and sentence framing with strict size bounds.
//! - Modern `/login` authentication integrated with [`openros_auth::AuthStore`] RBAC.
//! - Query filtering (`?key=val`, `?=key=val`), `.proplist=k1,k2` projection, `.tag=...`, and `/cancel`.
//! - Async `tokio` TCP server (`serve_async`) and TLS 1.2/1.3 server (`serve_tls`) using `rustls`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use openros_auth::{AuthStore, Policy};
use openros_engine::Engine;
use openros_sys::SystemBackend;
pub use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_WORD_LEN: usize = 65_535;
const MAX_WORDS: usize = 128;

/// Encode a RouterOS API word length prefix.
pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x4000 {
        let v = (len as u16) | 0x8000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if len < 0x20_0000 {
        let v = (len as u32) | 0xC0_0000;
        out.extend_from_slice(&v.to_be_bytes()[1..]);
    } else if len < 0x1000_0000 {
        let v = (len as u32) | 0xE000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(0xF0);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

/// Encode a complete RouterOS API sentence (terminated with zero-length word).
pub fn encode_sentence(words: &[&str]) -> Vec<u8> {
    let mut buf = Vec::new();
    for w in words {
        encode_length(w.len(), &mut buf);
        buf.extend_from_slice(w.as_bytes());
    }
    buf.push(0x00);
    buf
}

/// Synchronous length reader (useful for unit tests and in-memory cursors).
pub fn read_length<R: Read>(reader: &mut R) -> io::Result<Option<usize>> {
    let mut b0 = [0u8; 1];
    match reader.read_exact(&mut b0) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let c = b0[0];
    if c & 0x80 == 0 {
        Ok(Some(c as usize))
    } else if c & 0xC0 == 0x80 {
        let mut rest = [0u8; 1];
        reader.read_exact(&mut rest)?;
        Ok(Some((((c & 0x3F) as usize) << 8) | rest[0] as usize))
    } else if c & 0xE0 == 0xC0 {
        let mut rest = [0u8; 2];
        reader.read_exact(&mut rest)?;
        Ok(Some(
            (((c & 0x1F) as usize) << 16) | ((rest[0] as usize) << 8) | rest[1] as usize,
        ))
    } else if c & 0xF0 == 0xE0 {
        let mut rest = [0u8; 3];
        reader.read_exact(&mut rest)?;
        Ok(Some(
            (((c & 0x0F) as usize) << 24)
                | ((rest[0] as usize) << 16)
                | ((rest[1] as usize) << 8)
                | rest[2] as usize,
        ))
    } else if c == 0xF0 {
        let mut rest = [0u8; 4];
        reader.read_exact(&mut rest)?;
        Ok(Some(u32::from_be_bytes(rest) as usize))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RouterOS API length prefix: 0x{c:02x}"),
        ))
    }
}

/// Synchronous sentence reader.
pub fn read_sentence<R: Read>(reader: &mut R) -> io::Result<Option<Vec<String>>> {
    let mut words = Vec::new();
    loop {
        let Some(len) = read_length(reader)? else {
            return if words.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated sentence",
                ))
            };
        };
        if len == 0 {
            return Ok(Some(words));
        }
        if len > MAX_WORD_LEN || words.len() >= MAX_WORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RouterOS API sentence exceeds safety limits",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        let s =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        words.push(s);
    }
}

async fn read_length_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<usize>> {
    let mut b0 = [0u8; 1];
    match reader.read_exact(&mut b0).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let c = b0[0];
    if c & 0x80 == 0 {
        Ok(Some(c as usize))
    } else if c & 0xC0 == 0x80 {
        let mut rest = [0u8; 1];
        reader.read_exact(&mut rest).await?;
        Ok(Some((((c & 0x3F) as usize) << 8) | rest[0] as usize))
    } else if c & 0xE0 == 0xC0 {
        let mut rest = [0u8; 2];
        reader.read_exact(&mut rest).await?;
        Ok(Some(
            (((c & 0x1F) as usize) << 16) | ((rest[0] as usize) << 8) | rest[1] as usize,
        ))
    } else if c & 0xF0 == 0xE0 {
        let mut rest = [0u8; 3];
        reader.read_exact(&mut rest).await?;
        Ok(Some(
            (((c & 0x0F) as usize) << 24)
                | ((rest[0] as usize) << 16)
                | ((rest[1] as usize) << 8)
                | rest[2] as usize,
        ))
    } else if c == 0xF0 {
        let mut rest = [0u8; 4];
        reader.read_exact(&mut rest).await?;
        Ok(Some(u32::from_be_bytes(rest) as usize))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RouterOS API length prefix: 0x{c:02x}"),
        ))
    }
}

async fn read_sentence_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<Vec<String>>> {
    let mut words = Vec::new();
    loop {
        let Some(len) = read_length_async(reader).await? else {
            return if words.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated sentence",
                ))
            };
        };
        if len == 0 {
            return Ok(Some(words));
        }
        if len > MAX_WORD_LEN || words.len() >= MAX_WORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RouterOS API sentence exceeds safety limits",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        let s =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        words.push(s);
    }
}

/// Load a `rustls::ServerConfig` from PEM certificate chain and private key files.
#[allow(deprecated)]
pub fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let cert_file = File::open(cert_path)
        .map_err(|e| format!("failed to open cert '{}': {e}", cert_path.display()))?;
    let key_file = File::open(key_path)
        .map_err(|e| format!("failed to open key '{}': {e}", key_path.display()))?;

    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certs: {e}"))?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .map_err(|e| format!("invalid PEM private key: {e}"))?
        .ok_or_else(|| "no private key found in PEM file".to_string())?;

    let cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol error: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("TLS configuration error: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Run an async `tokio` RouterOS Binary API server (plain TCP 8728, or TLS 8729 if `tls` is Some).
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    tls: Option<Arc<ServerConfig>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let acceptor = tls.map(TlsAcceptor::from);
    eprintln!(
        "openros-rosapi ({}) listening on {addr}",
        if acceptor.is_some() { "TLS" } else { "TCP" }
    );
    let svc_name = if acceptor.is_some() { "api-ssl" } else { "api" };
    loop {
        let (stream, peer) = listener.accept().await?;
        let allowed = {
            let g = engine.lock().expect("engine mutex poisoned");
            let svcs = g.backend().list_generic("ip/service");
            openros_engine::service_allows_peer(&svcs, svc_name, peer.ip())
        };
        if !allowed {
            drop(stream);
            continue;
        }
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let (mut r, mut w) = tokio::io::split(tls_stream);
                    let _ = handle_session_async(&mut r, &mut w, engine, auth).await;
                }
            } else {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = handle_session_async(&mut r, &mut w, engine, auth).await;
            }
        });
    }
}

/// Synchronous convenience wrapper used by `openrosd`.
pub fn serve<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    admin_password: String,
) -> io::Result<()> {
    let auth = Arc::new(Mutex::new(AuthStore::with_admin_password(&admin_password)));
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(serve_async(addr, engine, auth, None))
}

struct SessionState {
    logged_in: bool,
    actor: String,
}

fn process_sentence<B: SystemBackend>(
    words: &[String],
    state: &mut SessionState,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> Vec<Vec<u8>> {
    if words.is_empty() {
        return Vec::new();
    }
    let cmd = &words[0];
    let tag = words.iter().find(|w| w.starts_with(".tag=")).cloned();
    let mut frames = Vec::new();

    if cmd == "/login" {
        let name = words
            .iter()
            .find_map(|w| w.strip_prefix("=name="))
            .unwrap_or("");
        let pass = words
            .iter()
            .find_map(|w| w.strip_prefix("=password="))
            .unwrap_or("");
        let auth_res = {
            let guard = auth.lock().expect("auth mutex poisoned");
            guard.authenticate(name, pass, Policy::Api)
        };
        match auth_res {
            Ok(canonical) => {
                if !pass.is_empty() {
                    let mut eng = engine.lock().expect("engine mutex poisoned");
                    let rows = eng.backend().list_generic("user");
                    let matched_hash = rows
                        .iter()
                        .find(|r| r.get("name").map(String::as_str) == Some(canonical.as_str()))
                        .and_then(|r| r.get("password"))
                        .filter(|pw| openros_auth::is_crypt_hash(pw))
                        .cloned();
                    if let Some(crypt_hash) = matched_hash {
                        for r in rows {
                            let is_actor =
                                r.get("name").map(String::as_str) == Some(canonical.as_str());
                            let same_hash =
                                r.get("password").map(String::as_str) == Some(crypt_hash.as_str());
                            if (is_actor || same_hash)
                                && let Some(uid) = r.get(".id")
                            {
                                let mut patch = BTreeMap::new();
                                patch.insert("password".into(), pass.to_string());
                                let _ = eng.set_generic_entry("user", uid, patch);
                            }
                        }
                    }
                }
                state.logged_in = true;
                state.actor = canonical;
                frames.push(encode_reply("!done", &[], tag.as_deref()));
            }
            Err(err) => {
                let msg = format!("=message={err}");
                frames.push(encode_reply("!trap", &[&msg], tag.as_deref()));
                frames.push(encode_reply("!done", &[], tag.as_deref()));
            }
        }
        return frames;
    }

    if !state.logged_in {
        frames.push(encode_reply(
            "!trap",
            &["=message=not logged in"],
            tag.as_deref(),
        ));
        frames.push(encode_reply("!done", &[], tag.as_deref()));
        return frames;
    }

    if cmd == "/cancel" {
        frames.push(encode_reply("!done", &[], tag.as_deref()));
        return frames;
    }

    // [A-09] Parse RouterOS API query stack (?key=val, ?=key=val, ?<key=val, ?>key=val, ?key, ?-key, ?#&, ?#|, ?#!)
    enum QueryToken {
        Eq(String, String),
        Lt(String, String),
        Gt(String, String),
        Present(String),
        NotPresent(String),
        OpAnd,
        OpOr,
        OpNot,
    }
    let mut query_tokens: Vec<QueryToken> = Vec::new();
    let mut proplist: Option<BTreeSet<String>> = None;
    let exec_cmd = if let Some(prefix) = cmd.strip_suffix("/getall") {
        format!("{prefix}/print")
    } else {
        cmd.clone()
    };
    let mut cli_parts = vec![exec_cmd];

    for w in &words[1..] {
        if w.starts_with(".tag=") {
            continue;
        }
        if let Some(pl) = w.strip_prefix("=.proplist=") {
            proplist = Some(
                pl.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
            );
            continue;
        }
        if let Some(q) = w.strip_prefix('?') {
            if let Some(ops) = q.strip_prefix('#') {
                for ch in ops.chars() {
                    match ch {
                        '&' => query_tokens.push(QueryToken::OpAnd),
                        '|' => query_tokens.push(QueryToken::OpOr),
                        '!' => query_tokens.push(QueryToken::OpNot),
                        _ => {}
                    }
                }
            } else if let Some(rest) = q.strip_prefix('<') {
                if let Some((k, v)) = rest.split_once('=') {
                    query_tokens.push(QueryToken::Lt(k.to_string(), v.to_string()));
                }
            } else if let Some(rest) = q.strip_prefix('>') {
                if let Some((k, v)) = rest.split_once('=') {
                    query_tokens.push(QueryToken::Gt(k.to_string(), v.to_string()));
                }
            } else if let Some(rest) = q.strip_prefix('-') {
                if !rest.is_empty() {
                    query_tokens.push(QueryToken::NotPresent(rest.to_string()));
                }
            } else {
                let q = q.strip_prefix('=').unwrap_or(q);
                if let Some((k, v)) = q.split_once('=') {
                    query_tokens.push(QueryToken::Eq(k.to_string(), v.to_string()));
                } else if !q.is_empty() {
                    query_tokens.push(QueryToken::Present(q.to_string()));
                }
            }
            continue;
        }
        if let Some(attr) = w.strip_prefix('=') {
            if let Some((k, v)) = attr.split_once('=') {
                // [A-03] RouterOS API clients pass `=.id=*1` as the item selector for
                // set/remove/enable/disable/comment/move. Map `.id` -> `numbers` so it is
                // always treated as a selector and never stored as a regular field.
                let mapped_k = if k == ".id"
                    && !cmd.ends_with("/print")
                    && !cmd.ends_with("/getall")
                    && !cmd.ends_with("/add")
                {
                    "numbers"
                } else {
                    k
                };
                cli_parts.push(format!("{mapped_k}={}", quote_cli_value(v)));
            } else {
                cli_parts.push(quote_cli_value(attr));
            }
        }
    }

    // [A-04] Enforce RBAC Write policy via strict read-only allowlist (any mutating or
    // administrative command requires Policy::Write)
    let norm_cmd = cmd.trim().trim_end_matches('/');
    let is_read_only = norm_cmd.ends_with("/print")
        || norm_cmd.ends_with("/get")
        || norm_cmd.ends_with("/getall")
        || norm_cmd.ends_with("/find")
        || norm_cmd.ends_with("/listen")
        || norm_cmd.ends_with("/monitor")
        || norm_cmd == "/ping"
        || norm_cmd == "/tool/ping"
        || norm_cmd == "/tool/traceroute";
    let is_write = !is_read_only;
    if is_write {
        let can_write = {
            let guard = auth.lock().expect("auth mutex poisoned");
            guard.has_policy(&state.actor, Policy::Write)
        };
        if !can_write {
            frames.push(encode_reply(
                "!trap",
                &["=message=not enough permissions"],
                tag.as_deref(),
            ));
            frames.push(encode_reply("!done", &[], tag.as_deref()));
            return frames;
        }
    }

    let line = cli_parts.join(" ");
    let result = {
        let mut guard = engine.lock().expect("engine mutex poisoned");
        guard.execute(&line, &state.actor)
    };

    match result {
        Ok(out) => {
            if out.rows.len() == 1
                && out.rows[0].len() == 1
                && let Some(ret) = out.rows[0].get("ret")
            {
                let ret_attr = format!("=ret={ret}");
                frames.push(encode_reply("!done", &[&ret_attr], tag.as_deref()));
            } else {
                let eval_row = |row: &BTreeMap<String, String>| -> bool {
                    if query_tokens.is_empty() {
                        return true;
                    }
                    let mut stack: Vec<bool> = Vec::new();
                    for tok in &query_tokens {
                        match tok {
                            QueryToken::Eq(k, v) => {
                                stack.push(row.get(k).is_some_and(|rv| rv == v));
                            }
                            QueryToken::Lt(k, v) => {
                                stack.push(row.get(k).is_some_and(|rv| rv.as_str() < v.as_str()));
                            }
                            QueryToken::Gt(k, v) => {
                                stack.push(row.get(k).is_some_and(|rv| rv.as_str() > v.as_str()));
                            }
                            QueryToken::Present(k) => {
                                stack.push(row.get(k).is_some_and(|rv| !rv.is_empty()));
                            }
                            QueryToken::NotPresent(k) => {
                                stack.push(row.get(k).is_none_or(|rv| rv.is_empty()));
                            }
                            QueryToken::OpNot => {
                                let a = stack.pop().unwrap_or(false);
                                stack.push(!a);
                            }
                            QueryToken::OpAnd => {
                                let b = stack.pop().unwrap_or(false);
                                let a = stack.pop().unwrap_or(false);
                                stack.push(a && b);
                            }
                            QueryToken::OpOr => {
                                let b = stack.pop().unwrap_or(false);
                                let a = stack.pop().unwrap_or(false);
                                stack.push(a || b);
                            }
                        }
                    }
                    stack.into_iter().all(|b| b)
                };
                for row in &out.rows {
                    if !eval_row(row) {
                        continue;
                    }
                    let attrs: Vec<String> = row
                        .iter()
                        .filter(|(k, _)| proplist.as_ref().is_none_or(|p| p.contains(*k)))
                        .map(|(k, v)| format!("={k}={v}"))
                        .collect();
                    let refs: Vec<&str> = attrs.iter().map(String::as_str).collect();
                    frames.push(encode_reply("!re", &refs, tag.as_deref()));
                }
                frames.push(encode_reply("!done", &[], tag.as_deref()));
            }
        }
        Err(err) => {
            let msg = format!("=message={err}");
            frames.push(encode_reply("!trap", &[&msg], tag.as_deref()));
            frames.push(encode_reply("!done", &[], tag.as_deref()));
        }
    }
    frames
}

/// Async session handler over any `AsyncRead`/`AsyncWrite` stream (plain TCP or TLS).
pub async fn handle_session_async<R, W, B>(
    reader: &mut R,
    writer: &mut W,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    B: SystemBackend,
{
    let mut state = SessionState {
        logged_in: false,
        actor: String::from("anonymous"),
    };
    while let Some(words) = read_sentence_async(reader).await? {
        for frame in process_sentence(&words, &mut state, &engine, &auth) {
            writer.write_all(&frame).await?;
        }
    }
    Ok(())
}

/// Synchronous session handler for in-memory cursor tests.
pub fn handle_session<R: Read, W: Write, B: SystemBackend>(
    reader: &mut R,
    writer: &mut W,
    engine: Arc<Mutex<Engine<B>>>,
    admin_password: &str,
) -> io::Result<()> {
    let auth = Arc::new(Mutex::new(AuthStore::with_admin_password(admin_password)));
    let mut state = SessionState {
        logged_in: false,
        actor: String::from("anonymous"),
    };
    while let Some(words) = read_sentence(reader)? {
        for frame in process_sentence(&words, &mut state, &engine, &auth) {
            writer.write_all(&frame)?;
        }
    }
    Ok(())
}

fn quote_cli_value(v: &str) -> String {
    if !v.is_empty()
        && !v
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c == '#')
    {
        v.to_string()
    } else {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn encode_reply(kind: &str, attrs: &[&str], tag: Option<&str>) -> Vec<u8> {
    let mut words = Vec::with_capacity(attrs.len() + 2);
    words.push(kind);
    words.extend_from_slice(attrs);
    if let Some(t) = tag {
        words.push(t);
    }
    encode_sentence(&words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_sentence_codec() {
        let original = [
            "/ip/address/add",
            "=address=192.168.88.1/24",
            "=interface=ether1",
        ];
        let encoded = encode_sentence(&original);
        let mut cursor = Cursor::new(encoded);
        let decoded = read_sentence(&mut cursor).unwrap().unwrap();
        let expected: Vec<String> = original.iter().map(|s| s.to_string()).collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn roundtrip_large_word_length() {
        let big = "a".repeat(20_000);
        let encoded = encode_sentence(&[&big]);
        let mut cursor = Cursor::new(encoded);
        let decoded = read_sentence(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, vec![big]);
    }

    #[test]
    fn session_auth_add_print_query_proplist_and_cancel() {
        use openros_sys::MockBackend;

        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let mut input = Vec::new();
        input.extend(encode_sentence(&["/system/identity/print", ".tag=1"]));
        input.extend(encode_sentence(&[
            "/login",
            "=name=admin",
            "=password=wrong",
            ".tag=2",
        ]));
        input.extend(encode_sentence(&[
            "/login",
            "=name=admin",
            "=password=secret",
            ".tag=3",
        ]));
        input.extend(encode_sentence(&[
            "/ip/address/add",
            "=address=192.168.88.1/24",
            "=interface=ether1",
            "=comment=LAN gateway",
            ".tag=4",
        ]));
        input.extend(encode_sentence(&[
            "/ip/address/add",
            "=address=10.0.0.1/24",
            "=interface=ether2",
            ".tag=5",
        ]));
        // Query filter + .proplist projection
        input.extend(encode_sentence(&[
            "/ip/address/print",
            "?interface=ether1",
            "=.proplist=address,comment",
            ".tag=6",
        ]));
        // /cancel
        input.extend(encode_sentence(&["/cancel", ".tag=7"]));

        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        handle_session(&mut reader, &mut output, engine, "secret").unwrap();

        let mut out_cursor = Cursor::new(output);
        let mut replies = Vec::new();
        while let Some(s) = read_sentence(&mut out_cursor).unwrap() {
            replies.push(s);
        }

        assert_eq!(
            replies[0],
            vec!["!trap", "=message=not logged in", ".tag=1"]
        );
        assert_eq!(replies[4], vec!["!done", ".tag=3"]);
        assert_eq!(replies[5], vec!["!done", "=ret=*1", ".tag=4"]);
        assert_eq!(replies[6], vec!["!done", "=ret=*2", ".tag=5"]);
        // Tag 6 should only return ether1 row with ONLY address & comment fields
        assert_eq!(
            replies[7],
            vec![
                "!re",
                "=address=192.168.88.1/24",
                "=comment=LAN gateway",
                ".tag=6"
            ]
        );
        assert_eq!(replies[8], vec!["!done", ".tag=6"]);
        assert_eq!(replies[9], vec!["!done", ".tag=7"]);
    }
}
