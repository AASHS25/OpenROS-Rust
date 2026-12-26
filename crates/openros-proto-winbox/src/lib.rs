//! MikroTik WinBox 3/4 server (TCP 8291) for OpenROS-Rust.
//!
//! - [`m2`]: Bounded M2 TLV message codec (`b"M2"` header + typed TLVs & arrays)
//! - [`ecsrp5`]: Curve25519 Weierstrass EC-SRP5 handshake, validator & HKDF stream key derivation
//! - [`transport`]: AES-128-CBC + HMAC-SHA1 MAC-then-Encrypt chunked (`0x06`/`0xFF`) framing

pub mod ecsrp5;
pub mod m2;
pub mod transport;
mod windows;

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

use openros_auth::AuthStore;
use openros_engine::Engine;
use openros_sys::SystemBackend;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::ecsrp5::{SrpServer, StreamKeys, fill_random, make_validator};
use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, ERR_UNSUPPORTED, M2Message, MEPTY_DATA, MEPTY_LOGIN, MEPTY_LOGOUT,
    MEPTY_RESIZE, STD_ADD, STD_CAPABILITIES, STD_COMMENT, STD_COUNT, STD_DISABLED, STD_DYNAMIC,
    STD_FINISHED, STD_FLAGS, STD_FRESH, STD_GET, STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST,
    STD_NAME, STD_OBJECTS, STD_REMOVE, STD_SET, STD_SUBSCRIBE, STD_UNSUBSCRIBE, SYS_BANNER,
    SYS_CMD, SYS_ERRNO, SYS_ERRSTR, SYS_FROM, SYS_REQID, SYS_STATUS, SYS_TO, SYS_TYPE,
};
use crate::transport::{decrypt_frame, encrypt_wire};

pub const WINBOX_PORT: u16 = 8291;
pub const VERSION_BANNER: &str = "msg-proxy-7.24.8";
const CLIENT_VERSION: &str = "3.42rc1";

/// Pre-computed WinBox EC-SRP5 account store (username -> (salt, 33-byte x_gamma)).
#[derive(Debug, Clone)]
pub struct WinboxCredentials {
    accounts: BTreeMap<String, ([u8; 16], [u8; 33])>,
}

impl WinboxCredentials {
    pub fn with_admin_password(password: &str) -> Self {
        let mut store = Self {
            accounts: BTreeMap::new(),
        };
        store.set_user("admin", password);
        store
    }

    pub fn set_user(&mut self, username: &str, password: &str) {
        let mut salt = [0u8; 16];
        fill_random(&mut salt);
        let xg = make_validator(username, password, &salt);
        self.accounts.insert(username.to_string(), (salt, xg));
    }

    pub fn lookup(&self, username: &str) -> Option<([u8; 16], [u8; 33])> {
        let canonical = if username == "root" { "admin" } else { username };
        self.accounts.get(canonical).copied()
    }

    /// Synchronize WinBox EC-SRP5 accounts from the live `/user` table.
    pub fn sync_from_users(&mut self, user_rows: &[BTreeMap<String, String>]) {
        if user_rows.is_empty() {
            return;
        }
        let mut next = BTreeMap::new();
        for u in user_rows {
            if u.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            let Some(name) = u.get("name") else {
                continue;
            };
            let pass = u.get("password").map(String::as_str).unwrap_or("");
            let mut salt = [0u8; 16];
            fill_random(&mut salt);
            let xg = make_validator(name, pass, &salt);
            next.insert(name.clone(), (salt, xg));
        }
        if !next.is_empty() {
            self.accounts = next;
        }
    }
}

/// Start the async WinBox TCP 8291 server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()> {
    serve_async_with_password(addr, engine, auth, "").await
}

/// Start the async WinBox TCP server with an explicit initial `admin` password.
pub async fn serve_async_with_password<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    admin_password: &str,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let creds = Arc::new(Mutex::new(WinboxCredentials::with_admin_password(
        admin_password,
    )));
    serve_listener(listener, engine, auth, creds).await
}

/// Accept loop on an already-bound `TcpListener` (handy for tests and managed listeners).
pub async fn serve_listener<B: SystemBackend + 'static>(
    listener: TcpListener,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    creds: Arc<Mutex<WinboxCredentials>>,
) -> io::Result<()> {
    let local = listener.local_addr()?;
    eprintln!("openros-winbox ({VERSION_BANNER}) listening on {local}");
    loop {
        let (stream, _) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let creds = Arc::clone(&creds);
        tokio::spawn(async move {
            let _ = handle_client(stream, engine, auth, creds).await;
        });
    }
}

async fn read_handshake_packet(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = hdr[0] as usize;
    let tag = hdr[1];
    if tag != 0x06 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected WinBox handshake tag 0x{tag:02x}"),
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn send_handshake_packet(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(2 + body.len());
    frame.push(body.len() as u8);
    frame.push(0x06);
    frame.extend_from_slice(body);
    stream.write_all(&frame).await
}

async fn read_encrypted_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    loop {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let clen = hdr[0] as usize;
        let tag = hdr[1];
        // Ignore idle keepalive frames [0x00, 0xFF]
        if payload.is_empty() && clen == 0 && tag == 0xFF {
            continue;
        }
        let expected_tag = if payload.is_empty() { 0x06 } else { 0xFF };
        if tag != expected_tag || payload.len() + clen > 65_554 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected WinBox frame tag 0x{tag:02x}"),
            ));
        }
        let start = payload.len();
        payload.resize(start + clen, 0);
        stream.read_exact(&mut payload[start..]).await?;

        let done_by_len = payload.len() >= 2
            && payload.len() == 18 + u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if clen != 0xFF || done_by_len {
            return Ok(payload);
        }
    }
}

struct TerminalChannel {
    target: Vec<u32>,
    line_buf: String,
    offset: u32,
    ctx: Vec<String>,
    vm: openros_script::ScriptVm,
    history: Vec<String>,
    history_idx: Option<usize>,
    esc_state: u8,
}

pub(crate) struct SessionState {
    username: String,
    downloads: BTreeMap<u32, (Vec<u8>, usize)>,
    next_download: u32,
    terminals: BTreeMap<u32, TerminalChannel>,
    next_terminal: u32,
}

impl SessionState {
    fn new(username: String) -> Self {
        Self {
            username,
            downloads: BTreeMap::new(),
            next_download: 1,
            terminals: BTreeMap::new(),
            next_terminal: 1,
        }
    }
}

async fn handle_client<B: SystemBackend>(
    mut stream: TcpStream,
    engine: Arc<Mutex<Engine<B>>>,
    _auth: Arc<Mutex<AuthStore>>,
    creds: Arc<Mutex<WinboxCredentials>>,
) -> io::Result<()> {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    let _ = stream.set_nodelay(true);

    // Stage 0: EC-SRP5 username + client public key
    let s0_body = match read_handshake_packet(&mut stream).await {
        Ok(b) => b,
        Err(e) => {
            let note = format!("WinBox [{peer}] stage0 read failed: {e}");
            eprintln!("openros-winbox: {note}");
            if let Ok(mut g) = engine.lock() {
                g.record_log("winbox,warning", note);
            }
            return Ok(());
        }
    };
    let (srp, s0_reply) = {
        let guard = creds.lock().expect("creds mutex poisoned");
        match SrpServer::stage0(&s0_body, |u| guard.lookup(u)) {
            Ok(v) => v,
            Err(e) => {
                let preview: String = s0_body
                    .iter()
                    .take(8)
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let note = format!(
                    "WinBox [{peer}] stage0 rejected ({e}; len={}, head=[{preview}])",
                    s0_body.len()
                );
                eprintln!("openros-winbox: {note}");
                if let Ok(mut g) = engine.lock() {
                    g.record_log("winbox,warning", note);
                }
                return Ok(());
            }
        }
    };
    send_handshake_packet(&mut stream, &s0_reply).await?;

    // Stage 1: EC-SRP5 client confirmation -> derive AES-128-CBC + HMAC-SHA1 keys
    let s1_body = match read_handshake_packet(&mut stream).await {
        Ok(b) => b,
        Err(e) => {
            let note = format!("WinBox [{peer}] stage1 read failed: {e}");
            eprintln!("openros-winbox: {note}");
            if let Ok(mut g) = engine.lock() {
                g.record_log("winbox,warning", note);
            }
            return Ok(());
        }
    };
    let (server_cc, keys): ([u8; 32], StreamKeys) = match srp.stage1(&s1_body) {
        Ok(v) => v,
        Err(e) => {
            let note = format!("WinBox [{peer}] login failed for '{}': {e}", srp.username);
            eprintln!("openros-winbox: {note}");
            if let Ok(mut g) = engine.lock() {
                g.record_log("winbox,warning", note);
            }
            return Ok(());
        }
    };
    send_handshake_packet(&mut stream, &server_cc).await?;
    {
        let note = format!("WinBox [{peer}] user '{}' logged in", srp.username);
        eprintln!("openros-winbox: {note}");
        if let Ok(mut g) = engine.lock() {
            g.record_log("winbox,info", note);
        }
    }

    let mut session = SessionState::new(srp.username);

    // Encrypted M2 command/reply loop
    loop {
        let payload = match read_encrypted_frame(&mut stream).await {
            Ok(p) => p,
            Err(_) => break,
        };
        let Ok(plain) = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload) else {
            eprintln!("openros-winbox [{peer}]: frame decrypt/HMAC failed");
            break;
        };
        let Ok(msg) = M2Message::parse(&plain) else {
            eprintln!("openros-winbox [{peer}]: invalid M2 message");
            break;
        };

        let replies = dispatch_message(&mut session, &msg, &engine);
        for reply in replies {
            let wire_plain = reply.encode();
            let mut iv = [0u8; 16];
            fill_random(&mut iv);
            let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &iv, &wire_plain);
            stream.write_all(&wire).await?;
        }
    }
    Ok(())
}

pub(crate) fn base_reply(msg: &M2Message) -> M2Message {
    let mut rep = M2Message::new();
    if let Some(frm) = msg.get_u32_array(SYS_FROM) {
        rep.add_u32_array(SYS_TO, frm.to_vec());
    }
    if let Some(to) = msg.get_u32_array(SYS_TO) {
        rep.add_u32_array(SYS_FROM, to.to_vec());
    }
    rep.add_string_array(SYS_BANNER, vec![VERSION_BANNER.to_string()]);
    rep.add_u32(SYS_TYPE, 2);
    rep.add_u32(SYS_REQID, msg.get_u32(SYS_REQID).unwrap_or(0));
    rep
}

pub(crate) fn error_reply(msg: &M2Message, code: u32, text: &str) -> M2Message {
    let mut rep = base_reply(msg);
    rep.add_u32(SYS_STATUS, 2);
    rep.add_u32(SYS_ERRNO, code);
    rep.add_string(SYS_ERRSTR, text);
    rep
}

pub(crate) fn ipv4_to_le_u32(ip: Ipv4Addr) -> u32 {
    u32::from_le_bytes(ip.octets())
}

pub(crate) fn le_u32_to_ipv4(val: u32) -> Ipv4Addr {
    Ipv4Addr::from(val.to_le_bytes())
}

pub(crate) fn prefix_to_mask_le(prefix: u8) -> u32 {
    let mask_be: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    ipv4_to_le_u32(Ipv4Addr::from(mask_be))
}

pub(crate) fn stable_obj_id(raw: &str) -> u32 {
    if let Some(hex) = raw.strip_prefix('*')
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
    {
        return n;
    }
    let h = Sha256::digest(raw.as_bytes());
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x7FFF_FFFF;
    if n == 0 { 1 } else { n }
}

pub(crate) fn list_reply(msg: &M2Message, objs: Vec<M2Message>) -> M2Message {
    let mut rep = base_reply(msg);
    rep.add_u32(STD_COUNT, objs.len() as u32);
    rep.add_msg_array(STD_OBJECTS, objs);
    if msg.get_u32(STD_FLAGS).unwrap_or(0) & 0x2000_0000 != 0 {
        rep.add_msg(STD_FRESH, M2Message::new());
    }
    rep.add_bool(STD_FINISHED, true);
    rep
}

fn handle_capabilities(msg: &M2Message, to: &[u32]) -> M2Message {
    let is_singleton = matches!(
        to,
        [24, 1] | [24, 2] | [14, 1] | [48, 5] | [24, 24] | [47, 1]
    );
    let mut cmds: Vec<(u32, bool)> = vec![
        (STD_LIST, false),
        (STD_GET, false),
        (STD_SUBSCRIBE, false),
        (STD_UNSUBSCRIBE, false),
    ];
    if is_singleton {
        cmds.push((STD_ITEM_GET, false));
        cmds.push((STD_ITEM_SET, true));
    } else {
        cmds.push((STD_ADD, true));
        cmds.push((STD_SET, true));
        cmds.push((STD_REMOVE, true));
    }
    let entries: Vec<M2Message> = cmds
        .into_iter()
        .map(|(op, is_write)| {
            let mut e = M2Message::new();
            e.add_bool(0x02, true);
            e.add_u32(STD_ID, op);
            e.add_u32(0x01, if is_write { 128 } else { 64 });
            e
        })
        .collect();
    let mut rep = base_reply(msg);
    rep.add_msg_array(STD_OBJECTS, entries);
    rep
}

fn dispatch_message<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let to = msg.get_u32_array(SYS_TO).unwrap_or(&[]);
    let cmd = msg.get_u32(SYS_CMD).unwrap_or(0);

    // Universal capabilities query (0xFE0001) used by WinBox 3/4 on every table/window
    if cmd == STD_CAPABILITIES && !matches!(to, [2, 2] | [76] | [17]) {
        return vec![handle_capabilities(msg, to)];
    }

    match (to, cmd) {
        // WinBox 3/4 login sysinfo & capabilities
        ([13, 4], 7) => vec![handle_login_sysinfo(msg)],
        // Quick Set modes
        ([120], 5) => {
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, 0);
            vec![rep]
        }
        // System Identity ([24, 1])
        ([24, 1], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            let guard = engine.lock().expect("engine mutex poisoned");
            rep.add_string(0x0C, guard.identity());
            rep.add_string(
                0x0D,
                format!("7.24.8 (OpenROS-Rust {})", env!("CARGO_PKG_VERSION")),
            );
            vec![rep]
        }
        ([24, 1], STD_ITEM_SET) => {
            if let Some(name) = msg.get_text(0x0C) {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(
                    &format!("/system identity set name=\"{name}\""),
                    &session.username,
                ) {
                    return vec![error_reply(msg, ERR_FAILED, &e)];
                }
            }
            vec![base_reply(msg)]
        }
        // System Resources ([24, 2])
        ([24, 2], STD_ITEM_GET) => vec![handle_resources(msg, engine)],
        // System Note ([48, 5]) — note SYS_FROM carries [48, 5, 24, 33]
        ([48, 5], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            rep.fields.retain(|(k, _)| *k != (SYS_FROM & 0x00FF_FFFF));
            rep.add_u32_array(SYS_FROM, vec![48, 5, 24, 33]);
            rep.add_bool(0x1F6, false);
            rep.add_bool(0x1F7, false);
            rep.add_raw(0x1F5, Vec::new());
            vec![rep]
        }
        // Check For Updates ([24, 24])
        ([24, 24], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            rep.add_string(0x03, "OpenROS-Rust ISO (up to date)");
            vec![rep]
        }
        // DNS Settings ([14, 1]) & Static ([14, 3])
        ([14, 1], _) => vec![windows::handle_dns_settings(session, msg, cmd, engine)],
        ([14, 3], _) => vec![windows::handle_dns_static(session, msg, cmd, engine)],
        // Log ([3, 4], [3, 3], [3, 5])
        ([3, 3] | [3, 4] | [3, 5], _) => vec![windows::handle_log(msg, cmd, to, engine)],
        // Files ([72], [72, 5])
        ([72] | [72, 5], _) => vec![windows::handle_files(session, msg, cmd, to, engine)],
        // Bridge Ports ([16, 2])
        ([16, 2], _) => vec![windows::handle_bridge_ports(session, msg, cmd, engine)],
        // Scripts ([48, 101]) & Scheduler ([48, 3])
        ([48, 101], _) => vec![windows::handle_scripts(session, msg, cmd, engine)],
        ([48, 3], _) => vec![windows::handle_scheduler(session, msg, cmd, engine)],
        // GUI menu & user file transfer ([2, 2])
        ([2, 2], 1..=7) => vec![handle_gui_transfer(session, msg, cmd, engine)],
        // Interactive New Terminal ([76])
        ([76], _) => handle_terminal(session, msg, cmd, engine),
        // Safe Mode & Undo/Redo buttons ([17])
        ([17], 0x80001..=0x80008) => vec![handle_safemode_buttons(session, msg, cmd, engine)],
        // Interfaces ([20, 0]) — Ethernet, Bridge, VLAN, WireGuard, VXLAN, Bonding, EoIP, VRRP
        ([20, 0], _) => vec![handle_interfaces(session, msg, cmd, engine)],
        // WireGuard Peers ([20, 110])
        ([20, 110], _) => vec![windows::handle_wireguard_peers(session, msg, cmd, engine)],
        // Simple Queues ([20, 9]) & Queue Types ([20, 10])
        ([20, 9], _) => vec![windows::handle_simple_queues(session, msg, cmd, engine)],
        ([20, 10], _) => vec![windows::handle_queue_types(session, msg, cmd, engine)],
        // NTP Client ([47, 1])
        ([47, 1], _) => vec![windows::handle_ntp_client(session, msg, cmd, engine)],
        // Tier 4 & 5: BGP ([44,34]), Routing Filters ([44,81]), Tables ([44,20]), Rules ([44,18]), IPsec Peers ([85,4]/[85,9]), Connections ([20,6]), Torch ([45,5])
        ([44, 34], _) => vec![windows::handle_bgp_connections(session, msg, cmd, engine)],
        ([44, 81], _) => vec![windows::handle_routing_filters(session, msg, cmd, engine)],
        ([44, 20], _) => vec![windows::handle_routing_tables(session, msg, cmd, engine)],
        ([44, 18], _) => vec![windows::handle_routing_rules(session, msg, cmd, engine)],
        ([85, 4], _) => vec![windows::handle_ipsec_peers(session, msg, cmd, engine)],
        ([85, 9], _) => vec![windows::handle_ipsec_active_peers(session, msg, cmd, engine)],
        ([20, 6], _) => vec![windows::handle_firewall_connections(session, msg, cmd, engine)],
        ([45, 5], _) => vec![windows::handle_torch(session, msg, cmd, engine)],
        // IPv4 Addresses ([20, 1])
        ([20, 1], _) => vec![handle_ip_addresses(session, msg, cmd, engine)],
        // Firewall Filter ([20, 3]), NAT ([20, 5]), Mangle ([20, 7]), Raw ([20, 87]), Address-List ([20, 35]/[20, 34])
        ([20, 3], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "filter")],
        ([20, 5], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "nat")],
        ([20, 7], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "mangle")],
        ([20, 87], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "raw")],
        ([20, 35], _) => vec![windows::handle_address_lists(session, msg, cmd, engine, false)],
        ([20, 34], _) => vec![windows::handle_address_lists(session, msg, cmd, engine, true)],
        // ARP List ([20, 8])
        ([20, 8], STD_LIST) => vec![handle_arp(msg, engine)],
        // Interface Lists ([20, 90])
        ([20, 90], STD_LIST) => vec![handle_interface_lists(msg, engine)],
        // VRFs ([20, 101])
        ([20, 101], STD_LIST) => vec![handle_vrfs(msg, engine)],
        // DHCP Client ([43, 1]), Server ([23, 0]), Leases ([23, 1]), Networks ([23, 2])
        ([43, 1], _) => vec![windows::handle_dhcp_clients(session, msg, cmd, engine)],
        ([23, 0], _) => vec![windows::handle_dhcp_servers(session, msg, cmd, engine)],
        ([23, 1], _) => vec![windows::handle_dhcp_leases(session, msg, cmd, engine)],
        ([23, 2], _) => vec![windows::handle_dhcp_networks(session, msg, cmd, engine)],
        // IPv4 Routes ([44, 21])
        ([44, 21], _) => vec![handle_ip_routes(session, msg, cmd, engine)],
        // IP Services ([68, 1])
        ([68, 1], _) => vec![handle_ip_services(session, msg, cmd, engine)],
        // IP Pools ([84, 2])
        ([84, 2], STD_LIST) => vec![handle_ip_pools(msg, engine)],
        // Users ([13, 1]), Groups ([13, 2]), Policies ([13, 3])
        ([13, 1], STD_LIST) => vec![handle_users(msg, engine)],
        ([13, 2], STD_LIST) => vec![handle_user_groups(msg, engine)],
        ([13, 3], STD_LIST) => vec![handle_user_policies(msg)],
        // Graceful empty responses for subscriptions, gets & auxiliary item/list windows
        (_, STD_SUBSCRIBE | STD_UNSUBSCRIBE | STD_ITEM_GET | STD_GET) => {
            vec![base_reply(msg)]
        }
        (_, STD_LIST) => vec![list_reply(msg, Vec::new())],
        _ => vec![error_reply(
            msg,
            ERR_UNSUPPORTED,
            "Unsupported management command",
        )],
    }
}

fn handle_login_sysinfo(msg: &M2Message) -> M2Message {
    let mut rep = base_reply(msg);
    rep.add_bool(0x26, false); // password not expired
    rep.add_bool(0x1C, true); // password present
    rep.add_bool(0x13, false); // no default-config popup
    rep.add_u32(0x0F, 0);
    rep.add_u32(0x10, 0);
    rep.add_u32(0x0B, 0xFFFF_FFFF); // full policy mask

    // Feature capability bitmask (matching openros_winbox_shell_session.py exactly)
    let mut bits: Vec<u32> = vec![
        0, 1, 7, 10, 12, 19, 22, 29, 36, 46, 52, 61, 65, 74, 75, 108, 112,
    ];
    // 21 device-mode flags (0x0B..=0x1F) + feature bits (78..=98); deny indices 0,1,18,19,20
    let denied_modes: &[u32] = &[0, 1, 18, 19, 20];
    for at in 0u32..21 {
        if !denied_modes.contains(&at) {
            bits.push(78 + at);
        }
    }
    let mut words = vec![0u32; 4];
    for bit in bits {
        let w = (bit / 32) as usize;
        if w < 4 {
            words[w] |= 1u32 << (bit % 32);
        }
    }
    let mut facts = M2Message::new();
    facts.add_u32_array(0x6D, words);
    for at in 0u32..21 {
        facts.add_bool(0x0B + at, !denied_modes.contains(&at));
    }
    facts.add_bool(0x65, true);
    facts.add_bool(0x66, false);
    facts.add_u32(0x64, 255);
    for k in [0x69, 0x6A, 0x6B, 0x6C, 0x6E] {
        facts.add_u32(k, 0);
    }
    facts.add_u64(0x68, 0);
    facts.add_u64(0x66, 2);

    rep.add_msg(0x28, facts);
    rep.add_string(0x18, "default");
    rep.add_string(0x16, CLIENT_VERSION);
    // WinBox 4 evaluates window predicates against board="x86" and arch="i386"
    let (board_str, arch_str) = if matches!(std::env::consts::ARCH, "x86_64" | "x86") {
        ("x86", "i386")
    } else {
        (std::env::consts::ARCH, std::env::consts::ARCH)
    };
    rep.add_string(0x17, board_str);
    rep.add_string(0x15, board_str);
    rep.add_string(0x11, arch_str);
    rep
}

fn handle_arp<B: SystemBackend>(msg: &M2Message, engine: &Arc<Mutex<Engine<B>>>) -> M2Message {
    let guard = engine.lock().expect("engine mutex poisoned");
    let ifaces = guard.backend().list_interfaces();
    let entries = guard.backend().list_arp();
    let mut objs = Vec::new();
    for a in &entries {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&a.id));
        if let Ok(ip) = Ipv4Addr::from_str(&a.address) {
            o.add_u32(0x01, ipv4_to_le_u32(ip));
        }
        let mac_bytes: Vec<u8> = a
            .mac_address
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if mac_bytes.len() == 6 {
            o.add_raw(0x02, mac_bytes);
        }
        if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
            o.add_u32(0x03, (pos + 1) as u32);
        }
        o.add_bool(STD_DYNAMIC, a.dynamic);
        o.add_bool(STD_DISABLED, a.disabled);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_interface_lists<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let lists = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_interface_lists()
    };
    let mut objs = Vec::new();
    for l in &lists {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&l.id));
        o.add_string(STD_NAME, &l.name);
        o.add_string(0x01, &l.name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_vrfs<B: SystemBackend>(msg: &M2Message, engine: &Arc<Mutex<Engine<B>>>) -> M2Message {
    let vrfs = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_vrfs()
    };
    let mut objs = Vec::new();
    for v in &vrfs {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&v.id));
        o.add_string(STD_NAME, &v.name);
        o.add_string(0x01, &v.name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_ip_pools<B: SystemBackend>(msg: &M2Message, engine: &Arc<Mutex<Engine<B>>>) -> M2Message {
    let pools = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_pools()
    };
    let mut objs = Vec::new();
    for p in &pools {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&p.id));
        o.add_string(STD_NAME, &p.name);
        o.add_string(0x0A, &p.name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_users<B: SystemBackend>(msg: &M2Message, engine: &Arc<Mutex<Engine<B>>>) -> M2Message {
    let rows = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_generic("user")
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        let id = r
            .get(".id")
            .map(|s| stable_obj_id(s))
            .unwrap_or((idx + 1) as u32);
        let name = r.get("name").map(String::as_str).unwrap_or("");
        let group = r.get("group").map(String::as_str).unwrap_or("read");
        let disabled = r.get("disabled").map(String::as_str) == Some("yes");
        o.add_u32(STD_ID, id);
        o.add_string(STD_NAME, name);
        o.add_string(0x01, name);
        o.add_string(0x02, group);
        o.add_bool(STD_DISABLED, disabled);
        if let Some(c) = r.get("comment")
            && !c.is_empty()
        {
            o.add_string(STD_COMMENT, c);
        }
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_user_groups<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let rows = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_generic("user/group")
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        let id = r
            .get(".id")
            .map(|s| stable_obj_id(s))
            .unwrap_or((idx + 1) as u32);
        let name = r.get("name").map(String::as_str).unwrap_or("");
        o.add_u32(STD_ID, id);
        o.add_string(STD_NAME, name);
        o.add_string(0x01, name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_user_policies(msg: &M2Message) -> M2Message {
    let names = [
        "local",
        "telnet",
        "ssh",
        "ftp",
        "reboot",
        "read",
        "write",
        "policy",
        "test",
        "winbox",
        "password",
        "web",
        "sniff",
        "sensitive",
        "api",
        "romon",
        "rest-api",
    ];
    let mut objs = Vec::new();
    for (idx, name) in names.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, idx as u32);
        o.add_string(0x02, *name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_resources<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let (res, identity) = {
        let guard = engine.lock().expect("engine mutex poisoned");
        (guard.backend().resources(), guard.identity())
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let total_disk: u64 = 128 * 1024 * 1024;
    let free_disk: u64 = 96 * 1024 * 1024;
    let used_disk: u64 = total_disk - free_disk;

    let mut rep = base_reply(msg);
    rep.add_u32(0x01, res.uptime_secs.min(u32::MAX as u64) as u32);
    rep.add_u32(0x18, res.cpu_count as u32);
    // 0x02 / 0x03 are memory in KiB; 0x28 / 0x29 are memory in bytes
    rep.add_u32(0x02, res.total_memory_kib.min(u32::MAX as u64) as u32);
    rep.add_u32(0x03, res.free_memory_kib.min(u32::MAX as u64) as u32);
    rep.add_string(0x04, &res.architecture);
    rep.add_u32(0x09, 1);
    rep.add_u32(0x0A, (total_disk / 1024) as u32);
    rep.add_u32(0x0B, (free_disk / 1024) as u32);
    rep.add_u32(0x0C, now_secs.min(u32::MAX as u64) as u32);
    rep.add_string(0x16, format!("7.24.8 ({})", res.version));
    rep.add_string(0x1B, "OpenROS");
    rep.add_string(0x19, &identity);
    rep.add_string(0x1A, &res.architecture);
    rep.add_u32(0x1C, (used_disk / 1024) as u32);
    rep.add_u32(0x1D, ((free_disk * 100) / total_disk) as u32);
    rep.add_u32(0x23, (res.total_memory_kib / 1024) as u32);
    rep.add_u32(0x24, (res.free_memory_kib * 10 / 1024) as u32);
    rep.add_u32(0x25, (total_disk >> 20) as u32);
    rep.add_u32(0x26, ((free_disk * 10) >> 20) as u32);
    rep.add_u64(0x28, res.total_memory_kib * 1024);
    rep.add_u64(0x29, res.free_memory_kib * 1024);
    rep.add_u64(0x2A, total_disk);
    rep.add_u64(0x2B, free_disk);
    rep.add_u32_array(0x22, vec![1; res.cpu_count.max(1)]);
    rep.add_u32(0x2E, ((res.uptime_secs * 100) & 0xFFFF_FFFF) as u32);
    rep.add_string(0x2C, "x86 OpenROS-Rust");
    rep.add_u64(0x13, 0);
    rep.add_u64(0x14, 0);
    rep.add_string(0x27, "2026-12-26 00:00:00");
    rep
}

fn handle_interfaces<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (ifaces, wg_rows, vxlan_rows, bond_rows, eoip_rows, vrrp_rows) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_interfaces(),
                    b.list_generic("interface/wireguard"),
                    b.list_generic("interface/vxlan"),
                    b.list_generic("interface/bonding"),
                    b.list_generic("interface/eoip"),
                    b.list_generic("interface/vrrp"),
                )
            };
            let mut objs = Vec::new();
            for (idx, iface) in ifaces.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (idx + 1) as u32);
                o.add_string(STD_NAME, &iface.name);
                o.add_string(0x10006, &iface.name);
                o.add_string(0x10031, &iface.name);
                let is_vrrp = vrrp_rows
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()));
                let is_eoip = eoip_rows
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()));
                let kind_code = if is_vrrp {
                    3
                } else if is_eoip {
                    17
                } else {
                    match iface.kind.as_str() {
                        "ether" => 1,
                        "bridge" => 12,
                        "vlan" => 30,
                        "bonding" => 40,
                        "vxlan" => 66,
                        "wireguard" => 70,
                        "vrf" => 83,
                        _ => 1,
                    }
                };
                o.add_u32(0x10001, kind_code);
                o.add_u32(0x10064, iface.mtu);
                o.add_u32(0x10069, iface.mtu);
                o.add_bool(0x1000E, iface.running);
                o.add_bool(STD_DISABLED, iface.disabled);
                let mac_bytes: Vec<u8> = iface
                    .mac
                    .split(':')
                    .filter_map(|p| u8::from_str_radix(p, 16).ok())
                    .collect();
                if mac_bytes.len() == 6 {
                    o.add_raw(0x03E9, mac_bytes);
                }
                if let Some(wg) = wg_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(lp) = wg.get("listen-port").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x03EB, lp);
                    }
                    if let Some(pk) = wg.get("private-key") {
                        o.add_string(0x03E9, pk);
                    }
                    if let Some(pubk) = wg.get("public-key") {
                        o.add_string(0x03EA, pubk);
                    }
                }
                if let Some(vx) = vxlan_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(vni) = vx.get("vni").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x01, vni);
                    }
                    if let Some(p) = vx.get("port").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x04, p);
                    }
                }
                if let Some(_bd) = bond_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    o.add_u32(0x07D2, 4); // 802.3ad
                }
                if let Some(vr) = vrrp_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(vrid) = vr.get("vrid").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x03, vrid);
                    }
                    if let Some(prio) = vr.get("priority").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x04, prio);
                    }
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let ifaces = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_interfaces()
            };
            let Some(iface) = ifaces.get(id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, id);
            rep.add_string(STD_NAME, &iface.name);
            rep.add_string(0x10006, &iface.name);
            rep.add_string(0x10031, &iface.name);
            rep.add_u32(0x10064, iface.mtu);
            rep.add_u32(0x10069, iface.mtu);
            rep.add_bool(0x1000E, iface.running);
            rep.add_bool(STD_DISABLED, iface.disabled);
            rep
        }
        STD_ADD => {
            let name = msg
                .get_text(0x10006)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_default();
            if name.is_empty() {
                return error_reply(msg, ERR_FAILED, "Missing interface name");
            }
            let kind = msg.get_u32(0x10001).unwrap_or(12);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let cmd_str = match kind {
                12 => format!("/interface bridge add name=\"{name}\""),
                30 => {
                    let vid = msg.get_u32(0x07D1).unwrap_or(1);
                    let parent_id = msg.get_u32(0x07D2).unwrap_or(1);
                    let ifaces = guard.backend().list_interfaces();
                    let Some(parent) = ifaces.get(parent_id.saturating_sub(1) as usize) else {
                        return error_reply(msg, ERR_NO_ITEM, "Parent interface not found");
                    };
                    format!(
                        "/interface vlan add name=\"{name}\" interface={} vlan-id={vid}",
                        parent.name
                    )
                }
                70 => {
                    let lp = msg.get_u32(0x03EB).unwrap_or(13231);
                    let mtu = msg.get_u32(0x10064).unwrap_or(1420);
                    format!("/interface wireguard add name=\"{name}\" listen-port={lp} mtu={mtu}")
                }
                66 => {
                    let vni = msg.get_u32(0x01).unwrap_or(100);
                    let port = msg.get_u32(0x04).unwrap_or(8472);
                    format!("/interface vxlan add name=\"{name}\" vni={vni} port={port}")
                }
                40 => format!("/interface bonding add name=\"{name}\" mode=802.3ad"),
                17 => {
                    let tid = msg.get_u32(0x07D3).unwrap_or(0);
                    format!("/interface eoip add name=\"{name}\" remote-address=0.0.0.0 tunnel-id={tid}")
                }
                3 => {
                    let vrid = msg.get_u32(0x03).unwrap_or(1);
                    let prio = msg.get_u32(0x04).unwrap_or(100);
                    let parent_id = msg.get_u32(0x02).unwrap_or(1);
                    let ifaces = guard.backend().list_interfaces();
                    let parent = ifaces
                        .get(parent_id.saturating_sub(1) as usize)
                        .map(|i| i.name.clone())
                        .unwrap_or_else(|| "ether1".into());
                    format!(
                        "/interface vrrp add name=\"{name}\" interface={parent} vrid={vrid} priority={prio}"
                    )
                }
                _ => return error_reply(msg, ERR_UNSUPPORTED, "Unsupported virtual interface kind"),
            };
            if let Err(e) = guard.execute(&cmd_str, &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let new_id = guard
                .backend()
                .list_interfaces()
                .iter()
                .position(|i| i.name == name)
                .map(|p| (p + 1) as u32)
                .unwrap_or(1);
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, new_id);
            rep
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing interface id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let Some(iface) = ifaces.get(id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let cmd_str = match iface.kind.as_str() {
                "bridge" => format!("/interface bridge remove {}", iface.name),
                "vlan" => format!("/interface vlan remove {}", iface.name),
                "wireguard" => format!("/interface wireguard remove {}", iface.name),
                "vxlan" => format!("/interface vxlan remove {}", iface.name),
                "bonding" => format!("/interface bonding remove {}", iface.name),
                "macvlan" => format!("/interface macvlan remove {}", iface.name),
                "veth" => format!("/interface veth remove {}", iface.name),
                _ => return error_reply(msg, ERR_FAILED, "Cannot remove physical interface"),
            };
            if let Err(e) = guard.execute(&cmd_str, &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing interface id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let Some(iface) = ifaces.get(id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let name = iface.name.clone();
            if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                let verb = if disabled { "disable" } else { "enable" };
                if let Err(e) = guard.execute(&format!("/interface {verb} {name}"), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            if let Some(mtu) = msg.get_u32(0x10064)
                && let Err(e) = guard.execute(&format!("/interface set {name} mtu={mtu}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported interface command"),
    }
}

fn handle_ip_addresses<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let addrs = guard.backend().list_addresses();
            let mut objs = Vec::new();
            for a in &addrs {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&a.id));
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(&a.address)
                {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x03, prefix_to_mask_le(pfx));
                }
                let net_str = if a.network.is_empty() {
                    openros_sys::compute_ipv4_network(&a.address)
                } else {
                    a.network.clone()
                };
                if let Ok(net_ip) = Ipv4Addr::from_str(&net_str) {
                    o.add_u32(0x02, ipv4_to_le_u32(net_ip));
                }
                if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
                    o.add_u32(0x0A, (pos + 1) as u32);
                }
                o.add_string(STD_NAME, &a.address);
                o.add_bool(STD_DISABLED, a.disabled);
                o.add_bool(STD_DYNAMIC, a.dynamic);
                if !a.comment.is_empty() {
                    o.add_string(STD_COMMENT, &a.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let addrs = guard.backend().list_addresses();
            let Some(a) = addrs.iter().find(|a| stable_obj_id(&a.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Address not found");
            };
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, id);
            if let Some((std::net::IpAddr::V4(ip), pfx)) =
                openros_model::Value::parse_cidr(&a.address)
            {
                rep.add_u32(0x01, ipv4_to_le_u32(ip));
                rep.add_u32(0x03, prefix_to_mask_le(pfx));
            }
            if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
                rep.add_u32(0x0A, (pos + 1) as u32);
            }
            rep.add_bool(STD_DISABLED, a.disabled);
            rep.add_bool(STD_DYNAMIC, a.dynamic);
            if !a.comment.is_empty() {
                rep.add_string(STD_COMMENT, &a.comment);
            }
            rep
        }
        STD_ADD => {
            let Some(ip_u32) = msg.get_u32(0x01) else {
                return error_reply(msg, ERR_FAILED, "Missing IPv4 address");
            };
            let mask_or_pfx = msg.get_u32(0x03).unwrap_or(0xFFFF_FFFF);
            let pfx = if mask_or_pfx <= 32 {
                mask_or_pfx as u8
            } else {
                u32::from(le_u32_to_ipv4(mask_or_pfx)).leading_ones() as u8
            };
            let cidr = format!("{}/{pfx}", le_u32_to_ipv4(ip_u32));
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x0A).unwrap_or(1);
            let Some(iface) = ifaces.get(iface_id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let comment = msg.get_text(STD_COMMENT).unwrap_or_default();
            let disabled = msg.get_bool(STD_DISABLED).unwrap_or(false);
            let mut cmd_str = format!(
                "/ip address add address={cidr} interface={} disabled={}",
                iface.name,
                if disabled { "yes" } else { "no" }
            );
            if !comment.is_empty() {
                cmd_str.push_str(&format!(" comment=\"{}\"", comment.replace('"', "\\\"")));
            }
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing address id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let addrs = guard.backend().list_addresses();
            let Some(rec) = addrs.iter().find(|a| stable_obj_id(&a.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Address not found");
            };
            let mut parts = vec![format!("/ip address set {}", rec.id)];
            if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                parts.push(format!(
                    "disabled={}",
                    if disabled { "yes" } else { "no" }
                ));
            }
            if let Some(comment) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", comment.replace('"', "\\\"")));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing address id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let addrs = guard.backend().list_addresses();
            let Some(rec) = addrs.iter().find(|a| stable_obj_id(&a.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Address not found");
            };
            if let Err(e) = guard.execute(&format!("/ip address remove {}", rec.id), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported address command"),
    }
}

fn handle_ip_routes<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let routes = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_routes()
            };
            let mut objs = Vec::new();
            for r in &routes {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&r.id));
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(&r.dst_address)
                {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x02, prefix_to_mask_le(pfx));
                }
                o.add_string(0x03, &r.gateway);
                o.add_u32(0x04, u32::from(r.distance));
                o.add_bool(STD_DISABLED, r.disabled);
                o.add_bool(STD_DYNAMIC, r.dynamic);
                if !r.comment.is_empty() {
                    o.add_string(STD_COMMENT, &r.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => base_reply(msg),
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing route id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let routes = guard.backend().list_routes();
            let Some(rec) = routes.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Route not found");
            };
            if let Err(e) = guard.execute(&format!("/ip route remove {}", rec.id), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported route command"),
    }
}

fn handle_ip_services<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("ip/service")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id_str = r.get(".id").map(String::as_str).unwrap_or("");
                let id = if id_str.is_empty() {
                    (idx + 1) as u32
                } else {
                    stable_obj_id(id_str)
                };
                o.add_u32(STD_ID, id);
                o.add_u32(0x13, 0xFFFF_FFFF);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let port: u32 = r
                    .get("port")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0);
                let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                o.add_string(0x01, name);
                o.add_string(STD_NAME, name);
                o.add_u32(0x02, port);
                o.add_bool(STD_DISABLED, disabled);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => base_reply(msg),
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing service id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("ip/service");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Service not found");
            };
            let Some(name) = row.get("name") else {
                return error_reply(msg, ERR_NO_ITEM, "Service has no name");
            };
            let mut parts = vec![format!("/ip service set {name}")];
            if let Some(port) = msg.get_u32(0x02) {
                parts.push(format!("port={port}"));
            }
            if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                parts.push(format!(
                    "disabled={}",
                    if disabled { "yes" } else { "no" }
                ));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported service command"),
    }
}

fn handle_terminal<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let target = msg.get_u32_array(SYS_FROM).unwrap_or(&[]).to_vec();
    match cmd {
        MEPTY_LOGIN => {
            let handle = session.next_terminal;
            session.next_terminal = session.next_terminal.wrapping_add(1).max(1);
            let banner = openros_cli::motd_banner(true).replace('\n', "\r\n");
            let prompt = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let raw_prompt = guard.prompt_for_context(&session.username, &[]);
                format!(
                    "{banner}\x1b[2mTab: complete, ?: help, Up/Down: history, '!cmd': shell.\x1b[0m\r\n\r\n{}",
                    openros_cli::format_colored_prompt(&raw_prompt)
                )
            };
            let prompt_bytes = prompt.into_bytes();
            let offset = prompt_bytes.len() as u32;
            session.terminals.insert(
                handle,
                TerminalChannel {
                    target: target.clone(),
                    line_buf: String::new(),
                    offset,
                    ctx: Vec::new(),
                    vm: openros_script::ScriptVm::new(),
                    history: Vec::new(),
                    history_idx: None,
                    esc_state: 0,
                },
            );
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, handle);

            let mut ev = M2Message::new();
            ev.add_u32_array(SYS_TO, target);
            ev.add_u32_array(SYS_FROM, vec![76]);
            ev.add_u32(SYS_CMD, MEPTY_DATA);
            ev.add_u32(STD_ID, handle);
            ev.add_u32(0x03, 0);
            ev.add_raw(0x02, prompt_bytes);

            vec![rep, ev]
        }
        MEPTY_DATA => {
            let Some(handle) = msg.get_u32(STD_ID) else {
                return vec![error_reply(msg, ERR_NO_ITEM, "Unknown terminal")];
            };
            let input = msg.get_raw(0x02).unwrap_or(&[]);
            let Some(chan) = session.terminals.get_mut(&handle) else {
                return vec![error_reply(msg, ERR_NO_ITEM, "Unknown terminal")];
            };

            let redraw_line =
                |out: &mut Vec<u8>, prompt: &str, line: &str, ctx: &[String]| {
                    out.extend_from_slice(b"\r\x1b[K");
                    out.extend_from_slice(openros_cli::format_colored_prompt(prompt).as_bytes());
                    out.extend_from_slice(
                        openros_cli::highlight_routeros_line(line, ctx).as_bytes(),
                    );
                };

            let mut out_bytes = Vec::new();
            for &b in input {
                // Handle ANSI CSI escape sequences (Up/Down arrow history)
                if chan.esc_state == 1 {
                    chan.esc_state = if b == b'[' { 2 } else { 0 };
                    continue;
                }
                if chan.esc_state == 2 {
                    chan.esc_state = 0;
                    match b {
                        b'A' => {
                            // Up arrow: older history entry
                            if !chan.history.is_empty() {
                                let next_idx = match chan.history_idx {
                                    None => chan.history.len() - 1,
                                    Some(i) => i.saturating_sub(1),
                                };
                                chan.history_idx = Some(next_idx);
                                chan.line_buf = chan.history[next_idx].clone();
                                let prompt = {
                                    let guard = engine.lock().expect("engine mutex poisoned");
                                    guard.prompt_for_context(&session.username, &chan.ctx)
                                };
                                redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                            }
                        }
                        b'B' => {
                            // Down arrow: newer history entry
                            if let Some(i) = chan.history_idx {
                                if i + 1 < chan.history.len() {
                                    chan.history_idx = Some(i + 1);
                                    chan.line_buf = chan.history[i + 1].clone();
                                } else {
                                    chan.history_idx = None;
                                    chan.line_buf.clear();
                                }
                                let prompt = {
                                    let guard = engine.lock().expect("engine mutex poisoned");
                                    guard.prompt_for_context(&session.username, &chan.ctx)
                                };
                                redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                match b {
                    0x1B => {
                        chan.esc_state = 1;
                    }
                    b'\t' => {
                        let (prompt, ifaces) = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            let p = guard.prompt_for_context(&session.username, &chan.ctx);
                            let ifs = guard
                                .backend()
                                .list_interfaces()
                                .into_iter()
                                .map(|i| i.name)
                                .collect::<Vec<_>>();
                            (p, ifs)
                        };
                        let (start, cands) = openros_cli::complete_line_with_context(
                            &chan.line_buf,
                            &chan.ctx,
                            &ifaces,
                        );
                        if cands.len() == 1 {
                            let repl = &cands[0];
                            chan.line_buf.truncate(start);
                            chan.line_buf.push_str(repl);
                            if !repl.ends_with('=') && !repl.ends_with('/') {
                                chan.line_buf.push(' ');
                            }
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        } else if cands.len() > 1 {
                            let lcp = openros_cli::longest_common_prefix(&cands);
                            if lcp.len() > chan.line_buf.len().saturating_sub(start) {
                                chan.line_buf.truncate(start);
                                chan.line_buf.push_str(&lcp);
                            }
                            out_bytes.extend_from_slice(b"\r\n");
                            out_bytes.extend_from_slice(
                                openros_cli::format_completion_columns(&cands).as_bytes(),
                            );
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        } else {
                            out_bytes.push(0x07); // bell
                        }
                    }
                    b'?' if chan.line_buf.trim().is_empty() => {
                        out_bytes.extend_from_slice(b"?\r\n");
                        let mut guard = engine.lock().expect("engine mutex poisoned");
                        if let Ok(out) = openros_script::execute_cli_line(
                            &mut chan.vm,
                            &mut guard,
                            &mut chan.ctx,
                            "?",
                            &session.username,
                        ) {
                            out_bytes.extend_from_slice(out.text.replace('\n', "\r\n").as_bytes());
                        }
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    b'\r' | b'\n' => {
                        out_bytes.extend_from_slice(b"\r\n");
                        let cmd_line = std::mem::take(&mut chan.line_buf);
                        chan.history_idx = None;
                        let trimmed = cmd_line.trim();
                        let mut guard = engine.lock().expect("engine mutex poisoned");
                        if !trimmed.is_empty() {
                            if chan.history.last().map(String::as_str) != Some(trimmed) {
                                chan.history.push(trimmed.to_string());
                                if chan.history.len() > 200 {
                                    chan.history.remove(0);
                                }
                            }
                            match openros_script::execute_cli_line(
                                &mut chan.vm,
                                &mut guard,
                                &mut chan.ctx,
                                trimmed,
                                &session.username,
                            ) {
                                Ok(out) => {
                                    out_bytes
                                        .extend_from_slice(out.text.replace('\n', "\r\n").as_bytes());
                                }
                                Err(err) => {
                                    out_bytes.extend_from_slice(
                                        format!("\x1b[1;31merror:\x1b[0m {err}\r\n").as_bytes(),
                                    );
                                }
                            }
                        }
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        out_bytes.extend_from_slice(
                            openros_cli::format_colored_prompt(&prompt).as_bytes(),
                        );
                    }
                    0x08 | 0x7F => {
                        if chan.line_buf.pop().is_some() {
                            let prompt = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                guard.prompt_for_context(&session.username, &chan.ctx)
                            };
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        }
                    }
                    0x15 => {
                        // Ctrl+U: clear current input line
                        chan.line_buf.clear();
                        let prompt = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.prompt_for_context(&session.username, &chan.ctx)
                        };
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    0x0C => {
                        // Ctrl+L: clear screen and redraw prompt
                        out_bytes.extend_from_slice(b"\x1b[2J\x1b[H");
                        let prompt = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.prompt_for_context(&session.username, &chan.ctx)
                        };
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    0x03 => {
                        chan.line_buf.clear();
                        chan.history_idx = None;
                        let guard = engine.lock().expect("engine mutex poisoned");
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        out_bytes.extend_from_slice(b"^C\r\n");
                        out_bytes.extend_from_slice(
                            openros_cli::format_colored_prompt(&prompt).as_bytes(),
                        );
                    }
                    c if (0x20..=0x7E).contains(&c) => {
                        chan.line_buf.push(c as char);
                        let prompt = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.prompt_for_context(&session.username, &chan.ctx)
                        };
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    _ => {}
                }
            }

            if out_bytes.is_empty() {
                return Vec::new();
            }
            let send_offset = chan.offset;
            chan.offset = chan.offset.wrapping_add(out_bytes.len() as u32);
            let mut ev = M2Message::new();
            ev.add_u32_array(SYS_TO, chan.target.clone());
            ev.add_u32_array(SYS_FROM, vec![76]);
            ev.add_u32(SYS_CMD, MEPTY_DATA);
            ev.add_u32(STD_ID, handle);
            ev.add_u32(0x03, send_offset);
            ev.add_raw(0x02, out_bytes);
            vec![ev]
        }
        MEPTY_RESIZE => Vec::new(),
        MEPTY_LOGOUT => {
            if let Some(handle) = msg.get_u32(STD_ID) {
                session.terminals.remove(&handle);
            }
            Vec::new()
        }
        _ => vec![error_reply(msg, ERR_UNSUPPORTED, "Unsupported terminal action")],
    }
}

fn handle_safemode_buttons<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let mut guard = engine.lock().expect("engine mutex poisoned");
    match cmd {
        0x80001 => {
            if let Err(e) = guard.execute("/undo", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80002 => {
            if let Err(e) = guard.execute("/redo", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80003 => {
            if let Err(e) = guard.execute("safe-mode take", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, 1);
            rep
        }
        0x80004 => {
            if let Err(e) = guard.execute("safe-mode rollback", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80005 => {
            if let Err(e) = guard.execute("safe-mode release", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80006 => {
            let mut rep = base_reply(msg);
            if guard.safe_mode_active() {
                rep.add_u32_array(0xE8, vec![2, 1, 0, 1]);
                rep.add_u32(STD_ID, 1);
                rep.add_string(STD_NAME, &session.username);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---------------------------------------------------------------------------
// Minimal WinBox GUI menu file transfer ([2, 2]) with pure-Rust CRC32 + GZIP
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Embedded modular RouterOS 7.24.8 WinBox 4 GUI descriptors (`*.jg.gz`) in strict dependency order.
/// `roteros.jg` MUST be listed first so generic maps (`iface`, `route`, `file`, `file2`, `ppp`, `snoop`)
/// are registered before package modules (`wave2`, `wlan6`, `ppp`, ...) inherit from them in `CMap::parse`.
const GUI_MODULES: &[(&str, &[u8])] = &[
    ("roteros", include_bytes!("gui/roteros.jg.gz")),
    ("wave2", include_bytes!("gui/wave2.jg.gz")),
    ("userman5", include_bytes!("gui/userman5.jg.gz")),
    ("wlan6", include_bytes!("gui/wlan6.jg.gz")),
    ("ppp", include_bytes!("gui/ppp.jg.gz")),
    ("oflow", include_bytes!("gui/oflow.jg.gz")),
    ("dhcp", include_bytes!("gui/dhcp.jg.gz")),
    ("hotspot", include_bytes!("gui/hotspot.jg.gz")),
    ("secure", include_bytes!("gui/secure.jg.gz")),
    ("ipv6", include_bytes!("gui/ipv6.jg.gz")),
    ("gps", include_bytes!("gui/gps.jg.gz")),
    ("ups", include_bytes!("gui/ups.jg.gz")),
    ("tr069", include_bytes!("gui/tr069.jg.gz")),
    ("iot", include_bytes!("gui/iot.jg.gz")),
    ("advtool", include_bytes!("gui/advtool.jg.gz")),
    ("dude", include_bytes!("gui/dude.jg.gz")),
    ("container", include_bytes!("gui/container.jg.gz")),
];

fn gui_files() -> &'static BTreeMap<String, Vec<u8>> {
    static CACHE: OnceLock<BTreeMap<String, Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut files = BTreeMap::new();
        files.insert("skins/.json".into(), b"{}".to_vec());
        let mut listing = String::new();
        for &(module, gz) in GUI_MODULES {
            let hash = Sha256::digest(gz);
            let token: String = hash[..6].iter().map(|b| format!("{b:02x}")).collect();
            let name = format!("{module}.jg");
            let unique = format!("{module}-{token}.jg");
            listing.push_str(&format!(
                "{{ crc: {}, size: {}, name: \"{name}\", unique: \"{unique}\", version: \"7.24.8\" }},\n",
                crc32(gz),
                gz.len()
            ));
            for alias in [
                name.clone(),
                unique.clone(),
                format!("{name}.gz"),
                format!("{unique}.gz"),
            ] {
                files.insert(alias, gz.to_vec());
            }
        }
        files.insert("list".into(), listing.into_bytes());
        files
    })
}

fn handle_gui_transfer<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        7 | 3 => {
            let Some(raw_path) = msg.get_text(0x01) else {
                return error_reply(msg, ERR_FAILED, "cannot open source file");
            };
            let path = raw_path.trim_start_matches('/');
            let files = gui_files();
            let data = if let Some(d) = files.get(path) {
                d.clone()
            } else if cmd == 3 {
                // Allow reading local user files from engine's /rw/files directory
                let safe_name = std::path::Path::new(path).file_name();
                let dir = {
                    let guard = engine.lock().expect("engine mutex poisoned");
                    guard.files_dir().to_path_buf()
                };
                if let Some(fname) = safe_name
                    && let Ok(bytes) = std::fs::read(dir.join(fname))
                {
                    bytes
                } else {
                    return error_reply(msg, ERR_NO_ITEM, "cannot open source file");
                }
            } else {
                return error_reply(msg, ERR_FAILED, "cannot open source file");
            };
            if session.downloads.len() >= 64 {
                return error_reply(msg, ERR_FAILED, "too many open downloads");
            }
            let handle = session.next_download;
            session.next_download = session.next_download.wrapping_add(1).max(1);
            let len = data.len() as u32;
            session.downloads.insert(handle, (data, 0));
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, handle);
            rep.add_u32(0x02, len);
            rep
        }
        4 => {
            let Some(handle) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "unknown session id");
            };
            let req_size = msg.get_u32(0x02).unwrap_or(32768).clamp(1, 32768) as usize;
            let Some((data, pos)) = session.downloads.get_mut(&handle) else {
                return error_reply(msg, ERR_NO_ITEM, "unknown session id");
            };
            let end = (*pos + req_size).min(data.len());
            let chunk = data[*pos..end].to_vec();
            *pos = end;
            let eof = *pos >= data.len();
            if eof {
                session.downloads.remove(&handle);
            }
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, eof);
            rep.add_raw(0x03, chunk);
            rep
        }
        5 => {
            if let Some(handle) = msg.get_u32(STD_ID) {
                session.downloads.remove(&handle);
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecsrp5::{ec_add, ec_mul, ec_neg, gen_stream_keys, generator_g, lift_x, password_validator_priv, redp1, to_montgomery};
    use num_bigint::BigUint;
    use openros_sys::MockBackend;

    #[test]
    fn winbox_end_to_end_ec_srp5_login_services_and_terminal() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("")));
        let creds = Arc::new(Mutex::new(WinboxCredentials::with_admin_password("")));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(serve_listener(listener, engine, auth, creds));

        let mut stream = TcpStream::connect(addr).await.unwrap();

        // Client EC-SRP5 stage 0
        let a_bytes = [0x44u8; 32];
        let a_int = BigUint::from_bytes_be(&a_bytes);
        let w_a_pt = ec_mul(&a_int, &generator_g()).unwrap();
        let (x_w_a, x_w_a_par) = to_montgomery(&w_a_pt);

        let mut s0_body = b"admin\0".to_vec();
        s0_body.extend_from_slice(&x_w_a);
        s0_body.push(x_w_a_par);
        send_handshake_packet(&mut stream, &s0_body).await.unwrap();

        let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
        assert_eq!(s0_rep.len(), 49);
        let x_w_b = &s0_rep[..32];
        let x_w_b_par = s0_rep[32];
        let salt = &s0_rep[33..49];

        // Client EC-SRP5 stage 1
        let i_priv = password_validator_priv("admin", "", salt);
        let i_int = BigUint::from_bytes_be(&i_priv);
        let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
        let w_b_pt = lift_x(&BigUint::from_bytes_be(x_w_b), x_w_b_par).unwrap();
        let mask_pt = redp1(&xg_cli, 0);
        let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&mask_pt))).unwrap();

        let mut j_h = Sha256::new();
        j_h.update(x_w_a);
        j_h.update(x_w_b);
        let j: [u8; 32] = j_h.finalize().into();
        let exp = &a_int + BigUint::from_bytes_be(&j) * &i_int;
        let (z_cli, _) = to_montgomery(&ec_mul(&exp, &pub_b).unwrap());

        let mut cc_h = Sha256::new();
        cc_h.update(j);
        cc_h.update(z_cli);
        let client_cc: [u8; 32] = cc_h.finalize().into();
        send_handshake_packet(&mut stream, &client_cc).await.unwrap();

        let srv_cc = read_handshake_packet(&mut stream).await.unwrap();
        assert_eq!(srv_cc.len(), 32);

        let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
        let cli_keys = gen_stream_keys(false, &cli_secret);

        // Send encrypted M2 request: [68, 1] STD_LIST (/ip service)
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![68, 1]);
        req.add_u32_array(SYS_FROM, vec![0, 1]);
        req.add_u32(SYS_CMD, STD_LIST);
        req.add_u32(SYS_REQID, 1);

        let iv = [0x55u8; 16];
        let wire = encrypt_wire(&cli_keys.tx_aes, &cli_keys.tx_hmac, &iv, &req.encode());
        stream.write_all(&wire).await.unwrap();

        let rep_payload = read_encrypted_frame(&mut stream).await.unwrap();
        let rep_plain = decrypt_frame(&cli_keys.rx_aes, &cli_keys.rx_hmac, &rep_payload).unwrap();
        let rep = M2Message::parse(&rep_plain).unwrap();
        let has_winbox_8291 = rep.fields.iter().any(|(k, v)| {
            *k == (STD_OBJECTS & 0x00FF_FFFF)
                && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|row| row.get_str(0x01) == Some("winbox") && row.get_u32(0x02) == Some(8291)))
        });
        assert!(has_winbox_8291, "expected winbox service on port 8291 in reply");

        srv_task.abort();
        });
    }

    #[test]
    fn gui_files_lists_roteros_first_and_all_modules() {
        let files = gui_files();
        let list_txt = std::str::from_utf8(files.get("list").expect("list")).unwrap();
        let lines: Vec<&str> = list_txt.lines().collect();
        assert_eq!(lines.len(), GUI_MODULES.len());
        assert!(
            lines[0].contains("name: \"roteros.jg\""),
            "roteros.jg must be first so generic maps precede inherit maps: {}",
            lines[0]
        );
        for &(module, _) in GUI_MODULES {
            let gz = files.get(&format!("{module}.jg")).expect("module present");
            assert_eq!(&gz[..2], &[0x1f, 0x8b], "{module}.jg must be gzipped");
        }
        assert_eq!(files.get("skins/.json").map(Vec::as_slice), Some(&b"{}"[..]));
    }
}
