//! MikroTik WinBox 4 server (TCP 8291) for OpenROS-Rust.
//!
//! - [`m2`]: Bounded M2 TLV message codec (`b"M2"` header + typed TLVs)
//! - [`ecsrp5`]: Curve25519 Weierstrass EC-SRP5 validator & HKDF stream key derivation
//! - [`transport`]: AES-128-CBC + HMAC-SHA1 encrypted frame transport

pub mod ecsrp5;
pub mod m2;
pub mod transport;

use std::io;
use std::sync::{Arc, Mutex};

use openros_auth::AuthStore;
use openros_engine::Engine;
use openros_sys::SystemBackend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const WINBOX_PORT: u16 = 8291;
pub const VERSION_BANNER: &str = "msg-proxy-7.24.8";

/// Start the async WinBox TCP 8291 server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    eprintln!("openros-winbox ({VERSION_BANNER}) listening on {addr}");
    loop {
        let (stream, _) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        tokio::spawn(async move {
            let _ = handle_client(stream, engine, auth).await;
        });
    }
}

async fn handle_client<B: SystemBackend>(
    mut stream: TcpStream,
    engine: Arc<Mutex<Engine<B>>>,
    _auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()> {
    let mut header = [0u8; 4];
    loop {
        if stream.read_exact(&mut header).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        if len == 0 || len > 65_535 {
            break;
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).await.is_err() {
            break;
        }
        let Ok(msg) = m2::M2Message::parse(&payload) else {
            break;
        };

        // Handle terminal command payload (MEPTY_DATA) or banner query
        let mut reply = m2::M2Message::new();
        if let Some(req_id) = msg.get_u32(m2::SYS_REQID) {
            reply.add_u32(m2::SYS_REQID, req_id);
        }
        if let Some(cmd_bytes) = msg.get_raw(m2::MEPTY_DATA) {
            let line = String::from_utf8_lossy(cmd_bytes);
            let output = {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                match guard.execute(line.trim(), "admin") {
                    Ok(out) => out.text,
                    Err(err) => format!("error: {err}\n"),
                }
            };
            reply.add_raw(m2::MEPTY_DATA, output.into_bytes());
        } else {
            reply.add_string(m2::SYS_ERRSTR, VERSION_BANNER.into());
        }

        let wire = reply.encode();
        let mut frame = Vec::with_capacity(4 + wire.len());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
        frame.extend_from_slice(&wire);
        stream.write_all(&frame).await?;
    }
    Ok(())
}
