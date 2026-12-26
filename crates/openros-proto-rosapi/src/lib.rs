//! RouterOS Binary Sentence API (TCP 8728) codec and server.
//!
//! Implements RouterOS variable-length word encoding, sentence framing,
//! modern `/login` authentication, and command dispatch to [`openros_engine::Engine`].

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_sys::SystemBackend;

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

/// Decode a RouterOS API word length from a reader. Returns `Ok(None)` on clean EOF.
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

/// Read a full RouterOS API sentence. Returns `Ok(None)` on EOF.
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

/// Run a synchronous multi-threaded RouterOS Binary API server.
pub fn serve<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    admin_password: String,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!("openros-rosapi listening on {addr}");
    for stream in listener.incoming() {
        let stream = stream?;
        let engine = Arc::clone(&engine);
        let password = admin_password.clone();
        std::thread::spawn(move || {
            let _ = handle_client(stream, engine, &password);
        });
    }
    Ok(())
}

fn handle_client<B: SystemBackend>(
    stream: TcpStream,
    engine: Arc<Mutex<Engine<B>>>,
    admin_password: &str,
) -> io::Result<()> {
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    handle_session(&mut reader, &mut writer, engine, admin_password)
}

/// Process RouterOS Binary API sentences over any reader/writer pair.
pub fn handle_session<R: Read, W: Write, B: SystemBackend>(
    reader: &mut R,
    writer: &mut W,
    engine: Arc<Mutex<Engine<B>>>,
    admin_password: &str,
) -> io::Result<()> {
    let mut logged_in = false;
    let mut actor = String::from("anonymous");

    while let Some(words) = read_sentence(reader)? {
        if words.is_empty() {
            continue;
        }
        let cmd = &words[0];
        let tag = words.iter().find(|w| w.starts_with(".tag=")).cloned();

        if cmd == "/login" {
            let name = words
                .iter()
                .find_map(|w| w.strip_prefix("=name="))
                .unwrap_or("");
            let pass = words
                .iter()
                .find_map(|w| w.strip_prefix("=password="))
                .unwrap_or("");
            if name == "admin" && pass == admin_password {
                logged_in = true;
                actor = name.to_string();
                write_reply(writer, "!done", &[], tag.as_deref())?;
            } else {
                write_reply(
                    writer,
                    "!trap",
                    &["=message=invalid user name or password"],
                    tag.as_deref(),
                )?;
                write_reply(writer, "!done", &[], tag.as_deref())?;
            }
            continue;
        }

        if !logged_in {
            write_reply(writer, "!trap", &["=message=not logged in"], tag.as_deref())?;
            write_reply(writer, "!done", &[], tag.as_deref())?;
            continue;
        }

        // Convert RouterOS API sentence (`/ip/address/print`, `=address=...`) into engine command line
        let mut cli_parts = vec![cmd.clone()];
        for w in &words[1..] {
            if let Some(attr) = w.strip_prefix('=') {
                if let Some((k, v)) = attr.split_once('=') {
                    cli_parts.push(format!("{k}={}", quote_cli_value(v)));
                } else {
                    cli_parts.push(quote_cli_value(attr));
                }
            }
        }
        let line = cli_parts.join(" ");

        let result = {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            guard.execute(&line, &actor)
        };

        match result {
            Ok(out) => {
                if out.rows.len() == 1
                    && out.rows[0].len() == 1
                    && let Some(ret) = out.rows[0].get("ret")
                {
                    let ret_attr = format!("=ret={ret}");
                    write_reply(writer, "!done", &[&ret_attr], tag.as_deref())?;
                } else {
                    for row in &out.rows {
                        let attrs: Vec<String> =
                            row.iter().map(|(k, v)| format!("={k}={v}")).collect();
                        let refs: Vec<&str> = attrs.iter().map(String::as_str).collect();
                        write_reply(writer, "!re", &refs, tag.as_deref())?;
                    }
                    write_reply(writer, "!done", &[], tag.as_deref())?;
                }
            }
            Err(err) => {
                let msg = format!("=message={err}");
                write_reply(writer, "!trap", &[&msg], tag.as_deref())?;
                write_reply(writer, "!done", &[], tag.as_deref())?;
            }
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

fn write_reply<W: Write>(
    writer: &mut W,
    kind: &str,
    attrs: &[&str],
    tag: Option<&str>,
) -> io::Result<()> {
    let mut words = Vec::with_capacity(attrs.len() + 2);
    words.push(kind);
    words.extend_from_slice(attrs);
    if let Some(t) = tag {
        words.push(t);
    }
    let bytes = encode_sentence(&words);
    writer.write_all(&bytes)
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
    fn session_auth_add_print_and_tags() {
        use openros_sys::MockBackend;

        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let mut input = Vec::new();
        // 1. Unauthenticated request should trap
        input.extend(encode_sentence(&["/system/identity/print", ".tag=1"]));
        // 2. Wrong password should trap
        input.extend(encode_sentence(&[
            "/login",
            "=name=admin",
            "=password=wrong",
            ".tag=2",
        ]));
        // 3. Valid login
        input.extend(encode_sentence(&[
            "/login",
            "=name=admin",
            "=password=secret",
            ".tag=3",
        ]));
        // 4. Add IP address with spaces in comment
        input.extend(encode_sentence(&[
            "/ip/address/add",
            "=address=192.168.88.1/24",
            "=interface=ether1",
            "=comment=LAN gateway",
            ".tag=4",
        ]));
        // 5. Print IP addresses
        input.extend(encode_sentence(&["/ip/address/print", ".tag=5"]));

        let mut reader = Cursor::new(input);
        let mut output = Vec::new();
        handle_session(&mut reader, &mut output, engine, "secret").unwrap();

        let mut out_cursor = Cursor::new(output);
        let mut replies = Vec::new();
        while let Some(s) = read_sentence(&mut out_cursor).unwrap() {
            replies.push(s);
        }

        // Tag 1: !trap + !done
        assert_eq!(
            replies[0],
            vec!["!trap", "=message=not logged in", ".tag=1"]
        );
        assert_eq!(replies[1], vec!["!done", ".tag=1"]);
        // Tag 2: !trap + !done
        assert_eq!(
            replies[2],
            vec!["!trap", "=message=invalid user name or password", ".tag=2"]
        );
        assert_eq!(replies[3], vec!["!done", ".tag=2"]);
        // Tag 3: !done
        assert_eq!(replies[4], vec!["!done", ".tag=3"]);
        // Tag 4: !done with =ret=*1
        assert_eq!(replies[5], vec!["!done", "=ret=*1", ".tag=4"]);
        // Tag 5: !re with LAN gateway + !done
        assert_eq!(replies[6][0], "!re");
        assert!(replies[6].contains(&"=comment=LAN gateway".to_string()));
        assert!(replies[6].contains(&".tag=5".to_string()));
        assert_eq!(replies[7], vec!["!done", ".tag=5"]);
    }
}
