//! Bounded MikroTik M2 TLV message codec matching `openros_winbox_codec.py`.

pub const T_BOOL: u32 = 0x0000_0000;
pub const T_SHORT: u32 = 0x0100_0000;
pub const T_DWORD: u32 = 0x0800_0000;
pub const T_QWORD: u32 = 0x1000_0000;
pub const T_IP6: u32 = 0x1800_0000;
pub const T_STRING: u32 = 0x2000_0000;
pub const T_MESSAGE: u32 = 0x2800_0000;
pub const T_RAW: u32 = 0x3000_0000;

pub const SYS_TO: u32 = 0x00FF_0001;
pub const SYS_FROM: u32 = 0x00FF_0002;
pub const SYS_REQID: u32 = 0x00FF_0006;
pub const SYS_CMD: u32 = 0x00FF_0007;
pub const SYS_ERRNO: u32 = 0x00FF_0008;
pub const SYS_ERRSTR: u32 = 0x00FF_0009;
pub const SYS_USER: u32 = 0x00FF_000A;
pub const MEPTY_DATA: u32 = 0x000A_0001;

const MAX_FIELDS: usize = 4096;
const MAX_DEPTH: usize = 12;
const MAX_M2_BYTES: usize = 65_535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M2Value {
    Bool(bool),
    U32(u32),
    U64(u64),
    Ip6([u8; 16]),
    Str(String),
    Raw(Vec<u8>),
    Msg(M2Message),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct M2Message {
    pub fields: Vec<(u32, M2Value)>,
}

impl M2Message {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_bool(&mut self, name: u32, v: bool) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::Bool(v)));
        self
    }

    pub fn add_u32(&mut self, name: u32, v: u32) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::U32(v)));
        self
    }

    pub fn add_u64(&mut self, name: u32, v: u64) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::U64(v)));
        self
    }

    pub fn add_string(&mut self, name: u32, v: String) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::Str(v)));
        self
    }

    pub fn add_raw(&mut self, name: u32, v: Vec<u8>) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::Raw(v)));
        self
    }

    pub fn add_msg(&mut self, name: u32, v: M2Message) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::Msg(v)));
        self
    }

    pub fn get_u32(&self, name: u32) -> Option<u32> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::U32(val) if *n == target => Some(*val),
            _ => None,
        })
    }

    pub fn get_str(&self, name: u32) -> Option<&str> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::Str(s) if *n == target => Some(s.as_str()),
            _ => None,
        })
    }

    pub fn get_raw(&self, name: u32) -> Option<&[u8]> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::Raw(b) if *n == target => Some(b.as_slice()),
            _ => None,
        })
    }

    /// Encode this message into WinBox M2 wire bytes (`b"M2" + TLVs`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"M2");
        for (name, val) in &self.fields {
            let nm = *name & 0x00FF_FFFF;
            match val {
                M2Value::Bool(b) => {
                    let tn = T_BOOL | if *b { T_SHORT } else { 0 } | nm;
                    out.extend_from_slice(&tn.to_le_bytes());
                }
                M2Value::U32(n) => {
                    if *n <= 0xFF {
                        let tn = T_DWORD | T_SHORT | nm;
                        out.extend_from_slice(&tn.to_le_bytes());
                        out.push(*n as u8);
                    } else {
                        let tn = T_DWORD | nm;
                        out.extend_from_slice(&tn.to_le_bytes());
                        out.extend_from_slice(&n.to_le_bytes());
                    }
                }
                M2Value::U64(n) => {
                    let tn = T_QWORD | nm;
                    out.extend_from_slice(&tn.to_le_bytes());
                    out.extend_from_slice(&n.to_le_bytes());
                }
                M2Value::Ip6(bytes) => {
                    let tn = T_IP6 | nm;
                    out.extend_from_slice(&tn.to_le_bytes());
                    out.extend_from_slice(bytes);
                }
                M2Value::Str(s) => encode_len_prefixed(&mut out, T_STRING, nm, s.as_bytes()),
                M2Value::Raw(b) => encode_len_prefixed(&mut out, T_RAW, nm, b),
                M2Value::Msg(m) => {
                    let nested = m.encode();
                    encode_len_prefixed(&mut out, T_MESSAGE, nm, &nested);
                }
            }
        }
        out
    }

    /// Parse a bounded WinBox M2 wire message.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        Self::parse_depth(data, 0)
    }

    fn parse_depth(data: &[u8], depth: usize) -> Result<Self, String> {
        if depth > MAX_DEPTH || data.len() > MAX_M2_BYTES {
            return Err("M2 nesting or size limit exceeded".into());
        }
        if data.is_empty() && depth > 0 {
            return Ok(Self::new());
        }
        if data.len() < 2 || &data[0..2] != b"M2" {
            return Err("bad M2 magic".into());
        }
        let mut msg = Self::new();
        let mut i = 2usize;

        while i < data.len() {
            if msg.fields.len() >= MAX_FIELDS {
                return Err("too many M2 fields".into());
            }
            if i + 4 > data.len() {
                return Err("truncated M2 field header".into());
            }
            let tn = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            i += 4;
            let typ = tn & 0xF800_0000;
            let name = tn & 0x00FF_FFFF;
            let short = (tn & T_SHORT) != 0;

            match typ {
                T_BOOL => msg.fields.push((name, M2Value::Bool(short))),
                T_DWORD => {
                    let v = if short {
                        if i + 1 > data.len() {
                            return Err("truncated M2 short dword".into());
                        }
                        let b = data[i];
                        i += 1;
                        u32::from(b)
                    } else {
                        if i + 4 > data.len() {
                            return Err("truncated M2 dword".into());
                        }
                        let val = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                        i += 4;
                        val
                    };
                    msg.fields.push((name, M2Value::U32(v)));
                }
                T_QWORD => {
                    if i + 8 > data.len() {
                        return Err("truncated M2 qword".into());
                    }
                    let val = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
                    i += 8;
                    msg.fields.push((name, M2Value::U64(val)));
                }
                T_IP6 => {
                    if i + 16 > data.len() {
                        return Err("truncated M2 ip6".into());
                    }
                    let mut ip = [0u8; 16];
                    ip.copy_from_slice(&data[i..i + 16]);
                    i += 16;
                    msg.fields.push((name, M2Value::Ip6(ip)));
                }
                T_STRING | T_RAW | T_MESSAGE => {
                    let len = if short {
                        if i + 1 > data.len() {
                            return Err("truncated M2 short length".into());
                        }
                        let l = data[i] as usize;
                        i += 1;
                        l
                    } else {
                        if i + 2 > data.len() {
                            return Err("truncated M2 length".into());
                        }
                        let l = u16::from_le_bytes([data[i], data[i + 1]]) as usize;
                        i += 2;
                        l
                    };
                    if i + len > data.len() {
                        return Err("truncated M2 payload".into());
                    }
                    let slice = &data[i..i + len];
                    i += len;
                    let val = match typ {
                        T_STRING => M2Value::Str(String::from_utf8_lossy(slice).into_owned()),
                        T_RAW => M2Value::Raw(slice.to_vec()),
                        _ => M2Value::Msg(Self::parse_depth(slice, depth + 1)?),
                    };
                    msg.fields.push((name, val));
                }
                _ => return Err(format!("unsupported M2 type 0x{typ:08x}")),
            }
        }
        Ok(msg)
    }
}

fn encode_len_prefixed(out: &mut Vec<u8>, typ: u32, name: u32, bytes: &[u8]) {
    if bytes.len() <= 0xFF {
        let tn = typ | T_SHORT | name;
        out.extend_from_slice(&tn.to_le_bytes());
        out.push(bytes.len() as u8);
    } else {
        let tn = typ | name;
        out.extend_from_slice(&tn.to_le_bytes());
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m2_codec_roundtrips_nested_messages_and_primitives() {
        let mut inner = M2Message::new();
        inner.add_string(SYS_USER, "admin".into());

        let mut msg = M2Message::new();
        msg.add_bool(0x0001, true)
            .add_u32(SYS_REQID, 42)
            .add_u32(SYS_CMD, 0x00FE_0001)
            .add_u64(0x0002, 0x1122_3344_5566_7788)
            .add_raw(MEPTY_DATA, b"/system identity print\n".to_vec())
            .add_msg(0x0003, inner);

        let encoded = msg.encode();
        assert_eq!(&encoded[0..2], b"M2");
        let decoded = M2Message::parse(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn m2_parser_never_panics_on_fuzz_inputs() {
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        for len in 0..256 {
            let mut buf = vec![0u8; len];
            if len >= 2 {
                buf[0] = b'M';
                buf[1] = b'2';
            }
            for b in buf.iter_mut().skip(2) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = (seed & 0xFF) as u8;
            }
            let _ = M2Message::parse(&buf);
        }
    }
}
