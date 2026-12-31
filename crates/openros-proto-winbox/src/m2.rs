//! Bounded MikroTik M2 TLV message codec matching `openros_winbox_codec.py`.

pub const T_BOOL: u32 = 0x0000_0000;
pub const T_SHORT: u32 = 0x0100_0000;
pub const T_DWORD: u32 = 0x0800_0000;
pub const T_QWORD: u32 = 0x1000_0000;
pub const T_IP6: u32 = 0x1800_0000;
pub const T_STRING: u32 = 0x2000_0000;
pub const T_MESSAGE: u32 = 0x2800_0000;
pub const T_RAW: u32 = 0x3000_0000;

pub const T_BOOL_ARRAY: u32 = 0x8000_0000;
pub const T_DWORD_ARRAY: u32 = 0x8800_0000;
pub const T_QWORD_ARRAY: u32 = 0x9000_0000;
pub const T_IP6_ARRAY: u32 = 0x9800_0000;
pub const T_STRING_ARRAY: u32 = 0xA000_0000;
pub const T_MESSAGE_ARRAY: u32 = 0xA800_0000;
pub const T_RAW_ARRAY: u32 = 0xB000_0000;

// System namespace (0xFF)
pub const SYS_TO: u32 = 0x00FF_0001;
pub const SYS_FROM: u32 = 0x00FF_0002;
pub const SYS_TYPE: u32 = 0x00FF_0003;
pub const SYS_STATUS: u32 = 0x00FF_0004;
pub const SYS_REPLYEXP: u32 = 0x00FF_0005;
pub const SYS_REQID: u32 = 0x00FF_0006;
pub const SYS_CMD: u32 = 0x00FF_0007;
pub const SYS_ERRNO: u32 = 0x00FF_0008;
pub const SYS_ERRSTR: u32 = 0x00FF_0009;
pub const SYS_USER: u32 = 0x00FF_000A;
pub const SYS_POLICY: u32 = 0x00FF_000B;
pub const SYS_BANNER: u32 = 0x00FF_001C;

// Standard object namespace (0xFE)
pub const STD_ID: u32 = 0x00FE_0001;
pub const STD_CAPABILITIES: u32 = 0x00FE_0001;
pub const STD_GET: u32 = 0x00FE_0002;
pub const STD_OBJECTS: u32 = 0x00FE_0002;
pub const STD_CURSOR: u32 = 0x00FE_0003;
pub const STD_SET: u32 = 0x00FE_0003;
pub const STD_LIST: u32 = 0x00FE_0004;
pub const STD_ADD: u32 = 0x00FE_0005;
pub const STD_NEXT: u32 = 0x00FE_0005;
pub const STD_REMOVE: u32 = 0x00FE_0006;
pub const STD_MOVE: u32 = 0x00FE_0007;
pub const STD_DYNAMIC: u32 = 0x00FE_0007;
pub const STD_SETUP: u32 = 0x00FE_0008;
pub const STD_INVALID: u32 = 0x00FE_0008;
pub const STD_COMMENT: u32 = 0x00FE_0009;
pub const STD_DISABLED: u32 = 0x00FE_000A;
pub const STD_FINISHED: u32 = 0x00FE_000B;
pub const STD_FLAGS: u32 = 0x00FE_000C;
pub const STD_DEFAULT: u32 = 0x00FE_000D;
pub const STD_ITEM_GET: u32 = 0x00FE_000D;
pub const STD_ITEM_SET: u32 = 0x00FE_000E;
pub const STD_SETUP_PAGE: u32 = 0x00FE_000E;
pub const STD_START: u32 = 0x00FE_000F;
pub const STD_SETUP_STATE: u32 = 0x00FE_000F;
pub const STD_POLL: u32 = 0x00FE_0010;
pub const STD_NAME: u32 = 0x00FE_0010;
pub const STD_CANCEL: u32 = 0x00FE_0011;
pub const STD_SUBSCRIBE: u32 = 0x00FE_0012;
pub const STD_UNSUBSCRIBE: u32 = 0x00FE_0013;
pub const STD_DEAD: u32 = 0x00FE_0013;
pub const STD_GET_COUNT: u32 = 0x00FE_0015;
pub const STD_COUNT: u32 = 0x00FE_0019;
pub const STD_FRESH: u32 = 0x00FE_001D;

// Standard error codes
pub const ERR_UNSUPPORTED: u32 = 0x00FE_0003;
pub const ERR_NO_ITEM: u32 = 0x00FE_0004;
pub const ERR_FAILED: u32 = 0x00FE_0006;
pub const ERR_DENIED: u32 = 0x00FE_0009;

// Terminal (MEPTY) namespace (0x0A)
pub const MEPTY_LOGIN: u32 = 0x000A_0065;
pub const MEPTY_LOGOUT: u32 = 0x000A_0066;
pub const MEPTY_DATA: u32 = 0x000A_0067;
pub const MEPTY_RESIZE: u32 = 0x000A_0068;

const MAX_FIELDS: usize = 4096;
const MAX_DEPTH: usize = 12;
const MAX_M2_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M2Value {
    Bool(bool),
    U32(u32),
    U64(u64),
    Ip6([u8; 16]),
    Str(String),
    Raw(Vec<u8>),
    Msg(M2Message),
    BoolArray(Vec<bool>),
    U32Array(Vec<u32>),
    U64Array(Vec<u64>),
    Ip6Array(Vec<[u8; 16]>),
    StrArray(Vec<String>),
    RawArray(Vec<Vec<u8>>),
    MsgArray(Vec<M2Message>),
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

    pub fn add_string(&mut self, name: u32, v: impl Into<String>) -> &mut Self {
        self.fields
            .push((name & 0x00FF_FFFF, M2Value::Str(v.into())));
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

    pub fn add_ip6(&mut self, name: u32, v: [u8; 16]) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::Ip6(v)));
        self
    }

    pub fn add_u32_array(&mut self, name: u32, v: Vec<u32>) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::U32Array(v)));
        self
    }

    pub fn add_string_array(&mut self, name: u32, v: Vec<String>) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::StrArray(v)));
        self
    }

    pub fn add_raw_array(&mut self, name: u32, v: Vec<Vec<u8>>) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::RawArray(v)));
        self
    }

    pub fn add_msg_array(&mut self, name: u32, v: Vec<M2Message>) -> &mut Self {
        self.fields.push((name & 0x00FF_FFFF, M2Value::MsgArray(v)));
        self
    }

    pub fn get_bool(&self, name: u32) -> Option<bool> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::Bool(val) if *n == target => Some(*val),
            _ => None,
        })
    }

    pub fn get_u32(&self, name: u32) -> Option<u32> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::U32(val) if *n == target => Some(*val),
            _ => None,
        })
    }

    pub fn get_u64(&self, name: u32) -> Option<u64> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::U64(val) if *n == target => Some(*val),
            M2Value::U32(val) if *n == target => Some(u64::from(*val)),
            _ => None,
        })
    }

    pub fn get_u32_array(&self, name: u32) -> Option<&[u32]> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::U32Array(arr) if *n == target => Some(arr.as_slice()),
            _ => None,
        })
    }

    pub fn get_str_array(&self, name: u32) -> Option<&[String]> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::StrArray(arr) if *n == target => Some(arr.as_slice()),
            _ => None,
        })
    }

    pub fn get_msg_array(&self, name: u32) -> Option<&[M2Message]> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::MsgArray(arr) if *n == target => Some(arr.as_slice()),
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

    pub fn get_msg(&self, name: u32) -> Option<&M2Message> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::Msg(m) if *n == target => Some(m),
            _ => None,
        })
    }

    pub fn get_ip6(&self, name: u32) -> Option<[u8; 16]> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| match v {
            M2Value::Ip6(ip) if *n == target => Some(*ip),
            _ => None,
        })
    }

    /// Return all target object IDs carried in `STD_ID` (either a single `U32` or a `U32Array`).
    pub fn get_target_ids(&self) -> Vec<u32> {
        let mut ids = Vec::new();
        if let Some(arr) = self.get_u32_array(STD_ID) {
            ids.extend_from_slice(arr);
        }
        if let Some(single) = self.get_u32(STD_ID)
            && !ids.contains(&single)
        {
            ids.push(single);
        }
        ids
    }

    pub fn get_text(&self, name: u32) -> Option<String> {
        let target = name & 0x00FF_FFFF;
        self.fields.iter().find_map(|(n, v)| {
            if *n != target {
                return None;
            }
            match v {
                M2Value::Str(s) => Some(s.clone()),
                M2Value::Raw(b) => Some(String::from_utf8_lossy(b).into_owned()),
                _ => None,
            }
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
                M2Value::BoolArray(arr) => {
                    out.extend_from_slice(&(T_BOOL_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for &b in arr {
                        out.push(u8::from(b));
                    }
                }
                M2Value::U32Array(arr) => {
                    out.extend_from_slice(&(T_DWORD_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for &v in arr {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                M2Value::U64Array(arr) => {
                    out.extend_from_slice(&(T_QWORD_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for &v in arr {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                M2Value::Ip6Array(arr) => {
                    out.extend_from_slice(&(T_IP6_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for ip in arr {
                        out.extend_from_slice(ip);
                    }
                }
                M2Value::StrArray(arr) => {
                    out.extend_from_slice(&(T_STRING_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for s in arr {
                        let b = s.as_bytes();
                        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
                        out.extend_from_slice(b);
                    }
                }
                M2Value::RawArray(arr) => {
                    out.extend_from_slice(&(T_RAW_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for b in arr {
                        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
                        out.extend_from_slice(b);
                    }
                }
                M2Value::MsgArray(arr) => {
                    out.extend_from_slice(&(T_MESSAGE_ARRAY | nm).to_le_bytes());
                    out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                    for m in arr {
                        let b = m.encode();
                        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
                        out.extend_from_slice(&b);
                    }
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
                T_BOOL_ARRAY => {
                    let cnt = read_u16(data, &mut i)?;
                    if i + cnt > data.len() {
                        return Err("truncated M2 bool array".into());
                    }
                    let arr = data[i..i + cnt].iter().map(|&b| b == 1).collect();
                    i += cnt;
                    msg.fields.push((name, M2Value::BoolArray(arr)));
                }
                T_DWORD_ARRAY => {
                    let cnt = read_u16(data, &mut i)?;
                    if i + cnt * 4 > data.len() {
                        return Err("truncated M2 dword array".into());
                    }
                    let mut arr = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        arr.push(u32::from_le_bytes(data[i..i + 4].try_into().unwrap()));
                        i += 4;
                    }
                    msg.fields.push((name, M2Value::U32Array(arr)));
                }
                T_QWORD_ARRAY => {
                    let cnt = read_u16(data, &mut i)?;
                    if i + cnt * 8 > data.len() {
                        return Err("truncated M2 qword array".into());
                    }
                    let mut arr = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        arr.push(u64::from_le_bytes(data[i..i + 8].try_into().unwrap()));
                        i += 8;
                    }
                    msg.fields.push((name, M2Value::U64Array(arr)));
                }
                T_IP6_ARRAY => {
                    let cnt = read_u16(data, &mut i)?;
                    if i + cnt * 16 > data.len() {
                        return Err("truncated M2 ip6 array".into());
                    }
                    let mut arr = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(&data[i..i + 16]);
                        arr.push(ip);
                        i += 16;
                    }
                    msg.fields.push((name, M2Value::Ip6Array(arr)));
                }
                T_STRING_ARRAY | T_RAW_ARRAY | T_MESSAGE_ARRAY => {
                    let cnt = read_u16(data, &mut i)?;
                    let mut strs = Vec::new();
                    let mut raws = Vec::new();
                    let mut msgs = Vec::new();
                    for _ in 0..cnt {
                        let len = read_u16(data, &mut i)?;
                        if i + len > data.len() {
                            return Err("truncated M2 array item".into());
                        }
                        let slice = &data[i..i + len];
                        i += len;
                        match typ {
                            T_STRING_ARRAY => {
                                strs.push(String::from_utf8_lossy(slice).into_owned());
                            }
                            T_RAW_ARRAY => raws.push(slice.to_vec()),
                            _ => msgs.push(Self::parse_depth(slice, depth + 1)?),
                        }
                    }
                    let val = match typ {
                        T_STRING_ARRAY => M2Value::StrArray(strs),
                        T_RAW_ARRAY => M2Value::RawArray(raws),
                        _ => M2Value::MsgArray(msgs),
                    };
                    msg.fields.push((name, val));
                }
                _ => return Err(format!("unsupported M2 type 0x{typ:08x}")),
            }
        }
        Ok(msg)
    }
}

fn read_u16(data: &[u8], i: &mut usize) -> Result<usize, String> {
    if *i + 2 > data.len() {
        return Err("truncated M2 array count".into());
    }
    let val = u16::from_le_bytes([data[*i], data[*i + 1]]) as usize;
    *i += 2;
    Ok(val)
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
    fn m2_codec_roundtrips_nested_messages_arrays_and_primitives() {
        let mut inner = M2Message::new();
        inner.add_string(SYS_USER, "admin");

        let mut msg = M2Message::new();
        msg.add_bool(0x0001, true)
            .add_u32(SYS_REQID, 42)
            .add_u32(SYS_CMD, 0x00FE_0001)
            .add_u32_array(SYS_TO, vec![13, 4])
            .add_string_array(SYS_BANNER, vec!["msg-proxy-7.3".into()])
            .add_u64(0x0002, 0x1122_3344_5566_7788)
            .add_raw(MEPTY_DATA, b"/system identity print\n".to_vec())
            .add_msg(0x0003, inner.clone())
            .add_msg_array(STD_OBJECTS, vec![inner]);

        let encoded = msg.encode();
        assert_eq!(&encoded[0..2], b"M2");
        let decoded = M2Message::parse(&encoded).unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(decoded.get_u32_array(SYS_TO), Some(&[13u32, 4u32][..]));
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
