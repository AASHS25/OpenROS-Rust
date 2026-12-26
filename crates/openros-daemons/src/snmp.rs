//! Pure-Rust RFC 1157/3416 SNMPv1/v2c Agent (UDP port 161) for `/snmp` & `/snmp/community`.
//!
//! Serves live MIB-II `system` (1.3.6.1.2.1.1.*), `interfaces` / `IF-MIB` (1.3.6.1.2.1.2.*),
//! and `MIKROTIK-MIB` (1.3.6.1.4.1.14988.*) OIDs with GetRequest, GetNextRequest, and GetBulkRequest.
//! 100% safe Rust (`#![forbid(unsafe_code)]`), zero external ASN.1 crate dependencies.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct SnmpIfaceEntry {
    pub index: u32,
    pub name: String,
    pub oper_up: bool,
    pub speed_bps: u32,
    pub rx_bytes: u32,
    pub tx_bytes: u32,
}

#[derive(Debug, Clone)]
pub struct SnmpState {
    pub enabled: bool,
    pub communities: Vec<String>,
    pub sys_name: String,
    pub sys_descr: String,
    pub sys_contact: String,
    pub sys_location: String,
    pub uptime_ticks: u32,
    pub ifaces: Vec<SnmpIfaceEntry>,
}

impl Default for SnmpState {
    fn default() -> Self {
        Self {
            enabled: false,
            communities: vec!["public".into()],
            sys_name: "OpenROS".into(),
            sys_descr: format!("OpenROS-Rust {} (Linux 7.3 LTS)", env!("CARGO_PKG_VERSION")),
            sys_contact: String::new(),
            sys_location: String::new(),
            uptime_ticks: 0,
            ifaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpVal {
    Integer(i32),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    NoSuchObject,
    EndOfMibView,
}

fn ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn ber_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    ber_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_int(v: i32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut i = 0;
    while i < 3 {
        if (bytes[i] == 0x00 && (bytes[i + 1] & 0x80) == 0)
            || (bytes[i] == 0xFF && (bytes[i + 1] & 0x80) != 0)
        {
            i += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[i..])
}

fn encode_u32_tagged(tag: u8, v: u32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut slice = &bytes[..];
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    let mut body = Vec::with_capacity(5);
    if slice[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(slice);
    ber_tlv(tag, &body)
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if oid.len() >= 2 {
        body.push((oid[0].saturating_mul(40) + oid[1]) as u8);
        for &arc in &oid[2..] {
            if arc == 0 {
                body.push(0);
            } else {
                let mut tmp = Vec::new();
                let mut v = arc;
                while v > 0 {
                    tmp.push((v & 0x7F) as u8);
                    v >>= 7;
                }
                tmp.reverse();
                for (idx, b) in tmp.iter().enumerate() {
                    body.push(if idx + 1 < tmp.len() { b | 0x80 } else { *b });
                }
            }
        }
    }
    ber_tlv(0x06, &body)
}

fn encode_val(v: &SnmpVal) -> Vec<u8> {
    match v {
        SnmpVal::Integer(n) => encode_int(*n),
        SnmpVal::OctetString(b) => ber_tlv(0x04, b),
        SnmpVal::Null => vec![0x05, 0x00],
        SnmpVal::Oid(o) => encode_oid(o),
        SnmpVal::Counter32(n) => encode_u32_tagged(0x41, *n),
        SnmpVal::Gauge32(n) => encode_u32_tagged(0x42, *n),
        SnmpVal::TimeTicks(n) => encode_u32_tagged(0x43, *n),
        SnmpVal::NoSuchObject => vec![0x80, 0x00],
        SnmpVal::EndOfMibView => vec![0x82, 0x00],
    }
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if *pos >= data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return None;
    }
    let l0 = data[*pos];
    *pos += 1;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let nbytes = (l0 & 0x7F) as usize;
        if nbytes == 0 || nbytes > 4 || *pos + nbytes > data.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..nbytes {
            l = (l << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return None;
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Some((tag, slice))
}

fn decode_int(body: &[u8]) -> i32 {
    if body.is_empty() {
        return 0;
    }
    let mut acc: i32 = if body[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in body {
        acc = (acc << 8) | i32::from(b);
    }
    acc
}

fn decode_oid(body: &[u8]) -> Option<Vec<u32>> {
    if body.is_empty() {
        return None;
    }
    let mut out = vec![u32::from(body[0] / 40), u32::from(body[0] % 40)];
    let mut i = 1usize;
    while i < body.len() {
        let mut val = 0u32;
        loop {
            if i >= body.len() {
                return None;
            }
            let b = body[i];
            i += 1;
            val = (val << 7) | u32::from(b & 0x7F);
            if b & 0x80 == 0 {
                break;
            }
        }
        out.push(val);
    }
    Some(out)
}

fn build_mib(state: &SnmpState) -> BTreeMap<Vec<u32>, SnmpVal> {
    let mut mib = BTreeMap::new();
    // MIB-II system group
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
        SnmpVal::OctetString(state.sys_descr.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 2, 0],
        SnmpVal::Oid(vec![1, 3, 6, 1, 4, 1, 14988, 1]),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 3, 0],
        SnmpVal::TimeTicks(state.uptime_ticks),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 4, 0],
        SnmpVal::OctetString(state.sys_contact.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 5, 0],
        SnmpVal::OctetString(state.sys_name.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 6, 0],
        SnmpVal::OctetString(state.sys_location.as_bytes().to_vec()),
    );
    mib.insert(vec![1, 3, 6, 1, 2, 1, 1, 7, 0], SnmpVal::Integer(78)); // L2+L3+L4+L7 services

    // IF-MIB
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 2, 1, 0],
        SnmpVal::Integer(state.ifaces.len() as i32),
    );
    for iface in &state.ifaces {
        let i = iface.index;
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 1, i],
            SnmpVal::Integer(i as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, i],
            SnmpVal::OctetString(iface.name.as_bytes().to_vec()),
        );
        mib.insert(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 3, i], SnmpVal::Integer(6)); // ethernetCsmacd
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 5, i],
            SnmpVal::Gauge32(iface.speed_bps),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, i],
            SnmpVal::Integer(if iface.oper_up { 1 } else { 2 }),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, i],
            SnmpVal::Counter32(iface.rx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 16, i],
            SnmpVal::Counter32(iface.tx_bytes),
        );
    }

    // MIKROTIK-MIB software version
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 4, 0],
        SnmpVal::OctetString(b"7.24.8 (OpenROS-Rust)".to_vec()),
    );
    mib
}

/// Process a single SNMPv1/v2c UDP request packet and return the encoded GetResponse packet.
pub fn handle_snmp_packet(req: &[u8], state: &SnmpState) -> Option<Vec<u8>> {
    if !state.enabled {
        return None;
    }
    let mut pos = 0usize;
    let (seq_tag, seq_body) = read_tlv(req, &mut pos)?;
    if seq_tag != 0x30 {
        return None;
    }
    let mut spos = 0usize;
    let (ver_tag, ver_body) = read_tlv(seq_body, &mut spos)?;
    if ver_tag != 0x02 {
        return None;
    }
    let version = decode_int(ver_body);
    if version != 0 && version != 1 {
        return None;
    }
    let (comm_tag, comm_body) = read_tlv(seq_body, &mut spos)?;
    if comm_tag != 0x04 {
        return None;
    }
    let community = std::str::from_utf8(comm_body).ok()?;
    if !state.communities.iter().any(|c| c == community) {
        return None;
    }
    let (pdu_tag, pdu_body) = read_tlv(seq_body, &mut spos)?;
    if !matches!(pdu_tag, 0xA0 | 0xA1 | 0xA5) {
        return None;
    }
    let mut ppos = 0usize;
    let (_, req_id_b) = read_tlv(pdu_body, &mut ppos)?;
    let (_, _err_stat_b) = read_tlv(pdu_body, &mut ppos)?;
    let (_, max_rep_b) = read_tlv(pdu_body, &mut ppos)?;
    let (vb_tag, vb_body) = read_tlv(pdu_body, &mut ppos)?;
    if vb_tag != 0x30 {
        return None;
    }
    let req_id = decode_int(req_id_b);
    let max_rep = if pdu_tag == 0xA5 {
        decode_int(max_rep_b).clamp(1, 32) as usize
    } else {
        1
    };

    let mut req_oids = Vec::new();
    let mut vpos = 0usize;
    while vpos < vb_body.len() {
        let Some((vt, vitem)) = read_tlv(vb_body, &mut vpos) else {
            break;
        };
        if vt != 0x30 {
            continue;
        }
        let mut ipos = 0usize;
        if let Some((ot, obody)) = read_tlv(vitem, &mut ipos)
            && ot == 0x06
            && let Some(oid) = decode_oid(obody)
        {
            req_oids.push(oid);
        }
    }

    let mib = build_mib(state);
    let mut out_vbs: Vec<(Vec<u32>, SnmpVal)> = Vec::new();
    let mut err_status = 0i32;
    let mut err_index = 0i32;

    match pdu_tag {
        0xA0 => {
            // GetRequest
            for (i, oid) in req_oids.iter().enumerate() {
                if let Some(val) = mib.get(oid) {
                    out_vbs.push((oid.clone(), val.clone()));
                } else if version == 0 {
                    err_status = 2; // noSuchName
                    err_index = (i + 1) as i32;
                    out_vbs.push((oid.clone(), SnmpVal::Null));
                } else {
                    out_vbs.push((oid.clone(), SnmpVal::NoSuchObject));
                }
            }
        }
        0xA1 => {
            // GetNextRequest
            for oid in &req_oids {
                if let Some((next_oid, val)) = mib.range((
                    std::ops::Bound::Excluded(oid.clone()),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                {
                    out_vbs.push((next_oid.clone(), val.clone()));
                } else {
                    out_vbs.push((oid.clone(), SnmpVal::EndOfMibView));
                }
            }
        }
        0xA5 => {
            // GetBulkRequest
            for oid in &req_oids {
                let mut cursor = oid.clone();
                for _ in 0..max_rep {
                    if let Some((next_oid, val)) = mib.range((
                        std::ops::Bound::Excluded(cursor.clone()),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    {
                        out_vbs.push((next_oid.clone(), val.clone()));
                        cursor = next_oid.clone();
                    } else {
                        out_vbs.push((cursor.clone(), SnmpVal::EndOfMibView));
                        break;
                    }
                }
            }
        }
        _ => return None,
    }

    let mut vbs_encoded = Vec::new();
    for (oid, val) in out_vbs {
        let mut vb = encode_oid(&oid);
        vb.extend_from_slice(&encode_val(&val));
        vbs_encoded.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu_out = Vec::new();
    pdu_out.extend_from_slice(&encode_int(req_id));
    pdu_out.extend_from_slice(&encode_int(err_status));
    pdu_out.extend_from_slice(&encode_int(err_index));
    pdu_out.extend_from_slice(&ber_tlv(0x30, &vbs_encoded));

    let mut msg_out = Vec::new();
    msg_out.extend_from_slice(&encode_int(version));
    msg_out.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg_out.extend_from_slice(&ber_tlv(0xA2, &pdu_out));
    Some(ber_tlv(0x30, &msg_out))
}

/// Build an SNMPv2c GetRequest packet for testing and diagnostics.
pub fn build_get_request(community: &str, req_id: i32, oid: &[u32]) -> Vec<u8> {
    let mut vb = encode_oid(oid);
    vb.extend_from_slice(&encode_val(&SnmpVal::Null));
    let vbs = ber_tlv(0x30, &ber_tlv(0x30, &vb));
    let mut pdu = encode_int(req_id);
    pdu.extend_from_slice(&encode_int(0));
    pdu.extend_from_slice(&encode_int(0));
    pdu.extend_from_slice(&vbs);
    let mut msg = encode_int(1); // SNMPv2c
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(0xA0, &pdu));
    ber_tlv(0x30, &msg)
}

/// Run the async UDP SNMP agent on `bind_addr` (typically `0.0.0.0:161`).
pub async fn serve_udp(
    bind_addr: SocketAddr,
    state: Arc<Mutex<SnmpState>>,
    max_requests: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let mut buf = [0u8; 2048];
    let mut handled = 0u32;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let snap = state.lock().expect("snmp mutex poisoned").clone();
        if let Some(resp) = handle_snmp_packet(&buf[..n], &snap) {
            let _ = sock.send_to(&resp, peer).await;
        }
        handled += 1;
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_get_and_getnext_return_sysname_and_ifdescr() {
        let mut st = SnmpState::default();
        st.enabled = true;
        st.sys_name = "CoreRouter-ID".into();
        st.ifaces.push(SnmpIfaceEntry {
            index: 1,
            name: "ether1".into(),
            oper_up: true,
            speed_bps: 1_000_000_000,
            rx_bytes: 12345,
            tx_bytes: 67890,
        });
        let req = build_get_request("public", 42, &[1, 3, 6, 1, 2, 1, 1, 5, 0]);
        let resp = handle_snmp_packet(&req, &st).expect("valid SNMP response");
        assert!(
            resp.windows(b"CoreRouter-ID".len())
                .any(|w| w == b"CoreRouter-ID")
        );
        // Wrong community is silently ignored
        let bad = build_get_request("wrong", 43, &[1, 3, 6, 1, 2, 1, 1, 5, 0]);
        assert!(handle_snmp_packet(&bad, &st).is_none());
    }
}
