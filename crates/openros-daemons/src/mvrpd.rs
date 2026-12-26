//! IEEE 802.1ak Multiple VLAN Registration Protocol (MVRP) PDU codec and VLAN registrar.
//!
//! Matches IEEE 802.1Q clauses 10 & 11.2 and OpenROS `openros_mrp.py`:
//! - Multicast MAC `01:80:C2:00:00:21`, EtherType `0x88F5`.
//! - 3-packed-events-per-byte encoding: `(e0 * 6 + e1) * 6 + e2` (values 0..215).
//! - Dynamic VLAN registration table (`IN` / `MT`) honoring static & forbidden VLAN lists.

use std::collections::{BTreeMap, BTreeSet};

pub const MVRP_GROUP_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x21];
pub const MVRP_ETHERTYPE: u16 = 0x88F5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MrpEvent {
    New = 0,
    JoinIn = 1,
    In = 2,
    JoinEmpty = 3,
    Empty = 4,
    Leave = 5,
}

impl MrpEvent {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::New),
            1 => Some(Self::JoinIn),
            2 => Some(Self::In),
            3 => Some(Self::JoinEmpty),
            4 => Some(Self::Empty),
            5 => Some(Self::Leave),
            _ => None,
        }
    }
}

/// Pack `{vlan_id: MrpEvent}` into IEEE 802.1ak MVRP PDU bytes (excluding Ethernet header).
pub fn pack_mvrp_pdu(events: &BTreeMap<u16, MrpEvent>, leave_all: bool) -> Vec<u8> {
    let mut runs: Vec<(u16, Vec<u8>)> = Vec::new();
    for (&vid, &ev) in events {
        if !(1..=4094).contains(&vid) {
            continue;
        }
        if let Some(last) = runs.last_mut()
            && last.0 as usize + last.1.len() == vid as usize
        {
            last.1.push(ev as u8);
        } else {
            runs.push((vid, vec![ev as u8]));
        }
    }

    if runs.is_empty() && !leave_all {
        return Vec::new();
    }
    if runs.is_empty() && leave_all {
        runs.push((0, Vec::new()));
    }

    let mut out = vec![0x00, 0x01, 0x02]; // ProtocolVersion=0, AttributeType=1 (VID), AttributeLength=2
    let mut emitted_leave_all = false;
    for (first_vid, evs) in runs {
        let la_bit: u16 = if leave_all && !emitted_leave_all {
            emitted_leave_all = true;
            1 << 13
        } else {
            0
        };
        let header = (evs.len() as u16) | la_bit;
        out.extend_from_slice(&header.to_be_bytes());
        out.extend_from_slice(&first_vid.to_be_bytes());

        let mut i = 0;
        while i < evs.len() {
            let e0 = evs[i];
            let e1 = evs.get(i + 1).copied().unwrap_or(0);
            let e2 = evs.get(i + 2).copied().unwrap_or(0);
            out.push((e0 * 6 + e1) * 6 + e2);
            i += 3;
        }
    }
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // EndMark (vector list + message list)
    out
}

/// Unpack an MVRP PDU returning `(leave_all, Vec<(vlan_id, MrpEvent)>)`.
pub fn unpack_mvrp_pdu(data: &[u8]) -> (bool, Vec<(u16, MrpEvent)>) {
    let mut leave_all = false;
    let mut found = Vec::new();
    if data.is_empty() {
        return (false, found);
    }
    let mut pos = 1usize; // skip ProtocolVersion
    while pos + 2 <= data.len() && data[pos] != 0 {
        let attr_type = data[pos];
        let attr_len = data[pos + 1] as usize;
        pos += 2;
        while pos + 2 <= data.len() {
            let head = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            if head == 0 {
                break;
            }
            let count = (head & 0x1FFF) as usize;
            let la = (head >> 13) != 0;
            let packed_bytes = count.div_ceil(3);
            let end = pos + attr_len + packed_bytes;
            if (head >> 13) > 1 || end > data.len() {
                return (leave_all, found);
            }
            if attr_type == 1 && attr_len == 2 {
                leave_all |= la;
                let first_vid = u16::from_be_bytes([data[pos], data[pos + 1]]);
                for n in 0..count.min(4095) {
                    let byte = data[pos + attr_len + n / 3];
                    if byte >= 216 {
                        return (leave_all, found);
                    }
                    let div = match n % 3 {
                        0 => 36,
                        1 => 6,
                        _ => 1,
                    };
                    if let Some(ev) = MrpEvent::from_u8((byte / div) % 6) {
                        let vid = first_vid.saturating_add(n as u16);
                        if (1..=4094).contains(&vid) {
                            found.push((vid, ev));
                        }
                    }
                }
            }
            pos = end;
        }
    }
    (leave_all, found)
}

/// Per-port MVRP registrar tracking statically configured, forbidden, and dynamically learned VLANs.
#[derive(Debug, Clone, Default)]
pub struct MvrpPort {
    pub static_vlans: BTreeSet<u16>,
    pub forbidden_vlans: BTreeSet<u16>,
    pub dynamic_vlans: BTreeSet<u16>,
}

impl MvrpPort {
    /// Apply received MVRP events and return `true` if the effective VLAN membership changed.
    pub fn apply_pdu(&mut self, data: &[u8]) -> bool {
        let before = self.effective_vlans();
        let (leave_all, events) = unpack_mvrp_pdu(data);
        if leave_all {
            self.dynamic_vlans.clear();
        }
        for (vid, ev) in events {
            if self.forbidden_vlans.contains(&vid) {
                continue;
            }
            match ev {
                MrpEvent::New | MrpEvent::JoinIn | MrpEvent::JoinEmpty => {
                    self.dynamic_vlans.insert(vid);
                }
                MrpEvent::Leave => {
                    self.dynamic_vlans.remove(&vid);
                }
                MrpEvent::In | MrpEvent::Empty => {}
            }
        }
        self.effective_vlans() != before
    }

    pub fn effective_vlans(&self) -> BTreeSet<u16> {
        self.static_vlans
            .union(&self.dynamic_vlans)
            .copied()
            .filter(|v| !self.forbidden_vlans.contains(v))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mvrp_pdu_packs_and_unpacks_contiguous_and_sparse_vlans() {
        let mut events = BTreeMap::new();
        events.insert(10, MrpEvent::JoinIn);
        events.insert(11, MrpEvent::New);
        events.insert(12, MrpEvent::JoinEmpty);
        events.insert(100, MrpEvent::Leave);

        let pdu = pack_mvrp_pdu(&events, true);
        let (la, decoded) = unpack_mvrp_pdu(&pdu);
        assert!(la);
        assert_eq!(
            decoded,
            vec![
                (10, MrpEvent::JoinIn),
                (11, MrpEvent::New),
                (12, MrpEvent::JoinEmpty),
                (100, MrpEvent::Leave),
            ]
        );
    }

    #[test]
    fn mvrp_port_registers_dynamic_vlans_and_respects_forbidden() {
        let mut port = MvrpPort::default();
        port.static_vlans.insert(1);
        port.forbidden_vlans.insert(20);

        let mut join = BTreeMap::new();
        join.insert(10, MrpEvent::JoinIn);
        join.insert(20, MrpEvent::JoinIn);
        let pdu = pack_mvrp_pdu(&join, false);

        assert!(port.apply_pdu(&pdu));
        let eff = port.effective_vlans();
        assert!(eff.contains(&1));
        assert!(eff.contains(&10));
        assert!(!eff.contains(&20));

        let mut leave = BTreeMap::new();
        leave.insert(10, MrpEvent::Leave);
        assert!(port.apply_pdu(&pack_mvrp_pdu(&leave, false)));
        assert!(!port.effective_vlans().contains(&10));
    }
}
