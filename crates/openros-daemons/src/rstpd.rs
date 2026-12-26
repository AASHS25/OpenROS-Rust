//! IEEE 802.1w Rapid Spanning Tree (RSTP) & 802.1s MSTP BPDU codec and bridge state machine.
//!
//! Pure deterministic Rust implementation (zero GC pauses) modeled on IEEE 802.1D-2004
//! clauses 9 & 17 and OpenROS `openros_rstp.py`:
//! - BPDU LLC header `0x42 0x42 0x03`, protocol ID `0x0000`, version `2` (RSTP) / `3` (MSTP).
//! - Priority vector comparison `(root_id, root_path_cost, designated_bridge_id, port_id)`.
//! - Sub-second rapid failover: when a root port fails, the best `Alternate` port immediately
//!   transitions to `Root` + `Forwarding` without waiting for legacy 30s STP timers.

pub const BPDU_LLC: [u8; 3] = [0x42, 0x42, 0x03];
pub const BPDU_MULTICAST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];

pub const BPDU_TYPE_CONFIG: u8 = 0x00;
pub const BPDU_TYPE_RST: u8 = 0x02;
pub const BPDU_TYPE_TCN: u8 = 0x80;

pub const FLAG_TC: u8 = 0x01;
pub const FLAG_PROPOSAL: u8 = 0x02;
pub const FLAG_LEARNING: u8 = 0x10;
pub const FLAG_FORWARDING: u8 = 0x20;
pub const FLAG_AGREEMENT: u8 = 0x40;
pub const FLAG_TC_ACK: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRole {
    Disabled,
    Root,
    Designated,
    Alternate,
    Backup,
}

impl PortRole {
    fn to_flag_bits(self) -> u8 {
        match self {
            PortRole::Disabled => 0,
            PortRole::Alternate | PortRole::Backup => 1 << 2,
            PortRole::Root => 2 << 2,
            PortRole::Designated => 3 << 2,
        }
    }

    fn from_flag_bits(flags: u8) -> Option<Self> {
        match (flags >> 2) & 0x03 {
            1 => Some(PortRole::Alternate),
            2 => Some(PortRole::Root),
            3 => Some(PortRole::Designated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Discarding,
    Learning,
    Forwarding,
}

/// 64-bit IEEE bridge identifier: `(priority << 48) | mac`.
pub fn bridge_id(priority: u16, mac: [u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[0..2].copy_from_slice(&priority.to_be_bytes());
    bytes[2..8].copy_from_slice(&mac);
    u64::from_be_bytes(bytes)
}

/// Priority vector used for IEEE 802.1w root & designated port election.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityVector {
    pub root_id: u64,
    pub root_path_cost: u32,
    pub designated_bridge_id: u64,
    pub designated_port_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bpdu {
    pub version: u8,
    pub bpdu_type: u8,
    pub flags: u8,
    pub role: PortRole,
    pub vector: PriorityVector,
    pub message_age_secs: u8,
    pub max_age_secs: u8,
    pub hello_time_secs: u8,
    pub forward_delay_secs: u8,
}

/// Encode an RSTP/STP BPDU including its 3-byte LLC header.
pub fn encode_bpdu(bpdu: &Bpdu) -> Vec<u8> {
    if bpdu.bpdu_type == BPDU_TYPE_TCN {
        return vec![0x42, 0x42, 0x03, 0x00, 0x00, 0x00, BPDU_TYPE_TCN];
    }
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&BPDU_LLC);
    out.extend_from_slice(&0u16.to_be_bytes()); // protocol ID
    out.push(bpdu.version);
    out.push(bpdu.bpdu_type);

    let flags = if bpdu.bpdu_type == BPDU_TYPE_RST {
        (bpdu.flags & !(0x03 << 2)) | bpdu.role.to_flag_bits()
    } else {
        bpdu.flags & (FLAG_TC | FLAG_TC_ACK)
    };
    out.push(flags);
    out.extend_from_slice(&bpdu.vector.root_id.to_be_bytes());
    out.extend_from_slice(&bpdu.vector.root_path_cost.to_be_bytes());
    out.extend_from_slice(&bpdu.vector.designated_bridge_id.to_be_bytes());
    out.extend_from_slice(&bpdu.vector.designated_port_id.to_be_bytes());
    out.extend_from_slice(&(u16::from(bpdu.message_age_secs) * 256).to_be_bytes());
    out.extend_from_slice(&(u16::from(bpdu.max_age_secs) * 256).to_be_bytes());
    out.extend_from_slice(&(u16::from(bpdu.hello_time_secs) * 256).to_be_bytes());
    out.extend_from_slice(&(u16::from(bpdu.forward_delay_secs) * 256).to_be_bytes());
    if bpdu.bpdu_type == BPDU_TYPE_RST {
        out.push(0x00); // Version 1 Length = 0
    }
    out
}

/// Decode a BPDU payload starting at the 3-byte LLC header.
pub fn decode_bpdu(data: &[u8]) -> Option<Bpdu> {
    if data.len() < 7 || data[0..3] != BPDU_LLC || data[3..5] != [0x00, 0x00] {
        return None;
    }
    let version = data[5];
    let bpdu_type = data[6];
    if bpdu_type == BPDU_TYPE_TCN {
        return Some(Bpdu {
            version,
            bpdu_type,
            flags: 0,
            role: PortRole::Designated,
            vector: PriorityVector {
                root_id: 0,
                root_path_cost: 0,
                designated_bridge_id: 0,
                designated_port_id: 0,
            },
            message_age_secs: 0,
            max_age_secs: 20,
            hello_time_secs: 2,
            forward_delay_secs: 15,
        });
    }
    if bpdu_type == BPDU_TYPE_RST && version >= 2 {
        if data.len() < 39 {
            return None;
        }
    } else if bpdu_type != BPDU_TYPE_CONFIG || data.len() < 38 {
        return None;
    }

    let flags = data[7];
    let root_id = u64::from_be_bytes(data[8..16].try_into().ok()?);
    let root_path_cost = u32::from_be_bytes(data[16..20].try_into().ok()?);
    let designated_bridge_id = u64::from_be_bytes(data[20..28].try_into().ok()?);
    let designated_port_id = u16::from_be_bytes(data[28..30].try_into().ok()?);
    let msg_age = (u16::from_be_bytes(data[30..32].try_into().ok()?) / 256).min(255) as u8;
    let max_age = (u16::from_be_bytes(data[32..34].try_into().ok()?) / 256).clamp(6, 40) as u8;
    let hello = (u16::from_be_bytes(data[34..36].try_into().ok()?) / 256).clamp(1, 10) as u8;
    let fwd_delay = (u16::from_be_bytes(data[36..38].try_into().ok()?) / 256).clamp(4, 30) as u8;

    if bpdu_type == BPDU_TYPE_CONFIG && msg_age >= max_age {
        return None;
    }
    let role = if bpdu_type == BPDU_TYPE_CONFIG {
        PortRole::Designated
    } else {
        PortRole::from_flag_bits(flags).unwrap_or(PortRole::Designated)
    };

    Some(Bpdu {
        version,
        bpdu_type,
        flags,
        role,
        vector: PriorityVector {
            root_id,
            root_path_cost,
            designated_bridge_id,
            designated_port_id,
        },
        message_age_secs: msg_age,
        max_age_secs: max_age,
        hello_time_secs: hello,
        forward_delay_secs: fwd_delay,
    })
}

#[derive(Debug, Clone)]
pub struct RstpPort {
    pub name: String,
    pub port_number: u16,
    pub priority: u8,
    pub path_cost: u32,
    pub link_up: bool,
    pub role: PortRole,
    pub state: PortState,
    pub received_vector: Option<PriorityVector>,
}

impl RstpPort {
    pub fn new(name: impl Into<String>, port_number: u16, path_cost: u32) -> Self {
        Self {
            name: name.into(),
            port_number,
            priority: 0x80,
            path_cost,
            link_up: true,
            role: PortRole::Designated,
            state: PortState::Forwarding,
            received_vector: None,
        }
    }

    pub fn port_id(&self) -> u16 {
        (u16::from(self.priority & 0xF0) << 8) | (self.port_number & 0x0FFF)
    }
}

/// Deterministic RSTP/MSTP bridge engine with rapid failover convergence.
#[derive(Debug, Clone)]
pub struct RstpBridge {
    pub own_id: u64,
    pub root_id: u64,
    pub root_path_cost: u32,
    pub ports: Vec<RstpPort>,
}

impl RstpBridge {
    pub fn new(priority: u16, mac: [u8; 6]) -> Self {
        let own_id = bridge_id(priority, mac);
        Self {
            own_id,
            root_id: own_id,
            root_path_cost: 0,
            ports: Vec::new(),
        }
    }

    pub fn add_port(&mut self, port: RstpPort) {
        self.ports.push(port);
        self.recompute();
    }

    pub fn set_link_up(&mut self, port_number: u16, up: bool) {
        if let Some(p) = self.ports.iter_mut().find(|p| p.port_number == port_number) {
            p.link_up = up;
            if !up {
                p.received_vector = None;
            }
        }
        self.recompute();
    }

    pub fn on_bpdu(&mut self, port_number: u16, bpdu: &Bpdu) {
        if let Some(p) = self.ports.iter_mut().find(|p| p.port_number == port_number)
            && p.link_up
        {
            let candidate = PriorityVector {
                root_id: bpdu.vector.root_id,
                root_path_cost: bpdu.vector.root_path_cost.saturating_add(p.path_cost),
                designated_bridge_id: bpdu.vector.designated_bridge_id,
                designated_port_id: bpdu.vector.designated_port_id,
            };
            p.received_vector = Some(candidate);
        }
        self.recompute();
    }

    /// Re-run IEEE 802.1w root bridge and port role/state selection immediately.
    pub fn recompute(&mut self) {
        let own_vec = PriorityVector {
            root_id: self.own_id,
            root_path_cost: 0,
            designated_bridge_id: self.own_id,
            designated_port_id: 0,
        };

        // 1. Find best root candidate across all active ports
        let mut best_root_port: Option<(usize, PriorityVector)> = None;
        for (idx, p) in self.ports.iter().enumerate() {
            if !p.link_up {
                continue;
            }
            if let Some(vec) = p.received_vector
                && vec < own_vec
                && best_root_port.is_none_or(|(_, cur)| vec < cur)
            {
                best_root_port = Some((idx, vec));
            }
        }

        if let Some((root_idx, best_vec)) = best_root_port {
            self.root_id = best_vec.root_id;
            self.root_path_cost = best_vec.root_path_cost;
            for (idx, p) in self.ports.iter_mut().enumerate() {
                if !p.link_up {
                    p.role = PortRole::Disabled;
                    p.state = PortState::Discarding;
                } else if idx == root_idx {
                    p.role = PortRole::Root;
                    p.state = PortState::Forwarding;
                } else {
                    let my_designated = PriorityVector {
                        root_id: self.root_id,
                        root_path_cost: self.root_path_cost,
                        designated_bridge_id: self.own_id,
                        designated_port_id: p.port_id(),
                    };
                    if p.received_vector.is_some_and(|rv| rv < my_designated) {
                        p.role = if p.received_vector.unwrap().designated_bridge_id == self.own_id {
                            PortRole::Backup
                        } else {
                            PortRole::Alternate
                        };
                        p.state = PortState::Discarding;
                    } else {
                        p.role = PortRole::Designated;
                        p.state = PortState::Forwarding;
                    }
                }
            }
        } else {
            // We are the Root Bridge
            self.root_id = self.own_id;
            self.root_path_cost = 0;
            for p in &mut self.ports {
                if p.link_up {
                    p.role = PortRole::Designated;
                    p.state = PortState::Forwarding;
                } else {
                    p.role = PortRole::Disabled;
                    p.state = PortState::Discarding;
                }
            }
        }
    }

    pub fn build_bpdu(&self, port_number: u16) -> Option<Bpdu> {
        let p = self.ports.iter().find(|p| p.port_number == port_number)?;
        let mut flags = 0u8;
        if p.state == PortState::Learning || p.state == PortState::Forwarding {
            flags |= FLAG_LEARNING;
        }
        if p.state == PortState::Forwarding {
            flags |= FLAG_FORWARDING;
        }
        Some(Bpdu {
            version: 2,
            bpdu_type: BPDU_TYPE_RST,
            flags,
            role: p.role,
            vector: PriorityVector {
                root_id: self.root_id,
                root_path_cost: self.root_path_cost,
                designated_bridge_id: self.own_id,
                designated_port_id: p.port_id(),
            },
            message_age_secs: 0,
            max_age_secs: 20,
            hello_time_secs: 2,
            forward_delay_secs: 15,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpdu_encode_decode_roundtrip() {
        let root = bridge_id(0x1000, [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let bpdu = Bpdu {
            version: 2,
            bpdu_type: BPDU_TYPE_RST,
            flags: FLAG_LEARNING | FLAG_FORWARDING,
            role: PortRole::Designated,
            vector: PriorityVector {
                root_id: root,
                root_path_cost: 20000,
                designated_bridge_id: root,
                designated_port_id: 0x8001,
            },
            message_age_secs: 1,
            max_age_secs: 20,
            hello_time_secs: 2,
            forward_delay_secs: 15,
        };
        let wire = encode_bpdu(&bpdu);
        let decoded = decode_bpdu(&wire).unwrap();
        assert_eq!(decoded.vector, bpdu.vector);
        assert_eq!(decoded.role, PortRole::Designated);
        assert_eq!(decoded.max_age_secs, 20);
    }

    #[test]
    fn rapid_failover_promotes_alternate_port_immediately() {
        let root_id = bridge_id(0x1000, [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mut sw = RstpBridge::new(0x8000, [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        sw.add_port(RstpPort::new("ether1", 1, 20000));
        sw.add_port(RstpPort::new("ether2", 2, 20000));

        // Primary uplink on port 1 (cost 0 from root)
        let bpdu1 = Bpdu {
            version: 2,
            bpdu_type: BPDU_TYPE_RST,
            flags: FLAG_FORWARDING,
            role: PortRole::Designated,
            vector: PriorityVector {
                root_id,
                root_path_cost: 0,
                designated_bridge_id: root_id,
                designated_port_id: 0x8001,
            },
            message_age_secs: 0,
            max_age_secs: 20,
            hello_time_secs: 2,
            forward_delay_secs: 15,
        };
        // Backup uplink on port 2 (higher port_id -> Alternate / Discarding)
        let mut bpdu2 = bpdu1;
        bpdu2.vector.designated_port_id = 0x8002;

        sw.on_bpdu(1, &bpdu1);
        sw.on_bpdu(2, &bpdu2);
        assert_eq!(sw.root_id, root_id);
        assert_eq!(sw.ports[0].role, PortRole::Root);
        assert_eq!(sw.ports[0].state, PortState::Forwarding);
        assert_eq!(sw.ports[1].role, PortRole::Alternate);
        assert_eq!(sw.ports[1].state, PortState::Discarding);

        // Link failure on port 1 -> instant promotion of port 2 to Root + Forwarding
        sw.set_link_up(1, false);
        assert_eq!(sw.ports[0].role, PortRole::Disabled);
        assert_eq!(sw.ports[1].role, PortRole::Root);
        assert_eq!(sw.ports[1].state, PortState::Forwarding);
    }
}
