//! Tier 2 WinBox 4 live window handlers (Bridge, VLAN, Firewall, Address-List, DHCP,
//! IP Pools, DNS Settings & Static, Scripts, Scheduler, Log, Files, Users).

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_script::{ScriptVm, execute_cli_line};
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, ERR_UNSUPPORTED, M2Message, STD_ADD, STD_COMMENT, STD_DISABLED,
    STD_DYNAMIC, STD_GET, STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_NAME, STD_REMOVE,
    STD_SET, STD_SUBSCRIBE, STD_UNSUBSCRIBE,
};
use crate::{
    SessionState, base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply,
    prefix_to_mask_le, stable_obj_id,
};

fn escape_q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn action_to_code(action: &str) -> u32 {
    match action {
        "accept" => 0,
        "return" => 3,
        "log" => 4,
        "drop" => 10,
        "reject" => 11,
        "fasttrack-connection" => 12,
        "masquerade" => 21,
        "src-nat" => 22,
        "dst-nat" => 23,
        "redirect" => 24,
        "notrack" => 30,
        "change-mss" => 40,
        _ => 0,
    }
}

fn code_to_action(code: u32) -> &'static str {
    match code {
        0 => "accept",
        3 => "return",
        4 => "log",
        10 => "drop",
        11 => "reject",
        12 => "fasttrack-connection",
        21 => "masquerade",
        22 => "src-nat",
        23 => "dst-nat",
        24 => "redirect",
        30 => "notrack",
        40 => "change-mss",
        _ => "accept",
    }
}

fn proto_to_num(p: &str) -> Option<u32> {
    match p.trim_start_matches('!').to_ascii_lowercase().as_str() {
        "icmp" | "1" => Some(1),
        "tcp" | "6" => Some(6),
        "udp" | "17" => Some(17),
        "gre" | "47" => Some(47),
        "ospf" | "89" => Some(89),
        "vrrp" | "112" => Some(112),
        other => other.parse().ok(),
    }
}

fn num_to_proto(n: u32) -> String {
    match n {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        89 => "ospf".into(),
        112 => "vrrp".into(),
        other => other.to_string(),
    }
}

// ---- Bridge Ports ([16, 2]) ----

pub(crate) fn handle_bridge_ports<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let ports = guard.backend().list_bridge_ports();
            let mut objs = Vec::new();
            for p in &ports {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&p.id));
                if let Some(pos) = ifaces.iter().position(|i| i.name == p.interface) {
                    o.add_u32(0x03, (pos + 1) as u32);
                }
                if let Some(pos) = ifaces.iter().position(|i| i.name == p.bridge) {
                    o.add_u32(0x04, (pos + 1) as u32);
                    o.add_u32(0x05, (pos + 1) as u32);
                }
                o.add_u32(0x13, u32::from(p.pvid));
                o.add_bool(STD_DISABLED, p.disabled);
                if !p.comment.is_empty() {
                    o.add_string(STD_COMMENT, &p.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x03).unwrap_or(0);
            let br_id = msg.get_u32(0x04).unwrap_or(0);
            let Some(iface) = ifaces.get(iface_id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let Some(br) = ifaces.get(br_id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge not found");
            };
            let pvid = msg.get_u32(0x13).filter(|&v| v > 0).unwrap_or(1);
            let cmd_str = format!(
                "/interface bridge port add bridge={} interface={} pvid={pvid}",
                br.name, iface.name
            );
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing bridge port id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ports = guard.backend().list_bridge_ports();
            let Some(rec) = ports.iter().find(|p| stable_obj_id(&p.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge port not found");
            };
            if let Err(e) = guard.execute(
                &format!("/interface bridge port remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported bridge port command"),
    }
}

// ---- Firewall Tables ([20,3] filter, [20,5] nat, [20,7] mangle, [20,87] raw) ----

pub(crate) fn handle_firewall<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    table: &str,
) -> M2Message {
    let encode_rule = |r: &openros_sys::FirewallRuleRecord,
                       ifaces: &[openros_sys::InterfaceRecord]| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&r.id));
        o.add_string(0x27, &r.chain);
        o.add_u32(0x28, action_to_code(&r.action));
        if let Some(p) = r.params.get("protocol")
            && let Some(num) = proto_to_num(p)
        {
            o.add_bool(0x194, true);
            o.add_u32(0x0B, num);
        }
        if let Some(in_if) = r.params.get("in-interface")
            && let Some(pos) = ifaces
                .iter()
                .position(|i| i.name == in_if.trim_start_matches('!'))
        {
            o.add_bool(0x190, true);
            o.add_u32(0x01, (pos + 1) as u32);
        }
        if let Some(out_if) = r.params.get("out-interface")
            && let Some(pos) = ifaces
                .iter()
                .position(|i| i.name == out_if.trim_start_matches('!'))
        {
            o.add_bool(0x191, true);
            o.add_u32(0x02, (pos + 1) as u32);
        }
        if let Some(src) = r.params.get("src-address")
            && let Some((std::net::IpAddr::V4(ip), pfx)) =
                openros_model::Value::parse_cidr(src.trim_start_matches('!'))
        {
            o.add_bool(0x1A2, true);
            o.add_u32(0x32, ipv4_to_le_u32(ip));
            o.add_u32(0x33, prefix_to_mask_le(pfx));
        }
        if let Some(dst) = r.params.get("dst-address")
            && let Some((std::net::IpAddr::V4(ip), pfx)) =
                openros_model::Value::parse_cidr(dst.trim_start_matches('!'))
        {
            o.add_bool(0x1A3, true);
            o.add_u32(0x34, ipv4_to_le_u32(ip));
            o.add_u32(0x35, prefix_to_mask_le(pfx));
        }
        o.add_bool(STD_DISABLED, r.disabled);
        if !r.comment.is_empty() {
            o.add_string(STD_COMMENT, &r.comment);
        }
        o
    };

    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rules = guard.backend().list_firewall_rules(table);
            let objs: Vec<M2Message> = rules.iter().map(|r| encode_rule(r, &ifaces)).collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rules = guard.backend().list_firewall_rules(table);
            let Some(rule) = rules.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Firewall rule not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode_rule(rule, &ifaces).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let chain = msg.get_text(0x27).unwrap_or_else(|| {
                if table == "nat" {
                    "srcnat".into()
                } else {
                    "forward".into()
                }
            });
            let action = msg.get_u32(0x28).map(code_to_action).unwrap_or("accept");
            let mut parts = vec![format!(
                "/ip firewall {table} add chain={chain} action={action}"
            )];
            if msg.get_bool(0x194) == Some(true)
                && let Some(p) = msg.get_u32(0x0B)
            {
                parts.push(format!("protocol={}", num_to_proto(p)));
            }
            if msg.get_bool(0x190) == Some(true)
                && let Some(id) = msg.get_u32(0x01)
                && let Some(iface) = ifaces.get(id.saturating_sub(1) as usize)
            {
                parts.push(format!("in-interface={}", iface.name));
            }
            if msg.get_bool(0x191) == Some(true)
                && let Some(id) = msg.get_u32(0x02)
                && let Some(iface) = ifaces.get(id.saturating_sub(1) as usize)
            {
                parts.push(format!("out-interface={}", iface.name));
            }
            if msg.get_bool(0x1A2) == Some(true)
                && let Some(ip_u32) = msg.get_u32(0x32)
            {
                let mask_u32 = msg.get_u32(0x33).unwrap_or(0xFFFF_FFFF);
                let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                parts.push(format!("src-address={}/{pfx}", le_u32_to_ipv4(ip_u32)));
            }
            if msg.get_bool(0x1A3) == Some(true)
                && let Some(ip_u32) = msg.get_u32(0x34)
            {
                let mask_u32 = msg.get_u32(0x35).unwrap_or(0xFFFF_FFFF);
                let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                parts.push(format!("dst-address={}/{pfx}", le_u32_to_ipv4(ip_u32)));
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(&parts.join(" "), &session.username) {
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
                return error_reply(msg, ERR_NO_ITEM, "Missing rule id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rules = guard.backend().list_firewall_rules(table);
            let Some(rec) = rules.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Firewall rule not found");
            };
            let mut parts = vec![format!("/ip firewall {table} set {}", rec.id)];
            if let Some(c) = msg.get_text(0x27) {
                parts.push(format!("chain={c}"));
            }
            if let Some(a) = msg.get_u32(0x28) {
                parts.push(format!("action={}", code_to_action(a)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing rule id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rules = guard.backend().list_firewall_rules(table);
            let Some(rec) = rules.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Firewall rule not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip firewall {table} remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported firewall command"),
    }
}

// ---- Firewall Address Lists ([20, 35] entries, [20, 34] list names) ----

pub(crate) fn handle_address_lists<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    names_only: bool,
) -> M2Message {
    if names_only {
        if cmd != STD_LIST {
            return base_reply(msg);
        }
        let entries = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.backend().list_address_lists()
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut objs = Vec::new();
        for e in entries {
            if seen.insert(e.list.clone()) {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&e.list));
                o.add_string(STD_NAME, &e.list);
                objs.push(o);
            }
        }
        return list_reply(msg, objs);
    }

    match cmd {
        STD_LIST => {
            let entries = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_address_lists()
            };
            let mut objs = Vec::new();
            for e in &entries {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&e.id));
                o.add_string(STD_NAME, &e.list);
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(&e.address)
                {
                    o.add_u32(0x03, ipv4_to_le_u32(ip));
                    o.add_u32(0x04, prefix_to_mask_le(pfx));
                } else if let Ok(ip) = Ipv4Addr::from_str(&e.address) {
                    o.add_u32(0x03, ipv4_to_le_u32(ip));
                    o.add_u32(0x04, prefix_to_mask_le(32));
                } else {
                    o.add_string(0x08, &e.address);
                }
                o.add_bool(STD_DISABLED, e.disabled);
                if !e.comment.is_empty() {
                    o.add_string(STD_COMMENT, &e.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(list) = msg.get_text(STD_NAME) else {
                return error_reply(msg, ERR_FAILED, "Missing list name");
            };
            let address = if let Some(ip_u32) = msg.get_u32(0x03) {
                let mask_u32 = msg.get_u32(0x04).unwrap_or(0xFFFF_FFFF);
                let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                if pfx == 32 {
                    le_u32_to_ipv4(ip_u32).to_string()
                } else {
                    format!("{}/{pfx}", le_u32_to_ipv4(ip_u32))
                }
            } else if let Some(s) = msg.get_text(0x08) {
                s
            } else {
                return error_reply(msg, ERR_FAILED, "Missing address");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!(
                    "/ip firewall address-list add list=\"{}\" address=\"{}\"",
                    escape_q(&list),
                    escape_q(&address)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing address-list id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let entries = guard.backend().list_address_lists();
            let Some(rec) = entries.iter().find(|e| stable_obj_id(&e.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Entry not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip firewall address-list remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported address-list command"),
    }
}

// ---- DHCP Client ([43, 1]), Server ([23, 0]), Networks ([23, 2]), Leases ([23, 1]) ----

pub(crate) fn handle_dhcp_clients<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let clients = guard.backend().list_dhcp_clients();
            let mut objs = Vec::new();
            for c in &clients {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&c.id));
                if let Some(pos) = ifaces.iter().position(|i| i.name == c.interface) {
                    o.add_u32(0x02, (pos + 1) as u32);
                }
                o.add_bool(0x04, c.use_peer_dns);
                o.add_bool(STD_DISABLED, c.disabled);
                if !c.status.is_empty() {
                    o.add_string(0x11, &c.status);
                }
                if !c.address.is_empty() {
                    o.add_string(0x12, &c.address);
                }
                if !c.comment.is_empty() {
                    o.add_string(STD_COMMENT, &c.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x02).unwrap_or(1);
            let Some(iface) = ifaces.get(iface_id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            match guard.execute(
                &format!("/ip dhcp-client add interface={}", iface.name),
                &session.username,
            ) {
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
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-client id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let clients = guard.backend().list_dhcp_clients();
            let Some(rec) = clients.iter().find(|c| stable_obj_id(&c.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP client not found");
            };
            let mut parts = vec![format!("/ip dhcp-client set {}", rec.id)];
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-client id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let clients = guard.backend().list_dhcp_clients();
            let Some(rec) = clients.iter().find(|c| stable_obj_id(&c.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP client not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dhcp-client remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp-client command"),
    }
}

pub(crate) fn handle_dhcp_servers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let pools = guard.backend().list_pools();
            let servers = guard.backend().list_dhcp_servers();
            let mut objs = Vec::new();
            for s in &servers {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&s.id));
                o.add_string(STD_NAME, &s.name);
                o.add_string(0x09, &s.name);
                if let Some(pos) = ifaces.iter().position(|i| i.name == s.interface) {
                    o.add_u32(0x07, (pos + 1) as u32);
                }
                if let Some(p) = pools.iter().find(|p| p.name == s.address_pool) {
                    o.add_u32(0x08, stable_obj_id(&p.id));
                }
                o.add_bool(STD_DISABLED, s.disabled);
                if !s.comment.is_empty() {
                    o.add_string(STD_COMMENT, &s.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let pools = guard.backend().list_pools();
            let name = msg
                .get_text(0x09)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "dhcp1".into());
            let iface_id = msg.get_u32(0x07).unwrap_or(1);
            let pool_id = msg.get_u32(0x08).unwrap_or(0);
            let Some(iface) = ifaces.get(iface_id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let Some(pool) = pools.iter().find(|p| stable_obj_id(&p.id) == pool_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Pool not found");
            };
            match guard.execute(
                &format!(
                    "/ip dhcp-server add name=\"{}\" interface={} address-pool=\"{}\"",
                    escape_q(&name),
                    iface.name,
                    escape_q(&pool.name)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-server id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let servers = guard.backend().list_dhcp_servers();
            let Some(rec) = servers.iter().find(|s| stable_obj_id(&s.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP server not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dhcp-server remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp-server command"),
    }
}

pub(crate) fn handle_dhcp_networks<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let nets = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_dhcp_networks()
            };
            let mut objs = Vec::new();
            for n in &nets {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&n.id));
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(&n.address)
                {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x02, prefix_to_mask_le(pfx));
                }
                if let Ok(gw) = Ipv4Addr::from_str(&n.gateway) {
                    o.add_u32_array(0x03, vec![ipv4_to_le_u32(gw)]);
                }
                let dns_ips: Vec<u32> = n
                    .dns_server
                    .split(',')
                    .filter_map(|s| Ipv4Addr::from_str(s.trim()).ok().map(ipv4_to_le_u32))
                    .collect();
                if !dns_ips.is_empty() {
                    o.add_u32_array(0x04, dns_ips);
                }
                if !n.domain.is_empty() {
                    o.add_string(0x06, &n.domain);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp network id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let nets = guard.backend().list_dhcp_networks();
            let Some(rec) = nets.iter().find(|n| stable_obj_id(&n.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP network not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dhcp-server network remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp network command"),
    }
}

pub(crate) fn handle_dhcp_leases<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let servers = guard.backend().list_dhcp_servers();
            let leases = guard.backend().list_dhcp_leases();
            let mut objs = Vec::new();
            for l in &leases {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&l.id));
                if let Ok(ip) = Ipv4Addr::from_str(&l.address) {
                    o.add_u32(0x65, ipv4_to_le_u32(ip));
                }
                let mac_bytes: Vec<u8> = l
                    .mac_address
                    .split(':')
                    .filter_map(|p| u8::from_str_radix(p, 16).ok())
                    .collect();
                if mac_bytes.len() == 6 {
                    o.add_raw(0x64, mac_bytes);
                }
                if let Some(s) = servers.iter().find(|s| s.name == l.server) {
                    o.add_u32(0x79, stable_obj_id(&s.id));
                }
                o.add_bool(STD_DISABLED, l.disabled);
                o.add_bool(STD_DYNAMIC, false);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp lease id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let leases = guard.backend().list_dhcp_leases();
            let Some(rec) = leases.iter().find(|l| stable_obj_id(&l.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP lease not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dhcp-server lease remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp lease command"),
    }
}

// ---- DNS Settings ([14, 1]) & DNS Static ([14, 3]) ----

pub(crate) fn handle_dns_settings<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET => {
            let dns = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().dns_settings()
            };
            let mut rep = base_reply(msg);
            let ips: Vec<u32> = dns
                .servers
                .iter()
                .filter_map(|s| Ipv4Addr::from_str(s).ok().map(ipv4_to_le_u32))
                .collect();
            if !ips.is_empty() {
                rep.add_u32_array(0x01, ips);
            }
            rep.add_bool(0x02, dns.allow_remote_requests);
            rep
        }
        STD_ITEM_SET => {
            let mut parts = vec!["/ip dns set".to_string()];
            if let Some(ips) = msg.get_u32_array(0x01) {
                let list: Vec<String> = ips
                    .iter()
                    .map(|&v| le_u32_to_ipv4(v).to_string())
                    .collect();
                parts.push(format!("servers={}", list.join(",")));
            }
            if let Some(allow) = msg.get_bool(0x02) {
                parts.push(format!(
                    "allow-remote-requests={}",
                    if allow { "yes" } else { "no" }
                ));
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_dns_static<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let recs = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_dns_static()
            };
            let mut objs = Vec::new();
            for r in &recs {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&r.id));
                o.add_string(0x01, &r.name);
                o.add_string(STD_NAME, &r.name);
                o.add_u32(0x17, if r.record_type == "AAAA" { 28 } else { 1 });
                if let Ok(ip) = Ipv4Addr::from_str(&r.address) {
                    o.add_u32(0x05, ipv4_to_le_u32(ip));
                }
                o.add_bool(STD_DISABLED, r.disabled);
                if !r.comment.is_empty() {
                    o.add_string(STD_COMMENT, &r.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing DNS name");
            };
            let Some(ip_u32) = msg.get_u32(0x05) else {
                return error_reply(msg, ERR_FAILED, "Missing DNS IPv4 address");
            };
            let ip = le_u32_to_ipv4(ip_u32);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!(
                    "/ip dns static add name=\"{}\" address={ip}",
                    escape_q(&name)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing DNS static id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let recs = guard.backend().list_dns_static();
            let Some(rec) = recs.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DNS static entry not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dns static remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported DNS static command"),
    }
}

// ---- Scripts ([48, 101]) & Scheduler ([48, 3]) ----

pub(crate) fn handle_scripts<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("system/script")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let src = r.get("source").map(String::as_str).unwrap_or("");
                let runs: u32 = r
                    .get("run-count")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x66, name);
                o.add_string(0x67, "admin");
                o.add_string(0x65, src);
                o.add_u32(0x6D, runs);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x66)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "script1".into());
            let source = msg.get_text(0x65).unwrap_or_default();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!(
                    "/system script add name=\"{}\" source=\"{}\"",
                    escape_q(&name),
                    escape_q(&source)
                ),
                &session.username,
            ) {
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
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows
                .iter()
                .find(|r| r.get(".id").map(|s| stable_obj_id(s) == id).unwrap_or(false))
            else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let rid = row.get(".id").cloned().unwrap_or_default();
            let mut parts = vec![format!("/system script set {rid}")];
            if let Some(n) = msg.get_text(0x66) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(s) = msg.get_text(0x65) {
                parts.push(format!("source=\"{}\"", escape_q(&s)));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows
                .iter()
                .find(|r| r.get(".id").map(|s| stable_obj_id(s) == id).unwrap_or(false))
            else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let rid = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/system script remove {rid}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        1 => {
            // Run Script button
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows
                .iter()
                .find(|r| r.get(".id").map(|s| stable_obj_id(s) == id).unwrap_or(false))
            else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let name = row.get("name").cloned().unwrap_or_default();
            let mut vm = ScriptVm::new();
            let mut ctx = Vec::new();
            if let Err(e) = execute_cli_line(
                &mut vm,
                &mut guard,
                &mut ctx,
                &format!("/system script run \"{name}\""),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported script command"),
    }
}

pub(crate) fn handle_scheduler<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("system/scheduler")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let on_ev = r.get("on-event").map(String::as_str).unwrap_or("");
                let dis = r.get("disabled").map(String::as_str) == Some("yes");
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x66, name);
                o.add_string(0x67, "admin");
                o.add_string(0x12D, on_ev);
                o.add_bool(STD_DISABLED, dis);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing scheduler id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/scheduler");
            let Some(row) = rows
                .iter()
                .find(|r| r.get(".id").map(|s| stable_obj_id(s) == id).unwrap_or(false))
            else {
                return error_reply(msg, ERR_NO_ITEM, "Schedule not found");
            };
            let rid = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) =
                guard.execute(&format!("/system scheduler remove {rid}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- WireGuard Peers ([20, 110]) ----

pub(crate) fn handle_wireguard_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                if let Some(name) = r.get("name") {
                    o.add_string(STD_NAME, name);
                }
                if let Some(iface_name) = r.get("interface")
                    && let Some(pos) = ifaces.iter().position(|i| i.name == *iface_name)
                {
                    o.add_u32(0x3EF, (pos + 1) as u32);
                }
                if let Some(pk) = r.get("public-key") {
                    o.add_string(0x3ED, pk);
                }
                if let Some(ep_port) = r
                    .get("endpoint-port")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    o.add_u32(0x3F6, ep_port);
                }
                if let Some(ka) = r
                    .get("persistent-keepalive")
                    .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
                {
                    o.add_u32(0x3F2, ka);
                }
                if let Some(allowed) = r.get("allowed-address") {
                    let cidrs: Vec<M2Message> = allowed
                        .split(',')
                        .map(str::trim)
                        .filter_map(|c| {
                            let (std::net::IpAddr::V4(ip), pfx) =
                                openros_model::Value::parse_cidr(c)?
                            else {
                                return None;
                            };
                            let mut sub = M2Message::new();
                            sub.add_u32(0x01, ipv4_to_le_u32(ip));
                            sub.add_u32(0x02, prefix_to_mask_le(pfx));
                            Some(sub)
                        })
                        .collect();
                    if !cidrs.is_empty() {
                        o.add_msg_array(0x3F0, cidrs);
                    }
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x3EF).unwrap_or(1);
            let iface_name = ifaces
                .get(iface_id.saturating_sub(1) as usize)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "wg0".into());
            let Some(pubkey) = msg.get_text(0x3ED) else {
                return error_reply(msg, ERR_FAILED, "Missing public-key");
            };
            let mut allowed_parts = Vec::new();
            for (k, v) in &msg.fields {
                if *k == 0x3F0
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    for sub in arr {
                        if let Some(ip_u32) = sub.get_u32(0x01) {
                            let mask = sub.get_u32(0x02).unwrap_or(0xFFFF_FFFF);
                            let pfx = u32::from(le_u32_to_ipv4(mask)).leading_ones();
                            allowed_parts.push(format!("{}/{pfx}", le_u32_to_ipv4(ip_u32)));
                        }
                    }
                }
            }
            let allowed = if allowed_parts.is_empty() {
                "0.0.0.0/0".to_string()
            } else {
                allowed_parts.join(",")
            };
            let mut parts = vec![format!(
                "/interface wireguard peers add interface={iface_name} public-key=\"{}\" allowed-address={allowed}",
                escape_q(&pubkey)
            )];
            if let Some(name) = msg.get_text(STD_NAME)
                && !name.is_empty()
            {
                parts.push(format!("name=\"{}\"", escape_q(&name)));
            }
            if let Some(port) = msg.get_u32(0x3F6)
                && port > 0
            {
                parts.push(format!("endpoint-port={port}"));
            }
            if let Some(ka) = msg.get_u32(0x3F2)
                && ka > 0
            {
                parts.push(format!("persistent-keepalive={ka}s"));
            }
            match guard.execute(&parts.join(" "), &session.username) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Peer not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(
                &format!("/interface wireguard peers remove {raw_id}"),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- Simple Queues ([20, 9]) & Queue Types ([20, 10]) ----

pub(crate) fn handle_simple_queues<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/simple")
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
                o.add_string(0x02, name);
                o.add_string(STD_NAME, name);
                if let Some(prio) = r.get("priority").and_then(|s| s.parse::<u32>().ok()) {
                    o.add_u32(0x56, prio);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x02)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "queue1".into());
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let default_iface = guard
                .backend()
                .list_interfaces()
                .first()
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "ether1".into());
            let prio = msg.get_u32(0x56).unwrap_or(8);
            match guard.execute(
                &format!(
                    "/queue simple add name=\"{}\" target={default_iface} max-limit=10M/10M priority={prio}",
                    escape_q(&name)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/simple");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue simple remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_queue_types<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let kind_to_code = |k: &str| -> u32 {
        match k {
            "pfifo" => 0,
            "bfifo" => 1,
            "sfq" => 2,
            "pcq" => 4,
            "fq-codel" => 6,
            "cake" => 7,
            _ => 6,
        }
    };
    let code_to_kind = |c: u32| -> &'static str {
        match c {
            0 => "pfifo",
            1 => "bfifo",
            2 => "sfq",
            4 => "pcq",
            7 => "cake",
            _ => "fq-codel",
        }
    };
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/type")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let kind = r.get("kind").map(String::as_str).unwrap_or("fq-codel");
                o.add_u32(STD_ID, id);
                o.add_string(0x16, name);
                o.add_string(STD_NAME, name);
                o.add_u32(0x15, kind_to_code(kind));
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x16).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing queue type name");
            };
            let kind = msg.get_u32(0x15).map(code_to_kind).unwrap_or("fq-codel");
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/queue type add name=\"{}\" kind={kind}", escape_q(&name)),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue type id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/type");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue type not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue type remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- NTP Client ([47, 1]) ----

pub(crate) fn handle_ntp_client<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .backend()
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let enabled = row.get("enabled").map(String::as_str) == Some("yes");
            let status_code = match row.get("status").map(String::as_str).unwrap_or("stopped") {
                "synchronized" => 2,
                "waiting" => 1,
                _ => 0,
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, enabled);
            rep.add_u32(0x01, 0); // unicast
            rep.add_u32(0x03, status_code);
            rep.add_u32(0x65, if status_code == 2 { 2 } else { 0 });
            rep
        }
        STD_ITEM_SET => {
            let mut parts = vec!["/system ntp client set".to_string()];
            if let Some(en) = msg.get_bool(0x04) {
                parts.push(format!("enabled={}", if en { "yes" } else { "no" }));
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- WireGuard Peers ([20, 110]) ----

pub(crate) fn handle_wireguard_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                if let Some(name) = r.get("name") {
                    o.add_string(STD_NAME, name);
                }
                if let Some(iface_name) = r.get("interface")
                    && let Some(pos) = ifaces.iter().position(|i| i.name == *iface_name)
                {
                    o.add_u32(0x3EF, (pos + 1) as u32);
                }
                if let Some(pk) = r.get("public-key") {
                    o.add_string(0x3ED, pk);
                }
                if let Some(ep_port) = r
                    .get("endpoint-port")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    o.add_u32(0x3F6, ep_port);
                }
                if let Some(ka) = r
                    .get("persistent-keepalive")
                    .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
                {
                    o.add_u32(0x3F2, ka);
                }
                if let Some(allowed) = r.get("allowed-address") {
                    let cidrs: Vec<M2Message> = allowed
                        .split(',')
                        .map(str::trim)
                        .filter_map(|c| {
                            let (std::net::IpAddr::V4(ip), pfx) =
                                openros_model::Value::parse_cidr(c)?
                            else {
                                return None;
                            };
                            let mut sub = M2Message::new();
                            sub.add_u32(0x01, ipv4_to_le_u32(ip));
                            sub.add_u32(0x02, prefix_to_mask_le(pfx));
                            Some(sub)
                        })
                        .collect();
                    if !cidrs.is_empty() {
                        o.add_msg_array(0x3F0, cidrs);
                    }
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x3EF).unwrap_or(1);
            let iface_name = ifaces
                .get(iface_id.saturating_sub(1) as usize)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "wg0".into());
            let Some(pubkey) = msg.get_text(0x3ED) else {
                return error_reply(msg, ERR_FAILED, "Missing public-key");
            };
            let mut allowed_parts = Vec::new();
            for (k, v) in &msg.fields {
                if *k == 0x3F0
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    for sub in arr {
                        if let Some(ip_u32) = sub.get_u32(0x01) {
                            let mask = sub.get_u32(0x02).unwrap_or(0xFFFF_FFFF);
                            let pfx = u32::from(le_u32_to_ipv4(mask)).leading_ones();
                            allowed_parts.push(format!("{}/{pfx}", le_u32_to_ipv4(ip_u32)));
                        }
                    }
                }
            }
            let allowed = if allowed_parts.is_empty() {
                "0.0.0.0/0".to_string()
            } else {
                allowed_parts.join(",")
            };
            let mut parts = vec![format!(
                "/interface wireguard peers add interface={iface_name} public-key=\"{}\" allowed-address={allowed}",
                escape_q(&pubkey)
            )];
            if let Some(name) = msg.get_text(STD_NAME)
                && !name.is_empty()
            {
                parts.push(format!("name=\"{}\"", escape_q(&name)));
            }
            if let Some(port) = msg.get_u32(0x3F6)
                && port > 0
            {
                parts.push(format!("endpoint-port={port}"));
            }
            if let Some(ka) = msg.get_u32(0x3F2)
                && ka > 0
            {
                parts.push(format!("persistent-keepalive={ka}s"));
            }
            match guard.execute(&parts.join(" "), &session.username) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Peer not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(
                &format!("/interface wireguard peers remove {raw_id}"),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- Simple Queues ([20, 9]) & Queue Types ([20, 10]) ----

pub(crate) fn handle_simple_queues<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/simple")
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
                o.add_string(0x02, name);
                o.add_string(STD_NAME, name);
                if let Some(prio) = r.get("priority").and_then(|s| s.parse::<u32>().ok()) {
                    o.add_u32(0x56, prio);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x02)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "queue1".into());
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let default_iface = guard
                .backend()
                .list_interfaces()
                .first()
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "ether1".into());
            let prio = msg.get_u32(0x56).unwrap_or(8);
            match guard.execute(
                &format!(
                    "/queue simple add name=\"{}\" target={default_iface} max-limit=10M/10M priority={prio}",
                    escape_q(&name)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/simple");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue simple remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_queue_types<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let kind_to_code = |k: &str| -> u32 {
        match k {
            "pfifo" => 0,
            "bfifo" => 1,
            "sfq" => 2,
            "pcq" => 4,
            "fq-codel" => 6,
            "cake" => 7,
            _ => 6,
        }
    };
    let code_to_kind = |c: u32| -> &'static str {
        match c {
            0 => "pfifo",
            1 => "bfifo",
            2 => "sfq",
            4 => "pcq",
            7 => "cake",
            _ => "fq-codel",
        }
    };
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/type")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let kind = r.get("kind").map(String::as_str).unwrap_or("fq-codel");
                o.add_u32(STD_ID, id);
                o.add_string(0x16, name);
                o.add_string(STD_NAME, name);
                o.add_u32(0x15, kind_to_code(kind));
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x16).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing queue type name");
            };
            let kind = msg.get_u32(0x15).map(code_to_kind).unwrap_or("fq-codel");
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/queue type add name=\"{}\" kind={kind}", escape_q(&name)),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue type id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/type");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue type not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue type remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- NTP Client ([47, 1]) ----

pub(crate) fn handle_ntp_client<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .backend()
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let enabled = row.get("enabled").map(String::as_str) == Some("yes");
            let status_code = match row.get("status").map(String::as_str).unwrap_or("stopped") {
                "synchronized" => 2,
                "waiting" => 1,
                _ => 0,
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, enabled);
            rep.add_u32(0x01, 0); // unicast
            rep.add_u32(0x03, status_code);
            rep.add_u32(0x65, if status_code == 2 { 2 } else { 0 });
            rep
        }
        STD_ITEM_SET => {
            let mut parts = vec!["/system ntp client set".to_string()];
            if let Some(en) = msg.get_bool(0x04) {
                parts.push(format!("enabled={}", if en { "yes" } else { "no" }));
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- Log ([3, 4], [3, 3] topics, [3, 5] buffers) ----

pub(crate) fn handle_log<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    to: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    if to == [3, 3] {
        let topics = ["system", "info", "warning", "error", "winbox", "daemon", "kernel"];
        let objs: Vec<M2Message> = topics
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, i as u32);
                o.add_string(STD_NAME, *t);
                o
            })
            .collect();
        return list_reply(msg, objs);
    }
    if to == [3, 5] {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, 1);
        o.add_string(0x01, "memory");
        return list_reply(msg, vec![o]);
    }
    let rows = {
        let mut guard = engine.lock().expect("engine mutex poisoned");
        guard
            .execute("/log print", "admin")
            .map(|o| o.rows)
            .unwrap_or_default()
    };
    let now_u32 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0);
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        o.add_u32(0x01, now_u32);
        o.add_string(0x02, "memory");
        let topic_str = r.get("topics").map(String::as_str).unwrap_or("system,info");
        let topic_ids: Vec<u32> = if topic_str.contains("error") {
            vec![0, 3]
        } else if topic_str.contains("warning") {
            vec![0, 2]
        } else {
            vec![0, 1]
        };
        o.add_u32_array(0x04, topic_ids);
        let msg_txt = r.get("message").map(String::as_str).unwrap_or("");
        o.add_string(0x03, msg_txt);
        objs.push(o);
    }
    list_reply(msg, objs)
}

// ---- Files ([72] and [72, 5]) ----

pub(crate) fn handle_files<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    to: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .execute("/file print", &session.username)
                    .map(|o| o.rows)
                    .unwrap_or_default()
            };
            let mut objs = Vec::new();
            for r in &rows {
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let ftype = r.get("type").map(String::as_str).unwrap_or("file");
                let size: u64 = r.get("size").and_then(|s| s.parse().ok()).unwrap_or(0);
                let mut o = M2Message::new();
                if to == [72, 5] {
                    let mut fid = M2Message::new();
                    fid.add_string(STD_NAME, name);
                    o.add_msg(0x00FE_0026, fid);
                } else {
                    o.add_u32(STD_ID, stable_obj_id(name));
                }
                o.add_string(0x01, name);
                o.add_string(STD_NAME, name);
                o.add_string(0x02, ftype);
                o.add_u64(0x03, size);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let target = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME));
            if let Some(name) = target {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&format!("/file remove \"{name}\""), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- WireGuard Peers ([20, 110]) ----

pub(crate) fn handle_wireguard_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                if let Some(name) = r.get("name") {
                    o.add_string(STD_NAME, name);
                }
                if let Some(iface_name) = r.get("interface")
                    && let Some(pos) = ifaces.iter().position(|i| i.name == *iface_name)
                {
                    o.add_u32(0x3EF, (pos + 1) as u32);
                }
                if let Some(pk) = r.get("public-key") {
                    o.add_string(0x3ED, pk);
                }
                if let Some(ep_port) = r
                    .get("endpoint-port")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    o.add_u32(0x3F6, ep_port);
                }
                if let Some(ka) = r
                    .get("persistent-keepalive")
                    .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
                {
                    o.add_u32(0x3F2, ka);
                }
                if let Some(allowed) = r.get("allowed-address") {
                    let cidrs: Vec<M2Message> = allowed
                        .split(',')
                        .map(str::trim)
                        .filter_map(|c| {
                            let (std::net::IpAddr::V4(ip), pfx) =
                                openros_model::Value::parse_cidr(c)?
                            else {
                                return None;
                            };
                            let mut sub = M2Message::new();
                            sub.add_u32(0x01, ipv4_to_le_u32(ip));
                            sub.add_u32(0x02, prefix_to_mask_le(pfx));
                            Some(sub)
                        })
                        .collect();
                    if !cidrs.is_empty() {
                        o.add_msg_array(0x3F0, cidrs);
                    }
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x3EF).unwrap_or(1);
            let iface_name = ifaces
                .get(iface_id.saturating_sub(1) as usize)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "wg0".into());
            let Some(pubkey) = msg.get_text(0x3ED) else {
                return error_reply(msg, ERR_FAILED, "Missing public-key");
            };
            let mut allowed_parts = Vec::new();
            for (k, v) in &msg.fields {
                if *k == 0x3F0
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    for sub in arr {
                        if let Some(ip_u32) = sub.get_u32(0x01) {
                            let mask = sub.get_u32(0x02).unwrap_or(0xFFFF_FFFF);
                            let pfx = u32::from(le_u32_to_ipv4(mask)).leading_ones();
                            allowed_parts.push(format!("{}/{pfx}", le_u32_to_ipv4(ip_u32)));
                        }
                    }
                }
            }
            let allowed = if allowed_parts.is_empty() {
                "0.0.0.0/0".to_string()
            } else {
                allowed_parts.join(",")
            };
            let mut parts = vec![format!(
                "/interface wireguard peers add interface={iface_name} public-key=\"{}\" allowed-address={allowed}",
                escape_q(&pubkey)
            )];
            if let Some(name) = msg.get_text(STD_NAME)
                && !name.is_empty()
            {
                parts.push(format!("name=\"{}\"", escape_q(&name)));
            }
            if let Some(port) = msg.get_u32(0x3F6)
                && port > 0
            {
                parts.push(format!("endpoint-port={port}"));
            }
            if let Some(ka) = msg.get_u32(0x3F2)
                && ka > 0
            {
                parts.push(format!("persistent-keepalive={ka}s"));
            }
            match guard.execute(&parts.join(" "), &session.username) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Peer not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(
                &format!("/interface wireguard peers remove {raw_id}"),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- Simple Queues ([20, 9]) & Queue Types ([20, 10]) ----

pub(crate) fn handle_simple_queues<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/simple")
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
                o.add_string(0x02, name);
                o.add_string(STD_NAME, name);
                if let Some(prio) = r.get("priority").and_then(|s| s.parse::<u32>().ok()) {
                    o.add_u32(0x56, prio);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x02)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "queue1".into());
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let default_iface = guard
                .backend()
                .list_interfaces()
                .first()
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "ether1".into());
            let prio = msg.get_u32(0x56).unwrap_or(8);
            match guard.execute(
                &format!(
                    "/queue simple add name=\"{}\" target={default_iface} max-limit=10M/10M priority={prio}",
                    escape_q(&name)
                ),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/simple");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue simple remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_queue_types<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let kind_to_code = |k: &str| -> u32 {
        match k {
            "pfifo" => 0,
            "bfifo" => 1,
            "sfq" => 2,
            "pcq" => 4,
            "fq-codel" => 6,
            "cake" => 7,
            _ => 6,
        }
    };
    let code_to_kind = |c: u32| -> &'static str {
        match c {
            0 => "pfifo",
            1 => "bfifo",
            2 => "sfq",
            4 => "pcq",
            7 => "cake",
            _ => "fq-codel",
        }
    };
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/type")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let kind = r.get("kind").map(String::as_str).unwrap_or("fq-codel");
                o.add_u32(STD_ID, id);
                o.add_string(0x16, name);
                o.add_string(STD_NAME, name);
                o.add_u32(0x15, kind_to_code(kind));
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x16).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing queue type name");
            };
            let kind = msg.get_u32(0x15).map(code_to_kind).unwrap_or("fq-codel");
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/queue type add name=\"{}\" kind={kind}", escape_q(&name)),
                &session.username,
            ) {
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
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing queue type id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/type");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Queue type not found");
            };
            let raw_id = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) = guard.execute(&format!("/queue type remove {raw_id}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ---- NTP Client ([47, 1]) ----

pub(crate) fn handle_ntp_client<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .backend()
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let enabled = row.get("enabled").map(String::as_str) == Some("yes");
            let status_code = match row.get("status").map(String::as_str).unwrap_or("stopped") {
                "synchronized" => 2,
                "waiting" => 1,
                _ => 0,
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, enabled);
            rep.add_u32(0x01, 0); // unicast
            rep.add_u32(0x03, status_code);
            rep.add_u32(0x65, if status_code == 2 { 2 } else { 0 });
            rep
        }
        STD_ITEM_SET => {
            let mut parts = vec!["/system ntp client set".to_string()];
            if let Some(en) = msg.get_bool(0x04) {
                parts.push(format!("enabled={}", if en { "yes" } else { "no" }));
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => base_reply(msg),
    }
}
