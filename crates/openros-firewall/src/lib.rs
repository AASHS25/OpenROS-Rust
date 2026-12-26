//! RouterOS-compatible `nftables` translator and atomic applier for OpenROS-Rust.
//!
//! Mirrors the safety and semantics of OpenROS's firewall design:
//! - Only manages two dedicated tables (`inet openros` and `ip openros_nat`) — never runs
//!   `flush ruleset`.
//! - Validates every rule parameter before emitting any `nft` syntax.
//! - Supports `filter`, `nat`, `mangle`, `raw`, `address-list`, connection tracking
//!   (`established,related,untracked,invalid,new`), and `interface-list` (`include`/`exclude`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

use openros_sys::{FirewallRuleRecord, StateSnapshot};

/// Encode an address-list name into a safe nftables set identifier (`addr_<hex>`).
pub fn address_list_set_name(list_name: &str) -> Result<String, String> {
    if list_name.is_empty() || list_name.len() > 64 {
        return Err(format!("invalid address-list name '{list_name}'"));
    }
    let hex: String = list_name
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("addr_{hex}"))
}

fn split_negation(raw: &str) -> (bool, &str) {
    if let Some(rest) = raw.strip_prefix('!') {
        (true, rest)
    } else {
        (false, raw)
    }
}

fn validate_iface_name(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!("invalid interface name '{name}'"));
    }
    Ok(name)
}

fn validate_ipv4_or_cidr_or_range(raw: &str) -> Result<String, String> {
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_s).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid IPv4 prefix '{raw}'"))?;
        if pfx > 32 {
            return Err(format!("IPv4 prefix out of range '{raw}'"));
        }
        return Ok(format!("{ip}/{pfx}"));
    }
    if let Some((start_s, end_s)) = raw.split_once('-') {
        let start =
            Ipv4Addr::from_str(start_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        let end = Ipv4Addr::from_str(end_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        if u32::from(end) < u32::from(start) {
            return Err(format!("IPv4 range '{raw}' ends before it starts"));
        }
        return Ok(format!("{start}-{end}"));
    }
    let ip = Ipv4Addr::from_str(raw).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
    Ok(ip.to_string())
}

fn resolve_protocol(raw: &str) -> Result<(bool, String, Option<&'static str>), String> {
    let (neg, val) = split_negation(raw);
    let lower = val.to_ascii_lowercase();
    let (nft_proto, port_proto) = match lower.as_str() {
        "tcp" | "6" => ("tcp".to_string(), Some("tcp")),
        "udp" | "17" => ("udp".to_string(), Some("udp")),
        "icmp" | "1" => ("icmp".to_string(), None),
        "sctp" | "132" => ("sctp".to_string(), Some("sctp")),
        "dccp" | "33" => ("dccp".to_string(), Some("dccp")),
        "gre" | "47" => ("gre".to_string(), None),
        "ipsec-esp" | "esp" | "50" => ("esp".to_string(), None),
        "ipsec-ah" | "ah" | "51" => ("ah".to_string(), None),
        "ospf" | "89" => ("89".to_string(), None),
        "vrrp" | "112" => ("112".to_string(), None),
        other => {
            let num: u8 = other
                .parse()
                .map_err(|_| format!("unsupported protocol '{raw}'"))?;
            (num.to_string(), None)
        }
    };
    Ok((neg, nft_proto, port_proto))
}

fn format_ports(raw: &str) -> Result<(bool, String), String> {
    let (neg, val) = split_negation(raw);
    let mut parts = Vec::new();
    for item in val.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(format!("invalid port specification '{raw}'"));
        }
        if let Some((a, b)) = item.split_once('-') {
            let p1: u16 = a.parse().map_err(|_| format!("invalid port '{a}'"))?;
            let p2: u16 = b.parse().map_err(|_| format!("invalid port '{b}'"))?;
            if p1 == 0 || p2 < p1 {
                return Err(format!("invalid port range '{item}'"));
            }
            parts.push(format!("{p1}-{p2}"));
        } else {
            let p: u16 = item.parse().map_err(|_| format!("invalid port '{item}'"))?;
            if p == 0 {
                return Err(format!("invalid port '{item}'"));
            }
            parts.push(p.to_string());
        }
    }
    if parts.is_empty() {
        return Err(format!("empty port specification '{raw}'"));
    }
    let expr = if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!("{{ {} }}", parts.join(", "))
    };
    Ok((neg, expr))
}

/// Resolve all member interfaces of an interface list, honoring `include` and `exclude` lists.
pub fn resolve_interface_list(
    state: &StateSnapshot,
    list_name: &str,
) -> Result<Vec<String>, String> {
    let mut visited = BTreeSet::new();
    let set = resolve_list_recursive(state, list_name, &mut visited)?;
    Ok(set.into_iter().collect())
}

fn resolve_list_recursive(
    state: &StateSnapshot,
    list_name: &str,
    visited: &mut BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    match list_name {
        "all" => return Ok(state.interfaces.iter().map(|i| i.name.clone()).collect()),
        "none" => return Ok(BTreeSet::new()),
        _ => {}
    }
    if !visited.insert(list_name.to_string()) {
        return Ok(BTreeSet::new());
    }
    let list_def = state
        .interface_lists
        .iter()
        .find(|l| l.name == list_name)
        .ok_or_else(|| format!("unknown interface list '{list_name}'"))?;

    let mut members: BTreeSet<String> = state
        .interface_list_members
        .iter()
        .filter(|m| m.list == list_name)
        .map(|m| m.interface.clone())
        .collect();

    if !list_def.include.is_empty() {
        for inc in list_def
            .include
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            members.extend(resolve_list_recursive(state, inc, visited)?);
        }
    }
    if !list_def.exclude.is_empty() {
        for exc in list_def
            .exclude
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let excluded = resolve_list_recursive(state, exc, visited)?;
            for e in excluded {
                members.remove(&e);
            }
        }
    }
    visited.remove(list_name);
    Ok(members)
}

fn format_ct_state(raw: &str) -> Result<String, String> {
    let (neg, val) = split_negation(raw);
    let mut states = Vec::new();
    for s in val.split(',').map(str::trim) {
        match s {
            "established" | "related" | "new" | "invalid" | "untracked" => states.push(s),
            _ => return Err(format!("invalid connection-state '{s}'")),
        }
    }
    if states.is_empty() {
        return Err("connection-state cannot be empty".into());
    }
    let op = if neg { "!= " } else { "" };
    if states.len() == 1 {
        Ok(format!("ct state {op}{}", states[0]))
    } else {
        Ok(format!("ct state {op}{{ {} }}", states.join(", ")))
    }
}

fn compile_rule_expr(
    rule: &FirewallRuleRecord,
    state: &StateSnapshot,
    defined_sets: &BTreeSet<String>,
) -> Result<String, String> {
    let mut terms: Vec<String> = Vec::new();

    if let Some(cs) = rule.params.get("connection-state") {
        if rule.table == "raw" {
            return Err("connection-state is not valid in raw table".into());
        }
        terms.push(format_ct_state(cs)?);
    }

    if let Some(in_if) = rule.params.get("in-interface") {
        let (neg, name) = split_negation(in_if);
        validate_iface_name(name)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("iifname {op}\"{name}\""));
    }
    if let Some(out_if) = rule.params.get("out-interface") {
        let (neg, name) = split_negation(out_if);
        validate_iface_name(name)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("oifname {op}\"{name}\""));
    }

    if let Some(in_list) = rule.params.get("in-interface-list") {
        let (neg, list_name) = split_negation(in_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("iifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            // Matching an empty list can never match any packet
            terms.push("meta iifname \"__openros_never__\"".into());
        }
    }
    if let Some(out_list) = rule.params.get("out-interface-list") {
        let (neg, list_name) = split_negation(out_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("oifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            terms.push("meta oifname \"__openros_never__\"".into());
        }
    }

    let mut port_proto: Option<&'static str> = None;
    if let Some(proto_raw) = rule.params.get("protocol") {
        let (neg, nft_proto, pp) = resolve_protocol(proto_raw)?;
        port_proto = if neg { None } else { pp };
        let op = if neg { "!= " } else { "" };
        terms.push(format!("meta l4proto {op}{nft_proto}"));
    }

    if let Some(src) = rule.params.get("src-address") {
        let (neg, val) = split_negation(src);
        let clean = validate_ipv4_or_cidr_or_range(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip saddr {op}{clean}"));
    }
    if let Some(dst) = rule.params.get("dst-address") {
        let (neg, val) = split_negation(dst);
        let clean = validate_ipv4_or_cidr_or_range(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip daddr {op}{clean}"));
    }

    if let Some(sal) = rule.params.get("src-address-list") {
        let (neg, name) = split_negation(sal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip saddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip saddr 255.255.255.255/32 ip saddr != 255.255.255.255/32".into());
        }
    }
    if let Some(dal) = rule.params.get("dst-address-list") {
        let (neg, name) = split_negation(dal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip daddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip daddr 255.255.255.255/32 ip daddr != 255.255.255.255/32".into());
        }
    }

    for (key, nft_field) in [("src-port", "sport"), ("dst-port", "dport")] {
        if let Some(p_raw) = rule.params.get(key) {
            let proto = port_proto
                .ok_or_else(|| format!("'{key}' requires protocol=tcp, udp, sctp, or dccp"))?;
            let (neg, expr) = format_ports(p_raw)?;
            let op = if neg { "!= " } else { "" };
            terms.push(format!("{proto} {nft_field} {op}{expr}"));
        }
    }

    terms.push("counter".into());

    let action_expr = match (rule.table.as_str(), rule.action.as_str()) {
        (_, "accept") => "accept".to_string(),
        ("filter" | "mangle" | "raw", "drop") => "drop".to_string(),
        ("filter", "reject") => match rule.params.get("reject-with").map(String::as_str) {
            Some("tcp-reset") => "reject with tcp reset".to_string(),
            Some("icmp-admin-prohibited") => "reject with icmp type admin-prohibited".to_string(),
            Some("icmp-host-unreachable") => "reject with icmp type host-unreachable".to_string(),
            Some("icmp-network-unreachable") => "reject with icmp type net-unreachable".to_string(),
            _ => "reject with icmp type port-unreachable".to_string(),
        },
        ("filter", "fasttrack-connection") => "accept".to_string(),
        ("nat", "masquerade") => "masquerade".to_string(),
        ("nat", "src-nat") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("src-nat requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("snat to {clean}:{port_expr}")
            } else {
                format!("snat to {clean}")
            }
        }
        ("nat", "dst-nat") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("dst-nat requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("dnat to {clean}:{port_expr}")
            } else {
                format!("dnat to {clean}")
            }
        }
        ("nat", "redirect") => {
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("redirect to :{port_expr}")
            } else {
                "redirect".to_string()
            }
        }
        ("raw", "notrack") => "notrack".to_string(),
        ("mangle", "change-mss") => {
            let mss = rule
                .params
                .get("new-mss")
                .ok_or("change-mss requires new-mss")?;
            if mss == "clamp-to-pmtu" {
                "tcp option maxseg size set rt mtu".to_string()
            } else {
                let n: u16 = mss
                    .parse()
                    .map_err(|_| format!("invalid new-mss '{mss}'"))?;
                format!("tcp option maxseg size set {n}")
            }
        }
        (_, "log") => {
            let prefix = rule
                .params
                .get("log-prefix")
                .map(|s| s.replace('"', ""))
                .unwrap_or_else(|| "openros".into());
            format!("log prefix \"{prefix}: \"")
        }
        (_, "return") => "return".to_string(),
        (_, "passthrough") => String::new(),
        (table, action) => {
            return Err(format!(
                "unsupported firewall action '{action}' in table '{table}'"
            ));
        }
    };
    if !action_expr.is_empty() {
        terms.push(action_expr);
    }

    let safe_id = rule.id.replace('"', "");
    terms.push(format!("comment \"{safe_id}\""));
    Ok(terms.join(" "))
}

/// Render a complete atomic `nftables` script managing only `inet openros` and `ip openros_nat`.
pub fn render_nftables(state: &StateSnapshot) -> Result<String, String> {
    let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &state.address_lists {
        if entry.disabled {
            continue;
        }
        let set_id = address_list_set_name(&entry.list)?;
        let elem = validate_ipv4_or_cidr_or_range(&entry.address)?;
        sets.entry(set_id).or_default().push(elem);
    }
    let defined_sets: BTreeSet<String> = sets.keys().cloned().collect();

    let mut out = String::new();
    out.push_str("# Generated atomically by OpenROS-Rust\n");
    out.push_str("table inet openros\n");
    out.push_str("delete table inet openros\n");
    out.push_str("table ip openros_nat\n");
    out.push_str("delete table ip openros_nat\n\n");

    // 1. inet openros (sets, raw, mangle, filter)
    out.push_str("table inet openros {\n");
    for (set_id, elems) in &sets {
        out.push_str(&format!("  set {set_id} {{\n"));
        out.push_str("    type ipv4_addr\n");
        out.push_str("    flags interval\n");
        if !elems.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("  }\n");
    }

    let inet_chains: &[(&str, &str, &str, &str, i32)] = &[
        ("raw", "prerouting", "raw_prerouting", "filter", -300),
        ("raw", "output", "raw_output", "filter", -300),
        ("mangle", "prerouting", "mangle_prerouting", "filter", -150),
        ("mangle", "input", "mangle_input", "filter", -150),
        ("mangle", "forward", "mangle_forward", "filter", -150),
        ("mangle", "output", "mangle_output", "route", -150),
        (
            "mangle",
            "postrouting",
            "mangle_postrouting",
            "filter",
            -150,
        ),
        ("filter", "input", "input", "filter", 0),
        ("filter", "forward", "forward", "filter", 0),
        ("filter", "output", "output", "filter", 0),
    ];

    for &(table, ros_chain, nft_chain, kind, prio) in inet_chains {
        out.push_str(&format!("  chain {nft_chain} {{\n"));
        out.push_str(&format!(
            "    type {kind} hook {ros_chain} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == table && r.chain == ros_chain)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n\n");

    // 2. ip openros_nat (dstnat, srcnat, input, output)
    out.push_str("table ip openros_nat {\n");
    let nat_chains: &[(&str, &str, i32)] = &[
        ("dstnat", "prerouting", -100),
        ("srcnat", "postrouting", 100),
        ("input", "input", 100),
        ("output", "output", -100),
    ];
    for &(ros_chain, hook, prio) in nat_chains {
        out.push_str(&format!("  chain {ros_chain} {{\n"));
        out.push_str(&format!(
            "    type nat hook {hook} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == "nat" && r.chain == ros_chain)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");

    Ok(out)
}

/// Atomically apply the rendered `nftables` script via `nft -f -` on Linux.
/// Returns the applied script on success.
pub fn apply_nftables(state: &StateSnapshot) -> Result<String, String> {
    let script = render_nftables(state)?;
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = match Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Minimal rootfs without userspace `nft` binary: keep rules persisted & exportable.
                return Ok(script);
            }
            Err(e) => return Err(format!("failed to spawn nft: {e}")),
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed to write nft script: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on nft: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nft apply failed: {}", stderr.trim()));
        }
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::{MockBackend, SystemBackend};

    #[test]
    fn renders_filter_nat_conntrack_and_interface_list_include_exclude() {
        let mut backend = MockBackend::new();
        backend
            .add_interface_list("ALL_LAN".into(), "all".into(), "WAN".into(), String::new())
            .unwrap();
        backend
            .add_interface_list("WAN".into(), String::new(), String::new(), String::new())
            .unwrap();
        backend
            .add_interface_list_member("WAN".into(), "ether1".into(), String::new())
            .unwrap();
        backend
            .add_address_list("mgmt".into(), "192.168.88.0/24".into(), String::new())
            .unwrap();

        let mut p1 = BTreeMap::new();
        p1.insert(
            "connection-state".into(),
            "established,related,untracked".into(),
        );
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "accept".into(),
                p1,
                String::new(),
            )
            .unwrap();

        let mut p2 = BTreeMap::new();
        p2.insert("in-interface-list".into(), "WAN".into());
        p2.insert("src-address-list".into(), "!mgmt".into());
        backend
            .add_firewall_rule("filter", "forward".into(), "drop".into(), p2, String::new())
            .unwrap();

        let mut p3 = BTreeMap::new();
        p3.insert("out-interface-list".into(), "WAN".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                p3,
                String::new(),
            )
            .unwrap();

        let mut p4 = BTreeMap::new();
        p4.insert("in-interface-list".into(), "ALL_LAN".into());
        p4.insert("protocol".into(), "tcp".into());
        p4.insert("dst-port".into(), "80,443".into());
        backend
            .add_firewall_rule("filter", "input".into(), "accept".into(), p4, String::new())
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("table inet openros {"));
        assert!(script.contains("table ip openros_nat {"));
        assert!(script.contains("ct state { established, related, untracked } counter accept"));
        assert!(script.contains("iifname { \"ether1\" } ip saddr != @addr_6d676d74 counter drop"));
        assert!(script.contains("oifname { \"ether1\" } counter masquerade"));
        // ALL_LAN = all - WAN = { ether2 }
        assert!(script.contains(
            "iifname { \"ether2\" } meta l4proto tcp tcp dport { 80, 443 } counter accept"
        ));
    }

    #[test]
    fn rejects_conntrack_in_raw_and_ports_without_l4_protocol() {
        let mut backend = MockBackend::new();
        let mut raw_params = BTreeMap::new();
        raw_params.insert("connection-state".into(), "established".into());
        backend
            .add_firewall_rule(
                "raw",
                "prerouting".into(),
                "drop".into(),
                raw_params,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend.snapshot()).is_err());

        let mut backend2 = MockBackend::new();
        let mut bad_port = BTreeMap::new();
        bad_port.insert("dst-port".into(), "443".into());
        backend2
            .add_firewall_rule(
                "filter",
                "input".into(),
                "accept".into(),
                bad_port,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend2.snapshot()).is_err());
    }
}
