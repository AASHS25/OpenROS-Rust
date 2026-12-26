//! Typed RouterOS-compatible data model, menu registry, and 7.24.8 schema loader.

pub mod schema;

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Typed property value matching RouterOS 7.x semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Ip(IpAddr),
    Cidr { addr: IpAddr, prefix: u8 },
    List(Vec<String>),
}

impl Value {
    pub fn parse_bool(raw: &str) -> Option<bool> {
        match raw.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" | "on" => Some(true),
            "no" | "false" | "0" | "off" => Some(false),
            _ => None,
        }
    }

    pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
        let (ip_s, pfx_s) = raw.split_once('/')?;
        let addr = IpAddr::from_str(ip_s).ok()?;
        let prefix: u8 = pfx_s.parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix <= max {
            Some((addr, prefix))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Str(s) => write!(f, "{s}"),
            Value::Int(n) => write!(f, "{n}"),
            Value::Bool(b) => write!(f, "{}", if *b { "yes" } else { "no" }),
            Value::Ip(ip) => write!(f, "{ip}"),
            Value::Cidr { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Value::List(items) => write!(f, "{}", items.join(",")),
        }
    }
}

/// A single row/item in a RouterOS menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub flags: String,
    pub fields: BTreeMap<String, Value>,
}

impl Item {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            flags: String::new(),
            fields: BTreeMap::new(),
        }
    }

    pub fn with_flags(mut self, flags: impl Into<String>) -> Self {
        self.flags = flags.into();
        self
    }

    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.fields.insert(key.into(), value);
        self
    }

    pub fn get_display(&self, key: &str) -> String {
        self.fields
            .get(key)
            .map(ToString::to_string)
            .unwrap_or_default()
    }
}

/// Menu metadata used for path resolution, completion, and table rendering.
#[derive(Debug, Clone)]
pub struct MenuSpec {
    pub path: &'static str,
    pub singleton: bool,
    pub columns: &'static [&'static str],
    pub verbs: &'static [&'static str],
    pub description: &'static str,
}

/// Core RouterOS 7.x menu definitions for the MVP.
pub const MENUS: &[MenuSpec] = &[
    MenuSpec {
        path: "system/identity",
        singleton: true,
        columns: &["name"],
        verbs: &["print", "set", "export"],
        description: "Router host identity",
    },
    MenuSpec {
        path: "system/resource",
        singleton: true,
        columns: &[
            "version",
            "kernel",
            "architecture",
            "uptime",
            "free-memory",
            "total-memory",
            "cpu-count",
        ],
        verbs: &["print"],
        description: "Hardware and kernel resource status",
    },
    MenuSpec {
        path: "interface",
        singleton: false,
        columns: &["name", "type", "mtu", "mac-address", "disabled"],
        verbs: &["print", "enable", "disable", "set", "export"],
        description: "Network interfaces",
    },
    MenuSpec {
        path: "interface/list",
        singleton: false,
        columns: &["name", "include", "exclude", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "Interface lists for firewall matching",
    },
    MenuSpec {
        path: "interface/list/member",
        singleton: false,
        columns: &["list", "interface", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "Interface list members",
    },
    MenuSpec {
        path: "interface/eoip",
        singleton: false,
        columns: &[
            "name",
            "remote-address",
            "tunnel-id",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Ethernet over IP (EoIP / EoIPv6) tunnels",
    },
    MenuSpec {
        path: "system/scheduler",
        singleton: false,
        columns: &["name", "interval", "on-event", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Scheduled task runner",
    },
    MenuSpec {
        path: "system/script",
        singleton: false,
        columns: &["name", "source", "run-count", "comment"],
        verbs: &["print", "add", "remove", "run", "export"],
        description: "RouterOS automation scripts",
    },
    MenuSpec {
        path: "system/backup",
        singleton: true,
        columns: &["name"],
        verbs: &["save", "load", "verify"],
        description: "Encrypted binary router configuration backups",
    },
    MenuSpec {
        path: "routing/bgp/connection",
        singleton: false,
        columns: &[
            "name",
            "local-as",
            "remote-as",
            "remote-address",
            "disabled",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "BGP peering connections (FRR bgpd)",
    },
    MenuSpec {
        path: "routing/ospf/area",
        singleton: false,
        columns: &["name", "area-id", "disabled"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "OSPF areas (FRR ospfd)",
    },
    MenuSpec {
        path: "routing/filter/rule",
        singleton: false,
        columns: &["chain", "prefix", "action", "disabled"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Routing filter chains (FRR route-map)",
    },
    MenuSpec {
        path: "interface/wireguard",
        singleton: false,
        columns: &["name", "listen-port", "public-key", "mtu", "disabled"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "WireGuard VPN interfaces",
    },
    MenuSpec {
        path: "interface/wireguard/peers",
        singleton: false,
        columns: &[
            "interface",
            "public-key",
            "allowed-address",
            "endpoint-address",
            "disabled",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "WireGuard VPN peers",
    },
    MenuSpec {
        path: "ip/ipsec/peer",
        singleton: false,
        columns: &["name", "address", "profile", "exchange-mode", "disabled"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPsec peers (strongSwan/swanctl)",
    },
    MenuSpec {
        path: "queue/simple",
        singleton: false,
        columns: &[
            "name",
            "target",
            "max-limit",
            "priority",
            "queue",
            "disabled",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Simple traffic shaping queues (Linux tc)",
    },
    MenuSpec {
        path: "queue/tree",
        singleton: false,
        columns: &[
            "name",
            "parent",
            "packet-mark",
            "max-limit",
            "priority",
            "disabled",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Hierarchical queue trees (Linux tc HTB)",
    },
    MenuSpec {
        path: "queue/type",
        singleton: false,
        columns: &["name", "kind"],
        verbs: &["print", "add", "remove", "export"],
        description: "Queue discipline types (CAKE, FQ-CoDel, SFQ, PCQ)",
    },
    MenuSpec {
        path: "tool/torch",
        singleton: true,
        columns: &["src-address", "dst-address", "protocol", "tx", "rx"],
        verbs: &["print"],
        description: "Live per-flow traffic monitor (eBPF/XDP)",
    },
    MenuSpec {
        path: "tool/traffic-monitor",
        singleton: false,
        columns: &["name", "interface", "threshold", "trigger", "disabled"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "Interface traffic threshold monitor",
    },
    MenuSpec {
        path: "ip/address",
        singleton: false,
        columns: &["address", "interface", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 interface addresses",
    },
    MenuSpec {
        path: "ip/route",
        singleton: false,
        columns: &["dst-address", "gateway", "distance", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 static routing table",
    },
    MenuSpec {
        path: "ip/arp",
        singleton: false,
        columns: &["address", "mac-address", "interface", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "IPv4 ARP table",
    },
    MenuSpec {
        path: "ip/vrf",
        singleton: false,
        columns: &["name", "interfaces", "table", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "Virtual Routing and Forwarding instances",
    },
    MenuSpec {
        path: "ipv6/address",
        singleton: false,
        columns: &["address", "interface", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv6 interface addresses",
    },
    MenuSpec {
        path: "ipv6/route",
        singleton: false,
        columns: &["dst-address", "gateway", "distance", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv6 static routing table",
    },
    MenuSpec {
        path: "ip/firewall/filter",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-port",
            "in-interface",
            "disabled",
            "comment",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 firewall filter rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/nat",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "out-interface",
            "to-addresses",
            "disabled",
            "comment",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 firewall NAT rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/mangle",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 firewall mangle rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/raw",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 firewall raw rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/address-list",
        singleton: false,
        columns: &["list", "address", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 firewall address lists (nftables sets)",
    },
    MenuSpec {
        path: "ip/pool",
        singleton: false,
        columns: &["name", "ranges", "next-pool", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "IPv4 address pools",
    },
    MenuSpec {
        path: "ip/dhcp-client",
        singleton: false,
        columns: &["interface", "status", "address", "disabled", "comment"],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 DHCP clients",
    },
    MenuSpec {
        path: "ip/dhcp-server",
        singleton: false,
        columns: &[
            "name",
            "interface",
            "address-pool",
            "lease-time",
            "disabled",
            "comment",
        ],
        verbs: &["print", "add", "remove", "enable", "disable", "export"],
        description: "IPv4 DHCP servers (dnsmasq)",
    },
    MenuSpec {
        path: "ip/dhcp-server/network",
        singleton: false,
        columns: &["address", "gateway", "dns-server", "domain", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "IPv4 DHCP server networks",
    },
    MenuSpec {
        path: "ip/dhcp-server/lease",
        singleton: false,
        columns: &["address", "mac-address", "server", "disabled", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "IPv4 DHCP static leases",
    },
    MenuSpec {
        path: "ip/dns",
        singleton: true,
        columns: &["servers", "allow-remote-requests"],
        verbs: &["print", "set", "export"],
        description: "DNS resolver and forwarder settings",
    },
    MenuSpec {
        path: "ip/dns/static",
        singleton: false,
        columns: &["name", "address", "type", "disabled", "comment"],
        verbs: &["print", "add", "remove", "export"],
        description: "Static DNS host records",
    },
    MenuSpec {
        path: "safe-mode",
        singleton: true,
        columns: &["active", "owner"],
        verbs: &["print", "take", "release", "rollback"],
        description: "Transactional configuration Safe Mode",
    },
];

/// Resolve an unambiguous prefix against candidate names (RouterOS style).
/// Example: `resolve_prefix("pr", &["print", "ping"])` -> `Err(ambiguous)`
/// Example: `resolve_prefix("add", &["address", "arp"])` -> `Ok("address")`
pub fn resolve_prefix<'a>(token: &str, candidates: &[&'a str]) -> Result<&'a str, String> {
    if let Some(&exact) = candidates.iter().find(|&&c| c == token) {
        return Ok(exact);
    }
    let matches: Vec<&'a str> = candidates
        .iter()
        .copied()
        .filter(|c| c.starts_with(token))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("unknown token '{token}'")),
        _ => Err(format!(
            "ambiguous token '{token}' (matches: {})",
            matches.join(", ")
        )),
    }
}

pub fn find_menu(path: &str) -> Option<&'static MenuSpec> {
    MENUS.iter().find(|m| m.path == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bool_and_cidr() {
        assert_eq!(Value::parse_bool("yes"), Some(true));
        assert_eq!(Value::parse_bool("NO"), Some(false));
        assert_eq!(Value::parse_bool("1"), Some(true));
        assert_eq!(Value::parse_bool("off"), Some(false));
        assert_eq!(Value::parse_bool("maybe"), None);

        let (ip, pfx) = Value::parse_cidr("192.168.88.1/24").unwrap();
        assert_eq!(ip.to_string(), "192.168.88.1");
        assert_eq!(pfx, 24);
        assert!(Value::parse_cidr("192.168.88.1/33").is_none());

        let (ip6, pfx6) = Value::parse_cidr("2001:db8::1/64").unwrap();
        assert_eq!(ip6.to_string(), "2001:db8::1");
        assert_eq!(pfx6, 64);
        assert!(Value::parse_cidr("2001:db8::1/129").is_none());
    }

    #[test]
    fn resolves_unambiguous_prefixes() {
        let cands = ["address", "arp", "firewall"];
        assert_eq!(resolve_prefix("add", &cands).unwrap(), "address");
        assert_eq!(resolve_prefix("f", &cands).unwrap(), "firewall");
        assert_eq!(resolve_prefix("arp", &cands).unwrap(), "arp");
        assert!(resolve_prefix("a", &cands).is_err());
        assert!(resolve_prefix("zzz", &cands).is_err());
    }

    #[test]
    fn item_and_value_display_work() {
        let item = Item::new("*1")
            .with_flags("R")
            .with_field("name", Value::Str("ether1".into()))
            .with_field("mtu", Value::Int(1500))
            .with_field("disabled", Value::Bool(false))
            .with_field("tags", Value::List(vec!["wan".into(), "uplink".into()]));

        assert_eq!(item.id, "*1");
        assert_eq!(item.flags, "R");
        assert_eq!(item.get_display("name"), "ether1");
        assert_eq!(item.get_display("mtu"), "1500");
        assert_eq!(item.get_display("disabled"), "no");
        assert_eq!(item.get_display("tags"), "wan,uplink");
        assert_eq!(item.get_display("missing"), "");
        assert!(find_menu("ip/address").is_some());
        assert!(find_menu("ip/nonexistent").is_none());
    }
}
