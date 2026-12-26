//! Dynamic routing (FRR: BGP, OSPF, BFD, Routing Filters, RPKI) and MPLS orchestration.
//!
//! Mirrors OpenROS `openros_routing.py` & `openros_mpls.py`:
//! - Renders a managed block (`! BEGIN OpenROS managed routing` … `! END OpenROS managed routing`)
//!   inside `/etc/frr/frr.conf`, preserving any manual administrator lines outside the block.
//! - Referencing a non-existent routing filter chain explicitly emits a deny-all `route-map`
//!   so routes are never accidentally leaked.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const BEGIN_MARKER: &str = "! BEGIN OpenROS managed routing\n";
pub const END_MARKER: &str = "! END OpenROS managed routing\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpConnection {
    pub name: String,
    pub local_as: u32,
    pub remote_as: u32,
    pub remote_address: String,
    #[serde(default)]
    pub router_id: String,
    #[serde(default)]
    pub input_filter: String,
    #[serde(default)]
    pub output_filter: String,
    #[serde(default)]
    pub use_bfd: bool,
    #[serde(default)]
    pub redistribute_static: bool,
    #[serde(default)]
    pub redistribute_connected: bool,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfArea {
    pub name: String,
    pub area_id: String,
    pub networks: Vec<String>,
    #[serde(default)]
    pub passive_interfaces: Vec<String>,
    #[serde(default)]
    pub redistribute_static: bool,
    #[serde(default)]
    pub router_id: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingFilterRule {
    pub chain: String,
    pub prefix: String,
    pub action: String, // "accept" | "reject"
    #[serde(default)]
    pub local_pref: Option<u32>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BfdConfig {
    pub interface: String,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpkiCache {
    pub address: String,
    pub port: u16,
    pub preference: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLdpConfig {
    pub router_id: String,
    pub interfaces: Vec<String>,
    pub transport_address: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub bgp: Vec<BgpConnection>,
    #[serde(default)]
    pub ospf: Vec<OspfArea>,
    #[serde(default)]
    pub filters: Vec<RoutingFilterRule>,
    #[serde(default)]
    pub bfd: Vec<BfdConfig>,
    #[serde(default)]
    pub rpki: Vec<RpkiCache>,
    #[serde(default)]
    pub mpls_ldp: Option<MplsLdpConfig>,
}

fn validate_label(name: &str, what: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("invalid {what} name '{name}'"));
    }
    Ok(())
}

/// Render the managed FRR configuration block (`frr.conf` syntax).
pub fn render_frr_config(cfg: &RoutingConfig) -> Result<String, String> {
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);

    // 1. Collect all filter chains (both defined and referenced by BGP)
    let mut chains: BTreeSet<String> = BTreeSet::new();
    for f in &cfg.filters {
        if !f.disabled {
            validate_label(&f.chain, "routing filter chain")?;
            chains.insert(f.chain.clone());
        }
    }
    for b in &cfg.bgp {
        if b.disabled {
            continue;
        }
        if !b.input_filter.is_empty() {
            validate_label(&b.input_filter, "BGP input-filter")?;
            chains.insert(b.input_filter.clone());
        }
        if !b.output_filter.is_empty() {
            validate_label(&b.output_filter, "BGP output-filter")?;
            chains.insert(b.output_filter.clone());
        }
    }

    // 2. Emit prefix-lists & route-maps (non-existent chain => explicit deny-all)
    for chain in &chains {
        let mut seq = 10u32;
        let mut has_rules = false;
        for r in cfg
            .filters
            .iter()
            .filter(|r| !r.disabled && r.chain == *chain)
        {
            has_rules = true;
            let pl_name = format!("OROS_PL_{chain}_{seq}");
            out.push_str(&format!(
                "ip prefix-list {pl_name} seq 5 permit {}\n",
                r.prefix
            ));
            let perm = match r.action.as_str() {
                "accept" => "permit",
                "reject" => "deny",
                other => return Err(format!("invalid routing filter action '{other}'")),
            };
            out.push_str(&format!("route-map {chain} {perm} {seq}\n"));
            out.push_str(&format!(" match ip address prefix-list {pl_name}\n"));
            if let Some(lp) = r.local_pref {
                out.push_str(&format!(" set local-preference {lp}\n"));
            }
            out.push_str("exit\n");
            seq += 10;
        }
        if !has_rules {
            // OpenROS policy: a referenced chain that does not exist rejects every route
            out.push_str(&format!("route-map {chain} deny 10\nexit\n"));
        }
    }

    // 3. BFD
    if !cfg.bfd.is_empty() {
        out.push_str("bfd\n");
        for b in &cfg.bfd {
            out.push_str(&format!(" profile oros_{}\n", b.interface));
            out.push_str(&format!("  transmit-interval {}\n", b.min_tx_ms));
            out.push_str(&format!("  receive-interval {}\n", b.min_rx_ms));
            out.push_str(&format!("  detect-multiplier {}\n", b.multiplier));
            out.push_str(" exit\n");
        }
        out.push_str("exit\n");
    }

    // 4. RPKI
    if !cfg.rpki.is_empty() {
        out.push_str("rpki\n");
        for r in &cfg.rpki {
            IpAddr::from_str(&r.address)
                .map_err(|_| format!("invalid RPKI cache address '{}'", r.address))?;
            out.push_str(&format!(
                " rpki cache {} {} preference {}\n",
                r.address, r.port, r.preference
            ));
        }
        out.push_str("exit\n");
    }

    // 5. BGP
    for b in cfg.bgp.iter().filter(|b| !b.disabled) {
        if b.local_as == 0 || b.remote_as == 0 {
            return Err(format!(
                "BGP connection '{}' requires non-zero AS numbers",
                b.name
            ));
        }
        IpAddr::from_str(&b.remote_address)
            .map_err(|_| format!("invalid BGP remote-address '{}'", b.remote_address))?;
        out.push_str(&format!("router bgp {}\n", b.local_as));
        if !b.router_id.is_empty() {
            Ipv4Addr::from_str(&b.router_id)
                .map_err(|_| format!("invalid BGP router-id '{}'", b.router_id))?;
            out.push_str(&format!(" bgp router-id {}\n", b.router_id));
        }
        out.push_str(&format!(
            " neighbor {} remote-as {}\n",
            b.remote_address, b.remote_as
        ));
        if b.use_bfd {
            out.push_str(&format!(" neighbor {} bfd\n", b.remote_address));
        }
        out.push_str(" address-family ipv4 unicast\n");
        if b.redistribute_static {
            out.push_str("  redistribute static\n");
        }
        if b.redistribute_connected {
            out.push_str("  redistribute connected\n");
        }
        if !b.input_filter.is_empty() {
            out.push_str(&format!(
                "  neighbor {} route-map {} in\n",
                b.remote_address, b.input_filter
            ));
        }
        if !b.output_filter.is_empty() {
            out.push_str(&format!(
                "  neighbor {} route-map {} out\n",
                b.remote_address, b.output_filter
            ));
        }
        out.push_str(" exit-address-family\n");
        out.push_str("exit\n");
    }

    // 6. OSPF
    for o in cfg.ospf.iter().filter(|o| !o.disabled) {
        Ipv4Addr::from_str(&o.area_id)
            .map_err(|_| format!("invalid OSPF area-id '{}'", o.area_id))?;
        out.push_str("router ospf\n");
        if !o.router_id.is_empty() {
            Ipv4Addr::from_str(&o.router_id)
                .map_err(|_| format!("invalid OSPF router-id '{}'", o.router_id))?;
            out.push_str(&format!(" ospf router-id {}\n", o.router_id));
        }
        for net in &o.networks {
            out.push_str(&format!(" network {net} area {}\n", o.area_id));
        }
        for p in &o.passive_interfaces {
            out.push_str(&format!(" passive-interface {p}\n"));
        }
        if o.redistribute_static {
            out.push_str(" redistribute static\n");
        }
        out.push_str("exit\n");
    }

    // 7. MPLS LDP
    if let Some(ldp) = &cfg.mpls_ldp
        && !ldp.disabled
    {
        Ipv4Addr::from_str(&ldp.router_id)
            .map_err(|_| format!("invalid MPLS LDP router-id '{}'", ldp.router_id))?;
        out.push_str("mpls ldp\n");
        out.push_str(&format!(" router-id {}\n", ldp.router_id));
        out.push_str(" address-family ipv4\n");
        out.push_str(&format!(
            "  discovery transport-address {}\n",
            ldp.transport_address
        ));
        for iface in &ldp.interfaces {
            out.push_str(&format!("  interface {iface}\n"));
        }
        out.push_str(" exit-address-family\n");
        out.push_str("exit\n");
    }

    out.push_str(END_MARKER);
    Ok(out)
}

/// Splice the managed OpenROS routing block into an existing `frr.conf`, preserving manual lines.
pub fn merge_managed_frr_block(existing: &str, managed_block: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(BEGIN_MARKER), existing.find(END_MARKER))
        && start <= end
    {
        let mut out = String::new();
        out.push_str(&existing[..start]);
        out.push_str(managed_block);
        out.push_str(&existing[end + END_MARKER.len()..]);
        return out;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(managed_block);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_bgp_ospf_mpls_and_denies_missing_filter_chain() {
        let cfg = RoutingConfig {
            bgp: vec![BgpConnection {
                name: "isp1".into(),
                local_as: 65001,
                remote_as: 65002,
                remote_address: "198.51.100.1".into(),
                router_id: "10.255.0.1".into(),
                input_filter: "isp-in".into(),
                output_filter: "missing-out".into(),
                use_bfd: true,
                redistribute_static: true,
                redistribute_connected: false,
                disabled: false,
            }],
            ospf: vec![OspfArea {
                name: "backbone".into(),
                area_id: "0.0.0.0".into(),
                networks: vec!["10.0.0.0/24".into()],
                passive_interfaces: vec!["ether2".into()],
                redistribute_static: false,
                router_id: "10.255.0.1".into(),
                disabled: false,
            }],
            filters: vec![RoutingFilterRule {
                chain: "isp-in".into(),
                prefix: "0.0.0.0/0".into(),
                action: "accept".into(),
                local_pref: Some(200),
                disabled: false,
            }],
            bfd: vec![BfdConfig {
                interface: "ether1".into(),
                min_tx_ms: 300,
                min_rx_ms: 300,
                multiplier: 3,
            }],
            rpki: vec![RpkiCache {
                address: "10.0.0.53".into(),
                port: 3323,
                preference: 1,
            }],
            mpls_ldp: Some(MplsLdpConfig {
                router_id: "10.255.0.1".into(),
                interfaces: vec!["ether1".into()],
                transport_address: "10.255.0.1".into(),
                disabled: false,
            }),
        };

        let block = render_frr_config(&cfg).unwrap();
        assert!(block.contains("router bgp 65001"));
        assert!(block.contains("neighbor 198.51.100.1 remote-as 65002"));
        assert!(block.contains("neighbor 198.51.100.1 bfd"));
        assert!(block.contains("redistribute static"));
        assert!(block.contains("route-map isp-in permit 10"));
        assert!(block.contains("set local-preference 200"));
        // Referenced non-existent chain must explicitly deny all
        assert!(block.contains("route-map missing-out deny 10"));
        assert!(block.contains("router ospf"));
        assert!(block.contains("mpls ldp"));

        let existing = "hostname custom-rtr\n! manual note\n";
        let merged = merge_managed_frr_block(existing, &block);
        assert!(merged.starts_with("hostname custom-rtr\n! manual note\n"));
        let replaced = merge_managed_frr_block(
            &merged,
            "! BEGIN OpenROS managed routing\n! END OpenROS managed routing\n",
        );
        assert!(replaced.contains("hostname custom-rtr"));
        assert!(!replaced.contains("router bgp 65001"));
    }
}
