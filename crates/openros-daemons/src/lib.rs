//! High-performance async Rust L2/L3 network daemons for OpenROS-Rust.
//!
//! Replaces heavy Python daemons with low-memory `tokio`-based implementations:
//! - [`eoip`]: EoIP (IP proto 47) & EoIPv6 (next header 97) wire codec, keepalive & tunnel state
//! - [`mndp`]: MikroTik Neighbor Discovery Protocol (UDP 5678, opt-in per interface)
//! - [`rstpd`]: IEEE 802.1w RSTP / 802.1s MSTP BPDU codec & rapid-convergence bridge state machine
//! - [`mvrpd`]: IEEE 802.1ak MVRP PDU codec & dynamic VLAN registrar
//! - [`scheduler`]: Precision `/system scheduler` interval parser & async job runner
//! - [`dns_proxy`]: RFC 1035 DNS caching forwarder with static records, adlist blocking & UDP server

pub mod dns_proxy;
pub mod eoip;
pub mod mndp;
pub mod mvrpd;
pub mod rstpd;
pub mod scheduler;
