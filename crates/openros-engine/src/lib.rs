//! OpenROS-Rust core command engine:
//! - Hierarchical RouterOS path & unambiguous prefix resolution (`/ip add pr`)
//! - Stateful context navigation
//! - Transactional Safe Mode (`take`, `release`, `rollback`) with `nftables` & Netlink rollback
//! - Bounded 100-entry `undo`/`redo` history & atomic persistence via `openros-store`
//! - RouterOS-style table rendering and `/export` generation

use std::collections::BTreeMap;

use openros_model::{MENUS, MenuSpec, Value, resolve_prefix};
use openros_store::{ChangeHistory, ConfigStore};
use openros_sys::{DnsSettings, StateSnapshot, SystemBackend};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub text: String,
    pub rows: Vec<BTreeMap<String, String>>,
}

impl CommandOutput {
    pub fn empty() -> Self {
        Self {
            text: String::new(),
            rows: Vec::new(),
        }
    }

    pub fn message(msg: impl Into<String>) -> Self {
        Self {
            text: msg.into(),
            rows: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct SafeModeState {
    owner: String,
    snapshot: StateSnapshot,
}

pub struct Engine<B: SystemBackend> {
    backend: B,
    context: Vec<String>,
    safe_mode: Option<SafeModeState>,
    store: Option<ConfigStore>,
    history: ChangeHistory,
}

impl<B: SystemBackend> Engine<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            context: Vec::new(),
            safe_mode: None,
            store: None,
            history: ChangeHistory::default(),
        }
    }

    /// Create an engine backed by a persistent [`ConfigStore`], restoring saved state if present.
    pub fn with_store(mut backend: B, store: ConfigStore) -> Result<Self, String> {
        if let Some(saved) = store.load()? {
            backend.restore(saved)?;
        }
        Ok(Self {
            backend,
            context: Vec::new(),
            safe_mode: None,
            store: Some(store),
            history: ChangeHistory::default(),
        })
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn identity(&self) -> String {
        self.backend.identity()
    }

    pub fn safe_mode_active(&self) -> bool {
        self.safe_mode.is_some()
    }

    pub fn undo_len(&self) -> usize {
        self.history.undo_len()
    }

    pub fn redo_len(&self) -> usize {
        self.history.redo_len()
    }

    pub fn prompt(&self, user: &str) -> String {
        let safe_suffix = if self.safe_mode.is_some() {
            "<SAFE>"
        } else {
            ""
        };
        let ctx = if self.context.is_empty() {
            String::new()
        } else {
            format!(" /{}", self.context.join("/"))
        };
        format!("[{user}@{}]{ctx}{safe_suffix} > ", self.backend.identity())
    }

    fn persist_if_enabled(&self) -> Result<(), String> {
        if self.safe_mode.is_none()
            && let Some(store) = &self.store
        {
            store.save(&self.backend.snapshot())?;
        }
        Ok(())
    }

    /// Execute a single RouterOS command line.
    pub fn execute(&mut self, line: &str, actor: &str) -> Result<CommandOutput, String> {
        let tokens = tokenize(line)?;
        if tokens.is_empty() {
            return Ok(CommandOutput::empty());
        }

        // Global shortcuts
        match tokens[0].as_str() {
            "/" => {
                self.context.clear();
                return Ok(CommandOutput::empty());
            }
            ".." => {
                self.context.pop();
                return Ok(CommandOutput::empty());
            }
            "/export" | "export" if tokens.len() == 1 && self.context.is_empty() => {
                return Ok(CommandOutput::message(self.export_all()));
            }
            "/undo" | "undo" if tokens.len() == 1 => {
                let Some((desc, prev)) = self.history.undo(self.backend.snapshot()) else {
                    return Err("nothing to undo".into());
                };
                self.backend.restore(prev)?;
                openros_firewall::apply_nftables(&self.backend.snapshot())?;
                self.persist_if_enabled()?;
                return Ok(CommandOutput::message(format!("Undone: {desc}\n")));
            }
            "/redo" | "redo" if tokens.len() == 1 => {
                let Some((desc, next)) = self.history.redo(self.backend.snapshot()) else {
                    return Err("nothing to redo".into());
                };
                self.backend.restore(next)?;
                openros_firewall::apply_nftables(&self.backend.snapshot())?;
                self.persist_if_enabled()?;
                return Ok(CommandOutput::message(format!("Redone: {desc}\n")));
            }
            "?" | "help" => {
                return Ok(CommandOutput::message(self.render_help()));
            }
            _ => {}
        }

        let (menu, verb, args) = self.resolve_command(&tokens)?;
        match verb {
            None => {
                self.context = menu.path.split('/').map(String::from).collect();
                Ok(CommandOutput::empty())
            }
            Some(v) => {
                let is_mutation = matches!(v, "add" | "remove" | "set" | "enable" | "disable")
                    && menu.path != "safe-mode";
                let is_firewall_related = menu.path.starts_with("ip/firewall/")
                    || menu.path.starts_with("interface/list");

                let before = if is_mutation {
                    Some(self.backend.snapshot())
                } else {
                    None
                };

                let out = self.dispatch(menu, v, &args, actor)?;

                if is_mutation {
                    if is_firewall_related
                        && let Err(fw_err) =
                            openros_firewall::apply_nftables(&self.backend.snapshot())
                    {
                        if let Some(snap) = before {
                            let _ = self.backend.restore(snap);
                        }
                        return Err(fw_err);
                    }
                    if let Some(snap) = before {
                        self.history.record_before(line.trim(), snap);
                    }
                    self.persist_if_enabled()?;
                }
                Ok(out)
            }
        }
    }

    fn resolve_command(
        &self,
        tokens: &[String],
    ) -> Result<(&'static MenuSpec, Option<&'static str>, Vec<String>), String> {
        let mut path_parts: Vec<String> = Vec::new();
        let mut idx = 0usize;

        let absolute = tokens[0].starts_with('/');
        if !absolute {
            path_parts.extend(self.context.iter().cloned());
        }

        let mut stream: Vec<String> = Vec::new();
        for (i, tok) in tokens.iter().enumerate() {
            if i == 0 && tok.starts_with('/') {
                for seg in tok
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty())
                {
                    stream.push(seg.to_string());
                }
            } else {
                stream.push(tok.clone());
            }
        }

        while idx < stream.len() {
            let tok = &stream[idx];
            if tok.contains('=') {
                break;
            }
            let current_path = path_parts.join("/");
            let mut children: Vec<&str> = Vec::new();
            for m in MENUS {
                let segs: Vec<&str> = m.path.split('/').collect();
                if segs.len() > path_parts.len()
                    && segs[..path_parts.len()]
                        .iter()
                        .zip(path_parts.iter())
                        .all(|(a, b)| a == b)
                {
                    let next = segs[path_parts.len()];
                    if !children.contains(&next) {
                        children.push(next);
                    }
                }
            }

            if let Some(menu) = openros_model::find_menu(&current_path)
                && resolve_prefix(tok, menu.verbs).is_ok()
                && !children.iter().any(|c| c == tok)
            {
                break;
            }

            if let Ok(seg) = resolve_prefix(tok, &children) {
                path_parts.push(seg.to_string());
                idx += 1;
            } else {
                break;
            }
        }

        let resolved_path = path_parts.join("/");
        let menu = openros_model::find_menu(&resolved_path).ok_or_else(|| {
            if resolved_path.is_empty() {
                format!(
                    "bad command name '{}'",
                    stream.first().cloned().unwrap_or_default()
                )
            } else {
                format!("incomplete or unknown menu '/{resolved_path}'")
            }
        })?;

        if idx >= stream.len() {
            return Ok((menu, None, Vec::new()));
        }

        let verb = resolve_prefix(&stream[idx], menu.verbs)?;
        let args = stream[idx + 1..].to_vec();
        Ok((menu, Some(verb), args))
    }

    fn dispatch(
        &mut self,
        menu: &'static MenuSpec,
        verb: &str,
        args: &[String],
        actor: &str,
    ) -> Result<CommandOutput, String> {
        let (positional, kv) = parse_args(args);
        let sel_arg = || {
            positional
                .first()
                .or_else(|| kv.get("numbers"))
                .ok_or_else(|| "missing item index or id".to_string())
        };

        match (menu.path, verb) {
            // ---- system ----
            ("system/identity", "print") => {
                let name = self.backend.identity();
                let mut row = BTreeMap::new();
                row.insert("name".into(), name.clone());
                Ok(CommandOutput {
                    text: format!("  name: {name}\n"),
                    rows: vec![row],
                })
            }
            ("system/identity", "set") => {
                let name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'name'")?;
                self.backend.set_identity(name.clone())?;
                Ok(CommandOutput::empty())
            }
            ("system/identity", "export") => Ok(CommandOutput::message(format!(
                "/system identity\nset name={}\n",
                quote_rsc(&self.backend.identity())
            ))),
            ("system/resource", "print") => {
                let r = self.backend.resources();
                let mut row = BTreeMap::new();
                row.insert("version".into(), r.version.clone());
                row.insert("kernel".into(), r.kernel.clone());
                row.insert("architecture".into(), r.architecture.clone());
                row.insert("uptime".into(), format!("{}s", r.uptime_secs));
                row.insert("free-memory".into(), format!("{}KiB", r.free_memory_kib));
                row.insert("total-memory".into(), format!("{}KiB", r.total_memory_kib));
                row.insert("cpu-count".into(), r.cpu_count.to_string());
                let text = format!(
                    "        version: {}\n         kernel: {}\n   architecture: {}\n         uptime: {}s\n    free-memory: {}KiB\n   total-memory: {}KiB\n      cpu-count: {}\n",
                    r.version,
                    r.kernel,
                    r.architecture,
                    r.uptime_secs,
                    r.free_memory_kib,
                    r.total_memory_kib,
                    r.cpu_count
                );
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }

            // ---- interface & interface lists ----
            ("interface", "print") => {
                let ifaces = self.backend.list_interfaces();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: R - RUNNING; X - DISABLED".to_string(),
                    " #    NAME      TYPE   MTU   MAC-ADDRESS".to_string(),
                ];
                for (i, iface) in ifaces.iter().enumerate() {
                    let mut flags = String::new();
                    if iface.running {
                        flags.push('R');
                    }
                    if iface.disabled {
                        flags.push('X');
                    }
                    lines.push(format!(
                        " {:<2} {:<2} {:<9} {:<6} {:<5} {}",
                        i, flags, iface.name, iface.kind, iface.mtu, iface.mac
                    ));
                    let mut row = BTreeMap::new();
                    row.insert("name".into(), iface.name.clone());
                    row.insert("type".into(), iface.kind.clone());
                    row.insert("mtu".into(), iface.mtu.to_string());
                    row.insert("mac-address".into(), iface.mac.clone());
                    row.insert(
                        "disabled".into(),
                        if iface.disabled { "yes" } else { "no" }.into(),
                    );
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface", "enable") => {
                let name = positional
                    .first()
                    .or_else(|| kv.get("numbers"))
                    .ok_or("missing interface name")?;
                self.backend.set_interface_disabled(name, false)?;
                Ok(CommandOutput::empty())
            }
            ("interface", "disable") => {
                let name = positional
                    .first()
                    .or_else(|| kv.get("numbers"))
                    .ok_or("missing interface name")?;
                self.backend.set_interface_disabled(name, true)?;
                Ok(CommandOutput::empty())
            }
            ("interface", "set") => {
                let name = positional
                    .first()
                    .or_else(|| kv.get("numbers"))
                    .ok_or("missing interface name")?;
                if let Some(mtu_s) = kv.get("mtu") {
                    let mtu: u32 = mtu_s
                        .parse()
                        .map_err(|_| format!("invalid mtu '{mtu_s}'"))?;
                    self.backend.set_interface_mtu(name, mtu)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/list", "print") => {
                let lists = self.backend.list_interface_lists();
                let mut rows = Vec::new();
                let mut lines =
                    vec![" #  NAME          INCLUDE       EXCLUDE       COMMENT".to_string()];
                for (i, l) in lists.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<13} {:<13} {}",
                        i, l.name, l.include, l.exclude, l.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), l.id.clone());
                    row.insert("name".into(), l.name.clone());
                    row.insert("include".into(), l.include.clone());
                    row.insert("exclude".into(), l.exclude.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/list", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let include = kv.get("include").cloned().unwrap_or_default();
                let exclude = kv.get("exclude").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_interface_list(name, include, exclude, comment)?;
                Ok(ret_output(id))
            }
            ("interface/list", "remove") => {
                self.backend.remove_interface_list(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("interface/list/member", "print") => {
                let members = self.backend.list_interface_list_members();
                let mut rows = Vec::new();
                let mut lines = vec![" #  LIST          INTERFACE     COMMENT".to_string()];
                for (i, m) in members.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<13} {}",
                        i, m.list, m.interface, m.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), m.id.clone());
                    row.insert("list".into(), m.list.clone());
                    row.insert("interface".into(), m.interface.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/list/member", "add") => {
                let list = kv.get("list").ok_or("missing parameter 'list'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_interface_list_member(list, interface, comment)?;
                Ok(ret_output(id))
            }
            ("interface/list/member", "remove") => {
                self.backend.remove_interface_list_member(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }

            // ---- IPv4 addresses, routes, ARP, VRF ----
            ("ip/address", "print") => {
                let addrs = self.backend.list_addresses();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   ADDRESS            INTERFACE  COMMENT".to_string(),
                ];
                for (i, a) in addrs.iter().enumerate() {
                    let flag = if a.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<18} {:<10} {}",
                        i, flag, a.address, a.interface, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("interface".into(), a.interface.clone());
                    row.insert(
                        "disabled".into(),
                        if a.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), a.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/address", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_address(address, interface, comment)?;
                Ok(ret_output(id))
            }
            ("ip/address", "remove") => {
                self.backend.remove_address(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/address", "enable") => {
                self.backend.set_address_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ip/address", "disable") => {
                self.backend.set_address_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ip/route", "print") => {
                let routes = self.backend.list_routes();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   DST-ADDRESS        GATEWAY            DIST  COMMENT".to_string(),
                ];
                for (i, r) in routes.iter().enumerate() {
                    let flag = if r.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<18} {:<18} {:<5} {}",
                        i, flag, r.dst_address, r.gateway, r.distance, r.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("dst-address".into(), r.dst_address.clone());
                    row.insert("gateway".into(), r.gateway.clone());
                    row.insert("distance".into(), r.distance.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/route", "add") => {
                let dst = kv
                    .get("dst-address")
                    .cloned()
                    .unwrap_or_else(|| "0.0.0.0/0".into());
                let gateway = kv
                    .get("gateway")
                    .ok_or("missing parameter 'gateway'")?
                    .clone();
                let distance: u8 = kv
                    .get("distance")
                    .map(|d| d.parse().map_err(|_| format!("invalid distance '{d}'")))
                    .transpose()?
                    .unwrap_or(1);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_route(dst, gateway, distance, comment)?;
                Ok(ret_output(id))
            }
            ("ip/route", "remove") => {
                self.backend.remove_route(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/route", "enable") => {
                self.backend.set_route_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ip/route", "disable") => {
                self.backend.set_route_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ip/arp", "print") => {
                let entries = self.backend.list_arp();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: D - DYNAMIC".to_string(),
                    " #   ADDRESS          MAC-ADDRESS        INTERFACE  COMMENT".to_string(),
                ];
                for (i, a) in entries.iter().enumerate() {
                    let flag = if a.dynamic { "D" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<16} {:<18} {:<10} {}",
                        i, flag, a.address, a.mac_address, a.interface, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("mac-address".into(), a.mac_address.clone());
                    row.insert("interface".into(), a.interface.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/arp", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let mac = kv
                    .get("mac-address")
                    .ok_or("missing parameter 'mac-address'")?
                    .clone();
                let iface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_arp(address, mac, iface, comment)?;
                Ok(ret_output(id))
            }
            ("ip/arp", "remove") => {
                self.backend.remove_arp(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/vrf", "print") => {
                let vrfs = self.backend.list_vrfs();
                let mut rows = Vec::new();
                let mut lines =
                    vec![" #  NAME          TABLE  INTERFACES       COMMENT".to_string()];
                for (i, v) in vrfs.iter().enumerate() {
                    let ifaces = v.interfaces.join(",");
                    lines.push(format!(
                        " {:<2} {:<13} {:<6} {:<16} {}",
                        i, v.name, v.table, ifaces, v.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), v.id.clone());
                    row.insert("name".into(), v.name.clone());
                    row.insert("interfaces".into(), ifaces);
                    row.insert("table".into(), v.table.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/vrf", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interfaces: Vec<String> = kv
                    .get("interfaces")
                    .map(|s| {
                        s.split(',')
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let table: u32 = kv
                    .get("table")
                    .map(|t| t.parse().map_err(|_| format!("invalid table '{t}'")))
                    .transpose()?
                    .unwrap_or(100);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_vrf(name, interfaces, table, comment)?;
                Ok(ret_output(id))
            }
            ("ip/vrf", "remove") => {
                self.backend.remove_vrf(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }

            // ---- IPv6 ----
            ("ipv6/address", "print") => {
                let addrs = self.backend.list_ipv6_addresses();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   ADDRESS                    INTERFACE  COMMENT".to_string(),
                ];
                for (i, a) in addrs.iter().enumerate() {
                    let flag = if a.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<26} {:<10} {}",
                        i, flag, a.address, a.interface, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("interface".into(), a.interface.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ipv6/address", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_ipv6_address(address, interface, comment)?;
                Ok(ret_output(id))
            }
            ("ipv6/address", "remove") => {
                self.backend.remove_ipv6_address(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ipv6/address", "enable") => {
                self.backend.set_ipv6_address_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ipv6/address", "disable") => {
                self.backend.set_ipv6_address_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "print") => {
                let routes = self.backend.list_ipv6_routes();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   DST-ADDRESS            GATEWAY                DIST  COMMENT".to_string(),
                ];
                for (i, r) in routes.iter().enumerate() {
                    let flag = if r.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<22} {:<22} {:<5} {}",
                        i, flag, r.dst_address, r.gateway, r.distance, r.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("dst-address".into(), r.dst_address.clone());
                    row.insert("gateway".into(), r.gateway.clone());
                    row.insert("distance".into(), r.distance.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ipv6/route", "add") => {
                let dst = kv
                    .get("dst-address")
                    .cloned()
                    .unwrap_or_else(|| "::/0".into());
                let gateway = kv
                    .get("gateway")
                    .ok_or("missing parameter 'gateway'")?
                    .clone();
                let distance: u8 = kv
                    .get("distance")
                    .map(|d| d.parse().map_err(|_| format!("invalid distance '{d}'")))
                    .transpose()?
                    .unwrap_or(1);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_ipv6_route(dst, gateway, distance, comment)?;
                Ok(ret_output(id))
            }
            ("ipv6/route", "remove") => {
                self.backend.remove_ipv6_route(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "enable") => {
                self.backend.set_ipv6_route_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "disable") => {
                self.backend.set_ipv6_route_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }

            // ---- Firewall (filter, nat, mangle, raw, address-list) ----
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "print",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let rules = self.backend.list_firewall_rules(table);
                let mut rows = Vec::new();
                let mut lines = vec![format!("Flags: X - DISABLED ({table})")];
                for (i, r) in rules.iter().enumerate() {
                    let flag = if r.disabled { "X" } else { " " };
                    let extra: Vec<String> =
                        r.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let extra_str = if extra.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", extra.join(" "))
                    };
                    lines.push(format!(
                        " {:<2} {} chain={} action={}{}",
                        i, flag, r.chain, r.action, extra_str
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("chain".into(), r.chain.clone());
                    row.insert("action".into(), r.action.clone());
                    for (k, v) in &r.params {
                        row.insert(k.clone(), v.clone());
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "add",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let chain = kv.get("chain").ok_or("missing parameter 'chain'")?.clone();
                let action = kv.get("action").cloned().unwrap_or_else(|| "accept".into());
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let mut params = kv.clone();
                params.remove("chain");
                params.remove("action");
                params.remove("comment");
                let id = self
                    .backend
                    .add_firewall_rule(table, chain, action, params, comment)?;
                Ok(ret_output(id))
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "remove",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                self.backend.remove_firewall_rule(table, sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "enable",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                self.backend
                    .set_firewall_rule_disabled(table, sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "disable",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                self.backend
                    .set_firewall_rule_disabled(table, sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "print") => {
                let entries = self.backend.list_address_lists();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   LIST             ADDRESS            COMMENT".to_string(),
                ];
                for (i, e) in entries.iter().enumerate() {
                    let flag = if e.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<16} {:<18} {}",
                        i, flag, e.list, e.address, e.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), e.id.clone());
                    row.insert("list".into(), e.list.clone());
                    row.insert("address".into(), e.address.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/firewall/address-list", "add") => {
                let list = kv.get("list").ok_or("missing parameter 'list'")?.clone();
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_address_list(list, address, comment)?;
                Ok(ret_output(id))
            }
            ("ip/firewall/address-list", "remove") => {
                self.backend.remove_address_list(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "enable") => {
                self.backend.set_address_list_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "disable") => {
                self.backend.set_address_list_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }

            // ---- IP Pool, DHCP Client/Server/Network/Lease, DNS ----
            ("ip/pool", "print") => {
                let pools = self.backend.list_pools();
                let mut rows = Vec::new();
                let mut lines =
                    vec![" #  NAME          RANGES                         COMMENT".to_string()];
                for (i, p) in pools.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<30} {}",
                        i, p.name, p.ranges, p.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), p.id.clone());
                    row.insert("name".into(), p.name.clone());
                    row.insert("ranges".into(), p.ranges.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/pool", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let ranges = kv
                    .get("ranges")
                    .ok_or("missing parameter 'ranges'")?
                    .clone();
                let next_pool = kv.get("next-pool").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_pool(name, ranges, next_pool, comment)?;
                Ok(ret_output(id))
            }
            ("ip/pool", "remove") => {
                self.backend.remove_pool(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "print") => {
                let clients = self.backend.list_dhcp_clients();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   INTERFACE  STATUS     ADDRESS".to_string(),
                ];
                for (i, c) in clients.iter().enumerate() {
                    let flag = if c.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<10} {:<10} {}",
                        i, flag, c.interface, c.status, c.address
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), c.id.clone());
                    row.insert("interface".into(), c.interface.clone());
                    row.insert("status".into(), c.status.clone());
                    row.insert("address".into(), c.address.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-client", "add") => {
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let add_default_route = kv
                    .get("add-default-route")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(true);
                let use_peer_dns = kv
                    .get("use-peer-dns")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(true);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dhcp_client(
                    interface,
                    add_default_route,
                    use_peer_dns,
                    comment,
                )?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-client", "remove") => {
                self.backend.remove_dhcp_client(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "enable") => {
                self.backend.set_dhcp_client_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "disable") => {
                self.backend.set_dhcp_client_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "print") => {
                let servers = self.backend.list_dhcp_servers();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME       INTERFACE  ADDRESS-POOL  LEASE-TIME".to_string(),
                ];
                for (i, s) in servers.iter().enumerate() {
                    let flag = if s.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<10} {:<10} {:<13} {}",
                        i, flag, s.name, s.interface, s.address_pool, s.lease_time
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), s.id.clone());
                    row.insert("name".into(), s.name.clone());
                    row.insert("interface".into(), s.interface.clone());
                    row.insert("address-pool".into(), s.address_pool.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let pool = kv
                    .get("address-pool")
                    .or_else(|| kv.get("pool"))
                    .ok_or("missing parameter 'address-pool'")?
                    .clone();
                let lease_time = kv
                    .get("lease-time")
                    .cloned()
                    .unwrap_or_else(|| "10m".into());
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_dhcp_server(name, interface, pool, lease_time, comment)?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-server", "remove") => {
                self.backend.remove_dhcp_server(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "enable") => {
                self.backend.set_dhcp_server_disabled(sel_arg()?, false)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "disable") => {
                self.backend.set_dhcp_server_disabled(sel_arg()?, true)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/network", "print") => {
                let nets = self.backend.list_dhcp_networks();
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  ADDRESS            GATEWAY          DNS-SERVER       DOMAIN".to_string(),
                ];
                for (i, n) in nets.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<18} {:<16} {:<16} {}",
                        i, n.address, n.gateway, n.dns_server, n.domain
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), n.id.clone());
                    row.insert("address".into(), n.address.clone());
                    row.insert("gateway".into(), n.gateway.clone());
                    row.insert("dns-server".into(), n.dns_server.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server/network", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let gateway = kv.get("gateway").cloned().unwrap_or_default();
                let dns_server = kv
                    .get("dns-server")
                    .or_else(|| kv.get("dns"))
                    .cloned()
                    .unwrap_or_default();
                let domain = kv.get("domain").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_dhcp_network(address, gateway, dns_server, domain, comment)?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-server/network", "remove") => {
                self.backend.remove_dhcp_network(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/lease", "print") => {
                let leases = self.backend.list_dhcp_leases();
                let mut rows = Vec::new();
                let mut lines = vec![" #  ADDRESS          MAC-ADDRESS        SERVER".to_string()];
                for (i, l) in leases.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<16} {:<18} {}",
                        i, l.address, l.mac_address, l.server
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), l.id.clone());
                    row.insert("address".into(), l.address.clone());
                    row.insert("mac-address".into(), l.mac_address.clone());
                    row.insert("server".into(), l.server.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server/lease", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let mac = kv
                    .get("mac-address")
                    .ok_or("missing parameter 'mac-address'")?
                    .clone();
                let server = kv.get("server").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dhcp_lease(address, mac, server, comment)?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-server/lease", "remove") => {
                self.backend.remove_dhcp_lease(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dns", "print") => {
                let dns = self.backend.dns_settings();
                let servers = dns.servers.join(",");
                let allow = if dns.allow_remote_requests {
                    "yes"
                } else {
                    "no"
                };
                let mut row = BTreeMap::new();
                row.insert("servers".into(), servers.clone());
                row.insert("allow-remote-requests".into(), allow.into());
                Ok(CommandOutput {
                    text: format!(
                        "                servers: {servers}\n  allow-remote-requests: {allow}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("ip/dns", "set") => {
                let mut settings: DnsSettings = self.backend.dns_settings();
                if let Some(srvs) = kv.get("servers") {
                    settings.servers = srvs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                }
                if let Some(allow_s) = kv.get("allow-remote-requests") {
                    settings.allow_remote_requests = Value::parse_bool(allow_s)
                        .ok_or_else(|| format!("invalid boolean '{allow_s}'"))?;
                }
                self.backend.set_dns_settings(settings)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dns/static", "print") => {
                let recs = self.backend.list_dns_static();
                let mut rows = Vec::new();
                let mut lines = vec![" #  NAME                  TYPE  ADDRESS".to_string()];
                for (i, r) in recs.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<21} {:<5} {}",
                        i, r.name, r.record_type, r.address
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("name".into(), r.name.clone());
                    row.insert("type".into(), r.record_type.clone());
                    row.insert("address".into(), r.address.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dns/static", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let rtype = kv
                    .get("type")
                    .cloned()
                    .unwrap_or_else(|| if address.contains(':') { "AAAA" } else { "A" }.into());
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dns_static(name, address, rtype, comment)?;
                Ok(ret_output(id))
            }
            ("ip/dns/static", "remove") => {
                self.backend.remove_dns_static(sel_arg()?)?;
                Ok(CommandOutput::empty())
            }

            // ---- Safe Mode ----
            ("safe-mode", "print") => {
                let (active, owner) = match &self.safe_mode {
                    Some(s) => ("yes", s.owner.as_str()),
                    None => ("no", ""),
                };
                Ok(CommandOutput::message(format!(
                    "  active: {active}\n   owner: {owner}\n"
                )))
            }
            ("safe-mode", "take") => {
                if self.safe_mode.is_none() {
                    self.safe_mode = Some(SafeModeState {
                        owner: actor.to_string(),
                        snapshot: self.backend.snapshot(),
                    });
                }
                Ok(CommandOutput::message("Safe Mode taken.\n"))
            }
            ("safe-mode", "release") => {
                self.safe_mode = None;
                self.persist_if_enabled()?;
                Ok(CommandOutput::message(
                    "Safe Mode released; changes committed.\n",
                ))
            }
            ("safe-mode", "rollback") => {
                let state = self.safe_mode.take().ok_or("Safe Mode is not active")?;
                self.backend.restore(state.snapshot)?;
                openros_firewall::apply_nftables(&self.backend.snapshot())?;
                self.persist_if_enabled()?;
                Ok(CommandOutput::message("Safe Mode rolled back.\n"))
            }

            (_, "export") => Ok(CommandOutput::message(self.export_all())),
            _ => Err(format!(
                "verb '{verb}' is not implemented on '/{}'",
                menu.path
            )),
        }
    }

    pub fn export_all(&self) -> String {
        let mut out = String::from("# OpenROS-Rust configuration export\n");
        out.push_str(&format!(
            "/system identity\nset name={}\n",
            quote_rsc(&self.backend.identity())
        ));
        let lists = self.backend.list_interface_lists();
        if !lists.is_empty() {
            out.push_str("/interface list\n");
            for l in lists {
                let mut parts = vec![format!("name={}", quote_rsc(&l.name))];
                if !l.include.is_empty() {
                    parts.push(format!("include={}", quote_rsc(&l.include)));
                }
                if !l.exclude.is_empty() {
                    parts.push(format!("exclude={}", quote_rsc(&l.exclude)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let members = self.backend.list_interface_list_members();
        if !members.is_empty() {
            out.push_str("/interface list member\n");
            for m in members {
                out.push_str(&format!(
                    "add list={} interface={}\n",
                    quote_rsc(&m.list),
                    quote_rsc(&m.interface)
                ));
            }
        }
        let addrs = self.backend.list_addresses();
        if !addrs.is_empty() {
            out.push_str("/ip address\n");
            for a in addrs {
                let mut parts = vec![
                    format!("address={}", a.address),
                    format!("interface={}", quote_rsc(&a.interface)),
                ];
                if a.disabled {
                    parts.push("disabled=yes".into());
                }
                if !a.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&a.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let routes = self.backend.list_routes();
        if !routes.is_empty() {
            out.push_str("/ip route\n");
            for r in routes {
                let mut parts = vec![
                    format!("dst-address={}", r.dst_address),
                    format!("gateway={}", quote_rsc(&r.gateway)),
                    format!("distance={}", r.distance),
                ];
                if r.disabled {
                    parts.push("disabled=yes".into());
                }
                if !r.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&r.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let pools = self.backend.list_pools();
        if !pools.is_empty() {
            out.push_str("/ip pool\n");
            for p in pools {
                out.push_str(&format!(
                    "add name={} ranges={}\n",
                    quote_rsc(&p.name),
                    quote_rsc(&p.ranges)
                ));
            }
        }
        let dhcp_servers = self.backend.list_dhcp_servers();
        if !dhcp_servers.is_empty() {
            out.push_str("/ip dhcp-server\n");
            for s in dhcp_servers {
                out.push_str(&format!(
                    "add name={} interface={} address-pool={} lease-time={}\n",
                    quote_rsc(&s.name),
                    quote_rsc(&s.interface),
                    quote_rsc(&s.address_pool),
                    quote_rsc(&s.lease_time)
                ));
            }
        }
        let dhcp_nets = self.backend.list_dhcp_networks();
        if !dhcp_nets.is_empty() {
            out.push_str("/ip dhcp-server network\n");
            for n in dhcp_nets {
                let mut parts = vec![format!("address={}", n.address)];
                if !n.gateway.is_empty() {
                    parts.push(format!("gateway={}", n.gateway));
                }
                if !n.dns_server.is_empty() {
                    parts.push(format!("dns-server={}", n.dns_server));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let dns = self.backend.dns_settings();
        if !dns.servers.is_empty() || dns.allow_remote_requests {
            out.push_str("/ip dns\n");
            let mut parts = Vec::new();
            if !dns.servers.is_empty() {
                parts.push(format!("servers={}", dns.servers.join(",")));
            }
            if dns.allow_remote_requests {
                parts.push("allow-remote-requests=yes".into());
            }
            out.push_str(&format!("set {}\n", parts.join(" ")));
        }
        let addr_lists = self.backend.list_address_lists();
        if !addr_lists.is_empty() {
            out.push_str("/ip firewall address-list\n");
            for e in addr_lists {
                out.push_str(&format!(
                    "add list={} address={}\n",
                    quote_rsc(&e.list),
                    quote_rsc(&e.address)
                ));
            }
        }
        for table in ["filter", "nat", "mangle", "raw"] {
            let rules = self.backend.list_firewall_rules(table);
            if !rules.is_empty() {
                out.push_str(&format!("/ip firewall {table}\n"));
                for r in rules {
                    let mut parts = vec![
                        format!("chain={}", quote_rsc(&r.chain)),
                        format!("action={}", quote_rsc(&r.action)),
                    ];
                    for (k, v) in &r.params {
                        parts.push(format!("{k}={}", quote_rsc(v)));
                    }
                    if r.disabled {
                        parts.push("disabled=yes".into());
                    }
                    if !r.comment.is_empty() {
                        parts.push(format!("comment={}", quote_rsc(&r.comment)));
                    }
                    out.push_str(&format!("add {}\n", parts.join(" ")));
                }
            }
        }
        out
    }

    fn render_help(&self) -> String {
        let mut out = String::from("Available menus:\n");
        for m in MENUS {
            out.push_str(&format!("  /{:<24} {}\n", m.path, m.description));
        }
        out.push_str("\nGlobal commands: /export, /undo, /redo, /, .., help, quit\n");
        out
    }
}

fn ret_output(id: String) -> CommandOutput {
    let mut row = BTreeMap::new();
    row.insert("ret".into(), id);
    CommandOutput {
        text: String::new(),
        rows: vec![row],
    }
}

fn quote_rsc(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c))
        && !s.is_empty()
    {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn parse_args(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut pos = Vec::new();
    let mut kv = BTreeMap::new();
    for a in args {
        if let Some((k, v)) = a.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        } else {
            pos.push(a.clone());
        }
    }
    (pos, kv)
}

/// Shell-like tokenizer supporting double quotes and comments (`#`).
pub fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escape = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escape = true,
                '"' => in_quotes = false,
                _ => cur.push(ch),
            }
        } else {
            match ch {
                '#' if cur.is_empty() => break,
                '"' => in_quotes = true,
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            }
        }
    }
    if in_quotes {
        return Err("unterminated double quote".into());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;

    #[test]
    fn abbreviated_commands_and_safe_mode_rollback() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/sys id set name=lab-rust", "admin")
            .unwrap();
        assert_eq!(engine.identity(), "lab-rust");

        engine.execute("safe-mode take", "admin").unwrap();
        assert!(engine.safe_mode_active());

        engine
            .execute("/sys id set name=temporary", "admin")
            .unwrap();
        engine
            .execute(
                "/ip add add interface=ether1 address=192.168.88.1/24",
                "admin",
            )
            .unwrap();
        assert_eq!(engine.identity(), "temporary");
        assert_eq!(engine.backend().list_addresses().len(), 1);

        engine.execute("safe-mode rollback", "admin").unwrap();
        assert!(!engine.safe_mode_active());
        assert_eq!(engine.identity(), "lab-rust");
        assert_eq!(engine.backend().list_addresses().len(), 0);
    }

    #[test]
    fn firewall_and_export_work() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ip fi na add chain=srcnat out-interface=ether1 action=masquerade comment=\"WAN NAT\"",
                "admin",
            )
            .unwrap();
        engine.execute("/ip fi na disable 0", "admin").unwrap();
        let exported = engine.execute("/export", "admin").unwrap().text;
        assert!(exported.contains("/ip firewall nat"));
        assert!(exported.contains("action=masquerade"));
        assert!(exported.contains("disabled=yes"));
        assert!(exported.contains("comment=\"WAN NAT\""));
    }

    #[test]
    fn context_navigation_and_route_toggle() {
        let mut engine = Engine::new(MockBackend::new());
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] > ");

        engine.execute("/ip route", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] /ip/route > ");

        engine
            .execute(
                "add dst-address=0.0.0.0/0 gateway=10.0.0.1 distance=2",
                "admin",
            )
            .unwrap();
        engine.execute("disable 0", "admin").unwrap();
        assert!(engine.backend().list_routes()[0].disabled);
        engine.execute("enable 0", "admin").unwrap();
        assert!(!engine.backend().list_routes()[0].disabled);

        engine.execute("..", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] /ip > ");
        engine.execute("/", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] > ");
    }

    #[test]
    fn tokenizer_handles_quotes_escapes_and_comments() {
        let toks = tokenize("/sys id set name=\"Core \\\"A\\\"\" # trailing comment").unwrap();
        assert_eq!(toks, vec!["/sys", "id", "set", "name=Core \"A\""]);
        assert!(tokenize("/sys id set name=\"unterminated").is_err());
    }

    #[test]
    fn phase1_lan_router_scenario_with_undo_redo_and_firewall_validation() {
        let mut engine = Engine::new(MockBackend::new());

        // Full OpenROS isolated LAN setup from reference README
        engine.execute("/interface enable ether2", "admin").unwrap();
        engine
            .execute(
                "/ip address add interface=ether2 address=192.168.88.1/24",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip pool add name=lan-pool ranges=192.168.88.100-192.168.88.199",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server add name=lan interface=ether2 address-pool=lan-pool",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server lease add server=lan mac-address=02:00:00:00:00:55 address=192.168.88.55",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dns set allow-remote-requests=yes servers=1.1.1.1,8.8.8.8",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter add chain=forward connection-state=established,related action=accept",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter add chain=forward in-interface=ether1 action=drop",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade",
                "admin",
            )
            .unwrap();

        // Invalid firewall rule (port without protocol) must be rejected and rolled back
        assert!(
            engine
                .execute(
                    "/ip firewall filter add chain=input dst-port=22 action=drop",
                    "admin"
                )
                .is_err()
        );
        assert_eq!(engine.backend().list_firewall_rules("filter").len(), 2);

        // Undo & Redo
        engine.execute("/undo", "admin").unwrap();
        assert_eq!(engine.backend().list_firewall_rules("nat").len(), 0);
        engine.execute("/redo", "admin").unwrap();
        assert_eq!(engine.backend().list_firewall_rules("nat").len(), 1);
    }
}
