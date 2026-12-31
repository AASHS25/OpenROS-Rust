# Third-Party Notices

This file documents upstream open-source projects, adapted files, and design
references used by **OpenROS-Rust**.

---

## 1. OpenROS (`PawanOsman/OpenROS`)

- **Repository**: https://github.com/PawanOsman/OpenROS
- **License**: MIT License
- **Upstream Copyright**: `Copyright (c) 2026 OpenROS contributors`

### Adapted / Derived Files

The following files in this repository are adapted or compacted from
`PawanOsman/OpenROS` (v0.5) under the MIT License:

| OpenROS-Rust Path | Upstream Source (`PawanOsman/OpenROS`) | Notes |
|---|---|---|
| `tools/create-data-disk.sh` | `tools/create-data-disk.sh` | Adapted data-disk helper script; upstream SPDX/copyright header restored |
| `crates/openros-model/src/data/routeros_7248_model.json` | `rootfs/usr/local/bin/openros_model.json` | Compacted 519-menu command schema (`above`, `exported`, `menus`) |
| `crates/openros-model/src/data/routeros_7248_refusals.json` | `rootfs/usr/local/bin/openros_refusals.json` | Compacted 379-table refusal property lists |

### Reference Implementations

In addition to the adapted files above, the following Rust modules reference
`PawanOsman/OpenROS` Python implementations for protocol, wire-format, or
behavioral compatibility:

| OpenROS-Rust Path | Referenced Upstream Module |
|---|---|
| `crates/openros-daemons/src/scheduler.rs` | `openros_scheduler.py` |
| `crates/openros-daemons/src/dns_proxy.rs` | `openros_dns_proxy.py` |
| `crates/openros-daemons/src/eoip.rs` | `openros_eoip.py` |
| `crates/openros-proto-winbox/src/lib.rs` | `openros_winbox_shell_session.py` |
| `crates/openros-sys/src/linux.rs` | `openros_ports.py` / `rc.boot` |

### Verbatim MIT License Text (`PawanOsman/OpenROS`)

```text
MIT License

Copyright (c) 2026 OpenROS contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. `rust-netlink/ethtool`

- **Repository**: https://github.com/rust-netlink/ethtool
- **License**: MIT License
- **Notes**: `crates/openros-sys/src/ethtool_sfp.rs` cross-checked NLA attribute
  shapes for `ETHTOOL_MSG_MODULE_EEPROM_GET` against Linux kernel UAPI headers
  (`include/uapi/linux/ethtool_netlink.h`) and `rust-netlink/ethtool`. No code
  from `rust-netlink/ethtool` is vendored as a dependency.

---

## 3. Bundled Runtime Components & Rust Crates

Binary distributions (`ISO`, `.qcow2`, `.orospkg`) embed a complete
**CycloneDX 1.5 SBOM** at `/etc/openros/sbom.json` (and publish
`sbom-<version>.cdx.json` with each release) listing all Rust crates from
`Cargo.lock`, bundled system daemons/libraries (Linux 7.3 LTS, BusyBox,
`nftables`, Dropbear, OpenSSH, BIRD 3, FRR, strongSwan, `accel-ppp`, OpenVPN,
`xl2tpd`, `pptpd`, `pppd`, `rp-pppoe`, `openssl`, `curl`, `tcpdump`,
`iproute2`, `wireguard-tools`, `qemu-ga`, etc.), and their versions.

All trademarks (`MikroTik`, `RouterOS`, `WinBox`) belong to their respective
owners. OpenROS-Rust is an independent project and is not affiliated with
MikroTik.
