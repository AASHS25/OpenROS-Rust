# Assessment Parity v2 (Pasca Tier 1–4): `OpenROS-Rust` vs `/home/dionipe/OpenROS`

Dokumen ini merupakan **assessment ulang objektif** setelah penyelesaian **Tier 1–4** (commit `bfaa642`) terhadap seluruh **174 area fitur** (`164` diimplementasikan + `10` gap resmi RouterOS) di `/home/dionipe/OpenROS/config/features.conf`, disertai **rencana konkret Tier 5–10** untuk mencapai paritas fungsional penuh dengan `/home/dionipe/OpenROS`.

---

## 1. Perbandingan Kuantitatif (Sebelum Tier 1 vs Pasca Tier 4 vs Referensi)

| Dimensi | Sebelum Tier 1 | **Pasca Tier 4 (Saat Ini)** | `/home/dionipe/OpenROS` (Referensi) | Status |
|---|---|---|---|---|
| **Skema Menu RouterOS 7.24.8** | 50 menu (9,6%) | **519 menu + 379 refusal** (**100%**) | 519 menu + 379 refusal | **PARITAS 100%** |
| **Core Menu dengan Handler Khusus** | 12 menu | **72 core menu** (45+ live OS/kernel) | ~300+ menu live OS/daemon | **~24%** |
| **Basis Kode** | 18.467 LOC | **27.716 LOC** (33 file Rust, 0 `unsafe`) | 194.234 LOC (331 modul Python) | Ringkas & aman |
| **Daemon Aktif Saat Boot** | 4 proses terpisah | **Unified `openrosd` (10 layanan) + Dropbear + FRR (`zebra`/`bgpd`/`ospfd`/`bfdd`)** | 18 daemon (`services.d/*`) | **~75% inti** |
| **Biner Sistem di ISO (`system.sqfs`)** | 2 (`openrosd`, `busybox`) | **12+** (`openrosd`, `busybox`, `nft`, `ip`, `tc`, `wg`, `dropbear`, `zebra`, `bgpd`, `ospfd`, `bfdd`, `vtysh`, `swanctl`, `pppd` + `rp-pppoe`) | ~170 paket Ubuntu | **ISO 45 MiB** (vs 500+ MB) |
| **WinBox 4 Route Handlers** | ~12 handler | **51 route arms** + 17 `.jg.gz` modular + Terminal autocomplete & MOTD | ~184 window penuh (`40` file Python) | **~28%** |
| **WebFig UI** | 7 tab dasar (HTTP) | **19 tab penuh** (HTTP `80` + HTTPS `443` TLS + Safe Mode/Undo/Redo) | 16 modul JS/CSS (`4.908` LOC) + Quick Set + Graphs | **~45%** |
| **Area Fitur `features.conf` (164 non-gap)** | ~10 live (~6%) | **~46 live/parsial (~28%)** | 164 area (23 `basic` + 141 `partial`) | **118 area tersisa** |

---

## 2. Audit Lengkap per Domain (`164` Area Aktif di `/home/dionipe/OpenROS`)

### Legend
- **LIVE**: Benar-benar mengubah kernel/daemon nyata di ISO dan terverifikasi live di QEMU.
- **PARSIAL**: Alur utama sudah live atau config sudah di-render, tetapi beberapa sub-fitur / daemon pendukung belum aktif penuh.
- **SCHEMA-ONLY**: Menu dikenali lewat skema 519 menu (CLI bisa navigasi/simpan/tolak refusal), tetapi belum terhubung ke backend kernel/daemon nyata.

### A. Core Networking, L2 Switching & Interface *(~30 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `interface/ethernet` | **LIVE (dasar)** | Belum ada `ethtool` (speed/duplex/auto-neg, FEC, flow-control, WoL, SFP optical readings), live RX/TX byte/packet counters di CLI & WinBox, `default-name`. |
| `interface/bridge` & `bridge/port` | **LIVE (dasar)** | Belum ada live daemon `rstpd`/`mstpd`/`mvrpd` (crate sudah ada di `openros-daemons`, belum di-spawn di `daemon.rs`), `/interface/bridge/vlan`, `bridge/host` (FDB), `bridge/mdb` (IGMP/MLD snooping), `bridge/filter` & `bridge/nat` (`nft` bridge family), DHCP snooping & RA guard. |
| `interface/vlan`, `vxlan`, `bonding`, `macvlan`, `veth` | **LIVE** | VXLAN belum ada `vteps`/`fdb` table; VLAN belum ada QinQ (`use-service-tag`); Bonding belum expose live LACP/slave status. |
| `interface/vrrp` | **PARSIAL** | Interface MACVLAN `00:00:5e:00:01:<vrid>` sudah live di kernel, tetapi belum ada protokol VRRP state machine (`keepalived` atau native Rust VRRP advertisement/failover + IPv6 + script hook). |
| `interface/eoip`, `eoipv6`, `gre`, `gre6`, `ipip`, `ipipv6`, `6to4`, `l2tp-ether` | **PARSIAL** | EoIP codec & keepalive sudah ada di `openros-daemons::eoip`, belum di-spawn sebagai TAP/raw-socket tunnel live; GRE/IPIP/6to4/L2TPv3 belum di-wire ke `ip tunnel` & kernel `CONFIG_NET_IPGRE`/`CONFIG_NET_IPIP`. |
| `interface/macsec`, `dot1x`, `mesh` (`batman-adv`), `detect-internet`, `ethernet/switch` (ACL/mirror/QoS/devlink) | **SCHEMA-ONLY** | Belum ada backend Linux (`wpa_supplicant`/`hostapd` dot1x, `ip macsec`, `batman-adv`, `tc` switch rules, `detect-internet` probe). |

### B. IP, IPv6, DHCP, DNS & Network Services *(~28 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `ip/address`, `ip/route`, `ip/arp`, `ip/vrf`, `ip/pool` | **LIVE** | `ip/route` belum mendukung custom `routing-table` (Netlink table ID), `check-gateway` (ping/ARP failover), ECMP multi-nexthop, `pref-src`, `/routing/rule` (`ip rule`); `ip/pool/used` belum ada. |
| `ip/dhcp-client`, `ip/dhcp-server` (+ `network`, `lease`) | **LIVE** | Belum ada `dhcp-client/option`, `dhcp-server/option`, `matcher`, `alert` (rogue DHCP detector), `ip/dhcp-relay`, dan dynamic lease sync ke WinBox. |
| `ip/dns` (+ `static`) | **LIVE** | Belum ada `/ip/dns/cache` print/flush, `adlist` auto-fetch, `forwarders`, dan DNS-over-HTTPS (DoH). |
| `ipv6/address`, `ipv6/route` | **LIVE (dasar)** | Belum ada `ipv6/neighbor`, `ipv6/nd` (Router Advertisement daemon / `radvd`), `ipv6/dhcp-client` (PD), `ipv6/dhcp-server`, `ipv6/dhcp-relay`, `ipv6/pool`, dan `ipv6/firewall/*`. |
| `ip/settings`, `ipv6/settings` | **SCHEMA-ONLY** | Belum di-wire ke `/proc/sys/net/ipv4/*` & `/proc/sys/net/ipv6/*` (`ip_forward`, `rp_filter`, `tcp_syncookies`, dll.). |
| `ip/neighbor` (`mndp`, `lldp`) | **PARSIAL** | MNDP advertiser aktif, tetapi belum ada **receiver** (`/ip/neighbor print` melihat tetangga di LAN) & `discovery-settings` interface-list filter. |
| `ip/hotspot`, `ip/proxy`, `ip/reverse-proxy`, `ip/socks`, `ip/smb`, `ip/tftp`, `ip/upnp`, `ip/traffic-flow`, `ip/kid-control`, `ip/cloud`, `ip/media` | **SCHEMA-ONLY** | Seluruh layanan aplikasi IP (Captive Portal HotSpot, HTTP/SOCKS5/Reverse Proxy, TFTP, UPnP, NetFlow/IPFIX, Kid Control, SMB) belum memiliki runtime daemon. |

### C. Firewall, NAT & QoS *(~12 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `ip/firewall/filter`, `nat`, `mangle`, `raw`, `address-list` | **LIVE (`nft`)** | Belum ada: custom jump chains (`jump`/`jump-target`), live packet/byte counters (`nft -j list ruleset`) di CLI & WinBox, `ip/firewall/connection` (conntrack table + tracking settings), `service-port` helpers, `address-list` DNS auto-resolve & `timeout`, `mangle` (`mark-connection`, `mark-packet`, `mark-routing`, `change-dscp`, `change-ttl`), dan seluruh `ipv6/firewall/*`. |
| `queue/simple`, `queue/tree`, `queue/type` | **LIVE (`tc`)** | `queue/simple` sudah menerapkan `cake`/`htb+fq_codel` ke interface target; belum ada per-IP CIDR `u32`/`flower` filter + ingress `ifb0` download shaping, `queue/tree` packet-mark (`fw` filter), burst, time-based queues, dan live rate stats (`tc -s`). |

### D. Routing Dinamis & MPLS *(~16 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `routing/bgp`, `ospf`, `bfd`, `filter`, `table` | **LIVE (`frr`)** | `zebra`, `bgpd`, `ospfd`, `bfdd`, `vtysh` sudah jalan live! Gap: `routing/bgp/session` & `advertisements` (baca live JSON dari `vtysh -c 'show bgp summary json'`), `ospf/neighbor` & `lsa`, `bfd/session`, `bgp/vpn` (VPNv4), `bgp/evpn`, `rip`, `isis`, `rpki`, `pimsm`, `igmp-proxy`, `gmp`. |
| `mpls`, `mpls/ldp`, `interface/vpls`, `mpls/traffic-eng` | **PARSIAL** | `mpls/ldp` sudah dirender ke `frr.conf`; belum ada `ldpd` daemon di ISO, kernel `CONFIG_MPLS_ROUTING`/`CONFIG_MPLS_IPTUNNEL` sysctl, `mpls/forwarding-table`, `vpls`, dan `rsvp-te`. |

### E. VPN & Tunnel Enterprise *(~12 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `interface/wireguard` & `peers` | **LIVE (`wg`)** | Sudah live di kernel! Gap: baca live `latest-handshake`, `rx`/`tx`, `current-endpoint` dari `wg show all dump` untuk CLI & WinBox. |
| `ip/ipsec/*` | **PARSIAL (`swanctl`)** | Config `swanctl.conf` + validasi kripto kuat sudah jalan, **tetapi daemon `charon` (`strongswan-charon`) + kernel `CONFIG_INET_ESP` belum diaktifkan**, sehingga tunnel IPsec belum bisa establish live; `active-peers` & `installed-sa` belum dibaca dari `swanctl --list-sas`. |
| `interface/pppoe-client` & `ppp/*` | **PARSIAL (`pppd`)** | Config peer & `chap-secrets` + biner `pppd` sudah di ISO, **tetapi kernel `CONFIG_PPP`/`CONFIG_PPPOE` belum di-enable** dan `pppd call` belum di-spawn otomatis; belum ada `pppoe-server`, `ppp/active`, `l2tp-client/server`, `ovpn-client/server`, `sstp`, `pptp`, `radius`. |

### F. System, Users, Certificates, Storage & Tools *(~36 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| `system/identity`, `resource`, `clock`, `ntp/client`, `script`, `scheduler`, `backup`, `reset-configuration`, `reboot`, `shutdown`, `history`, `safe-mode`, `log`, `file` | **LIVE** | `clock` belum mendukung timezone & manual set; `ntp/server` belum ada; `system/note` belum editable; `system/logging` rules/actions (remote syslog UDP/TCP/TLS, file, script) belum live; `system/resource/pci|usb|cpu|irq` & `system/health` (hwmon/thermal/SMART) belum ada; `system/sup-output` (support bundle JSON) belum ada; `system/watchdog` belum ada. |
| `user`, `user/group`, `ip/service`, `ssh` | **LIVE** | Belum ada `user/active` (sesi aktif + kick), `user/ssh-keys` (authorized_keys Dropbear), `user/aaa` (RADIUS), `telnetd` & `ftp` server, per-service `address` ACL & live port reload tanpa restart daemon. |
| `certificate` (+ CA, ACME, SCEP, CRL) | **PARSIAL** | `openros-auth` sudah punya registry sertifikat, tetapi belum ada CLI/WinBox `/certificate` dengan generate RSA/ECDSA X.509 nyata, sign CA, import/export PEM, ACME, dan SCEP. |
| `tool/*` (`ping`, `traceroute`, `torch`, `traffic-monitor`) | **LIVE** | Belum ada `tool/netwatch` (ICMP/TCP/HTTP/DNS watcher + script), `tool/sniffer` (pcap capture + filter), `tool/fetch` (HTTP/HTTPS download/upload), `tool/bandwidth-test` (`iperf3`), `tool/ip-scan`, `tool/wol`, `tool/graphing` (RRD/SVG grafik trafik), `tool/profile` (CPU per proses), `tool/e-mail`. |
| `disk`, `disk/raid`, `disk/btrfs`, `disk/mounts` | **SCHEMA-ONLY** | Belum ada manajemen disk/partisi/format/mount persistent `/rw` otomatis ke disk terpasang (installer ke HDD/SSD!). |

### G. WinBox 4, WebFig & Paket Opsional Enterprise *(~30 area)*

| Area di `/home/dionipe/OpenROS` | Status Saat Ini | Gap untuk Paritas Penuh |
|---|---|---|
| **WinBox 4 Live Table Coverage** | **51 route arms** | Belum mencakup ~130 window/sub-tab tambahan (live push/subscribe event saat ada perubahan, Live TX/RX grafik interface, Firewall Connections, Routing BGP Sessions/OSPF Neighbors, Certificates, Netwatch, Sniffer, Quick Set, System Health/PCI/USB, IPv6, Wireless, Container). |
| **WebFig UI** | **19 tab penuh** | Belum memiliki Quick Set wizard, live traffic chart, file upload/download browser, dan auto-generated form dari `.jg` seperti WebFig di `/home/dionipe/OpenROS/rootfs/www/`. |
| **Paket Opsional** (`wifi`/`hostapd`, `capsman`, `lte`, `container`/`podman`, `dude`, `user-manager`, `openflow`/`ovs`, `snmp`, `iot` MQTT/BLE/Modbus, `tr069`, `gps`, `ups`) | **SCHEMA-ONLY** | Seluruh subsistem opsional/enterprise ini belum dibundel (sebagian memang opsional/berat seperti Podman/OVS/FreeRADIUS yang membuat ISO referensi >500 MB). |

---

## 3. Rencana Pengembangan Paritas Penuh (Tier 5 – Tier 10)

Detail teknis, daftar file, dependensi kernel/ISO, dan kriteria verifikasi QEMU untuk setiap tier ditulis lengkap di [PARITY_PLAN.md](file:///home/dionipe/OpenROS-Rust/docs/PARITY_PLAN.md):

```mermaid
flowchart TD
    T5["Tier 5: Kernel & Core Router Polish\n(Enable kernel PPP/PPPoE/GRE/IPIP/ESP/Flowtable,\nIPsec charon & PPPoE live, Persistent Disk Installer,\nLive Counters & Conntrack & Policy Routing)"]
    T6["Tier 6: IPv6 Penuh & L2 Switching Daemons\n(Spawn RSTP/MSTP/MVRP/EoIP/VRRP live,\nBridge VLAN/Filter/FDB, IPv6 RA/DHCPv6/Firewall,\nMNDP/LLDP Neighbor Receiver, ethtool)"]
    T7["Tier 7: Tools Operasional, Certs & Logging\n(Netwatch, Packet Sniffer pcap, Fetch HTTP/S,\nIP-Scan, WoL, Graphing, Profile, X.509 CA/ACME,\nSyslog Actions, Watchdog, Health, SSH-Keys, SNMP)"]
    T8["Tier 8: ISP Routing & MPLS Penuh\n(Live BGP Sessions/Advertisements, OSPF Neighbors/LSA,\nRIP/IS-IS/RPKI/PIM-SM, FRR ldpd MPLS & VPLS,\nQoS per-IP + IFB Download + Queue Tree)"]
    T9["Tier 9: WinBox 4 Full Push + WebFig Auto-GUI\n(Live push notifications, 150+ WinBox windows,\nQuick Set, WebFig .jg-driven forms & file upload,\nHotSpot Captive Portal, SOCKS5/HTTP Proxy, NetFlow)"]
    T10["Tier 10: Paket Opsional & Modular Add-ons\n(WiFi hostapd/wpa_supplicant, OpenVPN/L2TP/SSTP,\nUser Manager/RADIUS, Container, The Dude, IoT MQTT/Modbus,\nOpenFlow OVS, Disk/Btrfs — modul squashfs terpisah)"]
    T5 --> T6 --> T7 --> T8 --> T9 --> T10
```
