# Assessment Parity: `OpenROS-Rust` vs `/home/dionipe/OpenROS`

Dokumen ini membandingkan kondisi aktual **OpenROS-Rust** terhadap implementasi referensi lengkap di `/home/dionipe/OpenROS` secara objektif — memisahkan mana fitur yang **benar-benar berjalan live di kernel/ISO**, mana yang **baru berupa library/renderer/state in-memory**, dan mana yang **belum ada**.

---

## 1. Perbandingan Kuantitatif

| Dimensi | `/home/dionipe/OpenROS` (Referensi) | `OpenROS-Rust` (Saat Ini) | Cakupan |
|---|---|---|---|
| **Menu RouterOS 7.24.8** | **519 menu** (`openros_model.json`) | **50 menu** (`openros-model`) | **~9,6%** |
| **Menu dengan OS/Kernel Live Wiring** | ~300+ menu terhubung ke kernel/daemon | **~12 menu** benar-benar live di kernel | **~4%** |
| **Basis Kode** | 330 modul Python (**195.911 LOC**) + 16 file WebFig (**4.908 LOC**) | 19 crate Rust (**18.467 LOC**) | ~9% |
| **Service Daemon di Boot** | **18 daemon** (`services.d/*`) | **4 daemon** (`winbox`, `rest`, `rosapi`, `mndp`) | ~22% |
| **Paket / Tools di Rootfs ISO** | **170 paket** Linux (`nftables`, `dnsmasq`, `frr`, `strongswan`, `wireguard-tools`, `openssh`, `chrony`, `ppp`, `ovs`, dll.) | **2 biner** (`openrosd` + `busybox`) | Minimal |
| **Handler WinBox Live** | ~184 window penuh (`openros_winbox_*_windows.py`) | **~12 handler** aktif (sisanya tabel kosong) | ~6,5% |
| **Ukuran ISO** | ~500+ MB (Ubuntu rootfs) | **32 MB** (Linux 7.3.1 + musl + BusyBox) | Sangat ringan |

> [!IMPORTANT]
> **Mengapa di [PLAN.md](file:///home/dionipe/OpenROS-Rust/docs/PLAN.md) semua Fase 0–6 bertanda "Selesai" padahal banyak fungsi belum jalan di VM?**
> Karena sebagian besar crate Fase 2–5 (`openros-firewall`, `openros-daemons`, `openros-routing`, `openros-vpn`, `openros-qos`, `openros-ebpf`, `openros-script`, `openros-backup`, `openros-auth`) baru dibangun sebagai **library & unit test terisolasi** (menghasilkan string config atau struktur data di memori), tetapi **belum di-wire ke `openros-engine`, `LinuxBackend`, `/sbin/init`, maupun biner pendukung di `system.sqfs`**.

---

## 2. Audit Jujur per Subsistem

### Legend Status
- **LIVE**: Benar-benar mengubah kernel Linux / menjalankan trafik jaringan sungguhan di ISO.
- **PARSIAL / CONFIG-ONLY**: Perintah diterima di CLI & tersimpan di JSON/export, **tetapi belum benar-benar diterapkan ke kernel/daemon di VM**.
- **BELUM ADA**: Menu atau backend belum tersedia.

### A. Core Networking L2 / L3

| Fitur / Menu | Status di `OpenROS-Rust` | Gap terhadap `/home/dionipe/OpenROS` |
|---|---|---|
| `/interface`, `/interface/ethernet` | **LIVE** | Rename port deterministik `ether1`/`ether2`, UP/DOWN, MTU, rename sudah jalan. Belum ada stats RX/TX live, speed/duplex (`ethtool`), comment, default-name. |
| `/interface/bridge` & `bridge/port` | **LIVE** | Create/delete bridge & enslave port via `rtnetlink` sudah jalan. Belum ada RSTP/MSTP daemon live, bridge VLAN table (`/interface/bridge/vlan`), STP status, IGMP snooping, bridge filter/NAT. |
| `/interface/vlan` | **LIVE** | Create/delete VLAN 802.1Q via `rtnetlink` sudah jalan. Belum ada QinQ (`use-service-tag`), ARP mode. |
| `/ip/address` | **LIVE** | `add`/`set`/`remove`/`enable`/`disable`/`comment`/`find`/`[find ...]` & `NETWORK` sudah live di Netlink. Belum ada multi-proses sync instan antar CLI ↔ WinBox. |
| `/ip/route` | **LIVE** | Static IPv4 route & connected routes sudah live. Belum ada `routing-table` (custom table `/routing/table`), `blackhole`, `pref-src`, `check-gateway`, `scope`/`target-scope`, ECMP nexthop, flag aktif/unreachable (`A`/`S`/`C`/`D`). |
| `/ip/arp` | **LIVE** | Read kernel ARP & add/del static ARP via Netlink. Belum ada `published` (proxy-ARP) & status `complete`/`incomplete`. |
| `/ip/vrf` | **LIVE (parsial)** | Create/delete VRF & enslave interface jalan. Belum ada integrasi VRF di `/ip/route`, `/ip/dns`, `/ip/service`, dan `/ping vrf=...`. |
| `/ipv6/address` & `/ipv6/route` | **LIVE (dasar)** | Add/remove IPv6 dasar jalan. Belum ada SLAAC/RA (`radvd`), DHCPv6 client/server/prefix-delegation, EUI-64, `/ipv6/nd`, `/ipv6/firewall`. |
| Interface lain (`bonding`, `vxlan`, `gre`, `ipip`, `sit`, `vrrp`, `macvlan`, `veth`, `eoip`) | **PARSIAL / BELUM ADA** | Di `OpenROS` asli ada 103 menu `/interface/*`. Di Rust, `eoip` ada crate daemon tapi belum di-wire; `bonding`/`vxlan`/`gre`/`vrrp`/`macvlan` belum ada di engine & Netlink. |

### B. Firewall, NAT & QoS (Kritis untuk Router Gateway!)

| Fitur / Menu | Status di `OpenROS-Rust` | Gap terhadap `/home/dionipe/OpenROS` |
|---|---|---|
| `/ip/firewall/filter`, `nat`, `mangle`, `raw`, `address-list` | **CONFIG-ONLY di ISO** | `openros-firewall` sudah bisa merender skrip `nftables`, **TETAPI biner `nft` tidak ada di dalam `system.sqfs`!** Akibatnya **NAT masquerade dan firewall drop belum aktif di kernel VM** — router belum bisa meneruskan internet klien LAN lewat NAT. Selain itu belum ada `set`, `move` (urutan rule), `comment`, counters paket/byte, `connection-tracking`, `service-port`, `layer7`. |
| `/queue/simple`, `/queue/tree`, `/queue/type` | **CONFIG-ONLY** | `openros-qos` baru merender perintah `tc`, tidak ada biner `tc` (`iproute2`) di ISO dan belum dihubungkan ke `engine`. |
| FastTrack (`eBPF/XDP`) | **BELUM LIVE** | `openros-ebpf` hanya struktur data/unit test Rust, belum ada program BPF bytecode yang di-load ke kernel Linux 7.3. |

### C. Layanan IP Dasar (DHCP & DNS)

| Fitur / Menu | Status di `OpenROS-Rust` | Gap terhadap `/home/dionipe/OpenROS` |
|---|---|---|
| `/ip/dhcp-client` | **CONFIG-ONLY** | Perintah `add`/`remove` hanya tersimpan di JSON — **tidak pernah menjalankan `udhcpc`** (padahal `udhcpc` sudah ada di BusyBox di ISO!) sehingga router tidak bisa otomatis dapat IP dari WAN/ISP. |
| `/ip/dhcp-server`, `network`, `lease`, `/ip/pool` | **CONFIG-ONLY** | `render_dnsmasq_config()` sudah ada, **TETAPI `dnsmasq` tidak ada di ISO** dan tidak ada server DHCP yang jalan. Router belum bisa membagikan IP ke klien LAN. |
| `/ip/dns` & `/ip/dns/static` | **PARSIAL** | `set servers=8.8.8.8` sudah menulis `/etc/resolv.conf` (catatan: di screenshot Anda mengetik `add servers=8.8.8.8`; di RouterOS `/ip dns` adalah singleton sehingga memakai `set servers=8.8.8.8`). **Gap:** `openrosd dns-proxy` belum dijalankan otomatis di port `53` ketika `allow-remote-requests=yes`, belum ada `/ip/dns/cache`, `adlist`, `forwarders`, dan `DoH`. |

### D. Manajemen Remote (WinBox, WebFig, API, SSH)

| Fitur / Menu | Status di `OpenROS-Rust` | Gap terhadap `/home/dionipe/OpenROS` |
|---|---|---|
| **Arsitektur Multi-Proses (GAP ARSITEKTUR PENTING)** | **TERPISAH** | Saat ini `cli`, `winbox`, `rest`, dan `rosapi` berjalan sebagai **4 proses terpisah** yang masing-masing memegang salinan `Engine` sendiri. Perubahan config non-kernel (misal `/ip service`, `/user`, `/ip firewall`, `/ip dns`) di CLI **tidak langsung terlihat** oleh proses WinBox/REST yang sudah jalan, dan perubahan password `/user` belum otomatis meng-update validator EC-SRP5 WinBox. Di OpenROS asli, semua klien mengakses satu store/daemon terpusat. |
| **WinBox (`8291`)** | **PARSIAL** | EC-SRP5 handshake, `roteros.jg` 184-window, Login, Interfaces, IP Address, IP Route, IP Service, ARP, VRF, Pool, Users, Identity, Resources, dan New Terminal sudah jalan. **Belum di-wire:** Bridge, Bridge Ports, VLAN, Firewall (Filter/NAT/Mangle/Raw/Address-List), DHCP Client/Server/Lease, DNS Settings/Static, Scripts, Scheduler, Log, Files, Routing, WireGuard, Queue, dan live push notifications. |
| **WebFig (`80` / `443`)** | **DASAR** | Port `80` sudah aktif dengan UI WebFig minimal (7 tab) & REST API `/rest/*`. Di `/home/dionipe/OpenROS/rootfs/www/`, WebFig memiliki 16 modul JS/CSS (4.908 LOC) dengan form lengkap, Quick Set, Graphs, File Manager, Safe Mode switch, dan Undo/Redo toolbar. HTTPS (`443`) belum auto-start. |
| **SSH (`22`) & Telnet (`23`) & FTP (`21`)** | **BELUM ADA** | Tercantum di `/ip/service` (disabled), belum ada daemon `dropbear`/`sshd`, `telnetd`, atau `openros-ftp` di ISO. |
| **User & RBAC (`/user`, `/user/group`)** | **CONFIG-ONLY** | `openros-auth` sudah ada, tetapi `/user add` / `/user set password=...` belum tersambung ke `AuthStore` maupun `WinboxCredentials` (login masih selalu `admin` tanpa password). |

### E. Routing Dinamis, VPN, Scripting, Tools & System

| Kategori | Status di `OpenROS-Rust` | Gap terhadap `/home/dionipe/OpenROS` |
|---|---|---|
| **Routing (`BGP`, `OSPF`, `RIP`, `BFD`, `IS-IS`, `MPLS`)** | **CONFIG-ONLY** | `openros-routing` baru renderer config FRR; paket `frr` tidak ada di ISO & 63 dari 66 menu `/routing/*` belum ada. |
| **VPN (`WireGuard`, `IPsec`, `PPPoE`, `L2TP`, `OpenVPN`)** | **CONFIG-ONLY / BELUM ADA** | `openros-vpn` baru generator key/config; tidak ada `wg`/`strongswan`/`pppd`/`openvpn` di ISO & tidak di-wire ke kernel. |
| **Scripting & Import (`/system/script`, `:put`, `:if`, `/import`)** | **TERPISAH** | `openros-script` hanya bisa dipakai via `openrosd script` / `openrosd import` dari shell Linux, **belum terhubung ke CLI interaktif** (`:put (2+3)`, `:local`, `/system script run`, `/import file-name=...` di dalam prompt `[admin@OpenROS] >` belum jalan). |
| **Tools (`/tool/*`)** | **MINIMAL** | Baru `/tool/ping` yang live. Belum ada `traceroute`, `torch` (live packet sniffer), `sniffer`, `netwatch`, `bandwidth-test`, `ip-scan`, `mac-scan`, `fetch`, `wol`, `graphing`. |
| **System (`/system/*`, `/log`, `/file`, `/certificate`)** | **MINIMAL** | Baru `identity`, `resource`, `clock` (UTC saja, belum timezone/NTP `chrony`), `reboot`, `shutdown`. Belum ada `/log print` (syslog/dmesg), `/file print`, `/system/backup save|load` di CLI, `/system/ntp/client`, `/system/reset-configuration`, `/certificate`. |
| **Enterprise / Ekstra** | **BELUM ADA** | Wireless/WiFi/CAPsMAN, Container (Podman), The Dude, User Manager, Hotspot, IoT/Bluetooth/MQTT, Disk/BTRFS/SMB/NFS, TR-069, SNMP, RADIUS. |

---

## 3. Akar Masalah Arsitektural

Ada **3 hambatan utama** yang membuat `OpenROS-Rust` saat ini terasa "masih sedikit banget" dibanding `/home/dionipe/OpenROS`:

1. **ISO Rootfs terlalu kosong (`openrosd` + `busybox` saja)**
   - Tanpa `nft` (`nftables`), Firewall & NAT Masquerade tidak bisa aktif di kernel.
   - Tanpa `dnsmasq` (atau DHCP server native Rust) dan integrasi `udhcpc`, router tidak bisa menjadi DHCP Client (WAN) maupun DHCP Server (LAN).
   - Tanpa `tc` (`iproute2`) / `wg` / `dropbear` / `frr`, fitur QoS, WireGuard, SSH, dan BGP/OSPF tidak bisa dieksekusi.
2. **4 Proses Terpisah Tanpa Shared Runtime (`openrosd daemon`)**
   - `cli`, `winbox`, `rest`, dan `rosapi` masing-masing memuat `Engine` sendiri, sehingga perubahan user/password, firewall, DNS, DHCP, dan `/ip service` tidak tersinkronisasi antar sesi.
3. **Engine Belum Memuat Skema 519 Menu & Belum Menghubungkan Crate yang Sudah Ada**
   - Crate `openros-script`, `openros-backup`, `openros-auth`, `openros-daemons` (`dns-proxy`, `scheduler`, `eoip`, `rstpd`), `openros-firewall`, dan `openros-model::schema` (`openros_model.json`) **sudah ada di repo**, tetapi belum di-wire ke `openros-engine` dan `openrosd`!

---

## 4. Roadmap Rekomendasi Bertahap (Prioritas Dampak Tertinggi)

Untuk mengejar kelengkapan `/home/dionipe/OpenROS` secara sistematis tanpa membuat ISO membengkak:

```mermaid
flowchart TD
    T1["Tier 1: Router Gateway Penuh\n(Single Daemon, NAT/Firewall nft, DHCP Client/Server,\nDNS Proxy 53, Auth/User sync, Traceroute/Log/Script CLI)"]
    T2["Tier 2: WinBox & WebFig Penuh\n(Wire Firewall/DHCP/DNS/Bridge/VLAN/Log/Script di WinBox,\nporting WebFig penuh & HTTPS 443, SSH Dropbear)"]
    T3["Tier 3: VPN, Tunnel & QoS\n(WireGuard genetlink, EoIP/GRE/VXLAN, RSTP/MVRP,\nScheduler daemon, tc QoS, NTP client, Backup CLI)"]
    T4["Tier 4: Parity 519 Menu & Enterprise\n(openros_model.json 519 menu, FRR BGP/OSPF,\nIPsec strongSwan, PPPoE/Hotspot, eBPF FastTrack)"]
    T1 --> T2 --> T3 --> T4
```

### Tier 1 — Router Internet Gateway Sungguhan *(Prioritas #1 — Dampak Terbesar)*
1. **Unified Daemon (`openrosd serve`) + IPC**: Satu proses daemon memegang `Engine`, `AuthStore`, `WinboxCredentials`, dan `ConfigStore` secara terpusat; `cli`, `winbox`, `rest`, dan `rosapi` semuanya beroperasi pada **state yang sama** secara real-time.
2. **Firewall & NAT Live di ISO**: Bundel `nft` (`nftables`) atau native Rust Netlink `nftables` ke ISO sehingga `/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade` dan rule `filter` benar-benar aktif di kernel Linux 7.3!
3. **DHCP Client + DHCP Server + DNS Proxy Live**:
   - Wire `/ip dhcp-client` ke BusyBox `udhcpc` (otomatis dapat IP, default route, dan DNS dari WAN).
   - Implementasi DHCPv4 Server native di `openros-daemons` (atau bundel `dnsmasq`) agar `/ip dhcp-server` + `/ip pool` benar-benar membagikan IP ke klien LAN.
   - Auto-start `openrosd dns-proxy` di port `53` ketika `/ip dns set allow-remote-requests=yes`.
4. **Auth & CLI Completeness**:
   - Wire `/user` & `/user group` ke `AuthStore` + WinBox EC-SRP5 (password perubahan langsung berlaku di WinBox & WebFig).
   - Wire `openros-script` ke CLI interaktif (`:put`, `:local`, `:if`, `/system script run`, `/import`).
   - Tambahkan `/tool traceroute`, `/log print` (membaca ring buffer log & `dmesg`), `/file print`, `/system backup save|load`, dan `/ip firewall filter|nat set|comment|move`.

### Tier 2 — WinBox & WebFig Parity + SSH
1. Wire handler WinBox untuk semua menu operasional utama: **Bridge**, **Bridge Ports**, **VLAN**, **Firewall (Filter/NAT/Mangle/Raw/Address-List)**, **DHCP Client/Server/Network/Lease**, **DNS Settings/Static**, **Scripts**, **Scheduler**, **Log**, **Files**, **Users** + live table notifications.
2. Porting/integrasi WebFig penuh (mendekati `/home/dionipe/OpenROS/rootfs/www/`) + dukungan HTTPS port `443` & self-signed cert.
3. Bundel SSH server ringan (`dropbear` atau native Rust SSH) pada port `22` yang langsung masuk ke `openrosd cli`.

### Tier 3 — VPN, Tunnel, L2 Daemons & QoS
1. WireGuard native via Linux `genetlink` (`nl80211`/`wireguard`) — tanpa butuh `wg` eksternal.
2. Aktifkan daemon Rust yang sudah ada di `openros-daemons`: **EoIP/EoIPv6**, **RSTP/MSTP**, **MVRP**, dan **Scheduler**.
3. Tambah interface **Bonding**, **GRE/IPIP**, **VXLAN**, **VRRP**, **NTP Client** (SNTP native Rust), dan **QoS** (`tc` / netlink qdisc).

### Tier 4 — Skema Penuh 519 Menu & Routing ISP
1. Muat `openros_model.json` & `openros_refusals.json` (519 menu RouterOS 7.24.8) langsung ke `openros-engine` untuk *strict property validation* dan *explicit refusal* (zero silent ignore).
2. Integrasi **FRR** (`bgpd`, `ospfd`, `bfdd`), **IPsec** (`strongSwan`), **PPPoE**, dan **eBPF/XDP FastTrack** bytecode sungguhan.
