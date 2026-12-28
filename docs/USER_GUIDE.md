# Dokumentasi OpenROS-Rust

Panduan instalasi, konfigurasi, upgrade, dan paket ekstra untuk **OpenROS-Rust** (versi online interaktif tersedia di https://dionipe.github.io/OpenROS-Rust/docs.html).

---

## 1. Pengenalan & Port Default

**OpenROS-Rust** adalah sistem operasi router open-source yang ditulis dengan Rust di atas kernel **Linux 7.3 LTS**. Seluruh layanan manajemen dikemas dalam biner statis multi-call `openrosd` dengan konfigurasi persisten pada partisi `/rw`.

| Layanan | Port | Keterangan |
|---|---|---|
| **SSH & SFTP/SCP** | `22/tcp` | Console CLI interaktif + transfer file via SCP/SFTP |
| **WebFig & REST API (HTTP)** | `80/tcp` | Antarmuka web (`/webfig/`) dan endpoint `/rest/*` |
| **WebFig & REST API (HTTPS)** | `443/tcp` | TLS self-signed otomatis + SSTP duplex tunnel |
| **WinBox 4** | `8291/tcp` | Protokol EC-SRP5 + M2 TLV kompatibel WinBox 4 |
| **RouterOS Binary API** | `8728/tcp`, `8729/tcp` | Sentence API plaintext & TLS |
| **SNMP Agent** | `161/udp` | SNMPv1/v2c (`IF-MIB`, `ifXTable`, `HOST-RESOURCES-MIB`, `MIKROTIK-MIB`) |

- **Login default**: username `admin`, password kosong. Ubah segera dengan:
  ```text
  /user set admin password="password-baru"
  ```

---

## 2. Instalasi ke Disk (BIOS & UEFI)

1. Unduh ISO terbaru dari https://github.com/dionipe/OpenROS-Rust/releases/latest dan boot VM/mesin fisik (mendukung Legacy BIOS & UEFI).
2. Cek perangkat disk dan jalankan installer:
   ```text
   /disk print
   /system install disk=/dev/vda
   ```
   *(Gunakan `/dev/sda` untuk SATA/SCSI atau `/dev/nvme0n1` untuk NVMe).*
3. Installer membuat partisi boot FAT32 (`OPENROSBOOT`) dan partisi data persisten ext4 (`OPENROSRW` → `/rw`).
4. Jalankan `/system shutdown`, lepas CD-ROM ISO, lalu boot ulang dari disk.

---

## 3. Konfigurasi Jaringan Dasar

```text
# Identitas, IP, dan default gateway
/system identity set name="Router-Core"
/ip address add address=192.168.200.5/24 interface=ether1 comment="WAN"
/ip address add address=192.168.88.1/24 interface=ether2 comment="LAN"
/ip route add dst-address=0.0.0.0/0 gateway=192.168.200.254

# Bridge & VLAN
/interface bridge add name=bridge-lan vlan-filtering=yes
/interface bridge port add bridge=bridge-lan interface=ether2 pvid=10
/interface vlan add name=vlan10 vlan-id=10 interface=bridge-lan
/ip address add address=10.10.10.1/24 interface=vlan10
```

---

## 4. DHCP & DNS

```text
# DHCP Client (WAN)
/ip dhcp-client add interface=ether1 add-default-route=yes use-peer-dns=yes

# DHCP Server (LAN) — atau gunakan WinBox: IP -> DHCP Server -> DHCP Setup
/ip pool add name=lan-pool ranges=192.168.88.10-192.168.88.250
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1,1.1.1.1
/ip dhcp-server add name=dhcp-lan interface=ether2 address-pool=lan-pool lease-time=10m

# DNS Resolver & Static Entry (otomatis sinkron ke /etc/resolv.conf)
/ip dns set servers=1.1.1.1,8.8.8.8 allow-remote-requests=yes
/ip dns static add name=router.lan address=192.168.88.1
```

---

## 5. Firewall (nftables) & Queues (QoS)

```text
# NAT Masquerade & Filter dasar
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
/ip firewall filter add chain=input connection-state=established,related action=accept
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related

# Simple Queue & Queue Tree (Linux tc HTB)
/queue simple add name=client-10 target=192.168.88.10/32 max-limit=10M/20M
/queue type add name=cake-wan kind=cake
/queue tree add name=wan-down parent=global packet-mark=down-pkt queue=default-small max-limit=100M
```

---

## 6. Routing Hybrid (BIRD 3 untuk BGP & FRR untuk MPLS/OSPF)

Mulai **v0.4.1**, OpenROS-Rust menjalankan arsitektur **Hybrid Routing**:
- **BIRD 3.1.8 (multithreaded)**: menangani **BGP** (IPv4/IPv6, Route Reflector, Multihop, Passive, TCP MD5, BFD), **Routing Filters**, dan **RPKI ROA** (`/etc/bird/bird.conf` + `/rw/etc/bird-custom.conf`, divalidasi dengan `bird -p` sebelum `birdc configure`).
- **FRR (`mgmtd`, `zebra`, `ospfd`, `bfdd`, `ldpd`)**: menangani **MPLS LDP**, **OSPF**, dan **BFD** + sysctl kernel MPLS (`net.mpls.platform_labels`).

```text
# BGP (otomatis dirender ke BIRD 3)
/routing bgp instance add name=core-bgp as=65001 router-id=10.255.0.1
/routing filter rule add chain=isp-in prefix=0.0.0.0/0 action=accept local-pref=200
/routing bgp connection add name=peer-isp instance=core-bgp remote.address=192.168.200.254 remote.as=65000 input-filter=isp-in

# MPLS LDP (FRR ldpd + kernel MPLS)
/mpls ldp add lsr-id=10.255.0.1 transport-addresses=10.255.0.1
/mpls ldp interface add interface=ether1
/mpls interface add interface=ether1 mpls-mtu=1508 input=yes

# OSPF v2 (FRR ospfd)
/routing ospf instance add name=default-v2 version=2 router-id=10.255.0.1
/routing ospf area add name=backbone area-id=0.0.0.0 instance=default-v2
/routing ospf interface-template add area=backbone interfaces=ether2 networks=192.168.88.0/24
```

Seluruh menu ini juga dapat dikelola dari **WinBox 4** (`Routing → BGP`, `Routing → Filters`, `MPLS`) maupun **WebFig** (`Routing → Overview (BIRD 3 + FRR)`, `Routing → BGP (BIRD 3)`, `Routing → MPLS / LDP (FRR)`, `Routing → OSPF (FRR)`, `Routing → Filters (BIRD 3)`, `Routing → BFD & RPKI`).

---

## 7. VPN, PPPoE & Certificates

```text
# WireGuard
/interface wireguard add name=wg0 listen-port=13231
/ip address add address=10.200.0.1/24 interface=wg0
/interface wireguard peers add interface=wg0 public-key="<CLIENT_PUBKEY>" allowed-address=10.200.0.2/32

# Certificates & OpenVPN Server (sertifikat bawaan 'openros-tls' juga langsung tersedia)
/certificate add name=vpn-cert common-name=vpn.domain.tld key-size=2048 days-valid=3650
/certificate sign vpn-cert
/interface ovpn-server server add name=ovpn1 port=1194 mode=ip protocol=tcp default-profile=default certificate=vpn-cert

# PPP & PPPoE Server
/ip pool add name=ppp-pool ranges=10.50.0.10-10.50.0.250
/ppp profile add name=ppp-prof local-address=10.50.0.1 remote-address=ppp-pool dns-server=1.1.1.1
/ppp secret add name=user1 password=rahasia service=any profile=ppp-prof
/interface pppoe-server server add service-name=isp-pppoe interface=ether2 default-profile=ppp-prof
```

---

## 8. Monitoring (SNMP & Traffic Flow)

```text
# SNMPv1/v2c
/snmp set enabled=yes contact="noc@domain.tld" location="DC-Jakarta"
/snmp community set public addresses=0.0.0.0/0 read-access=yes
```

- **Traffic Flow (NetFlow v5 / v9 / IPFIX)**: atur melalui WinBox **IP → Traffic Flow** atau WebFig **IP → Traffic Flow**.
- **Diagnostik**: `/ping`, `/tool traceroute`, `/tool torch`, Speed Test, Netwatch, Traffic Monitor, Packet Sniffer, Email SMTP, dan PPPoE AC Scan.

---

## 9. Upgrade Sistem & Paket Ekstra Modular (`.orospkg`)

### Upgrade Online & Rollback
```text
/system package update check-for-updates
/system package update install

# Rollback ke versi sebelumnya
/system package downgrade
```

### 8 Paket Ekstra Modular (OverlayFS)
Pasang online dengan `/system package update download package=<nama>` lalu `/system reboot`, atau upload file `.orospkg` ke **Files**:

| Paket | Deskripsi | Manajemen |
|---|---|---|
| `container` | OCI runtime `crun` + native pull Docker Hub/GHCR | WinBox & WebFig **Container** |
| `proxy-lb` | HAProxy 3.x L4/L7 reverse proxy & load balancer | CLI `/tool proxy-lb`, WebFig **Proxy-LB** |
| `user-manager` | FreeRADIUS 3.x AAA (UDP 1812/1813) | WinBox & WebFig **User Manager** |
| `iot` | Mosquitto MQTT broker (TCP 1883) | WinBox & WebFig **IoT (MQTT)** |
| `ups` | NUT UPS daemon (`upsd`, `upsc`) | WinBox & WebFig **System → UPS** |
| `gps` | `gpsd`, `gpspipe`, `gpsctl` | WinBox & WebFig **System → GPS** |
| `ipv6-ra` | `radvd` IPv6 Router Advertisement (SLAAC) | WinBox & WebFig **IPv6 → ND** |
| `extra-tools` | `iperf3`, `mtr`, `ethtool`, `socat`, `conntrack`, `lsof`, `dig` | SSH / Web Terminal |

### User Manager (FreeRADIUS 3.x) di WebFig & WinBox 4
1. Pasang paket ekstra `user-manager` lalu reboot:
   ```text
   /system package update download package=user-manager
   /system reboot
   ```
2. Buka menu **User Manager** di WebFig (`#user-manager`) atau WinBox 4:
   - **Limitations**: buat batas kecepatan & sesi (`rate-limit-rx`/`tx` → `Mikrotik-Rate-Limit`, `session-limit` → `Session-Timeout`, `ip-pool` → `Framed-Pool`).
   - **Profiles** & **Profile Limitations**: buat profil paket lalu hubungkan profil ke limitation.
   - **Routers (NAS)**: daftarkan IP router klien PPPoE/HotSpot beserta `shared-secret` (`127.0.0.1` otomatis tersedia).
   - **Users**: buat akun pelanggan dan pilih **Profile** (atau hubungkan lewat **User Profiles**).
3. Setiap perubahan otomatis menyinkronkan `/rw/etc/freeradius/{clients.conf,users}` dan me-reload FreeRADIUS. Uji login langsung lewat tab **Overview & Test (`radtest`)** atau pantau sesi aktif di **Sessions (Live)** dan log di **Config & Logs**.

Contoh **Proxy-LB (HAProxy)** via CLI:
```text
/tool proxy-lb backend add name=app_pool balance=roundrobin servers="s1=192.168.88.10:80,s2=192.168.88.11:80"
/tool proxy-lb frontend add name=http_in bind-address=* bind-port=8080 mode=http default-backend=app_pool
/tool proxy-lb set enabled=yes maxconn=4096
/tool proxy-lb apply
```

---

## 10. REST API

```bash
# GET IP Addresses
curl -u admin: http://192.168.88.1/rest/ip/address

# PUT (add)
curl -X PUT -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"address":"10.0.0.1/24","interface":"ether2"}' \
  http://192.168.88.1/rest/ip/address

# PATCH (set)
curl -X PATCH -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"comment":"DMZ"}' \
  http://192.168.88.1/rest/ip/address/*1

# POST /rest/exec (CLI command)
curl -X POST -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"command":"/system resource print"}' \
  http://192.168.88.1/rest/exec

# Hybrid Routing live status & reload (BIRD 3 + FRR)
curl -u admin: http://192.168.88.1/rest/routing/bird/status
curl -u admin: http://192.168.88.1/rest/routing/frr/status
```

---

*OpenROS-Rust adalah proyek independen dan tidak berafiliasi dengan MikroTik. RouterOS dan WinBox adalah merek milik MikroTik.*
