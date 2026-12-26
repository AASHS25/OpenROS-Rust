![OpenROS-Rust](Banner-OpenROS-Rust.png)

# OpenROS-Rust

**OpenROS-Rust** is a clean-room, high-performance, memory-safe RouterOS-compatible network operating system written in **Rust**, targeting **Linux 7.3 LTS** (with an OS-abstraction layer in `openros-sys` so alternative backends such as FreeBSD can be added cleanly).

## Goals

- **Low Footprint**: Single multi-call static Rust binary (`openrosd`) + minimal Linux 7.3 LTS rootfs (targeting < 128 MB RAM, instant CLI/daemon startup).
- **RouterOS-Compatible UX**: Hierarchical command menus (`/ip address`, `/interface`, `/interface bridge`, `/interface vlan`, `/ip route`, `/ip firewall`, `/system identity`, etc.), prefix abbreviation (`/ip add pr`), `[find ...]` queries, Safe Mode with transactional rollback, undo/redo history, WinBox 4 (`8291`), HTTPS REST API, and RouterOS binary sentence API (`8728`/`8729`).
- **Modern Linux 7.3 LTS Data Plane**: Native Netlink (`rtnetlink`), `nftables`, WireGuard, FRR, strongSwan IPsec, deterministic `ether1`/`ether2` port naming, and **eBPF/XDP** fast-path forwarding (FastTrack).

## Workspace Layout

```text
OpenROS-Rust/
├── Cargo.toml                    # Cargo workspace
├── crates/
│   ├── openros-model/            # Typed RouterOS values, menu registry, 7.24.8 schema loader
│   ├── openros-sys/              # OS backend trait & native Linux 7.3 LTS Netlink/sysfs backend
│   ├── openros-store/            # Atomic JSON config persistence (/rw/etc/openros) & undo/redo
│   ├── openros-firewall/         # RouterOS firewall to nftables translator & atomic applier
│   ├── openros-daemons/          # Async Rust daemons (EoIP, RSTP/MSTP, MVRP, MNDP, DNS proxy, scheduler)
│   ├── openros-auth/             # RBAC /user management, password hashing & certificates
│   ├── openros-routing/          # Dynamic routing orchestration (FRR BGP/OSPF/filters)
│   ├── openros-vpn/              # WireGuard & strongSwan IPsec configuration
│   ├── openros-qos/              # Linux tc traffic shaping (HTB, CAKE, FQ-CoDel, SFQ, PCQ)
│   ├── openros-ebpf/             # eBPF/XDP FastTrack & live flow telemetry
│   ├── openros-script/           # RouterOS scripting lexer/parser/VM & /import engine
│   ├── openros-backup/           # AEAD encrypted binary backup save/verify/load
│   ├── openros-engine/           # Command engine, prefix resolution, [find ...], Safe Mode, export
│   ├── openros-proto-rosapi/     # RouterOS binary sentence API async TCP/TLS server (8728/8729)
│   ├── openros-proto-rest/       # HTTPS REST API & WebFig server
│   ├── openros-proto-winbox/     # WinBox 4 protocol server (EC-SRP5 + M2 TLV, port 8291)
│   └── openros-cli/              # Interactive RouterOS-style console (Tab, F1/?, Ctrl+X Safe Mode)
├── bin/
│   └── openrosd/                 # Single multi-call binary (boot-init, cli, exec, rosapi, rest, winbox, ...)
└── image/
    ├── kernel.config             # Linux 7.3 LTS minimal router kernel fragment (eBPF/XDP + DRM fbcon)
    ├── initramfs-init            # BusyBox initramfs SquashFS + OverlayFS + OPENROS-DATA mounter
    ├── isolinux.cfg              # BIOS bootloader configuration
    ├── grub.cfg                  # UEFI bootloader configuration
    └── build.sh                  # Hybrid BIOS/UEFI bootable ISO builder for Linux 7.3 LTS
```

## Quick Start

Run tests across the entire workspace:

```bash
cargo test
```

Launch the interactive RouterOS-style console on Linux (native `rtnetlink` backend):

```bash
cargo run -p openrosd -- cli
```

Run a single command non-interactively:

```bash
cargo run -p openrosd -- exec "/system identity print"
cargo run -p openrosd -- exec "/ip address add interface=ether1 address=192.168.88.1/24"
```

Start the RouterOS Binary API server on loopback (default `127.0.0.1:8728`):

```bash
cargo run -p openrosd -- rosapi --listen 127.0.0.1:8728
```

## Building a Linux 7.3 LTS Image

On a Linux x86_64 host (or WSL2) with root privileges:

```bash
sudo bash image/build.sh
```

The resulting hybrid BIOS/UEFI ISO is written to `build/openros-rust-0.1-x86_64.iso` with checksums in `build/SHA256SUMS`.
See [image/build.sh](image/build.sh) and [image/kernel.config](image/kernel.config) for kernel 7.3 LTS build options.

## Development Plan

Lihat rencana pengembangan lengkap per fase (Fase 0 – Fase 6) di [docs/PLAN.md](docs/PLAN.md).

