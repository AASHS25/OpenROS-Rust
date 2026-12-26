# OpenROS-Rust

**OpenROS-Rust** is a clean-room, high-performance, memory-safe RouterOS-compatible network operating system written in **Rust**, targeting **Linux 7.3 LTS** (with an OS-abstraction layer in `openros-sys` so alternative backends such as FreeBSD can be added cleanly).

## Goals

- **Low Footprint**: Single multi-call static Rust binary (`openrosd`) + minimal Linux 7.3 LTS rootfs (targeting < 128 MB RAM, instant CLI/daemon startup).
- **RouterOS-Compatible UX**: Hierarchical command menus (`/ip address`, `/interface`, `/system identity`, etc.), prefix abbreviation (`/ip add pr`), Safe Mode with transactional rollback, undo/redo history, and RouterOS binary sentence API (`8728`).
- **Modern Linux 7.3 LTS Data Plane**: Designed for `nftables`, Netlink (`rtnetlink`), WireGuard, FRR, and future **eBPF/XDP** fast-path forwarding (FastTrack).

## Workspace Layout

```text
OpenROS-Rust/
├── Cargo.toml                    # Cargo workspace
├── crates/
│   ├── openros-model/            # Typed RouterOS values, menu registry, item model
│   ├── openros-sys/              # OS backend trait (Linux Netlink/sysfs + Mock backend)
│   ├── openros-engine/           # Command engine, prefix resolution, Safe Mode, export
│   ├── openros-proto-rosapi/     # RouterOS binary sentence API codec & TCP server (8728)
│   └── openros-cli/              # Interactive RouterOS-style console & command parser
├── bin/
│   └── openrosd/                 # Single multi-call binary (cli, rosapi, version)
└── image/
    ├── kernel.config             # Linux 7.3 LTS minimal router kernel fragment (with eBPF/XDP)
    └── build.sh                  # Bootable ISO / rootfs builder for Linux 7.3 LTS
```

## Quick Start

Run tests across the entire workspace:

```bash
cargo test
```

Launch the interactive RouterOS-style console locally (using the in-memory mock backend on macOS/dev hosts, or Linux backend on Linux):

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

See [image/build.sh](image/build.sh) and [image/kernel.config](image/kernel.config) for kernel 7.3 LTS build options.

## Development Plan

Lihat rencana pengembangan lengkap per fase (Fase 0 – Fase 6) di [docs/PLAN.md](docs/PLAN.md).

