#!/usr/bin/env bash
# OpenROS-Rust image builder (Linux 7.3 LTS + static musl openrosd + minimal rootfs).
# Run on a Linux x86_64 host (or WSL2) as root.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

KERNEL_VERSION="${KERNEL_VERSION:-7.3.1}"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-${KERNEL_VERSION}.tar.xz"
CACHE="${OPENROS_RUST_CACHE:-$HOME/.cache/openros-rust}"
OUT="${ROOT}/build"
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 4)}"
RUST_TARGET="${RUST_TARGET:-x86_64-unknown-linux-musl}"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build.sh must be run on Linux (or WSL2)."

mkdir -p "$CACHE" "$OUT"

log "Building static openrosd for ${RUST_TARGET}..."
(cd "$ROOT" && cargo build --release --target "$RUST_TARGET" -p openrosd)
BIN="$ROOT/target/${RUST_TARGET}/release/openrosd"
[ -x "$BIN" ] || die "Expected binary not found at $BIN"

log "Fetching Linux ${KERNEL_VERSION} (7.3 LTS)..."
TARBALL="$CACHE/linux-${KERNEL_VERSION}.tar.xz"
if [ ! -f "$TARBALL" ]; then
    curl -fL "$KERNEL_URL" -o "$TARBALL"
fi

KSRC="$CACHE/linux-${KERNEL_VERSION}"
if [ ! -d "$KSRC" ]; then
    tar -xf "$TARBALL" -C "$CACHE"
fi

log "Configuring and compiling Linux ${KERNEL_VERSION} with image/kernel.config..."
make -C "$KSRC" x86_64_defconfig
(cd "$KSRC" && ./scripts/kconfig/merge_config.sh -m .config "$HERE/kernel.config")
make -C "$KSRC" olddefconfig
make -C "$KSRC" -j"$NPROC" bzImage

cp "$KSRC/arch/x86/boot/bzImage" "$OUT/vmlinuz-${KERNEL_VERSION}-openros-rust"
cp "$BIN" "$OUT/openrosd"

log "Build complete:"
ls -lh "$OUT/vmlinuz-${KERNEL_VERSION}-openros-rust" "$OUT/openrosd"
