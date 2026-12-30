#!/usr/bin/env bash
# Build a modular optional OpenROS-Rust extra package (.orospkg) that overlays onto the live rootfs via OverlayFS.
# Usage:
#   bash image/build-extra-pkg.sh <pkg-name> <version> <source-rootfs-dir> [description]
# Example:
#   bash image/build-extra-pkg.sh extra-tools 0.2.7 ./staging/extra-tools "Extra CLI utilities (iperf3, mtr, nmap)"
#
# Install on any OpenROS-Rust router by uploading the generated .orospkg into /rw/files (WinBox Files / SCP / /tool fetch)
# and rebooting. Manage via `/system package print|enable|disable|uninstall` or WinBox 4 -> System -> Packages.

set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "Usage: $0 <pkg-name> <version> <source-rootfs-dir> [description]" >&2
    exit 1
fi

PKG_NAME="$1"
PKG_VERSION="$2"
SRC_DIR="$3"
PKG_DESC="${4:-OpenROS-Rust optional package ${PKG_NAME}}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${ROOT}/build"

case "$PKG_NAME" in
    .|..|routeros|system|""|*[^a-zA-Z0-9._-]*)
        echo "ERROR: invalid extra package name '$PKG_NAME'" >&2
        exit 1
        ;;
esac
[ -d "$SRC_DIR" ] || { echo "ERROR: source directory '$SRC_DIR' not found" >&2; exit 1; }

# Sanitize description so it never contains newlines or unescaped quotes
SAFE_DESC="$(printf '%s' "$PKG_DESC" | tr '\r\n' '  ' | sed 's/\\/\\\\/g; s/"/\\"/g')"

mkdir -p "$OUT"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mksquashfs "$SRC_DIR" "$STAGE/${PKG_NAME}.sqfs" -comp xz -noappend -quiet
cat > "$STAGE/manifest.env" <<EOF
KIND=extra
NAME=${PKG_NAME}
VERSION=${PKG_VERSION}
ARCH=x86_64
BUILD_TIME=$(date -u +%s)
DESCRIPTION="${SAFE_DESC}"
EOF
(cd "$STAGE" && sha256sum "${PKG_NAME}.sqfs" manifest.env > SHA256SUMS)

OUT_FILE="$OUT/${PKG_NAME}-${PKG_VERSION}-x86_64.orospkg"
tar -cf "$OUT_FILE" -C "$STAGE" manifest.env SHA256SUMS "${PKG_NAME}.sqfs"
echo "Built extra package: $OUT_FILE ($(du -h "$OUT_FILE" | awk '{print $1}'))"
