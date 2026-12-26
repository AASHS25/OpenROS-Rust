#!/usr/bin/env bash
# OpenROS-Rust hybrid BIOS/UEFI ISO image builder
# Targets: Linux 7.3 LTS + static musl openrosd + BusyBox initramfs + SquashFS/OverlayFS (< 120 MB ISO).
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
ISO_NAME="${ISO_NAME:-openros-rust-0.1-x86_64.iso}"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build.sh must be run on Linux (or WSL2)."

mkdir -p "$CACHE" "$OUT"

log "Building static musl openrosd for ${RUST_TARGET}..."
(cd "$ROOT" && cargo build --release --target "$RUST_TARGET" -p openrosd)
BIN="$ROOT/target/${RUST_TARGET}/release/openrosd"
[ -x "$BIN" ] || die "Expected binary not found at $BIN"
strip "$BIN" 2>/dev/null || true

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

VMLINUZ="$OUT/vmlinuz"
cp "$KSRC/arch/x86/boot/bzImage" "$VMLINUZ"
cp "$BIN" "$OUT/openrosd"

log "Building minimal BusyBox initramfs..."
INITRD_DIR="$(mktemp -d)"
ROOTFS_DIR="$(mktemp -d)"
ISO_DIR="$(mktemp -d)"
trap 'rm -rf "$INITRD_DIR" "$ROOTFS_DIR" "$ISO_DIR"' EXIT

BUSYBOX="$(command -v busybox || true)"
[ -n "$BUSYBOX" ] || die "busybox not found (install busybox-static)"

mkdir -p "$INITRD_DIR"/{bin,sbin,proc,sys,dev,mnt,run}
cp "$BUSYBOX" "$INITRD_DIR/bin/busybox"
chmod +x "$INITRD_DIR/bin/busybox"
for cmd in sh mount umount mkdir cat switch_root blkid sleep; do
    ln -sf busybox "$INITRD_DIR/bin/$cmd"
done
cp "$HERE/initramfs-init" "$INITRD_DIR/init"
chmod +x "$INITRD_DIR/init"
(cd "$INITRD_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | xz -9 --check=crc32 > "$OUT/initramfs.cpio.xz")

log "Building minimal musl SquashFS rootfs..."
mkdir -p "$ROOTFS_DIR"/{bin,sbin,etc/openros,proc,sys,dev,run,rw,tmp}
cp "$BIN" "$ROOTFS_DIR/bin/openrosd"
cp "$BUSYBOX" "$ROOTFS_DIR/bin/busybox"
chmod +x "$ROOTFS_DIR/bin/openrosd" "$ROOTFS_DIR/bin/busybox"
ln -sf busybox "$ROOTFS_DIR/bin/sh"
cat > "$ROOTFS_DIR/sbin/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin
export OPENROS_CONFIG=/rw/etc/openros/config.json
echo "Booting OpenROS-Rust (Linux 7.3 LTS)..."
exec /bin/openrosd cli
EOF
chmod +x "$ROOTFS_DIR/sbin/init"

mksquashfs "$ROOTFS_DIR" "$OUT/system.sqfs" -comp xz -noappend -quiet

log "Assembling hybrid BIOS/UEFI ISO (${ISO_NAME})..."
mkdir -p "$ISO_DIR/boot/isolinux" "$ISO_DIR/EFI/BOOT"
cp "$VMLINUZ" "$ISO_DIR/boot/vmlinuz"
cp "$OUT/initramfs.cpio.xz" "$ISO_DIR/boot/initramfs.cpio.xz"
cp "$OUT/system.sqfs" "$ISO_DIR/boot/system.sqfs"
cp "$HERE/isolinux.cfg" "$ISO_DIR/boot/isolinux/isolinux.cfg"

# BIOS ISOLINUX files (if installed on build host)
for f in /usr/lib/ISOLINUX/isolinux.bin /usr/lib/syslinux/modules/bios/ldlinux.c32; do
    [ -f "$f" ] && cp "$f" "$ISO_DIR/boot/isolinux/"
done

# UEFI GRUB standalone EFI image (if grub-mkstandalone is installed)
if command -v grub-mkstandalone >/dev/null 2>&1; then
    grub-mkstandalone -O x86_64-efi -o "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" \
        "boot/grub/grub.cfg=$HERE/grub.cfg"
fi

if command -v xorriso >/dev/null 2>&1 && [ -f "$ISO_DIR/boot/isolinux/isolinux.bin" ]; then
    xorriso -as mkisofs \
        -o "$OUT/$ISO_NAME" \
        -b boot/isolinux/isolinux.bin \
        -c boot/isolinux/boot.cat \
        -no-emul-boot -boot-load-size 4 -boot-info-table \
        -R -J -V "OPENROS-RUST" \
        "$ISO_DIR"
    (cd "$OUT" && sha256sum "$ISO_NAME" > SHA256SUMS)
    ISO_MB="$(du -m "$OUT/$ISO_NAME" | awk '{print $1}')"
    log "ISO built: $OUT/$ISO_NAME (${ISO_MB} MiB)"
else
    log "xorriso/isolinux not present; kernel, initramfs, and system.sqfs ready in $OUT/"
fi
