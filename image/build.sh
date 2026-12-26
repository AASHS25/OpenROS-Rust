#!/usr/bin/env bash
# OpenROS-Rust hybrid BIOS/UEFI ISO image builder
# Targets: Linux 7.3 LTS (or custom KERNEL_VERSION) + static musl openrosd + BusyBox initramfs + SquashFS/OverlayFS.
# Run on a Linux x86_64 host (Ubuntu/Debian/WSL2) as root.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

KERNEL_VERSION="${KERNEL_VERSION:-7.3.1}"
KERNEL_MAJOR="${KERNEL_VERSION%%.*}"
KERNEL_URL="${KERNEL_URL:-https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VERSION}.tar.xz}"
CACHE="${OPENROS_RUST_CACHE:-$HOME/.cache/openros-rust}"
OUT="${ROOT}/build"
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 4)}"
RUST_TARGET="${RUST_TARGET:-x86_64-unknown-linux-musl}"
ISO_NAME="${ISO_NAME:-openros-rust-0.1-x86_64.iso}"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build.sh must be run on Linux (or WSL2)."

missing=()
for cmd in cargo rustup curl tar make gcc flex bison bc xz cpio mksquashfs xorriso busybox; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if [ "${#missing[@]}" -gt 0 ]; then
    die "Missing host tools: ${missing[*]}. On Ubuntu/Debian run: sudo apt-get update && sudo apt-get install -y build-essential bc bison flex libelf-dev libssl-dev musl-tools busybox-static squashfs-tools xorriso isolinux syslinux-common grub-efi-amd64-bin mtools dosfstools curl xz-utils cpio"
fi

mkdir -p "$CACHE" "$OUT"

if ! rustup target list --installed | grep -qx "$RUST_TARGET"; then
    log "Adding Rust target ${RUST_TARGET}..."
    rustup target add "$RUST_TARGET"
fi

log "Building static musl openrosd for ${RUST_TARGET}..."
(cd "$ROOT" && cargo build --release --target "$RUST_TARGET" -p openrosd)
BIN="$ROOT/target/${RUST_TARGET}/release/openrosd"
[ -x "$BIN" ] || die "Expected binary not found at $BIN"
strip "$BIN" 2>/dev/null || true

log "Fetching Linux ${KERNEL_VERSION} from ${KERNEL_URL}..."
TARBALL="$CACHE/linux-${KERNEL_VERSION}.tar.xz"
if [ ! -f "$TARBALL" ]; then
    curl -fL "$KERNEL_URL" -o "$TARBALL" \
        || die "Failed to download ${KERNEL_URL}. Override with e.g. KERNEL_VERSION=6.12.22 sudo -E bash image/build.sh"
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

BUSYBOX="$(command -v busybox)"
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

ISOLINUX_BIN="/usr/lib/ISOLINUX/isolinux.bin"
LDLINUX_C32="/usr/lib/syslinux/modules/bios/ldlinux.c32"
[ -f "$ISOLINUX_BIN" ] || die "Missing $ISOLINUX_BIN (install isolinux)"
[ -f "$LDLINUX_C32" ] || die "Missing $LDLINUX_C32 (install syslinux-common)"
cp "$ISOLINUX_BIN" "$LDLINUX_C32" "$ISO_DIR/boot/isolinux/"

XORRISO_EFI_ARGS=()
if command -v grub-mkstandalone >/dev/null 2>&1 && command -v mkfs.vfat >/dev/null 2>&1 && command -v mcopy >/dev/null 2>&1; then
    grub-mkstandalone -O x86_64-efi -o "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" \
        "boot/grub/grub.cfg=$HERE/grub.cfg"
    truncate -s 4M "$ISO_DIR/boot/efiboot.img"
    mkfs.vfat -F 12 -n OPENROSEFI "$ISO_DIR/boot/efiboot.img" >/dev/null
    mmd -i "$ISO_DIR/boot/efiboot.img" ::/EFI ::/EFI/BOOT
    mcopy -i "$ISO_DIR/boot/efiboot.img" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
    XORRISO_EFI_ARGS=(-eltorito-alt-boot -e boot/efiboot.img -no-emul-boot -isohybrid-gpt-basdat)
fi

ISOHDPFX="/usr/lib/ISOLINUX/isohdpfx.bin"
XORRISO_MBR_ARGS=()
[ -f "$ISOHDPFX" ] && XORRISO_MBR_ARGS=(-isohybrid-mbr "$ISOHDPFX")

xorriso -as mkisofs \
    -o "$OUT/$ISO_NAME" \
    "${XORRISO_MBR_ARGS[@]}" \
    -b boot/isolinux/isolinux.bin \
    -c boot/isolinux/boot.cat \
    -no-emul-boot -boot-load-size 4 -boot-info-table \
    "${XORRISO_EFI_ARGS[@]}" \
    -R -J -V "OPENROS-RUST" \
    "$ISO_DIR"

(cd "$OUT" && sha256sum "$ISO_NAME" > SHA256SUMS)
ISO_MB="$(du -m "$OUT/$ISO_NAME" | awk '{print $1}')"
log "ISO built: $OUT/$ISO_NAME (${ISO_MB} MiB)"
ls -lh "$OUT/$ISO_NAME" "$OUT/SHA256SUMS"
