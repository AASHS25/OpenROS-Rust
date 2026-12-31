#!/usr/bin/env bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# Adapted from https://github.com/PawanOsman/OpenROS (tools/create-data-disk.sh)
# Rootless 128 MiB OPENROS-DATA ext4 data disk builder for QEMU/VM deployments.
set -euo pipefail
umask 077

usage() {
    echo "Usage: $0 [--format raw|qcow2] OUTPUT"
    echo "Create a new 128 MiB OPENROS-DATA ext4 filesystem without overwriting existing files."
}

format=""
while (($#)); do
    case "$1" in
        --format) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; format=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) break ;;
    esac
done
[[ $# == 1 && -n "$1" && "$1" != */ ]] || { usage >&2; exit 2; }
output=$1
if [[ -z "$format" ]]; then
    format=qcow2
    [[ "$output" == *.raw ]] && format=raw
fi
[[ "$format" == raw || "$format" == qcow2 ]] || { usage >&2; exit 2; }
if [[ -e "$output" || -L "$output" ]]; then
    printf 'Refusing to overwrite %s\n' "$output" >&2
    exit 1
fi

parent=$(cd -- "$(dirname -- "$output")" && pwd -P)
work=$(mktemp -d -- "$parent/.openros-disk.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
truncate -s 128M "$work/data.raw"
mkfs.ext4 -q -F -L OPENROS-DATA "$work/data.raw"
if [[ "$format" == qcow2 ]]; then
    qemu-img convert -f raw -O qcow2 "$work/data.raw" "$work/data.qcow2"
fi
mv -n "$work/data.$format" "$output"
printf 'Created %s (%s, 128 MiB, label OPENROS-DATA)\n' "$output" "$format"
