#!/bin/bash

# Copyright (c) 2026 Alibaba Group and its affiliates

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

#     http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# =============================================================
# One-step UKI baseline measurement from a partitioned disk image:
#   1. Extract the UKI (EFI/BOOT/BOOTX64.EFI) by mounting the image
#      read-only through qemu-nbd.
#   2. Compute PCR reference values with uki-pcr-measurer.
# Any disk image format recognized by qemu-img/qemu-nbd (for example qcow2
# or raw) is accepted, as long as the image has a partition table with an
# EFI system partition.
# The JSON result is printed to stdout; progress logs go to stderr.
# Requires root privileges.
# =============================================================
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

INPUT=""
OUTPUT=""
JSON_OUT=""
UKI_TMP=""
NBD_DEV=""
MNT_DIR=""

usage() {
    cat <<EOF
Usage: $0 -i <disk-image> [-o <uki-output-path>] [--json <result-path>]

Extract the UKI from a partitioned disk image and print its PCR reference
values as JSON in one step. The image may be in any format recognized by
qemu-img and qemu-nbd (for example qcow2 or raw).

Options:
  -i, --input <path>     Path to the disk image (required)
  -o, --output <path>    Keep the extracted UKI at this path (optional;
                         by default a temporary file is used and removed)
      --json <path>      Also save the JSON result to this path (optional)
  -h, --help             Show this help message

Examples:
  sudo bash $0 -i /path/to/disk.qcow2
  sudo bash $0 -i /path/to/disk.qcow2 -o /tmp/BOOTX64.EFI --json /tmp/pcr.json

Dependencies: qemu-nbd and qemu-img (qemu-utils), modprobe (kmod), and
mount/umount/lsblk (util-linux).
EOF
}

# Unmount the image, disconnect the NBD device, and drop temporary files.
cleanup() {
    if [[ -n "$MNT_DIR" ]]; then
        umount "$MNT_DIR" 2>/dev/null || true
        rmdir "$MNT_DIR" 2>/dev/null || true
    fi
    if [[ -n "$NBD_DEV" ]]; then
        qemu-nbd --disconnect "$NBD_DEV" 2>/dev/null || true
    fi
    if [[ -n "$UKI_TMP" ]]; then
        rm -f "$UKI_TMP"
    fi
}
trap cleanup EXIT

# Abort when the option being parsed has no value.
require_value() {
    if [[ $# -lt 2 ]]; then
        echo "Error: option '$1' requires a value" >&2
        usage
        exit 1
    fi
}

# Parse arguments.
while [[ $# -gt 0 ]]; do
    case "$1" in
        -i | --input)
            require_value "$@"
            INPUT="$2"
            shift 2
            ;;
        -o | --output)
            require_value "$@"
            OUTPUT="$2"
            shift 2
            ;;
        --json)
            require_value "$@"
            JSON_OUT="$2"
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage
            exit 1
            ;;
    esac
done

if [[ -z "$INPUT" ]]; then
    echo "Error: specify a disk image with -i/--input" >&2
    usage
    exit 1
fi

# Check privileges (required by modprobe, qemu-nbd, and mount).
if [[ $EUID -ne 0 ]]; then
    echo "Error: root privileges are required to extract the UKI from the image" >&2
    exit 1
fi

echo "[1/4] Checking required commands..." >&2
check_cmd() {
    local cmd
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "Error: required command '$cmd' was not found" >&2
            case "$cmd" in
                qemu-nbd | qemu-img)
                    echo "       Install qemu-utils with apt, or qemu-img with dnf/yum." >&2
                    ;;
                modprobe)
                    echo "       Install kmod with apt, dnf, or yum." >&2
                    ;;
                mount | umount | lsblk)
                    echo "       Install util-linux." >&2
                    ;;
            esac
            return 1
        fi
    done
}
check_cmd qemu-nbd qemu-img modprobe mount umount lsblk

# Locate the measurement tool: PATH (rpm install) first, then the repository
# build output, and finally build it from source when available.
if command -v uki-pcr-measurer >/dev/null 2>&1; then
    MEASURER=$(command -v uki-pcr-measurer)
elif [[ -x "$SCRIPT_DIR/../bin/uki-pcr-measurer" ]]; then
    MEASURER="$SCRIPT_DIR/../bin/uki-pcr-measurer"
elif [[ -f "$SCRIPT_DIR/go.mod" ]] && command -v go >/dev/null 2>&1; then
    echo "       Building uki-pcr-measurer..." >&2
    mkdir -p "$SCRIPT_DIR/../bin"
    (cd "$SCRIPT_DIR" && go build -o "$SCRIPT_DIR/../bin/uki-pcr-measurer" .)
    MEASURER="$SCRIPT_DIR/../bin/uki-pcr-measurer"
else
    echo "Error: uki-pcr-measurer was not found in PATH or $SCRIPT_DIR/../bin" >&2
    exit 1
fi
echo "       Using measurement tool: $MEASURER" >&2

echo "[2/4] Extracting the UKI from the image..." >&2

# Validate the input image.
if [[ ! -f "$INPUT" ]]; then
    echo "Error: input image does not exist: $INPUT" >&2
    exit 1
fi
qemu-img info "$INPUT" >/dev/null 2>&1 || {
    echo "Error: input is not a readable disk image or its format is not supported by qemu: $INPUT" >&2
    exit 1
}

# Load the NBD kernel module.
if lsmod | grep -q '^nbd '; then
    echo "       The nbd module is already loaded." >&2
else
    modprobe nbd max_part=8 || {
        echo "Error: failed to load the nbd module" >&2
        exit 1
    }
fi
if ! compgen -G "/dev/nbd*" >/dev/null; then
    echo "Error: no /dev/nbd* device nodes found; check the nbd module and udev" >&2
    exit 1
fi

# Pick an available NBD device: one without partition nodes.
NBD_CANDIDATE=""
for d in /dev/nbd*; do
    [[ -b "$d" ]] || continue
    if compgen -G "${d}p*" >/dev/null; then
        continue
    fi
    NBD_CANDIDATE="$d"
    break
done
if [[ -z "$NBD_CANDIDATE" ]]; then
    echo "Error: no available NBD device found; disconnect any unused devices first" >&2
    exit 1
fi
echo "       Using device: $NBD_CANDIDATE" >&2
qemu-nbd --connect "$NBD_CANDIDATE" --read-only "$INPUT" || {
    echo "Error: qemu-nbd failed to connect the image" >&2
    exit 1
}
# Only hand the device over for cleanup once the connection succeeded.
NBD_DEV="$NBD_CANDIDATE"

# Wait for partition device nodes.
for ((i = 0; i < 40; i++)); do
    compgen -G "${NBD_DEV}p*" >/dev/null && break
    sleep 0.25
done
if ! compgen -G "${NBD_DEV}p*" >/dev/null; then
    echo "Error: timed out waiting for partitions; the nbd max_part value may be too small" >&2
    exit 1
fi

# Locate the EFI system partition.
EFI_PART=""
if command -v fdisk >/dev/null 2>&1; then
    EFI_PART=$(fdisk -l "$NBD_DEV" 2>/dev/null | awk '/EFI System/ {print $1; exit}') || true
fi
if [[ -z "$EFI_PART" ]]; then
    # Fall back to the first vfat partition.
    EFI_PART=$(lsblk -rno NAME,FSTYPE "$NBD_DEV" 2>/dev/null | awk '$2=="vfat" {print "/dev/" $1; exit}') || true
fi
if [[ -z "$EFI_PART" ]]; then
    # Use the common second-partition layout as the final fallback.
    EFI_PART="${NBD_DEV}p2"
fi
if [[ ! -b "$EFI_PART" ]]; then
    echo "Error: could not locate an EFI partition ($EFI_PART does not exist)" >&2
    echo "       Image partitions:" >&2
    lsblk "$NBD_DEV" >&2
    exit 1
fi
echo "       EFI partition: $EFI_PART" >&2

# Mount the EFI partition read-only and extract the UKI.
MNT_DIR=$(mktemp -d /tmp/efi-mnt.XXXXXX)
mount -o ro "$EFI_PART" "$MNT_DIR" || {
    echo "Error: failed to mount $EFI_PART" >&2
    exit 1
}
SRC="$MNT_DIR/EFI/BOOT/BOOTX64.EFI"
if [[ ! -f "$SRC" ]]; then
    echo "Error: EFI/BOOT/BOOTX64.EFI was not found in the image" >&2
    echo "       Files in the EFI partition:" >&2
    find "$MNT_DIR" -maxdepth 4 -type f 2>/dev/null | sed 's/^/       /' >&2
    exit 1
fi

# Keep the extracted UKI only when -o/--output is given.
if [[ -n "$OUTPUT" ]]; then
    EFI_PATH="$OUTPUT"
    mkdir -p "$(dirname "$EFI_PATH")"
else
    UKI_TMP=$(mktemp /tmp/uki.XXXXXX)
    EFI_PATH="$UKI_TMP"
fi
cp "$SRC" "$EFI_PATH" || {
    echo "Error: failed to copy the UKI to $EFI_PATH" >&2
    exit 1
}
echo "       Extracted UKI: $EFI_PATH ($(stat -c%s "$EFI_PATH") bytes)" >&2

# Measure the UKI and print the JSON result to stdout.
echo "[3/4] Measuring PCR reference values..." >&2
if [[ -n "$JSON_OUT" ]]; then
    "$MEASURER" --image "$EFI_PATH" | tee "$JSON_OUT"
    echo "       JSON result saved to: $JSON_OUT" >&2
else
    "$MEASURER" --image "$EFI_PATH"
fi
if [[ -n "$OUTPUT" ]]; then
    echo "[4/4] Done; extracted UKI kept at: $OUTPUT" >&2
else
    echo "[4/4] Done" >&2
fi
