#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# AeroBSD QEMU test runner (§10)
# Runs the Intel IOMMU config from the spec.
# Usage: ./run_qemu.sh [--debug] [--smp N]
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
ESP_DIR="$SCRIPT_DIR/esp_dir"
XFS_IMG="$SCRIPT_DIR/xfs.img"
if [[ -z "${OVMF_CODE:-}" ]]; then
    if [[ -f /usr/share/OVMF/x64/OVMF_CODE.4m.fd ]]; then
        OVMF_CODE="/usr/share/OVMF/x64/OVMF_CODE.4m.fd"
    else
        OVMF_CODE="/usr/share/OVMF/OVMF_CODE.fd"
    fi
fi
if [[ -z "${OVMF_VARS:-}" ]]; then
    if [[ -f /usr/share/OVMF/x64/OVMF_VARS.4m.fd ]]; then
        OVMF_VARS_TEMPLATE="/usr/share/OVMF/x64/OVMF_VARS.4m.fd"
    else
        OVMF_VARS_TEMPLATE="/usr/share/OVMF/OVMF_VARS.fd"
    fi
else
    OVMF_VARS_TEMPLATE="$OVMF_VARS"
fi
OVMF_VARS="$BUILD_DIR/OVMF_VARS.fd"

DEBUG=0
GUI=0
QMP_SOCK=""
SMP=4
SECURE_BOOT=0
CMDLINE="aero.mitigations=auto"

while [[ $# -gt 0 ]]; do
    case $1 in
        --debug)       DEBUG=1 ; shift ;;
        --gui)         GUI=1 ; shift ;;
        --qmp)         QMP_SOCK="$2" ; shift 2 ;;
        --smp)         SMP="$2" ; shift 2 ;;
        --secure-boot) SECURE_BOOT=1 ; shift ;;
        --test)        CMDLINE="aero.mitigations=auto aero.autoshutdown" ; shift ;;
        --no-mitigations) CMDLINE="aero.mitigations=off aero.autoshutdown" ; shift ;;
        --interactive) CMDLINE="aero.mitigations=auto aero.shell=interactive" ; shift ;;
        --desktop)     CMDLINE="aero.mitigations=auto aero.ui=desktop" ; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

# ── Ensure build exists ───────────────────────────────────────────────────
if [[ ! -f "$BUILD_DIR/kernel/kernel.elf" ]]; then
    echo "Run 'cmake --build build' first"
    exit 1
fi

# ── Set up ESP directory ───────────────────────────────────────────────────
mkdir -p "$ESP_DIR/EFI/aerobsd"
mkdir -p "$ESP_DIR/EFI/BOOT"
mkdir -p "$ESP_DIR/loader/entries"

cp "$BUILD_DIR/boot/aeroboot.efi" "$ESP_DIR/EFI/aerobsd/"
cp "$BUILD_DIR/kernel/kernel.elf"  "$ESP_DIR/EFI/aerobsd/"
cp "$BUILD_DIR/initrd/initrd.img"  "$ESP_DIR/EFI/aerobsd/"

SIGN_TOOL=""
if [[ -f "$BUILD_DIR/tools/sign_manifest" ]]; then
    SIGN_TOOL="$BUILD_DIR/tools/sign_manifest"
elif [[ -f "$SCRIPT_DIR/tools/sign_manifest" ]]; then
    SIGN_TOOL="$SCRIPT_DIR/tools/sign_manifest"
fi

if [[ -n "$SIGN_TOOL" ]]; then
    "$SIGN_TOOL" \
        --kernel  "$ESP_DIR/EFI/aerobsd/kernel.elf" \
        --initrd  "$ESP_DIR/EFI/aerobsd/initrd.img" \
        --cmdline "$CMDLINE" \
        --key     "$SCRIPT_DIR/keys/boot_key.pem" \
        --out-manifest "$ESP_DIR/EFI/aerobsd/boot.manifest" \
        --out-sig      "$ESP_DIR/EFI/aerobsd/boot.sig"
else
    echo "[warn] sign_manifest not found; generating unsigned dev manifest"
    python3 "$SCRIPT_DIR/tools/make_dev_manifest.py" \
        --kernel  "$ESP_DIR/EFI/aerobsd/kernel.elf" \
        --initrd  "$ESP_DIR/EFI/aerobsd/initrd.img" \
        --cmdline "$CMDLINE" \
        --out-manifest "$ESP_DIR/EFI/aerobsd/boot.manifest" \
        --out-sig      "$ESP_DIR/EFI/aerobsd/boot.sig"
fi

# systemd-boot config
# Fallback path: OVMF boots this directly (no systemd-boot needed for dev)
cp "$BUILD_DIR/boot/aeroboot.efi" "$ESP_DIR/EFI/BOOT/BOOTX64.EFI"

cat > "$ESP_DIR/loader/entries/aerobsd.conf" <<EOF
title   AeroBSD
efi     /EFI/aerobsd/aeroboot.efi
EOF

# ── Create XFS image if needed ────────────────────────────────────────────
if [[ ! -f "$XFS_IMG" ]]; then
    echo "Creating XFS image..."
    dd if=/dev/zero of="$XFS_IMG" bs=1M count=2048 status=progress
    # XFS v5 with features compatible with spec §5.6 case A:
    # no nrext64, no meta_uuid, no needsrepair, no quota
    mkfs.xfs -f \
        -m crc=1,finobt=1,rmapbt=0,reflink=0,bigtime=1,inobtcount=1 -n ftype=1 -i sparse=1,nrext64=0 \
        -d agcount=4 \
        "$XFS_IMG"
    echo "XFS image created"
fi

# ── OVMF vars (copy template so we don't pollute the original) ───────────
cp "$OVMF_VARS_TEMPLATE" "$OVMF_VARS"

# ── Build QEMU command ────────────────────────────────────────────────────
QEMU_ARGS=(
    qemu-system-x86_64
    -machine q35,kernel-irqchip=split
    -accel kvm -cpu host,migratable=off,+invtsc
    -smp "$SMP"
    -m 2G

    # Intel IOMMU (§10)
    -device intel-iommu,intremap=on,eim=on

    # OVMF firmware
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
    -drive "if=pflash,format=raw,file=$OVMF_VARS"

    # ESP (FAT, read-write so systemd-boot can update)
    -drive "format=raw,file=fat:rw:$ESP_DIR"

    # NVMe block device
    -drive "if=none,id=nvm0,format=raw,file=$XFS_IMG"
    -device nvme,serial=aero0,drive=nvm0

    # QEMU edu device (for Tier 2 driver test, §9)
    -device edu

    # QEMU xHCI controller and USB HID keyboard + tablet (Tier 1 xHCI & HID, §9 M2, §14 M4)
    -device qemu-xhci -device usb-kbd -device usb-tablet

    # VirtIO-Net PCI 1.0 modern NIC (§0.1, §9 M2, tested by netd via VT-d + MMIO)
    -netdev user,id=net0
    -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on

    # Console
    -serial stdio
)

if [[ "$GUI" == "1" ]]; then
    QEMU_ARGS+=(-display gtk)
else
    QEMU_ARGS+=(-display none)
fi

if [[ -n "$QMP_SOCK" ]]; then
    QEMU_ARGS+=(-qmp "unix:$QMP_SOCK,server,nowait")
fi

QEMU_ARGS+=(
    # Clean exit via debug port
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
    -no-reboot
)

if [[ "$SECURE_BOOT" == "1" ]]; then
    echo "[qemu] Secure Boot mode"
    # Need enrolled keys in OVMF_VARS; skip for now
fi

if [[ "$DEBUG" == "1" ]]; then
    QEMU_ARGS+=(
        -s          # GDB stub on :1234
        -S          # pause at start
    )
    echo "[qemu] Debug mode: connect GDB with 'target remote :1234'"
fi

echo "[qemu] SMP=$SMP, IOMMU=on, Secure Boot=$SECURE_BOOT"
echo ""

exec "${QEMU_ARGS[@]}"
