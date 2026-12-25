#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# AeroBSD interactive console launcher
# Builds if stale/missing, then boots straight into the interactive shell
# (using KVM when /dev/kvm is accessible, or QEMU TCG otherwise).
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ ! -d build ]]; then
    cmake -B build
fi

cmake --build build --parallel "$(nproc 2>/dev/null || echo 4)"
./tools/make_initrd.sh "$SCRIPT_DIR/build"

echo ""
echo "Booting AeroBSD interactive console..."
echo "Useful file commands at aerobsd:/# prompt:"
echo "  ls, cd <dir>, pwd, mkdir <dir>, touch <file>, write <file> <text>,"
echo "  echo <text> > <file>, echo <text> >> <file>, cat <file>, cp, mv, rm, rmdir, stat"
echo "  Type 'shutdown' (or 'exit') to power off cleanly."
echo ""

SMP_FLAG=(--smp 2)
for arg in "$@"; do
    if [[ "$arg" == "--smp" ]]; then
        SMP_FLAG=()
        break
    fi
done

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    exec ./run_kvm.sh "${SMP_FLAG[@]}" --interactive "$@"
else
    echo "[warn] /dev/kvm unavailable; falling back to TCG via run_qemu.sh"
    exec ./run_qemu.sh "${SMP_FLAG[@]}" --interactive "$@"
fi
