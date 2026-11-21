#!/usr/bin/env bash
# Build a userland Tier S binary as a freestanding static ELF64
# Usage: build_userland.sh <source.cpp> <output>
set -euo pipefail

SRC="$1"
OUT="$2"
if command -v x86_64-elf-g++ >/dev/null 2>&1; then
    GPP="${GPP:-x86_64-elf-g++}"
elif command -v clang++ >/dev/null 2>&1; then
    GPP="${GPP:-clang++ --target=x86_64-unknown-none-elf}"
else
    GPP="${GPP:-g++}"
fi

mkdir -p "$(dirname "$OUT")"

$GPP \
    -std=c++20 \
    -ffreestanding \
    -fno-exceptions \
    -fno-rtti \
    -fno-pic \
    -nostdlib \
    -static \
    -e _start \
    -O2 \
    -Wall \
    "$SRC" \
    -o "$OUT"

echo "[userland] built: $OUT"
