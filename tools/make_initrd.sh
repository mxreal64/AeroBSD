#!/usr/bin/env bash
# AeroBSD — build initrd.img (USTAR archive)
# Packs: init, storaged, driverd, boot.policy
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${1:-$SCRIPT_DIR/build}"
OUT="$BUILD_DIR/initrd/initrd.img"

mkdir -p "$BUILD_DIR/initrd"

# boot.policy: SHA-512 of Tier S binaries and their capabilities
# Format: one line per binary: <sha512hex> <caps...>
generate_boot_policy() {
    local policy="$BUILD_DIR/initrd/boot.policy"
    {
        echo "# AeroBSD boot.policy (Revision 6)"
        for bin in init storaged driverd consoled spawnd sh netd; do
            local path="$BUILD_DIR/userland/$bin"
            if [[ -f "$path" ]]; then
                local hash
                hash=$(sha512sum "$path" | awk '{print $1}')
                case "$bin" in
                    init)     echo "$hash DriverSupervisor" ;;
                    driverd)  echo "$hash DriverSupervisor" ;;
                    storaged) echo "$hash BlockDevice" ;;
                    consoled) echo "$hash ConsoleDevice" ;;
                    spawnd)   echo "$hash Process" ;;
                    sh)       echo "$hash Process" ;;
                    netd)     echo "$hash DriverSupervisor" ;;
                esac
            fi
        done
    } > "$policy"
    echo "$policy"
}

# Build USTAR archive (using GNU tar with --format=ustar)
TMP_DIR=$(mktemp -d)
trap "rm -rf $TMP_DIR" EXIT

mkdir -p "$TMP_DIR/bin"

for bin in init storaged driverd consoled spawnd sh netd; do
    if [[ -f "$BUILD_DIR/userland/$bin" ]]; then
        cp "$BUILD_DIR/userland/$bin" "$TMP_DIR/bin/$bin"
        chmod 755 "$TMP_DIR/bin/$bin"
    else
        echo "[warn] $bin not found in build, skipping"
    fi
done

POLICY=$(generate_boot_policy)
cp "$POLICY" "$TMP_DIR/boot.policy"

# Pack
tar --format=ustar -C "$TMP_DIR" -cf "$OUT" .

echo "[initrd] created $OUT ($(du -sh "$OUT" | awk '{print $1}'))"
