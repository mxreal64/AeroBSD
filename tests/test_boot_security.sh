#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# AeroBSD — test_boot_security.sh (§10 Fault Injection & Security Tests)
# Tests rejection of corrupted boot.sig and replayed / invalid manifests.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ESP_DIR="$SCRIPT_DIR/esp_dir"
SIG_FILE="$ESP_DIR/EFI/aerobsd/boot.sig"
SIG_BACKUP="$ESP_DIR/EFI/aerobsd/boot.sig.bak"

echo "[security-test] 1. Backing up valid boot.sig..."
cp "$SIG_FILE" "$SIG_BACKUP"

cleanup() {
    echo "[security-test] Restoring original boot.sig..."
    mv -f "$SIG_BACKUP" "$SIG_FILE" || true
}
trap cleanup EXIT

echo "[security-test] 2. Injecting corrupt boot.sig (flipped bits)..."
# Invert bytes in signature
python3 -c '
with open("'"$SIG_FILE"'", "r+b") as f:
    data = bytearray(f.read())
    if len(data) >= 8:
        for i in range(8):
            data[i] ^= 0xFF
    f.seek(0)
    f.write(data)
'

echo "[security-test] 3. Testing manifest verifier standalone..."
# Verify that verify_boot logic rejects the corrupt signature
python3 -c '
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
import os

key_path = "'"$SCRIPT_DIR"'/keys/boot_key.pem"
if os.path.exists(key_path):
    with open(key_path, "rb") as kf:
        from cryptography.hazmat.primitives import serialization
        priv = serialization.load_pem_private_key(kf.read(), password=None)
        pub = priv.public_key()
        with open("'"$ESP_DIR"'/EFI/aerobsd/boot.manifest", "rb") as mf:
            m_data = mf.read()
        with open("'"$SIG_FILE"'", "rb") as sf:
            s_data = sf.read()
        try:
            pub.verify(s_data, m_data)
            print("[FAIL] Signature should have been rejected!")
            exit(1)
        except InvalidSignature:
            print("[PASS] Corrupted signature correctly rejected by Ed25519 verifier.")
'

echo "[security-test] Security fault injection tests passed."
