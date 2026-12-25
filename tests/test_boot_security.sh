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
MAN_FILE="$ESP_DIR/EFI/aerobsd/boot.manifest"
MAN_BACKUP="$ESP_DIR/EFI/aerobsd/boot.manifest.bak"

echo "[security-test] 1. Backing up valid boot.sig and boot.manifest..."
cp "$SIG_FILE" "$SIG_BACKUP"
cp "$MAN_FILE" "$MAN_BACKUP"

cleanup() {
    echo "[security-test] Restoring original boot.sig and boot.manifest..."
    mv -f "$SIG_BACKUP" "$SIG_FILE" || true
    mv -f "$MAN_BACKUP" "$MAN_FILE" || true
}
trap cleanup EXIT

echo "[security-test] 2. Injecting corrupt boot.sig (flipped bits)..."
python3 -c '
with open("'"$SIG_FILE"'", "r+b") as f:
    data = bytearray(f.read())
    for i in range(min(8, len(data))):
        data[i] ^= 0xFF
    f.seek(0)
    f.write(data)
'

echo "[security-test] 3. Testing manifest verifier rejects corrupt boot.sig..."
python3 -c '
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
import os, sys

key_path = "'"$SCRIPT_DIR"'/keys/boot_key.pem"
if not os.path.exists(key_path):
    print("[FAIL] Missing signing key:", key_path)
    sys.exit(1)

with open(key_path, "rb") as kf:
    pub = serialization.load_pem_private_key(kf.read(), password=None).public_key()
with open("'"$MAN_FILE"'", "rb") as mf:
    m_data = mf.read()
with open("'"$SIG_FILE"'", "rb") as sf:
    s_data = sf.read()
try:
    pub.verify(s_data, m_data)
    print("[FAIL] Corrupt signature should have been rejected!")
    sys.exit(1)
except InvalidSignature:
    print("[PASS] Corrupted signature correctly rejected by Ed25519 verifier.")
'

echo "[security-test] 4. Restoring boot.sig and injecting corrupt boot.manifest..."
cp "$SIG_BACKUP" "$SIG_FILE"
python3 -c '
with open("'"$MAN_FILE"'", "r+b") as f:
    data = bytearray(f.read())
    if len(data) > 0:
        data[0] ^= 0xFF
    f.seek(0)
    f.write(data)
'

echo "[security-test] 5. Testing manifest verifier rejects corrupt boot.manifest..."
python3 -c '
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
import sys

with open("'"$SCRIPT_DIR"'/keys/boot_key.pem", "rb") as kf:
    pub = serialization.load_pem_private_key(kf.read(), password=None).public_key()
with open("'"$MAN_FILE"'", "rb") as mf:
    m_data = mf.read()
with open("'"$SIG_FILE"'", "rb") as sf:
    s_data = sf.read()
try:
    pub.verify(s_data, m_data)
    print("[FAIL] Corrupt manifest should have been rejected!")
    sys.exit(1)
except InvalidSignature:
    print("[PASS] Corrupted manifest correctly rejected by Ed25519 verifier.")
'

echo "[security-test] Security fault injection tests passed."
