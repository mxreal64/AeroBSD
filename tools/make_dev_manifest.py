#!/usr/bin/env python3
"""Dev-only boot.manifest + boot.sig generator (no signing).

Layout matches the BootManifest struct in boot/boot_info.h as it exists in
the tree today (magic, version, flags, kernel SHA-512, initrd SHA-512,
cmdline_len, cmdline) -- NOT yet the SPEC rev 8 layout (which adds an 8-byte
`sequence` field and requires flags == 0). Only usable with an
AERO_DEV_BOOT=1 stub: boot.sig is 64 zero bytes.
"""
import argparse, hashlib, struct

ap = argparse.ArgumentParser()
ap.add_argument("--kernel", required=True)
ap.add_argument("--initrd", required=True)
ap.add_argument("--cmdline", default="")
ap.add_argument("--out-manifest", required=True)
ap.add_argument("--out-sig", required=True)
a = ap.parse_args()

def sha512(p):
    with open(p, "rb") as f:
        return hashlib.sha512(f.read()).digest()

cmd = a.cmdline.encode("utf-8")
assert len(cmd) <= 1024 and b"\0" not in cmd
m = struct.pack("<IHHQ", 0x4D424541, 1, 0, 0) + sha512(a.kernel) + sha512(a.initrd) \
    + struct.pack("<I", len(cmd)) + cmd
open(a.out_manifest, "wb").write(m)
open(a.out_sig, "wb").write(b"\0" * 64)
print(f"[manifest] {a.out_manifest}: {len(m)} bytes (dev, unsigned)")
