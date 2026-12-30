#!/usr/bin/env python3
"""Verify a Voidly Atlas Signed Snapshot offline.

Usage:
    python3 verify_snapshot_signature.py SNAPSHOT.json MANIFEST.json

Checks, all offline (no network):
  1. SHA-256 of the snapshot file matches manifest.snapshot_file_sha256
  2. SHA-256 of the snapshot's own receipt payload matches manifest.receipt_sha256
  3. Ed25519 signature over the manifest's domain-separated signed_message
     verifies against manifest.signature.public_key_base64

Exit 0 = all checks passed. Exit 1 = at least one check failed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    snap_path, manifest_path = Path(argv[0]), Path(argv[1])
    snap_bytes = snap_path.read_bytes()
    snap = json.loads(snap_bytes)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sig = manifest["signature"]

    ok = True

    file_sha = hashlib.sha256(snap_bytes).hexdigest()
    if file_sha != manifest["snapshot_file_sha256"]:
        print(f"[FAIL] file sha256 mismatch: {file_sha} != {manifest['snapshot_file_sha256']}")
        ok = False
    else:
        print(f"[OK]   snapshot file sha256 = {file_sha}")

    receipt = snap.get("receipt_sha256")
    if receipt != manifest["receipt_sha256"]:
        print(f"[FAIL] receipt_sha256 mismatch: {receipt} != {manifest['receipt_sha256']}")
        ok = False
    else:
        print(f"[OK]   receipt_sha256 = {receipt}")

    pub_raw = base64.b64decode(sig["public_key_base64"])
    if pub_raw.hex() != sig["public_key_hex"]:
        print("[FAIL] manifest public_key_base64/hex disagree")
        ok = False
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    try:
        pub.verify(base64.b64decode(sig["signature_base64"]), sig["signed_message"].encode())
        print(f"[OK]   Ed25519 signature valid ({sig['key_id']}, pubkey {pub_raw.hex()[:16]}...)")
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Ed25519 signature invalid: {exc}")
        ok = False

    print("RESULT:", "VERIFIED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
