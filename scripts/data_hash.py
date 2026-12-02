#!/usr/bin/env python3
"""Print the CKB data hash of a file: blake2b-256 with the personalization
"ckb-default-hash", as hex and as a Rust [u8; 32] literal.

    python3 scripts/data_hash.py build/smart-account-lock-v9
"""
import hashlib
import sys

if len(sys.argv) != 2:
    sys.exit("usage: data_hash.py <file>")
with open(sys.argv[1], "rb") as f:
    digest = hashlib.blake2b(f.read(), digest_size=32, person=b"ckb-default-hash").digest()
print("hex   = 0x" + digest.hex())
print("array = [" + ", ".join(str(b) for b in digest) + "]")
