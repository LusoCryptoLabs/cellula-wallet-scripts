#!/usr/bin/env python3
"""The sighash framing rule, computed apart from the Rust code:

    blake2b-256[ckb-default-hash](tx_hash || for each witness: u64 LE length || witness)

on the fixed inputs of crates/ckb-contract-tests/tests/sighash_parity.rs. The test
asserts the value this prints, so a change to the personalization or to the length
framing on either side shows up as a test failure.

    python3 scripts/sighash_parity.py
"""
import hashlib

tx_hash = bytes(range(32))
witnesses = [bytes([0xAA, 0xBB, 0xCC]), bytes([0x11, 0x22])]

h = hashlib.blake2b(digest_size=32, person=b"ckb-default-hash")
h.update(tx_hash)
for w in witnesses:
    h.update(len(w).to_bytes(8, "little"))
    h.update(w)
print(h.hexdigest())
