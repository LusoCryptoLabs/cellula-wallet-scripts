#!/usr/bin/env python3
"""Seeds for the parsers target: from each mock tx in $1, every cell's data under 4 KB (Config
Cells among them) and the lock field of every witness (the lock's witness and passkey assertions),
one file each in $2, by content hash."""
import hashlib, json, os, sys

src, out = sys.argv[1:]
os.makedirs(out, exist_ok=True)

def put(b):
    if 0 < len(b) <= 4096:
        open(os.path.join(out, hashlib.sha1(b).hexdigest()), "wb").write(b)

def u32(b, o):
    return int.from_bytes(b[o:o + 4], "little")

def witness_lock(w):
    # WitnessArgs: total(4) and three offsets, then lock, input_type, output_type as BytesOpt.
    if len(w) < 16 or u32(w, 0) != len(w) or u32(w, 4) != 16:
        return None
    a, b = u32(w, 4), u32(w, 8)
    if b - a < 4:
        return None
    n = u32(w, a)
    return w[a + 4:a + 4 + n]

for name in os.listdir(src):
    if not name.endswith(".json"):
        continue
    d = json.load(open(os.path.join(src, name)))
    for c in d["mock_info"]["inputs"] + d["mock_info"]["cell_deps"]:
        put(bytes.fromhex(c["data"][2:]))
    for x in d["tx"]["outputs_data"]:
        put(bytes.fromhex(x[2:]))
    for x in d["tx"]["witnesses"]:
        w = bytes.fromhex(x[2:])
        lock = witness_lock(w)
        if lock:
            put(lock)
            # a signature list's first signature, for the passkey parser: mode, n, index, len(2)
            if len(lock) > 6 and lock[0] in (1, 2, 4, 5):
                put(lock[5:5 + int.from_bytes(lock[3:5], "big")])
            if len(lock) > 4 and lock[0] == 0:
                put(lock[4:4 + int.from_bytes(lock[2:4], "big")])
print(len(os.listdir(out)), "parser seeds in", out)
