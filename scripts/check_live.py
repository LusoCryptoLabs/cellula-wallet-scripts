#!/usr/bin/env python3
"""Read the deployed cells from a public CKB node and compare them with a build.

    python3 scripts/check_live.py mainnet 0x<data hash of your build>
    python3 scripts/check_live.py testnet 0x<data hash of your build>

For the lock it finds the live cell by its TYPE_ID type script (so an upgrade in place, which
moves the cell to a new out point, is followed), checks that the hash of that type script is the
code hash accounts use, and compares the data hash of the cell's data with the one given. For
auth_libecc it reads the cell at its out point and checks its data hash. RPC_URL names another
node. Read only: no key, nothing signed or sent. Exits 1 on any mismatch.
"""
import hashlib
import json
import os
import sys
import urllib.request

TYPE_ID_CODE_HASH = "0x00000000000000000000000000000000000000000000000000545950455f4944"
AUTH_LIBECC_DATA_HASH = "0x6f3863542799acc1aa858f51ceaa9019e916adc4920f6658d01fce29ce854454"

NETWORKS = {
    "mainnet": {
        "rpc": "https://mainnet.ckb.dev/",
        "type_id_args": "0xb9ae1a291d0917ebbd5ef687d5e5c51f7d136f843b75e6ee0c3da82c6c955b3b",
        "code_hash": "0x81c1166ff86c94b1da64b408469c6a8ebce508a6bf4bae9569e539bd31d4f3a2",
        "auth_libecc": ("0x70102859437f33e9a0d578ca805bb86b7cdead74aa1b7ce9d72f98e163e6f253", "0x1"),
    },
    "testnet": {
        "rpc": "https://testnet.ckb.dev/",
        "type_id_args": "0xd93c63ea3d084cff1c7db030905f6ec5bf67a6a21d01431eb8b2f10ab9cabc75",
        "code_hash": "0x8f73d5d875b70c248c281052c9f67e2d7a2dbbee47a1ae71e68f44fed47b436e",
        "auth_libecc": ("0x98df7ead4a08964a086d07fe04ee93a2fb91670616e1b42ae9f405db358d3586", "0x1"),
    },
}


def ckb_hash(data: bytes) -> str:
    return "0x" + hashlib.blake2b(data, digest_size=32, person=b"ckb-default-hash").hexdigest()


def script_bytes(code_hash: str, hash_type: str, args: str) -> bytes:
    """A Script in molecule: a table of code_hash (32 bytes), hash_type (1 byte), args (Bytes)."""
    a = bytes.fromhex(args[2:])
    fields = [bytes.fromhex(code_hash[2:]), bytes([{"data": 0, "type": 1, "data1": 2, "data2": 4}[hash_type]]),
              len(a).to_bytes(4, "little") + a]
    header = 4 + 4 * len(fields)
    offsets, at = [], header
    for f in fields:
        offsets.append(at)
        at += len(f)
    return at.to_bytes(4, "little") + b"".join(o.to_bytes(4, "little") for o in offsets) + b"".join(fields)


def rpc(url: str, method: str, params: list):
    body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "check-live/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        answer = json.load(r)
    if "error" in answer:
        sys.exit(f"{method}: {answer['error']}")
    return answer["result"]


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in NETWORKS:
        sys.exit("usage: check_live.py mainnet|testnet 0x<data hash>")
    net, want = NETWORKS[sys.argv[1]], sys.argv[2].lower()
    url = os.environ.get("RPC_URL", net["rpc"])
    status = 0

    type_script = {"code_hash": TYPE_ID_CODE_HASH, "hash_type": "type", "args": net["type_id_args"]}
    code_hash = ckb_hash(script_bytes(TYPE_ID_CODE_HASH, "type", net["type_id_args"]))
    print(f"{sys.argv[1]} ({url})")
    print(f"  code hash  {code_hash} (hash of the TYPE_ID type script)")
    if code_hash != net["code_hash"]:
        print(f"FAIL  the code hash is not {net['code_hash']}")
        status = 1

    cells = rpc(url, "get_cells", [{"script": type_script, "script_type": "type", "with_data": True}, "asc", "0x10"])
    objs = cells["objects"]
    if len(objs) != 1:
        print(f"FAIL  {len(objs)} live cells carry the lock's TYPE_ID type script, not 1")
        return 1
    cell = objs[0]
    got = ckb_hash(bytes.fromhex(cell["output_data"][2:]))
    op = cell["out_point"]
    print(f"  lock cell  {op['tx_hash']}:{int(op['index'], 16)}")
    print(f"  data hash  {got}")
    if got == want:
        print("OK  the live lock cell holds the bytes of the build")
    else:
        print(f"FAIL  the live lock cell's data hash is not {want}")
        status = 1

    tx, index = net["auth_libecc"]
    live = rpc(url, "get_live_cell", [{"tx_hash": tx, "index": index}, True])
    got = live["cell"]["data"]["hash"] if live["status"] == "live" else None
    print(f"  auth_libecc {tx}:{int(index, 16)} {live['status']}, data hash {got}")
    if got == AUTH_LIBECC_DATA_HASH:
        print("OK  the live auth_libecc cell holds the committed library")
    else:
        print(f"FAIL  the auth_libecc cell is not live with data hash {AUTH_LIBECC_DATA_HASH}")
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
