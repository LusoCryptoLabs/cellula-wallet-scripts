#!/usr/bin/env bash
# Turns each mock tx in $1 into one protobuf trace per group of the lock (the script hashes in
# the .hashes file next to it), written to $2. The lock binary $3 inside each tx is swapped for
# $4 first, the build the fuzzer runs.
set -euo pipefail
in=$1 out=$2 from=$3 to=$4
mkdir -p "$out"
work=$(mktemp -d)
n=0
for tx in "$in"/*.json; do
  base=$(basename "$tx" .json)
  python3 - "$tx" "$from" "$to" "$work/tx.json" <<'PY'
import sys
tx, a, b, out = sys.argv[1:]
s = open(tx).read()
ha, hb = "0x" + open(a, "rb").read().hex(), "0x" + open(b, "rb").read().hex()
open(out, "w").write(s.replace('"' + ha + '"', '"' + hb + '"'))
PY
  k=0
  while read -r hash; do
    [ -n "$hash" ] || continue
    rm -rf "$work/t"
    if ckb-vm-syscall-tracer -t "$work/tx.json" -o "$work/t" --script-hash "$hash" >/dev/null 2>&1 \
      && [ -f "$work/t/vm_0_0.traces" ]; then
      cp "$work/t/vm_0_0.traces" "$out/$base-$k.trace"
      n=$((n + 1))
    fi
    k=$((k + 1))
  done < "${tx%.json}.hashes"
done
rm -rf "$work"
echo "$n traces in $out"
