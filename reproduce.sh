#!/usr/bin/env bash
# Rebuilds the lock in a pinned container (reproducible/Dockerfile), from a clean state, and
# compares it with the committed binary. Needs Docker with BuildKit (Docker 23 or later).
#
#   ./reproduce.sh                    rebuild and compare with build/
#   LIVE=mainnet ./reproduce.sh       also compare with the lock cell live on mainnet
#   LIVE=testnet ./reproduce.sh       the same on testnet
#
# LIVE needs python3 and reads a public node (scripts/check_live.py; RPC_URL names another).
# OUT names the output folder (default: out).
set -euo pipefail
cd "$(dirname "$0")"

WANT_FILE=build/smart-account-lock-v9
WANT_DATA_HASH=0xdab7a17aba45aec48df00ccbca8225245abb233e077ef20b4711a95a11d2c7d0
OUT=${OUT:-out}

rm -rf "$OUT"
docker build --no-cache --platform linux/amd64 -f reproducible/Dockerfile \
  --output "type=local,dest=$OUT" .

built_sha=$(cat "$OUT/SHA256")
built_data_hash=$(cat "$OUT/DATA_HASH")
want_sha=$(sha256sum "$WANT_FILE" | cut -d' ' -f1)
echo
echo "built      $OUT/smart-account-lock"
echo "  sha256     $built_sha"
echo "  data hash  $built_data_hash"
echo "committed  $WANT_FILE"
echo "  sha256     $want_sha"
echo "  data hash  $WANT_DATA_HASH (expected)"

status=0
if cmp -s "$OUT/smart-account-lock" "$WANT_FILE"; then
  echo "OK  the build is byte for byte the committed file"
else
  echo "FAIL  the build differs from $WANT_FILE"
  status=1
fi
if [ "$built_data_hash" = "$WANT_DATA_HASH" ]; then
  echo "OK  the data hash is the expected one"
else
  echo "FAIL  the data hash is not $WANT_DATA_HASH"
  status=1
fi

if [ -n "${LIVE:-}" ]; then
  echo
  python3 scripts/check_live.py "$LIVE" "$built_data_hash" || status=1
fi

exit $status
