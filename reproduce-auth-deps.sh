#!/usr/bin/env bash
# Rebuilds auth_libecc and secp256k1_data_20210801 from ckb-auth, and the test stub accept_all.so,
# (reproducible/auth-deps.Dockerfile) and compares them with crates/ckb-contract-tests/auth-deps/.
# Needs Docker with BuildKit.
#
# secp256k1_data and accept_all.so must match byte for byte. auth_libecc matches byte for byte except its 20-byte
# GNU build id (file offsets 0x2a4 to 0x2b7): the linker hashes the debug information into it,
# and that holds the folder the library was built in, which is not known for the committed file
# (README.md, Libraries). The script reports both results and fails on any other difference.
set -euo pipefail
cd "$(dirname "$0")"

DEPS=crates/ckb-contract-tests/auth-deps
OUT=${OUT:-out-auth-deps}

rm -rf "$OUT"
docker build --no-cache --platform linux/amd64 -f reproducible/auth-deps.Dockerfile \
  --output "type=local,dest=$OUT" .

echo
status=0
for f in secp256k1_data_20210801 accept_all.so auth_libecc; do
  echo "$f"
  echo "  built      $(sha256sum "$OUT/$f" | cut -d' ' -f1)"
  echo "  committed  $(sha256sum "$DEPS/$f" | cut -d' ' -f1)"
done

if cmp -s "$OUT/secp256k1_data_20210801" "$DEPS/secp256k1_data_20210801"; then
  echo "OK  secp256k1_data_20210801 is byte for byte the committed file"
else
  echo "FAIL  secp256k1_data_20210801 differs"
  status=1
fi

if cmp -s "$OUT/accept_all.so" "$DEPS/accept_all.so"; then
  echo "OK  accept_all.so is byte for byte the committed file"
else
  echo "FAIL  accept_all.so differs"
  status=1
fi

if cmp -s "$OUT/auth_libecc" "$DEPS/auth_libecc"; then
  echo "OK  auth_libecc is byte for byte the committed file"
else
  size_built=$(wc -c < "$OUT/auth_libecc")
  size_committed=$(wc -c < "$DEPS/auth_libecc")
  # cmp -l prints 1-based offsets: the build id is bytes 677 to 696 (0x2a4 to 0x2b7).
  outside=$(cmp -l "$OUT/auth_libecc" "$DEPS/auth_libecc" | awk '$1 < 677 || $1 > 696' | wc -l)
  inside=$(cmp -l "$OUT/auth_libecc" "$DEPS/auth_libecc" | awk '$1 >= 677 && $1 <= 696' | wc -l)
  if [ "$size_built" = "$size_committed" ] && [ "$outside" = 0 ]; then
    echo "OK  auth_libecc is the committed file but for the build id ($inside of its 20 bytes differ, no other byte)"
  else
    echo "FAIL  auth_libecc differs outside the build id ($outside bytes; sizes $size_built and $size_committed)"
    status=1
  fi
fi

exit $status
