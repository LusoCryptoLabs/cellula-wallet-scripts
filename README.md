# cellula-wallet-scripts

The account lock of the [Cellula](https://cellula.id) wallet on Nervos CKB, its tests, and a
reproducible build: anyone can rebuild the lock from this source and check that the bytes are the
ones deployed on mainnet and testnet.

| Path | What it is |
| --- | --- |
| `crates/ckb-contract/` | The account lock (Rust, ckb-std 1.1, riscv64imac). |
| `crates/ckb-contract-tests/` | Tests that run the lock in CKB-VM with ckb-testtool. |
| `crates/ckb-contract-tests/auth-deps/` | The libraries the tests load (see [Libraries](#libraries)). |
| `build/smart-account-lock-v9` | The committed lock binary, the one deployed on both networks. |
| `reproducible/Dockerfile`, `reproduce.sh` | The pinned build of the lock and the comparison. |
| `reproducible/auth-deps.Dockerfile`, `reproduce-auth-deps.sh` | The same for the ckb-auth libraries. |
| `scripts/` | Data hash, sighash and on-chain checks (Python 3, standard library only). |
| `schemas/LAYOUT.md` | The byte layout of the settings cell and the witness. |
| `fuzz/` | The fuzzing harness. |

## What the lock does

One lock guards an account's value cells and its settings cell, a TYPE_ID cell that holds the
account's keys (authenticators), its guardians and its rules. The account id is the settings
cell's type hash and is the lock's args, so the address does not change when keys rotate.

- **Spend**: 1-of-N or M-of-N authenticators. A key may carry a per-transaction cap; a capped key
  moves plain CKB only, and its cap counts what the account loses, fee included.
- **Passkeys verified on chain**: a WebAuthn assertion is checked by the lock (the challenge must
  be the transaction's sighash, bound to the lock's script hash, and the UP and UV flags must be
  set) and its P-256 signature by ckb-auth's `auth_libecc`.
- **Social recovery**: M-of-N guardians propose a new key set; it takes effect only after a
  relative-block delay, and any uncapped key of the owner can cancel it in that window. A
  proposal leaves the settings cell's capacity whole (the guardians pay through a payer cell);
  the other recovery steps may take at most 0.01 CKB from it as fee.
- **Settings edit**: the owner's keys, at the spend threshold with one uncapped, can drop a key,
  lower a cap, change guardians and the recovery threshold, and lengthen the delay (never shorten
  it). Keys a recovery commits and guardians a settings edit names must use a verifier library
  the account already uses.
- **Starter addresses**: an address made from one passkey, with no settings cell, so creating an
  account costs nothing. Its args are `0x01 | algo | blake160(pubkey)`.

Witness modes: 0 spend, 1 propose, 2 cancel, 3 finalize, 4 settings edit, 5 multi-spend. The
byte layout is in [schemas/LAYOUT.md](schemas/LAYOUT.md), the error codes in
`crates/ckb-contract/src/error.rs`, and the trust model in [SECURITY.md](SECURITY.md).

## Deployments

Both networks run the same lock bytes, v9.

| | Lock | `auth_libecc` |
| --- | --- | --- |
| Data hash | `0xdab7a17aba45aec48df00ccbca8225245abb233e077ef20b4711a95a11d2c7d0` | `0x6f3863542799acc1aa858f51ceaa9019e916adc4920f6658d01fce29ce854454` |

### Mainnet

Deployed on 2026-12-01 in transaction
`0x70102859437f33e9a0d578ca805bb86b7cdead74aa1b7ce9d72f98e163e6f253`, block 21,157,342.

| Cell | Out point | Capacity |
| --- | --- | --- |
| The lock (TYPE_ID) | `0x70102859437f33e9a0d578ca805bb86b7cdead74aa1b7ce9d72f98e163e6f253:0` | 59,558 CKB |
| `auth_libecc` | `0x70102859437f33e9a0d578ca805bb86b7cdead74aa1b7ce9d72f98e163e6f253:1` | 103,925 CKB |

The lock's script, as accounts use it:

- code hash `0x81c1166ff86c94b1da64b408469c6a8ebce508a6bf4bae9569e539bd31d4f3a2`, hash type `type`
- that code hash is the hash of the TYPE_ID type script: code hash
  `0x00000000000000000000000000000000000000000000000000545950455f4944`, hash type `type`, args
  `0xb9ae1a291d0917ebbd5ef687d5e5c51f7d136f843b75e6ee0c3da82c6c955b3b`

Both cells are held by the owner address
`ckb1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsq2h0gxwz6fp63cvxs4tj2yaua2mp8q95ucm82d58`
(secp256k1, one key). See [the owner key](#the-owner-key).

### Testnet

| Cell | Out point |
| --- | --- |
| The lock (TYPE_ID) | `0x73e8ded11c5d9bc5b94f1be07fbb4eb5f8950ad34bc882e85c39c850f6645456:0` |
| `auth_libecc` | `0x98df7ead4a08964a086d07fe04ee93a2fb91670616e1b42ae9f405db358d3586:1` |

- code hash `0x8f73d5d875b70c248c281052c9f67e2d7a2dbbee47a1ae71e68f44fed47b436e`, hash type `type`
- TYPE_ID args `0xd93c63ea3d084cff1c7db030905f6ec5bf67a6a21d01431eb8b2f10ab9cabc75`

The testnet lock cell was upgraded in place to v9 on 2026-11-28 (same code hash, new out point).

Read on 2026-12-02 from public nodes with `scripts/check_live.py`: on both networks the live lock
cell holds the v9 bytes and the `auth_libecc` cell is live with the data hash above.

### Code hash and data hash

The lock lives in a TYPE_ID cell, so its code hash is the hash of that cell's type script, not of
the code. It stays the same when the code is upgraded in place, and it cannot be derived from the
source. What you compare with a build is the code cell's **data hash**: find the live cell whose
type script is the TYPE_ID script above, and compare the data hash of its data with the data hash
of your build. `scripts/check_live.py` does this, and follows the cell if it has moved.

## The owner key

The lock's code cell is a TYPE_ID cell under one owner key, held by LusoCryptoLabs. Whoever holds
that key can replace the lock's code in place: the code hash stays the same, so **the new code
governs every account that uses the lock**, with no delay and no action from the accounts. This is
how a fix reaches every account without moving funds, and it is also the main trust assumption of
the wallet: account holders trust that key as they trust the code.

The owner key is held in offline cold storage: each copy on its own encrypted removable drive,
with a backup in a separate location, never kept on an internet-connected machine. Upgrades are
signed on an offline machine and broadcast from a separate online one.

Every upgrade is a public transaction. Anyone can read the lock cell's data and compare its data
hash with a build of this repository (`LIVE=mainnet ./reproduce.sh`). The `deployed bytes`
workflow does this every week.

The same key holds the mainnet `auth_libecc` cell. The lock loads that library by its data hash,
so passkey signatures verify only while a live cell holds those exact bytes.

## Rebuild and compare

Needs Docker 23 or later (BuildKit). From the repository root:

```sh
./reproduce.sh
```

It builds `reproducible/Dockerfile` with `--no-cache`, writes the binary and its hashes to `out/`,
and compares them with `build/smart-account-lock-v9`. Expected output, at the end:

```
built      out/smart-account-lock
  sha256     c19b4a0faf4408e81765b37c38213c03c6f72184791b9b1fb586be33b11443f8
  data hash  0xdab7a17aba45aec48df00ccbca8225245abb233e077ef20b4711a95a11d2c7d0
committed  build/smart-account-lock-v9
  sha256     c19b4a0faf4408e81765b37c38213c03c6f72184791b9b1fb586be33b11443f8
  data hash  0xdab7a17aba45aec48df00ccbca8225245abb233e077ef20b4711a95a11d2c7d0 (expected)
OK  the build is byte for byte the committed file
OK  the data hash is the expected one
```

`LIVE=mainnet ./reproduce.sh` (or `LIVE=testnet`) also reads the deployed cells from a public node
and checks them against the build (python3 needed, `RPC_URL` names another node). The script exits
non-zero on any mismatch.

Without the script:

```sh
docker build --no-cache --platform linux/amd64 -f reproducible/Dockerfile \
  --output type=local,dest=out .
cat out/SHA256 out/DATA_HASH
python3 scripts/check_live.py mainnet "$(cat out/DATA_HASH)"
```

What the container pins:

- the base image, `ubuntu:24.04` by digest, on linux/amd64;
- clang 18.1.3 (`clang-18=1:18.1.3-1ubuntu1`), which compiles ckb-std's C part, and
  `gcc-riscv64-unknown-elf=13.2.0-11ubuntu1+12`;
- rustup 1.28.2 by checksum, and Rust 1.96.0 with the `riscv64imac-unknown-none-elf` target from
  `rust-toolchain.toml`;
- the crates by `Cargo.lock` (`--locked`), and ckb-auth-rs by commit
  `7c207fb68feeb299ad6eb441551a2ecfe020f180`;
- the builder: root, `CARGO_HOME=/root/.cargo`, source at `/src`. The binary contains cargo's
  source paths (`/root/.cargo/registry/...`, `/root/.cargo/git/...`), so another cargo home gives
  other bytes.

Measured on 2026-12-01 and 2026-12-02 (Docker 29.4.1, linux/amd64): clean builds of this tree gave
the committed file byte for byte. With one byte of the source changed (`Encoding = 4` to
`Encoding = 5` in `crates/ckb-contract/src/error.rs`) the script reports the mismatch.

## Libraries

| File | Bytes | sha256 | CKB data hash | Use |
| --- | --- | --- | --- | --- |
| `auth_libecc` | 103,864 | `17d31ca4815dda2c34a6f1a50498c78b51df0608c0a970cdbaf0520c9e47b939` | `0x6f3863542799acc1aa858f51ceaa9019e916adc4920f6658d01fce29ce854454` | deployed with the lock |
| `secp256k1_data_20210801` | 2,048 | `b787186f0688586fb169ddd89dab00aafa7b31917b67ad262bc4a88d93ad219a` | `0x8f8a19321407af948f1516d897b1cbb385be58827941ddf9bf00ec0a93487b4f` | tests |
| `auth` | 187,936 | `6c43dd56a9ffa6ee41faff97ad5268707ca39c8a7a77a8b6a19dbf4a1361b743` | `0xf6f4728d476f9a430c0a01229315f50eb1620850b37011d864df98920c70e33f` | tests |
| `xudt` | 33,696 | `e9b92e5783f692f6ee99ca20eeda5f3da282e0f4010eb4fbd3db4e3058239349` | `0x50bd8d6680b8b9cf98b73f3c08faf8b2a21914311954118ad6609be6e78a1b95` | tests |
| `dao_bin` | 8,096 | `704d2289f6b994ba30e36d3d25d4f882a78b7ab46e6e4934d911bf50abebe4ea` | `0x32064a14ce10d95d4b7343054cc19d73b25b16ae61a6c681011ca781a60c7923` | tests |
| `accept_all.so` | 5,880 | `b75b8187039d0e9887969021e9cd6a190e23df883d6df65b6d8e74a1336c63b1` | `0x56526bc3efc31f54f55b0e2c95dba33859df77e271843c1807f742794ff3a691` | tests |

The CKB data hash is blake2b-256 with the personalization `ckb-default-hash` over the file's
bytes (`python3 scripts/data_hash.py <file>`).

- `auth_libecc`, `secp256k1_data_20210801` and `auth` are builds of
  [nervosnetwork/ckb-auth](https://github.com/nervosnetwork/ckb-auth) with Ubuntu 24.04's glibc
  riscv cross compiler (`riscv64-linux-gnu-gcc` 13.3.0-6ubuntu2~24.04.1, the version the
  library's `.comment` section names), `-fno-stack-protector` added after each `-fPIC` in
  ckb-auth's Makefile, and `TARGET=riscv64-linux-gnu`. ckb-auth has no mainnet deployment of
  `auth_libecc`, which is why it is deployed beside the lock.
- `xudt` is the data of the mainnet xUDT code cell
  (`0xc07844ce21b38e4b071dd0e1ee3b0e27afd8d7532491327f39b786343f558ab7:0`), `dao_bin` the data of
  the Nervos DAO cell in the mainnet genesis block
  (`0xe2fb199810d49a4d8beec56718ba2593b665db9d52299a0f9e6e75416d73ff5c:2`). Both read on
  2026-12-02; their data hashes above are those cells'.
- `accept_all.so` is a test stub built from `crates/ckb-contract-tests/test-libs/accept_all.c`:
  a ckb-auth library that accepts any signature, used to show that an account cannot be made to
  verify with a library it does not already use.

`./reproduce-auth-deps.sh` rebuilds `auth_libecc`, `secp256k1_data_20210801` and `accept_all.so`
in a pinned container (`reproducible/auth-deps.Dockerfile`, ckb-auth at
`7c207fb68feeb299ad6eb441551a2ecfe020f180`) and compares them with the committed files. Result on
2026-12-02:

- `secp256k1_data_20210801` and `accept_all.so`: byte for byte the committed files.
- `auth_libecc`: the same size and every byte the same except the 20-byte GNU build id (file
  offsets `0x2a4` to `0x2b7`), so its sha256 and data hash differ from the committed file's. The
  linker computes the build id from the binary with its debug information, which holds the folder
  the build ran in, and the folder of the original build was not recorded. The build id is an ELF
  note, not code. ckb-auth at `f81d03bf536349f754eef5e132650c2d7c022cfe` gives the same result.

So a rebuild of `auth_libecc` shows that the committed file is that ckb-auth source built with that
compiler, apart from the build id. The data hash `0x6f386354...4454` is the one the lock checks
(`AUTH_LIBECC_DATA_HASH` in `crates/ckb-contract/src/starter.rs`) and the one of the deployed
cells. The script exits non-zero if any byte outside the build id differs.

## Tests

The lock's tests in CKB-VM, in the pinned container:

```sh
docker build --platform linux/amd64 --target test -f reproducible/Dockerfile .
```

Or locally with rustup and clang 18: `make test`. The tests use real signatures (secp256k1
through `auth`, P-256 and WebAuthn through `auth_libecc`), assert the exact error code of every
refusal, and pair each refusal with a control of the same shape that passes. CI
(`.github/workflows/ci.yml`) runs the tests, the reproducible build and the library rebuild on
every push and pull request.

The fuzzing harness, how to run it and the runs so far are in [fuzz/README.md](fuzz/README.md).

## License

MIT, see [LICENSE](LICENSE). The binaries in `crates/ckb-contract-tests/auth-deps/` are builds of
or data from other projects, under their licenses; see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
