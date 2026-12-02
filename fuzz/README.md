# Fuzzing the lock

Runs the lock natively on syscall answers replayed from a trace, with
[ckb-script-fuzzing-toolkit](https://github.com/xxuejie/ckb-script-fuzzing-toolkit), as
[Fuzzing CKB Scripts](https://docs.nervos.org/docs/script/fuzzing-ckb-scripts) describes.

## Run

On Linux (x86_64), from this directory:

```
make seeds
make fuzz JOBS=8 FUZZ_ARGS="-max_total_time=1800"
make seeds-signed
make fuzz-signed JOBS=6 FUZZ_ARGS="-max_total_time=1800"
make fuzz-parsers JOBS=6 FUZZ_ARGS="-max_total_time=600"
```

`make seeds` builds the corpus from the lock's own tests. It needs nightly Rust, cargo-fuzz,
clang and the toolkit's tracer:

```
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --version 0.12.0 --locked
cargo install --git https://github.com/xxuejie/ckb-script-fuzzing-toolkit \
  --rev 479052e565ef872fbf60531a1ce2dcf54e83085a ckb-vm-syscall-tracer
```

To replay one input: `cargo build --release && ./target/release/smart-account-lock-fuzzer <file>`.

## What it covers

- The lock is built without ckb-auth, so every signature is refused (AuthFailed, 26). Parsing,
  dispatch, the sighash, each recovery step up to its signature check, and the whole unsigned
  Finalize run. What follows a valid signature (the cap, the quorum count) does not.
- Overflow checks are on. Production builds wrap (`overflow-checks = false`), so an overflow
  here is a value the deployed lock would carry on with.
- The seeds are the transactions the tests verify (112 on 2026-10-27, 564 on 2026-12-01), each traced once per
  group of the lock, with the binary inside swapped for the build without ckb-auth. Replayed
  natively they end as the tests expect: Finalize 0, timelock not met 31, nothing pending 32,
  wrong root 33, signed paths 26.
- The lock and the fuzzer share ckb-std 1.1.0, as the v9 lock does (on 2026-10-27 the lock was
  still on ckb-std 0.18.0).

## Three targets

- `make fuzz`: the lock as above, every signature refused.
- `make fuzz-signed`: the lock built with `fuzz-accept-signatures` (a feature of the lock crate
  that cannot be built with ckb-auth). The checks before ckb-auth still run (0xFC refused, ids
  ckb-auth does not define refused, the passkey assertion parsed, its flags and challenge read),
  then the signature is taken as valid. This reaches what the first target cannot: the cap, the
  quorum count, the Cancel veto by an uncapped key, the ConfigEdit signers, the starter spend.
  Its seeds are the same transactions traced through a riscv build with the same feature, so a
  seed follows the real lock past each valid signature. Replayed, 304 of 558 end in 0.
- `make fuzz-parsers`: `ConfigView`, `WitnessView`, `SigList` and the passkey parser on raw
  bytes, through `fuzz_api` (feature `fuzz-api`). A parse that succeeds is checked against what
  the rest of the lock relies on: one reading of the bytes, satisfiable thresholds, no key twice,
  no root without a pending recovery, offsets inside the input, and the v9 write rule
  (`check_writable`) against a model of it. Seeds: cell data and witness locks from the test
  transactions.

Neither feature changes the deployed build: `./reproduce.sh` still gives the v9 bytes
(sha256 c19b4a0f...43f8).

## Runs

| Date | Time | Executions | Crashes, OOM, timeouts | Coverage |
| --- | --- | --- | --- | --- |
| 2026-10-27 | 30 min, 8 jobs | about 173 million | 0, 0, 0 | 1,919 edges, from 1,432 at the start |
| 2026-12-01, v9, `fuzz` | 30 min, 6 jobs | 95.5 million | 0, 0, 0 | 2,067 edges, from 1,215 at the start |
| 2026-12-01, v9, `fuzz-signed` | 30 min, 6 jobs | 29.4 million | 0, 0, 0 | 2,232 edges, from 1,367 at the start |
| 2026-12-01, v9, `fuzz-parsers` | 10 min, 6 jobs | 53.2 million | 0, 0, 0 | 279 edges, from 223 at the start |

The 2026-10-27 run is from the 118 seeds of that day, on an older lock. The 2026-12-01 runs are
on the v9 source in this repository, from 558 traces (and the two inputs in `known/`) for each lock target and
1,308 parser seeds, with AddressSanitizer (cargo fuzz's default), `-timeout=10` and
`-rss_limit_mb=2048`. Edge counts are not comparable across the two days: the code and the
seeds differ. Minimized, the corpora keep 1,228, 1,182 and 182 inputs. Replayed, both lock
corpora end in the v9 refusals: 39 (a write the lock cannot verify with) and 41 (the payer
rule); the signed one also in 27 (cap), 38 (capped veto), 40 (0xFC) and 0. A control run of
the parser target with its model of the write rule off by one id stopped on the assertion
within two minutes. The two runs before it, of one minute each and without `-O`, stopped on the
inputs in `known/`.

## known/

Inputs that stopped an early run inside ckb-std's `load_data`, on a `debug_assert` that two
reads of one witness agree. CKB-VM never answers that way, and release builds carry no debug
assertions, so `make fuzz` passes `-O`, which leaves them off. Kept to replay: both now end
with an error code, not a panic.

## The toolkit

`make toolkit` clones the toolkit at 590590e5 into `target/`. It has no licence file, so it is
not copied into this repository. Two signatures are edited for ckb-std 1.1.0, which types the
place and bounds of exec and spawn; the lock calls neither.
