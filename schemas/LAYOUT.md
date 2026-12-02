# Byte layout (single source of truth)

Hand-rolled fixed/explicit layout in the house style (big-endian integers,
length/offset dispatch, no molecule). The Rust lock (`crates/ckb-contract`), the
Cellula wallet's SDK and the test helpers (`crates/ckb-contract-tests/src/lib.rs`) all
encode/parse exactly this. All multi-byte integers are BIG-ENDIAN.

## Auth record (fixed, 61 bytes)

```
off 0   algo_id         u8     0xFE = WebAuthn passkey (checked by the lock), else a ckb-auth AlgorithmId
off 1   auth_hash       [20]   blake160(pubkey), or the 20-byte eth address
off 21  per_tx_cap      u64 BE shannons; 0 = unlimited
off 29  auth_code_hash  [32]   data hash of the ckb-auth library that verifies this key; for auth_libecc
                               always its first data hash 0x6f386354…4454 (lock v9 loads the current bytes)
        (total 61)
```

## Config Cell data (variable, one encoding only)

```
off 0   version              u8       = 1
off 1   spend_threshold      u8       1 <= t <= n_auth
off 2   recovery_threshold   u8       1 <= t <= n_guard
off 3   recovery_delay       u64 BE   relative-block timelock
off 11  pending_flag         u8       0 = none, 1 = present; nothing else
off 12  pending_root         [32]     blake2b32 of the AUTHS-REGION below; all zero when flag = 0
off 44  --- authenticators region (hashed for pending_root) ---
off 44  n_auth               u8
off 45  auth[0..n_auth]       n_auth * 61
        n_guard              u8
        guardian[0..n_guard]  n_guard * 61
        (the data ends here: nothing after the guardians)
```

The lock reads this one way only: a byte after
the guardians, a pending flag other than 0 or 1, a root with nothing pending, or the same
`auth_hash` twice in the authenticators or twice in the guardians is refused wherever the
Config Cell is read (as a dep, an input or an output).

`auths_region` = the bytes `n_auth(1) ‖ auth records` starting at off 44. Its
blake2b32 (ckb-default-hash) is what a Propose writes into `pending_root` and what
Finalize re-hashes. Finalize also requires the NEW config's auths_region bytes to
equal the witness `new_authenticators` field byte-for-byte.

## Witness (WitnessArgs.lock), dispatched by a leading mode byte

```
off 0   mode  u8   0=Spend, 1=Propose, 2=Cancel, 3=Finalize, 4=ConfigEdit, 5=MultiSpend
```

- **Spend (0):** `auth_index u8 ‖ sig_len u16 BE ‖ sig[sig_len]`. Only when spend_threshold = 1.
- **Propose (1) / Cancel (2) / ConfigEdit (4) / MultiSpend (5):**
  `n_sigs u8 ‖ { index u8 ‖ sig_len u16 BE ‖ sig }[n_sigs]`.
  - Propose: recovery_threshold distinct guardian signatures; the Config Cell keeps all its
    capacity (the guardians pay their fee through a payer cell).
  - Cancel: authenticator signatures (at least one, at least one of them uncapped), and only with
    a recovery pending.
  - ConfigEdit: spend_threshold distinct authenticator signatures, one of them uncapped;
    spend_threshold pinned; the authenticators may only tighten (a key dropped, a cap
    lowered, order kept); recovery_delay kept or lengthened, at most 40,000,000; every
    guardian record names a library the input already uses; the output has nothing
    pending (an edit stops a recovery under way).
  - MultiSpend: spend_threshold distinct authenticator signatures; the smallest cap of the
    capped signers applies.
- **Finalize (3):** `n_new u8 ‖ auth[n_new] (61 each)`, no signatures; gated by the
  relative-block `since` >= recovery_delay and `blake2b32(n_new ‖ auths) == pending_root`;
  every committed record's `auth_code_hash` is one the input Config already uses.

In every recovery mode the rebuilt Config Cell is output 0. Beyond it, a step moves at most one
payer cell: one input and one output, the same lock, no type, no data, the output at most
0.01 CKB below the input; the whole fee (the Config Cell's share and the payer's) is at most
0.01 CKB (`BadPayer`, 41; `ConfigCapacityTaken`, 35). A Finalize or ConfigEdit writes only a
record the lock can verify with: naming `auth_libecc` (its first data hash, `0x6f386354…4454`, whatever
bytes the lock loads for it), algorithm 0xFE, 15 or 17; naming another library, 0 to 14 (`UnsupportedAlgorithm`,
39, which also refuses 0xFC everywhere); a Cancel signed only by capped keys is `CappedVeto` (40).
A capped signer moves plain CKB only: no typed or non-empty input of the account, no typed
output at all (`CappedTypedCell`, 38).

A per-transaction cap is held to the larger of the capacity going to other locks, what the
account loses (its own inputs less what comes back to it) and the transaction's whole fee
(every input less every output), so a fee counts, including one paid out of another cell.

## Signing message

The `WitnessArgs.lock` field is zeroed to its byte length but for its first byte, the
mode, then the standard CKB sighash-all message is computed (`sighash.rs`), and bound to
the lock: what a key signs is `blake2b(sighash ‖ the lock's script hash)`
(`bound_sighash`). Signers place a same-length placeholder whose first byte is the mode.
