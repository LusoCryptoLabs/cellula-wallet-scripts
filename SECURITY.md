# Security

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request:

- through GitHub, with "Report a vulnerability" on this repository's Security tab, or
- by email to hello@lusocryptolabs.com.

Say which network and which out point or transaction you looked at, and how to reproduce what you
found (a ckb-testtool test is ideal). We will confirm receipt, keep you informed, and credit you
when a fix is public, if you want.

## Trust model

The lock is the only authority over an account. A wallet builds and signs transactions; every
threshold, cap, signature, timelock and continuity rule is checked in CKB-VM.

One lock guards an account's value cells and its TYPE_ID settings cell (the Config Cell). The
Config Cell holds the authenticator set, the guardian set, the spend and recovery thresholds, the
recovery delay and a pending-recovery slot. The account id is the Config Cell's type hash and
equals `lock.args`.

Authority is asymmetric:

- An **authenticator** (a daily key) can spend, within its per-transaction cap and the spend
  threshold. An uncapped one can cancel a recovery under way. No daily key can propose or finalize
  a key change.
- **Guardians** can propose a new authenticator set. It takes effect only after the recovery
  delay, and any uncapped daily key can cancel it in that window.
- **Finalize** needs no signature once the delay has passed, and can only swap in the exact
  authenticator set the proposal committed to. It cannot touch guardians, thresholds or the lock.

### The owner key

The lock's code lives in a TYPE_ID cell under one owner key, held by LusoCryptoLabs. That key can
replace the code in place, and the new code then governs every account that uses the lock. The
code hash, the accounts and their funds stay where they are. Every upgrade is a public transaction
whose new bytes can be compared with a build of this repository (README.md, Rebuild and compare).
The same key holds the mainnet cell of `auth_libecc`, which the lock loads by data hash.

### Invariants

1. **Config binding**: a spend requires a dep Config Cell with `type_hash == account_id`, of type
   TYPE_ID, under the account's own lock. A recovery's Config Cell is the input itself, and its
   rebuilt cell is output 0, under the same lock and type.
2. **Policy separation**: a spend only moves value cells; a recovery moves the Config Cell, plus at
   most one plain payer cell, returned to its own lock less a fee. A recovery step's whole fee is
   at most 0.01 CKB.
3. **Tight transitions**: Propose sets only `pending`; Cancel clears only `pending`, and only when
   one is pending; Finalize changes only the authenticators, to the committed set, and clears
   `pending`; a settings edit may only drop keys, lower caps, change guardians and the recovery
   threshold, and lengthen the delay up to `MAX_RECOVERY_DELAY`, and leaves nothing pending.
4. **Records the lock can verify**: a committed key or guardian names a verifier library the
   account already uses, and an algorithm id that library verifies. ckb-auth's OwnerLock id
   (0xFC) is refused everywhere.
5. **Cap scope**: a cap is held to the larger of what goes to other locks and what the account
   loses, the whole transaction fee included. Only a plain cell counts as coming back, and a
   capped key moves plain CKB only. An M-of-N spend takes the smallest cap among its signers.
6. **One reading**: the Config Cell parser refuses a threshold of 0 or above the set size, a byte
   after the guardians, a pending flag other than 0 or 1, a root with nothing pending, and a key
   listed twice in either set, on every read.
7. **Signatures bound**: every signature covers the transaction hash, the group's witnesses, the
   witness mode and the lock's script hash, so it opens only the group, the mode and the account
   it was made for.

## Review and testing

- The lock has been reviewed internally by LusoCryptoLabs, in passes over the whole lock and over
  each change before it was deployed.
- The tests in `crates/ckb-contract-tests` run the lock in CKB-VM with real signatures, assert
  the exact error code of each refusal, and pair it with a control that passes. CI runs them on
  every push and pull request.
- The lock is fuzzed with ckb-script-fuzzing-toolkit: with signatures refused, with signatures
  taken as valid, and on its byte parsers alone. The runs and their results are in
  [fuzz/README.md](fuzz/README.md).
- The deployed bytes are rebuilt from this source in CI, and a weekly job compares them with the
  cells live on mainnet and testnet.
