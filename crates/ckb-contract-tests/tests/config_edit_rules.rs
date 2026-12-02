//! The ConfigEdit (mode 4) rules of the lock:
//!
//!   (1) a ConfigEdit may only tighten the authenticator set (drop a key, lower a cap);
//!   (2) the recovery delay can be kept or raised up to MAX_RECOVERY_DELAY, never lowered;
//!   (3) a guardian record may only name a library the account already uses.
//!
//! Real P-256 signatures through the real auth_libecc binary. Every refusal row sits next to a
//! control row of the same shape that passes, and refusals assert the exact error code.

use ckb_testtool::builtin::ALWAYS_SUCCESS;
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{DepType, TransactionBuilder, TransactionView},
    packed::*,
    prelude::*,
};
use ckb_testtool::context::Context;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use smart_account_ckb_tests::*;

const ALGO_R1: u8 = 17;
const CKB: u64 = 100_000_000;
const FEE: u64 = 100_000; // under the lock's 0.01 CKB bound
const CAP: u64 = 10_000;
const MAX_DELAY: u64 = 40_000_000; // MAX_RECOVERY_DELAY in recovery.rs

// Error codes (error.rs).
const POLICY: i8 = 29;
const QUORUM: i8 = 30;
const UNKNOWN_LIB: i8 = 37;
const CAPPED_VETO: i8 = 40;

type R = Result<u64, ckb_testtool::ckb_error::Error>;

#[derive(Clone)]
struct K {
    sk: SigningKey,
    pub64: Vec<u8>,
    hash: [u8; 20],
}

fn key(seed: u8) -> K {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let pub64 = sk.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec();
    let hash: [u8; 20] = blake2b_256(&pub64)[0..20].try_into().unwrap();
    K { sk, pub64, hash }
}

fn sig(k: &K, msg: &[u8; 32]) -> Vec<u8> {
    let s: Signature = k.sk.sign_prehash(msg).unwrap();
    let mut v = k.pub64.clone();
    v.extend_from_slice(s.to_bytes().as_slice());
    v
}

/// Authenticator record of key `k` through the r1 library, with a per-tx cap (0 = unlimited).
fn rec(k: &K, cap: u64) -> Vec<u8> {
    auth_with_code(ALGO_R1, k.hash, cap, &R1_DATA_HASH)
}

/// A guardian record that is never asked to sign (ConfigEdit does not verify guardians).
/// A guardian record under `lib`, with an algorithm that library verifies: 17 under auth_libecc,
/// secp256k1 (0) under any other (lock v9 refuses writing a P-256 id under another library).
fn grec(tag: u8, lib: &[u8; 32]) -> Vec<u8> {
    let algo = if lib == &R1_DATA_HASH { ALGO_R1 } else { 0 };
    auth_with_code(algo, [tag; 20], 0, lib)
}

fn code_of(r: &R) -> Option<i8> {
    let msg = r.as_ref().err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

fn cfg(spend_t: u8, delay: u64, pending: Option<[u8; 32]>, au: &[Vec<u8>], gu: &[Vec<u8>]) -> Vec<u8> {
    config(1, spend_t, 1, delay, pending, au, gu)
}

struct Env {
    ctx: Context,
    contract: OutPoint,
    as_op: OutPoint,
    r1: OutPoint,
    secp: OutPoint,
    cfg_type: Script,
    lock: Script,
}

fn env() -> Env {
    let mut ctx = Context::default();
    let contract = ctx.deploy_cell(std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into());
    let as_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    let r1 = ctx.deploy_cell(std::fs::read("auth-deps/auth_libecc").expect("auth_libecc").into());
    let secp = ctx.deploy_cell(std::fs::read("auth-deps/secp256k1_data_20210801").expect("secp data").into());
    let cfg_type = type_id_of(b"cfg-type");
    let lock = ctx.build_script(&contract, cfg_type.calc_script_hash().raw_data()).unwrap();
    Env { ctx, contract, as_op, r1, secp, cfg_type, lock }
}

impl Env {
    fn deps(&self) -> Vec<CellDep> {
        let code = |o: &OutPoint| CellDep::new_builder().out_point(o.clone()).dep_type(DepType::Code.into()).build();
        vec![code(&self.contract), code(&self.as_op), code(&self.r1), code(&self.secp)]
    }
}

fn sighash(tx: &TransactionView, plen: usize) -> [u8; 32] {
    let mut field = vec![0u8; plen];
    field[0] = first_mode(tx);
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(field)).pack()).build();
    let mut h = new_blake2b();
    let mut msg = [0u8; 32];
    h.update(&tx.hash().raw_data());
    h.update(&(wa.as_bytes().len() as u64).to_le_bytes());
    h.update(&wa.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        h.update(&(w.raw_data().len() as u64).to_le_bytes());
        h.update(&w.raw_data());
    }
    h.finalize(&mut msg);
    msg
}

fn set_lock(tx: TransactionView, field: Vec<u8>) -> TransactionView {
    let w = WitnessArgs::new_builder().lock(Some(Bytes::from(field)).pack()).build();
    tx.as_advanced_builder().set_witnesses(vec![w.as_bytes().pack()]).build()
}

/// One step on the settings cell alone: mode 2 (Cancel) or 4 (ConfigEdit), signed by `signers`
/// (index in the input config, key). The Config Cell is the only input and output 0.
fn step(mode: u8, in_cfg: &[u8], out_cfg: &[u8], signers: &[(u8, &K)]) -> R {
    let mut e = env();
    let cin = e.ctx.create_cell(
        CellOutput::new_builder().capacity((400 * CKB).pack()).lock(e.lock.clone()).type_(Some(e.cfg_type.clone()).pack()).build(),
        Bytes::from(in_cfg.to_vec()),
    );
    let ph = recover_witness(mode, &signers.iter().map(|(i, _)| (*i, vec![0u8; 128])).collect::<Vec<_>>());
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(ph.clone())).pack()).build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cin).build())
        .output(CellOutput::new_builder().capacity((400 * CKB - FEE).pack()).lock(e.lock.clone()).type_(Some(e.cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(out_cfg.to_vec()).pack())
        .witness(wa.as_bytes().pack())
        .set_cell_deps(e.deps())
        .build();
    let msg = bind(sighash(&tx, ph.len()), &e.lock);
    let sigs: Vec<(u8, Vec<u8>)> = signers.iter().map(|(i, k)| (*i, sig(k, &msg))).collect();
    verify(&e.ctx, &set_lock(tx, recover_witness(mode, &sigs)))
}

fn edit(in_cfg: &[u8], out_cfg: &[u8], signers: &[(u8, &K)]) -> R {
    step(4, in_cfg, out_cfg, signers)
}

/// Table of rows; every row is run and all mismatches are reported together.
struct Rows {
    bad: Vec<String>,
}

impl Rows {
    fn new() -> Self {
        Rows { bad: Vec::new() }
    }
    /// `want` None: the step must pass. Some(code): it must fail with exactly that code.
    fn row(&mut self, label: &str, r: R, want: Option<i8>) {
        let got = code_of(&r);
        let ok = match want {
            None => r.is_ok(),
            Some(c) => r.is_err() && got == Some(c),
        };
        println!("{} {:<58} want {:?} got {}", if ok { "ok  " } else { "FAIL" }, label, want, match &r {
            Ok(c) => format!("Ok({c} cycles)"),
            Err(_) => format!("Err(code {got:?})"),
        });
        if !ok {
            self.bad.push(format!("{label}: want {want:?}, got {:?}", if r.is_ok() { None } else { got }));
        }
    }
    fn done(self) {
        assert!(self.bad.is_empty(), "rows that did not match:\n{}", self.bad.join("\n"));
    }
}

const DELAY: u64 = 100;

// Account used by the key tests: owner A (cap 0), capped C, one honest guardian, 1-of-N.
fn keys() -> (K, K, K, K, K) {
    (key(7), key(8), key(9), key(10), key(11)) // A owner, C capped, D stranger key, E second capped, G guardian
}

// ---------------------------------------------------------------------------------------
// (1) The owner may only tighten the key set.

#[test]
fn ce_owner_can_drop_a_key_and_lower_a_cap() {
    let (a, c, _d, _e, g) = keys();
    let gu = [rec(&g, 0)];
    let base = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &gu);
    let mut t = Rows::new();
    // Control: nothing about the keys changes (a guardian is added), passes on every lock.
    let kept = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &[rec(&g, 0), grec(0x44, &R1_DATA_HASH)]);
    t.row("control: keys kept, guardian added", edit(&base, &kept, &[(0, &a)]), None);
    // The fix: drop the capped key.
    let dropped = cfg(1, DELAY, None, &[rec(&a, 0)], &gu);
    t.row("owner drops the capped key", edit(&base, &dropped, &[(0, &a)]), None);
    // Lower the cap, by a lot and by one.
    for new_cap in [1u64, CAP - 1] {
        let lowered = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, new_cap)], &gu);
        t.row(&format!("owner lowers C's cap {CAP} -> {new_cap}"), edit(&base, &lowered, &[(0, &a)]), None);
    }
    // Unlimited to a cap is a tightening too.
    let capped_owner = cfg(1, DELAY, None, &[rec(&a, CAP), rec(&c, CAP)], &gu);
    t.row("owner's own cap 0 -> CAP", edit(&base, &capped_owner, &[(0, &a)]), None);
    // A recovery under way: the same edit stops it and drops the key.
    let root = [0x11u8; 32];
    let pend = cfg(1, DELAY, Some(root), &[rec(&a, 0), rec(&c, CAP)], &gu);
    let pend_kept = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &gu);
    t.row("control: owner stops a pending recovery, keys kept", edit(&pend, &pend_kept, &[(0, &a)]), None);
    t.row("owner drops the capped key over a pending recovery", edit(&pend, &dropped, &[(0, &a)]), None);
    // Three keys: one dropped, one lowered, in a single edit.
    let e3 = key(12);
    let three = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP), rec(&e3, CAP)], &gu);
    let drop_lower = cfg(1, DELAY, None, &[rec(&a, 0), rec(&e3, CAP / 2)], &gu);
    t.row("three keys: drop C and lower E", edit(&three, &drop_lower, &[(0, &a)]), None);
    t.done();
}

#[test]
fn ce_owner_cannot_loosen_the_key_set() {
    let (a, c, d, _e, g) = keys();
    let gu = [rec(&g, 0)];
    let base = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &gu);
    let mut t = Rows::new();
    // Control: the same signer, the same kind of edit, a legal tightening.
    let lowered = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP - 1)], &gu);
    t.row("control: owner lowers C's cap", edit(&base, &lowered, &[(0, &a)]), None);

    let mut refuse = |label: &str, au: Vec<Vec<u8>>| {
        let out = cfg(1, DELAY, None, &au, &gu);
        t.row(label, edit(&base, &out, &[(0, &a)]), Some(POLICY));
    };
    refuse("raise C's cap by one", vec![rec(&a, 0), rec(&c, CAP + 1)]);
    refuse("raise C's cap to double", vec![rec(&a, 0), rec(&c, CAP * 2)]);
    refuse("turn capped C into unlimited (cap 0)", vec![rec(&a, 0), rec(&c, 0)]);
    refuse("add key D at the end", vec![rec(&a, 0), rec(&c, CAP), rec(&d, CAP)]);
    refuse("add unlimited key D at the end", vec![rec(&a, 0), rec(&c, CAP), rec(&d, 0)]);
    refuse("add key D at the front", vec![rec(&d, CAP), rec(&a, 0), rec(&c, CAP)]);
    refuse("swap C for D", vec![rec(&a, 0), rec(&d, CAP)]);
    refuse("C with another algo id", vec![rec(&a, 0), auth_with_code(ALGO_R1 + 1, c.hash, CAP, &R1_DATA_HASH)]);
    refuse("C with another library hash", vec![rec(&a, 0), auth_with_code(ALGO_R1, c.hash, CAP, &AUTH_DATA_HASH)]);
    refuse("C with another key hash", vec![rec(&a, 0), auth_with_code(ALGO_R1, [0x5a; 20], CAP, &R1_DATA_HASH)]);
    refuse("keys reordered", vec![rec(&c, CAP), rec(&a, 0)]);

    // A drop that also raises another key's cap is refused as a whole; the control drops alone.
    let e3 = key(12);
    let three = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP), rec(&e3, CAP)], &gu);
    let drop_only = cfg(1, DELAY, None, &[rec(&a, 0), rec(&e3, CAP)], &gu);
    let drop_raise = cfg(1, DELAY, None, &[rec(&a, 0), rec(&e3, CAP * 2)], &gu);
    t.row("control: three keys, drop C only", edit(&three, &drop_only, &[(0, &a)]), None);
    t.row("three keys, drop C and raise E", edit(&three, &drop_raise, &[(0, &a)]), Some(POLICY));
    let drop_add = cfg(1, DELAY, None, &[rec(&a, 0), rec(&e3, CAP), rec(&d, CAP)], &gu);
    t.row("three keys, drop C and add D", edit(&three, &drop_add, &[(0, &a)]), Some(POLICY));
    t.done();
}

#[test]
fn ce_a_capped_key_alone_cannot_config_edit() {
    let (a, c, _d, _e, g) = keys();
    let gu = [rec(&g, 0)];
    let base = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &gu);
    let drop_c = cfg(1, DELAY, None, &[rec(&a, 0)], &gu);
    let lower_c = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, 1)], &gu);
    let more_guards = cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &[rec(&g, 0), grec(0x44, &R1_DATA_HASH)]);
    let mut t = Rows::new();
    // Each edit is legal; the only difference between a pair of rows is who signs (the owner
    // A at index 0, or the capped C at index 1).
    for (label, out) in [("drops itself", &drop_c), ("lowers its own cap", &lower_c), ("adds a guardian", &more_guards)] {
        t.row(&format!("control: owner {label}"), edit(&base, out, &[(0, &a)]), None);
        t.row(&format!("capped key alone {label}"), edit(&base, out, &[(1, &c)]), Some(POLICY));
    }
    // Both sign: the owner is among the signers, so it passes.
    t.row("owner and capped key both sign a drop of C", edit(&base, &drop_c, &[(0, &a), (1, &c)]), None);
    t.done();
}

#[test]
fn ce_the_spend_quorum_still_applies_to_a_tightening() {
    // 2-of-3: A and B unlimited, C capped. A drop of C needs two signatures, one unlimited.
    let (a, c, _d, _e, g) = keys();
    let b = key(13);
    let gu = [rec(&g, 0)];
    let base = cfg(2, DELAY, None, &[rec(&a, 0), rec(&c, CAP), rec(&b, 0)], &gu);
    let out = cfg(2, DELAY, None, &[rec(&a, 0), rec(&b, 0)], &gu);
    let mut t = Rows::new();
    t.row("one owner alone", edit(&base, &out, &[(0, &a)]), Some(QUORUM));
    t.row("control: two owners", edit(&base, &out, &[(0, &a), (2, &b)]), None);
    t.row("control: owner and capped key", edit(&base, &out, &[(0, &a), (1, &c)]), None);

    // 2-of-3 with a single owner: two capped keys reach the count but not the owner rule.
    let e = key(14);
    let base2 = cfg(2, DELAY, None, &[rec(&a, 0), rec(&c, CAP), rec(&e, CAP)], &gu);
    let out2 = cfg(2, DELAY, None, &[rec(&a, 0), rec(&c, CAP)], &gu);
    t.row("two capped keys, no owner", edit(&base2, &out2, &[(1, &c), (2, &e)]), Some(POLICY));
    t.row("control: owner and a capped key", edit(&base2, &out2, &[(0, &a), (2, &e)]), None);
    t.done();
}

#[test]
fn ce_a_capped_key_cannot_cancel_the_owner_does_and_then_drops_it() {
    let (a, c, _d, _e, g) = keys();
    let gu = [rec(&g, 0)];
    let au = [rec(&a, 0), rec(&c, CAP)];
    let pend = cfg(1, DELAY, Some([0x11; 32]), &au, &gu);
    let calm = cfg(1, DELAY, None, &au, &gu);
    let dropped = cfg(1, DELAY, None, &[rec(&a, 0)], &gu);
    let mut t = Rows::new();
    // Step 1: the capped key cannot veto the recovery (v8, CappedVeto); the owner's key can.
    t.row("capped key cancels a pending recovery", step(2, &pend, &calm, &[(1, &c)]), Some(CAPPED_VETO));
    t.row("owner cancels the same pending recovery", step(2, &pend, &calm, &[(0, &a)]), None);
    // Step 2, from the cell step 1 leaves: the capped key cannot drop itself, the owner can.
    t.row("after the cancel: capped key drops itself", edit(&calm, &dropped, &[(1, &c)]), Some(POLICY));
    t.row("after the cancel: owner drops the capped key", edit(&calm, &dropped, &[(0, &a)]), None);
    // A cancel is not a way to change the key set.
    t.row("cancel that also drops C", step(2, &pend, &dropped, &[(0, &a)]), Some(POLICY));
    t.done();
}

// ---------------------------------------------------------------------------------------
// (2) The recovery delay.

struct DelayRow {
    d_in: u64,
    d_out: u64,
    pending: bool,
    add_guardian: bool,
    want: Option<i8>,
}

fn dr(d_in: u64, d_out: u64, want: Option<i8>) -> DelayRow {
    DelayRow { d_in, d_out, pending: false, add_guardian: false, want }
}

fn run_delay_rows(rows: &[DelayRow]) {
    let (a, c, _d, _e, g) = keys();
    let au = [rec(&a, 0), rec(&c, CAP)];
    let mut t = Rows::new();
    for r in rows {
        let mut out_gu = vec![rec(&g, 0)];
        if r.add_guardian {
            out_gu.push(grec(0x44, &R1_DATA_HASH));
        }
        let root = if r.pending { Some([0x11u8; 32]) } else { None };
        let input = cfg(1, r.d_in, root, &au, &[rec(&g, 0)]);
        let out = cfg(1, r.d_out, None, &au, &out_gu);
        let label = format!(
            "delay {} -> {}{}{}",
            r.d_in,
            r.d_out,
            if r.pending { " (pending)" } else { "" },
            if r.add_guardian { " (+guardian)" } else { "" }
        );
        t.row(&label, edit(&input, &out, &[(0, &a)]), r.want);
    }
    t.done();
}

#[test]
fn ce_delay_can_be_kept_or_raised_up_to_the_bound() {
    run_delay_rows(&[
        dr(DELAY, DELAY, None),
        dr(DELAY, DELAY + 1, None),
        dr(DELAY, 1_000_000, None),
        dr(DELAY, MAX_DELAY - 1, None),
        dr(DELAY, MAX_DELAY, None), // exactly the bound
        dr(0, 0, None),
        dr(0, MAX_DELAY, None),
        dr(MAX_DELAY - 1, MAX_DELAY, None),
        dr(MAX_DELAY, MAX_DELAY, None),
        DelayRow { pending: true, ..dr(DELAY, DELAY + 1, None) }, // stopping a pending recovery while raising
        DelayRow { add_guardian: true, ..dr(DELAY, DELAY, None) },
    ]);
}

#[test]
fn ce_delay_cannot_be_lowered() {
    run_delay_rows(&[
        dr(DELAY, DELAY, None), // control, same shape
        dr(DELAY, DELAY - 1, Some(POLICY)),
        dr(DELAY, 1, Some(POLICY)),
        dr(DELAY, 0, Some(POLICY)),
        dr(MAX_DELAY, MAX_DELAY - 1, Some(POLICY)),
        dr(MAX_DELAY, 0, Some(POLICY)),
        DelayRow { pending: true, ..dr(DELAY, DELAY, None) }, // control for the pending rows
        DelayRow { pending: true, ..dr(DELAY, DELAY - 1, Some(POLICY)) },
        DelayRow { pending: true, ..dr(DELAY, 0, Some(POLICY)) },
        DelayRow { add_guardian: true, ..dr(DELAY, 0, Some(POLICY)) }, // no delay, then a guardian
    ]);
}

#[test]
fn ce_delay_cannot_pass_the_bound() {
    run_delay_rows(&[
        dr(DELAY, MAX_DELAY, None), // control: exactly the bound
        dr(DELAY, MAX_DELAY + 1, Some(POLICY)),
        dr(DELAY, MAX_DELAY + 2, Some(POLICY)),
        dr(DELAY, (1u64 << 56) - 1, Some(POLICY)), // the largest delay a since can carry
        dr(DELAY, 1u64 << 56, Some(POLICY)),
        dr(DELAY, 1u64 << 63, Some(POLICY)),
        dr(DELAY, u64::MAX, Some(POLICY)),
        dr(0, MAX_DELAY + 1, Some(POLICY)),
        dr(MAX_DELAY - 1, MAX_DELAY + 1, Some(POLICY)),
        dr(MAX_DELAY, MAX_DELAY + 1, Some(POLICY)),
        DelayRow { pending: true, ..dr(DELAY, MAX_DELAY, None) },
        DelayRow { pending: true, ..dr(DELAY, MAX_DELAY + 1, Some(POLICY)) },
    ]);
}

#[test]
fn ce_an_account_already_above_the_bound_can_still_edit_with_the_delay_unchanged() {
    let over = MAX_DELAY + 10_000_000; // 50,000,000
    run_delay_rows(&[
        dr(over, over, None),
        DelayRow { add_guardian: true, ..dr(over, over, None) },
        DelayRow { pending: true, ..dr(over, over, None) },
        dr(1u64 << 56, 1u64 << 56, None),
        dr(u64::MAX, u64::MAX, None),
        // Above the bound there is no raising and no lowering, only keeping.
        dr(over, over + 1, Some(POLICY)),
        dr(over, over - 1, Some(POLICY)),
        dr(over, MAX_DELAY, Some(POLICY)),
        dr(over, DELAY, Some(POLICY)),
        dr(over, 0, Some(POLICY)),
        dr(over, u64::MAX, Some(POLICY)),
        dr(1u64 << 56, (1u64 << 56) - 1, Some(POLICY)),
        dr(1u64 << 56, (1u64 << 56) + 1, Some(POLICY)),
    ]);
}

// ---------------------------------------------------------------------------------------
// (3) A guardian may only name a library the account already uses.

const UNUSED_LIB: [u8; 32] = [0xEE; 32];

struct LibRow {
    label: &'static str,
    in_au: Vec<Vec<u8>>,
    in_gu: Vec<Vec<u8>>,
    out_au: Vec<Vec<u8>>,
    out_gu: Vec<Vec<u8>>,
    want: Option<i8>,
}

fn run_lib_rows(rows: Vec<LibRow>) {
    let (a, _c, _d, _e, _g) = keys();
    let mut t = Rows::new();
    for r in rows {
        let input = cfg(1, DELAY, None, &r.in_au, &r.in_gu);
        let out = cfg(1, DELAY, None, &r.out_au, &r.out_gu);
        t.row(r.label, edit(&input, &out, &[(0, &a)]), r.want);
    }
    t.done();
}

#[test]
fn ce_a_guardian_must_use_a_library_the_account_already_uses() {
    let (a, c, _d, _e, g) = keys();
    let au = vec![rec(&a, 0), rec(&c, CAP)]; // both through the r1 library
    let gu = vec![rec(&g, 0)]; // r1 too
    let row = |label, out_gu: Vec<Vec<u8>>, want| LibRow {
        label,
        in_au: au.clone(),
        in_gu: gu.clone(),
        out_au: au.clone(),
        out_gu,
        want,
    };
    let keep = rec(&g, 0);
    run_lib_rows(vec![
        // Controls: the same shape, a library in use.
        row("control: guardian added through the r1 library", vec![keep.clone(), grec(0x44, &R1_DATA_HASH)], None),
        row("control: guardian replaced, r1 library", vec![grec(0x44, &R1_DATA_HASH)], None),
        // Refused: a library nothing in the input uses.
        row("guardian added through an unused library", vec![keep.clone(), grec(0x44, &UNUSED_LIB)], Some(UNKNOWN_LIB)),
        row("guardian added through the secp library (not in use here)", vec![keep.clone(), grec(0x44, &AUTH_DATA_HASH)], Some(UNKNOWN_LIB)),
        row("only guardian replaced through an unused library", vec![grec(0x44, &UNUSED_LIB)], Some(UNKNOWN_LIB)),
        row("second added guardian is the bad one", vec![keep.clone(), grec(0x44, &R1_DATA_HASH), grec(0x45, &UNUSED_LIB)], Some(UNKNOWN_LIB)),
        row("two added guardians through the same unused library", vec![keep.clone(), grec(0x44, &UNUSED_LIB), grec(0x45, &UNUSED_LIB)], Some(UNKNOWN_LIB)),
    ]);

    // A library counts when ANY authenticator or guardian of the INPUT uses it.
    let secp_guardian = grec(0x33, &AUTH_DATA_HASH);
    let both = vec![rec(&g, 0), secp_guardian.clone()];
    run_lib_rows(vec![
        LibRow {
            label: "control: library used by an input guardian only",
            in_au: au.clone(),
            in_gu: both.clone(),
            out_au: au.clone(),
            out_gu: vec![rec(&g, 0), secp_guardian.clone(), grec(0x44, &AUTH_DATA_HASH)],
            want: None,
        },
        LibRow {
            label: "same guardian, library in use by no input record",
            in_au: au.clone(),
            in_gu: gu.clone(),
            out_au: au.clone(),
            out_gu: vec![rec(&g, 0), grec(0x44, &AUTH_DATA_HASH)],
            want: Some(UNKNOWN_LIB),
        },
        LibRow {
            label: "library used by an input authenticator only",
            in_au: vec![rec(&a, 0), auth_with_code(ALGO_R1, c.hash, CAP, &AUTH_DATA_HASH)],
            in_gu: gu.clone(),
            out_au: vec![rec(&a, 0), auth_with_code(ALGO_R1, c.hash, CAP, &AUTH_DATA_HASH)],
            out_gu: vec![rec(&g, 0), grec(0x44, &AUTH_DATA_HASH)],
            want: None,
        },
        LibRow {
            label: "library of an authenticator dropped in the same edit",
            in_au: vec![rec(&a, 0), auth_with_code(ALGO_R1, c.hash, CAP, &AUTH_DATA_HASH)],
            in_gu: gu.clone(),
            out_au: vec![rec(&a, 0)],
            out_gu: vec![rec(&g, 0), grec(0x44, &AUTH_DATA_HASH)],
            want: None,
        },
        // A library named only by another record of the OUTPUT is not in use.
        LibRow {
            label: "library named only by the output's own records",
            in_au: au.clone(),
            in_gu: gu.clone(),
            out_au: au.clone(),
            out_gu: vec![rec(&g, 0), grec(0x44, &UNUSED_LIB), grec(0x45, &UNUSED_LIB)],
            want: Some(UNKNOWN_LIB),
        },
    ]);
}

#[test]
fn ce_the_guardian_library_check_is_not_the_delay_or_key_check() {
    // The code tells the reasons apart: an unused library is 37 even when the edit is otherwise
    // fine, and a bad delay or key set is 29 even when the guardian is fine.
    let (a, c, _d, _e, g) = keys();
    let au = [rec(&a, 0), rec(&c, CAP)];
    let input = cfg(1, DELAY, None, &au, &[rec(&g, 0)]);
    let mut t = Rows::new();
    let good_gu = [rec(&g, 0), grec(0x44, &R1_DATA_HASH)];
    let bad_gu = [rec(&g, 0), grec(0x44, &UNUSED_LIB)];
    t.row("control: good guardian, kept delay, kept keys", edit(&input, &cfg(1, DELAY, None, &au, &good_gu), &[(0, &a)]), None);
    t.row("bad guardian, kept delay, kept keys", edit(&input, &cfg(1, DELAY, None, &au, &bad_gu), &[(0, &a)]), Some(UNKNOWN_LIB));
    t.row("good guardian, delay lowered", edit(&input, &cfg(1, DELAY - 1, None, &au, &good_gu), &[(0, &a)]), Some(POLICY));
    t.row(
        "good guardian, key added",
        edit(&input, &cfg(1, DELAY, None, &[rec(&a, 0), rec(&c, CAP), rec(&key(9), 0)], &good_gu), &[(0, &a)]),
        Some(POLICY),
    );
    t.done();
}
