//! Lock upgrade (v2 policy): M-of-N daily spend (mode 5 MultiSpend) and the
//! owner-authorized ConfigEdit (mode 4). Verifies the accepted paths and the
//! rejections in real CKB-VM, with P-256 authenticators via auth_libecc.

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

const R1_AUTH_BIN: &str = "auth-deps/auth_libecc";
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";
const ALGO_R1: u8 = 17;

fn r1_key(seed: u8) -> (SigningKey, Vec<u8>, [u8; 20]) {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let enc = sk.verifying_key().to_encoded_point(false);
    let pubkey64 = enc.as_bytes()[1..65].to_vec();
    let hash: [u8; 20] = blake2b_256(&pubkey64)[0..20].try_into().unwrap();
    (sk, pubkey64, hash)
}

fn r1_sig(sk: &SigningKey, pubkey64: &[u8], msg: &[u8; 32]) -> Vec<u8> {
    let sig: Signature = sk.sign_prehash(msg).unwrap();
    let mut v = Vec::with_capacity(128);
    v.extend_from_slice(pubkey64);
    v.extend_from_slice(sig.to_bytes().as_slice());
    v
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
    let bin: Bytes = std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into();
    let r1b: Bytes = std::fs::read(R1_AUTH_BIN).expect("auth-deps/auth_libecc").into();
    let secpb: Bytes = std::fs::read(SECP_DATA).expect("auth-deps/secp256k1_data").into();
    let mut ctx = Context::default();
    let contract = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    let r1 = ctx.deploy_cell(r1b);
    let secp = ctx.deploy_cell(secpb);
    let cfg_type = type_id_of(b"cfg-type");
    let account_id = cfg_type.calc_script_hash();
    let lock = ctx.build_script(&contract, account_id.raw_data()).unwrap();
    Env { ctx, contract, as_op, r1, secp, cfg_type, lock }
}

impl Env {
    fn deps(&self, cfg: Option<&OutPoint>) -> Vec<CellDep> {
        let mut v = vec![
            CellDep::new_builder().out_point(self.contract.clone()).build(),
            CellDep::new_builder().out_point(self.as_op.clone()).build(),
            CellDep::new_builder().out_point(self.r1.clone()).dep_type(DepType::Code.into()).build(),
            CellDep::new_builder().out_point(self.secp.clone()).dep_type(DepType::Code.into()).build(),
        ];
        if let Some(c) = cfg {
            v.push(CellDep::new_builder().out_point(c.clone()).build());
        }
        v
    }
}

// sighash = blake2b(tx_hash ‖ u64LE(len(WA0_zeroed)) ‖ WA0_zeroed ‖ trailing witnesses).
fn sighash(tx: &TransactionView, placeholder_len: usize) -> [u8; 32] {
    let mut field = vec![0u8; placeholder_len];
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

fn set_lock(tx: TransactionView, witness_lock: Vec<u8>) -> TransactionView {
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(witness_lock)).pack()).build();
    tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build()
}

// ---------- M-of-N daily spend ----------

// Build a spend tx (config as dep, one value input, one output) for the given config,
// returning (tx, placeholder_len, sighash).
fn spend_tx(env: &mut Env, cfg: Vec<u8>, placeholder: Vec<u8>, out_lock: Script, out_cap: u64) -> (TransactionView, usize) {
    let cfg_op = env.ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(env.lock.clone()).type_(Some(env.cfg_type.clone()).pack()).build(),
        Bytes::from(cfg),
    );
    let in_op = env.ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(env.lock.clone()).build(),
        Bytes::new(),
    );
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(out_cap.pack()).lock(out_lock).build())
        .output_data(Bytes::new().pack())
        .witness(wa.as_bytes().pack())
        .set_cell_deps(env.deps(Some(&cfg_op)))
        .build();
    (tx, placeholder.len())
}

#[test]
fn m_of_n_2of2_passes() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let cfg = config(2, 2, 1, 100, None, // spend_threshold = 2
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let ph = recover_witness(5, &[(0, vec![0u8; 128]), (1, vec![0u8; 128])]);
    let out = e.lock.clone();
    let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(5, &[(0, r1_sig(&a, &apk, &msg)), (1, r1_sig(&b, &bpk, &msg))]);
    let tx = set_lock(tx, w);
    verify(&e.ctx, &tx).expect("2-of-2 MultiSpend should pass");
}

#[test]
fn m_of_n_rejects_one_sig() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let cfg = config(2, 2, 1, 100, None,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let ph = recover_witness(5, &[(0, vec![0u8; 128])]);
    let out = e.lock.clone();
    let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(5, &[(0, r1_sig(&a, &apk, &msg))]); // only 1 of 2
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "1-of-2 must be rejected");
}

#[test]
fn single_sig_rejected_when_threshold_two() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let cfg = config(2, 2, 1, 100, None,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let ph = spend_witness(0, &[0u8; 128]); // mode 0 single sig
    let out = e.lock.clone();
    let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = spend_witness(0, &r1_sig(&a, &apk, &msg));
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "single-sig must be rejected when threshold=2");
}

#[test]
fn single_sig_1of1_parity() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let cfg = config(1, 1, 1, 100, None, // spend_threshold = 1 (unchanged behavior)
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let ph = spend_witness(0, &[0u8; 128]);
    let out = e.lock.clone();
    let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = spend_witness(0, &r1_sig(&a, &apk, &msg));
    let tx = set_lock(tx, w);
    verify(&e.ctx, &tx).expect("1-of-1 mode-0 spend should still pass");
}

#[test]
fn m_of_n_min_cap_enforced() {
    // A unlimited, B capped at 100 CKB. A 2-of-2 spend to an EXTERNAL lock is capped
    // at min-of-signers = B's cap, so a 200 CKB outflow must be rejected.
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let cap = 100u64 * 100_000_000; // 100 CKB
    let cfg = config(2, 2, 1, 100, None,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, cap, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let ext = e.ctx.build_script(&e.as_op, Bytes::from(b"recipient".to_vec())).unwrap();
    let ph = recover_witness(5, &[(0, vec![0u8; 128]), (1, vec![0u8; 128])]);
    let (tx, plen) = spend_tx(&mut e, cfg, ph, ext, 200 * 100_000_000); // 200 CKB out > 100 cap
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(5, &[(0, r1_sig(&a, &apk, &msg)), (1, r1_sig(&b, &bpk, &msg))]);
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "outflow above the min-of-signers cap must be rejected");
}

// ---------- ConfigEdit (mode 4) ----------

// Build a config-edit tx (config in -> config out), returning (tx, placeholder_len).
fn edit_tx(e: &mut Env, in_cfg: Vec<u8>, out_cfg: Vec<u8>, placeholder: Vec<u8>) -> (TransactionView, usize) {
    let cfg_in = e.ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(e.lock.clone()).type_(Some(e.cfg_type.clone()).pack()).build(),
        Bytes::from(in_cfg),
    );
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cfg_in).build())
        .output(CellOutput::new_builder().capacity(49600u64.pack()).lock(e.lock.clone()).type_(Some(e.cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(out_cfg).pack())
        .witness(wa.as_bytes().pack())
        .set_cell_deps(e.deps(None))
        .build();
    (tx, placeholder.len())
}

// owner = unlimited auth[0]; capped = auth[1]; 1 guardian to start.
fn edit_base(ah: [u8; 20], bh: [u8; 20], cap: u64, spend_t: u8, pending: Option<[u8; 32]>, guards: &[Vec<u8>]) -> Vec<u8> {
    config(1, spend_t, 1, 100, pending,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, cap, &R1_DATA_HASH)],
        guards)
}

#[test]
fn config_edit_owner_changes_guardians() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let g1 = auth(0, [0x44; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, None, &[g0.clone()]);
    let out_cfg = edit_base(ah, bh, 100, 1, None, &[g0, g1]); // add a guardian
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]); // owner (unlimited auth[0])
    let tx = set_lock(tx, w);
    verify(&e.ctx, &tx).expect("owner ConfigEdit changing guardians should pass");
}

#[test]
fn config_edit_rejects_capped_signer() {
    let mut e = env();
    let (_a, _apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let g1 = auth(0, [0x44; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, None, &[g0.clone()]);
    let out_cfg = edit_base(ah, bh, 100, 1, None, &[g0, g1]);
    let ph = recover_witness(4, &[(1, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(1, r1_sig(&b, &bpk, &msg))]); // capped auth[1] only
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "a capped key must not authorize ConfigEdit");
}

#[test]
fn config_edit_rejects_auth_change() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, None, &[g0.clone()]);
    // try to raise the capped key's cap (an auths_region change) -> must be pinned.
    let out_cfg = edit_base(ah, bh, 0, 1, None, &[g0]);
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]);
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "ConfigEdit must not change the authenticator region");
}

#[test]
fn config_edit_rejects_threshold_change() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, None, &[g0.clone()]);
    let out_cfg = edit_base(ah, bh, 100, 2, None, &[g0]); // raise spend_threshold -> pinned
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]);
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "ConfigEdit must not change spend_threshold");
}

#[test]
fn zero_spend_threshold_rejected() {
    // A genesis spend_threshold==0 + an empty MultiSpend SigList
    // would be a zero-signature spend. The lock must reject the config outright.
    let mut e = env();
    let (_a, _apk, ah) = r1_key(7);
    let cfg = config(1, 0, 1, 100, None, // spend_threshold = 0 (degenerate)
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    let thief = e.ctx.build_script(&e.as_op, Bytes::from(b"thief".to_vec())).unwrap();
    let ph = recover_witness(5, &[]); // empty SigList, zero signatures
    let (tx, _plen) = spend_tx(&mut e, cfg, ph.clone(), thief, 49000);
    let tx = set_lock(tx, ph);
    assert!(verify(&e.ctx, &tx).is_err(), "spend_threshold==0 must be rejected (no zero-sig drain)");
}

#[test]
fn zero_recovery_threshold_rejected() {
    // recovery_threshold==0 would let an empty Propose seize the account. The config
    // must be rejected at parse, so the Propose never even runs.
    let mut e = env();
    let (_a, _apk, ah) = r1_key(7);
    let cfg = config(1, 1, 0, 100, None, // recovery_threshold = 0
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    // any operation against this config must fail (parse rejects it). Use a spend dep.
    let ph = spend_witness(0, &[0u8; 128]);
    let out = e.lock.clone();
    let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let (a2, apk2, _) = r1_key(7);
    let w = spend_witness(0, &r1_sig(&a2, &apk2, &msg));
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "recovery_threshold==0 must be rejected");
}

// A settings edit stops a recovery under way (its output has none pending), so the owner can
// remove hostile guardians in the same transaction; otherwise a quorum of them could propose again
// after every stop, and the edit would never get through.
#[test]
fn config_edit_stops_a_pending_recovery() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let g1 = auth(0, [0x44; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, Some([0x11; 32]), &[g0.clone()]); // recovery in flight
    let out_cfg = edit_base(ah, bh, 100, 1, None, &[g1]); // the hostile guardian replaced
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]);
    let tx = set_lock(tx, w);
    verify(&e.ctx, &tx).expect("an owner's edit stops a pending recovery");
}

#[test]
fn config_edit_cannot_leave_a_recovery_pending() {
    let mut e = env();
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let g1 = auth(0, [0x44; 20], 0);
    let in_cfg = edit_base(ah, bh, 100, 1, Some([0x11; 32]), &[g0.clone()]);
    let out_cfg = edit_base(ah, bh, 100, 1, Some([0x11; 32]), &[g0, g1]); // still pending
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let w = recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]);
    let tx = set_lock(tx, w);
    assert!(verify(&e.ctx, &tx).is_err(), "an edit must not carry a pending recovery on");
}

// ---------- Quorum, fee and parsing rules ----------

// Two unlimited keys, both needed to spend.
fn two_of_two(ah: [u8; 20], bh: [u8; 20], guards: &[Vec<u8>], delay: u64) -> Vec<u8> {
    config(1, 2, 1, delay, None,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, 0, &R1_DATA_HASH)],
        guards)
}

#[test]
fn config_edit_needs_the_spend_quorum() {
    // One key of a 2-of-2 naming itself sole guardian (a settings edit cannot shorten the delay): a proposal and a finalize in
    // the next block would then take the account. Refused; both keys together may edit.
    let (a, apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    let mine = auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH);
    let in_cfg = two_of_two(ah, bh, &[g0], 100);
    let out_cfg = two_of_two(ah, bh, &[mine], 100);

    let mut e = env();
    let ph = recover_witness(4, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg.clone(), out_cfg.clone(), ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let tx = set_lock(tx, recover_witness(4, &[(0, r1_sig(&a, &apk, &msg))]));
    assert!(verify(&e.ctx, &tx).is_err(), "one key of a 2-of-2 must not edit the settings");

    let mut e = env();
    let ph = recover_witness(4, &[(0, vec![0u8; 128]), (1, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let tx = set_lock(tx, recover_witness(4, &[(0, r1_sig(&a, &apk, &msg)), (1, r1_sig(&b, &bpk, &msg))]));
    verify(&e.ctx, &tx).expect("both keys of a 2-of-2 may edit the settings");
}

#[test]
fn a_stop_needs_a_recovery_under_way() {
    let (a, apk, ah) = r1_key(7);
    let (_b, _bpk, bh) = r1_key(8);
    let g0 = auth(0, [0x33; 20], 0);
    // Nothing pending: refused.
    let mut e = env();
    let cfg = edit_base(ah, bh, 100, 1, None, &[g0.clone()]);
    let ph = recover_witness(2, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, cfg.clone(), cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let tx = set_lock(tx, recover_witness(2, &[(0, r1_sig(&a, &apk, &msg))]));
    assert!(verify(&e.ctx, &tx).is_err(), "a stop with nothing pending must be refused");
    // The control: a recovery under way is stopped.
    let mut e = env();
    let in_cfg = edit_base(ah, bh, 100, 1, Some([0x11; 32]), &[g0.clone()]);
    let out_cfg = edit_base(ah, bh, 100, 1, None, &[g0]);
    let ph = recover_witness(2, &[(0, vec![0u8; 128])]);
    let (tx, plen) = edit_tx(&mut e, in_cfg, out_cfg, ph);
    let msg = bind(sighash(&tx, plen), &e.lock);
    let tx = set_lock(tx, recover_witness(2, &[(0, r1_sig(&a, &apk, &msg))]));
    verify(&e.ctx, &tx).expect("a pending recovery is stopped");
}

#[test]
fn a_capped_key_cannot_spend_its_cap_as_a_fee() {
    // auth[1] capped at 1,000 shannons. Spending the 50,000 input into 1,000 back to the account
    // leaves 49,000 as the fee: refused. 49,500 back (a fee of 500) is within the cap.
    let (_a, _apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let cfg = config(1, 1, 1, 100, None,
        &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, 1000, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)]);
    for (back, ok) in [(1000u64, false), (49_500u64, true)] {
        let mut e = env();
        let ph = spend_witness(1, &[0u8; 128]);
        let out = e.lock.clone();
        let (tx, plen) = spend_tx(&mut e, cfg.clone(), ph, out, back);
        let msg = bind(sighash(&tx, plen), &e.lock);
        let tx = set_lock(tx, spend_witness(1, &r1_sig(&b, &bpk, &msg)));
        let r = verify(&e.ctx, &tx);
        assert_eq!(r.is_ok(), ok, "back {back}: {r:?}");
    }
}

#[test]
fn settings_are_read_one_way_only() {
    // A spend against settings written loosely: refused; the same settings canonical: the control.
    let (a, apk, ah) = r1_key(7);
    let owner = auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH);
    let g0 = auth(0, [0x33; 20], 0);
    let canonical = config(1, 1, 1, 100, None, &[owner.clone()], &[g0.clone()]);
    let mut trailing = canonical.clone();
    trailing.push(0);
    let mut flag2 = canonical.clone();
    flag2[11] = 2;
    let mut stray_root = canonical.clone();
    stray_root[12] = 1;
    let twice = config(1, 1, 1, 100, None, &[owner.clone(), owner.clone()], &[g0.clone()]);
    let twice_guard = config(1, 1, 1, 100, None, &[owner.clone()], &[g0.clone(), g0.clone()]);
    for (name, cfg, ok) in [
        ("canonical", canonical, true),
        ("a byte after the guardians", trailing, false),
        ("a pending flag of 2", flag2, false),
        ("a root with nothing pending", stray_root, false),
        ("an authenticator listed twice", twice, false),
        ("a guardian listed twice", twice_guard, false),
    ] {
        let mut e = env();
        let ph = spend_witness(0, &[0u8; 128]);
        let out = e.lock.clone();
        let (tx, plen) = spend_tx(&mut e, cfg, ph, out, 49000);
        let msg = bind(sighash(&tx, plen), &e.lock);
        let tx = set_lock(tx, spend_witness(0, &r1_sig(&a, &apk, &msg)));
        assert_eq!(verify(&e.ctx, &tx).is_ok(), ok, "{name}");
    }
}
