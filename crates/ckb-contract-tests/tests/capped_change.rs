//! A capped key and the account's change. The cap is held to what the account loses: its inputs
//! less what comes back to it. If a change cell carrying a type or data came back by lock and
//! capacity alone, a key capped at 100 CKB could put the rest of the account under a type it chose
//! (one only its own lock can take off again) and stay within its cap. So only a plain cell, no
//! type and no data, counts as coming back.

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
const CAP: u64 = 100 * CKB;
const FEE: u64 = CKB / 1000;

fn r1_key(seed: u8) -> (SigningKey, Vec<u8>, [u8; 20]) {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let pubkey64 = sk.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec();
    let hash: [u8; 20] = blake2b_256(&pubkey64)[0..20].try_into().unwrap();
    (sk, pubkey64, hash)
}

struct Env {
    ctx: Context,
    lock: Script,
    other: Script,
    a_type: Script,
    deps: Vec<CellDep>,
    keys: Vec<(SigningKey, Vec<u8>)>,
}

/// Key A at index 0 with no cap, key B at index 1 capped at 100 CKB.
fn env() -> Env {
    let mut ctx = Context::default();
    let contract = ctx.deploy_cell(std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into());
    let as_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    let r1 = ctx.deploy_cell(std::fs::read("auth-deps/auth_libecc").unwrap().into());
    let secp = ctx.deploy_cell(std::fs::read("auth-deps/secp256k1_data_20210801").unwrap().into());
    let cfg_type = type_id_of(b"cfg-type");
    let lock = ctx.build_script(&contract, cfg_type.calc_script_hash().raw_data()).unwrap();
    let other = ctx.build_script(&as_op, Bytes::from_static(b"someone else")).unwrap();
    let a_type = ctx.build_script(&as_op, Bytes::from_static(b"a type put on the change")).unwrap();
    let (a, apk, ah) = r1_key(7);
    let (b, bpk, bh) = r1_key(8);
    let cfg = config(1, 1, 1, 100, None, &[auth_with_code(ALGO_R1, ah, 0, &R1_DATA_HASH), auth_with_code(ALGO_R1, bh, CAP, &R1_DATA_HASH)], &[auth(0, [0x33; 20], 0)]);
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder().capacity((400 * CKB).pack()).lock(lock.clone()).type_(Some(cfg_type).pack()).build(),
        Bytes::from(cfg),
    );
    let code = |op: &OutPoint| CellDep::new_builder().out_point(op.clone()).dep_type(DepType::Code.into()).build();
    let deps = vec![code(&contract), code(&as_op), code(&r1), code(&secp), CellDep::new_builder().out_point(cfg_op).build()];
    Env { ctx, lock, other, a_type, deps, keys: vec![(a, apk), (b, bpk)] }
}

/// Signs input 0's group (the only input) with the key at `index`.
fn sign(e: &Env, tx: TransactionView, index: u8) -> TransactionView {
    let len = spend_witness(index, &[0u8; 128]).len();
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(hashed_lock(&vec![0u8; len]))).pack()).build();
    let mut h = new_blake2b();
    let mut msg = [0u8; 32];
    h.update(&tx.hash().raw_data());
    h.update(&(wa.as_bytes().len() as u64).to_le_bytes());
    h.update(&wa.as_bytes());
    h.finalize(&mut msg);
    let msg = bind(msg, &e.lock);
    let (sk, pk) = &e.keys[index as usize];
    let sig: Signature = sk.sign_prehash(&msg).unwrap();
    let field = spend_witness(index, &[pk.as_slice(), sig.to_bytes().as_slice()].concat());
    let w = WitnessArgs::new_builder().lock(Some(Bytes::from(field)).pack()).build();
    tx.as_advanced_builder().set_witnesses(vec![w.as_bytes().pack()]).build()
}

/// From a 1,000 CKB cell of the account: `out` to someone else, the rest back to the account in
/// one cell carrying `ty` and `data`, signed by the key at `index`.
fn spend(index: u8, out: u64, ty: bool, data: &[u8]) -> Result<u64, String> {
    let mut e = env();
    let input = e.ctx.create_cell(CellOutput::new_builder().capacity((1_000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::new());
    let change = CellOutput::new_builder()
        .capacity((1_000 * CKB - out).pack())
        .lock(e.lock.clone())
        .type_(if ty { Some(e.a_type.clone()) } else { None }.pack())
        .build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(input).build())
        .output(CellOutput::new_builder().capacity((out - FEE).pack()).lock(e.other.clone()).build())
        .output_data(Bytes::new().pack())
        .output(change)
        .output_data(Bytes::from(data.to_vec()).pack())
        .cell_deps(e.deps.clone())
        .witness(Bytes::new().pack())
        .build();
    let tx = sign(&e, tx, index);
    verify(&e.ctx, &tx).map_err(|err| err.to_string())
}

fn refused_27(r: Result<u64, String>, what: &str) {
    let e = r.expect_err(what);
    assert!(e.contains("error code 27"), "{what}: wanted CapExceeded (27), got {e}");
}

#[test]
fn a_capped_key_spends_its_cap_with_a_plain_change() {
    spend(1, CAP, false, &[]).expect("100 CKB out, the rest back as a plain cell");
    refused_27(spend(1, CAP + CKB, false, &[]), "101 CKB out");
}

#[test]
fn a_capped_key_cannot_put_a_type_on_the_change() {
    refused_27(spend(1, CAP, true, &[]), "the change carrying a type counts as leaving the account");
}

#[test]
fn a_capped_key_cannot_put_data_on_the_change() {
    refused_27(spend(1, CAP, false, &[0u8; 8]), "the change carrying data counts as leaving the account");
}

#[test]
fn a_key_with_no_cap_still_may() {
    // The owner's own key chooses the account's cells; nothing is capped for it.
    spend(0, CAP, true, &[]).expect("key A, a type on the change");
    spend(0, CAP, false, &[0u8; 8]).expect("key A, data on the change");
}
