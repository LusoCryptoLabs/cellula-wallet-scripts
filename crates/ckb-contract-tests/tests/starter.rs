//! Starter addresses (README.md): args = 0x01 ‖ algo ‖ blake160(pubkey),
//! no Config Cell. One WebAuthn signature by that key spends; everything else is refused,
//! each refusal pinned to its error code so a test cannot pass for the wrong reason. The
//! witness is framed as the wallet frames it: a 512-byte field, the assertion then zeros.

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
use sha2::{Digest, Sha256};
use smart_account_ckb_tests::*;

const R1_AUTH_BIN: &str = "auth-deps/auth_libecc";
const ALGO_WEBAUTHN: u8 = 0xFE;
const WA_FIELD_LEN: usize = 512;

// The lock's error codes (crates/ckb-contract/src/error.rs).
const BAD_ARGS: i8 = 20;
const CONFIG_NOT_FOUND: i8 = 21;
const BAD_WITNESS: i8 = 24;

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() { data[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(A[((n >> 18) & 63) as usize] as char);
        s.push(A[((n >> 12) & 63) as usize] as char);
        if i + 1 < data.len() {
            s.push(A[((n >> 6) & 63) as usize] as char);
        }
        if i + 2 < data.len() {
            s.push(A[(n & 63) as usize] as char);
        }
        i += 3;
    }
    s
}

fn key(seed: u8) -> (SigningKey, Vec<u8>, [u8; 20]) {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let pubkey64 = sk.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec();
    let hash: [u8; 20] = blake2b_256(&pubkey64)[0..20].try_into().unwrap();
    (sk, pubkey64, hash)
}

fn starter_args(algo: u8, hash: &[u8; 20]) -> Bytes {
    let mut a = vec![0x01, algo];
    a.extend_from_slice(hash);
    Bytes::from(a)
}

struct Env {
    ctx: Context,
    contract_op: OutPoint,
    as_op: OutPoint,
    deps: Vec<CellDep>,
}

fn env() -> Env {
    let bin: Bytes = std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into();
    let auth_libecc: Bytes = std::fs::read(R1_AUTH_BIN).expect("auth-deps/auth_libecc").into();
    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let r1_op = ctx.deploy_cell(auth_libecc);
    // A starter spend needs the lock and auth_libecc, and no Config Cell. No secp256k1_data: the
    // mainnet deploy does not ship it (lock v9), so every starter test here runs without it.
    let deps = vec![
        CellDep::new_builder().out_point(contract_op.clone()).build(),
        CellDep::new_builder().out_point(as_op.clone()).build(),
        CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build(),
    ];
    Env { ctx, contract_op, as_op, deps }
}

/// How the witness's assertion is made: the defaults are a correct passkey answer.
struct Sign<'a> {
    sk: &'a SigningKey,
    pubkey64: &'a [u8],
    /// The lock the signature is bound to: a starter's challenge is blake2b(sighash ‖ its script hash).
    bind: Option<[u8; 32]>,
    flags: u8,
    mode: u8,
    index: u8,
    /// Sign this message instead of the transaction's sighash.
    other_message: Option<[u8; 32]>,
}

fn sign<'a>(sk: &'a SigningKey, pubkey64: &'a [u8]) -> Sign<'a> {
    Sign { sk, pubkey64, bind: None, flags: 0x05, mode: 0, index: 0, other_message: None }
}

/// Bound to the signing account's lock, as the lock checks (sign() alone is the bare sighash).
fn sign_bound<'a>(sk: &'a SigningKey, pubkey64: &'a [u8], lock: &Script) -> Sign<'a> {
    Sign { bind: Some(lock.calc_script_hash().as_slice().try_into().unwrap()), ..sign(sk, pubkey64) }
}

fn lock_field(mode: u8, index: u8, body: &[u8]) -> Vec<u8> {
    let mut w = vec![mode, index];
    w.extend_from_slice(&(body.len() as u16).to_be_bytes());
    w.extend_from_slice(body);
    w
}

/// The transaction with its first group's witness signed as `s` says.
fn signed(tx: TransactionView, s: &Sign) -> TransactionView {
    let placeholder = lock_field(s.mode, s.index, &[0u8; WA_FIELD_LEN]);
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();
    let n_in = tx.inputs().len();
    let mut witnesses = vec![wa.as_bytes().pack()];
    for _ in 1..n_in {
        witnesses.push(Bytes::new().pack());
    }
    let tx = tx.as_advanced_builder().set_witnesses(witnesses).build();
    // sighash: tx hash, the first witness with its lock zeroed to its length, the group's others.
    let mut h = new_blake2b();
    let mut message = [0u8; 32];
    h.update(&tx.hash().raw_data());
    let zero = wa.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    h.update(&(zero.as_bytes().len() as u64).to_le_bytes());
    h.update(&zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        h.update(&(w.raw_data().len() as u64).to_le_bytes());
        h.update(&w.raw_data());
    }
    h.finalize(&mut message);
    let message = match s.bind {
        Some(h) => {
            let mut b = message.to_vec();
            b.extend_from_slice(&h);
            blake2b_256(&b)
        }
        None => message,
    };
    let challenge = s.other_message.unwrap_or(message);

    let mut auth_data = [0u8; 37];
    auth_data[32] = s.flags;
    let client_data = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://wallet.testnet.cellula.id\",\"crossOrigin\":false}}",
        b64url(&challenge)
    );
    let mut to_sign = auth_data.to_vec();
    to_sign.extend_from_slice(&sha256(client_data.as_bytes()));
    let sig: Signature = s.sk.sign_prehash(&sha256(&to_sign)).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    body.extend_from_slice(&auth_data);
    body.extend_from_slice(&(client_data.len() as u16).to_be_bytes());
    body.extend_from_slice(client_data.as_bytes());
    body.extend_from_slice(s.pubkey64);
    body.extend_from_slice(sig.to_bytes().as_slice());
    assert!(body.len() <= WA_FIELD_LEN);
    body.resize(WA_FIELD_LEN, 0);
    let real = WitnessArgs::new_builder().lock(Some(Bytes::from(lock_field(s.mode, s.index, &body))).pack()).build();
    let mut ws: Vec<_> = tx.witnesses().into_iter().collect();
    ws[0] = real.as_bytes().pack();
    tx.as_advanced_builder().set_witnesses(ws).build()
}

/// A transaction spending `inputs` cells of 10,000 CKB-units under `lock` to one output of `to`.
fn spend(e: &mut Env, lock: &Script, inputs: usize, to: &Script) -> TransactionView {
    let mut b = TransactionBuilder::default();
    for _ in 0..inputs {
        let op = e.ctx.create_cell(CellOutput::new_builder().capacity(10_000u64.pack()).lock(lock.clone()).build(), Bytes::new());
        b = b.input(CellInput::new_builder().previous_output(op).build());
    }
    b.output(CellOutput::new_builder().capacity((10_000u64 * inputs as u64 - 100).pack()).lock(to.clone()).build())
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .build()
}

fn code_of(r: Result<u64, ckb_testtool::ckb_error::Error>) -> Option<i8> {
    let msg = r.err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

#[test]
fn a_starter_address_spends_with_its_passkey() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = spend(&mut e, &lock, 1, &to);
    let tx = signed(tx, &sign_bound(&sk, &pubkey64, &lock));
    verify(&e.ctx, &tx).expect("a starter spend signed by its passkey passes");
}

#[test]
fn one_signature_covers_every_cell_of_the_address() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = spend(&mut e, &lock, 3, &to);
    let tx = signed(tx, &sign_bound(&sk, &pubkey64, &lock));
    verify(&e.ctx, &tx).expect("three cells, one passkey signature");
}

#[test]
fn another_key_cannot_spend_it() {
    let mut e = env();
    let (_, _, hash) = key(9);
    let (sk2, pub2, _) = key(10);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = spend(&mut e, &lock, 1, &to);
    let tx = signed(tx, &sign_bound(&sk2, &pub2, &lock));
    assert!(verify(&e.ctx, &tx).is_err(), "a valid signature by another key is refused");
}

#[test]
fn a_signature_of_another_transaction_is_refused() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = spend(&mut e, &lock, 1, &to);
    let mut s = sign_bound(&sk, &pubkey64, &lock);
    s.other_message = Some([0x42; 32]);
    let tx = signed(tx, &s);
    assert!(verify(&e.ctx, &tx).is_err(), "the challenge must be this transaction's sighash");
}

#[test]
fn a_passkey_that_did_not_verify_the_user_is_refused() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = spend(&mut e, &lock, 1, &to);
    let mut s = sign_bound(&sk, &pubkey64, &lock);
    s.flags = 0x01; // User Present, not User Verified
    let tx = signed(tx, &s);
    assert!(verify(&e.ctx, &tx).is_err());
}

#[test]
fn only_the_passkey_algorithm_is_a_starter() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    for algo in [0x00u8, 17, 0xFD, 0xFF] {
        let lock = e.ctx.build_script(&e.contract_op, starter_args(algo, &hash)).unwrap();
        let tx = spend(&mut e, &lock, 1, &to);
        let tx = signed(tx, &sign_bound(&sk, &pubkey64, &lock));
        assert_eq!(code_of(verify(&e.ctx, &tx)), Some(BAD_ARGS), "algo {algo:#x}");
    }
}

#[test]
fn args_of_other_lengths_are_not_starters() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let full = starter_args(ALGO_WEBAUTHN, &hash);
    let longer = { let mut v = full.to_vec(); v.push(0); Bytes::from(v) };
    for args in [full.slice(0..21), longer, Bytes::from(vec![0x02, ALGO_WEBAUTHN].into_iter().chain(hash).collect::<Vec<u8>>())] {
        let lock = e.ctx.build_script(&e.contract_op, args.clone()).unwrap();
        let tx = spend(&mut e, &lock, 1, &to);
        let tx = signed(tx, &sign(&sk, &pubkey64));
        assert_eq!(code_of(verify(&e.ctx, &tx)), Some(BAD_ARGS), "args {:?}", args.len());
    }
}

#[test]
fn a_starter_has_no_other_mode() {
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    // Another authenticator index, then recovery, config edit and multi-spend modes.
    let mut s = sign_bound(&sk, &pubkey64, &lock);
    s.index = 1;
    let tx = signed(spend(&mut e, &lock, 1, &to), &s);
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(BAD_WITNESS), "index 1");
    for mode in [1u8, 2, 3, 4, 5, 6] {
        let mut s = sign_bound(&sk, &pubkey64, &lock);
        s.mode = mode;
        let tx = signed(spend(&mut e, &lock, 1, &to), &s);
        assert_eq!(code_of(verify(&e.ctx, &tx)), Some(BAD_WITNESS), "mode {mode}");
    }
}

#[test]
fn a_guarded_account_is_unchanged_and_still_needs_its_settings() {
    // 32-byte args with no Config Cell dep fail exactly as before the starter mode.
    let mut e = env();
    let (sk, pubkey64, _) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, Bytes::from(vec![0x01; 32])).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = signed(spend(&mut e, &lock, 1, &to), &sign(&sk, &pubkey64));
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(CONFIG_NOT_FOUND));
}

#[test]
fn turning_guardians_on_moves_the_funds_to_a_guarded_account() {
    // The activation: a starter spend whose outputs are a guarded account's Config Cell
    // (the passkey as its key, a guardian) and its value cell. Then that account spends
    // with the same passkey, through its settings.
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let starter = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let in_op = e.ctx.create_cell(CellOutput::new_builder().capacity(100_000u64.pack()).lock(starter.clone()).build(), Bytes::new());
    let first = CellInput::new_builder().previous_output(in_op).build();
    let cfg_type = type_id_for(&first, 0);
    let guarded = e.ctx.build_script(&e.contract_op, cfg_type.calc_script_hash().raw_data()).unwrap();
    let cfg = config(1, 1, 1, 100, None, &[auth_with_code(ALGO_WEBAUTHN, hash, 0, &R1_DATA_HASH)], &[auth_with_code(ALGO_WEBAUTHN, [0x33; 20], 0, &R1_DATA_HASH)]);
    let tx = TransactionBuilder::default()
        .input(first)
        .output(CellOutput::new_builder().capacity(40_000u64.pack()).lock(guarded.clone()).type_(Some(cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(cfg.clone()).pack())
        .output(CellOutput::new_builder().capacity(59_900u64.pack()).lock(guarded.clone()).build())
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .build();
    let tx = signed(tx, &sign_bound(&sk, &pubkey64, &starter));
    verify(&e.ctx, &tx).expect("the activation passes on the starter's signature");

    // The guarded account, with its settings as a dep, spends with the same passkey.
    let cfg_op = e.ctx.create_cell(CellOutput::new_builder().capacity(40_000u64.pack()).lock(guarded.clone()).type_(Some(cfg_type).pack()).build(), Bytes::from(cfg));
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let mut tx = spend(&mut e, &guarded, 1, &to);
    tx = tx.as_advanced_builder().cell_dep(CellDep::new_builder().out_point(cfg_op).build()).build();
    let tx = signed(tx, &sign_bound(&sk, &pubkey64, &guarded));
    verify(&e.ctx, &tx).expect("the guarded account spends with the same passkey");
}

#[test]
fn a_starter_signature_is_bound_to_its_address() {
    // The same passkey answer over the bare sighash (as a guarded account's would be) is refused.
    let mut e = env();
    let (sk, pubkey64, hash) = key(9);
    let lock = e.ctx.build_script(&e.contract_op, starter_args(ALGO_WEBAUTHN, &hash)).unwrap();
    let to = e.ctx.build_script(&e.as_op, Bytes::from(vec![7])).unwrap();
    let tx = signed(spend(&mut e, &lock, 1, &to), &sign(&sk, &pubkey64));
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(26), "a signature over the bare sighash is not a starter's");
}
