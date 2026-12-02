//! A recovery transaction may move the Config Cell and nothing else of the account. The
//! lock runs once per script group, so if a guarded account's value cells ride along in a
//! Propose (signed by guardians) or a Finalize (signed by nobody), they are spent under the
//! recovery rules, which only look at the Config Cell. These tests try exactly that.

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
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";
const ALGO_WEBAUTHN: u8 = 0xFE;
const WA_FIELD_LEN: usize = 512;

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

/// A WebAuthn field (padded to 512) signing `message` with `sk`.
fn webauthn_field(sk: &SigningKey, pubkey64: &[u8], message: &[u8; 32]) -> Vec<u8> {
    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x05;
    let client_data = format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://x\"}}", b64url(message));
    let mut to_sign = auth_data.to_vec();
    to_sign.extend_from_slice(&sha256(client_data.as_bytes()));
    let sig: Signature = sk.sign_prehash(&sha256(&to_sign)).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    body.extend_from_slice(&auth_data);
    body.extend_from_slice(&(client_data.len() as u16).to_be_bytes());
    body.extend_from_slice(client_data.as_bytes());
    body.extend_from_slice(pubkey64);
    body.extend_from_slice(sig.to_bytes().as_slice());
    body.resize(WA_FIELD_LEN, 0);
    body
}

/// mode ‖ n(1) ‖ [index ‖ len(2) ‖ field].
fn siglist(mode: u8, sigs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut w = vec![mode, sigs.len() as u8];
    for (i, f) in sigs {
        w.push(*i);
        w.extend_from_slice(&(f.len() as u16).to_be_bytes());
        w.extend_from_slice(f);
    }
    w
}

/// The group's sighash with the first witness's lock zeroed to `lock_len` (the group being every input).
fn sighash(tx: &TransactionView, lock_len: usize) -> [u8; 32] {
    let mut h = new_blake2b();
    let mut message = [0u8; 32];
    h.update(&tx.hash().raw_data());
    let mut field = vec![0u8; lock_len];
    field[0] = first_mode(tx);
    let zero = WitnessArgs::new_builder().lock(Some(Bytes::from(field)).pack()).build();
    h.update(&(zero.as_bytes().len() as u64).to_le_bytes());
    h.update(&zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        h.update(&(w.raw_data().len() as u64).to_le_bytes());
        h.update(&w.raw_data());
    }
    h.finalize(&mut message);
    message
}

struct Account {
    ctx: Context,
    lock: Script,
    cfg_type: Script,
    cfg_op: OutPoint,
    cfg: Vec<u8>,
    value_op: OutPoint,
    thief: Script,
    deps: Vec<CellDep>,
    guardian: (SigningKey, Vec<u8>),
    new_auths: Vec<u8>,
}

/// A guarded account: owner key 9, guardian key 11 (1 of 1), delay 10; a 50,000 value cell.
/// `pending`: the Config Cell already carries a proposal to rotate to key 12.
fn account(pending: bool) -> Account {
    let bin: Bytes = std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into();
    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let r1_op = ctx.deploy_cell(std::fs::read(R1_AUTH_BIN).unwrap().into());
    let secp_op = ctx.deploy_cell(std::fs::read(SECP_DATA).unwrap().into());
    let (_, _, owner) = key(9);
    let (gsk, gpub, guard) = key(11);
    let (_, _, newk) = key(12);
    let new_auths = region(&[auth_with_code(ALGO_WEBAUTHN, newk, 0, &R1_DATA_HASH)]);
    let root = blake2b256(&new_auths);
    let cfg_type = type_id_of(b"cfg-type");
    let lock = ctx.build_script(&contract_op, cfg_type.calc_script_hash().raw_data()).unwrap();
    let cfg = config(
        1, 1, 1, 10, if pending { Some(root) } else { None },
        &[auth_with_code(ALGO_WEBAUTHN, owner, 0, &R1_DATA_HASH)],
        &[auth_with_code(ALGO_WEBAUTHN, guard, 0, &R1_DATA_HASH)],
    );
    let cfg_op = ctx.create_cell(CellOutput::new_builder().capacity(40_000u64.pack()).lock(lock.clone()).type_(Some(cfg_type.clone()).pack()).build(), Bytes::from(cfg.clone()));
    let value_op = ctx.create_cell(CellOutput::new_builder().capacity(50_000u64.pack()).lock(lock.clone()).build(), Bytes::new());
    let thief = ctx.build_script(&as_op, Bytes::from(b"thief".to_vec())).unwrap();
    let deps = vec![
        CellDep::new_builder().out_point(contract_op).build(),
        CellDep::new_builder().out_point(as_op).build(),
        CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build(),
        CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build(),
    ];
    Account { ctx, lock, cfg_type, cfg_op, cfg, value_op, thief, deps, guardian: (gsk, gpub), new_auths }
}

fn with_pending(cfg: &[u8], root: Option<[u8; 32]>) -> Vec<u8> {
    let mut out = cfg.to_vec();
    match root {
        Some(r) => {
            out[11] = 1;
            out[12..44].copy_from_slice(&r);
        }
        None => {
            out[11] = 0;
            out[12..44].copy_from_slice(&[0u8; 32]);
        }
    }
    out
}

fn propose(a: &mut Account, take_value: bool) -> TransactionView {
    let root = blake2b256(&a.new_auths);
    let mut b = TransactionBuilder::default().input(CellInput::new_builder().previous_output(a.cfg_op.clone()).build());
    if take_value {
        b = b.input(CellInput::new_builder().previous_output(a.value_op.clone()).build());
    }
    b = b
        .output(CellOutput::new_builder().capacity(40_000u64.pack()).lock(a.lock.clone()).type_(Some(a.cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(with_pending(&a.cfg, Some(root))).pack());
    if take_value {
        b = b.output(CellOutput::new_builder().capacity(49_900u64.pack()).lock(a.thief.clone()).build()).output_data(Bytes::new().pack());
    }
    let placeholder = siglist(1, &[(0, vec![0u8; WA_FIELD_LEN])]);
    let w0 = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();
    let mut ws = vec![w0.as_bytes().pack()];
    if take_value {
        ws.push(Bytes::new().pack());
    }
    let tx = b.cell_deps(a.deps.clone()).set_witnesses(ws.clone()).build();
    let msg = bind(sighash(&tx, placeholder.len()), &a.lock);
    let field = webauthn_field(&a.guardian.0, &a.guardian.1, &msg);
    ws[0] = WitnessArgs::new_builder().lock(Some(Bytes::from(siglist(1, &[(0, field)]))).pack()).build().as_bytes().pack();
    tx.as_advanced_builder().set_witnesses(ws).build()
}

fn finalize(a: &mut Account, take_value: bool) -> TransactionView {
    let root = blake2b256(&a.new_auths);
    let mut out = with_pending(&a.cfg, None);
    // swap the authenticators region for the committed one
    let n_auth = a.cfg[44] as usize;
    let guards = a.cfg[45 + n_auth * 61..].to_vec();
    out.truncate(44);
    out.extend_from_slice(&a.new_auths);
    out.extend_from_slice(&guards);
    let _ = root;
    let since = (0x80u64 << 56) | 10;
    let mut b = TransactionBuilder::default().input(CellInput::new_builder().previous_output(a.cfg_op.clone()).since(since.pack()).build());
    if take_value {
        b = b.input(CellInput::new_builder().previous_output(a.value_op.clone()).build());
    }
    b = b
        .output(CellOutput::new_builder().capacity(39_900u64.pack()).lock(a.lock.clone()).type_(Some(a.cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(out).pack());
    if take_value {
        b = b.output(CellOutput::new_builder().capacity(49_900u64.pack()).lock(a.thief.clone()).build()).output_data(Bytes::new().pack());
    }
    let mut w = vec![3u8];
    w.extend_from_slice(&a.new_auths);
    let mut ws = vec![WitnessArgs::new_builder().lock(Some(Bytes::from(w)).pack()).build().as_bytes().pack()];
    if take_value {
        ws.push(Bytes::new().pack());
    }
    b.cell_deps(a.deps.clone()).set_witnesses(ws).build()
}

#[test]
fn a_proposal_alone_passes() {
    let mut a = account(false);
    let tx = propose(&mut a, false);
    verify(&a.ctx, &tx).expect("a guardian proposes a new key");
}

#[test]
fn a_proposal_cannot_carry_the_accounts_money_away() {
    let mut a = account(false);
    let tx = propose(&mut a, true);
    assert!(verify(&a.ctx, &tx).is_err(), "guardians took a value cell in a Propose, with no delay and no veto");
}

#[test]
fn a_finalize_alone_passes() {
    let mut a = account(true);
    let tx = finalize(&mut a, false);
    verify(&a.ctx, &tx).expect("anyone finalizes a matured proposal");
}

#[test]
fn a_finalize_cannot_carry_the_accounts_money_away() {
    let mut a = account(true);
    let tx = finalize(&mut a, true);
    assert!(verify(&a.ctx, &tx).is_err(), "a stranger took a value cell in a Finalize, signed by nobody");
}
