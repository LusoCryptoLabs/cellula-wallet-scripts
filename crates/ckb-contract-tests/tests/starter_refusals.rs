//! The starter address and the guarded account under transactions built to misuse a signature
//! or a settings cell. Each test builds such a transaction and asserts the exact refusal, next to
//! a control of the same shape that passes.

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

const CONFIG_NOT_FOUND: i8 = 21;
const CONFIG_NOT_OWNED: i8 = 34;
const CONFIG_NOT_TYPE_ID: i8 = 36;
const AUTH_FAILED: i8 = 26;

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

fn starter_args(hash: &[u8; 20]) -> Bytes {
    let mut a = vec![0x01, ALGO_WEBAUTHN];
    a.extend_from_slice(hash);
    Bytes::from(a)
}

fn r1(hash: [u8; 20]) -> Vec<u8> {
    auth_with_code(ALGO_WEBAUTHN, hash, 0, &R1_DATA_HASH)
}

fn code_of(r: Result<u64, ckb_testtool::ckb_error::Error>) -> Option<i8> {
    let msg = r.err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

// The lock of every value cell a test makes, so sign() knows when it signs for a starter.
thread_local! {
    static LOCKS: std::cell::RefCell<std::collections::HashMap<Vec<u8>, Script>> = Default::default();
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
    let secp: Bytes = std::fs::read(SECP_DATA).expect("auth-deps/secp256k1_data").into();
    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let r1_op = ctx.deploy_cell(auth_libecc);
    let secp_op = ctx.deploy_cell(secp);
    let deps = vec![
        CellDep::new_builder().out_point(contract_op.clone()).build(),
        CellDep::new_builder().out_point(as_op.clone()).build(),
        CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build(),
        CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build(),
    ];
    Env { ctx, contract_op, as_op, deps }
}

impl Env {
    fn script(&mut self, args: &[u8]) -> Script {
        self.ctx.build_script(&self.contract_op, Bytes::from(args.to_vec())).unwrap()
    }
    fn always(&mut self, args: &[u8]) -> Script {
        self.ctx.build_script(&self.as_op, Bytes::from(args.to_vec())).unwrap()
    }
    fn cell(&mut self, lock: &Script, capacity: u64) -> CellInput {
        let op = self.ctx.create_cell(CellOutput::new_builder().capacity(capacity.pack()).lock(lock.clone()).build(), Bytes::new());
        LOCKS.with(|l| l.borrow_mut().insert(op.as_slice().to_vec(), lock.clone()));
        CellInput::new_builder().previous_output(op).build()
    }
    fn typed_cell(&mut self, lock: &Script, ty: &Script, data: Vec<u8>) -> OutPoint {
        let op = self.ctx.create_cell(
            CellOutput::new_builder().capacity(40_000u64.pack()).lock(lock.clone()).type_(Some(ty.clone()).pack()).build(),
            Bytes::from(data),
        );
        LOCKS.with(|l| l.borrow_mut().insert(op.as_slice().to_vec(), lock.clone()));
        op
    }
}

fn out(lock: &Script, capacity: u64) -> CellOutput {
    CellOutput::new_builder().capacity(capacity.pack()).lock(lock.clone()).build()
}

fn typed_out(lock: &Script, ty: &Script) -> CellOutput {
    CellOutput::new_builder().capacity(40_000u64.pack()).lock(lock.clone()).type_(Some(ty.clone()).pack()).build()
}

// ---- the assertion, with every field an attacker might vary ----

struct Opts {
    flags: u8,
    typ: &'static str,
    origin: &'static str,
    rp_id_hash: [u8; 32],
    /// A second "challenge" key placed BEFORE the real one.
    first_challenge: Option<[u8; 32]>,
    /// Bytes of an extra JSON field placed before the challenge (cycle test).
    filler: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            flags: 0x05,
            typ: "webauthn.get",
            origin: "https://wallet.testnet.cellula.id",
            rp_id_hash: sha256(b"wallet.testnet.cellula.id"),
            first_challenge: None,
            filler: 0,
        }
    }
}

/// authData_len ‖ authData ‖ clientData_len ‖ clientDataJSON ‖ pubkey64 ‖ sig64, unpadded.
fn assertion(sk: &SigningKey, pubkey64: &[u8], challenge: [u8; 32], o: &Opts) -> Vec<u8> {
    let mut auth_data = o.rp_id_hash.to_vec();
    auth_data.push(o.flags);
    auth_data.extend_from_slice(&[0, 0, 0, 1]);
    let filler = if o.filler > 0 { format!("\"x\":\"{}\",", "a".repeat(o.filler)) } else { String::new() };
    let ch = match o.first_challenge {
        Some(f) => format!("\"challenge\":\"{}\",\"challenge\":\"{}\"", b64url(&f), b64url(&challenge)),
        None => format!("\"challenge\":\"{}\"", b64url(&challenge)),
    };
    let client_data = format!("{{\"type\":\"{}\",{}{},\"origin\":\"{}\",\"crossOrigin\":false}}", o.typ, filler, ch, o.origin);
    let mut to_sign = auth_data.clone();
    to_sign.extend_from_slice(&sha256(client_data.as_bytes()));
    let sig: Signature = sk.sign_prehash(&sha256(&to_sign)).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    body.extend_from_slice(&auth_data);
    body.extend_from_slice(&(client_data.len() as u16).to_be_bytes());
    body.extend_from_slice(client_data.as_bytes());
    body.extend_from_slice(pubkey64);
    body.extend_from_slice(&sig.to_bytes());
    body
}

#[derive(Clone, Copy)]
enum Frame {
    /// mode 0 ‖ auth_index ‖ len ‖ field
    Spend,
    /// mode ‖ n=1 ‖ index ‖ len ‖ field (Propose, Cancel, ConfigEdit, MultiSpend)
    SigList { mode: u8, index: u8 },
}

fn frame(f: Frame, field: &[u8]) -> Vec<u8> {
    let mut w = match f {
        Frame::Spend => vec![0, 0],
        Frame::SigList { mode, index } => vec![mode, 1, index],
    };
    w.extend_from_slice(&(field.len() as u16).to_be_bytes());
    w.extend_from_slice(field);
    w
}

/// Set WitnessArgs.lock of the given inputs; other witnesses are kept (empty if missing).
fn set_locks(tx: TransactionView, locks: &[(usize, Vec<u8>)]) -> TransactionView {
    let n = tx.inputs().len().max(tx.witnesses().len());
    let mut ws: Vec<Bytes> = (0..n).map(|i| tx.witnesses().get(i).map(|w| w.raw_data()).unwrap_or_default()).collect();
    for (i, l) in locks {
        ws[*i] = WitnessArgs::new_builder().lock(Some(Bytes::from(l.clone())).pack()).build().as_bytes();
    }
    tx.as_advanced_builder().set_witnesses(ws.into_iter().map(|b| b.pack()).collect()).build()
}

/// The lock's sighash (sighash.rs) for the group whose inputs are `group`.
fn sighash(tx: &TransactionView, group: &[usize]) -> [u8; 32] {
    let ws: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.raw_data()).collect();
    let mut h = new_blake2b();
    h.update(&tx.hash().raw_data());
    let wa = WitnessArgs::from_slice(&ws[group[0]]).unwrap();
    let field = wa.lock().to_opt().map(|l| l.raw_data().to_vec()).unwrap_or_default();
    let zeroed = wa.as_builder().lock(Some(Bytes::from(hashed_lock(&field))).pack()).build();
    h.update(&(zeroed.as_bytes().len() as u64).to_le_bytes());
    h.update(&zeroed.as_bytes());
    for &i in &group[1..] {
        h.update(&(ws[i].len() as u64).to_le_bytes());
        h.update(&ws[i]);
    }
    for w in ws.iter().skip(tx.inputs().len()) {
        h.update(&(w.len() as u64).to_le_bytes());
        h.update(w);
    }
    let mut m = [0u8; 32];
    h.finalize(&mut m);
    m
}

/// Sign `group` (first input group[0]) with a fixed-length field, as the wallet does.
fn sign(tx: TransactionView, group: &[usize], f: Frame, sk: &SigningKey, pubkey64: &[u8], o: &Opts) -> TransactionView {
    let field_len = assertion(sk, pubkey64, [0; 32], o).len().max(WA_FIELD_LEN);
    let tx = set_locks(tx, &[(group[0], frame(f, &vec![0u8; field_len]))]);
    let mut m = sighash(&tx, group);
    // Every challenge is bound to the group's lock: blake2b(sighash ‖ its script hash).
    let op = tx.inputs().get(group[0]).unwrap().previous_output();
    if let Some(lock) = LOCKS.with(|l| l.borrow().get(op.as_slice()).cloned()) {
        let mut b = m.to_vec();
        b.extend_from_slice(lock.calc_script_hash().as_slice());
        m = blake2b_256(&b);
    }
    let mut field = assertion(sk, pubkey64, m, o);
    field.resize(field_len, 0);
    set_locks(tx, &[(group[0], frame(f, &field))])
}

fn lock_of(tx: &TransactionView, i: usize) -> Vec<u8> {
    let w = tx.witnesses().get(i).unwrap().raw_data();
    WitnessArgs::from_slice(&w).unwrap().lock().to_opt().unwrap().raw_data().to_vec()
}

/// A one-input starter spend of 10,000 to `to`, unsigned.
fn starter_spend(e: &mut Env, starter: &Script, to: &Script) -> TransactionView {
    let input = e.cell(starter, 10_000);
    TransactionBuilder::default()
        .input(input)
        .output(out(to, 9_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .build()
}

// =====================================================================================
// What the lock refuses
// =====================================================================================

#[test]
fn holds_a_signature_moved_to_another_transaction() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let starter = e.script(&starter_args(&hash));
    let to = e.always(b"payee");
    let thief = e.always(b"thief");
    let tx = sign(starter_spend(&mut e, &starter, &to), &[0], Frame::Spend, &sk, &pk, &Opts::default());
    verify(&e.ctx, &tx).expect("the honest spend passes");

    // Same input, the output redirected: the witness is carried over unchanged.
    let redirected = tx.as_advanced_builder().set_outputs(vec![out(&thief, 9_900)]).build();
    assert_eq!(code_of(verify(&e.ctx, &redirected)), Some(AUTH_FAILED));

    // Same transaction, a witness appended past the inputs (it is in the sighash).
    let appended = tx.as_advanced_builder().witness(Bytes::from(vec![1u8; 8]).pack()).build();
    assert_eq!(code_of(verify(&e.ctx, &appended)), Some(AUTH_FAILED));

    // The signature replayed onto another cell of the same address, in another transaction.
    let other = starter_spend(&mut e, &starter, &to);
    let other = set_locks(other, &[(0, lock_of(&tx, 0))]);
    assert_eq!(code_of(verify(&e.ctx, &other)), Some(AUTH_FAILED));
}

#[test]
fn holds_another_key_presenting_the_victims_pubkey() {
    let mut e = env();
    let (_, victim_pk, victim_hash) = key(9);
    let (attacker_sk, _, _) = key(0x66);
    let starter = e.script(&starter_args(&victim_hash));
    let to = e.always(b"thief");
    // The attacker signs, but puts the victim's pubkey in the field so blake160 matches.
    let tx = sign(starter_spend(&mut e, &starter, &to), &[0], Frame::Spend, &attacker_sk, &victim_pk, &Opts::default());
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(AUTH_FAILED));
}

#[test]
fn holds_one_starters_assertion_copied_into_another_starters_group() {
    let mut e = env();
    let (sk_a, pk_a, hash_a) = key(9);
    let (_, _, hash_b) = key(10);
    let a = e.script(&starter_args(&hash_a));
    let b = e.script(&starter_args(&hash_b));
    let thief = e.always(b"thief");
    let in_a = e.cell(&a, 10_000);
    let in_b = e.cell(&b, 10_000);
    let tx = TransactionBuilder::default()
        .input(in_a)
        .input(in_b)
        .output(out(&thief, 19_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &sk_a, &pk_a, &Opts::default());
    let lock = lock_of(&tx, 0);
    let tx = set_locks(tx, &[(1, lock)]);
    assert_eq!(sighash(&tx, &[0]), sighash(&tx, &[1]), "both groups hash the same message");
    // The message matches, the key does not: auth_libecc's blake160(pubkey) check refuses B.
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(AUTH_FAILED));
}

#[test]
fn holds_32_byte_args_that_start_like_a_starter() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let mut args = starter_args(&hash).to_vec();
    args.resize(32, 0);
    let lock = e.script(&args);
    let to = e.always(b"thief");
    let tx = sign(starter_spend(&mut e, &lock, &to), &[0], Frame::Spend, &sk, &pk, &Opts::default());
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(CONFIG_NOT_FOUND), "32 bytes always take the guarded path");
}

#[test]
fn holds_an_activation_changed_after_signing() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let starter = e.script(&starter_args(&hash));
    let input = e.cell(&starter, 100_000);
    let cfg_type = type_id_for(&input, 0);
    let guarded = e.script(&cfg_type.calc_script_hash().raw_data());
    let thief = e.always(b"thief");
    let cfg = config(1, 1, 1, 100, None, &[r1(hash)], &[r1([0x33; 20])]);
    let tx = TransactionBuilder::default()
        .input(input)
        .output(typed_out(&guarded, &cfg_type))
        .output_data(Bytes::from(cfg).pack())
        .output(out(&guarded, 59_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
    verify(&e.ctx, &tx).expect("the honest activation passes");

    // A relayer swaps the guardian for its own key.
    let swapped = config(1, 1, 1, 100, None, &[r1(hash)], &[r1([0x66; 20])]);
    let mut data: Vec<_> = tx.outputs_data().into_iter().collect();
    data[0] = Bytes::from(swapped).pack();
    let t1 = tx.as_advanced_builder().set_outputs_data(data).build();
    assert_eq!(code_of(verify(&e.ctx, &t1)), Some(AUTH_FAILED));

    // Or re-locks the value cell to itself.
    let mut outs: Vec<_> = tx.outputs().into_iter().collect();
    outs[1] = out(&thief, 59_900);
    let t2 = tx.as_advanced_builder().set_outputs(outs).build();
    assert_eq!(code_of(verify(&e.ctx, &t2)), Some(AUTH_FAILED));
}

#[test]
fn holds_and_reports_cycles() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let starter = e.script(&starter_args(&hash));
    let to = e.always(b"payee");
    let tx = sign(starter_spend(&mut e, &starter, &to), &[0], Frame::Spend, &sk, &pk, &Opts::default());
    let honest = verify(&e.ctx, &tx).unwrap();
    // The largest assertion the u16 lengths allow, with the challenge at the far end of
    // clientDataJSON (the linear search and both SHA-256 passes at their longest).
    let big = Opts { filler: 65_000, ..Opts::default() };
    let tx = sign(starter_spend(&mut e, &starter, &to), &[0], Frame::Spend, &sk, &pk, &big);
    let worst = verify(&e.ctx, &tx).unwrap();
    println!("starter spend cycles: honest {honest}, 65 KB clientDataJSON {worst}");
    assert!(worst < 100_000_000);
}

/// A Propose signed by every key in `keys`, guardian index i for key i, each field padded as
/// the wallet pads it.
fn sign_quorum(tx: TransactionView, keys: &[(SigningKey, Vec<u8>, [u8; 20])], mode: u8) -> TransactionView {
    let o = Opts::default();
    let field_len = assertion(&keys[0].0, &keys[0].1, [0; 32], &o).len().max(WA_FIELD_LEN);
    let list = |fields: &[Vec<u8>]| {
        let mut w = vec![mode, fields.len() as u8];
        for (i, f) in fields.iter().enumerate() {
            w.push(i as u8);
            w.extend_from_slice(&(f.len() as u16).to_be_bytes());
            w.extend_from_slice(f);
        }
        w
    };
    let tx = set_locks(tx, &[(0, list(&vec![vec![0u8; field_len]; keys.len()]))]);
    let mut m = sighash(&tx, &[0]);
    let op = tx.inputs().get(0).unwrap().previous_output();
    let lock = LOCKS.with(|l| l.borrow().get(op.as_slice()).cloned()).unwrap();
    let mut b = m.to_vec();
    b.extend_from_slice(lock.calc_script_hash().as_slice());
    m = blake2b_256(&b);
    let fields: Vec<Vec<u8>> = keys
        .iter()
        .map(|(sk, pk, _)| {
            let mut f = assertion(sk, pk, m, &o);
            f.resize(field_len, 0);
            f
        })
        .collect();
    set_locks(tx, &[(0, list(&fields))])
}

/// Recovery by passkey guardians at growing quorums: a Propose signed by n of n, against the
/// node's limit of 70 M cycles a transaction. The wallet lets a user pick any number of
/// guardians and ask all of them, and the lock allows up to 255.
#[test]
fn reports_recovery_cycles_by_guardians() {
    const NODE_LIMIT: u64 = 70_000_000;
    let (_, _, owner) = key(9);
    let mut largest_that_fits = 0;
    for n in 1..=12u8 {
        let mut e = env();
        let keys: Vec<_> = (0..n).map(|i| key(100 + i)).collect();
        let guards: Vec<Vec<u8>> = keys.iter().map(|k| r1(k.2)).collect();
        let cfg_type = type_id_of(b"cfg-type");
        let account = e.script(&cfg_type.calc_script_hash().raw_data());
        let pending = blake2b256(&region(&[r1([0x11; 20])]));
        let op = e.typed_cell(&account, &cfg_type, config(1, 1, n, 100, None, &[r1(owner)], &guards));
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(op).build())
            .output(typed_out(&account, &cfg_type))
            .output_data(Bytes::from(config(1, 1, n, 100, Some(pending), &[r1(owner)], &guards)).pack())
            .cell_deps(e.deps.clone())
            .build();
        let signed = sign_quorum(tx, &keys, 1);
        let cycles = verify(&e.ctx, &signed).expect("an honest Propose passes");
        let witness = lock_of(&signed, 0).len();
        if cycles < NODE_LIMIT {
            largest_that_fits = n;
        }
        println!("recovery by {n} of {n} guardians: {cycles} cycles, lock witness {witness} bytes, fits {}", cycles < NODE_LIMIT);
    }
    println!("largest quorum under the node's limit: {largest_that_fits}");
}

// =====================================================================================
// Signatures bound to one group, one lock and one mode
// =====================================================================================

/// One passkey assertion over a guarded account's group also opens a starter group of the
/// same key in the same transaction, because both groups hash the same message whenever
/// their first witnesses have the same layout. SmartAccountSigner.signOnlyTransaction signs
/// only its own lock's group; a dapp that slips a starter input into the request copies the
/// lock field into that input's witness.
#[test]
fn holds_one_assertion_for_a_guarded_group_and_a_starter_group_of_the_same_key() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let starter = e.script(&starter_args(&hash));
    let cfg_type = type_id_of(b"cfg-type");
    let guarded = e.script(&cfg_type.calc_script_hash().raw_data());
    let cfg_op = e.typed_cell(&guarded, &cfg_type, config(1, 1, 1, 100, None, &[r1(hash)], &[r1([0x33; 20])]));
    let thief = e.always(b"thief");
    let g_in = e.cell(&guarded, 10_000);
    let s_in = e.cell(&starter, 50_000);
    let tx = TransactionBuilder::default()
        .input(g_in)
        .input(s_in)
        .output(out(&guarded, 9_900)) // the guarded account gets its change back: nothing leaves it
        .output_data(Bytes::new().pack())
        .output(out(&thief, 50_000)) // the starter's whole balance
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build())
        .build();

    // The wallet signs the guarded group only.
    let tx = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
    assert!(verify(&e.ctx, &tx).is_err(), "control: the starter input is not yet signed");

    // The dapp copies the same lock field into the starter input's witness.
    let lock = lock_of(&tx, 0);
    let tx = set_locks(tx, &[(1, lock)]);
    assert_eq!(sighash(&tx, &[0]), sighash(&tx, &[1]));
    // Fixed: the starter's challenge is bound to its own lock, so the copy is not its signature.
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(AUTH_FAILED), "one assertion must not open both groups");
}

/// The same copy between two guarded accounts that list one passkey: refused, because every
/// signature is bound to its lock's script hash.
#[test]
fn holds_the_same_copy_between_two_guarded_accounts_of_one_key() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let type_a = type_id_of(b"cfg-a");
    let type_b = type_id_of(b"cfg-b");
    let a = e.script(&type_a.calc_script_hash().raw_data());
    let b = e.script(&type_b.calc_script_hash().raw_data());
    let cfg_a = e.typed_cell(&a, &type_a, config(1, 1, 1, 100, None, &[r1(hash)], &[r1([0x33; 20])]));
    let cfg_b = e.typed_cell(&b, &type_b, config(1, 1, 1, 100, None, &[r1(hash)], &[r1([0x33; 20])]));
    let thief = e.always(b"thief");
    let in_a = e.cell(&a, 10_000);
    let in_b = e.cell(&b, 50_000);
    let tx = TransactionBuilder::default()
        .input(in_a)
        .input(in_b)
        .output(out(&a, 9_900))
        .output_data(Bytes::new().pack())
        .output(out(&thief, 50_000))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .cell_dep(CellDep::new_builder().out_point(cfg_a).build())
        .cell_dep(CellDep::new_builder().out_point(cfg_b).build())
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
    assert!(verify(&e.ctx, &tx).is_err(), "control: account B is not yet signed");
    // A's assertion copied to B: bound to A's lock, so it does not open B (fixed 2026-10-08).
    let lock = lock_of(&tx, 0);
    let copied = set_locks(tx.clone(), &[(1, lock)]);
    assert_eq!(code_of(verify(&e.ctx, &copied)), Some(AUTH_FAILED), "a copy of A's assertion does not open B");
    // Control: B signed on its own passes, so the copy failed on the binding alone.
    let both = sign(tx, &[1], Frame::Spend, &sk, &pk, &Opts::default());
    verify(&e.ctx, &both).expect("each account signed for itself spends");
}

/// A decoy guarded account: the attacker makes a settings cell that lists the victim's
/// passkey hash (public, it is in the starter address) and keeps that settings cell under
/// the attacker's own lock. The victim's passkey really spends from it, so a by-key search
/// finds a working account; the attacker then rewrites the settings without the smart-account
/// lock ever running, and takes whatever was sent there.
#[test]
fn holds_a_decoy_with_its_settings_under_another_lock() {
    let mut e = env();
    let (sk, pk, victim) = key(9);
    let (ask, apk, attacker) = key(0x66);
    let attacker_lock = e.always(b"attacker"); // stands in for the attacker's own lock
    let decoy_type = type_id_of(b"decoy-type-id");
    let decoy = e.script(&decoy_type.calc_script_hash().raw_data());
    let cfg_op = e.typed_cell(&attacker_lock, &decoy_type, config(1, 1, 1, 100, None, &[r1(victim)], &[r1(attacker)]));
    let cfg_dep = CellDep::new_builder().out_point(cfg_op.clone()).build();

    // 1. The victim's passkey spends from the decoy.
    let v_in = e.cell(&decoy, 10_000);
    let tx = TransactionBuilder::default()
        .input(v_in)
        .output(out(&decoy, 9_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .cell_dep(cfg_dep)
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
    // Fixed: settings under another lock are not this account's, so the decoy does not even work.
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(CONFIG_NOT_OWNED), "settings under another lock");

    // Control: before the swap the attacker's key cannot spend from the decoy.
    let early = e.cell(&decoy, 50_000);
    let tx = TransactionBuilder::default()
        .input(early)
        .output(out(&attacker_lock, 49_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .cell_dep(CellDep::new_builder().out_point(cfg_op.clone()).build())
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &ask, &apk, &Opts::default());
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(CONFIG_NOT_OWNED), "control: refused, now for the settings' lock already");

    // 2. The attacker swaps the authenticators: only its own lock and the type run.
    let new_cfg = config(1, 1, 1, 100, None, &[r1(attacker)], &[r1(attacker)]);
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cfg_op).build())
        .output(typed_out(&attacker_lock, &decoy_type))
        .output_data(Bytes::from(new_cfg.clone()).pack())
        .cell_deps(e.deps.clone())
        .build();
    verify(&e.ctx, &tx).expect("the settings change with no signature of the victim");
    let new_cfg_op = e.typed_cell(&attacker_lock, &decoy_type, new_cfg);

    // 3. The attacker spends what arrived at the decoy.
    let funds = e.cell(&decoy, 50_000);
    let tx = TransactionBuilder::default()
        .input(funds)
        .output(out(&attacker_lock, 49_900))
        .output_data(Bytes::new().pack())
        .cell_deps(e.deps.clone())
        .cell_dep(CellDep::new_builder().out_point(new_cfg_op).build())
        .build();
    let tx = sign(tx, &[0], Frame::Spend, &ask, &apk, &Opts::default());
    assert_eq!(code_of(verify(&e.ctx, &tx)), Some(CONFIG_NOT_OWNED), "nor after the attacker rewrites them");
}

/// Settings whose type is not TYPE_ID could be copied into a second cell listing other keys, so
/// the lock refuses them, for a spend and for a recovery alike.
/// The control is the same account with TYPE_ID: it spends.
#[test]
fn holds_settings_whose_type_is_not_type_id() {
    let mut e = env();
    let (sk, pk, hash) = key(9);
    let (gsk, gpk, guardian) = key(0x44);
    let other = e.always(b"cfg-type");
    let good = type_id_of(b"cfg-type");
    for (ty, refused) in [(other, true), (good, false)] {
        let account = e.script(&ty.calc_script_hash().raw_data());
        let cfg = config(1, 1, 1, 0, None, &[r1(hash)], &[r1(guardian)]);
        let cfg_op = e.typed_cell(&account, &ty, cfg);
        let input = e.cell(&account, 10_000);
        let tx = TransactionBuilder::default()
            .input(input)
            .output(out(&account, 9_900))
            .output_data(Bytes::new().pack())
            .cell_deps(e.deps.clone())
            .cell_dep(CellDep::new_builder().out_point(cfg_op.clone()).build())
            .build();
        let tx = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
        let spent = verify(&e.ctx, &tx);
        // A recovery: the guardian proposes new keys, the Config Cell an input.
        let pending = blake2b256(&region(&[r1(guardian)]));
        let proposed = config(1, 1, 1, 0, Some(pending), &[r1(hash)], &[r1(guardian)]);
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(cfg_op).build())
            .output(typed_out(&account, &ty))
            .output_data(Bytes::from(proposed).pack())
            .cell_deps(e.deps.clone())
            .build();
        let tx = sign(tx, &[0], Frame::SigList { mode: 1, index: 0 }, &gsk, &gpk, &Opts::default());
        let proposed = verify(&e.ctx, &tx);
        if refused {
            assert_eq!(code_of(spent), Some(CONFIG_NOT_TYPE_ID), "a spend with settings of another type");
            assert_eq!(code_of(proposed), Some(CONFIG_NOT_TYPE_ID), "a recovery with settings of another type");
        } else {
            spent.expect("control: the same account with TYPE_ID spends");
            proposed.expect("control: and its guardian proposes");
        }
    }
}

/// A signature the wallet gives for a spend, on a transaction that also edits the account's
/// settings, read again as a settings edit (mode 4) of the same length: refused, because the
/// mode byte is part of what the passkey signs (sighash.rs).
#[test]
fn holds_a_spend_signature_read_as_a_settings_edit() {
    let mut e = env();
    let (sk, pk, owner) = key(9);
    let (_, _, attacker) = key(0x66);
    let cfg_type = type_id_of(b"cfg-type");
    let account = e.script(&cfg_type.calc_script_hash().raw_data());
    let cfg_op = e.typed_cell(&account, &cfg_type, config(1, 1, 1, 50_000, None, &[r1(owner)], &[r1([0x33; 20])]));
    // The settings someone else wants: itself the only guardian. The delay is kept, because a settings edit may not shorten it, so the signature is what refuses.
    let theirs = config(1, 1, 1, 50_000, None, &[r1(owner)], &[r1(attacker)]);
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cfg_op).build())
        .output(typed_out(&account, &cfg_type))
        .output_data(Bytes::from(theirs).pack())
        .cell_deps(e.deps.clone())
        .build();
    // What a site gets back from a wallet that signs whatever it is shown, as a spend.
    let signed = sign(tx, &[0], Frame::Spend, &sk, &pk, &Opts::default());
    assert!(verify(&e.ctx, &signed).is_err(), "as a spend it does not pass");
    // The same assertion, framed as a settings edit one byte of padding shorter.
    let lock = lock_of(&signed, 0);
    let field_len = u16::from_be_bytes([lock[2], lock[3]]) as usize;
    assert_eq!(lock[4 + field_len - 1], 0, "the last byte of the field is padding");
    let moved = set_locks(signed, &[(0, frame(Frame::SigList { mode: 4, index: 0 }, &lock[4..4 + field_len - 1]))]);
    assert_eq!(lock_of(&moved, 0).len(), lock.len());
    assert_eq!(code_of(verify(&e.ctx, &moved)), Some(AUTH_FAILED), "read as a settings edit");
}

