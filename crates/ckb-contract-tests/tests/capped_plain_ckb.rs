//! A capped key moves plain CKB only.
//!
//! The per-transaction cap counts capacity. A token cell, the right to mint a token the account
//! issues, and the interest of a Nervos DAO withdrawal all move value the cap does not see, so a
//! capped key (per_tx_cap != 0) could move them inside its cap. `require_plain_ckb` (lib.rs)
//! refuses, with CappedTypedCell (38), a capped spend that has a group input with a type or
//! with data, or any output with a type. It applies to a single Spend (mode 0) and to a
//! MultiSpend (mode 5) whose effective cap (the smallest non-zero cap of the signers) is non-zero.
//! The cap check runs first: over the cap is still CapExceeded (27).
//!
//! Real P-256 signatures through auth_libecc, and the xUDT and Nervos DAO binaries as deployed on
//! mainnet (auth-deps/xudt and auth-deps/dao_bin; README.md, Libraries, says where each was read).

use ckb_testtool::builtin::ALWAYS_SUCCESS;
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{Capacity, DepType, EpochNumberWithFraction, HeaderBuilder, TransactionBuilder, TransactionView},
    packed::*,
    prelude::*,
};
use ckb_testtool::context::Context;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use smart_account_ckb_tests::*;

const ALGO_R1: u8 = 17;
const CKB: u64 = 100_000_000;
const FEE: u64 = CKB / 1000;
const TOKEN_CELL: u64 = 142 * CKB;
const CAPPED_TYPED: i32 = 38;
const CAP_EXCEEDED: i32 = 27;
const EACH: u128 = 1_000_000_000_000_000_000;
const ISSUER_OTHER: [u8; 32] = [0xEE; 32];

fn r1_key(seed: u8) -> (SigningKey, Vec<u8>, [u8; 20]) {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let pubkey64 = sk.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec();
    let hash: [u8; 20] = blake2b_256(&pubkey64)[0..20].try_into().unwrap();
    (sk, pubkey64, hash)
}

// Key index -> cap in shannons (0 = unlimited).
const CAPS: [u64; 6] = [0, 100 * CKB, 130 * CKB, 122 * CKB + FEE, 122 * CKB, 0];
const A: u8 = 0; // uncapped
const B: u8 = 1; // cap 100
const C: u8 = 2; // cap 130
const D: u8 = 3; // cap 122.001
const F: u8 = 5; // uncapped, second one for 2-of-2

struct Env {
    ctx: Context,
    lock: Script,
    attacker: Script,
    xudt_op: OutPoint,
    dao_op: OutPoint,
    as_op: OutPoint,
    deps: Vec<CellDep>,
    keys: Vec<(SigningKey, Vec<u8>)>,
    threshold: u8,
}

/// Account with the six keys above; `threshold` 1 uses mode 0, 2 uses mode 5.
fn env(threshold: u8) -> Env {
    let mut ctx = Context::default();
    let contract = ctx.deploy_cell(std::fs::read(CONTRACT_BIN).expect("lock").into());
    let as_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    let r1 = ctx.deploy_cell(std::fs::read("auth-deps/auth_libecc").unwrap().into());
    let secp = ctx.deploy_cell(std::fs::read("auth-deps/secp256k1_data_20210801").unwrap().into());
    let xudt_op = ctx.deploy_cell(std::fs::read("auth-deps/xudt").unwrap().into());
    let dao_op = ctx.deploy_cell(std::fs::read("auth-deps/dao_bin").unwrap().into());
    let cfg_type = type_id_of(b"cfg-type-capped-plain");
    let lock = ctx.build_script(&contract, cfg_type.calc_script_hash().raw_data()).unwrap();
    let attacker = ctx.build_script(&as_op, Bytes::new()).unwrap(); // smallest possible lock: 33 bytes
    let mut auths = vec![];
    let mut keys = vec![];
    for (i, cap) in CAPS.iter().enumerate() {
        let (sk, pk, h) = r1_key(20 + i as u8);
        auths.push(auth_with_code(ALGO_R1, h, *cap, &R1_DATA_HASH));
        keys.push((sk, pk));
    }
    let cfg = config(1, threshold, 1, 100, None, &auths, &[auth_with_code(ALGO_R1, [0x33; 20], 0, &R1_DATA_HASH)]);
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder().capacity((400 * CKB).pack()).lock(lock.clone()).type_(Some(cfg_type).pack()).build(),
        Bytes::from(cfg),
    );
    let code = |op: &OutPoint| CellDep::new_builder().out_point(op.clone()).dep_type(DepType::Code.into()).build();
    let deps = vec![
        code(&contract),
        code(&as_op),
        code(&r1),
        code(&secp),
        code(&xudt_op),
        code(&dao_op),
        CellDep::new_builder().out_point(cfg_op).build(),
    ];
    Env { ctx, lock, attacker, xudt_op, dao_op, as_op, deps, keys, threshold }
}

fn lock_field(e: &Env, signers: &[u8], sigs: Option<Vec<Vec<u8>>>) -> Vec<u8> {
    let blobs: Vec<Vec<u8>> = sigs.unwrap_or_else(|| signers.iter().map(|_| vec![0u8; 128]).collect());
    if e.threshold == 1 {
        assert_eq!(signers.len(), 1);
        spend_witness(signers[0], &blobs[0])
    } else {
        let list: Vec<(u8, Vec<u8>)> = signers.iter().cloned().zip(blobs).collect();
        recover_witness(5, &list)
    }
}

/// Signs the group of the account's inputs: witness 0 carries the signatures (and `it` as
/// input_type), the other inputs' witnesses are empty (all inputs are the account's).
fn sign(e: &Env, tx: TransactionView, signers: &[u8], it: Option<Bytes>) -> TransactionView {
    let n = tx.inputs().len();
    sign_group(e, tx, signers, it, n)
}

/// Same, when only the first `n` inputs are the account's (the others are of another lock).
fn sign_group(e: &Env, tx: TransactionView, signers: &[u8], it: Option<Bytes>, n: usize) -> TransactionView {
    let placeholder = lock_field(e, signers, None);
    let wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(hashed_lock(&placeholder))).pack())
        .input_type(it.clone().pack())
        .build();
    let mut h = new_blake2b();
    let mut msg = [0u8; 32];
    h.update(&tx.hash().raw_data());
    h.update(&(wa.as_bytes().len() as u64).to_le_bytes());
    h.update(&wa.as_bytes());
    for _ in 1..n {
        h.update(&0u64.to_le_bytes());
    }
    h.finalize(&mut msg);
    let msg = bind(msg, &e.lock);
    let blobs: Vec<Vec<u8>> = signers
        .iter()
        .map(|i| {
            let (sk, pk) = &e.keys[*i as usize];
            let sig: Signature = sk.sign_prehash(&msg).unwrap();
            [pk.as_slice(), sig.to_bytes().as_slice()].concat()
        })
        .collect();
    let field = lock_field(e, signers, Some(blobs));
    let w = WitnessArgs::new_builder().lock(Some(Bytes::from(field)).pack()).input_type(it.pack()).build();
    let mut ws = vec![w.as_bytes().pack()];
    for _ in 1..tx.inputs().len() {
        ws.push(Bytes::new().pack());
    }
    tx.as_advanced_builder().set_witnesses(ws).build()
}

fn run(e: &Env, tx: &TransactionView) -> Result<u64, String> {
    verify(&e.ctx, tx).map_err(|er| er.to_string())
}

fn show(label: &str, r: &Result<u64, String>) {
    match r {
        Ok(c) => println!("{label:<72} ACCEPTED ({c} cycles)"),
        Err(er) => println!("{label:<72} REFUSED: {}", er.split(" on page").next().unwrap_or("")),
    }
}

fn is_code(r: &Result<u64, String>, n: i32) -> bool {
    matches!(r, Err(s) if s.contains(&format!("error code {n} ")))
}

fn expect_ok(label: &str, r: &Result<u64, String>) {
    show(label, r);
    assert!(r.is_ok(), "{label}: expected to pass, got {r:?}");
}

fn expect_code(label: &str, r: &Result<u64, String>, n: i32) {
    show(label, r);
    assert!(is_code(r, n), "{label}: expected error code {n}, got {r:?}");
}

fn xudt(e: &mut Env, args: [u8; 32]) -> Script {
    let op = e.xudt_op.clone();
    e.ctx.build_script(&op, Bytes::from(args.to_vec())).unwrap()
}

/// The account holds `n` token cells (142 CKB, `each` units). The tx spends them all, makes ONE
/// token output of `out_amount` units to the attacker lock with `out_cap`, and returns the spare
/// capacity to the account as one plain cell. Signed by `signers`.
fn drain(threshold: u8, signers: &[u8], n: usize, out_amount: u128, out_cap: u64, issuer_is_account: bool) -> Result<u64, String> {
    let mut e = env(threshold);
    let issuer: [u8; 32] = if issuer_is_account { e.lock.calc_script_hash().unpack() } else { ISSUER_OTHER };
    let ty = xudt(&mut e, issuer);
    let mut b = TransactionBuilder::default().cell_deps(e.deps.clone());
    let mut total = 0u64;
    for _ in 0..n {
        let op = e.ctx.create_cell(
            CellOutput::new_builder().capacity(TOKEN_CELL.pack()).lock(e.lock.clone()).type_(Some(ty.clone()).pack()).build(),
            Bytes::from(EACH.to_le_bytes().to_vec()),
        );
        b = b.input(CellInput::new_builder().previous_output(op).build());
        total += TOKEN_CELL;
    }
    b = b
        .output(CellOutput::new_builder().capacity(out_cap.pack()).lock(e.attacker.clone()).type_(Some(ty.clone()).pack()).build())
        .output_data(Bytes::from(out_amount.to_le_bytes().to_vec()).pack());
    let change = total - out_cap - FEE;
    b = b.output(CellOutput::new_builder().capacity(change.pack()).lock(e.lock.clone()).build()).output_data(Bytes::new().pack());
    let tx = sign(&e, b.build(), signers, None);
    run(&e, &tx)
}

/// Plain input of 1000 CKB; one 122 CKB output carrying a token of `amt` units whose issuer is the
/// account lock itself (`issuer_is_account`) or someone else; the rest back to the account.
fn mint(threshold: u8, signers: &[u8], amt: u128, issuer_is_account: bool) -> Result<u64, String> {
    let mut e = env(threshold);
    let issuer: [u8; 32] = if issuer_is_account { e.lock.calc_script_hash().unpack() } else { ISSUER_OTHER };
    let ty = xudt(&mut e, issuer);
    let plain = e.ctx.create_cell(CellOutput::new_builder().capacity((1000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .cell_deps(e.deps.clone())
        .input(CellInput::new_builder().previous_output(plain).build())
        .output(CellOutput::new_builder().capacity((122 * CKB).pack()).lock(e.attacker.clone()).type_(Some(ty).pack()).build())
        .output_data(Bytes::from(amt.to_le_bytes().to_vec()).pack())
        .output(CellOutput::new_builder().capacity((1000 * CKB - 122 * CKB - FEE).pack()).lock(e.lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(Bytes::new().pack())
        .build();
    let tx = sign(&e, tx, signers, None);
    run(&e, &tx)
}

fn dao_field(ar: u64) -> Byte32 {
    let mut b = [0u8; 32];
    b[8..16].copy_from_slice(&ar.to_le_bytes());
    b.pack()
}

const AR1: u64 = 10_000_000_000_000_000;
const AR2: u64 = 15_000_000_000_000_000; // x1.5, synthetic

/// Phase 2 of a Nervos DAO withdrawal of a `principal` withdrawing cell held by the account.
/// Deposit header: epoch 10, AR 1e16. Withdraw header: epoch 15, AR `AR2`. since = absolute
/// epoch 190. Outputs: `to_other` to the attacker lock and `back` plain to the account. The DAO
/// script allows outputs up to principal plus interest; paying back only the principal leaves
/// the interest to the fee.
fn phase2(threshold: u8, signers: &[u8], principal: u64, to_other: u64, back: u64) -> Result<u64, String> {
    let mut e = env(threshold);
    let h1 = HeaderBuilder::default().number(1000u64.pack()).epoch(EpochNumberWithFraction::new(10, 0, 1000).pack()).dao(dao_field(AR1)).build();
    let h2 = HeaderBuilder::default().number(5000u64.pack()).epoch(EpochNumberWithFraction::new(15, 0, 1000).pack()).dao(dao_field(AR2)).build();
    let (hd, hw) = (h1.hash(), h2.hash());
    e.ctx.insert_header(h1);
    e.ctx.insert_header(h2);
    let dao_op = e.dao_op.clone();
    let dao = e.ctx.build_script(&dao_op, Bytes::new()).unwrap();
    let w = e.ctx.create_cell(
        CellOutput::new_builder().capacity(principal.pack()).lock(e.lock.clone()).type_(Some(dao.clone()).pack()).build(),
        Bytes::from(1000u64.to_le_bytes().to_vec()),
    );
    e.ctx.link_cell_with_block(w.clone(), hw.clone(), 0);
    let since: u64 = 0x2000_0000_0000_0000 | (190u64 | (1000u64 << 40));
    let mut b = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(w).since(since.pack()).build())
        .cell_deps(e.deps.clone())
        .header_dep(hd)
        .header_dep(hw)
        .witness(Bytes::new().pack());
    if to_other > 0 {
        b = b.output(CellOutput::new_builder().capacity(to_other.pack()).lock(e.attacker.clone()).build()).output_data(Bytes::new().pack());
    }
    if back > 0 {
        b = b.output(CellOutput::new_builder().capacity(back.pack()).lock(e.lock.clone()).build()).output_data(Bytes::new().pack());
    }
    let tx = sign(&e, b.build(), signers, Some(Bytes::from(0u64.to_le_bytes().to_vec())));
    run(&e, &tx)
}

/// One plain input of 1000 CKB with `data` (type none), `out` CKB to the attacker lock, the rest
/// back as plain change.
fn plain_move(threshold: u8, signers: &[u8], data: &[u8], out: u64) -> Result<u64, String> {
    let mut e = env(threshold);
    let plain = e.ctx.create_cell(CellOutput::new_builder().capacity((1000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::from(data.to_vec()));
    let tx = TransactionBuilder::default()
        .cell_deps(e.deps.clone())
        .input(CellInput::new_builder().previous_output(plain).build())
        .output(CellOutput::new_builder().capacity(out.pack()).lock(e.attacker.clone()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((1000 * CKB - out - FEE).pack()).lock(e.lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(Bytes::new().pack())
        .build();
    let tx = sign(&e, tx, signers, None);
    run(&e, &tx)
}

// ---------------------------------------------------------------------------------------------
// Preconditions: the fixtures are what the attacks need
// ---------------------------------------------------------------------------------------------

/// The smallest xUDT cell under a 33-byte lock is 122 CKB: the output of the attack below.
#[test]
fn floor_of_a_token_cell_is_122_ckb() {
    let mut e = env(1);
    let ty = xudt(&mut e, ISSUER_OTHER);
    let out = CellOutput::new_builder().capacity(0u64.pack()).lock(e.attacker.clone()).type_(Some(ty).pack()).build();
    let f = out.occupied_capacity(Capacity::bytes(16).unwrap()).unwrap().as_u64();
    assert_eq!(f, 122 * CKB);
}

// ---------------------------------------------------------------------------------------------
// Plain CKB: the capped key keeps working (controls) and the cap check still runs
// ---------------------------------------------------------------------------------------------

#[test]
fn capped_key_moves_plain_ckb_within_cap() {
    expect_ok("C (cap 130) moves 129 plain CKB", &plain_move(1, &[C], &[], 129 * CKB));
    expect_ok("B (cap 100) moves 99 plain CKB", &plain_move(1, &[B], &[], 99 * CKB));
}

#[test]
fn capped_key_over_cap_is_cap_exceeded() {
    expect_code("C (cap 130) moves 131 plain CKB", &plain_move(1, &[C], &[], 131 * CKB), CAP_EXCEEDED);
    expect_code("B (cap 100) moves 101 plain CKB", &plain_move(1, &[B], &[], 101 * CKB), CAP_EXCEEDED);
    // control: the uncapped key moves the same 900 CKB
    expect_ok("A (uncapped) moves 900 plain CKB", &plain_move(1, &[A], &[], 900 * CKB));
}

/// A group input with data and no type is not plain: the data could be a token-like record read by
/// another script. Control: the same input is fine for the uncapped key.
#[test]
fn capped_key_input_with_data_is_refused() {
    expect_code("C (cap 130) spends an account input with 1 byte of data", &plain_move(1, &[C], &[1], 100 * CKB), CAPPED_TYPED);
    expect_ok("A (uncapped) spends the same input", &plain_move(1, &[A], &[1], 100 * CKB));
    expect_ok("C (cap 130) spends the same input with empty data (control)", &plain_move(1, &[C], &[], 100 * CKB));
    // the cap check runs first
    expect_code("B (cap 100) input with data, 101 CKB out", &plain_move(1, &[B], &[1], 101 * CKB), CAP_EXCEEDED);
}

// ---------------------------------------------------------------------------------------------
// Attack 1: moving token cells to an outside lock inside one 122 CKB output
// ---------------------------------------------------------------------------------------------

#[test]
fn token_cell_move_by_capped_key_is_refused() {
    // C (cap 130): the 122 CKB output is inside the cap, so only the new rule stops it.
    let r = drain(1, &[C], 1, EACH, 122 * CKB, false);
    expect_code("C (cap 130) moves a token cell via a 122 CKB output", &r, CAPPED_TYPED);
    let r = drain(1, &[D], 1, EACH, 122 * CKB, false);
    expect_code("D (cap 122.001) same", &r, CAPPED_TYPED);
    // controls
    let r = drain(1, &[A], 1, EACH, 122 * CKB, false);
    expect_ok("A (uncapped) moves the same token cell (xUDT runs and accepts)", &r);
    let r = drain(1, &[B], 1, EACH, 122 * CKB, false);
    expect_code("B (cap 100): the cap check runs first", &r, CAP_EXCEEDED);
}

/// The token script really ran for the uncapped control: one unit more out than in is refused by
/// xUDT itself (error -52), not by the lock.
#[test]
fn uncapped_control_is_checked_by_xudt() {
    let r = drain(1, &[A], 1, EACH + 1, 122 * CKB, false);
    show("A (uncapped), amount + 1", &r);
    match &r {
        Err(s) => {
            assert!(s.contains("Inputs[0].Type"), "refused by the type script of the input: {s}");
            assert!(s.contains("error code -52 "), "xUDT amount error -52: {s}");
        }
        Ok(c) => panic!("amount + 1 must fail in xUDT, passed with {c} cycles"),
    }
}

#[test]
fn consolidating_ten_token_cells_by_capped_key_is_refused() {
    let r = drain(1, &[C], 10, EACH * 10, 122 * CKB, false);
    expect_code("C (cap 130) consolidates 10 token cells into one 122 CKB output", &r, CAPPED_TYPED);
    let r = drain(1, &[A], 10, EACH * 10, 122 * CKB, false);
    expect_ok("A (uncapped) same", &r);
    let r = drain(1, &[B], 10, EACH * 10, 122 * CKB, false);
    expect_code("B (cap 100): the cap check runs first", &r, CAP_EXCEEDED);
}

// ---------------------------------------------------------------------------------------------
// Attack 2: minting a token whose issuer is the account lock hash, from a plain input
// ---------------------------------------------------------------------------------------------

#[test]
fn mint_of_account_issued_token_by_capped_key_is_refused() {
    let r = mint(1, &[C], u128::MAX, true);
    expect_code("C (cap 130) mints u128::MAX of the account's own xUDT", &r, CAPPED_TYPED);
    // controls
    let r = mint(1, &[A], u128::MAX, true);
    expect_ok("A (uncapped) mints the same (the mint right is the owner's)", &r);
    let r = mint(1, &[B], u128::MAX, true);
    expect_code("B (cap 100): the cap check runs first", &r, CAP_EXCEEDED);
    // a token issued by someone else cannot be minted by anyone: xUDT refuses first for A
    let r = mint(1, &[A], u128::MAX, false);
    show("A (uncapped) mints a token of another issuer", &r);
    assert!(matches!(&r, Err(s) if s.contains("Outputs[0].Type")), "{r:?}");
    // the new rule is on the type, not the issuer: for C the lock refuses before xUDT runs
    let r = mint(1, &[C], u128::MAX, false);
    expect_code("C (cap 130) mints a token of another issuer: the lock refuses first", &r, CAPPED_TYPED);
}

// ---------------------------------------------------------------------------------------------
// Attack 3: finishing a Nervos DAO phase 2 withdrawal, returning only the principal
// ---------------------------------------------------------------------------------------------

#[test]
fn dao_phase2_by_capped_key_is_refused() {
    let w = 1000 * CKB;
    // The cap check sees no outflow at all (principal returns to the account); interest is the fee.
    let r = phase2(1, &[B], w, 0, w);
    expect_code("B (cap 100), principal back only, interest left to the fee", &r, CAPPED_TYPED);
    let r = phase2(1, &[C], w, 0, w);
    expect_code("C (cap 130), same", &r, CAPPED_TYPED);
    let r = phase2(1, &[B], w, 0, w - FEE);
    expect_code("B (cap 100), principal less a fee back", &r, CAPPED_TYPED);
    // controls
    let r = phase2(1, &[A], w, 0, w);
    expect_ok("A (uncapped), principal back only", &r);
    let r = phase2(1, &[A], w, 0, w - FEE);
    expect_ok("A (uncapped), principal less a fee back", &r);
    let r = phase2(1, &[B], w, 101 * CKB, w);
    expect_code("B (cap 100), 101 CKB to an outside lock: the cap check runs first", &r, CAP_EXCEEDED);
    // the DAO script itself polices the outputs: above the maximum withdraw it refuses (not 27, not 38)
    let r = phase2(1, &[A], w, 0, w * 2);
    show("A (uncapped), outputs above the maximum withdraw", &r);
    assert!(r.is_err() && !is_code(&r, CAP_EXCEEDED) && !is_code(&r, CAPPED_TYPED), "{r:?}");
}

// ---------------------------------------------------------------------------------------------
// Typed output with a plain account input, and a foreign typed input
// ---------------------------------------------------------------------------------------------

/// ANY output with a type is refused for a capped key, even one that is not the account's and
/// whose type is an always-success script.
#[test]
fn any_typed_output_is_refused_for_a_capped_key() {
    let build = |e: &mut Env, signer: u8, out: u64| {
        let ty = e.ctx.build_script(&e.as_op.clone(), Bytes::from_static(b"some type")).unwrap();
        let plain = e.ctx.create_cell(CellOutput::new_builder().capacity((1000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::new());
        let tx = TransactionBuilder::default()
            .cell_deps(e.deps.clone())
            .input(CellInput::new_builder().previous_output(plain).build())
            .output(CellOutput::new_builder().capacity(out.pack()).lock(e.attacker.clone()).type_(Some(ty).pack()).build())
            .output_data(Bytes::new().pack())
            .output(CellOutput::new_builder().capacity((1000 * CKB - out - FEE).pack()).lock(e.lock.clone()).build())
            .output_data(Bytes::new().pack())
            .witness(Bytes::new().pack())
            .build();
        sign(e, tx, &[signer], None)
    };
    let mut e = env(1);
    let tx = build(&mut e, C, 100 * CKB);
    expect_code("C (cap 130), 100 CKB to an outside lock under an always-success type", &run(&e, &tx), CAPPED_TYPED);
    let mut e = env(1);
    let tx = build(&mut e, A, 100 * CKB);
    expect_ok("A (uncapped), same", &run(&e, &tx));
    let mut e = env(1);
    let tx = build(&mut e, B, 101 * CKB);
    expect_code("B (cap 100), 101 CKB: the cap check runs first", &run(&e, &tx), CAP_EXCEEDED);
}

/// Only the account's own inputs (the script group) are looked at. A typed input of another
/// lock, moved in the same tx, with plain outputs only, does not trip the rule.
#[test]
fn foreign_typed_input_is_not_held_against_the_capped_key() {
    let mut e = env(1);
    let ty = e.ctx.build_script(&e.as_op.clone(), Bytes::from_static(b"some type")).unwrap();
    let plain = e.ctx.create_cell(CellOutput::new_builder().capacity((1000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::new());
    let foreign = e.ctx.create_cell(
        CellOutput::new_builder().capacity((200 * CKB).pack()).lock(e.attacker.clone()).type_(Some(ty).pack()).build(),
        Bytes::from_static(b"x"),
    );
    let tx = TransactionBuilder::default()
        .cell_deps(e.deps.clone())
        .input(CellInput::new_builder().previous_output(plain).build())
        .input(CellInput::new_builder().previous_output(foreign).build())
        .output(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(e.attacker.clone()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((1100 * CKB - FEE).pack()).lock(e.lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(Bytes::new().pack())
        .witness(Bytes::new().pack())
        .build();
    let tx = sign_group(&e, tx, &[C], None, 1);
    expect_ok("C (cap 130), plain account input plus a foreign typed input", &run(&e, &tx));
}

// ---------------------------------------------------------------------------------------------
// MultiSpend (mode 5, threshold 2): the effective cap is the smallest non-zero cap of the signers
// ---------------------------------------------------------------------------------------------

#[test]
fn multispend_capped_pair_cannot_move_tokens() {
    // A uncapped + C capped: effective cap 130, so the pair is held to plain CKB.
    let r = drain(2, &[A, C], 1, EACH, 122 * CKB, false);
    expect_code("A+C (eff cap 130) moves a token cell via a 122 CKB output", &r, CAPPED_TYPED);
    let r = drain(2, &[A, C], 10, EACH * 10, 122 * CKB, false);
    expect_code("A+C consolidates 10 token cells", &r, CAPPED_TYPED);
    let r = mint(2, &[A, C], u128::MAX, true);
    expect_code("A+C mints u128::MAX of the account's own xUDT", &r, CAPPED_TYPED);
    let r = phase2(2, &[A, C], 1000 * CKB, 0, 1000 * CKB);
    expect_code("A+C finishes a DAO phase 2, principal back only", &r, CAPPED_TYPED);
    // the cap check first: B (100) + C (130) has effective cap 100
    let r = drain(2, &[B, C], 1, EACH, 122 * CKB, false);
    expect_code("B+C (eff cap 100): the cap check runs first", &r, CAP_EXCEEDED);
}

#[test]
fn multispend_uncapped_pair_still_moves_tokens() {
    // A + F, both uncapped: effective cap 0, not held to plain CKB.
    let r = drain(2, &[A, F], 1, EACH, 122 * CKB, false);
    expect_ok("A+F (uncapped pair) moves a token cell", &r);
    let r = drain(2, &[A, F], 10, EACH * 10, 122 * CKB, false);
    expect_ok("A+F consolidates 10 token cells", &r);
    let r = mint(2, &[A, F], u128::MAX, true);
    expect_ok("A+F mints u128::MAX of the account's own xUDT", &r);
    let r = phase2(2, &[A, F], 1000 * CKB, 0, 1000 * CKB);
    expect_ok("A+F finishes a DAO phase 2", &r);
    // the xUDT script runs for the pair too
    let r = drain(2, &[A, F], 1, EACH + 1, 122 * CKB, false);
    show("A+F, amount + 1", &r);
    assert!(matches!(&r, Err(s) if s.contains("Inputs[0].Type") && s.contains("error code -52 ")), "{r:?}");
}

#[test]
fn multispend_capped_pair_plain_ckb() {
    let r = plain_move(2, &[A, C], &[], 129 * CKB);
    expect_ok("A+C (eff cap 130) moves 129 plain CKB", &r);
    let r = plain_move(2, &[A, C], &[], 131 * CKB);
    expect_code("A+C (eff cap 130) moves 131 plain CKB", &r, CAP_EXCEEDED);
    let r = plain_move(2, &[A, C], &[1], 100 * CKB);
    expect_code("A+C spends an account input with data", &r, CAPPED_TYPED);
    let r = plain_move(2, &[A, F], &[1], 100 * CKB);
    expect_ok("A+F (uncapped pair) spends the same input", &r);
}

// ---------------------------------------------------------------------------------------------
// v8: the cap counts the whole fee
// ---------------------------------------------------------------------------------------------

/// A 1000 CKB cell of the account and a "delegated" cell of `delegated` CKB under another lock
/// (always-success stands for any lock that opens when the account's cell is among the inputs: an
/// Omnilock cell in owner-lock mode, a proxy lock). The tx pays `out` CKB to the attacker, returns
/// the account's change, and leaves the delegated cell's CKB to the miner. Signed by `signers`.
fn burn_delegated(signers: &[u8], delegated: u64, out: u64) -> Result<u64, String> {
    let mut e = env(1);
    let plain = e.ctx.create_cell(CellOutput::new_builder().capacity((1000 * CKB).pack()).lock(e.lock.clone()).build(), Bytes::new());
    let del = e.ctx.create_cell(CellOutput::new_builder().capacity(delegated.pack()).lock(e.attacker.clone()).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .cell_deps(e.deps.clone())
        .input(CellInput::new_builder().previous_output(plain).build())
        .input(CellInput::new_builder().previous_output(del).build())
        .output(CellOutput::new_builder().capacity(out.pack()).lock(e.attacker.clone()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((1000 * CKB - out - FEE).pack()).lock(e.lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(Bytes::new().pack())
        .build();
    let tx = sign_group(&e, tx, signers, None, 1); // only the first input is the account's
    run(&e, &tx)
}

#[test]
fn v8_a_capped_key_cannot_burn_a_delegated_cell_as_fee() {
    // Key B (cap 100) pays 99 and leaves 9,901 CKB of the delegated cell as fee.
    let r = burn_delegated(&[B], 9_901 * CKB, 99 * CKB);
    expect_code("key B pays 99 CKB and burns 9,901 CKB of a delegated cell", &r, CAP_EXCEEDED);
    // The boundary: the whole fee equal to the cap passes, one shannon more does not.
    let r = burn_delegated(&[B], 100 * CKB - FEE, 10 * CKB);
    expect_ok("fee exactly the cap (100 CKB)", &r);
    let r = burn_delegated(&[B], 100 * CKB, 10 * CKB);
    expect_code("fee one fee-step over the cap", &r, CAP_EXCEEDED);
    // Controls: the same burn by the uncapped key is the owner's own business, and a capped key's
    // plain payment with no delegated cell passes.
    let r = burn_delegated(&[A], 9_901 * CKB, 99 * CKB);
    expect_ok("control: the uncapped key burns the same cell", &r);
    let r = plain_move(1, &[B], &[], 99 * CKB);
    expect_ok("control: key B pays 99 CKB, no delegated cell", &r);
}
