//! Signed recovery transitions in real CKB-VM with ckb-auth: Propose (M-of-N
//! guardians) and Cancel (1 daily authenticator). These exercise
//! verify_quorum -> ckb_auth with real signatures, the part the no-signature
//! Finalize tests can't reach. Requires crates/ckb-contract-tests/auth-deps/
//! (see tests/signed_spend.rs header).

use ckb_testtool::ckb_crypto::secp::{Generator, Privkey};
use ckb_testtool::ckb_hash::new_blake2b;
use ckb_testtool::ckb_hash::blake2b_256;
use ckb_testtool::ckb_error::Error;
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{Cycle, DepType, TransactionBuilder},
    packed::*,
    prelude::*,
    H256,
};
use ckb_testtool::context::Context;
use smart_account_ckb_tests::*;

const AUTH_BIN: &str = "auth-deps/auth";
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";
const DELAY: u64 = 100;

fn pkh(k: &Privkey) -> [u8; 20] {
    blake2b_256(&k.pubkey().unwrap().serialize())[0..20].try_into().unwrap()
}

/// Build a recovery tx (config cell consumed + recreated), sign the lock witness
/// with `signers` (each placed at its `(index, _)` slot in the recover witness),
/// and run it through CKB-VM.
fn run(in_cfg: Vec<u8>, out_cfg: Vec<u8>, mode: u8, signers: Vec<(u8, Privkey)>) -> Result<Cycle, Error> {
    let bin: Bytes = std::fs::read(CONTRACT_BIN).unwrap().into();
    let auth: Bytes = std::fs::read(AUTH_BIN).expect("auth-deps/auth").into();
    let secp: Bytes = std::fs::read(SECP_DATA).expect("auth-deps/secp256k1_data").into();

    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let auth_op = ctx.deploy_cell(auth);
    let secp_op = ctx.deploy_cell(secp);

    let cfg_type = type_id_of(b"cfg-type");
    let account_id = cfg_type.calc_script_hash();
    let lock = ctx.build_script(&contract_op, account_id.raw_data()).unwrap();

    let in_op = ctx.create_cell(
        CellOutput::new_builder()
            .capacity(50000u64.pack())
            .lock(lock.clone())
            .type_(Some(cfg_type.clone()).pack())
            .build(),
        Bytes::from(in_cfg),
    );

    let placeholder_sigs: Vec<(u8, Vec<u8>)> = signers.iter().map(|(i, _)| (*i, vec![0u8; 65])).collect();
    let placeholder = recover_witness(mode, &placeholder_sigs);
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(
            CellOutput::new_builder()
                .capacity(50000u64.pack())
                .lock(lock.clone())
                .type_(Some(cfg_type.clone()).pack())
                .build(),
        )
        .output_data(Bytes::from(out_cfg).pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(CellDep::new_builder().out_point(auth_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build())
        .build();

    // sighash: the lock field zeroed to its length but for the mode (matches generate_sighash_all).
    let tx_hash = tx.hash();
    let mut blake2b = new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let wa_zero = wa
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(hashed_lock(&placeholder))).pack())
        .build();
    blake2b.update(&(wa_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    let real_sigs: Vec<(u8, Vec<u8>)> = signers
        .iter()
        .map(|(i, k)| (*i, k.sign_recoverable(&H256::from(message)).unwrap().serialize()))
        .collect();
    let signed = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(recover_witness(mode, &real_sigs))).pack())
        .build();
    let tx = tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build();

    verify(&ctx, &tx)
}

#[test]
fn signed_propose_succeeds() {
    let guardian = Generator::random_privkey();
    let gkh = pkh(&guardian);
    let pending = blake2b256(&region(&[auth(0, [0x11; 20], 0)]));
    let in_cfg = config(1, 1, 1, DELAY, None, &[auth(0, [0x22; 20], 0)], &[auth(0, gkh, 0)]);
    let out_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &[auth(0, gkh, 0)]);
    run(in_cfg, out_cfg, 1, vec![(0, guardian)]).expect("signed propose should pass");
}

#[test]
fn signed_cancel_succeeds() {
    let owner = Generator::random_privkey();
    let okh = pkh(&owner);
    let in_cfg = config(1, 1, 1, DELAY, Some([0xAB; 32]), &[auth(0, okh, 0)], &[auth(0, [0x33; 20], 0)]);
    let out_cfg = config(1, 1, 1, DELAY, None, &[auth(0, okh, 0)], &[auth(0, [0x33; 20], 0)]);
    run(in_cfg, out_cfg, 2, vec![(0, owner)]).expect("signed cancel should pass");
}

fn code_of(r: &Result<Cycle, Error>) -> Option<i8> {
    let msg = r.as_ref().err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

// A quorum counts guardians, not signatures (verify_quorum keeps one `seen` flag per index). Two
// guardians and a threshold of 2: one guardian's signature listed twice at its own index is refused
// with QuorumNotMet (30), and placed at the other guardian's index it fails that guardian's key
// (AuthFailed, 26). The control: both guardians, each at its own index. A key listed twice in the
// settings is refused when they are read (lock_v2.rs, settings_are_read_one_way_only).
#[test]
fn a_quorum_counts_each_guardian_once() {
    let (g0, g1) = (Generator::random_privkey(), Generator::random_privkey());
    let guards = [auth(0, pkh(&g0), 0), auth(0, pkh(&g1), 0)];
    let owner = [auth(0, [0x22; 20], 0)];
    let pending = blake2b256(&region(&[auth(0, [0x11; 20], 0)]));
    let in_cfg = config(1, 1, 2, DELAY, None, &owner, &guards);
    let out_cfg = config(1, 1, 2, DELAY, Some(pending), &owner, &guards);

    let r = run(in_cfg.clone(), out_cfg.clone(), 1, vec![(0, g0.clone()), (0, g0.clone())]);
    assert_eq!(code_of(&r), Some(30), "one guardian twice at its own index: {r:?}");

    let r = run(in_cfg.clone(), out_cfg.clone(), 1, vec![(0, g0.clone()), (1, g0.clone())]);
    assert_eq!(code_of(&r), Some(26), "one guardian's signature at the other guardian's index: {r:?}");

    run(in_cfg, out_cfg, 1, vec![(0, g0), (1, g1)]).expect("two guardians, each at its own index");
}
