//! Recovery state-machine tests. Finalize takes no signatures (it is gated by the
//! relative-block timelock + the pending_root commitment), so the whole Finalize
//! path is exercised here WITHOUT ckb-auth. The signed Propose/Cancel (a real
//! guardian signature with ckb-auth deployed) is covered in signed_recovery.rs, and
//! the MultiSpend + ConfigEdit signed paths in lock_v2.rs.

use ckb_testtool::ckb_types::core::{ScriptHashType, TransactionBuilder, TransactionView};
use ckb_testtool::ckb_types::{bytes::Bytes, packed::*, prelude::*};
use smart_account_ckb_tests::*;

const DELAY: u64 = 100;

fn other_lock() -> Script {
    Script::new_builder()
        .code_hash([0x9au8; 32].pack())
        .hash_type(ScriptHashType::Data.into())
        .args(Bytes::from(b"attacker".to_vec()).pack())
        .build()
}

#[allow(clippy::too_many_arguments)]
fn recovery_tx(
    s: &mut Setup,
    in_cfg: Vec<u8>,
    since: u64,
    witness_lock: Vec<u8>,
    out_cfg: Vec<u8>,
    out_lock: Option<Script>,
) -> TransactionView {
    let out_lock = out_lock.unwrap_or_else(|| s.lock.clone());
    let in_op = s.ctx.create_cell(
        CellOutput::new_builder()
            .capacity(50000u64.pack())
            .lock(s.lock.clone())
            .type_(Some(s.cfg_type.clone()).pack())
            .build(),
        Bytes::from(in_cfg),
    );
    let input = CellInput::new_builder()
        .previous_output(in_op)
        .since(since.pack())
        .build();
    let wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(witness_lock)).pack())
        .build();
    TransactionBuilder::default()
        .input(input)
        .output(
            CellOutput::new_builder()
                .capacity(50000u64.pack())
                .lock(out_lock)
                .type_(Some(s.cfg_type.clone()).pack())
                .build(),
        )
        .output_data(Bytes::from(out_cfg).pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(s.contract_dep.clone())
        .cell_dep(s.as_dep.clone())
        .build()
}

#[test]
fn finalize_applies_new_authenticators() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let pending = blake2b256(&new_region);

    let in_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);

    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY),
        finalize_witness(&new_region),
        out_cfg,
        None,
    );
    verify(&s.ctx, &tx).expect("finalize should pass");
}

#[test]
fn finalize_rejects_without_pending() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);

    let in_cfg = config(1, 1, 1, DELAY, None, &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);

    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY),
        finalize_witness(&new_region),
        out_cfg,
        None,
    );
    assert!(verify(&s.ctx, &tx).is_err(), "no pending => reject");
}

#[test]
fn finalize_rejects_timelock_not_met() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let pending = blake2b256(&new_region);

    let in_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);

    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY - 1), // one block short
        finalize_witness(&new_region),
        out_cfg,
        None,
    );
    assert!(verify(&s.ctx, &tx).is_err(), "timelock => reject");
}

#[test]
fn finalize_rejects_wrong_pending_hash() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);

    let in_cfg = config(1, 1, 1, DELAY, Some([0xAB; 32]), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);

    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY),
        finalize_witness(&new_region),
        out_cfg,
        None,
    );
    assert!(verify(&s.ctx, &tx).is_err(), "pending mismatch => reject");
}

#[test]
fn finalize_rejects_relocking_the_config() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let pending = blake2b256(&new_region);

    let in_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);

    // Output Config Cell under a DIFFERENT lock: must be rejected (lock continuity).
    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY),
        finalize_witness(&new_region),
        out_cfg,
        Some(other_lock()),
    );
    assert!(verify(&s.ctx, &tx).is_err(), "re-lock => reject");
}

#[test]
fn finalize_rejects_guardian_tampering() {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let tampered_guards = vec![auth(0, [0xEE; 20], 0)]; // finalizer tries to swap guardians
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let pending = blake2b256(&new_region);

    let in_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &tampered_guards);

    let tx = recovery_tx(
        &mut s,
        in_cfg,
        rel_block_since(DELAY),
        finalize_witness(&new_region),
        out_cfg,
        None,
    );
    assert!(verify(&s.ctx, &tx).is_err(), "guardian tamper => reject");
}

// The signed Propose / Cancel (a real guardian ckb-auth signature with the ckb-auth
// dynamic library deployed as a cell dep, AUTH_CODE_HASH baked to match) are asserted
// in signed_recovery.rs; MultiSpend (mode 5) + ConfigEdit (mode 4) in lock_v2.rs.

/// A Finalize whose Config Cell holds 300 CKB, rebuilt with `out_cap`, the rest to `elsewhere`.
fn finalize_with_capacity(s: &mut Setup, out_cap: u64, elsewhere: u64) -> TransactionView {
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let in_cfg = config(1, 1, 1, DELAY, Some(blake2b256(&new_region)), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);
    let tx = recovery_tx(s, in_cfg, rel_block_since(DELAY), finalize_witness(&new_region), out_cfg, None);
    let in_op = tx.inputs().get(0).unwrap().previous_output();
    let (cell, data) = s.ctx.get_cell(&in_op).unwrap();
    let cell = cell.as_builder().capacity(300_00000000u64.pack()).build();
    s.ctx.create_cell_with_out_point(in_op, cell, data);
    let cfg_out = tx.outputs().get(0).unwrap().as_builder().capacity(out_cap.pack()).build();
    let mut b = tx.as_advanced_builder().set_outputs(vec![cfg_out]).set_outputs_data(vec![tx.outputs_data().get(0).unwrap()]);
    if elsewhere > 0 {
        b = b.output(CellOutput::new_builder().capacity(elsewhere.pack()).lock(other_lock()).build()).output_data(Bytes::new().pack());
    }
    b.build()
}

/// Finalize is signed by nobody, so the Config Cell keeps its capacity, less at most a 0.01 CKB
/// fee: whoever finalizes cannot take its spare capacity.
#[test]
fn a_recovery_keeps_the_settings_capacity_less_a_fee() {
    let mut s = setup();
    // Control: the fee the wallet pays, and the most a fee may be, both pass.
    let tx = finalize_with_capacity(&mut s, 300_00000000 - 100_000, 0);
    verify(&s.ctx, &tx).expect("a finalize paying its fee from the cell passes");
    let tx = finalize_with_capacity(&mut s, 300_00000000 - 1_000_000, 0);
    verify(&s.ctx, &tx).expect("a fee of 0.01 CKB passes");
    // Ten CKB of it to another lock: refused, and one shannon over the fee is refused too.
    let tx = finalize_with_capacity(&mut s, 290_00000000, 10_00000000);
    assert_eq!(code_of(verify(&s.ctx, &tx)), Some(35), "the spare capacity cannot leave");
    let tx = finalize_with_capacity(&mut s, 300_00000000 - 1_000_001, 0);
    assert_eq!(code_of(verify(&s.ctx, &tx)), Some(35));
}

fn code_of(r: Result<u64, ckb_testtool::ckb_error::Error>) -> Option<i8> {
    let msg = r.err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

// Finalize is signed by nobody, so whoever finalizes a ripe recovery chooses the bytes of the new
// settings cell. A loose parser would let a byte after the guardians or a pending flag of 2 through,
// and a wallet could not read the account back.
#[test]
fn finalize_writes_the_settings_one_way_only() {
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let pending = blake2b256(&new_region);
    let in_cfg = config(1, 1, 1, DELAY, Some(pending), &[auth(0, [0x22; 20], 0)], &guards);
    let canonical = config(1, 1, 1, DELAY, None, &new_auths, &guards);
    let mut trailing = canonical.clone();
    trailing.extend_from_slice(b"junk");
    let mut flag2 = canonical.clone();
    flag2[11] = 2;
    for (name, out_cfg, ok) in [("canonical", canonical, true), ("bytes after the guardians", trailing, false), ("a pending flag of 2", flag2, false)] {
        let mut s = setup();
        let tx = recovery_tx(&mut s, in_cfg.clone(), rel_block_since(DELAY), finalize_witness(&new_region), out_cfg, None);
        assert_eq!(verify(&s.ctx, &tx).is_ok(), ok, "{name}");
    }
}
