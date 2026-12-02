//! Spend-path tests for the rejections that happen BEFORE ckb-auth runs (config
//! binding, witness parsing, auth-index bounds). The SUCCESSFUL spend (a real
//! ckb-auth signature over the sighash, with the ckb-auth dep deployed) is covered
//! in signed_spend.rs / signed_spend_r1.rs / signed_spend_webauthn.rs.

use ckb_testtool::ckb_types::core::{TransactionBuilder, TransactionView};
use ckb_testtool::ckb_types::{bytes::Bytes, packed::*, prelude::*};
use smart_account_ckb_tests::*;

fn spend_tx(s: &mut Setup, with_config_dep: bool, witness_lock: Vec<u8>) -> TransactionView {
    let in_op = s.ctx.create_cell(
        CellOutput::new_builder()
            .capacity(50000u64.pack())
            .lock(s.lock.clone())
            .build(),
        Bytes::new(),
    );
    let input = CellInput::new_builder().previous_output(in_op).build();
    let wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(witness_lock)).pack())
        .build();

    let mut b = TransactionBuilder::default()
        .input(input)
        .output(
            CellOutput::new_builder()
                .capacity(40000u64.pack())
                .lock(s.lock.clone()) // back to self: never hits a cap even if reached
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(s.contract_dep.clone())
        .cell_dep(s.as_dep.clone());

    if with_config_dep {
        let cfg = config(1, 1, 1, 100, None, &[auth(0, [0x11; 20], 0)], &[auth(0, [0x22; 20], 0)]);
        let cfg_op = s.ctx.create_cell(
            CellOutput::new_builder()
                .capacity(50000u64.pack())
                .lock(s.lock.clone())
                .type_(Some(s.cfg_type.clone()).pack())
                .build(),
            Bytes::from(cfg),
        );
        b = b.cell_dep(CellDep::new_builder().out_point(cfg_op).build());
    }
    b.build()
}

#[test]
fn spend_rejects_missing_config_dep() {
    let mut s = setup();
    let w = spend_witness(0, &[0u8; 65]);
    let tx = spend_tx(&mut s, false, w);
    assert!(verify(&s.ctx, &tx).is_err(), "no config dep => reject");
}

#[test]
fn spend_rejects_bad_auth_index() {
    let mut s = setup();
    let w = spend_witness(5, &[0u8; 65]); // config has 1 authenticator; index 5 is out of range
    let tx = spend_tx(&mut s, true, w);
    assert!(verify(&s.ctx, &tx).is_err(), "bad auth_index => reject");
}

#[test]
fn spend_rejects_recovery_mode_witness() {
    let mut s = setup();
    // A Finalize-shaped witness on the spend path must be rejected as BadWitness.
    let w = finalize_witness(&region(&[auth(0, [0x11; 20], 0)]));
    let tx = spend_tx(&mut s, true, w);
    assert!(verify(&s.ctx, &tx).is_err(), "recovery witness on spend path => reject");
}

// A SUCCESSFUL spend (1-of-N) is asserted in signed_spend.rs (secp256k1),
// signed_spend_r1.rs (P-256), and signed_spend_webauthn.rs (algo 0xFE), each with
// the ckb-auth dep deployed and a real signature over the sighash.
