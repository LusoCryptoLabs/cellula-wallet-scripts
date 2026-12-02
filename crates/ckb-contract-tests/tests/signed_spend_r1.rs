//! Passkey-curve proof: a secp256r1 (P-256) authenticator authorizes a spend,
//! verified on-chain by the `auth_libecc` ckb-auth library (algo 17,
//! Secp256r1Raw). This is the same elliptic curve a WebAuthn passkey uses; the
//! only thing a real passkey adds is the authenticatorData/clientDataJSON
//! wrapping (algo 15), which needs a device. Here the per-authenticator
//! auth_code_hash points at auth_libecc instead of the secp256k1 `auth`.

use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{DepType, TransactionBuilder},
    packed::*,
    prelude::*,
};
use ckb_testtool::context::Context;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use smart_account_ckb_tests::*;

const R1_AUTH_BIN: &str = "auth-deps/auth_libecc";
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";

#[test]
fn signed_spend_secp256r1() {
    // deterministic P-256 key (avoids an RNG dep).
    let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_encoded_point(false);
    let pubkey64 = &enc.as_bytes()[1..65]; // x||y (drop the 0x04 prefix)
    let r1_hash: [u8; 20] = blake2b_256(pubkey64)[0..20].try_into().unwrap();

    let bin: Bytes = std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into();
    let auth_libecc: Bytes = std::fs::read(R1_AUTH_BIN).expect("auth-deps/auth_libecc").into();
    let secp: Bytes = std::fs::read(SECP_DATA).expect("auth-deps/secp256k1_data").into();
    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let r1_op = ctx.deploy_cell(auth_libecc);
    let secp_op = ctx.deploy_cell(secp);

    let cfg_type = type_id_of(b"cfg-type");
    let account_id = cfg_type.calc_script_hash();
    let lock = ctx.build_script(&contract_op, account_id.raw_data()).unwrap();

    // authenticator[0] = secp256r1 (algo 17), verified by auth_libecc (R1_DATA_HASH).
    let cfg = config(
        1, 1, 1, 100, None,
        &[auth_with_code(17, r1_hash, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)],
    );
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(lock.clone()).type_(Some(cfg_type.clone()).pack()).build(),
        Bytes::from(cfg),
    );
    let in_op = ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(lock.clone()).build(),
        Bytes::new(),
    );

    // r1 signature field = pubkey(64) ‖ sig(64) = 128 bytes.
    let placeholder = spend_witness(0, &[0u8; 128]);
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(40000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build())
        .build();

    // sighash (zero whole lock to placeholder len).
    let tx_hash = tx.hash();
    let mut blake2b = new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let wa_zero = wa.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    blake2b.update(&(wa_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    // P-256 sign the sighash AS the digest (algo 17 raw = no extra hashing).
    let sig: Signature = sk.sign_prehash(&message).unwrap();
    let sig64 = sig.to_bytes();

    let mut r1sig = Vec::with_capacity(128);
    r1sig.extend_from_slice(pubkey64);
    r1sig.extend_from_slice(sig64.as_slice());
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(spend_witness(0, &r1sig))).pack()).build();
    let tx = tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build();

    verify(&ctx, &tx).expect("secp256r1 (passkey-curve) spend should pass");
}
