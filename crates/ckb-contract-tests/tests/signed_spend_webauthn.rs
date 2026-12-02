//! Real-passkey proof: a WebAuthn assertion (authenticatorData ‖ clientDataJSON ‖
//! P-256 signature) authorizes a spend, with the lock doing the WebAuthn wrapping
//! (challenge check + digest reconstruction) and auth_libecc doing the P-256
//! check. This simulates exactly what a browser `navigator.credentials.get()`
//! returns, so the on-chain side is proven before any device is involved.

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
use sha2::{Digest, Sha256};
use smart_account_ckb_tests::*;

const R1_AUTH_BIN: &str = "auth-deps/auth_libecc";
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";
const ALGO_WEBAUTHN: u8 = 0xFE;

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// 32 bytes -> 43-char unpadded base64url.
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

// WebAuthn witness blob: authData_len(2) ‖ authData ‖ cd_len(2) ‖ clientData ‖ pubkey(64) ‖ sig(64).
fn blob(auth_data: &[u8], client_data: &[u8], pubkey64: &[u8], sig64: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    v.extend_from_slice(auth_data);
    v.extend_from_slice(&(client_data.len() as u16).to_be_bytes());
    v.extend_from_slice(client_data);
    v.extend_from_slice(pubkey64);
    v.extend_from_slice(sig64);
    v
}

#[test]
fn signed_spend_webauthn() {
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_encoded_point(false);
    let pubkey64 = &enc.as_bytes()[1..65];
    let r1_hash: [u8; 20] = blake2b_256(pubkey64)[0..20].try_into().unwrap();

    // authenticatorData: rpIdHash(32) ‖ flags(1) ‖ signCount(4).
    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x05; // UserPresent | UserVerified, as a biometric device sets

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

    // authenticator[0] = WebAuthn (algo 0xFE), verified via auth_libecc.
    let cfg = config(
        1, 1, 1, 100, None,
        &[auth_with_code(ALGO_WEBAUTHN, r1_hash, 0, &R1_DATA_HASH)],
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

    // clientDataJSON length is fixed (43-char challenge), so size the placeholder
    // from a dummy assertion first.
    let dummy_cd = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://sa\"}}",
        "A".repeat(43)
    );
    let blob_len = blob(&auth_data, dummy_cd.as_bytes(), pubkey64, &[0u8; 64]).len();
    let placeholder = spend_witness(0, &vec![0u8; blob_len]);
    let wa_witness = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(40000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa_witness.as_bytes().pack())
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
    let wa_zero = wa_witness.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    blake2b.update(&(wa_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    // build the real assertion: challenge = the sighash; sign ES256 over the digest.
    let client_data = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://sa\"}}",
        b64url(&message)
    );
    let cdh = sha256(client_data.as_bytes());
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(&cdh);
    let digest = sha256(&to_sign);
    let sig: Signature = sk.sign_prehash(&digest).unwrap();

    let real = blob(&auth_data, client_data.as_bytes(), pubkey64, sig.to_bytes().as_slice());
    assert_eq!(real.len(), blob_len, "blob length must match placeholder");
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(spend_witness(0, &real))).pack()).build();
    let tx = tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build();

    verify(&ctx, &tx).expect("WebAuthn (passkey) spend should pass");
}

// Negative: an assertion with User Present but NOT User Verified (flags 0x01) must be
// refused by the on-chain UV check, even though the P-256 signature itself is valid.
#[test]
fn signed_spend_webauthn_rejects_without_uv() {
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_encoded_point(false);
    let pubkey64 = &enc.as_bytes()[1..65];
    let r1_hash: [u8; 20] = blake2b_256(pubkey64)[0..20].try_into().unwrap();

    // authenticatorData: rpIdHash(32) ‖ flags(1) ‖ signCount(4).
    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x01; // UserPresent ONLY (no UserVerified) - must be rejected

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

    // authenticator[0] = WebAuthn (algo 0xFE), verified via auth_libecc.
    let cfg = config(
        1, 1, 1, 100, None,
        &[auth_with_code(ALGO_WEBAUTHN, r1_hash, 0, &R1_DATA_HASH)],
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

    // clientDataJSON length is fixed (43-char challenge), so size the placeholder
    // from a dummy assertion first.
    let dummy_cd = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://sa\"}}",
        "A".repeat(43)
    );
    let blob_len = blob(&auth_data, dummy_cd.as_bytes(), pubkey64, &[0u8; 64]).len();
    let placeholder = spend_witness(0, &vec![0u8; blob_len]);
    let wa_witness = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(40000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa_witness.as_bytes().pack())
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
    let wa_zero = wa_witness.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    blake2b.update(&(wa_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    // build the real assertion: challenge = the sighash; sign ES256 over the digest.
    let client_data = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://sa\"}}",
        b64url(&message)
    );
    let cdh = sha256(client_data.as_bytes());
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(&cdh);
    let digest = sha256(&to_sign);
    let sig: Signature = sk.sign_prehash(&digest).unwrap();

    let real = blob(&auth_data, client_data.as_bytes(), pubkey64, sig.to_bytes().as_slice());
    assert_eq!(real.len(), blob_len, "blob length must match placeholder");
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(spend_witness(0, &real))).pack()).build();
    let tx = tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build();

    assert!(verify(&ctx, &tx).is_err(), "a UP-only assertion (no User Verified) must be rejected");
}

// Browser parity: a real `navigator.credentials.get()` does not let us know the
// exact clientDataJSON length before we hand it the challenge, so the UI frames the
// witness field at a FIXED length (WA_FIELD_LEN=512) padded with trailing zeros and
// derives the sighash from that. This proves the lock parses the real prefix and
// ignores the padding, using a representative Chrome-shaped clientDataJSON (real
// localhost origin + a crossOrigin field).
#[test]
fn signed_spend_webauthn_padded_browser_shape() {
    const WA_FIELD_LEN: usize = 512;
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_encoded_point(false);
    let pubkey64 = &enc.as_bytes()[1..65];
    let r1_hash: [u8; 20] = blake2b_256(pubkey64)[0..20].try_into().unwrap();

    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x05; // UserPresent | UserVerified, as a biometric device sets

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
    let cfg = config(
        1, 1, 1, 100, None,
        &[auth_with_code(ALGO_WEBAUTHN, r1_hash, 0, &R1_DATA_HASH)],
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

    // Fixed-length placeholder (the whole point: sighash is known before signing).
    let placeholder = spend_witness(0, &vec![0u8; WA_FIELD_LEN]);
    let wa_witness = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(40000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa_witness.as_bytes().pack())
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build())
        .build();

    let tx_hash = tx.hash();
    let mut blake2b = new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let wa_zero = wa_witness.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    blake2b.update(&(wa_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    // Chrome-shaped clientDataJSON: real origin + crossOrigin field, fields the lock
    // does not parse but must tolerate while scanning for the challenge.
    let client_data = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"http://localhost:5173\",\"crossOrigin\":false}}",
        b64url(&message)
    );
    let cdh = sha256(client_data.as_bytes());
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(&cdh);
    let digest = sha256(&to_sign);
    let sig: Signature = sk.sign_prehash(&digest).unwrap();

    let real = blob(&auth_data, client_data.as_bytes(), pubkey64, sig.to_bytes().as_slice());
    assert!(real.len() <= WA_FIELD_LEN, "assertion must fit the padded field");
    let mut padded = vec![0u8; WA_FIELD_LEN]; // trailing zeros, like the UI
    padded[..real.len()].copy_from_slice(&real);
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(spend_witness(0, &padded))).pack()).build();
    let tx = tx.as_advanced_builder().set_witnesses(vec![signed.as_bytes().pack()]).build();

    verify(&ctx, &tx).expect("padded WebAuthn (browser-shape) spend should pass");
}

// Occupancy mastery (consolidation / defrag): MULTIPLE input cells under the same
// account lock are merged with ONE passkey signature. The lock runs once for the
// whole input group, so the sighash must cover every group witness (witness[0]
// lock-zeroed, then the empty witnesses of the other inputs). This is the new tx
// shape the consolidate/burn tools use; prove the multi-input group sighash here.
#[test]
fn consolidate_multi_input_webauthn() {
    const WA_FIELD_LEN: usize = 512;
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_encoded_point(false);
    let pubkey64 = &enc.as_bytes()[1..65];
    let r1_hash: [u8; 20] = blake2b_256(pubkey64)[0..20].try_into().unwrap();

    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x05;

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
    let cfg = config(
        1, 1, 1, 100, None,
        &[auth_with_code(ALGO_WEBAUTHN, r1_hash, 0, &R1_DATA_HASH)],
        &[auth(0, [0x33; 20], 0)],
    );
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(lock.clone()).type_(Some(cfg_type.clone()).pack()).build(),
        Bytes::from(cfg),
    );
    // THREE fragmented value cells under the same lock, to be merged into one.
    let in0 = ctx.create_cell(CellOutput::new_builder().capacity(30000u64.pack()).lock(lock.clone()).build(), Bytes::new());
    let in1 = ctx.create_cell(CellOutput::new_builder().capacity(30000u64.pack()).lock(lock.clone()).build(), Bytes::new());
    let in2 = ctx.create_cell(CellOutput::new_builder().capacity(30000u64.pack()).lock(lock.clone()).build(), Bytes::new());

    let placeholder = spend_witness(0, &vec![0u8; WA_FIELD_LEN]);
    let wa0 = WitnessArgs::new_builder().lock(Some(Bytes::from(placeholder.clone())).pack()).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in0).build())
        .input(CellInput::new_builder().previous_output(in1).build())
        .input(CellInput::new_builder().previous_output(in2).build())
        .output(CellOutput::new_builder().capacity(89000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa0.as_bytes().pack())
        .witness(Bytes::new().pack()) // input 1: empty group witness
        .witness(Bytes::new().pack()) // input 2: empty group witness
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(CellDep::new_builder().out_point(r1_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build())
        .build();

    // sighash over the whole group: witness[0] lock-zeroed, then the two empties.
    let tx_hash = tx.hash();
    let mut blake2b = new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let wa0_zero = wa0.clone().as_builder().lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack()).build();
    blake2b.update(&(wa0_zero.as_bytes().len() as u64).to_le_bytes());
    blake2b.update(&wa0_zero.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        blake2b.update(&(w.raw_data().len() as u64).to_le_bytes());
        blake2b.update(&w.raw_data());
    }
    blake2b.finalize(&mut message);
    let message = bind(message, &lock);

    let client_data = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"http://localhost:5173\",\"crossOrigin\":false}}",
        b64url(&message)
    );
    let cdh = sha256(client_data.as_bytes());
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(&cdh);
    let digest = sha256(&to_sign);
    let sig: Signature = sk.sign_prehash(&digest).unwrap();

    let real = blob(&auth_data, client_data.as_bytes(), pubkey64, sig.to_bytes().as_slice());
    let mut padded = vec![0u8; WA_FIELD_LEN];
    padded[..real.len()].copy_from_slice(&real);
    let signed = WitnessArgs::new_builder().lock(Some(Bytes::from(spend_witness(0, &padded))).pack()).build();
    let tx = tx.as_advanced_builder()
        .set_witnesses(vec![signed.as_bytes().pack(), Bytes::new().pack(), Bytes::new().pack()])
        .build();

    verify(&ctx, &tx).expect("multi-input consolidation should pass with one passkey sig");
}
