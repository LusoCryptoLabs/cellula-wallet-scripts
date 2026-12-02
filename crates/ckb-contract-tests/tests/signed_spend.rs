//! End-to-end SUCCESSFUL 1-of-N signed spend, LIVE in real CKB-VM with the real
//! ckb-auth dynamic library (a real secp256k1 signature over the lock's own
//! sighash, verified by ckb-auth, authorizing the spend).
//!
//! The auth binary is committed at crates/ckb-contract-tests/auth-deps/{auth,
//! secp256k1_data_20210801}. To rebuild it (ckb-auth f81d03bf), with the Ubuntu
//! glibc cross-compiler (docker not required):
//!   apt-get install -y gcc-riscv64-linux-gnu autoconf automake libtool
//!   git -C ckb-auth submodule update --init --recursive
//!   sed -i 's/-fPIC/-fPIC -fno-stack-protector/' ckb-auth/Makefile  # Ubuntu default SSP
//!   make -C ckb-auth build/auth build/secp256k1_data_20210801 TARGET=riscv64-linux-gnu
//! Then recompute AUTH_DATA_HASH with `python3 scripts/data_hash.py auth-deps/auth` and
//! update it in crates/ckb-contract-tests/src/lib.rs.

use ckb_testtool::ckb_crypto::secp::{Generator, Privkey};
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{DepType, TransactionBuilder},
    packed::*,
    prelude::*,
    H256,
};
use ckb_testtool::context::Context;
use smart_account_ckb_tests::*;

const AUTH_BIN: &str = "auth-deps/auth";
const SECP_DATA: &str = "auth-deps/secp256k1_data_20210801";

fn pubkey_hash(privkey: &Privkey) -> [u8; 20] {
    let pk = privkey.pubkey().expect("pubkey").serialize();
    blake2b_256(&pk)[0..20].try_into().unwrap()
}

#[test]
fn signed_spend_succeeds() {
    let privkey = Generator::random_privkey();
    let pkh = pubkey_hash(&privkey);

    let bin: Bytes = std::fs::read(CONTRACT_BIN).expect("build crates/ckb-contract").into();
    let auth_bin: Bytes = std::fs::read(AUTH_BIN).expect("auth-deps/auth (see header)").into();
    let secp_bin: Bytes = std::fs::read(SECP_DATA).expect("auth-deps/secp256k1_data").into();

    // print the data hash to bake into AUTH_CODE_HASH the first time.
    println!("auth calc_data_hash bytes = {:?}", CellOutput::calc_data_hash(&auth_bin).raw_data());

    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let auth_op = ctx.deploy_cell(auth_bin);
    let secp_op = ctx.deploy_cell(secp_bin);

    let cfg_type = type_id_of(b"cfg-type");
    let account_id = cfg_type.calc_script_hash();
    let lock = ctx.build_script(&contract_op, account_id.raw_data()).unwrap();

    // Config: authenticator[0] = CKB secp256k1 (algo 0), blake160(pubkey), unlimited.
    let cfg = config(1, 1, 1, 100, None, &[auth(0, pkh, 0)], &[auth(0, [0x33; 20], 0)]);
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder()
            .capacity(50000u64.pack())
            .lock(lock.clone())
            .type_(Some(cfg_type.clone()).pack())
            .build(),
        Bytes::from(cfg),
    );

    let in_op = ctx.create_cell(
        CellOutput::new_builder().capacity(50000u64.pack()).lock(lock.clone()).build(),
        Bytes::new(),
    );

    // Placeholder spend witness (lock = spend_witness(0, [0;65])), zeroed for signing.
    let placeholder = spend_witness(0, &[0u8; 65]);
    let wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(placeholder.clone())).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(40000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(CellDep::new_builder().out_point(auth_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(secp_op).dep_type(DepType::Code.into()).build())
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build())
        .build();

    // sighash: zero the WHOLE lock field to its length (matches generate_sighash_all).
    let tx_hash = tx.hash();
    let mut blake2b = new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let wa_zero = wa
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(vec![0u8; placeholder.len()])).pack())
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

    let sig: Bytes = privkey
        .sign_recoverable(&H256::from(message))
        .expect("sign")
        .serialize()
        .into();

    let signed = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(spend_witness(0, sig.as_ref()))).pack())
        .build();
    let tx = tx
        .as_advanced_builder()
        .set_witnesses(vec![signed.as_bytes().pack()])
        .build();

    verify(&ctx, &tx).expect("signed 1-of-N spend should pass");
}
