//! Shared helpers for the smart-account lock integration tests: byte encoders
//! that mirror schemas/LAYOUT.md, plus the ckb-testtool setup.

use blake2b_ref::Blake2bBuilder;
use ckb_testtool::builtin::ALWAYS_SUCCESS;
use ckb_testtool::ckb_types::{bytes::Bytes, core::ScriptHashType, packed::*, prelude::*};
use ckb_testtool::context::Context;

pub const MAX_CYCLES: u64 = 5_000_000_000;
pub const CONTRACT_BIN: &str =
    "../ckb-contract/target/riscv64imac-unknown-none-elf/release/smart-account-lock";

/// `ctx.verify_tx`, and with FUZZ_DUMP_DIR set, also the transaction as a mock tx (JSON) next to
/// the script hash of each group of this lock in it: the fuzzer's seed corpus (fuzz/README.md).
pub fn verify(
    ctx: &Context,
    tx: &ckb_testtool::ckb_types::core::TransactionView,
) -> Result<ckb_testtool::ckb_types::core::Cycle, ckb_testtool::ckb_error::Error> {
    if let Some(dir) = std::env::var_os("FUZZ_DUMP_DIR") {
        dump(ctx, tx, std::path::Path::new(&dir));
    }
    ctx.verify_tx(tx, MAX_CYCLES)
}

fn dump(ctx: &Context, tx: &ckb_testtool::ckb_types::core::TransactionView, dir: &std::path::Path) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let bin = std::fs::read(CONTRACT_BIN).expect("lock binary");
    // The lock's code hash in this tx: the type hash (and data hash) of the dep cell holding it.
    let mut code_hashes = Vec::new();
    for dep in tx.cell_deps() {
        if let Some((cell, data)) = ctx.get_cell(&dep.out_point()) {
            if data.as_ref() == bin.as_slice() {
                code_hashes.push(blake2b256(&data).to_vec());
                if let Some(t) = cell.type_().to_opt() {
                    code_hashes.push(t.calc_script_hash().as_slice().to_vec());
                }
            }
        }
    }
    let mut hashes: Vec<String> = Vec::new();
    for input in tx.inputs() {
        if let Some((cell, _)) = ctx.get_cell(&input.previous_output()) {
            let lock = cell.lock();
            if code_hashes.iter().any(|c| c.as_slice() == lock.code_hash().as_slice()) {
                let h: String = lock.calc_script_hash().as_slice().iter().map(|b| format!("{b:02x}")).collect();
                let h = format!("0x{h}");
                if !hashes.contains(&h) {
                    hashes.push(h);
                }
            }
        }
    }
    if hashes.is_empty() {
        return;
    }
    let mock = ctx.dump_tx(tx).expect("dump tx");
    let exe = std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned())).unwrap_or_default();
    let test = std::thread::current().name().unwrap_or("tx").replace("::", "-");
    let base = dir.join(format!("{exe}-{test}-{}", N.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(base.with_extension("json"), serde_json::to_string_pretty(&mock).expect("mock tx json")).expect("write mock tx");
    std::fs::write(base.with_extension("hashes"), hashes.join("
") + "
").expect("write hashes");
}

// ---- byte encoders (must match schemas/LAYOUT.md) ----

// Data hashes of the two ckb-auth libraries in auth-deps/ (scripts/data_hash.py).
pub const AUTH_DATA_HASH: [u8; 32] = [
    246, 244, 114, 141, 71, 111, 154, 67, 12, 10, 1, 34, 147, 21, 245, 14, 177, 98, 8, 80, 179,
    112, 17, 216, 100, 223, 152, 146, 12, 112, 227, 63,
]; // auth (secp256k1)
pub const R1_DATA_HASH: [u8; 32] = [
    111, 56, 99, 84, 39, 153, 172, 193, 170, 133, 143, 81, 206, 170, 144, 25, 233, 22, 173, 196,
    146, 15, 102, 88, 208, 31, 206, 41, 206, 133, 68, 84,
]; // auth_libecc (secp256r1)

/// 61-byte Auth record: algo_id(1) ‖ auth_hash(20) ‖ per_tx_cap(8 BE) ‖ auth_code_hash(32).
/// Defaults the auth library to the secp256k1 `auth` binary.
pub fn auth(algo_id: u8, auth_hash: [u8; 20], per_tx_cap: u64) -> Vec<u8> {
    auth_with_code(algo_id, auth_hash, per_tx_cap, &AUTH_DATA_HASH)
}

/// Auth record naming a specific ckb-auth library (e.g. R1_DATA_HASH for passkeys).
pub fn auth_with_code(algo_id: u8, auth_hash: [u8; 20], per_tx_cap: u64, code_hash: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(61);
    v.push(algo_id);
    v.extend_from_slice(&auth_hash);
    v.extend_from_slice(&per_tx_cap.to_be_bytes());
    v.extend_from_slice(code_hash);
    v
}

/// n(1) ‖ records, the authenticators / guardians region.
pub fn region(records: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(records.len() as u8);
    for r in records {
        v.extend_from_slice(r);
    }
    v
}

#[allow(clippy::too_many_arguments)]
pub fn config(
    version: u8,
    spend_threshold: u8,
    recovery_threshold: u8,
    recovery_delay: u64,
    pending: Option<[u8; 32]>,
    auths: &[Vec<u8>],
    guards: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(version);
    v.push(spend_threshold);
    v.push(recovery_threshold);
    v.extend_from_slice(&recovery_delay.to_be_bytes());
    match pending {
        Some(root) => {
            v.push(1);
            v.extend_from_slice(&root);
        }
        None => {
            v.push(0);
            v.extend_from_slice(&[0u8; 32]);
        }
    }
    v.extend_from_slice(&region(auths));
    v.extend_from_slice(&region(guards));
    v
}

/// Spend witness: mode 0 ‖ auth_index ‖ sig_len(u16 BE) ‖ sig.
pub fn spend_witness(auth_index: u8, sig: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8, auth_index];
    v.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    v.extend_from_slice(sig);
    v
}

/// Propose(1)/Cancel(2) witness: mode ‖ n_sigs ‖ { index ‖ sig_len ‖ sig }.
pub fn recover_witness(mode: u8, sigs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut v = vec![mode, sigs.len() as u8];
    for (idx, sig) in sigs {
        v.push(*idx);
        v.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        v.extend_from_slice(sig);
    }
    v
}

/// Finalize witness: mode 3 ‖ (n_new ‖ records). `new_region` is `region(new_auths)`.
pub fn finalize_witness(new_region: &[u8]) -> Vec<u8> {
    let mut v = vec![3u8];
    v.extend_from_slice(new_region);
    v
}

pub fn blake2b256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// What the lock's signatures cover (sighash.rs, bound_sighash): the sighash bound to the
/// signing account's lock script hash.
pub fn bind(message: [u8; 32], lock: &Script) -> [u8; 32] {
    let mut b = message.to_vec();
    b.extend_from_slice(lock.calc_script_hash().as_slice());
    blake2b256(&b)
}

/// TYPE_ID's code hash, the Config Cell's type in every account the wallet makes.
pub const TYPE_ID_CODE_HASH: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x54, 0x59, 0x50,
    0x45, 0x5f, 0x49, 0x44,
];

/// A TYPE_ID type script with these args.
pub fn type_id(args: [u8; 32]) -> Script {
    Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(ScriptHashType::Type.into())
        .args(Bytes::from(args.to_vec()).pack())
        .build()
}

/// A TYPE_ID type for a Config Cell the test puts in place directly (no transaction makes it).
pub fn type_id_of(tag: &[u8]) -> Script {
    type_id(blake2b256(tag))
}

/// The TYPE_ID type of the cell a transaction makes at `index`, its first input being `first`.
pub fn type_id_for(first: &CellInput, index: u64) -> Script {
    let mut b = first.as_slice().to_vec();
    b.extend_from_slice(&index.to_le_bytes());
    type_id(blake2b256(&b))
}

/// The lock field as the lock hashes it: zeroed to its length, its first byte (the mode) kept.
pub fn hashed_lock(field: &[u8]) -> Vec<u8> {
    let mut z = vec![0u8; field.len()];
    if let Some(mode) = field.first() {
        z[0] = *mode;
    }
    z
}

/// The mode byte of the first witness's lock field (0 when there is none).
pub fn first_mode(tx: &ckb_testtool::ckb_types::core::TransactionView) -> u8 {
    tx.witnesses()
        .get(0)
        .and_then(|w| WitnessArgs::from_slice(&w.raw_data()).ok())
        .and_then(|wa| wa.lock().to_opt())
        .and_then(|l| l.raw_data().first().copied())
        .unwrap_or(0)
}

/// Relative-block `since` for `n` blocks.
pub fn rel_block_since(n: u64) -> u64 {
    (0x80u64 << 56) | n
}

// ---- ckb-testtool setup ----

pub struct Setup {
    pub ctx: Context,
    pub lock: Script,        // the smart-account lock (args = account_id)
    pub cfg_type: Script,    // the Config Cell's type, TYPE_ID
    pub contract_dep: CellDep,
    pub as_dep: CellDep,
}

/// Deploy the lock + an always-success "type", and derive a self-consistent
/// account_id = the config type's script hash.
pub fn setup() -> Setup {
    let bin: Bytes = std::fs::read(CONTRACT_BIN)
        .expect("build crates/ckb-contract first (cd ../ckb-contract && cargo build --release)")
        .into();
    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(bin);
    let as_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());

    let cfg_type = type_id_of(b"cfg-type");
    let account_id = cfg_type.calc_script_hash();
    let lock = ctx
        .build_script(&contract_op, account_id.raw_data())
        .unwrap();

    let contract_dep = CellDep::new_builder().out_point(contract_op).build();
    let as_dep = CellDep::new_builder().out_point(as_op).build();
    Setup { ctx, lock, cfg_type, contract_dep, as_dep }
}
