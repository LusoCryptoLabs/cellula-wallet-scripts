//! Heap limits of the lock.
//!
//! With ckb-std's default heap of 516 KB, witness 0 above about 65,400 bytes, any other loaded
//! witness above about 262,100 bytes, and a passkey-only MultiSpend of about 235 or more
//! signatures exit -1 before any signature check. The lock's heap is 2 MiB (default_alloc in
//! crates/ckb-contract/src/main.rs).
//!
//! The VM has 4 MiB: 2 MiB heap + 600 KB for the ckb-auth dynamic-library context + 512 KB stack.
//! `dl_load_*` check that auth_libecc still loads and runs with the big heap, with the largest
//! legal config (255 authenticators, 255 guardians).
//!
//! Limits measured on this lock on 2026-11-20 (bisection, step 64 bytes: the true limit is
//! the value to the next 64; see `measure_limits`, run with `--ignored --nocapture`). Pads are
//! bytes of padding:
//!   Finalize, pad in the lock field of witness 0        : 262,013 (MAX_FINALIZE_PAD)
//!   MultiSpend 1 raw r1 signature, pad in input_type    : 261,950 (MAX_W0_PAD)
//!   MultiSpend 1 raw r1 signature, extra witness idx 1  : 1,048,543 (MAX_EXTRA_WITNESS)
//!   MultiSpend 255 raw r1 signatures, pad in input_type : 228,698 (MAX_RAW255_PAD), 1.61e9 cycles
//!   MultiSpend 255 WebAuthn signatures (72,167 byte lock field): passes, 1.62e9 cycles; with
//!     pad in input_type up to 189,941 (MAX_WEB255_PAD)
//! With the default heap the limits are about 65,400 (witness 0) and 262,100 (other witnesses).
//! Every passing run stays under 3.5e9 cycles. Beyond a limit the lock fails with a plain
//! non-zero exit code of the script (a clean refusal), never accepts and never hangs (the VM is
//! cycle bounded).

use ckb_testtool::ckb_hash::new_blake2b;
use ckb_testtool::ckb_types::core::{TransactionBuilder, TransactionView};
use ckb_testtool::ckb_types::{bytes::Bytes, core::DepType, packed::*, prelude::*};
use ckb_testtool::context::Context;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use smart_account_ckb_tests::*;

const CYCLE_BUDGET: u64 = 3_500_000_000;

// Measured 2026-11-20 on this lock (see measure_limits).
const MAX_FINALIZE_PAD: usize = 262_013;
const MAX_W0_PAD: usize = 261_950;
const MAX_EXTRA_WITNESS: usize = 1_048_543;
const MAX_RAW255_PAD: usize = 228_698;
const MAX_WEB255_PAD: usize = 189_941;

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(d);
    h.finalize().into()
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = *data.get(i + 1).unwrap_or(&0) as u32;
        let b2 = *data.get(i + 2).unwrap_or(&0) as u32;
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

fn key(i: usize) -> SigningKey {
    SigningKey::from_slice(&blake2b256(&(i as u32 + 1).to_be_bytes())).unwrap()
}

fn pubkey(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec()
}

fn code(op: &OutPoint) -> CellDep {
    CellDep::new_builder().out_point(op.clone()).dep_type(DepType::Code.into()).build()
}

// ---------------------------------------------------------------------------------------------
// MultiSpend (mode 5) with `signers` of `n_auth` authenticators, `n_guard` guardians.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct M {
    n_auth: usize,
    n_guard: usize,
    signers: usize,        // the last `signers` authenticators sign, spend_threshold = signers
    web: bool,             // WebAuthn (0xFE) instead of raw r1 (17)
    mixed: bool,           // even indexes WebAuthn (0xFE), odd ones raw r1 (17)
    pad_it: usize,         // padding in WitnessArgs.input_type of witness 0
    extra_w: usize,        // an extra witness at index 1 (no input of the tx)
    tamper: Option<usize>, // flip the last bit of this signer's signature (position in signers)
}

fn m() -> M {
    M { n_auth: 1, n_guard: 1, signers: 1, web: false, mixed: false, pad_it: 0, extra_w: 0, tamper: None }
}

struct Out {
    r: Result<u64, String>,
    lock_field_len: usize,
    witness0_len: usize,
}

fn run_multi(p: &M) -> Out {
    assert!(p.signers <= p.n_auth);
    let first = p.n_auth - p.signers;
    let keys: Vec<SigningKey> = (0..p.n_auth).map(key).collect();
    let pubs: Vec<Vec<u8>> = keys.iter().map(pubkey).collect();
    let web_at = |i: usize| p.web || (p.mixed && i % 2 == 0);
    let auths: Vec<Vec<u8>> = pubs
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            let h: [u8; 20] = blake2b256(pk)[0..20].try_into().unwrap();
            auth_with_code(if web_at(i) { 0xFE } else { 17 }, h, 0, &R1_DATA_HASH)
        })
        .collect();
    let guards: Vec<Vec<u8>> = (0..p.n_guard)
        .map(|i| {
            let mut h = [0x33u8; 20];
            h[0] = i as u8;
            auth_with_code(17, h, 0, &R1_DATA_HASH)
        })
        .collect();

    let mut ctx = Context::default();
    let contract_op = ctx.deploy_cell(std::fs::read(CONTRACT_BIN).expect("lock").into());
    let as_op = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let r1_op = ctx.deploy_cell(std::fs::read("auth-deps/auth_libecc").unwrap().into());
    // the mainnet deploy set: the lock and auth_libecc, no secp256k1_data (lock v9)
    let cfg_type = type_id_of(b"cfg-type");
    let lock = ctx.build_script(&contract_op, cfg_type.calc_script_hash().raw_data()).unwrap();
    let cfg = config(1, p.signers as u8, 1, 100, None, &auths, &guards);
    let cfg_op = ctx.create_cell(
        CellOutput::new_builder().capacity(500_000u64.pack()).lock(lock.clone()).type_(Some(cfg_type).pack()).build(),
        Bytes::from(cfg),
    );
    let in_op = ctx.create_cell(CellOutput::new_builder().capacity(500_000u64.pack()).lock(lock.clone()).build(), Bytes::new());

    let mut auth_data = [0u8; 37];
    auth_data[32] = 0x05;
    let cd = |chal: &str| format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://aaaaaaaaaa\"}}", chal);
    let web_len = 2 + 37 + 2 + cd(&"A".repeat(43)).len() + 128;
    let sig_len = |i: usize| if web_at(i) { web_len } else { 128 };
    let mk = |sigs: &[(u8, Vec<u8>)]| -> Vec<u8> {
        let mut v = vec![5u8, sigs.len() as u8];
        for (i, s) in sigs {
            v.push(*i);
            v.extend_from_slice(&(s.len() as u16).to_be_bytes());
            v.extend_from_slice(s);
        }
        v
    };
    let ph: Vec<(u8, Vec<u8>)> = (0..p.signers).map(|i| ((first + i) as u8, vec![0u8; sig_len(first + i)])).collect();
    let placeholder = mk(&ph);
    let lock_field_len = placeholder.len();
    let wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(placeholder.clone())).pack())
        .input_type(Some(Bytes::from(vec![0xAAu8; p.pad_it])).pack())
        .build();
    let witness0_len = wa.as_bytes().len();
    let mut b = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(CellOutput::new_builder().capacity(400_000u64.pack()).lock(lock.clone()).build())
        .output_data(Bytes::new().pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(CellDep::new_builder().out_point(contract_op).build())
        .cell_dep(CellDep::new_builder().out_point(as_op).build())
        .cell_dep(code(&r1_op))
        .cell_dep(CellDep::new_builder().out_point(cfg_op).build());
    if p.extra_w > 0 {
        b = b.witness(Bytes::from(vec![0x55u8; p.extra_w]).pack());
    }
    let tx = b.build();
    let mut bl = new_blake2b();
    let mut message = [0u8; 32];
    bl.update(&tx.hash().raw_data());
    let wz = wa.clone().as_builder().lock(Some(Bytes::from(hashed_lock(&placeholder))).pack()).build();
    bl.update(&(wz.as_bytes().len() as u64).to_le_bytes());
    bl.update(&wz.as_bytes());
    for n in 1..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        bl.update(&(w.raw_data().len() as u64).to_le_bytes());
        bl.update(&w.raw_data());
    }
    bl.finalize(&mut message);
    let message = bind(message, &lock);

    let mut real: Vec<(u8, Vec<u8>)> = vec![];
    for i in first..p.n_auth {
        if web_at(i) {
            let client = cd(&b64url(&message));
            let mut ts = auth_data.to_vec();
            ts.extend_from_slice(&sha256(client.as_bytes()));
            let sig: Signature = keys[i].sign_prehash(&sha256(&ts)).unwrap();
            let mut s = Vec::new();
            s.extend_from_slice(&(37u16).to_be_bytes());
            s.extend_from_slice(&auth_data);
            s.extend_from_slice(&(client.len() as u16).to_be_bytes());
            s.extend_from_slice(client.as_bytes());
            s.extend_from_slice(&pubs[i]);
            s.extend_from_slice(sig.to_bytes().as_slice());
            assert_eq!(s.len(), sig_len(i));
            real.push((i as u8, s));
        } else {
            let sig: Signature = keys[i].sign_prehash(&message).unwrap();
            let mut s = pubs[i].clone();
            s.extend_from_slice(sig.to_bytes().as_slice());
            real.push((i as u8, s));
        }
    }
    if let Some(t) = p.tamper {
        let l = real[t].1.len();
        real[t].1[l - 1] ^= 1;
    }
    let signed = wa.as_builder().lock(Some(Bytes::from(mk(&real))).pack()).build();
    let mut ws = vec![signed.as_bytes().pack()];
    if p.extra_w > 0 {
        ws.push(Bytes::from(vec![0x55u8; p.extra_w]).pack());
    }
    let tx = tx.as_advanced_builder().set_witnesses(ws).build();
    Out { r: verify(&ctx, &tx).map_err(|e| format!("{e}")), lock_field_len, witness0_len }
}

// ---------------------------------------------------------------------------------------------
// Finalize (mode 3), no signatures: the pad rides in the lock field after the new region.
// ---------------------------------------------------------------------------------------------

const DELAY: u64 = 100;

fn run_finalize(pad: usize) -> Result<u64, String> {
    let mut s = setup();
    let guards = vec![auth(0, [0x33; 20], 0)];
    let new_auths = vec![auth(0, [0x11; 20], 0)];
    let new_region = region(&new_auths);
    let in_cfg = config(1, 1, 1, DELAY, Some(blake2b256(&new_region)), &[auth(0, [0x22; 20], 0)], &guards);
    let out_cfg = config(1, 1, 1, DELAY, None, &new_auths, &guards);
    let mut w = finalize_witness(&new_region);
    w.extend(vec![0x5au8; pad]);
    let in_op = s.ctx.create_cell(
        CellOutput::new_builder().capacity(50_000u64.pack()).lock(s.lock.clone()).type_(Some(s.cfg_type.clone()).pack()).build(),
        Bytes::from(in_cfg),
    );
    let wa = WitnessArgs::new_builder().lock(Some(Bytes::from(w)).pack()).build();
    let tx: TransactionView = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).since(rel_block_since(DELAY).pack()).build())
        .output(CellOutput::new_builder().capacity(50_000u64.pack()).lock(s.lock.clone()).type_(Some(s.cfg_type.clone()).pack()).build())
        .output_data(Bytes::from(out_cfg).pack())
        .witness(wa.as_bytes().pack())
        .cell_dep(s.contract_dep.clone())
        .cell_dep(s.as_dep.clone())
        .build();
    verify(&s.ctx, &tx).map_err(|e| format!("{e}"))
}

// ---------------------------------------------------------------------------------------------
// helpers for assertions
// ---------------------------------------------------------------------------------------------

fn ok_cycles(label: &str, r: &Result<u64, String>) -> u64 {
    match r {
        Ok(c) => {
            println!("{label:<62} OK {c} cycles");
            assert!(*c < CYCLE_BUDGET, "{label}: {c} cycles is over {CYCLE_BUDGET}");
            *c
        }
        Err(e) => panic!("{label}: expected to pass, got {e}"),
    }
}

fn is_code(r: &Result<u64, String>, n: i32) -> bool {
    matches!(r, Err(s) if s.contains(&format!("error code {n}")))
}

fn clean_failure(label: &str, r: &Result<u64, String>) {
    match r {
        Ok(c) => panic!("{label}: expected a refusal, got OK {c}"),
        Err(e) => {
            println!("{label:<62} REFUSED: {}", e.lines().next().unwrap_or(""));
            assert!(e.contains("error code -1 "), "{label}: exit code -1 (heap) was expected, got {e}");
        }
    }
}

fn bisect(mut lo: usize, mut hi: usize, ok: impl Fn(usize) -> bool) -> usize {
    assert!(ok(lo), "lower bound {lo} must pass");
    assert!(!ok(hi), "upper bound {hi} must fail");
    while hi - lo > 64 {
        let mid = (lo + hi) / 2;
        if ok(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

// ---------------------------------------------------------------------------------------------
// Dynamic library context with the big heap (the main risk of the heap change)
// ---------------------------------------------------------------------------------------------

/// Largest legal config, one signature through auth_libecc. The load of the library must succeed
/// next to a 2 MiB heap. Control: the same tx with a flipped signature bit gives AuthFailed (26),
/// which shows the library really ran.
#[test]
fn dl_load_largest_config_one_signature() {
    let p = M { n_auth: 255, n_guard: 255, signers: 1, ..m() };
    let o = run_multi(&p);
    ok_cycles("255 auths, 255 guardians, 1 raw r1 signature (index 254)", &o.r);
    let o = run_multi(&M { tamper: Some(0), ..p.clone() });
    println!("tampered: {:?}", o.r);
    assert!(is_code(&o.r, 26), "{:?}", o.r);
}

/// Largest legal config, 255 of 255 raw r1 signatures: 255 signature checks in one run.
#[test]
fn dl_load_largest_config_255_signatures() {
    let p = M { n_auth: 255, n_guard: 255, signers: 255, ..m() };
    let o = run_multi(&p);
    ok_cycles("255 auths, 255 guardians, 255 raw r1 signatures", &o.r);
    let o = run_multi(&M { tamper: Some(254), ..p.clone() });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
    let o = run_multi(&M { tamper: Some(0), ..p });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
}

/// Same config with WebAuthn signatures: the second algorithm path through the same library.
#[test]
fn dl_load_largest_config_webauthn() {
    let p = M { n_auth: 255, n_guard: 255, signers: 8, web: true, ..m() };
    let o = run_multi(&p);
    ok_cycles("255 auths, 255 guardians, 8 WebAuthn signatures", &o.r);
    let o = run_multi(&M { tamper: Some(7), ..p });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
}

// ---------------------------------------------------------------------------------------------
// Witness size limits
// ---------------------------------------------------------------------------------------------

/// Finalize with witness 0 padded: 64,000 passes with the default heap, 70,000 does not (-1).
#[test]
fn finalize_pad_64000_and_70000_pass() {
    ok_cycles("Finalize pad 0 (control)", &run_finalize(0));
    ok_cycles("Finalize pad 64,000", &run_finalize(64_000));
    ok_cycles("Finalize pad 70,000 (over the default heap)", &run_finalize(70_000));
    ok_cycles("Finalize pad 200,000", &run_finalize(200_000));
}

#[test]
fn finalize_pad_at_limit_passes_beyond_fails_cleanly() {
    ok_cycles("Finalize pad at the limit", &run_finalize(MAX_FINALIZE_PAD));
    clean_failure("Finalize pad limit + 4,096", &run_finalize(MAX_FINALIZE_PAD + 4_096));
    clean_failure("Finalize pad 4,000,000", &run_finalize(4_000_000));
}

/// A first witness of 70,000 bytes with a real signature: over the default heap (-1).
#[test]
fn multispend_witness0_70000_passes() {
    let o = run_multi(&M { pad_it: 70_000, ..m() });
    println!("witness0 = {} bytes", o.witness0_len);
    ok_cycles("MultiSpend 1 sig, witness0 pad 70,000", &o.r);
    let o = run_multi(&M { pad_it: 200_000, ..m() });
    ok_cycles("MultiSpend 1 sig, witness0 pad 200,000", &o.r);
    // control: the same shape with a flipped bit gets as far as the signature check
    let o = run_multi(&M { pad_it: 70_000, tamper: Some(0), ..m() });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
    // control: a shape within the default heap
    ok_cycles("MultiSpend 1 sig, witness0 pad 30,000 (control)", &run_multi(&M { pad_it: 30_000, ..m() }).r);
}

#[test]
fn multispend_witness0_at_limit() {
    ok_cycles("MultiSpend 1 sig, witness0 pad at the limit", &run_multi(&M { pad_it: MAX_W0_PAD, ..m() }).r);
    clean_failure("MultiSpend 1 sig, witness0 pad limit + 4,096", &run_multi(&M { pad_it: MAX_W0_PAD + 4_096, ..m() }).r);
}

/// An extra witness above 262,100 bytes, over the default heap (-1); the signature covers it.
#[test]
fn multispend_extra_witness_passes() {
    ok_cycles("MultiSpend 1 sig, extra witness 262,500", &run_multi(&M { extra_w: 262_500, ..m() }).r);
    ok_cycles("MultiSpend 1 sig, extra witness 560,000", &run_multi(&M { extra_w: 560_000, ..m() }).r);
    let o = run_multi(&M { extra_w: 262_500, tamper: Some(0), ..m() });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
    ok_cycles("MultiSpend 1 sig, extra witness 100,000 (control)", &run_multi(&M { extra_w: 100_000, ..m() }).r);
}

#[test]
fn multispend_extra_witness_at_limit() {
    ok_cycles("MultiSpend 1 sig, extra witness at the limit", &run_multi(&M { extra_w: MAX_EXTRA_WITNESS, ..m() }).r);
    clean_failure("MultiSpend 1 sig, extra witness limit + 4,096", &run_multi(&M { extra_w: MAX_EXTRA_WITNESS + 4_096, ..m() }).r);
}

/// 255 raw r1 signatures (33 KB lock field) with padding in witness 0.
#[test]
fn raw_255_with_padding() {
    let p = M { n_auth: 255, n_guard: 1, signers: 255, ..m() };
    ok_cycles("255 raw r1 signatures, pad 0 (control)", &run_multi(&p).r);
    ok_cycles("255 raw r1 signatures, pad 100,000", &run_multi(&M { pad_it: 100_000, ..p.clone() }).r);
    ok_cycles("255 raw r1 signatures, pad at the limit", &run_multi(&M { pad_it: MAX_RAW255_PAD, ..p.clone() }).r);
    clean_failure("255 raw r1 signatures, pad limit + 4,096", &run_multi(&M { pad_it: MAX_RAW255_PAD + 4_096, ..p }).r);
}

/// 255 of 255 passkey signatures: over the default heap from about 235 (-1).
#[test]
fn web_255_passes() {
    let p = M { n_auth: 255, n_guard: 1, signers: 255, web: true, ..m() };
    let o = run_multi(&p);
    println!("lock field = {} bytes, witness0 = {} bytes", o.lock_field_len, o.witness0_len);
    ok_cycles("255 WebAuthn signatures", &o.r);
    // control: 230, within the default heap too
    ok_cycles("230 WebAuthn signatures (control)", &run_multi(&M { signers: 230, ..p.clone() }).r);
    let o = run_multi(&M { tamper: Some(254), ..p.clone() });
    assert!(is_code(&o.r, 26), "{:?}", o.r);
    // padding up to the measured limit, and a clean refusal beyond it
    ok_cycles("255 WebAuthn signatures, pad at the limit", &run_multi(&M { pad_it: MAX_WEB255_PAD, ..p.clone() }).r);
    clean_failure("255 WebAuthn signatures, pad limit + 4,096", &run_multi(&M { pad_it: MAX_WEB255_PAD + 4_096, ..p }).r);
}

/// A quorum mixing passkey (0xFE) and raw r1 (17) signers, so auth_libecc runs many times in one
/// script, alternating the two shapes. Every size passes, and one byte changed in any signer is
/// refused.
#[test]
fn mixed_quorums_pass_and_any_bad_signer_is_refused() {
    for n in [2usize, 3, 16, 64, 255] {
        let p = M { n_auth: n, n_guard: 1, signers: n, mixed: true, ..m() };
        ok_cycles(&format!("{n} mixed signers"), &run_multi(&p).r);
        for t in [0, n / 2, n - 1] {
            let o = run_multi(&M { tamper: Some(t), ..p.clone() });
            assert!(is_code(&o.r, 26), "{n} mixed, signer {t} changed: {:?}", o.r);
        }
    }
    // Fewer signers than the set, the last ones signing (both parities first).
    for (n, s) in [(10usize, 7usize), (11, 4), (255, 128)] {
        ok_cycles(&format!("{s} of {n} mixed"), &run_multi(&M { n_auth: n, n_guard: 1, signers: s, mixed: true, ..m() }).r);
    }
}

/// Prints the limits (run on demand: `--ignored --nocapture`).
#[test]
#[ignore]
fn measure_limits() {
    let f = bisect(64_000, 4_000_000, |n| run_finalize(n).is_ok());
    println!("MEASURED Finalize pad (lock field): ok <= {f}");
    let w = bisect(70_000, 2_000_000, |n| run_multi(&M { pad_it: n, ..m() }).r.is_ok());
    println!("MEASURED MultiSpend 1 sig, witness0 input_type pad: ok <= {w}");
    let x = bisect(262_500, 3_000_000, |n| run_multi(&M { extra_w: n, ..m() }).r.is_ok());
    println!("MEASURED MultiSpend 1 sig, extra witness idx 1: ok <= {x}");
    let p = M { n_auth: 255, n_guard: 1, signers: 255, ..m() };
    let r = bisect(0, 2_000_000, |n| run_multi(&M { pad_it: n, ..p.clone() }).r.is_ok());
    println!("MEASURED 255 raw r1, witness0 input_type pad: ok <= {r}");
    let q = M { web: true, ..p };
    let o = run_multi(&q);
    println!("MEASURED 255 WebAuthn: {:?} (lock field {} bytes)", o.r, o.lock_field_len);
    if o.r.is_ok() {
        let w = bisect(0, 2_000_000, |n| run_multi(&M { pad_it: n, ..q.clone() }).r.is_ok());
        println!("MEASURED 255 WebAuthn, witness0 input_type pad: ok <= {w}");
    }
}
