//! Standard CKB sighash-all message, with the WitnessArgs.lock field zeroed to its
//! byte length except its first byte, the mode (so there is no per-variant
//! signature-offset logic, and a signature answers one mode only).
//! The clients reproduce this byte-for-byte: ui/src/core.ts::sighashAll and
//! sdk/scripts/lib.mjs::sighashAll (proven by tests/sighash_parity.rs).

extern crate alloc;
use alloc::vec;
use blake2b_ref::{Blake2b, Blake2bBuilder};
use ckb_std::ckb_constants::Source;
use ckb_std::ckb_types::{bytes::Bytes, packed::WitnessArgs, prelude::*};
use ckb_std::error::SysError;
use ckb_std::high_level::{load_input, load_script_hash, load_tx_hash, load_witness};

use crate::error::Error;

fn new_blake2b() -> Blake2b {
    Blake2bBuilder::new(32).personal(b"ckb-default-hash").build()
}

fn inputs_len() -> usize {
    let mut i = 0usize;
    while load_input(i, Source::Input).is_ok() {
        i += 1;
    }
    i
}

pub fn generate_sighash_all() -> Result<[u8; 32], Error> {
    let mut hasher = new_blake2b();
    hasher.update(&load_tx_hash()?);

    // (1) first witness of this script group, lock field zeroed to its length but for its
    // first byte, the mode. With the mode zeroed too, a signature given for a spend could be
    // framed again as a settings edit of the same length (tests/starter_refusals.rs,
    // holds_a_spend_signature_read_as_a_settings_edit). A spend's mode is 0: its message is the same.
    let witness0 = load_witness(0, Source::GroupInput)?;
    let wa = WitnessArgs::from_slice(&witness0).map_err(|_| Error::Encoding)?;
    let field = wa.lock().to_opt().map(|l| l.raw_data()).unwrap_or_default();
    let mut kept = vec![0u8; field.len()];
    if let Some(mode) = field.first() {
        kept[0] = *mode;
    }
    let zeroed = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(kept)).pack())
        .input_type(wa.input_type())
        .output_type(wa.output_type())
        .build();
    let zb = zeroed.as_bytes();
    hasher.update(&(zb.len() as u64).to_le_bytes());
    hasher.update(&zb);

    // (2) remaining witnesses in the same group.
    let mut i = 1usize;
    loop {
        match load_witness(i, Source::GroupInput) {
            Ok(w) => {
                hasher.update(&(w.len() as u64).to_le_bytes());
                hasher.update(&w);
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }

    // (3) witnesses whose index is >= number of inputs.
    let mut j = inputs_len();
    loop {
        match load_witness(j, Source::Input) {
            Ok(w) => {
                hasher.update(&(w.len() as u64).to_le_bytes());
                hasher.update(&w);
                j += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }

    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    Ok(out)
}

/// What every signature of this lock covers: the sighash bound to this lock's script hash,
/// blake2b(sighash ‖ script hash). The sighash covers only this group's witnesses, so two
/// accounts that list one key, whose first witnesses can be byte for byte the same, would
/// otherwise hash to the same message and one signature would open both
/// (tests/starter_refusals.rs).
pub fn bound_sighash() -> Result<[u8; 32], Error> {
    let mut bound = [0u8; 64];
    bound[..32].copy_from_slice(&generate_sighash_all()?);
    bound[32..].copy_from_slice(&load_script_hash()?);
    Ok(blake2b32(&bound))
}

pub fn blake2b32(data: &[u8]) -> [u8; 32] {
    let mut h = new_blake2b();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}
