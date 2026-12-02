//! STARTER PATH (README.md, starter addresses): an address taken from one passkey,
//! with no Config Cell, so making an account costs nothing and needs nobody.
//!
//!   lock.args = 0x01 ‖ algo (1) ‖ blake160(pubkey) (20)   = 22 bytes
//!
//! One signature by that key over blake2b(sighash ‖ this lock's script hash) spends
//! (witness mode 0, index 0).
//! There is no cap, no multi-signature, no recovery: a starter key is never
//! revoked, like any single-key address. To be protected by guardians the funds
//! move to a guarded account (32-byte args, main.rs), which is an ordinary starter
//! spend whose outputs are that account's Config Cell and value cells.
//!
//! The only algorithm is the WebAuthn passkey (0xFE), verified by the same code
//! as a guarded account's passkey, through auth_libecc (lib.rs, AUTH_LIBECC_ID).

use ckb_std::ckb_constants::Source;
use ckb_std::high_level::load_witness_args;

use crate::error::Error;
use crate::layout::WitnessView;
use crate::{sighash, verify_auth, ALGO_WEBAUTHN, AUTH_LIBECC_ID};

pub const STARTER_MODE: u8 = 0x01;
pub const STARTER_ARGS_LEN: usize = 22;

/// Whether these args are a starter address's (the mode byte and the length both).
pub fn is_starter(args: &[u8]) -> bool {
    args.len() == STARTER_ARGS_LEN && args[0] == STARTER_MODE
}

pub fn verify_starter(args: &[u8]) -> Result<(), Error> {
    let algo = args[1];
    if algo != ALGO_WEBAUTHN {
        return Err(Error::BadArgs);
    }
    let wa = load_witness_args(0, Source::GroupInput)?;
    let lock = wa.lock().to_opt().ok_or(Error::WitnessMissing)?;
    let lock_bytes = lock.raw_data();
    // Bound to this address, like every signature of this lock (sighash::bound_sighash).
    let message = sighash::bound_sighash()?;
    match WitnessView::parse(&lock_bytes)? {
        WitnessView::Spend { auth_index: 0, signature } => verify_auth(algo, &args[2..22], &AUTH_LIBECC_ID, signature, &message),
        // Any other index, and every other mode (recovery, config edit, multi-spend), is not a starter's.
        _ => Err(Error::BadWitness),
    }
}
