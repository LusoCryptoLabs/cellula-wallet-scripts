//! Smart-account lock. One lock guards both the account's value cells and its
//! TYPE_ID Config Cell (the authenticator registry). The dispatch is purely
//! structural: if the Config Cell is among this group's INPUTS the tx is a
//! recovery/rotation (M-of-N guardians + relative-block timelock); otherwise it
//! is an ordinary spend (1-of-N daily authenticator + per-tx cap).
//!
//!   lock.args = account_id = the Config Cell's TYPE-SCRIPT HASH (unique via
//!   TYPE_ID), so the address is stable across every key rotation.
//!
//! A starter address (22-byte args from one passkey, no Config Cell) is the other
//! kind: see starter.rs.
//!
//! See schemas/LAYOUT.md for the Config + witness byte layout.

#![no_std]

use ckb_std::ckb_constants::Source;
use ckb_std::ckb_types::{bytes::Bytes, prelude::*};
use ckb_std::error::SysError;
use ckb_std::high_level::{
    load_cell_capacity, load_cell_data, load_cell_lock_hash, load_cell_type, load_cell_type_hash, load_script,
    load_script_hash,
};

#[cfg(feature = "cobuild")]
mod cobuild; // off-by-default v1.5 CoBuild seam; the shipped lock is the WitnessArgs path
mod error;
mod layout;
mod recovery;
mod sighash;
mod spend;
mod starter;
mod webauthn;
#[cfg(feature = "fuzz-api")]
pub mod fuzz_api;

#[cfg(all(feature = "ckb-auth", feature = "fuzz-accept-signatures"))]
compile_error!("fuzz-accept-signatures takes every signature as valid: never with ckb-auth");

use error::Error;

// The ckb-auth library is now named per-authenticator (Auth.auth_code_hash),
// pinned by data hash, so one account can mix secp256k1 (the `auth` binary) and
// passkey/r1 (the `auth_libecc` binary). No global constant.


pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(err) => err as i8,
    }
}

fn run() -> Result<(), Error> {
    let args: Bytes = load_script()?.args().unpack();
    if starter::is_starter(&args) {
        return starter::verify_starter(&args);
    }
    let id = account_id(&args)?;
    match config_in_group_inputs(&id)? {
        None => spend::verify_spend(&id),
        Some(in_idx) => recovery::verify_recovery(&id, in_idx),
    }
}

fn account_id(args: &[u8]) -> Result<[u8; 32], Error> {
    if args.len() != 32 {
        return Err(Error::BadArgs);
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(args);
    Ok(id)
}

/// TYPE_ID's code hash: "TYPE_ID" in ASCII, right-aligned in 32 bytes.
const TYPE_ID_CODE_HASH: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x54, 0x59, 0x50,
    0x45, 0x5f, 0x49, 0x44,
];

/// The Config Cell is unique, and so unforgeable, only because its type is TYPE_ID: under any
/// other type a second cell with the same type hash could be made, listing other keys. Every
/// account the cellula wallet makes uses TYPE_ID; an account made otherwise is refused here
/// rather than left open.
fn ensure_type_id(index: usize, source: Source) -> Result<(), Error> {
    let script = load_cell_type(index, source)?.ok_or(Error::ConfigNotTypeId)?;
    if script.code_hash().raw_data().as_ref() != TYPE_ID_CODE_HASH
        || script.hash_type().as_slice() != [1u8]
    {
        return Err(Error::ConfigNotTypeId);
    }
    Ok(())
}

fn config_in_group_inputs(id: &[u8; 32]) -> Result<Option<usize>, Error> {
    let mut i = 0usize;
    loop {
        match load_cell_type_hash(i, Source::GroupInput) {
            Ok(Some(h)) if &h == id => {
                ensure_type_id(i, Source::GroupInput)?;
                return Ok(Some(i));
            }
            Ok(_) => i += 1,
            Err(SysError::IndexOutOfBound) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Bind to the single Config Cell among cell_deps (type_hash == account_id).
pub fn find_config_dep(id: &[u8; 32]) -> Result<usize, Error> {
    find_unique_type(id, Source::CellDep, Error::ConfigNotFound, Error::ConfigNotUnique)
}

/// The single output Config Cell (post-mutation registry).
pub fn find_config_output(id: &[u8; 32]) -> Result<usize, Error> {
    find_unique_type(id, Source::Output, Error::PolicyViolation, Error::NotOneInOneOut)
}

fn find_unique_type(id: &[u8; 32], source: Source, none: Error, dup: Error) -> Result<usize, Error> {
    let mut found = None;
    let mut i = 0usize;
    loop {
        match load_cell_type_hash(i, source) {
            Ok(Some(h)) if &h == id => {
                ensure_type_id(i, source)?;
                if found.is_some() {
                    return Err(dup);
                }
                found = Some(i);
                i += 1;
            }
            Ok(_) => i += 1,
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    found.ok_or(none)
}

/// What a per-transaction cap is held to: the larger of what goes to other locks and what the
/// account loses (the capacity of its own inputs, this script group, less what comes back to it).
/// A fee is lost as a payment is: counting only outputs to other locks would let a capped key put the
/// whole balance into the fee. The larger of the two, so nothing the outputs-only
/// count refused is let through. Consolidating, change and cells kept under the account cost only
/// their fee.
pub fn account_outflow() -> Result<u64, Error> {
    Ok(outflow_to_others()?.max(account_loss()?).max(tx_fee()?))
}

/// The whole transaction's fee: every input's capacity less every output's. A capped key that
/// spends the account's cell beside a cell that opens for the account's presence (an Omnilock cell
/// set to owner-lock mode, a proxy lock) can leave that cell's CKB to the miner, which neither
/// the outputs to others nor the account's own loss count.
pub fn tx_fee() -> Result<u64, Error> {
    let mut total_in = 0u64;
    let mut i = 0usize;
    loop {
        match load_cell_capacity(i, Source::Input) {
            Ok(c) => {
                total_in = total_in.saturating_add(c);
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let mut total_out = 0u64;
    let mut i = 0usize;
    loop {
        match load_cell_capacity(i, Source::Output) {
            Ok(c) => {
                total_out = total_out.saturating_add(c);
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(total_in.saturating_sub(total_out))
}

/// Sum of output capacity going to locks OTHER than this account.
pub fn outflow_to_others() -> Result<u64, Error> {
    let self_lock = load_script_hash()?;
    let mut sum = 0u64;
    let mut i = 0usize;
    loop {
        match load_cell_lock_hash(i, Source::Output) {
            Ok(h) => {
                if h != self_lock {
                    sum = sum.saturating_add(load_cell_capacity(i, Source::Output)?);
                }
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(sum)
}

/// The capacity of the account's own inputs less what comes back to it as plain cells.
fn account_loss() -> Result<u64, Error> {
    let self_lock = load_script_hash()?;
    let mut spent = 0u64;
    let mut i = 0usize;
    loop {
        match load_cell_capacity(i, Source::GroupInput) {
            Ok(c) => {
                spent = spent.saturating_add(c);
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let mut back = 0u64;
    let mut i = 0usize;
    loop {
        match load_cell_lock_hash(i, Source::Output) {
            Ok(h) => {
                // Only a plain cell comes back: a type or data put on the account's change is the
                // capped key's choice, not the owner's, and a type can keep the owner from spending
                // it (ransom-type, tests/capped_change.rs).
                if h == self_lock && load_cell_type_hash(i, Source::Output)?.is_none() && load_cell_data(i, Source::Output)?.is_empty() {
                    back = back.saturating_add(load_cell_capacity(i, Source::Output)?);
                }
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(spent.saturating_sub(back))
}

/// A capped key moves plain CKB only. The cap counts capacity, so a token, a mint right or the
/// interest of a Nervos DAO cell would pass under it: a typed cell among the account's inputs, or
/// any typed output, is refused for a capped signer. An uncapped key is not held to this.
///
pub fn require_plain_ckb() -> Result<(), Error> {
    let mut i = 0usize;
    loop {
        match load_cell_type_hash(i, Source::GroupInput) {
            Ok(None) => {
                if !load_cell_data(i, Source::GroupInput)?.is_empty() {
                    return Err(Error::CappedTypedCell);
                }
                i += 1;
            }
            Ok(Some(_)) => return Err(Error::CappedTypedCell),
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let mut i = 0usize;
    loop {
        match load_cell_type_hash(i, Source::Output) {
            Ok(None) => i += 1,
            Ok(Some(_)) => return Err(Error::CappedTypedCell),
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Authenticator algo_id meaning "WebAuthn (passkey) over secp256r1", handled by
/// the lock (see webauthn.rs), not passed to ckb-auth directly.
pub const ALGO_WEBAUTHN: u8 = 0xFE;
/// ckb-auth's secp256r1: auth_libecc hashes the 32-byte message with SHA-256, then verifies.
const ALGO_SECP256R1: u8 = 15;
const ALGO_SECP256R1_RAW: u8 = 17;
/// ckb-auth's OwnerLock: passes with no signature when an input's lock hash starts with the record's
/// 20 bytes. Never a verifier for an account.
pub const ALGO_OWNER_LOCK: u8 = 0xFC;

/// auth_libecc as records and starter addresses name it: the data hash of the file first deployed,
/// from nervosnetwork/ckb-auth 7c207fb. It never changes, so no record has to.
pub const AUTH_LIBECC_ID: [u8; 32] = [
    0x6f, 0x38, 0x63, 0x54, 0x27, 0x99, 0xac, 0xc1, 0xaa, 0x85, 0x8f, 0x51, 0xce, 0xaa, 0x90, 0x19,
    0xe9, 0x16, 0xad, 0xc4, 0x92, 0x0f, 0x66, 0x58, 0xd0, 0x1f, 0xce, 0x29, 0xce, 0x85, 0x44, 0x54,
];
/// The auth_libecc bytes this build loads for AUTH_LIBECC_ID, by data hash. A new ckb-auth release
/// is a new library cell and a lock upgraded in place with this constant changed; records keep
/// naming AUTH_LIBECC_ID, and the old library cell can then be consumed once no transaction
/// needs it.
#[cfg(feature = "ckb-auth")]
const AUTH_LIBECC_CODE: [u8; 32] = AUTH_LIBECC_ID;

/// The data hash of the library to load for a record's `auth_code_hash`.
#[cfg(feature = "ckb-auth")]
fn library_to_load(auth_code_hash: &[u8]) -> &[u8] {
    if auth_code_hash == AUTH_LIBECC_ID {
        &AUTH_LIBECC_CODE
    } else {
        auth_code_hash
    }
}

/// What a Finalize or a ConfigEdit may write: a record this lock can verify with (a record
/// with an id nothing verifies could be written and never sign). A record
/// naming auth_libecc uses an algorithm that library verifies: the passkey (0xFE, webauthn.rs), 15 or
/// 17. A record naming another ckb-auth library uses one of ckb-auth's other ids, 0 to 14. So 0xFC
/// (OwnerLock), 16 and any id ckb-auth does not define are refused, as is a P-256 id under a library
/// that is not auth_libecc. Records already in a settings cell are read as before.
pub fn check_writable(algo_id: u8, auth_code_hash: &[u8]) -> Result<(), Error> {
    let ok = if auth_code_hash == AUTH_LIBECC_ID {
        matches!(algo_id, ALGO_WEBAUTHN | ALGO_SECP256R1 | ALGO_SECP256R1_RAW)
    } else {
        algo_id < ALGO_SECP256R1
    };
    if ok {
        Ok(())
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

/// Verify an authenticator's signature. For a WebAuthn passkey (algo 0xFE) the
/// lock reconstructs the ES256-signed digest and checks the challenge, then
/// verifies the P-256 signature via auth_libecc. Otherwise the ckb-auth library
/// (pinned by `auth_code_hash`) verifies directly.
#[cfg(feature = "ckb-auth")]
pub fn verify_auth(algo_id: u8, auth_hash: &[u8], auth_code_hash: &[u8], signature: &[u8], message: &[u8; 32]) -> Result<(), Error> {
    // ckb-auth's OwnerLock accepts when an input's lock hash starts with the record's 20 bytes, with
    // no signature at all: a record that names it, committed by a quorum, would let anyone spend
    // without a signature. Refused for every record, old or new.
    if algo_id == ALGO_OWNER_LOCK {
        return Err(Error::UnsupportedAlgorithm);
    }
    if algo_id == ALGO_WEBAUTHN {
        let wa = webauthn::parse(signature)?;
        // the authenticator must have actually verified the user (User Present + Verified).
        webauthn::require_user_verified(wa.auth_data)?;
        // the passkey must have signed THIS tx's sighash as its challenge.
        if webauthn::challenge(wa.client_data)? != *message {
            return Err(Error::AuthFailed);
        }
        // digest = SHA256(authenticatorData ‖ SHA256(clientDataJSON)), the bytes ES256 signed.
        let cdh = webauthn::sha256(wa.client_data);
        let digest = webauthn::sha256_concat(wa.auth_data, &cdh);
        let mut sig17 = [0u8; 128]; // auth_libecc algo-17 field: pubkey(64) ‖ sig(64)
        sig17[..64].copy_from_slice(wa.pubkey64);
        sig17[64..].copy_from_slice(wa.sig64);
        return ckb_auth_call(ALGO_SECP256R1_RAW, auth_hash, auth_code_hash, &sig17, &digest);
    }
    ckb_auth_call(algo_id, auth_hash, auth_code_hash, signature, message)
}

#[cfg(feature = "ckb-auth")]
fn ckb_auth_call(algo_id: u8, auth_hash: &[u8], auth_code_hash: &[u8], signature: &[u8], message: &[u8; 32]) -> Result<(), Error> {
    use ckb_auth_rs::{ckb_auth, AuthAlgorithmIdType, CkbAuthType, CkbEntryType, EntryCategoryType};
    use ckb_std::ckb_types::core::ScriptHashType;
    // Only ids ckb-auth defines reach its TryFrom, which transmutes: 16 is in its range and is no
    // variant. 0xFC was refused by verify_auth.
    if !(algo_id <= ALGO_SECP256R1 || algo_id == ALGO_SECP256R1_RAW) {
        return Err(Error::AuthFailed);
    }
    let mut pubkey_hash = [0u8; 20];
    pubkey_hash.copy_from_slice(auth_hash);
    let mut code_hash = [0u8; 32];
    code_hash.copy_from_slice(library_to_load(auth_code_hash));
    let id = CkbAuthType {
        algorithm_id: AuthAlgorithmIdType::try_from(algo_id).map_err(|_| Error::AuthFailed)?,
        pubkey_hash,
    };
    let entry = CkbEntryType {
        code_hash,
        hash_type: ScriptHashType::Data1, // auth lib pinned by data hash
        entry_category: EntryCategoryType::DynamicLibrary,
    };
    ckb_auth(&entry, &id, signature, message).map_err(|_| Error::AuthFailed)
}

/// Safe fallback when ckb-auth is not linked: REJECT every signature. This makes
/// the no-signature Finalize path testable without the git dep, and never lets an
/// unverified signature pass.
#[cfg(all(not(feature = "ckb-auth"), not(feature = "fuzz-accept-signatures")))]
pub fn verify_auth(_algo_id: u8, _auth_hash: &[u8], _auth_code_hash: &[u8], _signature: &[u8], _message: &[u8; 32]) -> Result<(), Error> {
    Err(Error::AuthFailed)
}

/// Fuzzing only (fuzz/README.md): the checks verify_auth makes before ckb-auth, then every signature
/// is taken as valid, so a fuzzer reaches the cap, the quorum count and the rules after them. A
/// passkey's challenge is decoded but not compared: a fuzzer cannot produce the sighash.
#[cfg(all(not(feature = "ckb-auth"), feature = "fuzz-accept-signatures"))]
pub fn verify_auth(algo_id: u8, _auth_hash: &[u8], _auth_code_hash: &[u8], signature: &[u8], _message: &[u8; 32]) -> Result<(), Error> {
    if algo_id == ALGO_OWNER_LOCK {
        return Err(Error::UnsupportedAlgorithm);
    }
    if algo_id == ALGO_WEBAUTHN {
        let wa = webauthn::parse(signature)?;
        webauthn::require_user_verified(wa.auth_data)?;
        webauthn::challenge(wa.client_data)?;
        let cdh = webauthn::sha256(wa.client_data);
        let _digest = webauthn::sha256_concat(wa.auth_data, &cdh);
        return Ok(());
    }
    if !(algo_id <= ALGO_SECP256R1 || algo_id == ALGO_SECP256R1_RAW) {
        return Err(Error::AuthFailed);
    }
    Ok(())
}
