//! CoBuild "clear-signing" variant (v1.5), documented + stubbed behind the
//! `cobuild` feature. The WitnessArgs path ships first.
//!
//! What changes when enabled:
//!  1. The witness becomes a `WitnessLayout` union (SighashAll{message, seal} /
//!     SighashAllOnly{seal}); our mode-tagged payload (schemas/LAYOUT.md) moves
//!     into the `seal`.
//!  2. The signing message becomes the CoBuild signing hash (blake2b over the
//!     Message hash + the tx signing payload), NOT sighash::generate_sighash_all.
//!     The Message carries typed Actions whose ScriptInfo lets the wallet render
//!     the human-readable intent ("Rotate guardians", "Burn 1,000 SPAM").
//!  3. spend.rs / recovery.rs then run UNCHANGED: only message derivation and
//!     witness framing differ, the policy layer is identical.
//!
//! Wire-up dependency when enabling:
//!   ckb-transaction-cobuild = { git = "https://github.com/cryptape/ckb-transaction-cobuild-poc" }

#![allow(dead_code)]

#[cfg(feature = "cobuild")]
use crate::error::Error;

/// Seam: when `cobuild` is enabled, return the CoBuild signing hash here and have
/// spend.rs / recovery.rs call this instead of sighash::generate_sighash_all.
#[cfg(feature = "cobuild")]
pub fn cobuild_signing_hash() -> Result<[u8; 32], Error> {
    // TODO(cobuild): parse WitnessLayout::SighashAll, hash the Message, combine
    // with the tx signing payload per the CoBuild RFC.
    Err(Error::BadWitness)
}
