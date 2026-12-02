//! RECOVERY PATH: the Config Cell itself is consumed. This is the ONLY way the
//! authenticator set changes, gated by M-of-N guardians + a relative-block
//! timelock with an owner-veto Cancel.
//!
//!   Propose (M guardians)             -> set pending_root, registry unchanged
//!   Cancel  (any 1 daily key, anytime)-> clear pending, reset the since clock
//!   Finalize (since >= recovery_delay)-> apply the announced new authenticators
//!
//! A daily authenticator can Cancel (veto) but never Propose or Finalize. That
//! asymmetry is the safety argument for capped, low-trust authenticators (e.g. a
//! Magic email login).

use ckb_std::ckb_constants::Source;
use ckb_std::error::SysError;
use ckb_std::high_level::{
    load_cell_capacity, load_cell_data, load_cell_lock_hash, load_cell_type_hash, load_input_since, load_script_hash,
    load_witness_args,
};

use crate::error::Error;
use crate::layout::{ConfigView, SigList, WitnessView};
use crate::sighash::{blake2b32, bound_sighash};
use crate::{check_writable, find_config_output, verify_auth};

/// The most a recovery step may take from the Config Cell's capacity: its fee. The steps are paid
/// from the cell itself (a new device and a guardian may hold nothing), and Finalize is signed by
/// nobody, so without a bound whoever finalizes could take the cell's spare capacity.
/// 0.01 CKB; the cellula wallet pays 0.001.
const MAX_RECOVERY_FEE: u64 = 1_000_000;

/// The longest recovery delay a ConfigEdit may write: about ten years of blocks at 8 s. The since
/// field can carry up to 2^56 blocks, which no one will wait for, so a delay that large is a
/// recovery that never opens.
pub const MAX_RECOVERY_DELAY: u64 = 40_000_000;

pub fn verify_recovery(id: &[u8; 32], in_idx: usize) -> Result<(), Error> {
    // The Config Cell travels alone. The lock runs once for the whole group and these rules
    // look only at the Config Cell, so a value cell of the account riding along would be spent
    // under them: by guardians in a Propose, with no delay and no veto, or by anyone at all in
    // a Finalize, which nobody signs. Found 2026-10-08 (tests/recovery_group.rs).
    if in_idx != 0 {
        return Err(Error::NotOneInOneOut);
    }
    match load_cell_capacity(1, Source::GroupInput) {
        Err(SysError::IndexOutOfBound) => {}
        Ok(_) => return Err(Error::NotOneInOneOut),
        Err(e) => return Err(e.into()),
    }
    let in_bytes = load_cell_data(in_idx, Source::GroupInput)?;
    let in_cfg = ConfigView::parse(&in_bytes)?;
    let out_idx = find_config_output(id)?;
    // The rebuilt Config Cell is output 0, as every builder places it. A decoy at output 0 with the
    // real Config at a later index would show a signer one set and commit another.
    //
    if out_idx != 0 {
        return Err(Error::PolicyViolation);
    }
    let out_bytes = load_cell_data(out_idx, Source::Output)?;
    let out_cfg = ConfigView::parse(&out_bytes)?;

    // Lock continuity: the rebuilt Config Cell must stay under THIS lock, or a
    // recovery could move the registry to another lock (the type script only
    // preserves identity, not ownership).
    if load_cell_lock_hash(out_idx, Source::Output)? != load_script_hash()? {
        return Err(Error::PolicyViolation);
    }
    // And it keeps its capacity, less at most a fee.
    let in_cap = load_cell_capacity(in_idx, Source::GroupInput)?;
    let out_cap = load_cell_capacity(out_idx, Source::Output)?;
    if out_cap < in_cap.saturating_sub(MAX_RECOVERY_FEE) {
        return Err(Error::ConfigCapacityTaken);
    }
    // Beyond the Config Cell, one plain cell of one lock may ride along to pay the fee. The Config
    // Cell is an input under this account's lock in every recovery step, and some scripts take
    // "an input with lock L is present" for L's owner: with the rest of the transaction free, a
    // finalizer (no signature), a guardian quorum or a capped key's Cancel could mint the account's
    // token or take a cell delegated to the account.
    check_payer(id, in_cap, out_cap)?;

    let wa = load_witness_args(0, Source::GroupInput)?;
    let lock = wa.lock().to_opt().ok_or(Error::WitnessMissing)?;
    let lock_bytes = lock.raw_data();
    // Bound to this account (sighash::bound_sighash): a guardian's or owner's signature opens no
    // other account that lists the same key.
    let message = bound_sighash()?;

    match WitnessView::parse(&lock_bytes)? {
        // Propose: only `pending` appears; auths, guardians and header unchanged.
        WitnessView::Propose(sigs) => {
            // A proposal never takes from the Config Cell: guardians may propose again while one is
            // pending, and if each step took its fee from the cell, 1,000 of them would empty the spare
            // the owner's Cancel is paid from. The guardians
            // pay their own fee, through a payer cell.
            if out_cap < in_cap {
                return Err(Error::ConfigCapacityTaken);
            }
            verify_quorum(&in_cfg, Set::Guardians, in_cfg.recovery_threshold(), &sigs, &message)?;
            need(header_eq(&in_cfg, &out_cfg))?;
            need(out_cfg.auths_region() == in_cfg.auths_region())?;
            need(out_cfg.guards_region() == in_cfg.guards_region())?;
            need(out_cfg.pending_present())?;
        }
        // Cancel: only `pending` clears; everything else unchanged. Only a recovery under way is
        // stopped: with none, a stop would only respend the settings cell, which any key could do
        // at will.
        WitnessView::Cancel(sigs) => {
            if !in_cfg.pending_present() {
                return Err(Error::PendingMissing);
            }
            // Only a key without a cap can stop a recovery. A capped key (a low-trust email login)
            // left in the set after the owner's key is lost could otherwise veto every recovery for
            // good and keep spending up to its cap.
            let uncapped = verify_quorum(&in_cfg, Set::Authenticators, 1, &sigs, &message)?;
            if !uncapped {
                return Err(Error::CappedVeto);
            }
            need(header_eq(&in_cfg, &out_cfg))?;
            need(out_cfg.auths_region() == in_cfg.auths_region())?;
            need(out_cfg.guards_region() == in_cfg.guards_region())?;
            need(!out_cfg.pending_present())?;
        }
        // Finalize: only authenticators change (to the committed set) and pending
        // clears; guardians and header are pinned so the permissionless finalizer
        // cannot rewrite anything pending_root did not commit.
        WitnessView::Finalize { new_auths_region } => {
            if !in_cfg.pending_present() {
                return Err(Error::PendingMissing);
            }
            let since = load_input_since(in_idx, Source::GroupInput)?;
            require_relative_block_since(since, in_cfg.recovery_delay())?;
            if blake2b32(new_auths_region).as_slice() != in_cfg.pending_root() {
                return Err(Error::PendingMismatch);
            }
            need(header_eq(&in_cfg, &out_cfg))?;
            need(out_cfg.guards_region() == in_cfg.guards_region())?;
            need(out_cfg.auths_region() == new_auths_region)?;
            need(!out_cfg.pending_present())?;
            // A committed key is verified by the library its record names. A quorum may name any new
            // key, but only through a library the account already uses: one it deployed itself would
            // accept any signature.
            for i in 0..out_cfg.n_auth() {
                let rec = out_cfg.auth(i).ok_or(Error::PolicyViolation)?;
                if !library_known(&in_cfg, rec.auth_code_hash()) {
                    return Err(Error::UnknownAuthLibrary);
                }
                // and one this lock can verify with (lib.rs, check_writable): 39 otherwise.
                check_writable(rec.algo_id(), rec.auth_code_hash())?;
            }
        }
        // ConfigEdit: owner-authorized edit of guardians + recovery params. PINS the
        // authenticator set/caps, spend_threshold and version. Authorized by as many
        // authenticators as a spend needs, one of them UNLIMITED-cap, so a capped low-trust
        // key can never edit config or raise its own cap, and one key of an M-of-N account
        // cannot name itself guardian with no delay and take the account.
        // This is the ONLY non-recovery way to change guardians/recovery_threshold/
        // recovery_delay. A recovery under way is stopped by it (the output has none
        // pending), so the owner can remove hostile guardians in the same transaction.
        WitnessView::ConfigEdit(sigs) => {
            need(!out_cfg.pending_present())?;
            need(in_cfg.version() == out_cfg.version())?;
            need(in_cfg.spend_threshold() == out_cfg.spend_threshold())?;
            // The key set can only tighten: a key can be dropped and a cap lowered, never a key
            // added or a cap raised. The owner can so remove a stolen capped key, which a Cancel
            // veto would otherwise keep in the set for good.
            need(auths_only_tighten(&in_cfg, &out_cfg))?;
            // The delay is the veto window of every later recovery: it can be lengthened, never
            // shortened, and never past a bound that no one will wait.
            let (d_in, d_out) = (in_cfg.recovery_delay(), out_cfg.recovery_delay());
            need(d_out == d_in || (d_out > d_in && d_out <= MAX_RECOVERY_DELAY))?;
            // recovery must stay satisfiable (1 <= threshold <= n_guard).
            let m = out_cfg.recovery_threshold() as usize;
            need(m >= 1 && m <= out_cfg.n_guard())?;
            // A guardian is verified by the library its record names: only one the account already
            // uses, so a guardian nobody can sign, or a verifier that accepts anything, cannot be
            // written.
            for i in 0..out_cfg.n_guard() {
                let rec = out_cfg.guardian(i).ok_or(Error::PolicyViolation)?;
                if !library_known(&in_cfg, rec.auth_code_hash()) {
                    return Err(Error::UnknownAuthLibrary);
                }
                // and one this lock can verify with (lib.rs, check_writable): 39 otherwise.
                check_writable(rec.algo_id(), rec.auth_code_hash())?;
            }
            // spend_threshold distinct valid signatures, at least one from an unlimited-cap
            // authenticator.
            let n = in_cfg.n_auth();
            let mut seen = [false; 256];
            let mut owner_signed = false;
            let mut count: u8 = 0;
            for k in 0..sigs.len() {
                let (idx, sig) = sigs.get(k)?;
                if idx as usize >= n || seen[idx as usize] {
                    return Err(Error::QuorumNotMet);
                }
                seen[idx as usize] = true;
                let auth = in_cfg.auth(idx as usize).ok_or(Error::QuorumNotMet)?;
                verify_auth(auth.algo_id(), auth.auth_hash(), auth.auth_code_hash(), sig, &message)?;
                if auth.per_tx_cap() == 0 {
                    owner_signed = true;
                }
                count = count.saturating_add(1);
            }
            if count < in_cfg.spend_threshold() {
                return Err(Error::QuorumNotMet);
            }
            need(owner_signed)?;
        }
        WitnessView::Spend { .. } | WitnessView::MultiSpend(_) => return Err(Error::BadWitness),
    }
    Ok(())
}

// Which set a quorum is drawn from.
#[derive(Clone, Copy)]
enum Set {
    Guardians,
    Authenticators,
}

/// Verifies a quorum and says whether one of the signers is a key without a cap (always false for
/// guardians, which carry no cap).
fn verify_quorum(
    cfg: &ConfigView,
    set: Set,
    threshold: u8,
    sigs: &SigList,
    message: &[u8; 32],
) -> Result<bool, Error> {
    let n = match set {
        Set::Guardians => cfg.n_guard(),
        Set::Authenticators => cfg.n_auth(),
    };
    let mut seen = [false; 256];
    let mut count: u8 = 0;
    let mut uncapped = false;
    for k in 0..sigs.len() {
        let (idx, sig) = sigs.get(k)?;
        if idx as usize >= n || seen[idx as usize] {
            return Err(Error::QuorumNotMet);
        }
        seen[idx as usize] = true;
        let auth = match set {
            Set::Guardians => cfg.guardian(idx as usize),
            Set::Authenticators => cfg.auth(idx as usize),
        }
        .ok_or(Error::QuorumNotMet)?;
        verify_auth(auth.algo_id(), auth.auth_hash(), auth.auth_code_hash(), sig, message)?;
        if matches!(set, Set::Authenticators) && auth.per_tx_cap() == 0 {
            uncapped = true;
        }
        count = count.saturating_add(1);
    }
    if count >= threshold {
        Ok(uncapped)
    } else {
        Err(Error::QuorumNotMet)
    }
}

/// Beyond the Config Cell (input in the account's group, output 0), a recovery step moves at most
/// one cell each way: a payer's, plain (no type, no data), returned under the same lock, less at
/// most a fee. The step's whole fee, the Config Cell's share and the payer's, stays within
/// MAX_RECOVERY_FEE. Guardians pay their own fee this way, and the owner can pay a Cancel from a
/// cell of another lock, without the step opening anything else for the account's presence.
fn check_payer(id: &[u8; 32], cfg_in_cap: u64, cfg_out_cap: u64) -> Result<(), Error> {
    let self_lock = load_script_hash()?;
    let mut extra_in: Option<(u64, [u8; 32])> = None;
    let mut i = 0usize;
    loop {
        match load_cell_lock_hash(i, Source::Input) {
            Ok(h) => {
                let is_config = h == self_lock && load_cell_type_hash(i, Source::Input)?.map_or(false, |t| &t == id);
                if !is_config {
                    if extra_in.is_some() {
                        return Err(Error::BadPayer);
                    }
                    if load_cell_type_hash(i, Source::Input)?.is_some() || !load_cell_data(i, Source::Input)?.is_empty() {
                        return Err(Error::BadPayer);
                    }
                    extra_in = Some((load_cell_capacity(i, Source::Input)?, h));
                }
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let mut extra_out: Option<(u64, [u8; 32])> = None;
    let mut j = 1usize; // output 0 is the Config Cell (verify_recovery)
    loop {
        match load_cell_lock_hash(j, Source::Output) {
            Ok(h) => {
                if extra_out.is_some() {
                    return Err(Error::BadPayer);
                }
                if load_cell_type_hash(j, Source::Output)?.is_some() || !load_cell_data(j, Source::Output)?.is_empty() {
                    return Err(Error::BadPayer);
                }
                extra_out = Some((load_cell_capacity(j, Source::Output)?, h));
                j += 1;
            }
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }
    match (extra_in, extra_out) {
        (None, None) => Ok(()),
        (Some((cap_in, lock_in)), Some((cap_out, lock_out))) => {
            if lock_in != lock_out || cap_out < cap_in.saturating_sub(MAX_RECOVERY_FEE) {
                return Err(Error::BadPayer);
            }
            let total_in = cfg_in_cap.saturating_add(cap_in);
            let total_out = cfg_out_cap.saturating_add(cap_out);
            if total_in.saturating_sub(total_out) > MAX_RECOVERY_FEE {
                return Err(Error::ConfigCapacityTaken);
            }
            Ok(())
        }
        _ => Err(Error::BadPayer),
    }
}

/// Enforce a RELATIVE block-number `since`: bit63 set (relative), metric bits
/// 62..61 == 00 (block number), value >= the configured delay.
fn require_relative_block_since(since: u64, delay: u64) -> Result<(), Error> {
    let flags = since >> 56;
    let value = since & 0x00ff_ffff_ffff_ffff;
    if flags & 0x80 == 0 || flags & 0x60 != 0 || value < delay {
        return Err(Error::TimelockNotMet);
    }
    Ok(())
}

/// Header fields that no recovery transition may change (only auths/pending move).
fn header_eq(a: &ConfigView, b: &ConfigView) -> bool {
    a.version() == b.version()
        && a.spend_threshold() == b.spend_threshold()
        && a.recovery_threshold() == b.recovery_threshold()
        && a.recovery_delay() == b.recovery_delay()
}

fn need(cond: bool) -> Result<(), Error> {
    if cond {
        Ok(())
    } else {
        Err(Error::PolicyViolation)
    }
}

/// Whether `code_hash` is a library the account already uses, for any authenticator or guardian.
fn library_known(cfg: &ConfigView, code_hash: &[u8]) -> bool {
    for i in 0..cfg.n_auth() {
        if cfg.auth(i).map_or(false, |a| a.auth_code_hash() == code_hash) {
            return true;
        }
    }
    for i in 0..cfg.n_guard() {
        if cfg.guardian(i).map_or(false, |g| g.auth_code_hash() == code_hash) {
            return true;
        }
    }
    false
}

/// ConfigEdit may only TIGHTEN the authenticator set: drop keys and lower caps, never add a key,
/// change a key, or raise a cap (0 = unlimited counts as highest). Order is kept. Keys are unique
/// per set (parse), so a greedy in-order match is exact.
fn auths_only_tighten(a: &ConfigView, b: &ConfigView) -> bool {
    let mut j = 0usize;
    for i in 0..a.n_auth() {
        if j >= b.n_auth() {
            break;
        }
        let (x, y) = match (a.auth(i), b.auth(j)) {
            (Some(x), Some(y)) => (x, y),
            _ => return false,
        };
        let same = x.algo_id() == y.algo_id() && x.auth_hash() == y.auth_hash() && x.auth_code_hash() == y.auth_code_hash();
        let cap_ok = if x.per_tx_cap() == y.per_tx_cap() {
            true
        } else if y.per_tx_cap() == 0 {
            false // 0 is unlimited: never raised to it
        } else {
            x.per_tx_cap() == 0 || y.per_tx_cap() < x.per_tx_cap()
        };
        if same && cap_ok {
            j += 1;
        }
    }
    j == b.n_auth()
}
