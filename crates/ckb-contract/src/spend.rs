//! SPEND PATH: M-of-N daily spend. The single-sig witness (mode 0) is the 1-of-N
//! case; mode 5 (MultiSpend) carries a SigList for spend_threshold > 1. Either way,
//! verify the authenticator(s) over the bound sighash and enforce the per-tx cap
//! against what the account loses, fee included (main.rs, account_outflow).

use ckb_std::ckb_constants::Source;
use ckb_std::high_level::{load_cell_data, load_cell_lock_hash, load_script_hash, load_witness_args};

use crate::error::Error;
use crate::layout::{ConfigView, WitnessView};
use crate::{account_outflow, find_config_dep, require_plain_ckb, sighash, verify_auth};

pub fn verify_spend(id: &[u8; 32]) -> Result<(), Error> {
    // (1) Bind to the authentic Config Cell (type_hash == account_id, cannot be swapped), kept
    // under this account's own lock: one under any other lock changes without this lock running,
    // so whoever holds that lock could rewrite the keys of an account listing someone else's
    // passkey (the decoy in tests/starter_refusals.rs).
    let cfg_idx = find_config_dep(id)?;
    if load_cell_lock_hash(cfg_idx, Source::CellDep)? != load_script_hash()? {
        return Err(Error::ConfigNotOwned);
    }
    let cfg_bytes = load_cell_data(cfg_idx, Source::CellDep)?;
    let config = ConfigView::parse(&cfg_bytes)?;

    let wa = load_witness_args(0, Source::GroupInput)?;
    let lock = wa.lock().to_opt().ok_or(Error::WitnessMissing)?;
    let lock_bytes = lock.raw_data();
    // Bound to this account (sighash::bound_sighash), so it opens no other account of the key.
    let message = sighash::bound_sighash()?;
    let outflow = account_outflow()?;

    match WitnessView::parse(&lock_bytes)? {
        // 1-of-N: a single signature, valid only when the policy is 1-of-N.
        WitnessView::Spend { auth_index, signature } => {
            if config.spend_threshold() != 1 {
                return Err(Error::QuorumNotMet);
            }
            let auth = config.auth(auth_index as usize).ok_or(Error::BadAuthIndex)?;
            verify_auth(auth.algo_id(), auth.auth_hash(), auth.auth_code_hash(), signature, &message)?;
            let cap = auth.per_tx_cap();
            if cap != 0 {
                if outflow > cap {
                    return Err(Error::CapExceeded);
                }
                require_plain_ckb()?;
            }
            Ok(())
        }
        // M-of-N: spend_threshold distinct authenticators, each verified over the same
        // sighash, with a MIN-of-signers cap so a capped low-trust key co-signing can
        // never enable a larger spend than its own cap.
        WitnessView::MultiSpend(sigs) => {
            let n = config.n_auth();
            let mut seen = [false; 256];
            let mut count: u8 = 0;
            let mut eff_cap: u64 = 0; // 0 = unlimited
            for k in 0..sigs.len() {
                let (idx, sig) = sigs.get(k)?;
                if idx as usize >= n || seen[idx as usize] {
                    return Err(Error::QuorumNotMet);
                }
                seen[idx as usize] = true;
                let auth = config.auth(idx as usize).ok_or(Error::BadAuthIndex)?;
                verify_auth(auth.algo_id(), auth.auth_hash(), auth.auth_code_hash(), sig, &message)?;
                let cap = auth.per_tx_cap();
                if cap != 0 {
                    eff_cap = if eff_cap == 0 { cap } else { eff_cap.min(cap) };
                }
                count = count.saturating_add(1);
            }
            if count < config.spend_threshold() {
                return Err(Error::QuorumNotMet);
            }
            if eff_cap != 0 {
                if outflow > eff_cap {
                    return Err(Error::CapExceeded);
                }
                require_plain_ckb()?;
            }
            Ok(())
        }
        _ => Err(Error::BadWitness),
    }
}
