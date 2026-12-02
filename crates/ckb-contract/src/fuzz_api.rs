//! Fuzzing only (feature fuzz-api, fuzz/README.md): the byte parsers of the lock, run on any input,
//! with the properties the rest of the lock relies on checked as assertions.

use crate::layout::{ConfigView, WitnessView, AUTH_LEN};
use crate::{check_writable, webauthn, ALGO_WEBAUTHN, AUTH_LIBECC_ID};

/// Runs every parser on `data`. Panics only when a parser breaks a property below.
pub fn parsers(data: &[u8]) {
    config(data);
    witness(data);
    passkey(data);
}

fn config(data: &[u8]) {
    let Ok(cfg) = ConfigView::parse(data) else { return };
    let (na, ng) = (cfg.n_auth(), cfg.n_guard());
    // One reading of the bytes: header, both sets, nothing after.
    assert_eq!(data.len(), 44 + 1 + na * AUTH_LEN + 1 + ng * AUTH_LEN);
    assert_eq!(cfg.auths_region().len(), 1 + na * AUTH_LEN);
    assert_eq!(cfg.guards_region().len(), 1 + ng * AUTH_LEN);
    // Both thresholds satisfiable.
    let (st, rt) = (cfg.spend_threshold() as usize, cfg.recovery_threshold() as usize);
    assert!(st >= 1 && st <= na && rt >= 1 && rt <= ng);
    // No committed root without a pending recovery.
    if !cfg.pending_present() {
        assert!(cfg.pending_root().iter().all(|&b| b == 0));
    }
    let _ = cfg.version();
    let _ = cfg.recovery_delay();
    // No key twice in a set, and the write rule against a model of it.
    for (n, get) in [(na, 0u8), (ng, 1u8)] {
        let rec = |i: usize| if get == 0 { cfg.auth(i) } else { cfg.guardian(i) };
        assert!(rec(n).is_none());
        for i in 0..n {
            let a = rec(i).unwrap();
            let _ = a.per_tx_cap();
            for j in i + 1..n {
                assert_ne!(a.auth_hash(), rec(j).unwrap().auth_hash());
            }
            let libecc = a.auth_code_hash() == AUTH_LIBECC_ID;
            let id = a.algo_id();
            let model = if libecc { id == ALGO_WEBAUTHN || id == 15 || id == 17 } else { id <= 14 };
            assert_eq!(check_writable(id, a.auth_code_hash()).is_ok(), model);
        }
    }
}

fn witness(data: &[u8]) {
    let Ok(w) = WitnessView::parse(data) else { return };
    let sigs = match w {
        WitnessView::Spend { signature, .. } => {
            assert!(signature.len() <= data.len().saturating_sub(4));
            return;
        }
        WitnessView::Finalize { new_auths_region } => {
            let n = *new_auths_region.first().unwrap() as usize;
            assert_eq!(new_auths_region.len(), 1 + n * AUTH_LEN);
            return;
        }
        WitnessView::Propose(s) | WitnessView::Cancel(s) | WitnessView::ConfigEdit(s) | WitnessView::MultiSpend(s) => s,
    };
    assert!(sigs.len() <= 255);
    let mut total = 0usize;
    for k in 0..sigs.len() {
        match sigs.get(k) {
            Ok((_, sig)) => {
                total += 3 + sig.len();
                assert!(total <= data.len());
            }
            Err(_) => break,
        }
    }
}

fn passkey(data: &[u8]) {
    let Ok(wa) = webauthn::parse(data) else { return };
    assert_eq!(wa.pubkey64.len(), 64);
    assert_eq!(wa.sig64.len(), 64);
    assert!(4 + wa.auth_data.len() + wa.client_data.len() + 128 <= data.len());
    let _ = webauthn::require_user_verified(wa.auth_data);
    let _ = webauthn::challenge(wa.client_data);
}
