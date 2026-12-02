//! Parity for the sighash framing rule between the lock and an implementation apart from it
//! (wallets compute the same message off chain). This replicates the EXACT hashing the contract's
//! sighash::generate_sighash_all does (same blake2b-ref + "ckb-default-hash"
//! personalization, same u64-LE length framing) and asserts it equals the value
//! scripts/sighash_parity.py computes with Python's hashlib. The witness COLLECTION/zeroing
//! is CKB-VM-only and is covered by the Finalize tests; this pins the two points
//! where two implementations can silently diverge: the personalization and the LE length.

use blake2b_ref::Blake2bBuilder;

fn framed(tx_hash: &[u8; 32], witnesses: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    h.update(tx_hash);
    for w in witnesses {
        h.update(&(w.len() as u64).to_le_bytes());
        h.update(w);
    }
    let mut o = [0u8; 32];
    h.finalize(&mut o);
    o
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

#[test]
fn sighash_rule_matches_the_reference() {
    // fixed inputs (must match scripts/sighash_parity.py)
    let mut tx_hash = [0u8; 32];
    for (i, b) in tx_hash.iter_mut().enumerate() {
        *b = i as u8;
    }
    let w0: [u8; 3] = [0xaa, 0xbb, 0xcc];
    let w1: [u8; 2] = [0x11, 0x22];

    let got = to_hex(&framed(&tx_hash, &[&w0, &w1]));
    // From `python3 scripts/sighash_parity.py`. Regenerate if the rule changes.
    let expected = "4fff9794514cdeabb59a625057791e27ca6842796e79b0079634b7cda91b9e64";
    assert_eq!(got, expected, "the sighash framing diverged from scripts/sighash_parity.py");
}
