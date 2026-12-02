//! Hand-rolled, slice-based readers for the Config Cell data and the witness.
//! See schemas/LAYOUT.md. Big-endian, explicit offsets, no allocation.

use crate::error::Error;

pub const AUTH_LEN: usize = 61; // algo_id(1) + auth_hash(20) + per_tx_cap(8) + auth_code_hash(32)
const CONFIG_HEADER: usize = 44; // up to and including pending_root

fn rd_u16_be(b: &[u8], o: usize) -> Result<u16, Error> {
    let s = b.get(o..o + 2).ok_or(Error::BadWitness)?;
    Ok(((s[0] as u16) << 8) | s[1] as u16)
}

// ---- Auth record ----
#[derive(Clone, Copy)]
pub struct AuthView<'a>(pub &'a [u8]);

impl<'a> AuthView<'a> {
    pub fn algo_id(&self) -> u8 {
        self.0[0]
    }
    pub fn auth_hash(&self) -> &'a [u8] {
        &self.0[1..21]
    }
    pub fn per_tx_cap(&self) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.0[21..29]);
        u64::from_be_bytes(a)
    }
    /// The ckb-auth dynamic library (by data hash) that verifies THIS
    /// authenticator. Lets one account mix secp256k1, passkey (r1), etc.
    pub fn auth_code_hash(&self) -> &'a [u8] {
        &self.0[29..61]
    }
}

/// Whether two of the `n` records from `off` name the same key (their auth_hash).
fn repeats(data: &[u8], off: usize, n: usize) -> bool {
    for i in 0..n {
        let a = &data[off + i * AUTH_LEN + 1..off + i * AUTH_LEN + 21];
        for j in i + 1..n {
            if a == &data[off + j * AUTH_LEN + 1..off + j * AUTH_LEN + 21] {
                return true;
            }
        }
    }
    false
}

// ---- Config Cell data ----
pub struct ConfigView<'a> {
    data: &'a [u8],
    auths_off: usize,   // start of the authenticators region (== CONFIG_HEADER)
    guards_off: usize,  // start of the guardians region
}

impl<'a> ConfigView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < CONFIG_HEADER + 1 {
            return Err(Error::Encoding);
        }
        let n_auth = data[CONFIG_HEADER] as usize;
        let guards_off = CONFIG_HEADER + 1 + n_auth * AUTH_LEN;
        let n_guard = *data.get(guards_off).ok_or(Error::Encoding)? as usize;
        let end = guards_off + 1 + n_guard * AUTH_LEN;
        if data.len() < end {
            return Err(Error::Encoding);
        }
        // Threshold floors enforced HERE, on every parse (spend dep, recovery in/out),
        // so the lock never trusts an unvalidated byte. Without this, a genesis with
        // spend_threshold==0 would let an empty MultiSpend SigList drain the account
        // with zero signatures, and recovery_threshold==0 would let an empty Propose
        // seize it. Both thresholds must be satisfiable: 1 <= threshold <= set size.
        let spend_t = data[1] as usize;
        let recovery_t = data[2] as usize;
        if spend_t == 0 || spend_t > n_auth || recovery_t == 0 || recovery_t > n_guard {
            return Err(Error::Encoding);
        }
        // One reading of the bytes and no other: nothing after the guardians,
        // the pending flag 0 or 1, and no committed root while nothing is pending. Finalize is signed
        // by nobody, so a loose reading would let whoever finalizes a recovery write a cell a wallet could
        // not read back.
        if data.len() != end || data[11] > 1 || (data[11] == 0 && data[12..CONFIG_HEADER].iter().any(|&b| b != 0)) {
            return Err(Error::Encoding);
        }
        // A key listed twice would count twice in a quorum, which counts positions.
        if repeats(data, CONFIG_HEADER + 1, n_auth) || repeats(data, guards_off + 1, n_guard) {
            return Err(Error::Encoding);
        }
        Ok(Self { data, auths_off: CONFIG_HEADER, guards_off })
    }

    pub fn version(&self) -> u8 {
        self.data[0]
    }
    pub fn spend_threshold(&self) -> u8 {
        self.data[1]
    }
    pub fn recovery_threshold(&self) -> u8 {
        self.data[2]
    }
    pub fn recovery_delay(&self) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.data[3..11]);
        u64::from_be_bytes(a)
    }
    pub fn pending_present(&self) -> bool {
        self.data[11] == 1
    }
    pub fn pending_root(&self) -> &'a [u8] {
        &self.data[12..44]
    }

    pub fn n_auth(&self) -> usize {
        self.data[self.auths_off] as usize
    }
    pub fn auth(&self, i: usize) -> Option<AuthView<'a>> {
        if i >= self.n_auth() {
            return None;
        }
        let o = self.auths_off + 1 + i * AUTH_LEN;
        Some(AuthView(&self.data[o..o + AUTH_LEN]))
    }
    pub fn n_guard(&self) -> usize {
        self.data[self.guards_off] as usize
    }
    pub fn guardian(&self, i: usize) -> Option<AuthView<'a>> {
        if i >= self.n_guard() {
            return None;
        }
        let o = self.guards_off + 1 + i * AUTH_LEN;
        Some(AuthView(&self.data[o..o + AUTH_LEN]))
    }

    /// `n_auth(1) ‖ records`, the bytes hashed into pending_root.
    pub fn auths_region(&self) -> &'a [u8] {
        &self.data[self.auths_off..self.guards_off]
    }
    pub fn guards_region(&self) -> &'a [u8] {
        let n_guard = self.n_guard();
        &self.data[self.guards_off..self.guards_off + 1 + n_guard * AUTH_LEN]
    }
}

// ---- Witness ----
pub enum WitnessView<'a> {
    Spend { auth_index: u8, signature: &'a [u8] }, // mode 0: 1-of-N (byte-compatible)
    Propose(SigList<'a>),                          // mode 1
    Cancel(SigList<'a>),                           // mode 2
    Finalize { new_auths_region: &'a [u8] },       // mode 3: n_new(1) ‖ records
    ConfigEdit(SigList<'a>),                       // mode 4: owner-authorized config edit
    MultiSpend(SigList<'a>),                        // mode 5: M-of-N daily spend
}

impl<'a> WitnessView<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, Error> {
        let mode = *b.first().ok_or(Error::BadWitness)?;
        match mode {
            0 => {
                let auth_index = *b.get(1).ok_or(Error::BadWitness)?;
                let len = rd_u16_be(b, 2)? as usize;
                let sig = b.get(4..4 + len).ok_or(Error::BadWitness)?;
                Ok(WitnessView::Spend { auth_index, signature: sig })
            }
            1 => Ok(WitnessView::Propose(SigList::parse(&b[1..])?)),
            2 => Ok(WitnessView::Cancel(SigList::parse(&b[1..])?)),
            3 => {
                let n_new = *b.get(1).ok_or(Error::BadWitness)? as usize;
                let end = 2 + n_new * AUTH_LEN;
                if b.len() < end {
                    return Err(Error::BadWitness);
                }
                // new_auths_region must be encoded as n_new(1) ‖ records, matching
                // ConfigView::auths_region, so the hash + equality checks line up.
                Ok(WitnessView::Finalize { new_auths_region: &b[1..end] })
            }
            4 => Ok(WitnessView::ConfigEdit(SigList::parse(&b[1..])?)),
            5 => Ok(WitnessView::MultiSpend(SigList::parse(&b[1..])?)),
            _ => Err(Error::BadWitness),
        }
    }
}

/// A list of (index, signature) over the witness bytes.
pub struct SigList<'a> {
    body: &'a [u8],
    n: usize,
}

impl<'a> SigList<'a> {
    fn parse(b: &'a [u8]) -> Result<Self, Error> {
        let n = *b.first().ok_or(Error::BadWitness)? as usize;
        Ok(SigList { body: &b[1..], n })
    }
    pub fn len(&self) -> usize {
        self.n
    }
    /// Iterate (index, sig). Re-walks offsets each call to stay allocation-free.
    pub fn get(&self, k: usize) -> Result<(u8, &'a [u8]), Error> {
        let mut o = 0usize;
        for i in 0..=k {
            let index = *self.body.get(o).ok_or(Error::BadWitness)?;
            let len = rd_u16_be(self.body, o + 1)? as usize;
            let sig = self.body.get(o + 3..o + 3 + len).ok_or(Error::BadWitness)?;
            if i == k {
                return Ok((index, sig));
            }
            o += 3 + len;
        }
        Err(Error::BadWitness)
    }
}

