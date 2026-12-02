//! WebAuthn (passkey) verification, done in the lock so a real device passkey can
//! authorize a spend. ckb-auth's secp256r1 is plain P-256, not WebAuthn, so we do
//! the wrapping here and reuse the deployed auth_libecc (algo 17) for the actual
//! P-256 check.
//!
//! Authenticator algo_id 0xFE means "WebAuthn over secp256r1". The witness
//! signature field is:
//!   authData_len(2 BE) ‖ authData ‖ clientData_len(2 BE) ‖ clientDataJSON ‖ pubkey(64) ‖ sig(64)
//!
//! The lock: (1) extracts the base64url `challenge` from clientDataJSON and
//! requires it == the CKB sighash; (2) computes digest = SHA256(authData ‖
//! SHA256(clientDataJSON)) (the bytes the device actually signed under ES256);
//! (3) verifies the P-256 sig over that digest via auth_libecc algo 17;
//! (4) auth_libecc also checks blake160(pubkey) == the authenticator hash.

use crate::error::Error;
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

pub struct WebAuthnData<'a> {
    pub auth_data: &'a [u8],
    pub client_data: &'a [u8],
    pub pubkey64: &'a [u8],
    pub sig64: &'a [u8],
}

fn u16be(b: &[u8], o: usize) -> Result<usize, Error> {
    let s = b.get(o..o + 2).ok_or(Error::BadWitness)?;
    Ok(((s[0] as usize) << 8) | s[1] as usize)
}

/// WebAuthn authenticator-data flags live at byte 32 (right after the 32-byte
/// rpIdHash): bit0 = User Present, bit2 = User Verified. The browser client always
/// requests userVerification "required", so a genuine assertion sets BOTH. Enforcing
/// them on-chain rejects an assertion that did not actually verify the user, on top of
/// the P-256 signature + blake160(pubkey) identity binding (defense in depth).
pub fn require_user_verified(auth_data: &[u8]) -> Result<(), Error> {
    let flags = *auth_data.get(32).ok_or(Error::BadWitness)?;
    if flags & 0x01 == 0 || flags & 0x04 == 0 {
        return Err(Error::AuthFailed);
    }
    Ok(())
}

pub fn parse(b: &[u8]) -> Result<WebAuthnData, Error> {
    let mut o = 0;
    let ad_len = u16be(b, o)?;
    o += 2;
    let auth_data = b.get(o..o + ad_len).ok_or(Error::BadWitness)?;
    o += ad_len;
    let cd_len = u16be(b, o)?;
    o += 2;
    let client_data = b.get(o..o + cd_len).ok_or(Error::BadWitness)?;
    o += cd_len;
    let pubkey64 = b.get(o..o + 64).ok_or(Error::BadWitness)?;
    o += 64;
    let sig64 = b.get(o..o + 64).ok_or(Error::BadWitness)?;
    Ok(WebAuthnData { auth_data, client_data, pubkey64, sig64 })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

fn b64val(c: u8) -> Result<u32, Error> {
    Ok(match c {
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a' + 26) as u32,
        b'0'..=b'9' => (c - b'0' + 52) as u32,
        b'-' => 62,
        b'_' => 63,
        _ => return Err(Error::BadWitness),
    })
}

// Decode a 43-char (unpadded) base64url string to 32 bytes.
fn base64url_decode_32(s: &[u8]) -> Result<[u8; 32], Error> {
    if s.len() != 43 {
        return Err(Error::BadWitness);
    }
    let mut out = [0u8; 32];
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut oi = 0usize;
    for &c in s {
        acc = (acc << 6) | b64val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if oi < 32 {
                out[oi] = (acc >> bits) as u8;
                oi += 1;
            }
        }
    }
    if oi != 32 {
        return Err(Error::BadWitness);
    }
    Ok(out)
}

/// The base64url-decoded `challenge` field of clientDataJSON (must be the sighash).
pub fn challenge(client_data: &[u8]) -> Result<[u8; 32], Error> {
    let needle = b"\"challenge\":\"";
    let start = find(client_data, needle).ok_or(Error::BadWitness)? + needle.len();
    let rest = &client_data[start..];
    let end = rest.iter().position(|&c| c == b'"').ok_or(Error::BadWitness)?;
    base64url_decode_32(&rest[..end])
}
