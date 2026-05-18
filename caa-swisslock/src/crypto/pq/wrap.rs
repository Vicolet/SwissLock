use crate::crypto::pq::kem::{kem_decapsulate, kem_encapsulate};
use crate::error::RansomError;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, TryRngCore};
use sha2::Sha256;
use zeroize::Zeroize;

const WRAP_CTX: &[u8] = b"CAA-PQ-WRAP-MEK-V1\0";

pub struct WrappedMek {
    pub ct_kem: Vec<u8>,
    pub nonce: [u8; 12],
    pub wrapped_mek: Vec<u8>,
}

/// Client-side: encapsulate to server pk, derive wrap_key, AEAD-encrypt MEK.
pub fn wrap_mek(server_kem_pk: &[u8], mek: &[u8; 32]) -> Result<WrappedMek, RansomError> {
    let enc = kem_encapsulate(server_kem_pk)?;

    let hk = Hkdf::<Sha256>::new(None, &enc.ss);
    let mut wrap_key = [0u8; 32];
    hk.expand(WRAP_CTX, &mut wrap_key)
        .map_err(|_| RansomError::Crypto("HKDF expand failed".into()))?;

    let mut nonce = [0u8; 12];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(&wrap_key)
        .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

    let wrapped = cipher
        .encrypt(Nonce::from_slice(&nonce), mek.as_slice())
        .map_err(|_| RansomError::Crypto("AEAD encrypt failed".into()))?;

    wrap_key.zeroize();
    Ok(WrappedMek {
        ct_kem: enc.ct,
        nonce,
        wrapped_mek: wrapped,
    })
}

/// Server-side (or escrow): decapsulate with server sk, derive wrap_key, decrypt MEK.
pub fn unwrap_mek(server_kem_sk: &[u8], ct_kem: &[u8], nonce: &[u8; 12], wrapped_mek: &[u8]) -> Result<[u8; 32], RansomError> {
    let ss = kem_decapsulate(server_kem_sk, ct_kem)?;

    let hk = Hkdf::<Sha256>::new(None, &ss);
    let mut wrap_key = [0u8; 32];
    hk.expand(WRAP_CTX, &mut wrap_key)
        .map_err(|_| RansomError::Crypto("HKDF expand failed".into()))?;

    let cipher = Aes256Gcm::new_from_slice(&wrap_key)
        .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

    let mek_vec = cipher
        .decrypt(Nonce::from_slice(nonce), wrapped_mek)
        .map_err(|_| RansomError::Crypto("AEAD decrypt failed".into()))?;

    wrap_key.zeroize();

    mek_vec
        .try_into()
        .map_err(|_| RansomError::Crypto("MEK must be 32 bytes".into()))
}
