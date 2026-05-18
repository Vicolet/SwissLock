use crate::error::RansomError;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand_core::{OsRng, TryRngCore};

pub const NONCE_LEN: usize = 12;

pub fn encrypt_bytes(
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), RansomError> {
    let mut rng = OsRng;

    let mut nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|e| RansomError::Crypto(format!("AEAD encrypt error: {e}")))?;

    Ok((nonce, ct))
}
