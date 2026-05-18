use crate::error::RansomError;
use crate::fs::STATE_FILE;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Argon2, Params};
use base64::{engine::general_purpose, Engine as _};
use rand_core::{OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Debug, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub created_at_unix: u64,

    pub salt_b64: String,

    // Argon2id params (for report + reproducibility)
    pub argon_m_cost_kib: u32,
    pub argon_t_cost: u32,
    pub argon_p_cost: u32,

    // AEAD nonce + encrypted MEK
    pub mek_nonce_b64: String,
    pub encrypted_mek_b64: String,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, RansomError> {
    general_purpose::STANDARD
        .decode(s)
        .map_err(|e| RansomError::InvalidState(format!("Base64 decode error: {e}")))
}

impl State {
    pub fn new_random(password: &str) -> Result<Self, RansomError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Dev-friendly Argon2id params (adjust later if needed)
        let m_cost_kib: u32 = 64 * 1024; // 64 MiB
        let t_cost: u32 = 3;
        let p_cost: u32 = 1;

        let params = Params::new(m_cost_kib, t_cost, p_cost, None)
            .map_err(|e| RansomError::Crypto(format!("Argon2 params error: {e}")))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let mut rng = OsRng;

        // Salt (16 bytes)
        let mut salt = [0u8; 16];
        rng.try_fill_bytes(&mut salt)
            .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

        // KEK (32 bytes) from password+salt
        let mut kek = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut kek)
            .map_err(|e| RansomError::Crypto(format!("Argon2 error: {e}")))?;

        // MEK random (32 bytes)
        let mut mek = [0u8; 32];
        rng.try_fill_bytes(&mut mek)
            .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

        // Nonce AES-GCM (12 bytes)
        let mut nonce_bytes = [0u8; 12];
        rng.try_fill_bytes(&mut nonce_bytes)
            .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

        // Encrypt MEK with KEK
        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), mek.as_slice())
            .map_err(|e| RansomError::Crypto(format!("AEAD encrypt error: {e}")))?;

        // wipe secrets
        mek.zeroize();
        kek.zeroize();

        Ok(Self {
            version: 1,
            created_at_unix: now,
            salt_b64: general_purpose::STANDARD.encode(salt),

            argon_m_cost_kib: m_cost_kib,
            argon_t_cost: t_cost,
            argon_p_cost: p_cost,

            mek_nonce_b64: general_purpose::STANDARD.encode(nonce_bytes),
            encrypted_mek_b64: general_purpose::STANDARD.encode(ct),
        })
    }

    pub fn decrypt_mek(&self, password: &str) -> Result<[u8; 32], RansomError> {
        let salt = b64_decode(&self.salt_b64)?;
        let nonce = b64_decode(&self.mek_nonce_b64)?;
        let ct = b64_decode(&self.encrypted_mek_b64)?;

        if salt.len() != 16 {
            return Err(RansomError::InvalidState("salt length != 16".into()));
        }
        if nonce.len() != 12 {
            return Err(RansomError::InvalidState("nonce length != 12".into()));
        }

        let params = Params::new(self.argon_m_cost_kib, self.argon_t_cost, self.argon_p_cost, None)
            .map_err(|e| RansomError::Crypto(format!("Argon2 params error: {e}")))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let mut kek = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut kek)
            .map_err(|e| RansomError::Crypto(format!("Argon2 error: {e}")))?;

        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_ref())
            .map_err(|_| RansomError::Crypto("Bad password or corrupted state".into()))?;

        kek.zeroize();

        if pt.len() != 32 {
            return Err(RansomError::InvalidState("MEK length != 32".into()));
        }

        let mut mek = [0u8; 32];
        mek.copy_from_slice(&pt);
        Ok(mek)
    }
}

pub fn load_state(dir: &Path) -> Result<Option<State>, RansomError> {
    let p = state_path(dir);
    if !p.exists() {
        return Ok(None);
    }
    let data = fs::read_to_string(&p)?;
    let st: State = serde_json::from_str(&data)
        .map_err(|e| RansomError::InvalidState(format!("Invalid state JSON: {e}")))?;
    Ok(Some(st))
}

pub fn save_state(dir: &Path, st: &State) -> Result<(), RansomError> {
    let p = state_path(dir);
    let tmp = dir.join(format!("{STATE_FILE}.tmp"));

    let data = serde_json::to_string_pretty(st)
        .map_err(|e| RansomError::InvalidState(format!("Cannot serialize state: {e}")))?;

    fs::write(&tmp, data)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn ensure_state_with_password(dir: &Path, password: &str) -> Result<State, RansomError> {
    if let Some(st) = load_state(dir)? {
        return Ok(st);
    }
    let st = State::new_random(password)?;
    save_state(dir, &st)?;
    Ok(st)
}
