use crate::error::RansomError;
use crate::fs::SERVER_PASSWORD_FILE;
use crate::password::pick_random_word;
use crate::store::{load_state, save_state};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Argon2, Params};
use base64::{engine::general_purpose, Engine as _};
use rand_core::{OsRng, TryRngCore};
use zeroize::Zeroize;

use std::io::{self, Write};
use std::path::Path;

fn read_password(prompt: &str) -> Result<String, RansomError> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim_end().to_string())
}

pub fn run(dir: String) -> Result<(), RansomError> {
    let dir_path = Path::new(&dir);

    // Load existing state
    let mut st = load_state(dir_path)?
        .ok_or_else(|| RansomError::InvalidState("No .caa_state found".into()))?;

    // Ask old password
    let old_password = read_password("Enter current password: ")?;

    // Decrypt MEK with old password
    let mut mek = st.decrypt_mek(&old_password)?;
    println!("Old password OK.");

    // Generate new password from filtered.txt
    let new_password = pick_random_word(Path::new("filtered.txt"))?;
    println!("(SIMULATION) New password generated: {new_password}");
    std::fs::write(dir_path.join(SERVER_PASSWORD_FILE), &new_password)?;

    // Derive new KEK using the existing Argon2 params + same salt
    let params = Params::new(st.argon_m_cost_kib, st.argon_t_cost, st.argon_p_cost, None)
        .map_err(|e| RansomError::Crypto(format!("Argon2 params error: {e}")))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let salt = general_purpose::STANDARD
        .decode(&st.salt_b64)
        .map_err(|_| RansomError::InvalidState("Invalid salt".into()))?;

    let mut new_kek = [0u8; 32];
    argon2
        .hash_password_into(new_password.as_bytes(), &salt, &mut new_kek)
        .map_err(|e| RansomError::Crypto(format!("Argon2 error: {e}")))?;

    // New nonce
    let mut rng = OsRng;
    let mut nonce = [0u8; 12];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

    // Encrypt MEK with new KEK
    let cipher = Aes256Gcm::new_from_slice(&new_kek)
        .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), mek.as_slice())
        .map_err(|e| RansomError::Crypto(format!("AEAD encrypt error: {e}")))?;

    // Update state
    st.mek_nonce_b64 = general_purpose::STANDARD.encode(nonce);
    st.encrypted_mek_b64 = general_purpose::STANDARD.encode(ct);
    save_state(dir_path, &st)?;

    // Wipe secrets
    mek.zeroize();
    new_kek.zeroize();

    println!("Password successfully changed (files untouched).");
    Ok(())
}
