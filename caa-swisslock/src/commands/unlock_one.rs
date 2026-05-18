use crate::crypto::kdf::derive_file_key;
use crate::error::RansomError;
use crate::store::ensure_state_with_password;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

const MAGIC: &[u8; 4] = b"CAA1";
const NONCE_LEN: usize = 12;

fn read_password() -> Result<String, RansomError> {
    print!("Enter password: ");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim_end().to_string())
}

pub fn run(dir: String, file: String) -> Result<(), RansomError> {
    let dir_path = Path::new(&dir);
    let enc_path = dir_path.join(&file);

    if !enc_path.exists() {
        return Err(RansomError::InvalidState(format!(
            "File not found: {}",
            enc_path.display()
        )));
    }

    if !file.ends_with(".enc") {
        return Err(RansomError::InvalidState(
            "File must end with .enc".into(),
        ));
    }

    // Ask password
    let password = read_password()?;

    // Load state + decrypt MEK
    let st = ensure_state_with_password(dir_path, &password)?;
    let mut mek = st.decrypt_mek(&password)?;
    println!("Password OK.");

    // Read encrypted file
    let data = fs::read(&enc_path)?;
    if data.len() < 4 + NONCE_LEN {
        return Err(RansomError::InvalidState("Encrypted file too short".into()));
    }

    // Parse header
    if &data[..4] != MAGIC {
        return Err(RansomError::InvalidState(
            "Invalid file magic (not a CAA encrypted file)".into(),
        ));
    }

    let nonce_bytes = &data[4..4 + NONCE_LEN];
    let ciphertext = &data[4 + NONCE_LEN..];

    let original_name = file.trim_end_matches(".enc");

    // Rel path = original filename (shallow folder), but we compute it cleanly:
    let rel_path = original_name.to_string();

    let mut file_key = derive_file_key(&mek, &rel_path)?;

    // Decrypt
    let cipher = Aes256Gcm::new_from_slice(&file_key)
        .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| RansomError::Crypto("Decryption failed".into()))?;

    // Output file (.dec for safety)
    let out_path = PathBuf::from(dir_path).join(format!("{original_name}.dec"));
    fs::write(&out_path, plaintext)?;

    println!(
        "Decrypted {} -> {}",
        enc_path.file_name().unwrap().to_string_lossy(),
        out_path.file_name().unwrap().to_string_lossy()
    );

    // Wipe secrets
    file_key.zeroize();
    mek.zeroize();

    Ok(())
}
