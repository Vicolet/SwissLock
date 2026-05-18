use crate::crypto::kdf::derive_file_key;
use crate::error::RansomError;
use crate::fs::list_files_recursive;
use crate::store::ensure_state_with_password;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

use std::fs;
use std::io::{self, Write};
use std::path::Path;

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

pub fn run(dir: String) -> Result<(), RansomError> {
    let dir_path = Path::new(&dir);

    let password = read_password()?;
    let st = ensure_state_with_password(dir_path, &password)?;
    let mut mek = st.decrypt_mek(&password)?;
    println!("Password OK.");

    let files = list_files_recursive(dir_path)?;
    let enc_files: Vec<_> = files
        .into_iter()
        .filter(|p| p.file_name().unwrap().to_string_lossy().ends_with(".enc"))
        .collect();

    if enc_files.is_empty() {
        println!("No .enc files found.");
        mek.zeroize();
        return Ok(());
    }

    println!("Decrypting {} file(s)...", enc_files.len());

    for enc_path in enc_files {
        // IMPORTANT: derive key using the FULL relative path (including subdirectories)
        let rel_enc = match enc_path.strip_prefix(dir_path) {
            Ok(p) => p.to_string_lossy().to_string(), // e.g. "test_depth0/test_depth1/e.txt.enc"
            Err(_) => {
                println!(
                    " - Skipping {}: cannot compute relative path",
                    enc_path.display()
                );
                continue;
            }
        };

        if !rel_enc.ends_with(".enc") {
            continue;
        }

        let rel_plain = match rel_enc.strip_suffix(".enc") {
            Some(s) => s.to_string(), // e.g. "test_depth0/test_depth1/e.txt"
            None => {
                println!(" - Skipping {rel_enc}: missing .enc suffix");
                continue;
            }
        };

        let data = fs::read(&enc_path)?;
        if data.len() < 4 + NONCE_LEN {
            println!(" - Skipping {rel_enc}: file too short");
            continue;
        }
        if &data[..4] != MAGIC {
            println!(" - Skipping {rel_enc}: bad magic");
            continue;
        }

        let nonce_bytes = &data[4..4 + NONCE_LEN];
        let ciphertext = &data[4 + NONCE_LEN..];

        let mut file_key = derive_file_key(&mek, &rel_plain)?;

        let cipher = Aes256Gcm::new_from_slice(&file_key)
            .map_err(|e| RansomError::Crypto(format!("AES key error: {e}")))?;

        let plaintext = match cipher.decrypt(Nonce::from_slice(nonce_bytes), ciphertext) {
            Ok(p) => p,
            Err(_) => {
                println!(" - Failed to decrypt {rel_enc}");
                file_key.zeroize();
                continue;
            }
        };

        // Keep directory structure for .dec output
        let out_path = dir_path.join(format!("{rel_plain}.dec"));
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, plaintext)?;

        println!(" - {rel_enc} -> {}", out_path.strip_prefix(dir_path).unwrap().display());

        file_key.zeroize();
    }

    mek.zeroize();
    println!("Done.");
    Ok(())
}
