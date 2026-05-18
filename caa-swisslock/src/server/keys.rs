use crate::error::RansomError;

use base64::{engine::general_purpose, Engine as _};
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_mldsa::mldsa87;
use pqcrypto_traits::kem::{PublicKey as KemPublicKeyTrait, SecretKey as KemSecretKeyTrait};
use pqcrypto_traits::sign::{PublicKey as SigPublicKeyTrait, SecretKey as SigSecretKeyTrait};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ServerKeys {
    pub kem_pk: Vec<u8>,
    pub kem_sk: Vec<u8>,
    pub sig_pk: Vec<u8>,
    pub sig_sk: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct ServerKeysJson {
    kem_pk_b64: String,
    kem_sk_b64: String,
    sig_pk_b64: String,
    sig_sk_b64: String,
}

pub fn generate_server_keys() -> ServerKeys {
    // pqcrypto crates expose keypair() directly; no "Keypair" trait needed.
    let (kem_pk, kem_sk) = mlkem1024::keypair();
    let (sig_pk, sig_sk) = mldsa87::keypair();

    ServerKeys {
        kem_pk: kem_pk.as_bytes().to_vec(),
        kem_sk: kem_sk.as_bytes().to_vec(),
        sig_pk: sig_pk.as_bytes().to_vec(),
        sig_sk: sig_sk.as_bytes().to_vec(),
    }
}

pub fn save_to_file(path: &Path, keys: &ServerKeys) -> Result<(), RansomError> {
    let j = ServerKeysJson {
        kem_pk_b64: general_purpose::STANDARD.encode(&keys.kem_pk),
        kem_sk_b64: general_purpose::STANDARD.encode(&keys.kem_sk),
        sig_pk_b64: general_purpose::STANDARD.encode(&keys.sig_pk),
        sig_sk_b64: general_purpose::STANDARD.encode(&keys.sig_sk),
    };

    let s = serde_json::to_string_pretty(&j)
        .map_err(|e| RansomError::InvalidState(format!("serde_json error: {e}")))?;

    fs::write(path, s)?;
    Ok(())
}

pub fn load_from_file(path: &Path) -> Result<ServerKeys, RansomError> {
    let s = fs::read_to_string(path)?;
    let j: ServerKeysJson = serde_json::from_str(&s)
        .map_err(|e| RansomError::InvalidState(format!("serde_json error: {e}")))?;

    let kem_pk = general_purpose::STANDARD
        .decode(j.kem_pk_b64)
        .map_err(|_| RansomError::InvalidState("Invalid kem_pk_b64".into()))?;

    let kem_sk = general_purpose::STANDARD
        .decode(j.kem_sk_b64)
        .map_err(|_| RansomError::InvalidState("Invalid kem_sk_b64".into()))?;

    let sig_pk = general_purpose::STANDARD
        .decode(j.sig_pk_b64)
        .map_err(|_| RansomError::InvalidState("Invalid sig_pk_b64".into()))?;

    let sig_sk = general_purpose::STANDARD
        .decode(j.sig_sk_b64)
        .map_err(|_| RansomError::InvalidState("Invalid sig_sk_b64".into()))?;

    Ok(ServerKeys {
        kem_pk,
        kem_sk,
        sig_pk,
        sig_sk,
    })
}

/// Create server keys if missing, otherwise load them.
/// This represents the persistent "server logical" identity.
pub fn ensure_server_keys(path: &Path) -> Result<ServerKeys, RansomError> {
    if path.exists() {
        load_from_file(path)
    } else {
        let keys = generate_server_keys();
        save_to_file(path, &keys)?;
        Ok(keys)
    }
}
