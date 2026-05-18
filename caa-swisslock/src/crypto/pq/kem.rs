use crate::error::RansomError;

use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{
    Ciphertext as CtTrait, PublicKey as PkTrait, SecretKey as SkTrait, SharedSecret as SsTrait,
};

pub struct KemEncaps {
    pub ct: Vec<u8>,
    pub ss: Vec<u8>,
}

pub fn kem_keypair() -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = mlkem1024::keypair();
    (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
}

pub fn kem_encapsulate(pk_bytes: &[u8]) -> Result<KemEncaps, RansomError> {
    let pk = mlkem1024::PublicKey::from_bytes(pk_bytes)
        .map_err(|e| RansomError::Crypto(format!("ML-KEM pk decode: {e}")))?;

    let (ss, ct) = mlkem1024::encapsulate(&pk);

    Ok(KemEncaps {
        ct: ct.as_bytes().to_vec(), // ✅ ciphertext
        ss: ss.as_bytes().to_vec(), // ✅ shared secret
    })
}

pub fn kem_decapsulate(sk_bytes: &[u8], ct_bytes: &[u8]) -> Result<Vec<u8>, RansomError> {
    let sk = mlkem1024::SecretKey::from_bytes(sk_bytes)
        .map_err(|e| RansomError::Crypto(format!("ML-KEM sk decode: {e}")))?;

    let ct = mlkem1024::Ciphertext::from_bytes(ct_bytes)
        .map_err(|e| RansomError::Crypto(format!("ML-KEM ct decode: {e}")))?;

    let ss = mlkem1024::decapsulate(&ct, &sk);
    Ok(ss.as_bytes().to_vec())
}
