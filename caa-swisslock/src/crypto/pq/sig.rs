use crate::error::RansomError;

use pqcrypto_mldsa::mldsa87;
use pqcrypto_traits::sign::{
    DetachedSignature as SigTrait, PublicKey as PkTrait, SecretKey as SkTrait,
};

pub fn sig_keypair() -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = mldsa87::keypair();
    (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
}

pub fn sign_detached(sk_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, RansomError> {
    let sk = mldsa87::SecretKey::from_bytes(sk_bytes)
        .map_err(|_| RansomError::Crypto("ML-DSA-87: invalid secret key bytes".into()))?;

    let sig = mldsa87::detached_sign(msg, &sk);
    Ok(sig.as_bytes().to_vec())
}

pub fn verify_detached(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<(), RansomError> {
    let pk = mldsa87::PublicKey::from_bytes(pk_bytes)
        .map_err(|_| RansomError::Crypto("ML-DSA-87: invalid public key bytes".into()))?;

    let sig = mldsa87::DetachedSignature::from_bytes(sig_bytes)
        .map_err(|_| RansomError::Crypto("ML-DSA-87: invalid signature bytes".into()))?;

    mldsa87::verify_detached_signature(&sig, msg, &pk)
        .map_err(|_| RansomError::Crypto("ML-DSA-87: signature verification failed".into()))
}
