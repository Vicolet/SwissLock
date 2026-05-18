use crate::crypto::pq::kem::{kem_decapsulate, kem_encapsulate, kem_keypair};
use crate::crypto::pq::sig::{sig_keypair, sign_detached, verify_detached};
use crate::crypto::pq::wrap::{unwrap_mek, wrap_mek};
use crate::error::RansomError;

use rand_core::{OsRng, TryRngCore};

pub fn run() -> Result<(), RansomError> {
    println!("Running PQ crypto self-test...");

    // --- KEM test (ML-KEM-1024) ---
    let (kem_pk, kem_sk) = kem_keypair();
    let enc = kem_encapsulate(&kem_pk)?;
    println!("enc.ct.len={} enc.ss.len={}", enc.ct.len(), enc.ss.len());

    let ss2 = kem_decapsulate(&kem_sk, &enc.ct)?;

    if enc.ss != ss2 {
        return Err(RansomError::Crypto("KEM self-test failed: ss mismatch".into()));
    }
    println!(" - KEM OK (encaps/decaps match)");

    // --- SIG test (ML-DSA-87) ---
    let (sig_pk, sig_sk) = sig_keypair();
    let msg = b"CAA crypto selftest message";
    let sig = sign_detached(&sig_sk, msg)?;
    verify_detached(&sig_pk, msg, &sig)?;
    println!(" - SIG OK (sign/verify)");

    // --- WRAP test (HKDF(ss) -> AES-GCM wrap MEK) ---
    let mut mek = [0u8; 32];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut mek)
        .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;

    let wrapped = wrap_mek(&kem_pk, &mek)?;
    let mek2 = unwrap_mek(&kem_sk, &wrapped.ct_kem, &wrapped.nonce, &wrapped.wrapped_mek)?;

    if mek != mek2 {
        return Err(RansomError::Crypto("WRAP self-test failed: MEK mismatch".into()));
    }
    println!(" - WRAP OK (wrap/unwrap MEK)");

    println!("All self-tests passed.");
    Ok(())
}
