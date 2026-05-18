use crate::error::RansomError;
use hkdf::Hkdf;
use sha2::Sha256;

const FILEKEY_CONTEXT: &[u8] = b"CAA-FILEKEY-V1\0";

pub fn derive_file_key(mek: &[u8; 32], rel_path_utf8: &str) -> Result<[u8; 32], RansomError> {
    let hk = Hkdf::<Sha256>::new(None, mek);

    // info = context || rel_path
    let mut info = Vec::with_capacity(FILEKEY_CONTEXT.len() + rel_path_utf8.len());
    info.extend_from_slice(FILEKEY_CONTEXT);
    info.extend_from_slice(rel_path_utf8.as_bytes());

    let mut out = [0u8; 32];
    hk.expand(&info, &mut out)
        .map_err(|_| RansomError::Crypto("HKDF expand failed".into()))?;
    Ok(out)
}
