use crate::error::RansomError;
use rand_core::{OsRng, TryRngCore};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Retourne un mot aléatoire depuis `wordlist_path`.
/// On applique un filtre longueur [8, 15]. (Même si ton filtered.txt est déjà filtré, ça sécurise.)
/// Implémentation: reservoir sampling (ne charge pas tout en RAM).
pub fn pick_random_word(wordlist_path: &Path) -> Result<String, RansomError> {
    let f = File::open(wordlist_path)?;
    let reader = BufReader::new(f);

    let mut rng = OsRng;

    let mut chosen: Option<String> = None;
    let mut count: u64 = 0;

    for line in reader.lines() {
        let w = line?.trim().to_string();
        if w.is_empty() {
            continue;
        }
        let len = w.chars().count();
        if !(8..=15).contains(&len) {
            continue;
        }

        // Candidate #count
        count += 1;

        // random u64
        let mut buf = [0u8; 8];
        rng.try_fill_bytes(&mut buf)
            .map_err(|e| RansomError::Crypto(format!("OsRng failed: {e}")))?;
        let r = u64::from_le_bytes(buf);

        // Reservoir sampling: pick with probability 1/count
        if r % count == 0 {
            chosen = Some(w);
        }
    }

    chosen.ok_or_else(|| {
        RansomError::InvalidState(format!(
            "No eligible word found in {} (need words 8-15 chars)",
            wordlist_path.display()
        ))
    })
}
