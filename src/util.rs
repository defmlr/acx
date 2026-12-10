use crate::access::DirectoryAccessPolicy;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn now_utc_iso() -> String {
    Utc::now().to_rfc3339()
}

/// Suggests an existing authorized sibling directory when an agent slightly truncates or typos a
/// path segment (e.g. `C:\Users\alic\AppData\...` -> `C:\Users\alice\AppData\...`).
pub fn suggest_near_miss_dir(
    access: &DirectoryAccessPolicy,
    missing_canon: &Path,
) -> Option<PathBuf> {
    let comps: Vec<_> = missing_canon.components().collect();
    let mut existing_prefix = PathBuf::new();
    let mut split_idx = None;
    for (idx, comp) in comps.iter().enumerate() {
        let next = existing_prefix.join(comp.as_os_str());
        if next.is_dir() {
            existing_prefix = next;
        } else {
            split_idx = Some(idx);
            break;
        }
    }
    let idx = split_idx?;
    let missing_seg = comps[idx].as_os_str().to_string_lossy().to_lowercase();
    if missing_seg.is_empty() {
        return None;
    }
    let mut tail = PathBuf::new();
    let tail_count = comps.len().saturating_sub(idx + 1);
    for comp in &comps[idx + 1..] {
        tail.push(comp.as_os_str());
    }

    let entries = std::fs::read_dir(&existing_prefix).ok()?;
    let mut exact_tail_matches = Vec::new();
    let mut prefix_matches = Vec::new();
    for entry in entries.flatten().take(128) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() && !ft.is_symlink() {
            continue;
        }
        let sib_name = entry.file_name().to_string_lossy().to_lowercase();
        let candidate = if tail_count > 0 {
            entry.path().join(&tail)
        } else {
            entry.path()
        };
        if !candidate.is_dir() {
            continue;
        }
        let Ok(authorized) = access.authorize_path(&candidate.to_string_lossy(), None) else {
            continue;
        };
        let is_prefix_close = (missing_seg.len() >= 3 && sib_name.starts_with(&missing_seg))
            || (sib_name.len() >= 3 && missing_seg.starts_with(&sib_name));
        if tail_count > 0 {
            if is_prefix_close {
                prefix_matches.push(authorized.clone());
            }
            exact_tail_matches.push(authorized);
        } else if is_prefix_close {
            prefix_matches.push(authorized);
        }
    }

    if prefix_matches.len() == 1 {
        Some(prefix_matches.remove(0))
    } else if tail_count >= 2 && exact_tail_matches.len() == 1 {
        Some(exact_tail_matches.remove(0))
    } else {
        None
    }
}
