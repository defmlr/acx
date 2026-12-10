use anyhow::{Result, bail};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;
use crate::access::normalize_path_key;

/// Guards `bash` and `exec_command` against catastrophic root destruction,
/// user-profile deletion, `.git` metadata corruption, and mass unrecoverable Git discard.
pub fn check_command_safety(command_text: &str, workspace_root: &Path) -> Result<()> {
    let trimmed = command_text.trim();
    if trimmed.is_empty() {
        bail!("Command cannot be empty");
    }

    static DANGEROUS_PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = DANGEROUS_PATTERNS.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)\b(format\.com|diskpart|cipher\s+/w|bcdedit|wbadmin\s+delete)\b")
                    .unwrap(),
                "Storage/boot destruction commands are blocked by acxio destructive guard.",
            ),
            (
                Regex::new(r"(?i)\bgit(?:\s+(?:-[Cc]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+))*\s+reset\s+[^\r\n;|&]*--hard\b").unwrap(),
                "Mass Git discard (`git reset --hard`) is blocked. Use targeted file edits or explicit ref inspection instead.",
            ),
            (
                Regex::new(r"(?i)\bgit(?:\s+(?:-[Cc]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+))*\s+clean\s+[^\r\n;|&]*(?:-[a-zA-Z]*f|--force\b)").unwrap(),
                "Mass untracked file deletion (`git clean -f/--force`) is blocked by destructive guard.",
            ),
            (
                Regex::new(r"(?i)\bgit(?:\s+(?:-[Cc]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+))*\s+(?:checkout|restore)(?:\s+--[a-z-]+(?:=\S+)?|\s+-[a-zA-Z]+)*\s+(--\s+)?\.\s*($|[;&|])").unwrap(),
                "Mass working-tree discard (`git checkout/restore .`) is blocked. Restore individual paths instead.",
            ),
            (
                Regex::new(r"(?i)\b(rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)(?:\s+(?:-[a-zA-Z]+|--[a-z-]+|--))*\s+(?:/\*?|[A-Za-z]:[/\\]?\*?|\.\.?[/\\]?|\*|~[/\\]?|\$HOME\b|\$\{HOME\})(?:\s|$|[;&|])|rd\s+/s\s+/q\s+[A-Za-z]:[/\\]?\s*$|Remove-Item\b[^\r\n]*-Recurse[^\r\n]*(\s+[A-Za-z]:[/\\]?\s*$|\s+\$env:USERPROFILE\b|\s+~[/\\]?\s*$))").unwrap(),
                "Recursive deletion of a drive root, workspace root, or user profile is blocked.",
            ),
            (
                Regex::new(r"(?i)\b(mkfs\.[a-z0-9]+|dd\s+[^\r\n]*\bof=/dev/|chmod\s+-[a-zA-Z]*R[a-zA-Z]*\s+777\s+/\s*($|[;&|]))").unwrap(),
                "Destructive disk formatting, raw device overwrite, or root permission wipe is blocked.",
            ),
        ]
    });

    for (re, reason) in patterns {
        if re.is_match(trimmed) {
            bail!("{reason}");
        }
    }

    // Also block commands explicitly targeting recursive delete of the workspace root itself
    let ws_norm = normalize_path_key(workspace_root)
        .replace('\\', "/")
        .to_lowercase();
    let lower = trimmed.replace('\\', "/").to_lowercase();
    if (lower.contains("remove-item")
        || lower.contains("rm -r")
        || lower.contains("rm --recursive")
        || lower.contains("rmdir /s"))
        && (lower.ends_with(&ws_norm)
            || lower.ends_with(&format!("\"{ws_norm}\""))
            || lower.ends_with(&format!("'{ws_norm}'")))
    {
        bail!(
            "Deleting the workspace root ({}) itself is blocked.",
            workspace_root.display()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn blocks_mass_git_discard_and_root_rm() {
        let ws = PathBuf::from(r"C:\Projects\demo-repo");
        assert!(check_command_safety("git status --short", &ws).is_ok());
        assert!(check_command_safety("cargo test --workspace", &ws).is_ok());
        assert!(check_command_safety("git reset --hard HEAD", &ws).is_err());
        assert!(check_command_safety("git -C . reset --hard", &ws).is_err());
        assert!(check_command_safety("git --no-pager reset --hard HEAD", &ws).is_err());
        assert!(check_command_safety("git clean -fdx", &ws).is_err());
        assert!(check_command_safety("git -C . clean --force -d", &ws).is_err());
        assert!(check_command_safety("git checkout -- .", &ws).is_err());
        assert!(check_command_safety("git -C . restore --worktree .", &ws).is_err());
        assert!(check_command_safety("rm -rf C:\\", &ws).is_err());
        assert!(check_command_safety("rm -rf /", &ws).is_err());
        assert!(check_command_safety("rm -rf /*", &ws).is_err());
        assert!(check_command_safety("rm -r -f /", &ws).is_err());
        assert!(check_command_safety("rm --recursive -- /", &ws).is_err());
        assert!(check_command_safety("rm -rf ~", &ws).is_err());
        assert!(check_command_safety("rm -rf $HOME", &ws).is_err());
        assert!(check_command_safety("dd if=/dev/zero of=/dev/sda bs=1M", &ws).is_err());
        assert!(check_command_safety("mkfs.ext4 /dev/nvme0n1", &ws).is_err());
        assert!(check_command_safety("rm -rf target/tmp", &ws).is_ok());
        assert!(check_command_safety("rm -rf /tmp/acxio-build-cache", &ws).is_ok());

        let unix_ws = PathBuf::from("/home/dev/my-repo");
        assert!(check_command_safety("rm -rf /home/dev/my-repo", &unix_ws).is_err());
    }
}
