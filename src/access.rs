use crate::atomic_fs::write_atomic_str;
use anyhow::{Result, bail};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    All,
    Selected,
}

impl AccessMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Selected => "selected",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryAccessSnapshot {
    pub schema_version: u32,
    pub mode: AccessMode,
    pub folders: Vec<String>,
    pub config_path: PathBuf,
    pub exists: bool,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryAccessSummary {
    pub mode: AccessMode,
    pub all_scope: String,
    pub selected_folder_count: usize,
    pub effective_root_count: usize,
    pub denied_because_empty: bool,
    pub valid: bool,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parses `access.toml` (`schema_version = 1` + `[directory_access]` `mode` and `folders`).
/// Fails closed (`valid = false`, `AccessMode::Selected` with empty roots) on any syntax or schema error.
pub fn parse_directory_access_toml(text: &str, config_path: &Path) -> DirectoryAccessSnapshot {
    let invalid = |msg: String| DirectoryAccessSnapshot {
        schema_version: 1,
        mode: AccessMode::Selected,
        folders: Vec::new(),
        config_path: config_path.to_path_buf(),
        exists: true,
        valid: false,
        error: Some(msg),
    };

    // Reject split multi-line `mode =` assignments for unambiguous single-line TOML policy parsing.
    if has_split_mode_assignment(text) {
        return invalid("mode value must appear on the same line as assignment".to_string());
    }

    // Ensure `schema_version` appears at top-level before the first section header.
    let mut saw_section = false;
    let mut saw_top_schema = false;
    for raw_line in text.lines() {
        let stripped = strip_toml_line_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            saw_section = true;
        } else if !saw_section && stripped.starts_with("schema_version") {
            saw_top_schema = true;
        }
    }
    if !saw_top_schema {
        return invalid("top-level schema_version = 1 is required".to_string());
    }

    let doc: toml::Table = match toml::from_str(text) {
        Ok(table) => table,
        Err(err) => return invalid(format!("invalid TOML: {err}")),
    };

    match doc.get("schema_version").and_then(|v| v.as_integer()) {
        Some(1) => {}
        _ => return invalid("schema_version must be integer 1".to_string()),
    }

    let Some(section_val) = doc.get("directory_access") else {
        return invalid("missing [directory_access] section".to_string());
    };
    let Some(section) = section_val.as_table() else {
        return invalid("[directory_access] must be a table".to_string());
    };

    for key in section.keys() {
        if key != "mode" && key != "folders" {
            return invalid(format!(
                "unrecognized key in [directory_access]: {key}"
            ));
        }
    }

    let Some(mode_str) = section.get("mode").and_then(|v| v.as_str()) else {
        return invalid("missing or non-string mode in [directory_access]".to_string());
    };
    let mode = match mode_str {
        "all" => AccessMode::All,
        "selected" => AccessMode::Selected,
        other => return invalid(format!("unsupported directory_access.mode: {other}")),
    };

    let Some(folders_arr) = section.get("folders").and_then(|v| v.as_array()) else {
        return invalid("missing or non-array folders in [directory_access]".to_string());
    };

    let mut folders = Vec::with_capacity(folders_arr.len());
    for item in folders_arr {
        let Some(folder_str) = item.as_str() else {
            return invalid("all entries in folders must be strings".to_string());
        };
        let trimmed = folder_str.trim();
        if trimmed.is_empty() {
            return invalid("folder entry cannot be empty".to_string());
        }
        if folder_str.chars().any(|c| c.is_control()) {
            return invalid("folder entry cannot contain control characters".to_string());
        }
        folders.push(trimmed.to_string());
    }

    DirectoryAccessSnapshot {
        schema_version: 1,
        mode,
        folders,
        config_path: config_path.to_path_buf(),
        exists: true,
        valid: true,
        error: None,
    }
}

fn strip_toml_line_comment(line: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_basic = false;
            }
        } else if in_literal {
            if ch == '\'' {
                in_literal = false;
            }
        } else {
            match ch {
                '"' => in_basic = true,
                '\'' => in_literal = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn has_split_mode_assignment(text: &str) -> bool {
    let mut in_directory_access = false;
    for raw_line in text.lines() {
        let stripped = strip_toml_line_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            in_directory_access = stripped[1..stripped.len() - 1].trim() == "directory_access";
            continue;
        }
        if in_directory_access {
            if let Some(rest) = stripped.strip_prefix("mode") {
                let rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    if after_eq.trim().is_empty() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn load_directory_access_snapshot(config_path: &Path) -> DirectoryAccessSnapshot {
    match fs::metadata(config_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return DirectoryAccessSnapshot {
                    schema_version: 1,
                    mode: AccessMode::Selected,
                    folders: Vec::new(),
                    config_path: config_path.to_path_buf(),
                    exists: true,
                    valid: false,
                    error: Some("config.toml path is not a regular file".to_string()),
                };
            }
            match fs::read_to_string(config_path) {
                Ok(text) => parse_directory_access_toml(&text, config_path),
                Err(err) => DirectoryAccessSnapshot {
                    schema_version: 1,
                    mode: AccessMode::Selected,
                    folders: Vec::new(),
                    config_path: config_path.to_path_buf(),
                    exists: true,
                    valid: false,
                    error: Some(format!("unable to read config.toml: {err}")),
                },
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => DirectoryAccessSnapshot {
            schema_version: 1,
            mode: AccessMode::All,
            folders: Vec::new(),
            config_path: config_path.to_path_buf(),
            exists: false,
            valid: true,
            error: None,
        },
        Err(err) => DirectoryAccessSnapshot {
            schema_version: 1,
            mode: AccessMode::Selected,
            folders: Vec::new(),
            config_path: config_path.to_path_buf(),
            exists: true,
            valid: false,
            error: Some(format!("unable to stat config.toml: {err}")),
        },
    }
}

pub fn serialize_directory_access_toml(mode: AccessMode, folders: &[String]) -> Result<String> {
    let mut deduped = Vec::new();
    let mut seen = HashSet::new();
    for raw in folders {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control()) {
            bail!("folder entry cannot contain control characters");
        }
        let key = trimmed.to_lowercase();
        if seen.insert(key) {
            deduped.push(trimmed.to_string());
        }
    }

    let mut out = String::from("schema_version = 1\n\n[directory_access]\n");
    out.push_str(&format!("mode = \"{}\"\n", mode.as_str()));
    if deduped.is_empty() {
        out.push_str("folders = []\n");
    } else {
        out.push_str("folders = [\n");
        for folder in &deduped {
            let escaped = toml::Value::String(folder.clone()).to_string();
            out.push_str(&format!("  {escaped},\n"));
        }
        out.push_str("]\n");
    }
    Ok(out)
}

pub fn save_directory_access_toml(
    config_path: &Path,
    mode: AccessMode,
    folders: &[String],
) -> Result<DirectoryAccessSnapshot> {
    let serialized = serialize_directory_access_toml(mode, folders)?;
    write_atomic_str(config_path, &serialized)?;
    let snapshot = load_directory_access_snapshot(config_path);
    if !snapshot.valid {
        bail!(
            "saved directory access config failed post-write validation: {:?}",
            snapshot.error
        );
    }
    Ok(snapshot)
}

#[derive(Debug, Clone)]
struct CachedAccessState {
    exists: bool,
    len: u64,
    modified: Option<SystemTime>,
    snapshot: DirectoryAccessSnapshot,
    effective_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct DirectoryAccessPolicy {
    config_path: PathBuf,
    home_dir: PathBuf,
    local_drives_override: Option<Vec<PathBuf>>,
    cached: Arc<RwLock<Option<CachedAccessState>>>,
}

impl DirectoryAccessPolicy {
    pub fn new(config_path: PathBuf, home_dir: PathBuf) -> Self {
        Self {
            config_path,
            home_dir,
            local_drives_override: None,
            cached: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_drives_override(mut self, roots: Vec<PathBuf>) -> Self {
        self.local_drives_override = Some(roots);
        *self.cached.write() = None;
        self
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Live `(exists, size, mtime)`-validated snapshot + canonical effective roots cache:
    /// Eliminates redundant `toml::from_str` parsing and `fs::canonicalize` root walks across
    /// every tool call while reflecting `config.toml` edits instantaneously.
    fn snapshot_and_roots(&self) -> (DirectoryAccessSnapshot, Vec<PathBuf>) {
        let stat = fs::metadata(&self.config_path).ok();
        let exists = stat.as_ref().is_some_and(|m| m.is_file());
        let len = stat.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = stat.as_ref().and_then(|m| m.modified().ok());

        if exists && modified.is_some() {
            let g = self.cached.read();
            if let Some(ref c) = *g {
                if c.exists == exists && c.len == len && c.modified == modified {
                    return (c.snapshot.clone(), c.effective_roots.clone());
                }
            }
        }

        let snap = load_directory_access_snapshot(&self.config_path);
        let roots = self.compute_effective_roots(&snap);
        if exists && modified.is_some() {
            *self.cached.write() = Some(CachedAccessState {
                exists,
                len,
                modified,
                snapshot: snap.clone(),
                effective_roots: roots.clone(),
            });
        } else {
            *self.cached.write() = None;
        }
        (snap, roots)
    }

    pub fn snapshot(&self) -> DirectoryAccessSnapshot {
        self.snapshot_and_roots().0
    }

    pub fn save(&self, mode: AccessMode, folders: &[String]) -> Result<DirectoryAccessSnapshot> {
        let res = save_directory_access_toml(&self.config_path, mode, folders)?;
        *self.cached.write() = None;
        Ok(res)
    }

    pub fn effective_roots(&self, snapshot: &DirectoryAccessSnapshot) -> Vec<PathBuf> {
        self.compute_effective_roots(snapshot)
    }

    fn compute_effective_roots(&self, snapshot: &DirectoryAccessSnapshot) -> Vec<PathBuf> {
        if !snapshot.valid {
            return Vec::new();
        }
        match snapshot.mode {
            AccessMode::All => {
                let drives = self
                    .local_drives_override
                    .clone()
                    .unwrap_or_else(discover_mounted_local_drives);
                deduplicate_canonical_roots(drives)
            }
            AccessMode::Selected => {
                let mut roots = Vec::new();
                for folder in &snapshot.folders {
                    let expanded = expand_home(folder, &self.home_dir);
                    if expanded.exists() {
                        if let Ok(canon) = canonicalize_clean(&expanded) {
                            roots.push(canon);
                        }
                    }
                }
                deduplicate_canonical_roots(roots)
            }
        }
    }

    pub fn summary(&self) -> DirectoryAccessSummary {
        let (snap, roots) = self.snapshot_and_roots();
        DirectoryAccessSummary {
            mode: snap.mode,
            all_scope: "local-filesystem".to_string(),
            selected_folder_count: snap.folders.len(),
            effective_root_count: roots.len(),
            denied_because_empty: snap.mode == AccessMode::Selected && roots.is_empty(),
            valid: snap.valid,
            config_path: snap.config_path.to_string_lossy().into_owned(),
            error: snap.error,
        }
    }

    /// Resolves and authorizes a requested path (allowing non-existent leaf/descendant
    /// segments for `write` / `mkdir` while canonicalizing the deepest existing ancestor
    /// to defeat symlink/junction escapes).
    pub fn authorize_path(&self, raw_path: &str, base_cwd: Option<&Path>) -> Result<PathBuf> {
        if raw_path.trim().is_empty() || raw_path.chars().any(|c| c.is_control()) {
            bail!("Invalid empty or control-character path");
        }
        let (snap, roots) = self.snapshot_and_roots();
        if !snap.valid {
            bail!(
                "Directory Access configuration is invalid ({}): {}",
                self.config_path.display(),
                snap.error.unwrap_or_else(|| "parse error".to_string())
            );
        }
        if roots.is_empty() {
            bail!(
                "Directory Access denied for '{}': Selected folders only is active with 0 available folders.",
                raw_path
            );
        }

        let expanded = expand_home(raw_path, &self.home_dir);
        let candidate = if expanded.is_absolute() {
            expanded
        } else if let Some(cwd) = base_cwd {
            cwd.join(expanded)
        } else {
            std::env::current_dir()?.join(expanded)
        };

        let canonical = canonicalize_allow_missing(&candidate)?;
        if is_sensitive_secret_path(&canonical, &self.home_dir) {
            bail!(
                "Access denied to sensitive credential/key path '{}' (set ACX_ALLOW_SECRETS=1 to override).",
                canonical.display()
            );
        }
        if roots.iter().any(|root| is_path_inside_root(&canonical, root)) {
            Ok(canonical)
        } else {
            bail!(
                "Directory Access denied: '{}' (resolved '{}') is outside approved scope (mode: {}). Check --root or Directory Access policy.",
                raw_path,
                canonical.display(),
                snap.mode.as_str()
            )
        }
    }

    /// Returns the deepest approved access root containing `canonical_path`.
    pub fn boundary_root_for(&self, canonical_path: &Path) -> Result<PathBuf> {
        let snap = self.snapshot();
        let mut matching: Vec<PathBuf> = self
            .effective_roots(&snap)
            .into_iter()
            .filter(|root| is_path_inside_root(canonical_path, root))
            .collect();
        matching.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        matching
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("path is outside Directory Access scope"))
    }
}

pub fn is_sensitive_secret_path(canonical: &Path, home_dir: &Path) -> bool {
    if std::env::var("ACX_ALLOW_SECRETS")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return false;
    }

    if let Some(fname) = canonical.file_name().and_then(|n| n.to_str()) {
        let lower = fname.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | ".git-credentials"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "_netrc"
        ) {
            return true;
        }
        if let Some(ext) = canonical.extension().and_then(|e| e.to_str()) {
            if matches!(
                ext.to_ascii_lowercase().as_str(),
                "pem" | "key" | "p12" | "pfx" | "jks" | "kdbx"
            ) {
                return true;
            }
        }
    }

    let home_canon = canonicalize_clean(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
    for sensitive_rel in [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube/config",
        ".docker/config.json",
        ".config/gh/hosts.yml",
        ".azure",
        ".config/gcloud",
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".gemini/oauth_creds.json",
        ".cargo/credentials.toml",
        ".cargo/credentials",
    ] {
        let protected = home_canon.join(sensitive_rel);
        if is_path_inside_root(canonical, &protected) {
            return true;
        }
    }
    false
}

pub fn expand_home(raw: &str, home_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        return home_dir.join(rest);
    }
    PathBuf::from(trimmed)
}

pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(drive) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(drive);
    }
    path
}

pub fn canonicalize_clean(path: &Path) -> Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    Ok(strip_verbatim_prefix(canon))
}

pub fn canonicalize_allow_missing(path: &Path) -> Result<PathBuf> {
    canonicalize_allow_missing_depth(path, 0)
}

fn canonicalize_allow_missing_depth(path: &Path, depth: usize) -> Result<PathBuf> {
    const MAX_SYMLINK_DEPTH: usize = 16;
    if depth > MAX_SYMLINK_DEPTH {
        bail!("too many levels of symbolic links: {}", path.display());
    }

    // First lexically normalize `.` and `..` so non-existent tails cannot retain `..`
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    bail!("path escapes filesystem root: {}", path.display());
                }
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    if normalized.exists() {
        return canonicalize_clean(&normalized);
    }

    let mut missing_tail = Vec::new();
    let mut cursor = normalized.as_path();
    while !cursor.exists() {
        // Detect dangling symlinks (whose target does not exist yet) so they cannot bypass
        // root-boundary or sensitive-path checks.
        if let Ok(meta) = fs::symlink_metadata(cursor) {
            if meta.file_type().is_symlink() {
                let link_target = fs::read_link(cursor)?;
                let mut resolved = if link_target.is_absolute() {
                    link_target
                } else {
                    cursor
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(link_target)
                };
                for seg in missing_tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return canonicalize_allow_missing_depth(&resolved, depth + 1);
            }
        }
        let Some(name) = cursor.file_name() else {
            return Ok(strip_verbatim_prefix(normalized));
        };
        missing_tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Ok(strip_verbatim_prefix(normalized));
        };
        cursor = parent;
    }

    let mut base = canonicalize_clean(cursor)?;
    for seg in missing_tail.into_iter().rev() {
        base.push(seg);
    }
    Ok(base)
}

pub fn is_path_inside_root(candidate: &Path, root: &Path) -> bool {
    let cand_str = normalize_path_key(candidate);
    let root_str = normalize_path_key(root);

    if cand_str == root_str {
        return true;
    }
    #[cfg(windows)]
    {
        let prefix = if root_str.ends_with('\\') || root_str.ends_with('/') {
            root_str
        } else {
            format!("{root_str}\\")
        };
        cand_str.starts_with(&prefix)
    }
    #[cfg(not(windows))]
    {
        let prefix = if root_str.ends_with('/') {
            root_str
        } else {
            format!("{root_str}/")
        };
        cand_str.starts_with(&prefix)
    }
}

pub fn normalize_path_key(path: &Path) -> String {
    let clean = strip_verbatim_prefix(path.to_path_buf());
    #[cfg(windows)]
    {
        let mut s = clean.to_string_lossy().replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        s.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        let mut s = clean.to_string_lossy().into_owned();
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        s
    }
}

fn deduplicate_canonical_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for root in roots {
        let clean = strip_verbatim_prefix(root);
        let key = normalize_path_key(&clean);
        if seen.insert(key) {
            out.push(clean);
        }
    }
    out
}

pub fn discover_mounted_local_drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        use windows::core::PCWSTR;

        const DRIVE_REMOVABLE_CONST: u32 = 2;
        const DRIVE_FIXED_CONST: u32 = 3;
        const DRIVE_RAMDISK_CONST: u32 = 6;

        let mask = unsafe { GetLogicalDrives() };
        let mut drives = Vec::new();
        for bit in 0..26u32 {
            if (mask & (1 << bit)) != 0 {
                let letter = (b'A' + bit as u8) as char;
                let root = PathBuf::from(format!("{letter}:\\"));
                let wide: Vec<u16> = root
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
                if matches!(
                    dtype,
                    DRIVE_FIXED_CONST | DRIVE_REMOVABLE_CONST | DRIVE_RAMDISK_CONST
                ) && root.exists()
                {
                    drives.push(root);
                }
            }
        }
        drives
    }

    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn validates_access_toml_schema_and_fails_closed_on_malformed_input() {
        let dummy = Path::new("access.toml");

        let valid_all = parse_directory_access_toml(
            "# comment\nschema_version = 1\n\n[directory_access]\nmode = \"all\"\nfolders = []\n",
            dummy,
        );
        assert!(valid_all.valid);
        assert_eq!(valid_all.mode, AccessMode::All);

        let valid_sel = parse_directory_access_toml(
            "schema_version = 1\n[directory_access]\nmode = \"selected\"\nfolders = [\"~/work\"]\n",
            dummy,
        );
        assert!(valid_sel.valid);
        assert_eq!(valid_sel.mode, AccessMode::Selected);
        assert_eq!(valid_sel.folders, vec!["~/work".to_string()]);

        for bad in [
            "[directory_access]\nmode = \"all\"\nfolders = []\n",
            "schema_version = 2\n[directory_access]\nmode = \"all\"\nfolders = []\n",
            "schema_version = 1\n[directory_access]\nmode = \"readonly\"\nfolders = []\n",
            "schema_version = 1\n[directory_access]\nmode = \"all\"\nfolders = []\nextra = 1\n",
            "schema_version = 1\n[directory_access]\nmode =\n\"all\"\nfolders = []\n",
            "schema_version = 1\n[directory_access]\nmode = \"selected\"\nfolders = [\"\"]\n",
        ] {
            let snap = parse_directory_access_toml(bad, dummy);
            assert!(!snap.valid, "expected malformed policy to fail closed: {bad}");
        }
    }

    #[test]
    fn selected_zero_folders_denies_all() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        save_directory_access_toml(&cfg, AccessMode::Selected, &[]).unwrap();

        let policy = DirectoryAccessPolicy::new(cfg, dir.path().to_path_buf());
        assert!(policy.authorize_path(dir.path().to_str().unwrap(), None).is_err());
    }

    #[test]
    fn selected_folder_allows_descendants_and_blocks_outside() {
        let dir = tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let cfg = dir.path().join("config.toml");
        save_directory_access_toml(
            &cfg,
            AccessMode::Selected,
            &[allowed.to_string_lossy().into_owned()],
        )
        .unwrap();

        let policy = DirectoryAccessPolicy::new(cfg, dir.path().to_path_buf());
        let ok_child = policy
            .authorize_path(&allowed.join("new_sub/file.rs").to_string_lossy(), None)
            .unwrap();
        assert!(ok_child.ends_with("file.rs"));
        assert!(
            policy
                .authorize_path(&outside.join("secret.txt").to_string_lossy(), None)
                .is_err()
        );
    }

    #[test]
    fn blocks_sensitive_credential_and_private_key_paths_by_default() {
        let dir = tempdir().unwrap();
        let fake_home = dir.path().join("home");
        fs::create_dir_all(fake_home.join(".ssh")).unwrap();
        fs::create_dir_all(fake_home.join(".aws")).unwrap();
        let ssh_key = fake_home.join(".ssh").join("id_ed25519");
        let aws_cred = fake_home.join(".aws").join("credentials");
        let tls_key = dir.path().join("server.key");
        let normal = dir.path().join("lib.rs");
        fs::write(&ssh_key, "PRIVATE").unwrap();
        fs::write(&aws_cred, "SECRET").unwrap();
        fs::write(&tls_key, "KEY").unwrap();
        fs::write(&normal, "pub fn ok() {}").unwrap();

        let cfg = dir.path().join("config.toml");
        save_directory_access_toml(&cfg, AccessMode::All, &[]).unwrap();
        let policy = DirectoryAccessPolicy::new(cfg, fake_home.clone());

        assert!(policy.authorize_path(&ssh_key.to_string_lossy(), None).is_err());
        assert!(policy.authorize_path(&aws_cred.to_string_lossy(), None).is_err());
        assert!(policy.authorize_path(&tls_key.to_string_lossy(), None).is_err());
        assert!(policy.authorize_path(&normal.to_string_lossy(), None).is_ok());

        let docker_cfg = fake_home.join(".docker").join("config.json");
        fs::create_dir_all(docker_cfg.parent().unwrap()).unwrap();
        fs::write(&docker_cfg, "{}").unwrap();
        let kdbx = dir.path().join("vault.kdbx");
        fs::write(&kdbx, "DB").unwrap();
        assert!(policy.authorize_path(&docker_cfg.to_string_lossy(), None).is_err());
        assert!(policy.authorize_path(&kdbx.to_string_lossy(), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_cannot_escape_workspace_or_hit_sensitive_paths() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Dangling symlink pointing to a non-existent file outside the workspace
        let escape_link = ws.join("escape.txt");
        symlink(outside.join("not_yet_created.txt"), &escape_link).unwrap();

        let cfg = dir.path().join("config.toml");
        save_directory_access_toml(
            &cfg,
            AccessMode::Selected,
            &[ws.to_string_lossy().into_owned()],
        )
        .unwrap();
        let policy = DirectoryAccessPolicy::new(cfg, dir.path().to_path_buf());
        assert!(
            policy
                .authorize_path(&escape_link.to_string_lossy(), Some(&ws))
                .is_err(),
            "dangling symlink escaping workspace must be denied"
        );
    }
}
