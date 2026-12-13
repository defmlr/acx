use crate::cache::{
    CachedTextFile, IndexedWorkspaceFile, MAX_OPPORTUNISTIC_SOURCE_BYTES, WorkspaceCache,
    compute_trigram_bloom, is_cacheable_source_file,
};
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobMatcher};
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use crate::access::DirectoryAccessPolicy;
use crate::atomic_fs::write_atomic_str;
use uuid::Uuid;

const DEFAULT_READ_CHAR_BUDGET: usize = 32_000;
const MULTI_READ_CHAR_BUDGET: usize = 64_000;
pub const GREP_CHAR_BUDGET: usize = 14_000;
const MAX_GREP_FILE_BYTES: usize = 8 * 1024 * 1024;
const GREP_DIVERSITY_GROUP_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, Default)]
pub struct GrepOptions {
    pub context_lines: usize,
    pub max_matches: Option<usize>,
    pub max_chars: Option<usize>,
    pub ignore_case: bool,
    pub files_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadMode {
    Auto,
    Content,
    Outline,
    Skeleton,
}

impl Default for ReadMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadTarget {
    #[serde(alias = "file_path", alias = "filePath")]
    pub path: String,
    #[serde(default, alias = "start_line", alias = "startLine")]
    pub offset: Option<usize>,
    #[serde(default, alias = "max_lines", alias = "maxLines")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub mode: Option<ReadMode>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default, alias = "max_chars")]
    pub max_chars: Option<usize>,
    #[serde(default, alias = "known_sha256", alias = "ifNoneMatch")]
    pub known_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadFileMeta {
    pub path: String,
    pub total_lines: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub truncated: bool,
    pub mode_used: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ReadExecutionResult {
    pub text: String,
    pub files: Vec<ReadFileMeta>,
}

fn symbol_regex() -> &'static Regex {
    static SYMBOL_RE: OnceLock<Regex> = OnceLock::new();
    SYMBOL_RE.get_or_init(|| {
        Regex::new(
            r"^(?:#{1,5}\s+\S+|\[[A-Za-z0-9_.-]+\]\s*$|\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:fn|struct|enum|trait|impl|mod|type|const|static|union)\s+[A-Za-z0-9_<]+|\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|enum|namespace|const|struct)\s+[A-Za-z0-9_]+|\s*(?:template\s*<[^>]*>\s*)?(?:class|struct|union|enum(?:\s+class)?|namespace)\s+[A-Za-z0-9_:]+|\s*(?:class|def|async\s+def)\s+[A-Za-z0-9_]+|\s*(?:func|type)\s+(?:\([^)]+\)\s*)?[A-Za-z0-9_]+|\s*(?:cbuffer|tbuffer|ConstantBuffer|Shader|SubShader|Pass|technique11|technique|CBUFFER_START)\b.*)",
        )
        .unwrap()
    })
}

/// Fast multi-language structural symbol recognizer covering Rust, TypeScript/JS, Python, Go,
/// Markdown/TOML, PLUS C/C++20 (`Class::Method`, `Class::~Class`, trailing-return templates)
/// and HLSL/GLSL (`cbuffer`, `void CSMain`, `float4 PSMain`) with zero regex backtracking!
fn is_structural_symbol_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    // 5ns ASCII fast-reject prefilter: skip comment, delimiter, and routine statement lines before regex
    let b0 = trimmed.as_bytes()[0];
    if matches!(
        b0,
        b'/' | b'*' | b'{' | b'}' | b';' | b')' | b'"' | b'\'' | b'|' | b'-'
    ) {
        return false;
    }
    for kw in [
        "let ", "let\t", "mut ", "return ", "return;", "if ", "if(", "else ", "else{", "for ",
        "while ", "match ", "assert", "println!", "eprintln!", "format!", "bail!",
    ] {
        if trimmed.starts_with(kw) {
            return false;
        }
    }
    if symbol_regex().is_match(line) {
        return true;
    }
    is_c_family_function_header(line)
}

fn is_c_family_function_header(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut leading_spaces = 0usize;
    let mut leading_tabs = 0usize;
    for &b in bytes {
        if b == b' ' {
            leading_spaces += 1;
        } else if b == b'\t' {
            leading_tabs += 1;
        } else {
            break;
        }
    }
    if leading_spaces > 8 || leading_tabs > 2 {
        return false;
    }

    let code = line.split("//").next().unwrap_or(line).trim();
    // Statements ending with `;` or containing string literals are calls/declarations, not function headers
    if code.ends_with(';') || code.contains('"') {
        return false;
    }
    if code.len() < 4 {
        return false;
    }
    let first_b = code.as_bytes()[0];
    if matches!(
        first_b,
        b'#' | b'/' | b'*' | b'{' | b'}' | b')' | b'[' | b';' | b':' | b'"' | b'\''
    ) {
        return false;
    }

    let Some(paren_idx) = code.find('(') else {
        return false;
    };
    let before = code[..paren_idx].trim_end();
    if before.is_empty() {
        return false;
    }
    if before.contains('.')
        || before.contains("->")
        || before.contains(';')
        || before.contains('{')
        || before.contains('}')
        || (before.contains('=') && !before.contains("operator"))
    {
        return false;
    }

    let first_word = before
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if matches!(
        first_word,
        "if" | "else"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "co_return"
            | "co_yield"
            | "co_await"
            | "throw"
            | "case"
            | "delete"
            | "new"
            | "sizeof"
            | "alignof"
            | "decltype"
            | "static_assert"
            | "assert"
            | "typedef"
            | "using"
            | "friend"
            | "extern"
            | "elif"
    ) {
        return false;
    }

    // 1. Out-of-line C++ method, constructor, or destructor (`Class::Method(`, `Class::~Class(`)
    if let Some(colons) = before.rfind("::") {
        let member = before[colons + 2..].trim();
        let member_ident = member.strip_prefix('~').unwrap_or(member);
        if !member_ident.is_empty()
            && (member_ident.starts_with("operator")
                || member_ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return true;
        }
    }

    // 2. C / C++ / HLSL / C# / Java typed function (`void CSMain(`, `static inline float4 EvalBRDF(`)
    // Require at least two whitespace-separated tokens (type + function name) outside `<...>` templates!
    let mut angle_depth = 0i32;
    let mut token_count = 0usize;
    let mut in_tok = false;
    for ch in before.chars() {
        match ch {
            '<' => {
                angle_depth += 1;
                if !in_tok {
                    token_count += 1;
                    in_tok = true;
                }
            }
            '>' => {
                angle_depth = (angle_depth - 1).max(0);
            }
            c if c.is_whitespace() && angle_depth == 0 => {
                in_tok = false;
            }
            _ => {
                if !in_tok {
                    token_count += 1;
                    in_tok = true;
                }
            }
        }
    }
    if token_count < 2 {
        return false;
    }

    let last_tok = before
        .rsplit_once(char::is_whitespace)
        .map(|(_, r)| r.trim_start_matches(['*', '&']))
        .unwrap_or("");
    if last_tok.is_empty() {
        return false;
    }
    let first_ident_b = last_tok.as_bytes()[0];
    if !(first_ident_b.is_ascii_alphabetic() || first_ident_b == b'_' || first_ident_b == b'~') {
        return false;
    }
    let valid_name = last_tok
        .strip_prefix('~')
        .unwrap_or(last_tok)
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid_name {
        return false;
    }

    // Reject C++ variable constructor initialization like `std::string foo("bar");`
    if code.ends_with(");") {
        let inside_parens = &code[paren_idx + 1..code.len() - 2].trim();
        if inside_parens.starts_with('"')
            || inside_parens.starts_with('\'')
            || inside_parens
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
        {
            return false;
        }
    }

    true
}

/// Builds a 1-screen Holographic Workspace Topology Capsule (< 1 KB) during `open_workspace`
/// so connected frontier agents grasp project stack, workspace crates/packages, module density,
/// and Git branch in Turn 1 without burning 4-5 orientation round-trips.
pub fn build_workspace_topology(cache: &WorkspaceCache, workspace_root: &Path) -> String {
    let indexed = cache.file_index(workspace_root);
    let mut sections = Vec::new();

    // 1. Fast in-process Git HEAD branch/commit reader (0 subprocess overhead!)
    if let Some(git_head) = read_git_head_fast(workspace_root) {
        sections.push(format!("Git HEAD: {git_head}"));
    }

    // 2. Stack & manifest quick summary (Cargo / Node / Python / Go)
    let mut stack_notes = Vec::new();
    let cargo_toml = workspace_root.join("Cargo.toml");
    if cargo_toml.is_file() {
        if let Ok(txt) = fs::read_to_string(&cargo_toml) {
            if let Ok(val) = toml::from_str::<toml::Value>(&txt) {
                if let Some(members) = val
                    .get("workspace")
                    .and_then(|w| w.get("members"))
                    .and_then(|m| m.as_array())
                {
                    let list: Vec<&str> = members.iter().filter_map(|v| v.as_str()).collect();
                    stack_notes.push(format!("Rust workspace ({} crates): {}", list.len(), list.join(", ")));
                } else if let Some(pkg_name) = val
                    .get("package")
                    .and_then(|p| p.get("name"))
                    .and_then(|n| n.as_str())
                {
                    stack_notes.push(format!("Rust package: {pkg_name}"));
                }
            }
        }
    }
    let pkg_json = workspace_root.join("package.json");
    if pkg_json.is_file() {
        if let Ok(txt) = fs::read_to_string(&pkg_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("node-app");
                let scripts: Vec<&str> = val
                    .get("scripts")
                    .and_then(|s| s.as_object())
                    .map(|o| o.keys().map(String::as_str).take(6).collect())
                    .unwrap_or_default();
                if scripts.is_empty() {
                    stack_notes.push(format!("Node/TS package: {name}"));
                } else {
                    stack_notes.push(format!("Node/TS `{name}` scripts: {}", scripts.join(", ")));
                }
            }
        }
    }
    if workspace_root.join("pyproject.toml").is_file() {
        stack_notes.push("Python (pyproject.toml)".to_string());
    }
    let cmake_lists = workspace_root.join("CMakeLists.txt");
    if cmake_lists.is_file() {
        let proj = fs::read_to_string(&cmake_lists)
            .ok()
            .and_then(|t| {
                let re = Regex::new(r"(?i)\bproject\s*\(\s*([A-Za-z0-9_.-]+)").ok()?;
                re.captures(&t)
                    .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
            })
            .unwrap_or_else(|| "CMake".to_string());
        stack_notes.push(format!("C/C++ (CMake: {proj})"));
    }
    if !stack_notes.is_empty() {
        sections.push(format!("Stack: {}", stack_notes.join(" | ")));
    }

    // 3. 2-level module density map from cached file index
    let mut buckets: BTreeMap<String, (usize, BTreeMap<String, usize>)> = BTreeMap::new();
    for f in indexed.iter() {
        let parts: Vec<&str> = f.rel_slash.split('/').collect();
        let module_key = match parts.as_slice() {
            [_single] => "(root)".to_string(),
            [first, _second] => format!("{first}/"),
            [first, second, ..] if matches!(*first, "crates" | "packages" | "apps" | "services" | "libs") => {
                format!("{first}/{second}/")
            }
            [first, ..] => format!("{first}/"),
            [] => "(root)".to_string(),
        };
        let ext = Path::new(&f.file_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("file")
            .to_ascii_lowercase();
        let entry = buckets.entry(module_key).or_insert_with(|| (0, BTreeMap::new()));
        entry.0 += 1;
        *entry.1.entry(ext).or_insert(0) += 1;
    }

    let mut mod_lines = Vec::new();
    for (module, (count, exts)) in buckets.into_iter().take(16) {
        let mut ext_vec: Vec<(String, usize)> = exts.into_iter().collect();
        ext_vec.sort_by(|a, b| b.1.cmp(&a.1));
        let top_exts: Vec<String> = ext_vec
            .into_iter()
            .take(3)
            .map(|(e, n)| format!("{n} .{e}"))
            .collect();
        mod_lines.push(format!("  {module:<28} {count:>3} files ({})", top_exts.join(", ")));
    }
    if !mod_lines.is_empty() {
        sections.push(format!(
            "[Topology: {} indexed files]\n{}",
            indexed.len(),
            mod_lines.join("\n")
        ));
    }

    sections.join("\n")
}

fn read_git_head_fast(workspace_root: &Path) -> Option<String> {
    let dot_git = workspace_root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let ptr = fs::read_to_string(&dot_git).ok()?;
        let rel = ptr.trim().strip_prefix("gitdir:")?.trim();
        workspace_root.join(rel)
    } else {
        return None;
    };

    if git_dir.join("reftable").exists() {
        return None;
    }

    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = head.trim();
    if let Some(r) = trimmed.strip_prefix("ref:") {
        let ref_rel = r.trim();
        let branch = ref_rel.strip_prefix("refs/heads/").unwrap_or(ref_rel);
        if branch == ".invalid" || ref_rel.contains("..") {
            return None;
        }
        let ref_file = git_dir.join(ref_rel);
        if let Ok(sha) = fs::read_to_string(ref_file) {
            let short: String = sha.trim().chars().take(7).collect();
            return Some(format!("{branch} ({short})"));
        }
        Some(branch.to_string())
    } else {
        let short: String = trimmed.chars().take(7).collect();
        Some(format!("detached ({short})"))
    }
}

/// High-efficiency single, multi-file, or symbol-scoped reader with structural `outline` support
/// and two-stage water-filling fair-share allocation so small files never starve large files.
pub fn execute_read(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    targets: &[ReadTarget],
    max_chars: Option<usize>,
) -> Result<ReadExecutionResult> {
    if targets.is_empty() {
        bail!("Provide path or non-empty paths array");
    }
    let total_budget = max_chars
        .unwrap_or(if targets.len() == 1 {
            DEFAULT_READ_CHAR_BUDGET
        } else {
            MULTI_READ_CHAR_BUDGET
        })
        .clamp(512, 250_000);

    if targets.len() == 1 {
        let cap = targets[0]
            .max_chars
            .map(|c| c.min(total_budget))
            .unwrap_or(total_budget)
            .max(512);
        let (section, meta) = render_single_read_target(cache, access, workspace_root, &targets[0], cap)?;
        return Ok(ReadExecutionResult {
            text: section,
            files: vec![meta],
        });
    }

    // Stage 1: render each target up to its individual ceiling (or `total_budget`) so small files
    // automatically donate 100% of their unused space to larger sibling files. Per-file errors are
    // rendered inline so one missing path never discards valid sibling files.
    let mut rendered: Vec<(String, Option<ReadFileMeta>)> = Vec::with_capacity(targets.len());
    for target in targets {
        let soft_cap = target
            .max_chars
            .map(|c| c.clamp(512, total_budget))
            .unwrap_or(total_budget);
        match render_single_read_target(cache, access, workspace_root, target, soft_cap) {
            Ok((sec, meta)) => rendered.push((sec, Some(meta))),
            Err(err) => rendered.push((
                format!("=== {} (ERROR) ===\nError: {err:#}", target.path),
                None,
            )),
        }
    }

    if rendered.iter().all(|(_, m)| m.is_none()) {
        let all_errs: Vec<&str> = rendered.iter().map(|(s, _)| s.as_str()).collect();
        bail!("{}", all_errs.join("\n\n"));
    }

    let sep_overhead = targets.len().saturating_sub(1) * 2;
    let natural_sum: usize = rendered.iter().map(|(s, _)| s.len()).sum();
    if natural_sum + sep_overhead > total_budget {
        let net_budget = total_budget.saturating_sub(sep_overhead);
        let lengths: Vec<usize> = rendered.iter().map(|(s, _)| s.len()).collect();
        let weights = vec![10u32; rendered.len()];
        let caps = compute_weighted_waterfill_caps(&lengths, &weights, net_budget, 512);
        for (i, ((sec, meta_opt), &cap)) in rendered.iter_mut().zip(caps.iter()).enumerate() {
            if sec.len() > cap && meta_opt.is_some() {
                let target_cap = targets[i]
                    .max_chars
                    .map(|c| c.min(cap))
                    .unwrap_or(cap)
                    .max(512);
                if let Ok((re_sec, re_meta)) = render_single_read_target(
                    cache,
                    access,
                    workspace_root,
                    &targets[i],
                    target_cap,
                ) {
                    *sec = re_sec;
                    *meta_opt = Some(re_meta);
                }
            }
        }
    }

    let mut combined = String::with_capacity(total_budget.min(natural_sum + sep_overhead + 64));
    let mut metas = Vec::with_capacity(rendered.len());
    for (idx, (sec, meta_opt)) in rendered.into_iter().enumerate() {
        if idx > 0 {
            combined.push_str("\n\n");
        }
        combined.push_str(&sec);
        if let Some(meta) = meta_opt {
            metas.push(meta);
        }
    }

    Ok(ReadExecutionResult {
        text: combined,
        files: metas,
    })
}

fn render_single_read_target(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    target: &ReadTarget,
    per_target_budget: usize,
) -> Result<(String, ReadFileMeta)> {
    let resolved = access.authorize_path(&target.path, Some(workspace_root))?;
    if is_image_extension(&resolved) {
        bail!(
            "Image file detected ({}). Use `read_media` for PNG/JPEG/WebP/GIF files (Base64/text serialization is prohibited).",
            target.path
        );
    }

    let cached = cache
        .read_text(&resolved)
        .with_context(|| format!("failed to read '{}'", target.path))?;
    let display_rel = relative_display(&resolved, workspace_root);
    let mode = target.mode.unwrap_or_default();
    // Reserve header framing margin so total section stays inside `per_target_budget`
    let body_budget = per_target_budget.saturating_sub(140).max(256);

    if let Some(known) = target
        .known_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= 8)
    {
        if cached.sha256.starts_with(known) {
            let section = format!(
                "=== {} (unchanged, {} lines, sha256:{} — identical to prior read; pass fresh:true for full text) ===",
                display_rel,
                cached.line_count,
                &cached.sha256[..12]
            );
            let meta = ReadFileMeta {
                path: display_rel,
                total_lines: cached.line_count,
                start_line: 1,
                end_line: cached.line_count,
                truncated: false,
                mode_used: "unchanged_stub".to_string(),
                sha256: cached.sha256,
            };
            return Ok((section, meta));
        }
    }

    if mode == ReadMode::Outline {
        let outline = get_or_build_outline(cache, &resolved, &cached.sha256, &cached.content);
        let section = format!(
            "=== {} (outline, {} lines, sha256:{}) ===\n{}",
            display_rel,
            cached.line_count,
            &cached.sha256[..12],
            truncate_lines_clean(&outline, body_budget)
        );
        let meta = ReadFileMeta {
            path: display_rel,
            total_lines: cached.line_count,
            start_line: 1,
            end_line: cached.line_count,
            truncated: outline.len() > body_budget,
            mode_used: "outline".to_string(),
            sha256: cached.sha256,
        };
        return Ok((section, meta));
    }

    if mode == ReadMode::Skeleton {
        let skel = get_or_build_skeleton(cache, &resolved, &cached.sha256, &cached.content);
        let section = format!(
            "=== {} (skeleton, {} lines, sha256:{}) ===\n{}",
            display_rel,
            cached.line_count,
            &cached.sha256[..12],
            truncate_lines_clean(&skel, body_budget)
        );
        let meta = ReadFileMeta {
            path: display_rel,
            total_lines: cached.line_count,
            start_line: 1,
            end_line: cached.line_count,
            truncated: skel.len() > body_budget,
            mode_used: "skeleton".to_string(),
            sha256: cached.sha256,
        };
        return Ok((section, meta));
    }

    let total_lines = cached.line_count;

    // Symbol-scoped surgical extraction (`symbol: "DispatchLightingPass"` -> exact brace/indent body!)
    if let Some(sym_query) = target
        .symbol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lines: Vec<&str> = cached.content.lines().collect();
        if let Some((sym_start_idx, sym_end_idx, matched_sig)) =
            locate_symbol_span(&lines, sym_query)
        {
            let (slice_text, actual_end_line) =
                format_numbered_slice(&lines, sym_start_idx, sym_end_idx, body_budget);
            let start_line_1 = sym_start_idx + 1;
            let truncated = actual_end_line < sym_end_idx;
            let section = format!(
                "=== {} [symbol `{}`: lines {}-{} of {}, sha256:{}] ===\n{}",
                display_rel,
                matched_sig,
                start_line_1,
                actual_end_line,
                total_lines,
                &cached.sha256[..12],
                slice_text
            );
            let meta = ReadFileMeta {
                path: display_rel,
                total_lines,
                start_line: start_line_1,
                end_line: actual_end_line,
                truncated,
                mode_used: "symbol".to_string(),
                sha256: cached.sha256,
            };
            return Ok((section, meta));
        } else {
            let outline = get_or_build_outline(cache, &resolved, &cached.sha256, &cached.content);
            let section = format!(
                "=== {} (symbol `{}` not found; available outline symbols below) ===\n{}",
                display_rel,
                sym_query,
                truncate_lines_clean(&outline, body_budget)
            );
            let meta = ReadFileMeta {
                path: display_rel,
                total_lines,
                start_line: 1,
                end_line: total_lines,
                truncated: false,
                mode_used: "symbol_fallback_outline".to_string(),
                sha256: cached.sha256,
            };
            return Ok((section, meta));
        }
    }

    let start_idx = target
        .offset
        .unwrap_or(1)
        .saturating_sub(1)
        .min(total_lines);
    let max_lines = target.limit.unwrap_or(total_lines);
    let requested_end = start_idx.saturating_add(max_lines).min(total_lines);

    let has_explicit_slice = target.offset.is_some() || target.limit.is_some();
    if mode == ReadMode::Auto && !has_explicit_slice {
        if let Some(digest) = crate::smart_read::try_render_structured_guard(
            &resolved,
            &display_rel,
            &cached.content,
            total_lines,
            &cached.sha256,
            body_budget,
        ) {
            let meta = ReadFileMeta {
                path: display_rel,
                total_lines,
                start_line: 1,
                end_line: total_lines,
                truncated: true,
                mode_used: digest.mode_used.to_string(),
                sha256: cached.sha256,
            };
            return Ok((digest.rendered, meta));
        }
    }
    if mode == ReadMode::Auto
        && !has_explicit_slice
        && cached.content.len() > body_budget
        && total_lines > 120
    {
        let outline = get_or_build_outline(cache, &resolved, &cached.sha256, &cached.content);
        let outline_budget = (body_budget / 2).min(6_000);
        let trimmed_outline = truncate_lines_clean(&outline, outline_budget);
        let preview_budget = body_budget.saturating_sub(trimmed_outline.len() + 200);

        let (preview_text, end_line) =
            format_numbered_cached_slice(&cached, 0, total_lines, preview_budget);
        let section = format!(
            "=== {} ({} lines, smart-digest: lines 1-{} + full structural outline; pass `symbol` or `offset`/`limit` for exact sections) ===\n[Structural Map]\n{}\n\n[Lines 1-{}]\n{}",
            display_rel,
            total_lines,
            end_line,
            trimmed_outline,
            end_line,
            preview_text
        );
        let meta = ReadFileMeta {
            path: display_rel,
            total_lines,
            start_line: 1,
            end_line,
            truncated: end_line < total_lines,
            mode_used: "smart_digest".to_string(),
            sha256: cached.sha256,
        };
        Ok((section, meta))
    } else {
        // O(1) direct byte-offset slice using precomputed `CachedTextFile::line_starts` (0 Vec<&str> allocations!)
        let (slice_text, actual_end_line) =
            format_numbered_cached_slice(&cached, start_idx, requested_end, body_budget);
        let start_line_1 = if total_lines == 0 { 0 } else { start_idx + 1 };
        // Only mark `truncated = true` when `body_budget` cut short the caller's `requested_end`!
        let truncated = actual_end_line < requested_end;
        let next_hint = if actual_end_line < total_lines {
            format!("; next offset={}", actual_end_line + 1)
        } else {
            "; EOF".to_string()
        };
        let section = format!(
            "=== {} (lines {}-{} of {}{}, sha256:{}) ===\n{}",
            display_rel,
            start_line_1,
            actual_end_line,
            total_lines,
            next_hint,
            &cached.sha256[..12],
            slice_text
        );
        let meta = ReadFileMeta {
            path: display_rel,
            total_lines,
            start_line: start_line_1,
            end_line: actual_end_line,
            truncated,
            mode_used: "content".to_string(),
            sha256: cached.sha256,
        };
        Ok((section, meta))
    }
}

/// Identifier-boundary check that handles `~Destructor` and `Class::Method` without compiling a `Regex`!
fn contains_ident_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let h_bytes = haystack.as_bytes();
    for (pos, _) in haystack.match_indices(needle) {
        let left_ok = pos == 0 || {
            let prev = h_bytes[pos - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let end = pos + needle.len();
        let right_ok = end == h_bytes.len() || {
            let next = h_bytes[end];
            !(next.is_ascii_alphanumeric() || next == b'_')
        };
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn looks_like_forward_prototype(lines: &[&str], decl_idx: usize) -> bool {
    for &line in lines.iter().skip(decl_idx).take(6) {
        let code = line.split("//").next().unwrap_or(line).trim_end();
        if code.contains('{') {
            return false;
        }
        if code.ends_with(';') {
            return true;
        }
    }
    false
}

/// Finds the exact `(start_idx, end_exclusive_idx, short_signature)` of a named symbol
/// using multi-language structural recognition + brace/indent/heading scope tracking.
fn locate_symbol_span(lines: &[&str], query: &str) -> Option<(usize, usize, String)> {
    let q_lower = query.to_ascii_lowercase();

    // Rank: 0 = exact boundary + `{` body, 1 = exact boundary prototype `;`, 2 = substring + body, 3 = substring prototype
    let mut best_match: Option<(usize, u8)> = None;
    for (idx, &line) in lines.iter().enumerate() {
        if !is_structural_symbol_line(line) {
            continue;
        }
        let base_rank = if contains_ident_boundary(line, query) {
            0u8
        } else if line.to_ascii_lowercase().contains(&q_lower) {
            2u8
        } else {
            continue;
        };
        let proto_penalty = u8::from(looks_like_forward_prototype(lines, idx));
        let rank = base_rank + proto_penalty;
        if best_match.is_none_or(|(_, prev_r)| rank < prev_r) {
            best_match = Some((idx, rank));
            if rank == 0 {
                break;
            }
        }
    }

    let (decl_idx, _) = best_match?;
    // Include immediately preceding doc comments, Rust/HLSL/C++ attributes (`#[...]`, `[numthreads...]`, `[[...]]`), and C++ `template <...>`!
    let mut start_idx = decl_idx;
    while start_idx > 0 {
        let prev = lines[start_idx - 1].trim();
        if prev.starts_with("///")
            || prev.starts_with("//!")
            || prev.starts_with("#[")
            || prev.starts_with('[')
            || prev.starts_with('@')
            || prev.starts_with("template")
            || prev.starts_with("requires ")
        {
            start_idx -= 1;
        } else {
            break;
        }
    }

    let decl_trim = lines[decl_idx].trim();
    let sig: String = decl_trim
        .trim_end_matches('{')
        .trim_end()
        .chars()
        .take(72)
        .collect();

    // Markdown heading span
    if decl_trim.starts_with('#') {
        let level = decl_trim.chars().take_while(|&c| c == '#').count();
        let mut end = decl_idx + 1;
        while end < lines.len() {
            let t = lines[end].trim_start();
            if t.starts_with('#') {
                let l = t.chars().take_while(|&c| c == '#').count();
                if l <= level && t.chars().nth(l) == Some(' ') {
                    break;
                }
            }
            end += 1;
        }
        return Some((start_idx, end, sig));
    }

    // Brace-scoped languages (Rust, C/C++, TS/JS, Go, Java, C#, HLSL):
    // use `BraceScanState` so `'{'` / `"{"` / `r#"{"#` / comments never corrupt brace depth!
    let mut brace_depth: i32 = 0;
    let mut opened_brace = false;
    let mut scan_state = BraceScanState::default();
    for (idx, &line) in lines.iter().enumerate().skip(decl_idx) {
        let (saw_open, delta) = scan_state.scan_line(line);
        if saw_open {
            opened_brace = true;
        }
        brace_depth += delta;
        if opened_brace && brace_depth <= 0 {
            return Some((start_idx, (idx + 1).min(lines.len()), sig));
        }
        let code_part = line.split("//").next().unwrap_or(line);
        if !opened_brace
            && !scan_state.in_block_comment
            && scan_state.in_normal_str.is_none()
            && scan_state.in_raw_str_hashes.is_none()
            && code_part.trim_end().ends_with(';')
            && idx >= decl_idx
        {
            return Some((start_idx, (idx + 1).min(lines.len()), sig));
        }
        // Python indent fallback when `:` opens block without `{`
        if !opened_brace && idx == decl_idx && decl_trim.ends_with(':') {
            let base_indent = lines[decl_idx]
                .chars()
                .take_while(|c| c.is_whitespace())
                .count();
            let mut end = decl_idx + 1;
            while end < lines.len() {
                let l = lines[end];
                if !l.trim().is_empty() {
                    let ind = l.chars().take_while(|c| c.is_whitespace()).count();
                    if ind <= base_indent {
                        break;
                    }
                }
                end += 1;
            }
            return Some((start_idx, end, sig));
        }
        if idx - decl_idx > 600 {
            break;
        }
    }

    Some((start_idx, (decl_idx + 80).min(lines.len()), sig))
}

fn format_numbered_cached_slice(
    cached: &CachedTextFile,
    start_idx: usize,
    end_idx: usize,
    char_budget: usize,
) -> (String, usize) {
    use std::fmt::Write;
    let total = cached.line_count;
    let end_clamped = end_idx.min(total);
    if total == 0 || start_idx >= end_clamped {
        return (String::new(), start_idx);
    }
    let mut out = String::with_capacity(char_budget.min((end_clamped - start_idx) * 64).min(16_384));
    let mut last_line_1 = start_idx;
    for idx in start_idx..end_clamped {
        let line_no = idx + 1;
        let line = cached.line_str(idx);
        let prev_len = out.len();
        if !out.is_empty() {
            out.push('\n');
        }
        if line.len() <= 500 {
            let _ = write!(out, "{line_no:>4}: {line}");
        } else if line.chars().count() > 500 {
            let clipped: String = line.chars().take(497).collect();
            let _ = write!(out, "{line_no:>4}: {clipped}...");
        } else {
            let _ = write!(out, "{line_no:>4}: {line}");
        }
        if prev_len > 0 && out.len() > char_budget {
            out.truncate(prev_len);
            break;
        }
        last_line_1 = line_no;
    }
    (out, last_line_1)
}

fn format_numbered_slice(
    lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    char_budget: usize,
) -> (String, usize) {
    if lines.is_empty() || start_idx >= end_idx {
        return (String::new(), start_idx);
    }
    let mut out = String::with_capacity(char_budget.min(8192));
    let mut last_line_1 = start_idx;
    for (idx, &line) in lines[start_idx..end_idx].iter().enumerate() {
        let line_no = start_idx + idx + 1;
        let display_line: String = if line.chars().count() > 500 {
            let mut s: String = line.chars().take(497).collect();
            s.push_str("...");
            s
        } else {
            line.to_string()
        };
        let formatted = format!("{line_no:>4}: {display_line}\n");
        if !out.is_empty() && out.len() + formatted.len() > char_budget {
            break;
        }
        out.push_str(&formatted);
        last_line_1 = line_no;
    }
    if out.ends_with('\n') {
        out.pop();
    }
    (out, last_line_1)
}

fn get_or_build_outline(
    cache: &WorkspaceCache,
    path: &Path,
    sha256: &str,
    content: &str,
) -> Arc<String> {
    if let Ok(hit) = cache.read_text(path) {
        if hit.sha256 == sha256 {
            if let Some(existing) = hit.outline {
                return existing;
            }
        }
    }
    let built = Arc::new(extract_structural_outline(content));
    cache.set_outline(path, sha256, built.clone());
    built
}

fn get_or_build_skeleton(
    cache: &WorkspaceCache,
    path: &Path,
    sha256: &str,
    content: &str,
) -> Arc<String> {
    if let Ok(hit) = cache.read_text(path) {
        if hit.sha256 == sha256 {
            if let Some(existing) = hit.skeleton {
                return existing;
            }
        }
    }
    let built = Arc::new(extract_structural_skeleton(content));
    cache.set_skeleton(path, sha256, built.clone());
    built
}

/// Fast multi-language symbol & heading outline extractor (`L<num>: <signature>`).
pub fn extract_structural_outline(content: &str) -> String {
    let mut items = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        if is_structural_symbol_line(trimmed_end) {
            let clean = trimmed_end.trim_end_matches('{').trim_end();
            let clipped: String = clean.chars().take(120).collect();
            items.push(format!("L{}: {}", idx + 1, clipped));
            if items.len() >= 250 {
                items.push(format!(
                    "... (capped at 250 symbols; total {} lines)",
                    content.lines().count()
                ));
                break;
            }
        }
    }
    if items.is_empty() {
        format!(
            "(No top-level symbols matched; {} lines total)",
            content.lines().count()
        )
    } else {
        items.join("\n")
    }
}

/// High-density code skeletonizer (`mode: "skeleton"`):
/// Preserves imports, constants, struct/enum/trait/class/impl declarations, doc comments,
/// and exact function signatures while folding multi-line function bodies (`>= 4` lines)
/// into a single `{ /* Lstart..Lend (N lines) */ }` stub — cutting large-file inspection
/// tokens by 75–92% while keeping every type & line anchor intact!
pub fn extract_structural_skeleton(content: &str) -> String {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((content.len() / 4).max(256));
    let mut i = 0usize;
    let total = lines.len();

    while i < total {
        let line = lines[i];
        let trimmed = line.trim();

        // Detect function/method headers whose body opens with `{` on this line or within 24 lines
        // (covers 10–18 parameter Rust/C++/Direct2D signatures and multi-line `where` bounds!)
        let looks_like_fn = is_foldable_function_header(trimmed);
        if looks_like_fn {
            let mut open_idx = None;
            let mut sig_scan = BraceScanState::default();
            for j in i..(i + 25).min(total) {
                let tj = lines[j].trim();
                let (saw_open, _) = sig_scan.scan_line(lines[j]);
                if tj.ends_with(';') && !saw_open {
                    // Forward declaration or trait method without body
                    break;
                }
                if saw_open {
                    open_idx = Some(j);
                    break;
                }
            }
            if let Some(body_start) = open_idx {
                // Find matching closing `}` across multi-line strings, Rust raw strings (`r#"..."#`), and block comments!
                let mut depth = 0i32;
                let mut body_end = None;
                let mut scan_state = BraceScanState::default();
                for (j, l) in lines.iter().enumerate().skip(body_start) {
                    let (_, delta) = scan_state.scan_line(l);
                    depth += delta;
                    if depth <= 0 && j >= body_start {
                        body_end = Some(j);
                        break;
                    }
                }
                if let Some(end_idx) = body_end {
                    let body_span = end_idx.saturating_sub(body_start) + 1;
                    if body_span >= 4 {
                        // Emit signature lines `i..body_start`, then fold `body_start..=end_idx`
                        for sig_idx in i..body_start {
                            out.push_str(&format!("{:>4}: {}\n", sig_idx + 1, lines[sig_idx]));
                        }
                        let prefix_before_brace = lines[body_start]
                            .split('{')
                            .next()
                            .unwrap_or("")
                            .trim_end();
                        out.push_str(&format!(
                            "{:>4}: {} {{ /* L{}..{} ({} lines) */ }}\n",
                            body_start + 1,
                            prefix_before_brace,
                            body_start + 1,
                            end_idx + 1,
                            body_span
                        ));
                        i = end_idx + 1;
                        continue;
                    }
                }
            }
        }

        // Python `def ` / `async def ` indentation-scoped function body folding (`>= 4` lines)
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            let base_indent = line.len() - line.trim_start().len();
            let mut header_end = None;
            for j in i..(i + 6).min(total) {
                let tj = lines[j].split('#').next().unwrap_or("").trim_end();
                if tj.ends_with(':') {
                    header_end = Some(j);
                    break;
                }
            }
            if let Some(h_end) = header_end {
                let mut body_end = h_end;
                for j in (h_end + 1)..total {
                    let lj = lines[j];
                    let tj = lj.trim();
                    if tj.is_empty() || tj.starts_with('#') {
                        continue;
                    }
                    let ind = lj.len() - lj.trim_start().len();
                    if ind > base_indent {
                        body_end = j;
                    } else {
                        break;
                    }
                }
                let body_span = body_end.saturating_sub(h_end);
                if body_span >= 4 {
                    for sig_idx in i..=h_end {
                        if sig_idx == h_end {
                            out.push_str(&format!(
                                "{:>4}: {}  # ... L{}..{} ({} lines)\n",
                                sig_idx + 1,
                                lines[sig_idx].trim_end(),
                                h_end + 2,
                                body_end + 1,
                                body_span
                            ));
                        } else {
                            out.push_str(&format!("{:>4}: {}\n", sig_idx + 1, lines[sig_idx]));
                        }
                    }
                    i = body_end + 1;
                    continue;
                }
            }
        }

        out.push_str(&format!("{:>4}: {}\n", i + 1, line));
        i += 1;
    }

    out.trim_end().to_string()
}

#[derive(Default)]
struct BraceScanState {
    in_block_comment: bool,
    in_normal_str: Option<u8>,
    in_raw_str_hashes: Option<usize>,
}

impl BraceScanState {
    fn scan_line(&mut self, line: &str) -> (bool, i32) {
        let bytes = line.as_bytes();
        let mut k = 0usize;
        let mut saw_open = false;
        let mut delta = 0i32;

        while k < bytes.len() {
            if self.in_block_comment {
                if k + 1 < bytes.len() && bytes[k] == b'*' && bytes[k + 1] == b'/' {
                    self.in_block_comment = false;
                    k += 2;
                } else {
                    k += 1;
                }
                continue;
            }
            if let Some(hashes) = self.in_raw_str_hashes {
                if bytes[k] == b'"'
                    && k + 1 + hashes <= bytes.len()
                    && bytes[k + 1..k + 1 + hashes].iter().all(|&c| c == b'#')
                {
                    self.in_raw_str_hashes = None;
                    k += 1 + hashes;
                } else {
                    k += 1;
                }
                continue;
            }
            if let Some(q) = self.in_normal_str {
                if bytes[k] == b'\\' {
                    k += 2;
                    continue;
                }
                if bytes[k] == q {
                    self.in_normal_str = None;
                }
                k += 1;
                continue;
            }

            let b = bytes[k];
            if b == b'/' && k + 1 < bytes.len() {
                if bytes[k + 1] == b'/' {
                    break;
                }
                if bytes[k + 1] == b'*' {
                    self.in_block_comment = true;
                    k += 2;
                    continue;
                }
            }
            // Rust raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`
            if (b == b'r' || (b == b'b' && k + 1 < bytes.len() && bytes[k + 1] == b'r'))
                && (k == 0 || !bytes[k - 1].is_ascii_alphanumeric() && bytes[k - 1] != b'_')
            {
                let r_pos = if b == b'b' { k + 1 } else { k };
                let mut h = 0usize;
                while r_pos + 1 + h < bytes.len() && bytes[r_pos + 1 + h] == b'#' {
                    h += 1;
                }
                if r_pos + 1 + h < bytes.len() && bytes[r_pos + 1 + h] == b'"' {
                    self.in_raw_str_hashes = Some(h);
                    k = r_pos + 2 + h;
                    continue;
                }
            }
            if b == b'"' {
                self.in_normal_str = Some(b'"');
                k += 1;
                continue;
            }
            if b == b'\'' {
                // Distinguish char literal `'{'` / `'\n'` from Rust lifetime `'a` / `'static`
                if k + 2 < bytes.len() && bytes[k + 1] != b'\\' && bytes[k + 2] == b'\'' {
                    k += 3;
                    continue;
                }
                if k + 3 < bytes.len() && bytes[k + 1] == b'\\' && bytes[k + 3] == b'\'' {
                    k += 4;
                    continue;
                }
                k += 1;
                continue;
            }
            if b == b'{' {
                saw_open = true;
                delta += 1;
            } else if b == b'}' {
                delta -= 1;
            }
            k += 1;
        }
        (saw_open, delta)
    }
}

fn is_foldable_function_header(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
    {
        return false;
    }
    // Never fold container blocks (`struct`, `enum`, `impl`, `trait`, `mod`, `namespace`, `class`, `interface`, `cbuffer`)
    let starts_container = [
        "struct ",
        "pub struct ",
        "public struct ",
        "enum ",
        "pub enum ",
        "public enum ",
        "impl ",
        "impl<",
        "trait ",
        "pub trait ",
        "mod ",
        "pub mod ",
        "namespace ",
        "class ",
        "export class ",
        "export default class ",
        "public class ",
        "internal class ",
        "sealed class ",
        "partial class ",
        "abstract class ",
        "interface ",
        "export interface ",
        "public interface ",
        "cbuffer ",
    ]
    .iter()
    .any(|kw| trimmed.starts_with(kw));
    if starts_container {
        return false;
    }
    // Rust / TS / JS / React / Go / C++ / C# / HLSL / WGSL function or method signatures
    if trimmed.contains("fn ")
        || trimmed.starts_with("function ")
        || trimmed.starts_with("export function ")
        || trimmed.starts_with("export default function ")
        || trimmed.starts_with("export async function ")
        || trimmed.starts_with("async function ")
        || trimmed.starts_with("func ")
        || ((trimmed.starts_with("export const ") || trimmed.starts_with("const "))
            && trimmed.contains("=>")
            && trimmed.ends_with('{'))
    {
        return true;
    }
    is_c_family_function_header(trimmed)
}

#[derive(Clone)]
pub struct RankedGrepBlock {
    tier: u8, // 0 = symbol definition, 1 = production source, 2 = test/docs
    per_file_bucket: usize, // rotates across files in 8-hit groups so one 18k-line file never hides sibling files
    rel_path: String,
    first_line: usize,
    match_count_in_block: usize,
    rendered: String,
}

#[derive(Clone)]
pub struct GrepPrepared {
    pub pattern: String,
    pub total_matches: usize,
    pub matched_files: usize,
    pub index_capped: bool,
    blocks: Vec<RankedGrepBlock>,
    file_summaries: Vec<(String, u8, usize)>,
}

const INDEX_CAP_NOTICE: &str =
    "\n[Note: workspace index capped at 50,000 files; pass a narrower `path` scope if needed]";

impl GrepPrepared {
    /// Renders ranked `grep` hits cleanly within `char_budget` and optional `max_matches`
    /// without mid-line chopping, returning `(rendered_text, was_capped)`.
    pub fn render_with_flag(&self, char_budget: usize, max_matches: Option<usize>) -> (String, bool) {
        let cap_note = if self.index_capped { INDEX_CAP_NOTICE } else { "" };
        if self.total_matches == 0 || self.blocks.is_empty() {
            return (
                format!("No matches for `{}`.{cap_note}", self.pattern),
                self.index_capped,
            );
        }

        let effective_budget = char_budget.max(256);
        let header_reserve = (148 + cap_note.len()).min(effective_budget / 3);
        let body_budget = effective_budget.saturating_sub(header_reserve);
        let match_cap = max_matches.unwrap_or(usize::MAX).max(1);

        let mut out = String::with_capacity(body_budget.min(8192));
        let mut capped = false;
        let mut shown_matches = 0usize;

        for blk in &self.blocks {
            if shown_matches >= match_cap {
                capped = true;
                break;
            }
            if !out.is_empty() && out.len() + blk.rendered.len() + 1 > body_budget {
                capped = true;
                break;
            }
            if out.is_empty() && blk.rendered.len() > body_budget {
                out.push_str(&truncate_lines_clean(&blk.rendered, body_budget));
                shown_matches += blk.match_count_in_block.min(match_cap);
                capped = self.blocks.len() > 1 || self.total_matches > shown_matches;
                break;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&blk.rendered);
            shown_matches += blk.match_count_in_block;
        }

        let was_capped = capped || shown_matches < self.total_matches || self.index_capped;
        let text = if capped || shown_matches < self.total_matches {
            format!(
                "[Grep: {} matches across {} files (showing top {} ranked definition/source hits; narrow `path`/`include` or adjust `maxMatches` for more)]\n{}{cap_note}",
                self.total_matches,
                self.matched_files,
                shown_matches,
                out.trim_end()
            )
        } else {
            format!(
                "[Grep: {} match(es) across {} file(s)]\n{}{cap_note}",
                self.total_matches,
                self.matched_files,
                out.trim_end()
            )
        };
        (text, was_capped)
    }

    pub fn render(&self, char_budget: usize, max_matches: Option<usize>) -> String {
        self.render_with_flag(char_budget, max_matches).0
    }

    /// Compact file-level hit map (`path: count`), reducing wide-search discovery output
    /// when an agent only needs matching paths and frequencies.
    pub fn render_files_summary_with_flag(
        &self,
        char_budget: usize,
        max_files: Option<usize>,
    ) -> (String, bool) {
        let cap_note = if self.index_capped { INDEX_CAP_NOTICE } else { "" };
        if self.total_matches == 0 || self.file_summaries.is_empty() {
            return (format!("No matches for `{}`.{cap_note}", self.pattern), self.index_capped);
        }
        let mut ranked: Vec<(&str, u8, usize)> = self
            .file_summaries
            .iter()
            .map(|(p, tier, cnt)| (p.as_str(), *tier, *cnt))
            .collect();
        ranked.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(b.0))
        });
        let total_ranked = ranked.len();
        let cap = max_files.unwrap_or(total_ranked).max(1);
        let body_budget = char_budget.saturating_sub(96 + cap_note.len()).max(160);
        let mut lines_out = String::new();
        let mut shown = 0usize;
        for (path, _, cnt) in ranked.into_iter().take(cap) {
            let row = format!("{path}: {cnt}\n");
            if !lines_out.is_empty() && lines_out.len() + row.len() > body_budget {
                break;
            }
            lines_out.push_str(&row);
            shown += 1;
        }
        let was_capped = shown < total_ranked || self.index_capped;
        (
            format!(
                "[Grep files: {} match(es) across {} file(s)]\n{}{cap_note}",
                self.total_matches,
                self.matched_files,
                lines_out.trim_end()
            ),
            was_capped,
        )
    }

    pub fn render_files_summary(&self, char_budget: usize, max_files: Option<usize>) -> String {
        self.render_files_summary_with_flag(char_budget, max_files).0
    }
}

/// Parallel, RAM-cache-accelerated, definition-ranked regex search with enclosing symbol
/// attribution (`[in fn foo]`), file-diversity rotation, and real merged `±context` windows.
pub fn execute_grep(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    pattern: &str,
    scope_path: Option<&str>,
    include_glob: Option<&str>,
    context_lines: usize,
) -> Result<(String, usize, usize)> {
    execute_grep_with_options(
        cache,
        access,
        workspace_root,
        pattern,
        scope_path,
        include_glob,
        GrepOptions {
            context_lines,
            max_matches: None,
            max_chars: None,
            ignore_case: false,
            files_only: false,
        },
    )
}

pub fn execute_grep_with_options(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    pattern: &str,
    scope_path: Option<&str>,
    include_glob: Option<&str>,
    options: GrepOptions,
) -> Result<(String, usize, usize)> {
    let prepared = execute_grep_prepared_with_case(
        cache,
        access,
        workspace_root,
        pattern,
        scope_path,
        include_glob,
        options.context_lines,
        options.ignore_case,
    )?;
    let budget = options
        .max_chars
        .unwrap_or(GREP_CHAR_BUDGET)
        .clamp(256, 80_000);
    let rendered = if options.files_only {
        prepared.render_files_summary(budget, options.max_matches)
    } else {
        prepared.render(budget, options.max_matches)
    };
    Ok((rendered, prepared.total_matches, prepared.matched_files))
}

pub fn execute_grep_prepared(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    pattern: &str,
    scope_path: Option<&str>,
    include_glob: Option<&str>,
    context_lines: usize,
) -> Result<GrepPrepared> {
    execute_grep_prepared_with_case(
        cache,
        access,
        workspace_root,
        pattern,
        scope_path,
        include_glob,
        context_lines,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_grep_prepared_with_case(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    pattern: &str,
    scope_path: Option<&str>,
    include_glob: Option<&str>,
    context_lines: usize,
    ignore_case: bool,
) -> Result<GrepPrepared> {
    if pattern.is_empty() {
        bail!("Search pattern cannot be empty");
    }
    let workspace_root_buf = crate::access::canonicalize_clean(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let workspace_root = workspace_root_buf.as_path();
    let search_target = match scope_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rel) => access.authorize_path(rel, Some(workspace_root))?,
        None => access.authorize_path(&workspace_root.to_string_lossy(), None)?,
    };

    let include_matcher: Option<GlobMatcher> =
        match include_glob.map(str::trim).filter(|s| !s.is_empty()) {
            Some(g) => Some(
                Glob::new(g)
                    .with_context(|| format!("invalid include glob '{g}'"))?
                    .compile_matcher(),
            ),
            None => None,
        };

    let matcher = RegexMatcherBuilder::new()
        .line_terminator(Some(b'\n'))
        .multi_line(true)
        .crlf(true)
        .case_insensitive(ignore_case)
        .build(pattern)
        .with_context(|| format!("invalid regex pattern '{pattern}'"))?;
    let prefilter = GrepPrefilter::from_pattern(pattern, ignore_case);
    let simd_finder = prefilter
        .exact_needle
        .as_deref()
        .map(memchr::memmem::Finder::new);

    let ctx_n = context_lines.min(6);

    let all_files_holder: Option<Arc<Vec<IndexedWorkspaceFile>>>;
    let owned_candidates: Vec<IndexedWorkspaceFile>;
    let mut index_capped = false;
    let candidates: &[IndexedWorkspaceFile] = if search_target.is_file() {
        let rel_slash = relative_display(&search_target, workspace_root).replace('\\', "/");
        let file_name = search_target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let norm_key = crate::access::normalize_path_key(&search_target);
        let size_bytes = fs::metadata(&search_target).ok().map(|m| m.len());
        owned_candidates = vec![IndexedWorkspaceFile {
            abs_path: search_target,
            rel_slash,
            file_name,
            norm_key,
            size_bytes,
        }];
        &owned_candidates
    } else if !search_target.starts_with(workspace_root) {
        owned_candidates = collect_unindexed_files(&search_target, workspace_root);
        &owned_candidates
    } else if scope_targets_excluded_dir(&search_target, workspace_root) {
        owned_candidates = collect_explicit_scope_files(&search_target, workspace_root)
            .into_iter()
            .filter(|f| {
                include_matcher
                    .as_ref()
                    .is_none_or(|gm| gm.is_match(&f.rel_slash) || gm.is_match(&f.file_name))
            })
            .collect();
        &owned_candidates
    } else {
        let (all_files, capped) = cache.file_index_with_cap(workspace_root);
        index_capped = capped;
        let scope_prefix = if search_target == workspace_root {
            String::new()
        } else {
            let mut p = relative_display(&search_target, workspace_root).replace('\\', "/");
            if !p.ends_with('/') {
                p.push('/');
            }
            p
        };

        if scope_prefix.is_empty() && include_matcher.is_none() {
            // Zero-clone fast path: scan the cached Arc<Vec<IndexedWorkspaceFile>> slice directly!
            all_files_holder = Some(all_files);
            all_files_holder.as_deref().unwrap().as_slice()
        } else {
            let has_any_under_scope = scope_prefix.is_empty()
                || all_files.iter().any(|f| f.rel_slash.starts_with(&scope_prefix));
            if !has_any_under_scope && search_target.is_dir() {
                owned_candidates = collect_explicit_scope_files(&search_target, workspace_root)
                    .into_iter()
                    .filter(|f| {
                        include_matcher
                            .as_ref()
                            .is_none_or(|gm| gm.is_match(&f.rel_slash) || gm.is_match(&f.file_name))
                    })
                    .collect();
            } else {
                owned_candidates = all_files
                    .iter()
                    .filter(|f| {
                        if !scope_prefix.is_empty() && !f.rel_slash.starts_with(&scope_prefix) {
                            return false;
                        }
                        if let Some(ref gm) = include_matcher {
                            if !gm.is_match(&f.rel_slash) && !gm.is_match(&f.file_name) {
                                return false;
                            }
                        }
                        true
                    })
                    .cloned()
                    .collect();
            }
            &owned_candidates
        }
    };

    if candidates.is_empty() {
        return Ok(GrepPrepared {
            pattern: pattern.to_string(),
            total_matches: 0,
            matched_files: 0,
            index_capped,
            blocks: Vec::new(),
            file_summaries: Vec::new(),
        });
    }

    let (cached_cnt, _) = cache.stats();
    let warm_in_ram = candidates.len() <= 384 && cached_cnt >= candidates.len() / 2;
    let worker_count = if warm_in_ram {
        1
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 8))
            .unwrap_or(4)
            .min(candidates.len().div_ceil(32).max(1))
    };

    const MAX_TOTAL_GREP_BLOCKS: usize = 2_048;
    let mut all_blocks: Vec<RankedGrepBlock> = Vec::new();
    let mut file_summaries: Vec<(String, u8, usize)> = Vec::new();
    let mut total_matches = 0usize;
    let mut matched_files = 0usize;

    if worker_count <= 1 {
        let pre_cached = cache.peek_cached_entries_batch(candidates);
        for (file, maybe_entry) in candidates.iter().zip(pre_cached.into_iter()) {
            if is_grep_skipped_binary_extension(&file.abs_path) {
                continue;
            }
            if let Some((blocks, m_cnt)) = grep_single_file_rich_with_entry(
                cache,
                access.home_dir(),
                &matcher,
                &prefilter,
                simd_finder.as_ref(),
                file,
                ctx_n,
                maybe_entry,
            ) {
                let best_tier = blocks.iter().map(|b| b.tier).min().unwrap_or(1);
                file_summaries.push((file.rel_slash.clone(), best_tier, m_cnt));
                matched_files += 1;
                total_matches += m_cnt;
                all_blocks.extend(blocks);
            }
        }
    } else {
        let chunk_size = candidates.len().div_ceil(worker_count);
        let prefilter_ref = &prefilter;
        let finder_ref = simd_finder.as_ref();
        let home_dir_ref = access.home_dir();
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in candidates.chunks(chunk_size) {
                let m_clone = matcher.clone();
                handles.push(s.spawn(move || {
                    let mut local_blocks = Vec::new();
                    let mut local_summaries = Vec::new();
                    let mut local_matches = 0usize;
                    let mut local_files = 0usize;
                    let pre_cached = cache.peek_cached_entries_batch(chunk);

                    for (file, maybe_entry) in chunk.iter().zip(pre_cached.into_iter()) {
                        if is_grep_skipped_binary_extension(&file.abs_path) {
                            continue;
                        }
                        if let Some((blocks, m_cnt)) = grep_single_file_rich_with_entry(
                            cache,
                            home_dir_ref,
                            &m_clone,
                            prefilter_ref,
                            finder_ref,
                            file,
                            ctx_n,
                            maybe_entry,
                        ) {
                            let best_tier = blocks.iter().map(|b| b.tier).min().unwrap_or(1);
                            local_summaries.push((file.rel_slash.clone(), best_tier, m_cnt));
                            local_files += 1;
                            local_matches += m_cnt;
                            local_blocks.extend(blocks);
                        }
                    }
                    (local_blocks, local_summaries, local_matches, local_files)
                }));
            }
            for h in handles {
                if let Ok((b, sum, m, f)) = h.join() {
                    all_blocks.extend(b);
                    file_summaries.extend(sum);
                    total_matches += m;
                    matched_files += f;
                }
            }
        });
    }

    if total_matches == 0 {
        return Ok(GrepPrepared {
            pattern: pattern.to_string(),
            total_matches: 0,
            matched_files: 0,
            index_capped,
            blocks: Vec::new(),
            file_summaries: Vec::new(),
        });
    }

    // Rank definition hits first, then rotate across files in coherent 8-hit groups so a single
    // 18,000-line file with 300 matches never crowds out hits in other files!
    all_blocks.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.per_file_bucket.cmp(&b.per_file_bucket))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.first_line.cmp(&b.first_line))
    });
    if all_blocks.len() > MAX_TOTAL_GREP_BLOCKS {
        all_blocks.truncate(MAX_TOTAL_GREP_BLOCKS);
    }

    Ok(GrepPrepared {
        pattern: pattern.to_string(),
        total_matches,
        matched_files,
        index_capped,
        blocks: all_blocks,
        file_summaries,
    })
}

struct GrepPrefilter {
    trigram_mask: [u64; 2],
    exact_needle: Option<Vec<u8>>,
}

impl GrepPrefilter {
    /// Mathematically sound (zero-false-negative) regex literal & 128-bit Trigram Bloom extractor.
    /// Splits top-level (`depth == 0`) alternations `A|B|C`, collects required ASCII literal runs
    /// (`>= 3` bytes) per branch, intersects (`&=`) their trigram masks across branches, and when
    /// a single top-level branch + `ignore_case == false` exists, exposes the longest required
    /// ASCII substring for `memchr::memmem` SIMD pre-scanning!
    fn from_pattern(pattern: &str, ignore_case: bool) -> Self {
        let bytes = pattern.as_bytes();
        // Bail out conservatively if inline flag group `(?...)` is present anywhere
        if memchr::memmem::find(bytes, b"(?").is_some() {
            return Self {
                trigram_mask: [0, 0],
                exact_needle: None,
            };
        }

        let mut branches: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        let mut cur_run: Vec<u8> = Vec::new();
        let mut paren_depth = 0usize;
        let mut i = 0usize;

        let flush_run = |runs: &mut Vec<Vec<u8>>, run: &mut Vec<u8>| {
            if run.len() >= 3 {
                runs.push(std::mem::take(run));
            } else {
                run.clear();
            }
        };

        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    break;
                }
                let next = bytes[i + 1];
                // Variable-length hex/unicode/property escapes (`\x41`, `\u{...}`, `\pL`, `\P{...}`)
                // consume additional pattern bytes that MUST NOT be treated as required literals!
                if matches!(next, b'x' | b'u' | b'U' | b'p' | b'P') {
                    return Self {
                        trigram_mask: [0, 0],
                        exact_needle: None,
                    };
                }
                // Note: `\<` and `\>` are word-boundary assertions in `regex-syntax`, NOT literal `<`/`>`!
                let is_literal_esc = matches!(
                    next,
                    b'\\' | b'.' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']'
                        | b'{' | b'}' | b'^' | b'$' | b'|' | b'/' | b'-' | b'_'
                        | b':' | b'"' | b'\'' | b'#' | b'&' | b'='
                );
                if is_literal_esc && paren_depth == 0 {
                    // Check if immediately followed by optional quantifier `?`, `*`, `{`
                    if i + 2 < bytes.len() && matches!(bytes[i + 2], b'?' | b'*' | b'{') {
                        flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    } else {
                        cur_run.push(next);
                    }
                } else if paren_depth == 0 {
                    flush_run(branches.last_mut().unwrap(), &mut cur_run);
                }
                i += 2;
                continue;
            }

            if b == b'[' {
                if paren_depth == 0 {
                    flush_run(branches.last_mut().unwrap(), &mut cur_run);
                }
                // Skip character class `[...]` including nested `regex-syntax` set classes
                // (`[a[bc]]`, `[a-z&&[^c]]`), POSIX classes (`[:alpha:]`), and leading `[]a]`/`[^]a]`.
                let mut class_depth = 1usize;
                let mut class_just_opened = true;
                i += 1;
                while i < bytes.len() && class_depth > 0 {
                    let cb = bytes[i];
                    if cb == b'\\' {
                        i = (i + 2).min(bytes.len());
                        class_just_opened = false;
                        continue;
                    }
                    if class_just_opened {
                        if cb == b'^' {
                            i += 1;
                            if i < bytes.len() && bytes[i] == b']' {
                                i += 1;
                            }
                            class_just_opened = false;
                            continue;
                        }
                        if cb == b']' {
                            i += 1;
                            class_just_opened = false;
                            continue;
                        }
                        class_just_opened = false;
                    }
                    if cb == b'[' {
                        if i + 1 < bytes.len() && matches!(bytes[i + 1], b':' | b'=' | b'.') {
                            let delim = bytes[i + 1];
                            i += 2;
                            while i + 1 < bytes.len() {
                                if bytes[i] == delim && bytes[i + 1] == b']' {
                                    i += 2;
                                    break;
                                }
                                i += 1;
                            }
                            continue;
                        }
                        class_depth += 1;
                        class_just_opened = true;
                        i += 1;
                        continue;
                    }
                    if cb == b']' {
                        class_depth -= 1;
                        i += 1;
                        continue;
                    }
                    i += 1;
                }
                continue;
            }

            match b {
                b'(' => {
                    if paren_depth == 0 {
                        flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    }
                    paren_depth += 1;
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                b'|' if paren_depth == 0 => {
                    flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    branches.push(Vec::new());
                }
                b'?' | b'*' | b'{' => {
                    if paren_depth == 0 {
                        // Preceding atom was optional! Pop last literal byte if still in `cur_run`.
                        let _ = cur_run.pop();
                        flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    }
                    if b == b'{' {
                        while i < bytes.len() && bytes[i] != b'}' {
                            i += 1;
                        }
                    }
                }
                b'+' | b'.' | b'^' | b'$' => {
                    if paren_depth == 0 {
                        flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    }
                }
                _ if (0x20..0x7F).contains(&b) => {
                    if paren_depth == 0 {
                        if i + 1 < bytes.len() && matches!(bytes[i + 1], b'?' | b'*' | b'{') {
                            flush_run(branches.last_mut().unwrap(), &mut cur_run);
                        } else {
                            cur_run.push(b);
                        }
                    }
                }
                _ => {
                    if paren_depth == 0 {
                        flush_run(branches.last_mut().unwrap(), &mut cur_run);
                    }
                }
            }
            i += 1;
        }
        if paren_depth == 0 {
            flush_run(branches.last_mut().unwrap(), &mut cur_run);
        }

        let mut intersected = [u64::MAX, u64::MAX];
        for br in &branches {
            let mut bm = [0u64, 0u64];
            for run in br {
                let m = compute_trigram_bloom(run);
                bm[0] |= m[0];
                bm[1] |= m[1];
            }
            intersected[0] &= bm[0];
            intersected[1] &= bm[1];
        }
        if branches.is_empty() {
            intersected = [0, 0];
        }

        let exact_needle = if !ignore_case && branches.len() == 1 {
            branches[0].iter().max_by_key(|r| r.len()).cloned()
        } else {
            None
        };

        Self {
            trigram_mask: intersected,
            exact_needle,
        }
    }

    #[inline]
    fn may_match_bloom(&self, file_bloom: [u64; 2]) -> bool {
        (file_bloom[0] & self.trigram_mask[0]) == self.trigram_mask[0]
            && (file_bloom[1] & self.trigram_mask[1]) == self.trigram_mask[1]
    }
}

fn load_cold_file_entry<F>(
    cache: &WorkspaceCache,
    file: &IndexedWorkspaceFile,
    matches_bytes: F,
) -> Option<CachedTextFile>
where
    F: FnOnce(&[u8]) -> bool,
{
    if file
        .size_bytes
        .is_some_and(|sz| sz > MAX_GREP_FILE_BYTES as u64)
    {
        return None;
    }

    let mut f = fs::File::open(&file.abs_path).ok()?;
    let pre_meta = f.metadata().ok();
    if pre_meta
        .as_ref()
        .is_some_and(|m| m.len() > MAX_GREP_FILE_BYTES as u64)
    {
        return None;
    }
    cache.record_disk_read();

    let mut probe = [0u8; 8192];
    let mut n = 0usize;
    while n < probe.len() {
        match std::io::Read::read(&mut f, &mut probe[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if n == 0 || probe[..n].iter().take(4096).any(|&b| b == 0) {
        return None;
    }

    // Zero-heap stack fast path for files < 8 KiB (preserves non-UTF-8 lossy fallback on match)
    if n < probe.len() {
        let matched = matches_bytes(&probe[..n]);
        if !matched {
            if is_cacheable_source_file(&file.abs_path) {
                let _ = cache.cache_opportunistic_slice_with_meta(
                    &file.abs_path,
                    &probe[..n],
                    pre_meta.as_ref(),
                );
            }
            return None;
        }
        return Some(cache.cache_or_lossy_slice_with_meta(
            &file.abs_path,
            &probe[..n],
            pre_meta.as_ref(),
        ));
    }

    // Bounded continuation read on the same open handle for 8 KiB ..= 8 MiB text files
    let cap = pre_meta
        .as_ref()
        .map(|m| m.len())
        .or(file.size_bytes)
        .unwrap_or(16384)
        .min((MAX_GREP_FILE_BYTES + 1) as u64) as usize;
    let mut bytes = Vec::with_capacity(cap.max(probe.len()));
    bytes.extend_from_slice(&probe);
    let max_rest = (MAX_GREP_FILE_BYTES - probe.len() + 1) as u64;
    if std::io::Read::read_to_end(&mut std::io::Read::take(&mut f, max_rest), &mut bytes).is_err() {
        return None;
    }
    if bytes.len() > MAX_GREP_FILE_BYTES {
        return None;
    }

    let matched = matches_bytes(&bytes);
    if !matched {
        if bytes.len() <= MAX_OPPORTUNISTIC_SOURCE_BYTES && is_cacheable_source_file(&file.abs_path)
        {
            let _ = cache.cache_opportunistic_entry_with_meta(
                &file.abs_path,
                bytes,
                pre_meta.as_ref(),
            );
        }
        return None;
    }
    Some(cache.cache_or_lossy_entry_with_meta(&file.abs_path, bytes, pre_meta.as_ref()))
}

fn grep_single_file_rich_with_entry<M: Matcher>(
    cache: &WorkspaceCache,
    home_dir: &Path,
    matcher: &M,
    prefilter: &GrepPrefilter,
    simd_finder: Option<&memchr::memmem::Finder<'_>>,
    file: &IndexedWorkspaceFile,
    ctx_lines: usize,
    pre_cached: Option<CachedTextFile>,
) -> Option<(Vec<RankedGrepBlock>, usize)> {
    if is_bulk_grep_excluded_secret(&file.abs_path)
        || crate::access::is_sensitive_secret_path(&file.abs_path, home_dir)
    {
        return None;
    }
    let entry = if let Some(cached_entry) = pre_cached {
        // Stage 1 (~2 ns): 128-bit L1-cache Trigram Bloom filter skips non-matching files
        // without dereferencing `cached_entry.content` on the heap!
        if !prefilter.may_match_bloom(cached_entry.trigram_bloom) {
            return None;
        }
        // Stage 2 (25 GB/s AVX2/SSE2): exact literal anchor check before full regex engine!
        if let Some(finder) = simd_finder {
            if finder.find(cached_entry.content.as_bytes()).is_none() {
                return None;
            }
        }
        cached_entry
    } else {
        load_cold_file_entry(cache, file, |buf| {
            if let Some(finder) = simd_finder {
                if finder.find(buf).is_none() {
                    return false;
                }
            }
            matcher.find(buf).ok().flatten().is_some()
        })?
    };

    let bytes = entry.content.as_bytes();
    let line_starts = entry.line_starts.as_slice();
    let total_lines = line_starts.len();
    if total_lines == 0 {
        return None;
    }

    let mut matched_indices = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(mat) = matcher.find_at(bytes, pos).ok().flatten() else {
            break;
        };
        let line_idx = line_starts
            .partition_point(|&s| (s as usize) <= mat.start())
            .saturating_sub(1);
        matched_indices.push(line_idx);
        // Advance `pos` directly to the start of the NEXT line so multiple hits on one line
        // don't re-invoke the regex engine on the remainder of the same line!
        if line_idx + 1 < total_lines {
            pos = (line_starts[line_idx + 1] as usize).max(mat.end().max(pos + 1));
        } else {
            break;
        }
    }

    if matched_indices.is_empty() {
        return None;
    }

    let is_test_or_doc = is_low_priority_grep_path(&file.rel_slash);
    let scan_symbols = !is_non_code_data_or_doc_extension(&file.abs_path);

    const MAX_BLOCKS_PER_FILE: usize = 512;
    let total_m = matched_indices.len();
    let render_indices = &matched_indices[..matched_indices.len().min(MAX_BLOCKS_PER_FILE)];
    let mut blocks = Vec::new();
    let mut tier_counts = [0usize; 3];

    if ctx_lines == 0 {
        let mut last_sym: Option<(usize, String)> = None;
        let mut scan_cursor = 0usize;
        for &m_idx in render_indices {
            if scan_symbols {
                while scan_cursor <= m_idx {
                    let candidate = entry.line_str(scan_cursor).trim_end();
                    if is_structural_symbol_line(candidate) {
                        let clean = candidate.trim().trim_end_matches('{').trim_end();
                        let s: String = if clean.chars().count() > 56 {
                            let prefix: String = clean.chars().take(53).collect();
                            format!("{prefix}...")
                        } else {
                            clean.to_string()
                        };
                        last_sym = Some((scan_cursor, s));
                    }
                    scan_cursor += 1;
                }
            }
            let raw_line = entry.line_str(m_idx);
            let line_str = clip_line(raw_line, 240);
            let is_def = scan_symbols && is_structural_symbol_line(raw_line);
            let tier: u8 = if is_def && !is_test_or_doc {
                0
            } else if !is_test_or_doc {
                1
            } else {
                2
            };
            let per_file_bucket = tier_counts[tier as usize] / GREP_DIVERSITY_GROUP_SIZE;
            tier_counts[tier as usize] += 1;

            let sym_tag = match &last_sym {
                Some((s_idx, sig)) if *s_idx < m_idx => format!(" [in {sig}]"),
                _ => String::new(),
            };
            let rendered = format!("{}:{}{}: {}", file.rel_slash, m_idx + 1, sym_tag, line_str);
            blocks.push(RankedGrepBlock {
                tier,
                per_file_bucket,
                rel_path: file.rel_slash.clone(),
                first_line: m_idx + 1,
                match_count_in_block: 1,
                rendered,
            });
        }
    } else {
        // Merge overlapping `[m_idx - ctx_lines ..= m_idx + ctx_lines]` spans into clean context blocks
        let mut ranges: Vec<(usize, usize, Vec<usize>)> = Vec::new();
        for &m_idx in render_indices {
            let s = m_idx.saturating_sub(ctx_lines);
            let e = (m_idx + ctx_lines).min(total_lines.saturating_sub(1));
            if let Some(last) = ranges.last_mut() {
                if s <= last.1 + 1 {
                    last.1 = last.1.max(e);
                    last.2.push(m_idx);
                    continue;
                }
            }
            ranges.push((s, e, vec![m_idx]));
        }

        for (s, e, hits) in ranges {
            let enclosing = if scan_symbols {
                (0..=hits[0])
                    .rev()
                    .find(|&i| is_structural_symbol_line(entry.line_str(i)))
                    .map(|i| {
                        entry
                            .line_str(i)
                            .trim()
                            .trim_end_matches('{')
                            .trim_end()
                            .chars()
                            .take(56)
                            .collect::<String>()
                    })
            } else {
                None
            };
            let any_def = scan_symbols
                && hits
                    .iter()
                    .any(|&i| is_structural_symbol_line(entry.line_str(i)));
            let tier: u8 = if any_def && !is_test_or_doc {
                0
            } else if !is_test_or_doc {
                1
            } else {
                2
            };
            let per_file_bucket = tier_counts[tier as usize] / GREP_DIVERSITY_GROUP_SIZE;
            tier_counts[tier as usize] += 1;

            let header_sym = enclosing
                .map(|sig| format!(" [{sig}]"))
                .unwrap_or_default();
            let mut block_str =
                format!("── {}:{}-{}{} ──", file.rel_slash, s + 1, e + 1, header_sym);
            for idx in s..=e {
                let marker = if hits.binary_search(&idx).is_ok() {
                    '>'
                } else {
                    ' '
                };
                block_str.push_str(&format!(
                    "\n{}{:>4}: {}",
                    marker,
                    idx + 1,
                    clip_line(entry.line_str(idx), 240)
                ));
            }
            blocks.push(RankedGrepBlock {
                tier,
                per_file_bucket,
                rel_path: file.rel_slash.clone(),
                first_line: s + 1,
                match_count_in_block: hits.len(),
                rendered: block_str,
            });
        }
    }

    Some((blocks, total_m))
}

fn clip_line(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.chars().count() > max_chars {
        let mut s: String = trimmed.chars().take(max_chars - 3).collect();
        s.push_str("...");
        s
    } else {
        trimmed.to_string()
    }
}

const MAX_EXPLICIT_SCOPE_FILES: usize = 20_000;

fn scope_targets_excluded_dir(scope_target: &Path, workspace_root: &Path) -> bool {
    if scope_target == workspace_root || !scope_target.starts_with(workspace_root) {
        return false;
    }
    let Ok(rel) = scope_target.strip_prefix(workspace_root) else {
        return false;
    };
    rel.components()
        .any(|c| crate::cache::is_heavy_generated_dir_name(c.as_os_str()))
}

fn collect_explicit_scope_files(base_dir: &Path, workspace_root: &Path) -> Vec<IndexedWorkspaceFile> {
    let root_for_filter = base_dir.to_path_buf();
    let walker = WalkBuilder::new(base_dir)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .filter_entry(move |e| e.path() == root_for_filter || e.file_name() != ".git")
        .build();
    let mut out = Vec::new();
    for dent in walker.flatten() {
        if dent.file_type().is_some_and(|ft| ft.is_file()) {
            #[cfg(windows)]
            let size_bytes = dent.metadata().ok().map(|m| m.len());
            #[cfg(not(windows))]
            let size_bytes = None;
            let p = dent.into_path();
            let rel_slash = relative_display(&p, workspace_root).replace('\\', "/");
            let file_name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let norm_key = crate::access::normalize_path_key(&p);
            out.push(IndexedWorkspaceFile {
                abs_path: p,
                rel_slash,
                file_name,
                norm_key,
                size_bytes,
            });
            if out.len() >= MAX_EXPLICIT_SCOPE_FILES {
                break;
            }
        }
    }
    out.sort_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
    out
}

fn collect_unindexed_files(base_dir: &Path, workspace_root: &Path) -> Vec<IndexedWorkspaceFile> {
    let root_for_filter = base_dir.to_path_buf();
    let walker = WalkBuilder::new(base_dir)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .filter_entry(move |e| {
            e.path() == root_for_filter || !crate::cache::is_heavy_generated_dir_name(e.file_name())
        })
        .build();
    let mut out = Vec::new();
    for dent in walker.flatten() {
        if dent.file_type().is_some_and(|ft| ft.is_file()) {
            #[cfg(windows)]
            let size_bytes = dent.metadata().ok().map(|m| m.len());
            #[cfg(not(windows))]
            let size_bytes = None;
            let p = dent.into_path();
            let rel_slash = relative_display(&p, workspace_root).replace('\\', "/");
            let file_name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let norm_key = crate::access::normalize_path_key(&p);
            out.push(IndexedWorkspaceFile {
                abs_path: p,
                rel_slash,
                file_name,
                norm_key,
                size_bytes,
            });
        }
    }
    out
}

/// Instant workspace-wide structural symbol jump (`fn`, `struct`, `enum`, `trait`, `class`, `interface`, `def`).
pub fn execute_symbols(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    query: &str,
    scope_path: Option<&str>,
) -> Result<(String, usize)> {
    let q_trim = query.trim();
    if q_trim.is_empty() {
        bail!("Symbol query cannot be empty");
    }
    let workspace_root_buf = crate::access::canonicalize_clean(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let workspace_root = workspace_root_buf.as_path();
    let scope_target = match scope_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rel) => access.authorize_path(rel, Some(workspace_root))?,
        None => access.authorize_path(&workspace_root.to_string_lossy(), None)?,
    };

    let q_lower = q_trim.to_ascii_lowercase();
    let fast_precheck = RegexMatcherBuilder::new()
        .case_insensitive(true)
        .fixed_strings(true)
        .build(q_trim)
        .ok();
    let single_file_holder: Vec<IndexedWorkspaceFile>;
    let unindexed_holder: Vec<IndexedWorkspaceFile>;
    let all_files;
    let candidates: Vec<&IndexedWorkspaceFile> = if scope_target.is_file() {
        let rel_slash = relative_display(&scope_target, workspace_root).replace('\\', "/");
        let file_name = scope_target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let norm_key = crate::access::normalize_path_key(&scope_target);
        let size_bytes = fs::metadata(&scope_target).ok().map(|m| m.len());
        single_file_holder = vec![IndexedWorkspaceFile {
            abs_path: scope_target,
            rel_slash,
            file_name,
            norm_key,
            size_bytes,
        }];
        single_file_holder
            .iter()
            .filter(|f| !is_grep_skipped_binary_extension(&f.abs_path))
            .collect()
    } else if !scope_target.starts_with(workspace_root) {
        unindexed_holder = collect_unindexed_files(&scope_target, workspace_root);
        unindexed_holder
            .iter()
            .filter(|f| {
                !is_grep_skipped_binary_extension(&f.abs_path)
                    && !is_non_code_data_or_doc_extension(&f.abs_path)
                    && !f
                        .size_bytes
                        .is_some_and(|sz| sz > MAX_GREP_FILE_BYTES as u64)
            })
            .collect()
    } else if scope_targets_excluded_dir(&scope_target, workspace_root) {
        unindexed_holder = collect_explicit_scope_files(&scope_target, workspace_root);
        unindexed_holder
            .iter()
            .filter(|f| {
                !is_grep_skipped_binary_extension(&f.abs_path)
                    && !is_non_code_data_or_doc_extension(&f.abs_path)
                    && !f
                        .size_bytes
                        .is_some_and(|sz| sz > MAX_GREP_FILE_BYTES as u64)
            })
            .collect()
    } else {
        let scope_prefix = if scope_target == workspace_root {
            String::new()
        } else {
            let mut p = relative_display(&scope_target, workspace_root).replace('\\', "/");
            if !p.ends_with('/') {
                p.push('/');
            }
            p
        };
        all_files = cache.file_index(workspace_root);
        let filtered: Vec<&IndexedWorkspaceFile> = all_files
            .iter()
            .filter(|f| {
                (scope_prefix.is_empty() || f.rel_slash.starts_with(&scope_prefix))
                    && !is_grep_skipped_binary_extension(&f.abs_path)
                    && !is_non_code_data_or_doc_extension(&f.abs_path)
                    && !f
                        .size_bytes
                        .is_some_and(|sz| sz > MAX_GREP_FILE_BYTES as u64)
            })
            .collect();
        if filtered.is_empty() && !scope_prefix.is_empty() && scope_target.is_dir() {
            unindexed_holder = collect_explicit_scope_files(&scope_target, workspace_root);
            unindexed_holder
                .iter()
                .filter(|f| {
                    !is_grep_skipped_binary_extension(&f.abs_path)
                        && !is_non_code_data_or_doc_extension(&f.abs_path)
                        && !f
                            .size_bytes
                            .is_some_and(|sz| sz > MAX_GREP_FILE_BYTES as u64)
                })
                .collect()
        } else {
            filtered
        }
    };

    if candidates.is_empty() {
        return Ok((format!("No symbol definitions matched `{q_trim}`."), 0));
    }

    let (cached_cnt, _) = cache.stats();
    let warm_in_ram = candidates.len() <= 384 && cached_cnt >= candidates.len() / 2;
    let worker_count = if warm_in_ram {
        1
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 8))
            .unwrap_or(4)
            .min(candidates.len().div_ceil(32).max(1))
    };

    let home_dir_ref = access.home_dir();
    let scan_chunk = |chunk: &[&IndexedWorkspaceFile]| -> Vec<(u8, String, usize, String)> {
        let mut local = Vec::new();
        let pre_cached = cache.peek_cached_refs_batch(chunk);
        for (&f, maybe_entry) in chunk.iter().zip(pre_cached.into_iter()) {
            if is_bulk_grep_excluded_secret(&f.abs_path)
                || crate::access::is_sensitive_secret_path(&f.abs_path, home_dir_ref)
            {
                continue;
            }
            let entry = if let Some(c) = maybe_entry {
                c
            } else {
                let Some(ent) = load_cold_file_entry(cache, f, |buf| {
                    fast_precheck
                        .as_ref()
                        .map(|m| m.is_match(buf).unwrap_or(true))
                        .unwrap_or(true)
                }) else {
                    continue;
                };
                ent
            };

            let bytes = entry.content.as_bytes();
            let ls = entry.line_starts.as_slice();
            let total_lines = ls.len();
            if total_lines == 0 {
                continue;
            }
            if let Some(ref m) = fast_precheck {
                let mut pos = 0usize;
                while pos < bytes.len() {
                    let Some(mat) = m.find_at(bytes, pos).ok().flatten() else {
                        break;
                    };
                    let idx = ls
                        .partition_point(|&s| (s as usize) <= mat.start())
                        .saturating_sub(1);
                    let line = entry.line_str(idx);
                    if is_structural_symbol_line(line) {
                        let lower = line.to_ascii_lowercase();
                        if let Some(p) = lower.find(q_lower.as_str()) {
                            let rank =
                                if p == 0 || !lower.as_bytes()[p - 1].is_ascii_alphanumeric() {
                                    0
                                } else {
                                    1
                                };
                            let clean = line.trim().trim_end_matches('{').trim_end();
                            local.push((
                                rank,
                                f.rel_slash.clone(),
                                idx + 1,
                                clip_line(clean, 120),
                            ));
                        }
                    }
                    if idx + 1 < total_lines {
                        pos = (ls[idx + 1] as usize).max(mat.end().max(pos + 1));
                    } else {
                        break;
                    }
                }
            } else {
                for idx in 0..total_lines {
                    let line = entry.line_str(idx);
                    if !is_structural_symbol_line(line) {
                        continue;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(p) = lower.find(q_lower.as_str()) {
                        let rank = if p == 0 || !lower.as_bytes()[p - 1].is_ascii_alphanumeric() {
                            0
                        } else {
                            1
                        };
                        let clean = line.trim().trim_end_matches('{').trim_end();
                        local.push((rank, f.rel_slash.clone(), idx + 1, clip_line(clean, 120)));
                    }
                }
            }
        }
        local
    };

    let mut hits: Vec<(u8, String, usize, String)> = if worker_count <= 1 {
        scan_chunk(&candidates)
    } else {
        let chunk_size = candidates.len().div_ceil(worker_count);
        let mut collected = Vec::new();
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in candidates.chunks(chunk_size) {
                handles.push(s.spawn(move || scan_chunk(chunk)));
            }
            for h in handles {
                if let Ok(part) = h.join() {
                    collected.extend(part);
                }
            }
        });
        collected
    };

    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    let total = hits.len();
    if total == 0 {
        return Ok((format!("No symbol definitions matched `{q_trim}`."), 0));
    }
    let rows: Vec<String> = hits
        .into_iter()
        .take(120)
        .map(|(_, rel, ln, sig)| format!("{rel}:{ln}: {sig}"))
        .collect();
    Ok((
        format!("[Symbols `{q_trim}`: {total} definition(s)]\n{}", rows.join("\n")),
        total,
    ))
}

/// Sub-millisecond in-RAM file glob search backed by `WorkspaceCache::file_index`.
pub fn execute_glob(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    pattern: &str,
    scope_path: Option<&str>,
) -> Result<(String, usize)> {
    let workspace_root_buf = crate::access::canonicalize_clean(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let workspace_root = workspace_root_buf.as_path();
    let base_dir = match scope_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rel) => access.authorize_path(rel, Some(workspace_root))?,
        None => access.authorize_path(&workspace_root.to_string_lossy(), None)?,
    };
    let matcher = Glob::new(pattern)
        .with_context(|| format!("invalid glob pattern '{pattern}'"))?
        .compile_matcher();

    let mut candidates: Vec<IndexedWorkspaceFile>;
    let indexed_arc;
    let mut index_capped = false;
    let mut explicit_unindexed = false;
    let mut slice: &[IndexedWorkspaceFile] = if base_dir.is_file() {
        let rel_slash = relative_display(&base_dir, workspace_root).replace('\\', "/");
        let file_name = base_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let norm_key = crate::access::normalize_path_key(&base_dir);
        let size_bytes = fs::metadata(&base_dir).ok().map(|m| m.len());
        candidates = vec![IndexedWorkspaceFile {
            abs_path: base_dir.clone(),
            rel_slash,
            file_name,
            norm_key,
            size_bytes,
        }];
        candidates.as_slice()
    } else if !base_dir.starts_with(workspace_root) {
        explicit_unindexed = true;
        candidates = collect_unindexed_files(&base_dir, workspace_root);
        candidates.as_slice()
    } else if scope_targets_excluded_dir(&base_dir, workspace_root) {
        candidates = collect_explicit_scope_files(&base_dir, workspace_root);
        candidates.as_slice()
    } else {
        let (arc, capped) = cache.file_index_with_cap(workspace_root);
        index_capped = capped;
        indexed_arc = arc;
        indexed_arc.as_slice()
    };

    let scope_prefix =
        if base_dir.is_file() || base_dir == workspace_root || explicit_unindexed
        {
            String::new()
        } else {
            let mut p = relative_display(&base_dir, workspace_root).replace('\\', "/");
            if !p.ends_with('/') {
                p.push('/');
            }
            p
        };

    if !scope_prefix.is_empty()
        && base_dir.is_dir()
        && !slice.iter().any(|f| f.rel_slash.starts_with(&scope_prefix))
    {
        candidates = collect_explicit_scope_files(&base_dir, workspace_root);
        slice = candidates.as_slice();
    }

    let mut matches = Vec::new();
    for f in slice {
        if !scope_prefix.is_empty() && !f.rel_slash.starts_with(&scope_prefix) {
            continue;
        }
        let rel_scope = if scope_prefix.is_empty() {
            f.rel_slash.as_str()
        } else {
            f.rel_slash.strip_prefix(&scope_prefix).unwrap_or(&f.rel_slash)
        };
        if matcher.is_match(&f.rel_slash)
            || matcher.is_match(rel_scope)
            || matcher.is_match(&f.file_name)
        {
            matches.push(f.rel_slash.clone());
            if matches.len() >= 500 {
                break;
            }
        }
    }

    let cap_note = if index_capped { INDEX_CAP_NOTICE } else { "" };
    let count = matches.len();
    if count == 0 {
        return Ok((format!("No files matched `{pattern}`.{cap_note}"), 0));
    }
    let suffix = if count >= 500 { " (capped at 500)" } else { "" };
    Ok((
        format!(
            "[Glob: {count} file(s){suffix}]\n{}{cap_note}",
            matches.join("\n")
        ),
        count,
    ))
}

/// Fast directory listing with deterministic directory-first ordering and compact byte sizes.
pub fn execute_ls(
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    rel_path: &str,
) -> Result<(String, usize)> {
    let target = if rel_path.trim().is_empty() || rel_path.trim() == "." {
        access.authorize_path(&workspace_root.to_string_lossy(), None)?
    } else {
        access.authorize_path(rel_path, Some(workspace_root))?
    };

    let entries = fs::read_dir(&target)
        .with_context(|| format!("failed to list directory '{}'", target.display()))?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                dirs.push(format!("{name}/"));
            } else {
                files.push(format!("{name} ({})", human_bytes(meta.len())));
            }
        } else {
            files.push(name);
        }
    }
    dirs.sort_by_key(|s| s.to_lowercase());
    files.sort_by_key(|s| s.to_lowercase());

    const MAX_LS_SHOWN: usize = 500;
    let total = dirs.len() + files.len();
    let mut all = dirs;
    all.extend(files);
    if all.len() > MAX_LS_SHOWN {
        let omitted = all.len() - MAX_LS_SHOWN;
        all.truncate(MAX_LS_SHOWN);
        all.push(format!("... (+{omitted} more entries; use `glob` to filter)"));
    }
    let display = relative_display(&target, workspace_root);
    Ok((
        format!("[Ls `{display}`: {total} entries]\n{}", all.join("\n")),
        total,
    ))
}

/// Atomic file write + RAM cache invalidation (invalidates directory tree index only when creating a new file).
pub fn execute_write(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    rel_path: &str,
    content: &str,
) -> Result<(String, usize)> {
    let target = access.authorize_path(rel_path, Some(workspace_root))?;
    let existed = target.exists();
    write_atomic_str(&target, content)?;
    cache.write_through(&target, content.to_string());
    if !existed {
        cache.invalidate_tree_for(workspace_root);
    }
    let lines = content.lines().count();
    let action = if existed { "Updated" } else { "Created" };
    let display = relative_display(&target, workspace_root);
    Ok((
        format!("{action} {display} ({lines} lines, {} bytes).", content.len()),
        lines,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditReplacement {
    #[serde(
        alias = "old_text",
        alias = "old_string",
        alias = "oldString",
        alias = "target",
        alias = "Target",
        alias = "old"
    )]
    pub old_text: String,
    #[serde(
        alias = "new_text",
        alias = "new_string",
        alias = "newString",
        alias = "replacement",
        alias = "Replacement",
        alias = "new"
    )]
    pub new_text: String,
}

/// Exact-text multi-edit with CRLF/LF + trailing-whitespace resilience, post-edit numbered
/// context echo (eliminating follow-up verification `read` turns), and delimiter balance sanity check.
pub fn execute_edit(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    rel_path: &str,
    edits: &[EditReplacement],
) -> Result<(String, usize, usize)> {
    if edits.is_empty() {
        bail!("edits array must contain at least one replacement");
    }
    let target = access.authorize_path(rel_path, Some(workspace_root))?;
    let original = match cache.read_text(&target) {
        Ok(cached) => (*cached.content).clone(),
        Err(_) => fs::read_to_string(&target)
            .with_context(|| format!("failed to read '{}' for edit", rel_path))?,
    };
    let uses_crlf = uses_dominant_crlf(&original);

    let mut working = original.clone();
    let mut touched_lines: Vec<usize> = Vec::with_capacity(edits.len());
    for (idx, edit) in edits.iter().enumerate() {
        if edit.old_text.is_empty() {
            bail!("edit #{} oldText cannot be empty", idx + 1);
        }
        let prev_line_count = working.lines().count();
        let (next_working, edit_line_idx) =
            apply_single_replacement(&working, &edit.old_text, &edit.new_text, uses_crlf)
                .with_context(|| format!("edit #{} failed in '{}'", idx + 1, rel_path))?;
        let next_line_count = next_working.lines().count();
        let line_delta = next_line_count as isize - prev_line_count as isize;
        for prev_idx in &mut touched_lines {
            if edit_line_idx <= *prev_idx {
                *prev_idx = (*prev_idx as isize + line_delta).max(0) as usize;
            }
        }
        touched_lines.push(edit_line_idx);
        working = next_working;
    }

    let (additions, removals) = diff_line_counts(&original, &working);
    write_atomic_str(&target, &working)?;
    cache.write_through(&target, working.clone());
    let display = relative_display(&target, workspace_root);

    let mut report = format!(
        "Edited {display} ({} hunk(s), +{additions} -{removals}).",
        edits.len()
    );

    if is_brace_checked_code_file(&target) {
        if let Some(warn) = check_delimiter_balance_shift(&original, &working) {
            report.push_str(&format!("\n[Syntax notice: {warn}]"));
        }
    }

    // Emit compact ±2-line numbered post-edit echo around each actual edited line index!
    let new_lines: Vec<&str> = working.lines().collect();
    if !new_lines.is_empty() {
        let mut echoed = 0usize;
        for &pos in touched_lines.iter().take(3) {
            let clamped_pos = pos.min(new_lines.len().saturating_sub(1));
            let s = clamped_pos.saturating_sub(2);
            let e = (clamped_pos + 4).min(new_lines.len());
            let (snippet, _) = format_numbered_slice(&new_lines, s, e, 900);
            if !snippet.is_empty() {
                if echoed == 0 {
                    report.push_str("\n[Post-edit context]");
                }
                report.push('\n');
                report.push_str(&snippet);
                echoed += 1;
            }
        }
    }

    Ok((report, additions, removals))
}

fn is_brace_checked_code_file(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("rs" | "ts" | "tsx" | "js" | "jsx" | "c" | "cpp" | "h" | "hpp" | "go" | "java" | "cs" | "json")
    )
}

fn check_delimiter_balance_shift(before: &str, after: &str) -> Option<String> {
    let count_net = |s: &str| -> (i32, i32) {
        let mut braces = 0i32;
        let mut parens = 0i32;
        for b in s.bytes() {
            match b {
                b'{' => braces += 1,
                b'}' => braces -= 1,
                b'(' => parens += 1,
                b')' => parens -= 1,
                _ => {}
            }
        }
        (braces, parens)
    };
    let (b0, p0) = count_net(before);
    let (b1, p1) = count_net(after);
    if b0 == 0 && b1 != 0 {
        return Some(format!("file brace balance `{}` became non-zero ({b1:+}); verify `{}`/`{{}}` closure", "{}", "{}"));
    }
    if p0 == 0 && p1 != 0 {
        return Some(format!("file parenthesis balance `()` became non-zero ({p1:+})"));
    }
    None
}

fn uses_dominant_crlf(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut lf = 0usize;
    let mut crlf = 0usize;
    for idx in memchr::memchr_iter(b'\n', bytes) {
        lf += 1;
        if idx > 0 && bytes[idx - 1] == b'\r' {
            crlf += 1;
        }
    }
    crlf > 0 && crlf * 2 >= lf
}

fn find_overlapping_matches(haystack: &str, needle: &str) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        let Some(rel) = haystack[offset..].find(needle) else {
            break;
        };
        let hit = offset + rel;
        out.push(hit);
        let next_step = haystack[hit..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        offset = hit + next_step;
    }
    out
}

fn format_match_line_numbers(one_based_lines: impl IntoIterator<Item = usize>) -> String {
    let mut list: Vec<String> = Vec::new();
    let mut extra = false;
    for (i, ln) in one_based_lines.into_iter().enumerate() {
        if i < 8 {
            list.push(ln.to_string());
        } else {
            extra = true;
            break;
        }
    }
    if extra {
        format!("at lines {}, ...", list.join(", "))
    } else {
        format!("at lines {}", list.join(", "))
    }
}

fn byte_offset_to_line_1based(haystack: &str, byte_offset: usize) -> usize {
    memchr::memchr_iter(b'\n', &haystack.as_bytes()[..byte_offset]).count() + 1
}

fn apply_single_replacement(
    haystack: &str,
    old_text: &str,
    new_text: &str,
    preserve_crlf: bool,
) -> Result<(String, usize)> {
    // 1. Try exact match first (including overlapping occurrences like `"    }\n    }"`)
    let exact_matches = find_overlapping_matches(haystack, old_text);
    if exact_matches.len() == 1 {
        let pos = exact_matches[0];
        let line_idx = memchr::memchr_iter(b'\n', &haystack.as_bytes()[..pos]).count();
        let normalized_new;
        let effective_new = if preserve_crlf && !new_text.contains("\r\n") && new_text.contains('\n') {
            normalized_new = new_text.replace('\n', "\r\n");
            normalized_new.as_str()
        } else {
            new_text
        };
        let mut out = String::with_capacity(haystack.len() + effective_new.len());
        out.push_str(&haystack[..pos]);
        out.push_str(effective_new);
        out.push_str(&haystack[pos + old_text.len()..]);
        return Ok((out, line_idx));
    } else if exact_matches.len() > 1 {
        let where_str = format_match_line_numbers(
            exact_matches
                .iter()
                .map(|&pos| byte_offset_to_line_1based(haystack, pos)),
        );
        bail!(
            "oldText matched {} times ({where_str}); include more surrounding lines to make it unique",
            exact_matches.len()
        );
    }

    // 2. Fallback: CRLF <-> LF normalized match
    if preserve_crlf && !old_text.contains("\r\n") && old_text.contains('\n') {
        let crlf_old = old_text.replace('\n', "\r\n");
        let crlf_matches = find_overlapping_matches(haystack, &crlf_old);
        if crlf_matches.len() == 1 {
            let pos = crlf_matches[0];
            let line_idx = memchr::memchr_iter(b'\n', &haystack.as_bytes()[..pos]).count();
            let crlf_new = new_text.replace("\r\n", "\n").replace('\n', "\r\n");
            let mut out = String::with_capacity(haystack.len() + crlf_new.len());
            out.push_str(&haystack[..pos]);
            out.push_str(&crlf_new);
            out.push_str(&haystack[pos + crlf_old.len()..]);
            return Ok((out, line_idx));
        } else if crlf_matches.len() > 1 {
            let where_str = format_match_line_numbers(
                crlf_matches
                    .iter()
                    .map(|&pos| byte_offset_to_line_1based(haystack, pos)),
            );
            bail!(
                "oldText matched {} times ({where_str}, CRLF-normalized); include more surrounding context",
                crlf_matches.len()
            );
        }
    }

    // 3. Fallback: Trailing-whitespace-insensitive unique line-block match
    let hay_lf = haystack.replace("\r\n", "\n");
    let old_lf = old_text.replace("\r\n", "\n");
    let hay_lines: Vec<&str> = hay_lf.lines().collect();
    let old_lines: Vec<&str> = old_lf.lines().collect();
    if !old_lines.is_empty() && old_lines.len() <= hay_lines.len() {
        let mut line_hits = Vec::new();
        for pos in 0..=(hay_lines.len() - old_lines.len()) {
            if hay_lines[pos..pos + old_lines.len()]
                .iter()
                .zip(old_lines.iter())
                .all(|(a, b)| a.trim_end() == b.trim_end())
            {
                line_hits.push(pos);
            }
        }
        if line_hits.len() == 1 {
            let hit_pos = line_hits[0];
            let new_lf = new_text.replace("\r\n", "\n");
            let new_lines: Vec<&str> = new_lf.lines().collect();
            let mut rebuilt: Vec<&str> = Vec::with_capacity(hay_lines.len() + new_lines.len());
            rebuilt.extend_from_slice(&hay_lines[..hit_pos]);
            rebuilt.extend_from_slice(&new_lines);
            rebuilt.extend_from_slice(&hay_lines[hit_pos + old_lines.len()..]);
            let sep = if preserve_crlf { "\r\n" } else { "\n" };
            let mut joined = rebuilt.join(sep);
            if hay_lf.ends_with('\n') && !joined.is_empty() {
                joined.push_str(sep);
            }
            return Ok((joined, hit_pos));
        } else if line_hits.len() > 1 {
            let where_str = format_match_line_numbers(line_hits.iter().map(|&p| p + 1));
            bail!(
                "oldText matched {} locations ({where_str}, whitespace-normalized); include more context",
                line_hits.len()
            );
        }

        // 4. Fallback: Indentation-normalized unique block match (handles tab `\t` <-> 4-space drift in C++/HLSL!)
        let non_empty_old: Vec<&str> = old_lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
        let substantive = non_empty_old.len() >= 2
            || non_empty_old.first().is_some_and(|l| l.len() >= 12);
        if substantive {
            let mut indent_hits = Vec::new();
            for pos in 0..=(hay_lines.len() - old_lines.len()) {
                if hay_lines[pos..pos + old_lines.len()]
                    .iter()
                    .zip(old_lines.iter())
                    .all(|(a, b)| a.trim() == b.trim())
                {
                    indent_hits.push(pos);
                }
            }
            if indent_hits.len() == 1 {
                let hit_pos = indent_hits[0];
                let new_lf = new_text.replace("\r\n", "\n");
                let rebased_new = rebase_replacement_indentation(
                    &hay_lines[hit_pos..hit_pos + old_lines.len()],
                    &old_lines,
                    &new_lf,
                );
                let mut rebuilt: Vec<String> =
                    Vec::with_capacity(hay_lines.len() + rebased_new.len());
                rebuilt.extend(hay_lines[..hit_pos].iter().map(|&s| s.to_string()));
                rebuilt.extend(rebased_new);
                rebuilt.extend(
                    hay_lines[hit_pos + old_lines.len()..]
                        .iter()
                        .map(|&s| s.to_string()),
                );
                let sep = if preserve_crlf { "\r\n" } else { "\n" };
                let mut joined = rebuilt.join(sep);
                if hay_lf.ends_with('\n') && !joined.is_empty() {
                    joined.push_str(sep);
                }
                return Ok((joined, hit_pos));
            } else if indent_hits.len() > 1 {
                let where_str = format_match_line_numbers(indent_hits.iter().map(|&p| p + 1));
                bail!(
                    "oldText matched {} locations ({where_str}, indentation-normalized); include more surrounding lines",
                    indent_hits.len()
                );
            }
        }
    }

    bail!("oldText did not match existing file contents")
}

fn leading_ws_slice(s: &str) -> &str {
    &s[..s.len() - s.trim_start().len()]
}

fn visual_ws_cols(ws: &str) -> usize {
    let mut cols = 0usize;
    for b in ws.bytes() {
        cols += if b == b'\t' { 4 } else { 1 };
    }
    cols
}

/// Adapts replacement block indentation when the file uses tabs (or a different uniform base indent)
/// and the model supplied space-indented `oldText`/`newText`, anchored on the minimum-indented
/// matched non-empty line pair so dedented lines inside Python/C++ blocks shift proportionally.
fn rebase_replacement_indentation(
    actual_slice: &[&str],
    old_lines: &[&str],
    new_lf: &str,
) -> Vec<String> {
    let new_lines: Vec<&str> = new_lf.lines().collect();
    let min_pair = actual_slice
        .iter()
        .zip(old_lines.iter())
        .filter(|(a, b)| !a.trim().is_empty() && !b.trim().is_empty())
        .min_by_key(|(a, b)| (visual_ws_cols(leading_ws_slice(b)), visual_ws_cols(leading_ws_slice(a))));

    let Some((&anchor_actual, &anchor_old)) = min_pair else {
        return new_lines.into_iter().map(String::from).collect();
    };

    let all_ws_equal = actual_slice
        .iter()
        .zip(old_lines.iter())
        .all(|(a, b)| a.trim().is_empty() || leading_ws_slice(a) == leading_ws_slice(b));
    if all_ws_equal {
        return new_lines.into_iter().map(String::from).collect();
    }

    let actual_ws = leading_ws_slice(anchor_actual);
    let old_ws = leading_ws_slice(anchor_old);
    let any_actual_tabs = actual_slice
        .iter()
        .filter(|l| !l.trim().is_empty())
        .any(|l| leading_ws_slice(l).contains('\t'));
    let any_old_tabs = old_lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .any(|l| leading_ws_slice(l).contains('\t'));
    let file_uses_tabs = any_actual_tabs && !any_old_tabs;
    let col_shift = visual_ws_cols(actual_ws) as isize - visual_ws_cols(old_ws) as isize;

    new_lines
        .into_iter()
        .map(|line| {
            if line.trim().is_empty() {
                return String::new();
            }
            if line.starts_with('\t') && file_uses_tabs {
                return line.to_string();
            }
            if let Some(rest) = line.strip_prefix(old_ws) {
                let mut adapted = String::from(actual_ws);
                if file_uses_tabs {
                    let extra_spaces = rest.bytes().take_while(|&b| b == b' ').count();
                    let extra_tabs = extra_spaces / 4;
                    let rem_spaces = extra_spaces % 4;
                    for _ in 0..extra_tabs {
                        adapted.push('\t');
                    }
                    for _ in 0..rem_spaces {
                        adapted.push(' ');
                    }
                    adapted.push_str(&rest[extra_spaces..]);
                } else {
                    adapted.push_str(rest);
                }
                adapted
            } else {
                let cur_ws = leading_ws_slice(line);
                let body = &line[cur_ws.len()..];
                let target_cols = (visual_ws_cols(cur_ws) as isize + col_shift).max(0) as usize;
                if file_uses_tabs {
                    let mut adapted = "\t".repeat(target_cols / 4);
                    adapted.push_str(&" ".repeat(target_cols % 4));
                    adapted.push_str(body);
                    adapted
                } else {
                    format!("{}{body}", " ".repeat(target_cols))
                }
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchFileSummary {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_path: Option<String>,
    pub operation: String,
}

/// Applies a `*** Begin Patch` ... `*** End Patch` multi-file patch using two-phase validation:
/// Phase 1 authorizes every path and applies all hunks in RAM; Phase 2 commits atomically per file
/// only if every file succeeds (preventing partial multi-file mutation on hunk mismatch).
pub fn execute_apply_patch(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    safety_dir: &Path,
    patch_text: &str,
) -> Result<(String, Vec<PatchFileSummary>, usize, usize)> {
    use std::collections::HashMap;
    use std::path::PathBuf;

    enum PlannedPatchOp {
        Add {
            target: PathBuf,
            content: String,
            rel: String,
        },
        Delete {
            target: PathBuf,
            rel: String,
            backup: bool,
        },
        Update {
            src_path: PathBuf,
            final_text: String,
            rel: String,
        },
        Move {
            src_path: PathBuf,
            dst_path: PathBuf,
            final_text: String,
            rel: String,
            dest_rel: String,
        },
    }

    let normalized = patch_text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.lines().collect();

    let begin_idx = lines
        .iter()
        .position(|l| l.trim() == "*** Begin Patch")
        .context("Patch must start with `*** Begin Patch`")?;
    let end_idx = lines
        .iter()
        .rposition(|l| l.trim() == "*** End Patch")
        .context("Patch must end with `*** End Patch`")?;
    if end_idx <= begin_idx {
        bail!("Malformed patch markers");
    }

    // Phase 1: Validate all directives, authorize every path, and apply hunks in RAM.
    let mut i = begin_idx + 1;
    let mut planned: Vec<PlannedPatchOp> = Vec::new();
    let mut staged_contents: HashMap<PathBuf, Option<String>> = HashMap::new();
    let mut total_add = 0usize;
    let mut total_rem = 0usize;

    while i < end_idx {
        let header = lines[i].trim();
        if header.is_empty() {
            i += 1;
            continue;
        }
        if let Some(rel) = header.strip_prefix("*** Add File:") {
            let rel = rel.trim();
            let target = access.authorize_path(rel, Some(workspace_root))?;
            i += 1;
            let mut body = Vec::new();
            while i < end_idx && !lines[i].starts_with("*** ") {
                let raw = lines[i];
                body.push(raw.strip_prefix('+').unwrap_or(raw));
                i += 1;
            }
            let content = body.join("\n") + if body.is_empty() { "" } else { "\n" };
            total_add += body.len();
            staged_contents.insert(target.clone(), Some(content.clone()));
            planned.push(PlannedPatchOp::Add {
                target,
                content,
                rel: rel.to_string(),
            });
        } else if let Some(rel) = header.strip_prefix("*** Delete File:") {
            let rel = rel.trim();
            let target = access.authorize_path(rel, Some(workspace_root))?;
            let existed_in_staged = staged_contents
                .get(&target)
                .is_some_and(|opt| opt.is_some());
            if !target.is_file() && !existed_in_staged {
                bail!("cannot delete '{}': file does not exist", rel);
            }
            let mut backup = false;
            if target.is_file() {
                let file_len = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                if file_len <= 16 * 1024 * 1024 {
                    backup = true;
                    if let Ok(old) = fs::read_to_string(&target) {
                        total_rem += old.lines().count();
                    }
                }
            }
            staged_contents.insert(target.clone(), None);
            i += 1;
            planned.push(PlannedPatchOp::Delete {
                target,
                rel: rel.to_string(),
                backup,
            });
        } else if let Some(rel) = header.strip_prefix("*** Update File:") {
            let rel = rel.trim();
            let src_path = access.authorize_path(rel, Some(workspace_root))?;
            i += 1;
            let mut move_to: Option<String> = None;
            if i < end_idx {
                if let Some(mv) = lines[i].trim().strip_prefix("*** Move to:") {
                    move_to = Some(mv.trim().to_string());
                    i += 1;
                }
            }
            let mut hunk_lines = Vec::new();
            while i < end_idx
                && !lines[i].starts_with("*** Add File:")
                && !lines[i].starts_with("*** Delete File:")
                && !lines[i].starts_with("*** Update File:")
            {
                if lines[i].trim() != "*** End of File" {
                    hunk_lines.push(lines[i]);
                }
                i += 1;
            }

            let original = if let Some(staged) = staged_contents.get(&src_path) {
                staged
                    .clone()
                    .with_context(|| format!("file '{}' was deleted earlier in this patch", rel))?
            } else {
                match cache.read_text(&src_path) {
                    Ok(cached) => (*cached.content).clone(),
                    Err(_) => fs::read_to_string(&src_path)
                        .with_context(|| format!("failed to read '{}' for patch update", rel))?,
                }
            };
            let uses_crlf = uses_dominant_crlf(&original);
            let orig_lf = original.replace("\r\n", "\n");
            let updated_lf = apply_update_hunks(&orig_lf, &hunk_lines)
                .with_context(|| format!("failed applying patch hunks to '{}'", rel))?;
            let (add, rem) = diff_line_counts(&orig_lf, &updated_lf);
            total_add += add;
            total_rem += rem;

            let final_text = if uses_crlf {
                updated_lf.replace('\n', "\r\n")
            } else {
                updated_lf
            };

            if let Some(dest_rel) = move_to {
                let dst_authorized = access.authorize_path(&dest_rel, Some(workspace_root))?;
                // Preserve requested filename casing on case-insensitive filesystems (e.g. `Foo.rs` -> `foo.rs`)
                let is_symlink = fs::symlink_metadata(&dst_authorized)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let dst_path = if !is_symlink {
                    if let Some(req_fname) = Path::new(dest_rel.trim()).file_name() {
                        dst_authorized.with_file_name(req_fname)
                    } else {
                        dst_authorized
                    }
                } else {
                    dst_authorized
                };
                if !same_underlying_file(&src_path, &dst_path) {
                    staged_contents.insert(src_path.clone(), None);
                }
                staged_contents.insert(dst_path.clone(), Some(final_text.clone()));
                planned.push(PlannedPatchOp::Move {
                    src_path,
                    dst_path,
                    final_text,
                    rel: rel.to_string(),
                    dest_rel,
                });
            } else {
                staged_contents.insert(src_path.clone(), Some(final_text.clone()));
                planned.push(PlannedPatchOp::Update {
                    src_path,
                    final_text,
                    rel: rel.to_string(),
                });
            }
        } else {
            bail!("Unrecognized patch directive: `{header}`");
        }
    }

    // Phase 2: Commit all validated operations to disk.
    let mut results = Vec::with_capacity(planned.len());
    let mut tree_changed = false;

    for op in planned {
        match op {
            PlannedPatchOp::Add {
                target,
                content,
                rel,
            } => {
                write_atomic_str(&target, &content)?;
                cache.write_through(&target, content);
                tree_changed = true;
                results.push(PatchFileSummary {
                    path: rel,
                    previous_path: None,
                    operation: "add".to_string(),
                });
            }
            PlannedPatchOp::Delete {
                target,
                rel,
                backup,
            } => {
                if target.is_file() {
                    if backup {
                        backup_before_delete(&target, safety_dir);
                    }
                    fs::remove_file(&target)
                        .with_context(|| format!("failed to delete '{}'", rel))?;
                    cache.invalidate(&target);
                    tree_changed = true;
                }
                results.push(PatchFileSummary {
                    path: rel,
                    previous_path: None,
                    operation: "delete".to_string(),
                });
            }
            PlannedPatchOp::Update {
                src_path,
                final_text,
                rel,
            } => {
                write_atomic_str(&src_path, &final_text)?;
                cache.write_through(&src_path, final_text);
                results.push(PatchFileSummary {
                    path: rel,
                    previous_path: None,
                    operation: "update".to_string(),
                });
            }
            PlannedPatchOp::Move {
                src_path,
                dst_path,
                final_text,
                rel,
                dest_rel,
            } => {
                if same_underlying_file(&src_path, &dst_path) {
                    // Case-only rename on Windows NTFS / macOS APFS (or self-move):
                    // update contents atomically first, then rename directory entry casing without deleting!
                    write_atomic_str(&src_path, &final_text)?;
                    if src_path != dst_path {
                        fs::rename(&src_path, &dst_path).with_context(|| {
                            format!("failed to rename '{}' to '{}'", rel, dest_rel)
                        })?;
                        cache.invalidate(&src_path);
                    }
                } else {
                    write_atomic_str(&dst_path, &final_text)?;
                    fs::remove_file(&src_path).with_context(|| {
                        format!("failed to remove moved source '{}'", rel)
                    })?;
                    cache.invalidate(&src_path);
                }
                cache.write_through(&dst_path, final_text);
                tree_changed = true;
                results.push(PatchFileSummary {
                    path: dest_rel,
                    previous_path: Some(rel),
                    operation: "move".to_string(),
                });
            }
        }
    }

    if tree_changed {
        cache.invalidate_tree_for(workspace_root);
    }

    let names: Vec<&str> = results.iter().map(|f| f.path.as_str()).collect();
    let msg = format!(
        "Applied patch to {} file(s) (+{total_add} -{total_rem}): {}",
        results.len(),
        names.join(", ")
    );
    Ok((msg, results, total_add, total_rem))
}

fn same_underlying_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(windows)]
    {
        crate::access::normalize_path_key(a) == crate::access::normalize_path_key(b)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
}

struct ParsedHunk<'a> {
    anchor: Option<&'a str>,
    lines: Vec<&'a str>,
}

fn parse_hunk_anchor(header_line: &str) -> Option<&str> {
    let rest = header_line.strip_prefix("@@")?;
    let candidate = if let Some((_, after_second)) = rest.split_once("@@") {
        after_second.trim()
    } else {
        rest.trim()
    };
    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

fn is_ident_byte_ascii(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_anchor_ident_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let h_bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    let check_left = is_ident_byte_ascii(n_bytes[0]);
    let check_right = is_ident_byte_ascii(n_bytes[n_bytes.len() - 1]);
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        let Some(rel) = haystack[offset..].find(needle) else {
            break;
        };
        let pos = offset + rel;
        let end = pos + needle.len();
        let left_ok = !check_left || pos == 0 || !is_ident_byte_ascii(h_bytes[pos - 1]);
        let right_ok =
            !check_right || end >= h_bytes.len() || !is_ident_byte_ascii(h_bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[pos..].chars().next().map(char::len_utf8).unwrap_or(1);
        offset = pos + step;
    }
    false
}

/// Ranks candidate anchor lines into strict tiers so `@@ fn parse` matches `fn parse()`
/// instead of `fn parse_header()`, and returns all best-tier matching line indices.
fn find_anchor_candidates(file_lines: &[String], anchor: &str) -> Vec<usize> {
    let anchor_trim = anchor.trim();
    if anchor_trim.is_empty() {
        return Vec::new();
    }
    let anchor_no_brace = anchor_trim.trim_end_matches('{').trim_end();
    let mut tier0 = Vec::new();
    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();
    for (idx, line) in file_lines.iter().enumerate() {
        let t = line.trim();
        let t_no_brace = t.trim_end_matches('{').trim_end();
        if t == anchor_trim || (!anchor_no_brace.is_empty() && t_no_brace == anchor_no_brace) {
            tier0.push(idx);
        } else if contains_anchor_ident_boundary(line, anchor_trim) {
            tier1.push(idx);
        } else if line.contains(anchor_trim) {
            tier2.push(idx);
        }
    }
    if !tier0.is_empty() {
        tier0
    } else if !tier1.is_empty() {
        tier1
    } else {
        tier2
    }
}

fn anchor_section_end(file_lines: &[String], anchor_pos: usize, next_same_anchor: Option<usize>) -> usize {
    let hard_cap = next_same_anchor.unwrap_or(file_lines.len()).min(file_lines.len());
    let anchor_line = &file_lines[anchor_pos];
    if !is_structural_symbol_line(anchor_line) {
        return hard_cap;
    }
    let anchor_indent = visual_ws_cols(leading_ws_slice(anchor_line));
    for (idx, line) in file_lines.iter().enumerate().take(hard_cap).skip(anchor_pos + 1) {
        if is_structural_symbol_line(line)
            && visual_ws_cols(leading_ws_slice(line)) <= anchor_indent
        {
            return idx;
        }
    }
    hard_cap
}

fn apply_update_hunks(original: &str, hunk_lines: &[&str]) -> Result<String> {
    let had_trailing_newline = original.ends_with('\n');
    let mut file_lines: Vec<String> = original.lines().map(String::from).collect();
    let mut cursor = 0usize;

    let mut hunks: Vec<ParsedHunk<'_>> = Vec::new();
    let mut current_anchor: Option<&str> = None;
    let mut current: Vec<&str> = Vec::new();
    for &line in hunk_lines {
        if line.starts_with("@@") {
            if !current.is_empty() {
                hunks.push(ParsedHunk {
                    anchor: current_anchor.take(),
                    lines: std::mem::take(&mut current),
                });
            }
            current_anchor = parse_hunk_anchor(line);
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        hunks.push(ParsedHunk {
            anchor: current_anchor.take(),
            lines: current,
        });
    }

    for hunk in hunks {
        let mut expected_old: Vec<&str> = Vec::new();
        let mut replacement_new: Vec<String> = Vec::new();
        for &hline in &hunk.lines {
            if let Some(added) = hline.strip_prefix('+') {
                replacement_new.push(added.to_string());
            } else if let Some(removed) = hline.strip_prefix('-') {
                expected_old.push(removed);
            } else {
                let ctx = hline.strip_prefix(' ').unwrap_or(hline);
                expected_old.push(ctx);
                replacement_new.push(ctx.to_string());
            }
        }

        let anchor_candidates = if let Some(anchor) = hunk.anchor {
            let cands = find_anchor_candidates(&file_lines, anchor);
            if cands.is_empty() {
                bail!("patch anchor `@@ {}` did not match target file", anchor);
            }
            Some((anchor, cands))
        } else {
            None
        };

        if expected_old.is_empty() {
            let insert_pos = match &anchor_candidates {
                Some((anchor, cands)) => {
                    let chosen = if cands.len() == 1 {
                        cands[0]
                    } else {
                        let after_cursor: Vec<usize> =
                            cands.iter().copied().filter(|&p| p >= cursor).collect();
                        if after_cursor.len() == 1 {
                            after_cursor[0]
                        } else {
                            bail!(
                                "patch anchor `@@ {}` is ambiguous ({} matching anchor lines)",
                                anchor,
                                cands.len()
                            );
                        }
                    };
                    (chosen + 1).min(file_lines.len())
                }
                None => cursor.min(file_lines.len()),
            };
            cursor = insert_pos + replacement_new.len();
            file_lines.splice(insert_pos..insert_pos, replacement_new);
            continue;
        }

        if let Some((anchor, cands)) = &anchor_candidates {
            // 1. Scoped exact match within each anchor candidate's structural block
            let mut scoped_exact = Vec::new();
            for (ci, &a_pos) in cands.iter().enumerate() {
                let sec_end = anchor_section_end(&file_lines, a_pos, cands.get(ci + 1).copied());
                for pos in find_all_subslice_in_range(&file_lines, &expected_old, a_pos, sec_end) {
                    if !scoped_exact.contains(&pos) {
                        scoped_exact.push(pos);
                    }
                }
            }
            if scoped_exact.is_empty() && cands.len() == 1 {
                scoped_exact =
                    find_all_subslice_in_range(&file_lines, &expected_old, cands[0], file_lines.len());
            }
            if !scoped_exact.is_empty() {
                if scoped_exact.len() > 1 {
                    bail!(
                        "patch hunk under `@@ {}` is ambiguous ({} matches); include more surrounding context lines",
                        anchor,
                        scoped_exact.len()
                    );
                }
                let match_pos = scoped_exact[0];
                let end_pos = match_pos + expected_old.len();
                cursor = match_pos + replacement_new.len();
                file_lines.splice(match_pos..end_pos, replacement_new);
                continue;
            }

            // 2. Scoped indentation-normalized fallback within each anchor candidate's structural block
            let mut scoped_trimmed = Vec::new();
            for (ci, &a_pos) in cands.iter().enumerate() {
                let sec_end = anchor_section_end(&file_lines, a_pos, cands.get(ci + 1).copied());
                for pos in
                    find_all_subslice_trimmed_in_range(&file_lines, &expected_old, a_pos, sec_end)
                {
                    if !scoped_trimmed.contains(&pos) {
                        scoped_trimmed.push(pos);
                    }
                }
            }
            if scoped_trimmed.is_empty() && cands.len() == 1 {
                scoped_trimmed = find_all_subslice_trimmed_in_range(
                    &file_lines,
                    &expected_old,
                    cands[0],
                    file_lines.len(),
                );
            }
            if !scoped_trimmed.is_empty() {
                if scoped_trimmed.len() > 1 {
                    bail!(
                        "patch hunk under `@@ {}` is ambiguous ({} indentation-normalized matches); include more surrounding context lines",
                        anchor,
                        scoped_trimmed.len()
                    );
                }
                let match_pos = scoped_trimmed[0];
                let end_pos = match_pos + expected_old.len();
                let actual_slice: Vec<&str> = file_lines[match_pos..end_pos]
                    .iter()
                    .map(String::as_str)
                    .collect();
                let repl_joined = replacement_new.join("\n");
                let rebased =
                    rebase_replacement_indentation(&actual_slice, &expected_old, &repl_joined);
                cursor = match_pos + rebased.len();
                file_lines.splice(match_pos..end_pos, rebased);
                continue;
            }

            bail!("patch context lines under `@@ {}` did not match target file", anchor);
        }

        let search_start = cursor;
        let mut exact_matches = find_all_subslice(&file_lines, &expected_old, search_start);
        if exact_matches.is_empty() && search_start > 0 {
            exact_matches = find_all_subslice(&file_lines, &expected_old, 0);
        }

        if !exact_matches.is_empty() {
            if exact_matches.len() > 1 {
                bail!(
                    "patch hunk is ambiguous ({} matches); include an `@@ <symbol>` anchor or more surrounding context lines",
                    exact_matches.len()
                );
            }
            let match_pos = exact_matches[0];
            let end_pos = match_pos + expected_old.len();
            cursor = match_pos + replacement_new.len();
            file_lines.splice(match_pos..end_pos, replacement_new);
            continue;
        }

        let mut trimmed_matches =
            find_all_subslice_trimmed(&file_lines, &expected_old, search_start);
        if trimmed_matches.is_empty() && search_start > 0 {
            trimmed_matches = find_all_subslice_trimmed(&file_lines, &expected_old, 0);
        }

        if !trimmed_matches.is_empty() {
            if trimmed_matches.len() > 1 {
                bail!(
                    "patch hunk is ambiguous ({} indentation-normalized matches); include an `@@ <symbol>` anchor or more surrounding context lines",
                    trimmed_matches.len()
                );
            }
            // Indentation/tab-normalized fallback with automatic indentation rebasing!
            let match_pos = trimmed_matches[0];
            let end_pos = match_pos + expected_old.len();
            let actual_slice: Vec<&str> = file_lines[match_pos..end_pos]
                .iter()
                .map(String::as_str)
                .collect();
            let repl_joined = replacement_new.join("\n");
            let rebased =
                rebase_replacement_indentation(&actual_slice, &expected_old, &repl_joined);
            cursor = match_pos + rebased.len();
            file_lines.splice(match_pos..end_pos, rebased);
        } else {
            bail!("patch context lines did not match target file");
        }
    }

    let mut out = file_lines.join("\n");
    if had_trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn find_all_subslice(haystack: &[String], needle: &[&str], start: usize) -> Vec<usize> {
    find_all_subslice_in_range(haystack, needle, start, haystack.len())
}

fn find_all_subslice_in_range(
    haystack: &[String],
    needle: &[&str],
    start: usize,
    end_excl: usize,
) -> Vec<usize> {
    let end = end_excl.min(haystack.len());
    if needle.is_empty() || needle.len() > end || start > end - needle.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    for pos in start..=(end - needle.len()) {
        if haystack[pos..pos + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a == b || a.trim_end() == b.trim_end())
        {
            matches.push(pos);
        }
    }
    matches
}

fn find_all_subslice_trimmed(haystack: &[String], needle: &[&str], start: usize) -> Vec<usize> {
    find_all_subslice_trimmed_in_range(haystack, needle, start, haystack.len())
}

fn find_all_subslice_trimmed_in_range(
    haystack: &[String],
    needle: &[&str],
    start: usize,
    end_excl: usize,
) -> Vec<usize> {
    let end = end_excl.min(haystack.len());
    if needle.is_empty() || needle.len() > end || start > end - needle.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    for pos in start..=(end - needle.len()) {
        if haystack[pos..pos + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.trim() == b.trim())
        {
            matches.push(pos);
        }
    }
    matches
}

fn is_bulk_grep_excluded_secret(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == ".env" || (lower.starts_with(".env.") && !lower.ends_with(".example") && !lower.ends_with(".sample")) {
            return true;
        }
    }
    false
}

fn backup_before_delete(target: &Path, safety_dir: &Path) {
    const MAX_PATCH_BACKUPS: usize = 50;
    let _ = fs::create_dir_all(safety_dir);
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("deleted");
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let backup = safety_dir.join(format!("{ts_ms:016}-{}-{fname}.bak", Uuid::new_v4().simple()));
    let _ = fs::copy(target, backup);

    // Prune oldest backups beyond MAX_PATCH_BACKUPS ordered by timestamp-prefixed filename
    // (not file mtime, because Windows `fs::copy` preserves the original file's old mtime).
    if let Ok(rd) = fs::read_dir(safety_dir) {
        let mut entries: Vec<(String, std::path::PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("bak") {
                    return None;
                }
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                Some((name, p))
            })
            .collect();
        if entries.len() > MAX_PATCH_BACKUPS {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let remove_count = entries.len() - MAX_PATCH_BACKUPS;
            for (_, old_path) in entries.into_iter().take(remove_count) {
                let _ = fs::remove_file(old_path);
            }
        }
    }
}

fn diff_line_counts(old_text: &str, new_text: &str) -> (usize, usize) {
    let diff = TextDiff::from_lines(old_text, new_text);
    let mut add = 0usize;
    let mut rem = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => add += 1,
            similar::ChangeTag::Delete => rem += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    (add, rem)
}

pub fn relative_display(path: &Path, workspace_root: &Path) -> String {
    path.strip_prefix(workspace_root)
        .map(|p| {
            let s = p.to_string_lossy().replace('\\', "/");
            if s.is_empty() { ".".to_string() } else { s }
        })
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

pub fn is_image_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "jpg" | "jpeg" | "webp" | "gif")
    )
}

fn is_non_code_data_or_doc_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some(
            "md" | "txt"
                | "log"
                | "json"
                | "jsonl"
                | "csv"
                | "tsv"
                | "xml"
                | "svg"
                | "lock"
        )
    ) && !matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("CMakeLists.txt")
    )
}

fn is_low_priority_grep_path(rel_slash: &str) -> bool {
    let lower = rel_slash.to_ascii_lowercase();
    lower.starts_with("docs/")
        || lower.contains("/docs/")
        || lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains(".test.")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.cpp")
        || lower.ends_with("_test.py")
        || lower.ends_with(".md")
        || lower.ends_with(".txt")
        || lower.ends_with(".log")
        || lower.ends_with(".json")
        || lower.ends_with(".jsonl")
        || lower.ends_with(".csv")
        || lower.ends_with(".tsv")
        || lower.ends_with(".xml")
}

fn is_grep_skipped_binary_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "gif"
                | "bmp"
                | "ico"
                | "tiff"
                | "tif"
                | "wav"
                | "mid"
                | "midi"
                | "mp3"
                | "ogg"
                | "flac"
                | "m4a"
                | "aac"
                | "opus"
                | "sf2"
                | "mp4"
                | "mkv"
                | "webm"
                | "avi"
                | "mov"
                | "exe"
                | "dll"
                | "pdb"
                | "lib"
                | "ilk"
                | "exp"
                | "so"
                | "dylib"
                | "a"
                | "o"
                | "rlib"
                | "rmeta"
                | "pyc"
                | "pyo"
                | "class"
                | "wasm"
                | "npz"
                | "npy"
                | "zip"
                | "7z"
                | "gz"
                | "bz2"
                | "xz"
                | "zst"
                | "tar"
                | "rar"
                | "whl"
                | "jar"
                | "pdf"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "eot"
                | "sqlite"
                | "sqlite3"
                | "db"
        )
    )
}

/// Weighted water-filling fair-share allocator:
/// Operations whose natural output length fits within their weighted fair share keep 100% of their
/// output untouched and donate 100% of their unused budget to larger sibling operations.
pub fn compute_weighted_waterfill_caps(
    lengths: &[usize],
    weights: &[u32],
    total_budget: usize,
    min_cap: usize,
) -> Vec<usize> {
    let n = lengths.len();
    if n == 0 {
        return Vec::new();
    }
    let natural_sum: usize = lengths.iter().sum();
    if natural_sum <= total_budget {
        return lengths.to_vec();
    }

    let mut caps = vec![0usize; n];
    let mut settled = vec![false; n];
    let mut remaining_budget = total_budget;

    loop {
        let total_weight: u64 = (0..n)
            .filter(|&i| !settled[i])
            .map(|i| weights[i].max(1) as u64)
            .sum();
        if total_weight == 0 {
            break;
        }

        let mut newly_settled = false;
        let mut consumed_this_round = 0usize;

        for i in 0..n {
            if settled[i] {
                continue;
            }
            let share = ((remaining_budget as u64 * weights[i].max(1) as u64) / total_weight) as usize;
            if lengths[i] <= share {
                caps[i] = lengths[i];
                settled[i] = true;
                consumed_this_round += lengths[i];
                newly_settled = true;
            }
        }

        if !newly_settled {
            for i in 0..n {
                if !settled[i] {
                    let share = ((remaining_budget as u64 * weights[i].max(1) as u64)
                        / total_weight) as usize;
                    caps[i] = share.max(min_cap).min(lengths[i]);
                }
            }
            break;
        }

        remaining_budget = remaining_budget.saturating_sub(consumed_this_round);
    }

    caps
}

pub fn truncate_lines_clean(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars {
        return text.to_string();
    }
    let suffix = "\n... [truncated]";
    let target = max_chars.saturating_sub(suffix.len());
    let mut end = target.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    // Snap to a clean newline boundary whenever one exists after the halfway mark
    if let Some(nl) = text[..end].rfind('\n') {
        if nl >= end / 2 {
            end = nl;
        }
    }
    format!("{}{suffix}", &text[..end])
}

pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    truncate_lines_clean(text, max_chars)
}

fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{:.1} MB", bytes as f64 / MIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn multi_read_symbol_edit_grep_and_patch_pipeline() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let clean_root = crate::access::strip_verbatim_prefix(root);
        let cfg = clean_root.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::Selected,
            &[clean_root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, clean_root.clone());
        let cache = WorkspaceCache::new();

        execute_write(
            &cache,
            &access,
            &clean_root,
            "src/hello.rs",
            "pub struct Engine {\n    pub speed: u32,\n}\n\n/// Fast runner\npub fn run() -> u32 {\n    42\n}\n",
        )
        .unwrap();

        let (edit_out, add, rem) = execute_edit(
            &cache,
            &access,
            &clean_root,
            "src/hello.rs",
            &[EditReplacement {
                old_text: "    42   ".to_string(), // trailing-whitespace resilience check
                new_text: "    100".to_string(),
            }],
        )
        .unwrap();
        assert_eq!((add, rem), (1, 1));
        assert!(edit_out.contains("[Post-edit context]"));

        // Surgical symbol-scoped read
        let sym_read = execute_read(
            &cache,
            &access,
            &clean_root,
            &[ReadTarget {
                path: "src/hello.rs".to_string(),
                offset: None,
                limit: None,
                mode: Some(ReadMode::Auto),
                symbol: Some("run".to_string()),
                max_chars: None,
                known_sha256: None,
            }],
            None,
        )
        .unwrap();
        assert!(sym_read.text.contains("/// Fast runner"));
        assert!(sym_read.text.contains("100"));
        assert!(!sym_read.text.contains("pub struct Engine"));

        let (grep_text, matches, _) =
            execute_grep(&cache, &access, &clean_root, "100", None, Some("*.rs"), 0).unwrap();
        assert_eq!(matches, 1);
        assert!(grep_text.contains("[in pub fn run() -> u32]"));

        let (sym_jump, sym_cnt) =
            execute_symbols(&cache, &access, &clean_root, "Engine", None).unwrap();
        assert_eq!(sym_cnt, 1);
        assert!(sym_jump.contains("src/hello.rs:1:"));

        let patch = "*** Begin Patch\n*** Update File: src/hello.rs\n@@\n pub fn run() -> u32 {\n-    100\n+    999\n }\n*** End Patch";
        let (_, files, padd, prem) = execute_apply_patch(
            &cache,
            &access,
            &clean_root,
            &clean_root.join(".safety"),
            patch,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!((padd, prem), (1, 1));

        // Two-phase atomicity: if file #2 fails hunk matching, file #1 must remain untouched
        let failing_patch = "*** Begin Patch\n*** Update File: src/hello.rs\n@@\n pub fn run() -> u32 {\n-    999\n+    12345\n }\n*** Update File: src/hello.rs\n@@\n-NONEXISTENT_LINE_THAT_WILL_FAIL\n+BOOM\n*** End Patch";
        assert!(execute_apply_patch(
            &cache,
            &access,
            &clean_root,
            &clean_root.join(".safety"),
            failing_patch,
        )
        .is_err());
        let after_fail = fs::read_to_string(clean_root.join("src/hello.rs")).unwrap();
        assert!(
            after_fail.contains("999") && !after_fail.contains("12345"),
            "failed multi-step patch must not leave partial writes on disk"
        );
    }

    #[test]
    fn apply_patch_honors_anchor_and_rejects_ambiguous_hunk() {
        let original = "fn alpha() -> i32 {\n    let x = 1;\n    x\n}\n\nfn beta() -> i32 {\n    let x = 1;\n    x\n}\n";

        // Unanchored ambiguous hunk must fail instead of silently mutating alpha()
        let ambiguous = ["@@", "-    let x = 1;", "+    let x = 2;"];
        let err = apply_update_hunks(original, &ambiguous).unwrap_err();
        assert!(
            err.to_string().contains("ambiguous"),
            "expected ambiguity error, got: {err}"
        );

        // Anchored hunk must mutate only beta(), leaving alpha() untouched
        let anchored = ["@@ fn beta()", "-    let x = 1;", "+    let x = 2;"];
        let patched = apply_update_hunks(original, &anchored).unwrap();
        assert!(patched.contains("fn alpha() -> i32 {\n    let x = 1;\n"));
        assert!(patched.contains("fn beta() -> i32 {\n    let x = 2;\n"));
    }

    #[test]
    fn grep_and_symbols_skip_sensitive_secret_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("ws");
        let certs = root.join("certs");
        fs::create_dir_all(&certs).unwrap();
        fs::write(
            certs.join("server.key"),
            "pub fn SecretKeyLeak() { /* TOP_SECRET_TOKEN_9911 */ }\n",
        )
        .unwrap();
        fs::write(
            root.join("id_rsa"),
            "pub fn SshKeyLeak() { /* TOP_SECRET_TOKEN_9911 */ }\n",
        )
        .unwrap();
        fs::write(root.join("main.rs"), "pub fn NormalFn() {}\n").unwrap();

        let cfg = dir.path().join("access.toml");
        crate::access::save_directory_access_toml(&cfg, crate::access::AccessMode::All, &[])
            .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, dir.path().to_path_buf());
        let cache = WorkspaceCache::new();
        let clean_root = crate::access::canonicalize_clean(&root).unwrap();

        let (_, grep_matches, _) =
            execute_grep(&cache, &access, &clean_root, "TOP_SECRET_TOKEN_9911", None, None, 0)
                .unwrap();
        assert_eq!(grep_matches, 0, "grep must never leak *.key or id_rsa");

        let (_, sym_cnt) =
            execute_symbols(&cache, &access, &clean_root, "KeyLeak", None).unwrap();
        assert_eq!(sym_cnt, 0, "symbols must never leak *.key or id_rsa");
    }

    #[test]
    fn backup_rotation_caps_at_50_by_timestamp_prefix() {
        let dir = tempdir().unwrap();
        let safety = dir.path().join("backups");
        let target = dir.path().join("old.txt");
        fs::write(&target, "payload").unwrap();

        for _ in 0..53 {
            backup_before_delete(&target, &safety);
        }
        let count = fs::read_dir(&safety)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("bak"))
            .count();
        assert_eq!(count, 50);
    }

    #[test]
    fn apply_patch_case_only_move_missing_delete_single_file_symbols_and_crlf_edit() {
        let dir = tempdir().unwrap();
        let root = crate::access::canonicalize_clean(dir.path()).unwrap();
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("Foo.rs"), "pub fn AlphaCase() -> i32 {\r\n    1\r\n}\r\n").unwrap();

        let cfg = root.join("access.toml");
        crate::access::save_directory_access_toml(&cfg, crate::access::AccessMode::All, &[])
            .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, root.clone());
        let cache = WorkspaceCache::new();
        let safety = root.join(".safety");

        // 1. Case-only rename (`src/Foo.rs` -> `src/foo.rs`) must preserve file AND rename entry casing
        let move_patch = "*** Begin Patch\n*** Update File: src/Foo.rs\n*** Move to: src/foo.rs\n@@ pub fn AlphaCase\n-    1\n+    2\n*** End Patch";
        execute_apply_patch(&cache, &access, &root, &safety, move_patch).unwrap();
        let names: Vec<String> = fs::read_dir(&src_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["foo.rs".to_string()]);
        let body = fs::read_to_string(src_dir.join("foo.rs")).unwrap();
        assert!(body.contains("    2\r\n"), "expected CRLF preserved, got {body:?}");

        // 2. Deleting a non-existent file must error instead of reporting silent success
        let bad_del = "*** Begin Patch\n*** Delete File: src/does_not_exist.rs\n*** End Patch";
        assert!(execute_apply_patch(&cache, &access, &root, &safety, bad_del).is_err());

        // 3. `execute_symbols` and `execute_glob` must work when `scope_path` is a single file
        let (_, sym_cnt) =
            execute_symbols(&cache, &access, &root, "AlphaCase", Some("src/foo.rs")).unwrap();
        assert_eq!(sym_cnt, 1);
        let (_, glob_cnt) =
            execute_glob(&cache, &access, &root, "*.rs", Some("src/foo.rs")).unwrap();
        assert_eq!(glob_cnt, 1);

        // 4. `execute_edit` single-line `oldText` -> multi-line LF `newText` on CRLF file must keep pure CRLF
        execute_edit(
            &cache,
            &access,
            &root,
            "src/foo.rs",
            &[EditReplacement {
                old_text: "    2".to_string(),
                new_text: "    let v = 2;\n    v".to_string(),
            }],
        )
        .unwrap();
        let edited_bytes = fs::read(src_dir.join("foo.rs")).unwrap();
        for i in 0..edited_bytes.len() {
            if edited_bytes[i] == b'\n' {
                assert!(
                    i > 0 && edited_bytes[i - 1] == b'\r',
                    "bare LF injected into CRLF file"
                );
            }
        }
    }

    #[test]
    fn wave3_grep_prefilter_non_utf8_and_explicit_excluded_dir_scopes() {
        use crate::access::{AccessMode, save_directory_access_toml};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let cfg = root.join("access.toml");
        save_directory_access_toml(&cfg, AccessMode::All, &[]).unwrap();
        let access = DirectoryAccessPolicy::new(cfg, root.clone());
        let cache = WorkspaceCache::new();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/target.rs"),
            "pub fn target_word_alpha() -> usize {\n    let ch = '{';\n    let s = \"{\";\n    /* { */\n    42\n}\n",
        )
        .unwrap();

        // Warm file into RAM cache first so GrepPrefilter Bloom + SIMD memmem run on every query!
        let sym_read = execute_read(
            &cache,
            &access,
            &root,
            &[
                ReadTarget {
                    path: "src/target.rs".to_string(),
                    offset: None,
                    limit: None,
                    mode: Some(ReadMode::Content),
                    symbol: Some("target_word_alpha".to_string()),
                    known_sha256: None,
                    max_chars: None,
                },
                ReadTarget {
                    path: "src/missing_sibling.rs".to_string(),
                    offset: None,
                    limit: None,
                    mode: None,
                    symbol: None,
                    known_sha256: None,
                    max_chars: None,
                },
            ],
            None,
        )
        .unwrap();
        // Symbol span must NOT terminate prematurely on `'{'`, `"{"`, or `/* { */`!
        assert!(sym_read.text.contains("42"), "symbol span cut early: {}", sym_read.text);
        // Multi-file read must preserve valid sibling and inline the missing file error!
        assert!(sym_read.text.contains("missing_sibling.rs (ERROR)"));
        assert_eq!(sym_read.files.len(), 1);

        // Regex word-boundary `\<...\>`, hex `\x74`, unicode `\u{0074}`, property `\pL`, and nested `[t[ab]]`
        for pat in [
            r"\<target_word_alpha\>",
            r"\x74arget_word_alpha",
            r"\u{0074}arget_word_alpha",
            r"\pL+get_word_alpha",
            r"[t[xy]]arget_word_alpha",
            r"[a-z&&[^q]]arget_word_alpha",
        ] {
            let (_, cnt, _) = execute_grep(&cache, &access, &root, pat, None, None, 0).unwrap();
            assert_eq!(cnt, 1, "prefilter false negative on pattern `{pat}`");
        }

        // Non-UTF-8 (CP932 / Shift-JIS comment) source file must still match in `grep` and `symbols`
        fs::write(
            root.join("src/legacy_sjis.rs"),
            b"// \x83\x65\x83\x58\x83\x67 CP932 comment\npub fn sjis_endpoint() -> i32 { 7 }\n",
        )
        .unwrap();
        cache.invalidate_tree();
        let (g_sjis, g_cnt, _) =
            execute_grep(&cache, &access, &root, "sjis_endpoint", None, None, 0).unwrap();
        assert_eq!(g_cnt, 1, "non-UTF-8 file dropped by grep: {g_sjis}");
        let (s_sjis, s_cnt) =
            execute_symbols(&cache, &access, &root, "sjis_endpoint", None).unwrap();
        assert_eq!(s_cnt, 1, "non-UTF-8 file dropped by symbols: {s_sjis}");

        // Excluded `dist/` and `.gitignore`d `ignored_dir/` must be searchable when explicitly passed as `scope_path`
        fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();
        fs::create_dir_all(root.join("dist")).unwrap();
        fs::create_dir_all(root.join("ignored_dir")).unwrap();
        fs::write(root.join("dist/app.js"), "export function distBundleInit() {}\n").unwrap();
        fs::write(root.join("ignored_dir/gen.rs"), "pub fn generated_hook() {}\n").unwrap();
        cache.invalidate_tree();

        // Unscoped search excludes `dist` and `ignored_dir`
        let (_, unscoped_cnt, _) =
            execute_grep(&cache, &access, &root, "distBundleInit", None, None, 0).unwrap();
        assert_eq!(unscoped_cnt, 0);

        // Explicit scope finds matches in `dist` and `ignored_dir` across grep / glob / symbols
        let (_, dist_grep_cnt, _) =
            execute_grep(&cache, &access, &root, "distBundleInit", Some("dist"), None, 0).unwrap();
        assert_eq!(dist_grep_cnt, 1);
        let (_, dist_glob_cnt) =
            execute_glob(&cache, &access, &root, "*.js", Some("dist")).unwrap();
        assert_eq!(dist_glob_cnt, 1);
        let (_, ign_sym_cnt) =
            execute_symbols(&cache, &access, &root, "generated_hook", Some("ignored_dir")).unwrap();
        assert_eq!(ign_sym_cnt, 1);
    }

    #[test]
    fn wave3_patch_anchor_ranking_dedent_rebase_overlapping_edit_and_dominant_lf() {
        use crate::access::{AccessMode, save_directory_access_toml};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let safety = root.join(".safety");
        let cfg = root.join("access.toml");
        save_directory_access_toml(&cfg, AccessMode::All, &[]).unwrap();
        let access = DirectoryAccessPolicy::new(cfg, root.clone());
        let cache = WorkspaceCache::new();

        // 1. `@@ fn parse` must match `fn parse()` and NOT `fn parse_header()`
        fs::write(
            root.join("parser.rs"),
            "fn parse_header() {\n    let v = 1;\n}\n\nfn parse() {\n    let v = 1;\n}\n",
        )
        .unwrap();
        let patch = "*** Begin Patch\n*** Update File: parser.rs\n@@ fn parse\n-    let v = 1;\n+    let v = 99;\n*** End Patch";
        execute_apply_patch(&cache, &access, &root, &safety, patch).unwrap();
        let updated = fs::read_to_string(root.join("parser.rs")).unwrap();
        assert_eq!(
            updated,
            "fn parse_header() {\n    let v = 1;\n}\n\nfn parse() {\n    let v = 99;\n}\n"
        );

        // 2. Ambiguous hunk inside the SAME anchored function must fail instead of mutating first occurrence
        fs::write(
            root.join("dup.rs"),
            "fn dup_fn() {\n    let x = 1;\n    step();\n    let x = 1;\n}\n",
        )
        .unwrap();
        let ambig_patch = "*** Begin Patch\n*** Update File: dup.rs\n@@ fn dup_fn\n-    let x = 1;\n+    let x = 2;\n*** End Patch";
        assert!(execute_apply_patch(&cache, &access, &root, &safety, ambig_patch).is_err());

        // 3. Overlapping `oldText` (`"    }\n    }"` in 3 consecutive closing braces) must fail as ambiguous
        fs::write(root.join("braces.rs"), "fn f() {\n    {\n        {\n        }\n    }\n    }\n    }\n").unwrap();
        let ov_err = execute_edit(
            &cache,
            &access,
            &root,
            "braces.rs",
            &[EditReplacement {
                old_text: "    }\n    }".to_string(),
                new_text: "    }".to_string(),
            }],
        );
        assert!(ov_err.is_err(), "overlapping duplicate match should be rejected");

        // 4. Python dedented block indentation rebasing + dominant LF preservation with 1 stray CRLF line
        fs::write(
            root.join("app.py"),
            "def run():\r\n  if ready:\n      step_a()\n  finish()\n  done()\n",
        )
        .unwrap();
        execute_edit(
            &cache,
            &access,
            &root,
            "app.py",
            &[EditReplacement {
                old_text: "        step_a()\n    finish()".to_string(),
                new_text: "        step_b()\n    cleanup()".to_string(),
            }],
        )
        .unwrap();
        let py_after = fs::read_to_string(root.join("app.py")).unwrap();
        assert!(
            py_after.contains("      step_b()\n  cleanup()\n"),
            "dedented line failed proportional indent rebase: {py_after:?}"
        );
        assert!(
            !py_after.ends_with("\r\n"),
            "1 stray CRLF line must not flip dominant-LF file to CRLF: {py_after:?}"
        );
    }

    #[test]
    fn binary_pre_skip_json_thrash_shield_duplicate_edit_lines_and_scoped_tree_invalidation() {
        let dir = tempdir().unwrap();
        let root = crate::access::canonicalize_clean(dir.path()).unwrap();
        let cfg = root.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::All,
            &[],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, root.clone());
        let cache = WorkspaceCache::new();

        execute_write(
            &cache,
            &access,
            &root,
            "src/dup.h",
            "int a = 1;\r\nfloat gain = 0.5f;\r\nint b = 2;\r\nint c = 3;\r\nfloat gain = 0.5f;\r\n",
        )
        .unwrap();
        let dup_err = format!(
            "{:#}",
            execute_edit(
                &cache,
                &access,
                &root,
                "src/dup.h",
                &[EditReplacement {
                    old_text: "int ".to_string(),
                    new_text: "long ".to_string(),
                }],
            )
            .unwrap_err()
        );
        assert!(
            dup_err.contains("at lines 1, 3, 4"),
            "expected matched line numbers, got: {dup_err}"
        );

        // Pre-File::open skip for binary `.wav`
        let _ = execute_grep(&cache, &access, &root, "fake_token_xyz", None, None, 0).unwrap();
        fs::write(root.join("src/tone.wav"), b"RIFF____WAVEfmt fake_token_xyz").unwrap();
        cache.invalidate_tree_for(&root);
        let (_, misses_before) = cache.io_counters();
        let (_, wav_hits, _) =
            execute_grep(&cache, &access, &root, "fake_token_xyz", None, None, 0).unwrap();
        let (_, misses_after_wav) = cache.io_counters();
        assert_eq!(wav_hits, 0);
        assert_eq!(
            misses_after_wav, misses_before,
            "binary .wav must be skipped before File::open"
        );

        // Bulk `.json` and `docs/*.txt` must not pollute opportunistic RAM cache or outrank real code
        fs::create_dir_all(root.join("docs/evidence")).unwrap();
        fs::write(
            root.join("docs/evidence/build_dump.txt"),
            "Finished `test` profile\nwarning: lint[list-measured] row height\n",
        )
        .unwrap();
        fs::write(
            root.join("docs/evidence/blob.json"),
            "{\"rule\": \"list-measured\"}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lint.rs"),
            "pub fn check_rule() {\n    let id = \"list-measured\";\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/custom_lang.custom_ext"),
            "def custom_symbol_probe\nend\n",
        )
        .unwrap();
        cache.invalidate_tree_for(&root);

        // Sibling workspace file_index must survive `invalidate_tree_for(&root)`
        let sibling_dir = tempdir().unwrap();
        let sibling_root = crate::access::canonicalize_clean(sibling_dir.path()).unwrap();
        fs::write(sibling_root.join("main.rs"), "fn main() {}\n").unwrap();
        let _ = cache.file_index(&sibling_root);
        assert!(cache.has_fresh_file_index(&sibling_root));
        cache.invalidate_tree_for(&root);
        assert!(
            cache.has_fresh_file_index(&sibling_root),
            "scoped invalidate_tree_for must not wipe sibling workspace file_index"
        );

        let (ranked_text, total_lm, _) =
            execute_grep(&cache, &access, &root, "list-measured", None, None, 0).unwrap();
        assert_eq!(total_lm, 3);
        let rs_pos = ranked_text.find("src/lint.rs").unwrap();
        let txt_pos = ranked_text.find("docs/evidence/build_dump.txt").unwrap();
        assert!(
            rs_pos < txt_pos,
            "Tier-1 source hit must rank ahead of docs/evidence/*.txt log dump, got:\n{ranked_text}"
        );
        assert!(
            cache
                .peek_cached_text(&root.join("docs/evidence/blob.json"))
                .is_none(),
            "opportunistic grep must not insert .json data blobs into source RAM cache"
        );
        assert!(
            cache.peek_cached_text(&root.join("src/lint.rs")).is_some(),
            "opportunistic grep must still warm real .rs source files in RAM cache"
        );

        // Uncommon language extensions must remain discoverable by `symbols` (blacklist, not whitelist)
        let (_, custom_sym_cnt) =
            execute_symbols(&cache, &access, &root, "custom_symbol_probe", None).unwrap();
        assert_eq!(custom_sym_cnt, 1);
    }
}
