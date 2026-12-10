//! Change-impact analysis: map a changed line range in one file to the Rust
//! top-level declarations it touches, then find identifier-boundary references
//! to those symbols across the workspace.
//!
//! The scanner is a small Rust-aware state machine. It deliberately skips line
//! comments, nested block comments, normal/byte/C strings, raw strings
//! (`r#"..."#`, `br#"..."#`, ...), and character literals such as `'{'`.
//! Lifetimes (`'a`, `'static`) are tokenized as lifetimes rather than chars, so
//! they never swallow following code or produce identifier references.
//!
//! Production references are references in code outside a `#[cfg(test)]`
//! region and outside `tests/`. A file is classified as test code from the
//! first real `#[cfg(test)]` attribute to EOF, or entirely when its workspace
//! relative path is under `tests/`.

use crate::access::{DirectoryAccessPolicy, is_path_inside_root, normalize_path_key};
use crate::cache::WorkspaceCache;
use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// The item kinds tracked by the impact analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    Fn,
    Struct,
    Enum,
    Const,
    Trait,
}

impl SymbolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fn => "fn",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Const => "const",
            Self::Trait => "trait",
        }
    }
}

/// A Rust top-level declaration discovered in the changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolDefinition {
    pub name: String,
    pub kind: SymbolKind,
    pub is_pub: bool,
    /// 1-based first line of the declaration (including modifiers/visibility).
    pub start_line: usize,
    /// 1-based last line of the declaration (matching body/brace or `;`).
    pub end_line: usize,
}

/// Reference counts for one affected symbol, split by production/test context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolImpact {
    pub symbol: SymbolDefinition,
    /// Workspace-relative slash path -> reference count.
    pub production_files: BTreeMap<String, usize>,
    /// Workspace-relative slash path -> reference count.
    pub test_files: BTreeMap<String, usize>,
}

impl SymbolImpact {
    pub fn production_ref_count(&self) -> usize {
        self.production_files.values().sum()
    }

    pub fn test_ref_count(&self) -> usize {
        self.test_files.values().sum()
    }
}

/// A single identifier reference outside comments/strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSite {
    pub rel_path: String,
    pub line: usize,
    pub symbol: String,
    pub is_test: bool,
}

/// The full result of analyzing one changed line range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImpactReport {
    /// Workspace-relative slash path of the analyzed target file.
    pub target_file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub symbols: Vec<SymbolImpact>,
    /// Aggregate production references, path -> count.
    pub production_refs: BTreeMap<String, usize>,
    /// Aggregate test references, path -> count.
    pub test_refs: BTreeMap<String, usize>,
    /// Individual production reference sites (line-level evidence).
    pub production_sites: Vec<ReferenceSite>,
    /// Individual test reference sites (line-level evidence).
    pub test_sites: Vec<ReferenceSite>,
    /// Number of other `.rs` files read and scanned.
    pub scanned_files: usize,
}

impl ImpactReport {
    /// Compact, agent-oriented summary. Never includes reference excerpts, so it
    /// stays cheap to paste into a context window.
    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "impact {}:{}..={} | {} symbols | {} .rs files scanned\n",
            self.target_file,
            self.start_line,
            self.end_line,
            self.symbols.len(),
            self.scanned_files
        ));

        let mut parts = Vec::new();
        for (idx, impact) in self.symbols.iter().enumerate() {
            if idx == 12 {
                parts.push(format!("+{} more", self.symbols.len() - 12));
                break;
            }
            let s = &impact.symbol;
            parts.push(format!(
                "{}({}{},L{}-{},p{},t{})",
                s.name,
                if s.is_pub { "pub " } else { "" },
                s.kind.as_str(),
                s.start_line,
                s.end_line,
                impact.production_ref_count(),
                impact.test_ref_count()
            ));
        }
        out.push_str(&format!(
            "symbols: {}\n",
            if parts.is_empty() {
                "none".to_string()
            } else {
                parts.join(", ")
            }
        ));
        out.push_str(&format!(
            "production: {}\n",
            render_ref_counts(&self.production_refs)
        ));
        out.push_str(&format!("tests: {}", render_ref_counts(&self.test_refs)));
        out
    }
}

fn render_ref_counts(map: &BTreeMap<String, usize>) -> String {
    if map.is_empty() {
        return "0 refs / 0 files: none".to_string();
    }
    let total: usize = map.values().sum();
    let mut parts = Vec::new();
    for (idx, (path, count)) in map.iter().enumerate() {
        if idx == 8 {
            parts.push(format!("+{} more", map.len() - 8));
            break;
        }
        parts.push(format!("{path}={count}"));
    }
    format!("{total} refs / {} files: {}", map.len(), parts.join(", "))
}

/// Analyze `target_file` in `start_line..=end_line` and report the affected
/// top-level symbols plus references from production and test code elsewhere in
/// the workspace.
pub fn analyze_change_impact(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    workspace_root: &Path,
    target_file: &str,
    start_line: usize,
    end_line: usize,
) -> Result<ImpactReport> {
    if start_line == 0 {
        bail!("start_line must be 1-based (received 0)");
    }
    let (lo, hi) = if start_line <= end_line {
        (start_line, end_line)
    } else {
        (end_line, start_line)
    };

    let root = access.authorize_path(&workspace_root.to_string_lossy(), None)?;
    let target_abs = access.authorize_path(target_file, Some(&root))?;
    if !is_path_inside_root(&target_abs, &root) {
        bail!(
            "target file '{}' is outside workspace root '{}'",
            target_abs.display(),
            root.display()
        );
    }

    let target_cached = cache.read_text(&target_abs)?;
    let definitions = find_top_level_definitions(&target_cached.content, lo, hi);

    let index = cache.file_index(&root);
    let target_key = normalize_path_key(&target_abs);
    let target_rel = index
        .iter()
        .find(|entry| entry.norm_key == target_key)
        .map(|entry| entry.rel_slash.clone())
        .or_else(|| {
            target_abs
                .strip_prefix(&root)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_else(|| target_file.replace('\\', "/"));

    let mut symbol_impacts: Vec<SymbolImpact> = definitions
        .into_iter()
        .map(|symbol| SymbolImpact {
            symbol,
            production_files: BTreeMap::new(),
            test_files: BTreeMap::new(),
        })
        .collect();

    let names: HashMap<String, usize> = symbol_impacts
        .iter()
        .enumerate()
        .map(|(idx, impact)| (impact.symbol.name.clone(), idx))
        .collect();

    let mut production_refs: BTreeMap<String, usize> = BTreeMap::new();
    let mut test_refs: BTreeMap<String, usize> = BTreeMap::new();
    let mut production_sites: Vec<ReferenceSite> = Vec::new();
    let mut test_sites: Vec<ReferenceSite> = Vec::new();
    let mut scanned_files = 0usize;

    if !names.is_empty() {
        for entry in index.iter() {
            if !entry.rel_slash.ends_with(".rs") {
                continue;
            }
            if entry.norm_key == target_key {
                continue;
            }
            if !is_path_inside_root(&entry.abs_path, &root) {
                continue;
            }
            let Ok(cached) = cache.read_text(&entry.abs_path) else {
                continue;
            };
            scanned_files += 1;
            let src = cached.content.as_str();
            if !names.keys().any(|name| src.contains(name.as_str())) {
                continue;
            }
            let file_is_tests_dir = is_tests_dir_path(&entry.rel_slash);
            collect_file_references(
                src,
                &entry.rel_slash,
                file_is_tests_dir,
                &names,
                &mut symbol_impacts,
                &mut production_refs,
                &mut test_refs,
                &mut production_sites,
                &mut test_sites,
            );
        }
    }

    Ok(ImpactReport {
        target_file: target_rel,
        start_line: lo,
        end_line: hi,
        symbols: symbol_impacts,
        production_refs,
        test_refs,
        production_sites,
        test_sites,
        scanned_files,
    })
}

fn is_tests_dir_path(rel_slash: &str) -> bool {
    rel_slash.starts_with("tests/") || rel_slash.contains("/tests/")
}

#[allow(clippy::too_many_arguments)]
fn collect_file_references(
    src: &str,
    rel_path: &str,
    file_is_tests_dir: bool,
    names: &HashMap<String, usize>,
    symbol_impacts: &mut [SymbolImpact],
    production_refs: &mut BTreeMap<String, usize>,
    test_refs: &mut BTreeMap<String, usize>,
    production_sites: &mut Vec<ReferenceSite>,
    test_sites: &mut Vec<ReferenceSite>,
) {
    let tokens = tokenize(src);
    let cfg_test_offset = cfg_test_offset(&tokens, src);

    for token in &tokens {
        if token.kind != TokKind::Ident {
            continue;
        }
        let word = &src[token.start..token.end];
        let Some(&symbol_idx) = names.get(word) else {
            continue;
        };
        let is_test =
            file_is_tests_dir || cfg_test_offset.is_some_and(|offset| token.start >= offset);
        let impact = &mut symbol_impacts[symbol_idx];
        if is_test {
            *impact.test_files.entry(rel_path.to_string()).or_insert(0) += 1;
            *test_refs.entry(rel_path.to_string()).or_insert(0) += 1;
            test_sites.push(ReferenceSite {
                rel_path: rel_path.to_string(),
                line: token.line,
                symbol: word.to_string(),
                is_test: true,
            });
        } else {
            *impact
                .production_files
                .entry(rel_path.to_string())
                .or_insert(0) += 1;
            *production_refs.entry(rel_path.to_string()).or_insert(0) += 1;
            production_sites.push(ReferenceSite {
                rel_path: rel_path.to_string(),
                line: token.line,
                symbol: word.to_string(),
                is_test: false,
            });
        }
    }
}

/// Finds the first genuine `#[cfg(test)]` sequence in code tokens and returns
/// its byte offset. Occurrences inside comments/strings never reach this list.
fn cfg_test_offset(tokens: &[Token], src: &str) -> Option<usize> {
    if tokens.len() < 7 {
        return None;
    }
    for window in tokens.windows(7) {
        let is_exact = is_punct(&window[0], b'#')
            && is_punct(&window[1], b'[')
            && is_ident_text(&window[2], src, "cfg")
            && is_punct(&window[3], b'(')
            && is_ident_text(&window[4], src, "test")
            && is_punct(&window[5], b')')
            && is_punct(&window[6], b']');
        if is_exact {
            return Some(window[0].start);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Rust-aware tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Ident,
    Lifetime,
    Punct,
    Number,
    Str,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: TokKind,
    start: usize,
    end: usize,
    line: usize,
    /// First raw byte of the lexeme (used to compare punctuation).
    first_byte: u8,
}

impl Token {
    fn text<'a>(&self, src: &'a str) -> &'a str {
        &src[self.start..self.end]
    }
}

fn is_punct(token: &Token, byte: u8) -> bool {
    token_byte(token) == Some(byte)
}

fn is_ident_text(token: &Token, src: &str, expected: &str) -> bool {
    token.kind == TokKind::Ident && token.text(src) == expected
}

/// Tokenizes Rust source while discarding comments and string/char contents.
fn tokenize(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < len {
        let b = bytes[pos];
        if b == b'\n' {
            line += 1;
            pos += 1;
            continue;
        }
        if b == b'\r' || b == b' ' || b == b'\t' {
            pos += 1;
            continue;
        }

        // Line comments (`//`, `///`, `//!`).
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'/' {
            let mut i = pos + 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            pos = i;
            continue;
        }

        // Nested block comments.
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            let mut i = pos + 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            pos = i;
            continue;
        }

        // Raw strings, optionally prefixed with `b` or `c`.
        if let Some(end) = raw_string_end(bytes, pos) {
            let start_line = line;
            line += src[pos..end].matches('\n').count();
            tokens.push(Token {
                kind: TokKind::Str,
                start: pos,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Normal string.
        if b == b'"' {
            let end = skip_normal_string(bytes, pos);
            let start_line = line;
            line += src[pos..end].matches('\n').count();
            tokens.push(Token {
                kind: TokKind::Str,
                start: pos,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Byte/C string prefixes.
        if (b == b'b' || b == b'c') && pos + 1 < len && bytes[pos + 1] == b'"' {
            let end = skip_normal_string(bytes, pos + 1);
            let start_line = line;
            line += src[pos..end].matches('\n').count();
            tokens.push(Token {
                kind: TokKind::Str,
                start: pos,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Character literal vs. lifetime.
        if b == b'\'' {
            let start_line = line;
            let (kind, end) = char_or_lifetime(src, bytes, pos);
            line += src[pos..end].matches('\n').count();
            tokens.push(Token {
                kind,
                start: pos,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Identifiers (including raw identifiers `r#name`).
        let ch = src[pos..].chars().next().expect("pos is a char boundary");
        if is_ident_start(ch) {
            let start_line = line;
            let (name_start, end) = scan_ident(src, bytes, pos);
            tokens.push(Token {
                kind: TokKind::Ident,
                start: name_start,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Numeric literal: consume it so digits are not mistaken for idents.
        if b.is_ascii_digit() {
            let start_line = line;
            let end = scan_number(bytes, pos);
            tokens.push(Token {
                kind: TokKind::Number,
                start: pos,
                end,
                line: start_line,
                first_byte: bytes[pos],
            });
            pos = end;
            continue;
        }

        // Punctuation (one Unicode scalar).
        let start_line = line;
        let end = pos + ch.len_utf8();
        tokens.push(Token {
            kind: TokKind::Punct,
            start: pos,
            end,
            line: start_line,
            first_byte: bytes[pos],
        });
        pos = end;
    }

    tokens
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn is_ident_continue(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn scan_ident(src: &str, bytes: &[u8], start: usize) -> (usize, usize) {
    let mut name_start = start;
    // Raw identifier: `r#name`. Raw strings are consumed before this point.
    if bytes[start] == b'r' && start + 2 < bytes.len() && bytes[start + 1] == b'#' {
        if let Some(c) = src[start + 2..].chars().next() {
            if is_ident_start(c) {
                name_start = start + 2;
            }
        }
    }

    let mut i = name_start;
    while i < bytes.len() {
        let c = src[i..].chars().next().expect("char boundary");
        if is_ident_continue(c) {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    (name_start, i)
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            i += 1;
        } else if b == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
            i += 2;
        } else {
            break;
        }
    }
    i
}

fn skip_normal_string(bytes: &[u8], quote_pos: usize) -> usize {
    let len = bytes.len();
    let mut i = quote_pos + 1;
    while i < len {
        match bytes[i] {
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    len
}

/// Recognizes `r"..."`, `r#"..."#`, `br#"..."#`, `cr##"..."##`, etc.
fn raw_string_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = pos;
    if i < len && (bytes[i] == b'b' || bytes[i] == b'c') {
        i += 1;
    }
    if i >= len || bytes[i] != b'r' {
        return None;
    }
    i += 1;
    let hash_start = i;
    while i < len && bytes[i] == b'#' {
        i += 1;
    }
    let hashes = i - hash_start;
    if i >= len || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < len {
        if bytes[i] == b'"' {
            let mut j = i + 1;
            let mut seen = 0usize;
            while seen < hashes && j < len && bytes[j] == b'#' {
                seen += 1;
                j += 1;
            }
            if seen == hashes {
                return Some(j);
            }
        }
        i += 1;
    }
    Some(len)
}

/// Distinguishes `'{'`, `'\n'`, `'\u{1F600}'` from lifetimes like `'a`/`'static`.
fn char_or_lifetime(src: &str, bytes: &[u8], pos: usize) -> (TokKind, usize) {
    let len = bytes.len();
    if pos + 1 >= len {
        return (TokKind::Lifetime, pos + 1);
    }
    let rest = &src[pos + 1..];
    let Some(first) = rest.chars().next() else {
        return (TokKind::Lifetime, pos + 1);
    };

    if first == '\\' {
        let mut i = pos + 2;
        if i < len {
            match bytes[i] {
                b'u' if i + 1 < len && bytes[i + 1] == b'{' => {
                    i += 2;
                    while i < len && bytes[i] != b'}' {
                        i += 1;
                    }
                    if i < len {
                        i += 1;
                    }
                }
                b'x' => {
                    i = (i + 3).min(len);
                }
                _ => {
                    i += 1;
                }
            }
        }
        if i < len && bytes[i] == b'\'' {
            i += 1;
        }
        return (TokKind::Str, i.max(pos + 2));
    }

    let first_end = pos + 1 + first.len_utf8();
    if first_end < len && bytes[first_end] == b'\'' {
        return (TokKind::Str, first_end + 1);
    }

    // Lifetime token: `'a`, `'static`, `'_`, ... (never an identifier token).
    let mut i = pos + 1;
    while i < len {
        let c = src[i..].chars().next().expect("char boundary");
        if is_ident_continue(c) {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    (TokKind::Lifetime, i)
}

// ---------------------------------------------------------------------------
// Top-level declaration discovery
// ---------------------------------------------------------------------------

fn find_top_level_definitions(
    src: &str,
    start_line: usize,
    end_line: usize,
) -> Vec<SymbolDefinition> {
    let tokens = tokenize(src);
    let mut definitions = Vec::new();
    let mut container_stack: Vec<bool> = Vec::new();
    let mut pending_container = false;

    for (idx, token) in tokens.iter().enumerate() {
        if token.kind == TokKind::Punct {
            match src.as_bytes()[token.start] {
                b'{' => {
                    let is_item_container =
                        pending_container && container_stack.iter().all(|&c| c);
                    container_stack.push(is_item_container);
                    pending_container = false;
                }
                b'}' => {
                    container_stack.pop();
                    pending_container = false;
                }
                b';' => {
                    pending_container = false;
                }
                _ => {}
            }
            continue;
        }
        if !container_stack.iter().all(|&c| c) || token.kind != TokKind::Ident {
            continue;
        }

        let word = token.text(src);
        if matches!(word, "impl" | "mod") {
            pending_container = true;
            continue;
        }
        if word == "extern" && !is_fn_after_extern(&tokens, idx, src) {
            pending_container = true;
            continue;
        }
        if !matches!(word, "fn" | "struct" | "enum" | "const" | "trait") {
            continue;
        }
        if word == "trait" {
            pending_container = true;
        }
        if word == "const" && is_const_modifier(&tokens, idx, src) {
            continue;
        }
        if !is_item_start(&tokens, idx, src) {
            continue;
        }
        let Some(definition) = parse_definition(&tokens, idx, src, word) else {
            continue;
        };
        if definition.end_line >= start_line && definition.start_line <= end_line {
            definitions.push(definition);
        }
    }

    definitions.sort_by_key(|definition| (definition.start_line, definition.end_line));
    definitions.dedup_by(|a, b| a.name == b.name && a.start_line == b.start_line);
    definitions
}

fn is_fn_after_extern(tokens: &[Token], idx: usize, src: &str) -> bool {
    let mut j = idx + 1;
    if tokens.get(j).is_some_and(|t| t.kind == TokKind::Str) {
        j += 1;
    }
    tokens
        .get(j)
        .is_some_and(|t| t.kind == TokKind::Ident && t.text(src) == "fn")
}

fn is_const_modifier(tokens: &[Token], idx: usize, src: &str) -> bool {
    let mut j = idx + 1;
    while let Some(token) = tokens.get(j) {
        match token.kind {
            TokKind::Ident => {
                let word = token.text(src);
                if matches!(word, "async" | "unsafe" | "extern") {
                    j += 1;
                    continue;
                }
                return word == "fn";
            }
            TokKind::Str => {
                j += 1;
            }
            _ => return false,
        }
    }
    false
}

fn is_item_start(tokens: &[Token], idx: usize, src: &str) -> bool {
    let Some(previous) = idx.checked_sub(1).and_then(|j| tokens.get(j)) else {
        return true;
    };
    match previous.kind {
        TokKind::Ident => matches!(
            previous.text(src),
            "pub" | "async" | "unsafe" | "const" | "extern" | "default"
        ),
        TokKind::Str => true,
        TokKind::Punct => matches!(src.as_bytes()[previous.start], b';' | b'}' | b']' | b')'),
        _ => false,
    }
}

fn parse_definition(
    tokens: &[Token],
    idx: usize,
    src: &str,
    word: &str,
) -> Option<SymbolDefinition> {
    let name_token = tokens.get(idx + 1)?;
    if name_token.kind != TokKind::Ident {
        return None;
    }
    let name = name_token.text(src).to_string();
    if name.is_empty() || name == "_" {
        return None;
    }
    let kind = match word {
        "fn" => SymbolKind::Fn,
        "struct" => SymbolKind::Struct,
        "enum" => SymbolKind::Enum,
        "const" => SymbolKind::Const,
        "trait" => SymbolKind::Trait,
        _ => return None,
    };
    let end_line = item_end_line(tokens, idx, src, word);
    let (is_pub, start_line) = visibility_info(tokens, idx, src);
    Some(SymbolDefinition {
        name,
        kind,
        is_pub,
        start_line,
        end_line,
    })
}

fn visibility_info(tokens: &[Token], idx: usize, src: &str) -> (bool, usize) {
    let mut is_pub = false;
    let mut start_line = tokens[idx].line;
    let mut j = idx;
    while j > 0 {
        let token = tokens[j - 1];
        match token.kind {
            TokKind::Ident => {
                let word = token.text(src);
                if matches!(
                    word,
                    "pub"
                        | "async"
                        | "unsafe"
                        | "const"
                        | "extern"
                        | "default"
                        | "crate"
                        | "self"
                        | "super"
                        | "in"
                ) {
                    if word == "pub" {
                        is_pub = true;
                    }
                    start_line = token.line;
                    j -= 1;
                    continue;
                }
                break;
            }
            TokKind::Str => {
                start_line = token.line;
                j -= 1;
            }
            TokKind::Punct => {
                if matches!(src.as_bytes()[token.start], b'(' | b')' | b':') {
                    start_line = token.line;
                    j -= 1;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    (is_pub, start_line)
}

fn item_end_line(tokens: &[Token], idx: usize, _src: &str, word: &str) -> usize {
    match word {
        "const" => scan_semicolon_end(tokens, idx + 1),
        "fn" => scan_fn_end(tokens, idx + 1),
        _ => scan_braced_end(tokens, idx + 1),
    }
}

fn fallback_line(tokens: &[Token]) -> usize {
    tokens.last().map(|token| token.line).unwrap_or(1)
}

fn scan_semicolon_end(tokens: &[Token], from: usize) -> usize {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    for token in &tokens[from.min(tokens.len())..] {
        if token.kind != TokKind::Punct {
            continue;
        }
        match token_byte(token) {
            Some(b'(') => paren += 1,
            Some(b')') => paren -= 1,
            Some(b'[') => bracket += 1,
            Some(b']') => bracket -= 1,
            Some(b'{') => brace += 1,
            Some(b'}') => {
                brace -= 1;
                if brace < 0 {
                    return token.line;
                }
            }
            Some(b';') if paren <= 0 && bracket <= 0 && brace <= 0 => return token.line,
            _ => {}
        }
    }
    fallback_line(tokens)
}

fn scan_braced_end(tokens: &[Token], from: usize) -> usize {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut j = from.min(tokens.len());
    while j < tokens.len() {
        if tokens[j].kind == TokKind::Punct {
            match token_byte(&tokens[j]) {
                Some(b'(') => paren += 1,
                Some(b')') => paren -= 1,
                Some(b'[') => bracket += 1,
                Some(b']') => bracket -= 1,
                Some(b'{') if paren <= 0 && bracket <= 0 => {
                    return tokens[matching_brace(tokens, j)].line;
                }
                Some(b';') if paren <= 0 && bracket <= 0 => return tokens[j].line,
                _ => {}
            }
        }
        j += 1;
    }
    fallback_line(tokens)
}

fn scan_fn_end(tokens: &[Token], from: usize) -> usize {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut j = from.min(tokens.len());
    while j < tokens.len() {
        if tokens[j].kind == TokKind::Punct {
            match token_byte(&tokens[j]) {
                Some(b'(') => paren += 1,
                Some(b')') => paren -= 1,
                Some(b'[') => bracket += 1,
                Some(b']') => bracket -= 1,
                Some(b'{') if paren <= 0 && bracket <= 0 => {
                    // Skip braces used inside const-generic expressions, e.g.
                    // `fn f<const N: usize>() -> [u8; { N }] { ... }`.
                    let previous_is_expr_brace = j > 0
                        && matches!(
                            token_byte(&tokens[j - 1]),
                            Some(b'<') | Some(b',') | Some(b'=')
                        );
                    let end = matching_brace(tokens, j);
                    if previous_is_expr_brace {
                        j = end + 1;
                        continue;
                    }
                    return tokens[end].line;
                }
                Some(b';') if paren <= 0 && bracket <= 0 => return tokens[j].line,
                _ => {}
            }
        }
        j += 1;
    }
    fallback_line(tokens)
}

fn matching_brace(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0i32;
    for (j, token) in tokens.iter().enumerate().skip(open) {
        if token.kind != TokKind::Punct {
            continue;
        }
        match token_byte(token) {
            Some(b'{') => depth += 1,
            Some(b'}') => {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    tokens.len().saturating_sub(1).max(open)
}

fn token_byte(token: &Token) -> Option<u8> {
    if token.kind == TokKind::Punct && token.end == token.start + 1 {
        Some(token.first_byte)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{AccessMode, save_directory_access_toml};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        cache: WorkspaceCache,
        access: DirectoryAccessPolicy,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let cfg = root.join("acxio_access.toml");
            save_directory_access_toml(
                &cfg,
                AccessMode::Selected,
                &[root.to_string_lossy().into_owned()],
            )
            .unwrap();
            let access = DirectoryAccessPolicy::new(cfg, root.clone());
            let cache = WorkspaceCache::new();
            Self {
                _dir: dir,
                root,
                cache,
                access,
            }
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, text).unwrap();
        }

        fn analyze(&self, target: &str, start: usize, end: usize) -> ImpactReport {
            analyze_change_impact(&self.cache, &self.access, &self.root, target, start, end)
                .unwrap()
        }
    }

    fn symbol_names(report: &ImpactReport) -> Vec<&str> {
        report
            .symbols
            .iter()
            .map(|impact| impact.symbol.name.as_str())
            .collect()
    }

    #[test]
    fn ignores_comments_strings_raw_strings_char_literals_and_lifetimes() {
        let fixture = Fixture::new();
        fixture.write(
            "src/sample.rs",
            concat!(
                "const REAL_TARGET: u32 = 1;\n",
                "// const LINE_COMMENT_FAKE: u32 = 9;\n",
                "/* const BLOCK_COMMENT_FAKE: u32 = 9; fn BLOCK_FAKE() {} */\n",
                "const RAW_TEXT: &str = r#\"const RAW_FAKE: u32 = 9; \"quoted\" { } 'a'\"#;\n",
                "const BRACE_CHAR: char = '{';\n",
                "fn keep_lifetime<'a>(value: &'a str) -> &'a str {\n",
                "    value\n",
                "}\n",
            ),
        );
        fixture.write(
            "src/other.rs",
            concat!(
                "// REAL_TARGET is only mentioned here\n",
                "const NORMAL: &str = \"REAL_TARGET in a normal string\";\n",
                "const RAW: &str = r#\"REAL_TARGET in a raw string\"#;\n",
                "fn actual_use() -> u32 {\n",
                "    REAL_TARGET\n",
                "}\n",
            ),
        );

        let report = fixture.analyze("src/sample.rs", 1, 8);
        assert_eq!(
            symbol_names(&report),
            vec!["REAL_TARGET", "RAW_TEXT", "BRACE_CHAR", "keep_lifetime"]
        );
        assert!(!symbol_names(&report).contains(&"LINE_COMMENT_FAKE"));
        assert!(!symbol_names(&report).contains(&"BLOCK_COMMENT_FAKE"));
        assert!(!symbol_names(&report).contains(&"RAW_FAKE"));
        assert_eq!(
            report.symbols[3].symbol.end_line, 8,
            "lifetimes must not break function body matching"
        );
        assert_eq!(report.production_refs.get("src/other.rs"), Some(&1));
        assert_eq!(report.production_sites.len(), 1);
        assert_eq!(report.production_sites[0].line, 5);
        assert!(report.test_refs.is_empty());
    }

    #[test]
    fn separates_production_and_cfg_test_references() {
        let fixture = Fixture::new();
        fixture.write("src/api.rs", "pub fn shared_api() -> u32 {\n    1\n}\n");
        fixture.write(
            "src/consumer.rs",
            concat!(
                "pub fn call_api() -> u32 {\n",
                "    crate::api::shared_api()\n",
                "}\n",
                "\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    use super::*;\n",
                "\n",
                "    #[test]\n",
                "    fn exercises_api() {\n",
                "        assert_eq!(crate::api::shared_api(), 1);\n",
                "    }\n",
                "}\n",
            ),
        );
        fixture.write(
            "tests/integration.rs",
            concat!(
                "#[test]\n",
                "fn integration_uses_api() {\n",
                "    assert_eq!(acxio::api::shared_api(), 1);\n",
                "}\n",
            ),
        );

        let report = fixture.analyze("src/api.rs", 1, 3);
        assert_eq!(symbol_names(&report), vec!["shared_api"]);
        assert_eq!(report.production_refs.get("src/consumer.rs"), Some(&1));
        assert_eq!(report.test_refs.get("src/consumer.rs"), Some(&1));
        assert_eq!(report.test_refs.get("tests/integration.rs"), Some(&1));
        assert_eq!(report.production_sites.len(), 1);
        assert_eq!(report.test_sites.len(), 2);
        assert_eq!(
            report.symbols[0].production_ref_count(),
            1,
            "production and test counts must be held per symbol"
        );
        assert_eq!(report.symbols[0].test_ref_count(), 2);
    }

    #[test]
    fn self_analysis_of_cache_rs_lines_1_to_65() {
        let root = std::fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap();
        let cfg_dir = tempdir().unwrap();
        let cfg = cfg_dir.path().join("config.toml");
        save_directory_access_toml(
            &cfg,
            AccessMode::Selected,
            &[root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, cfg_dir.path().to_path_buf());
        let cache = WorkspaceCache::new();

        let report = analyze_change_impact(&cache, &access, &root, "src/cache.rs", 1, 65).unwrap();

        assert_eq!(
            symbol_names(&report),
            vec![
                "MAX_CACHE_BYTES",
                "MAX_SINGLE_FILE_BYTES",
                "MAX_READ_TEXT_BYTES",
                "MAX_OPPORTUNISTIC_SOURCE_BYTES",
                "FILE_INDEX_TTL",
                "MAX_INDEXED_FILES",
                "MAX_WATCHED_ROOTS",
                "CachedTextFile",
                "compute_line_starts",
                "compute_trigram_bloom",
            ]
        );
        assert_eq!(report.symbols[0].symbol.kind, SymbolKind::Const);
        assert!(report.symbols[0].symbol.is_pub);
        assert_eq!(report.symbols[1].symbol.kind, SymbolKind::Const);
        assert!(!report.symbols[1].symbol.is_pub);
        let cached_struct = report
            .symbols
            .iter()
            .find(|s| s.symbol.name == "CachedTextFile")
            .expect("CachedTextFile symbol");
        assert_eq!(cached_struct.symbol.kind, SymbolKind::Struct);
        assert!(cached_struct.symbol.end_line > cached_struct.symbol.start_line);
        let trigram_fn = report
            .symbols
            .iter()
            .find(|s| s.symbol.name == "compute_trigram_bloom")
            .expect("compute_trigram_bloom symbol");
        assert_eq!(trigram_fn.symbol.kind, SymbolKind::Fn);
        assert!(trigram_fn.symbol.end_line > trigram_fn.symbol.start_line);

        assert_eq!(report.production_refs.get("src/fs_tools.rs"), Some(&8));
        assert_eq!(report.production_refs.get("src/server.rs"), Some(&2));
        assert_eq!(
            report.production_refs.values().sum::<usize>(),
            10,
            "src/cache.rs itself must not be counted as a reference file"
        );
        assert!(report.test_refs.is_empty());
        assert!(report.scanned_files >= 12);

        let compact = report.render_compact();
        assert!(compact.contains("src/cache.rs:1..=65"));
        assert!(compact.contains("MAX_CACHE_BYTES"));
        assert!(compact.contains("src/fs_tools.rs=8"));
        assert!(compact.contains("10 refs / 2 files"));
    }

    #[test]
    fn impact_tracks_methods_inside_impl_and_trait_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let cfg = root.join("access.toml");
        save_directory_access_toml(&cfg, AccessMode::All, &[]).unwrap();
        let access = DirectoryAccessPolicy::new(cfg, root.clone());
        let cache = WorkspaceCache::new();

        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/engine.rs"),
            "pub struct Engine;\n\nimpl Engine {\n    pub fn compute_score(&self, x: i32) -> i32 {\n        x + 1\n    }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/caller.rs"),
            "use crate::engine::Engine;\npub fn run(e: &Engine) -> i32 {\n    e.compute_score(41)\n}\n",
        )
        .unwrap();

        let report = analyze_change_impact(&cache, &access, &root, "src/engine.rs", 4, 6).unwrap();
        assert_eq!(symbol_names(&report), vec!["compute_score"]);
        assert_eq!(report.production_refs.get("src/caller.rs"), Some(&1));
    }
}
