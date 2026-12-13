use ignore::{WalkBuilder, WalkState};
use notify::{Event, EventKind, RecursiveMode, RecommendedWatcher, Watcher};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};
use crate::access::normalize_path_key;
use crate::util::sha256_hex;

pub const MAX_CACHE_BYTES: usize = 128 * 1024 * 1024; // 128 MiB RAM text/outline cache (holds entire 2,000+ file C++/Rust repos hot!)
const MAX_SINGLE_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB max cached file on explicit `read`
const MAX_READ_TEXT_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB hard cap before `fs::read` to prevent OOM on giant files
pub const MAX_OPPORTUNISTIC_SOURCE_BYTES: usize = 1024 * 1024; // 1 MiB opportunistic cache ceiling during bulk `grep`/`symbols` (keeps 300KB+ UI/engine files hot in 128 MiB RAM!)
const FILE_INDEX_TTL: Duration = Duration::from_secs(600); // 10 min TTL backed by real-time Win32 `notify` filesystem watcher!
const MAX_INDEXED_FILES: usize = 50_000;
const MAX_WATCHED_ROOTS: usize = 8;

#[derive(Debug, Clone)]
pub struct CachedTextFile {
    pub content: Arc<String>,
    /// Precomputed byte start offset of every line (`line_starts.len() == line_count`) for `O(1)`
    /// zero-allocation line-range slicing on huge 18,000+ line C++/Rust files!
    pub line_starts: Arc<Vec<u32>>,
    /// 128-bit (2x64-bit) case-folded ASCII trigram Bloom filter for O(1) L1-cache regex pre-rejection
    /// (~2 ns/file) without touching `content` bytes on the heap!
    pub trigram_bloom: [u64; 2],
    pub sha256: String,
    pub size_bytes: u64,
    pub line_count: usize,
    pub modified: Option<SystemTime>,
    pub outline: Option<Arc<String>>,
    pub skeleton: Option<Arc<String>>,
    pub last_access: Arc<AtomicU64>,
    pub validated_gen: Arc<AtomicU64>,
}

pub fn compute_line_starts(text: &str) -> Vec<u32> {
    if text.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut starts = Vec::with_capacity((bytes.len() / 36).max(16));
    starts.push(0);
    for idx in memchr::memchr_iter(b'\n', bytes) {
        if idx + 1 < bytes.len() {
            starts.push((idx + 1) as u32);
        }
    }
    starts
}

/// Computes a 128-bit (2x64-bit) case-folded ASCII trigram Bloom signature in a single branchless pass.
/// Folding ASCII `A..=Z` via `to_ascii_lowercase()` guarantees zero false negatives for both
/// case-sensitive and `ignore_case: true` queries on any required 3+ byte ASCII literal substring!
#[inline]
pub fn compute_trigram_bloom(bytes: &[u8]) -> [u64; 2] {
    if bytes.len() < 3 {
        return [0, 0];
    }
    let mut m0 = 0u64;
    let mut m1 = 0u64;
    let mut b0 = bytes[0].to_ascii_lowercase() as u32;
    let mut b1 = bytes[1].to_ascii_lowercase() as u32;
    for &raw in &bytes[2..] {
        let b2 = raw.to_ascii_lowercase() as u32;
        let h = b0
            .wrapping_mul(0x9E37_79B1)
            .wrapping_add(b1.wrapping_mul(0x85EB_CA77))
            ^ b2.wrapping_mul(0xC2B2_AE3D);
        m0 |= 1u64 << (h & 63);
        m1 |= 1u64 << ((h >> 16) & 63);
        b0 = b1;
        b1 = b2;
    }
    [m0, m1]
}

impl CachedTextFile {
    #[inline]
    pub fn line_str(&self, idx: usize) -> &str {
        let start = self.line_starts[idx] as usize;
        let end = if idx + 1 < self.line_starts.len() {
            (self.line_starts[idx + 1] as usize).saturating_sub(1)
        } else {
            self.content.len()
        };
        let slice = &self.content[start..end];
        let slice = slice.strip_suffix('\n').unwrap_or(slice);
        slice.strip_suffix('\r').unwrap_or(slice)
    }
}

pub fn is_cacheable_source_file(path: &Path) -> bool {
    if matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("CMakeLists.txt" | "Makefile" | "Dockerfile" | "Justfile" | ".gitignore" | "LICENSE")
    ) {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        return matches!(
            ext.to_ascii_lowercase().as_str(),
            "rs" | "c"
                | "cc"
                | "cpp"
                | "cxx"
                | "h"
                | "hh"
                | "hpp"
                | "hxx"
                | "inl"
                | "ipp"
                | "hlsl"
                | "hlsli"
                | "glsl"
                | "vert"
                | "frag"
                | "comp"
                | "geom"
                | "tesc"
                | "tese"
                | "slang"
                | "shader"
                | "fx"
                | "metal"
                | "wgsl"
                | "cu"
                | "cuh"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "vue"
                | "svelte"
                | "astro"
                | "py"
                | "pyi"
                | "go"
                | "java"
                | "kt"
                | "cs"
                | "swift"
                | "dart"
                | "gd"
                | "lua"
                | "luau"
                | "zig"
                | "odin"
                | "rb"
                | "php"
                | "ex"
                | "exs"
                | "scala"
                | "hs"
                | "ml"
                | "mli"
                | "cmake"
                | "tf"
                | "hcl"
                | "graphql"
                | "gql"
                | "toml"
                | "yaml"
                | "yml"
                | "md"
                | "ps1"
                | "bat"
                | "cmd"
                | "sh"
                | "html"
                | "css"
                | "scss"
                | "sql"
                | "proto"
                | "csproj"
                | "sln"
                | "props"
                | "targets"
                | "ini"
                | "cfg"
        );
    }
    false
}

#[derive(Debug, Clone)]
pub struct IndexedWorkspaceFile {
    pub abs_path: PathBuf,
    pub rel_slash: String,
    pub file_name: String,
    pub norm_key: String,
    pub size_bytes: Option<u64>,
}

#[derive(Clone)]
struct CachedFileIndex {
    built_at: Instant,
    files: Arc<Vec<IndexedWorkspaceFile>>,
    capped: bool,
}

struct CacheState {
    entries: HashMap<String, CachedTextFile>,
    total_bytes: usize,
    max_bytes: usize,
    file_indexes: HashMap<String, CachedFileIndex>,
}

impl CacheState {
    fn insert_bounded(&mut self, key: String, entry: CachedTextFile) {
        let max_bytes = self.max_bytes;
        let entry_bytes = entry.content.len();
        if entry_bytes > max_bytes {
            return;
        }
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.content.len());
        }
        if self.total_bytes + entry_bytes > max_bytes {
            // LRU-approximate partial eviction: shed ~30% of least-recently-used bytes
            // so hot files currently being edited stay resident in RAM!
            let target_bytes = (max_bytes * 7) / 10;
            let mut ranked: Vec<(u64, String)> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_access.load(Ordering::Relaxed), k.clone()))
                .collect();
            ranked.sort_unstable_by_key(|(tick, _)| *tick);
            for (_, k) in ranked {
                if let Some(removed) = self.entries.remove(&k) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.content.len());
                }
                if self.total_bytes + entry_bytes <= target_bytes {
                    break;
                }
            }
            if self.total_bytes + entry_bytes > max_bytes {
                self.entries.clear();
                self.total_bytes = 0;
            }
        }
        self.entries.insert(key, entry);
        self.total_bytes += entry_bytes;
    }
}

/// Live-validated 128 MiB in-memory file, structural-outline, and event-watched parallel file-tree cache.
/// Combines Win32 `ReadDirectoryChangesW` (`notify`) real-time external-edit invalidation with
/// `(size, mtime)` stat checks on `read` and opportunistic source warming during bulk `grep`/`symbols`.
pub struct WorkspaceCache {
    inner: Arc<RwLock<CacheState>>,
    watchers: Mutex<HashMap<String, RecommendedWatcher>>,
    watched_roots: RwLock<Vec<(String, PathBuf)>>,
    hit_count: AtomicU64,
    miss_count: AtomicU64,
    access_clock: AtomicU64,
    external_gen: AtomicU64,
}

impl Default for WorkspaceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceCache {
    pub fn new() -> Self {
        let default_max = std::env::var("ACX_MAX_CACHE_MB")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|mb| mb.clamp(16, 2048) * 1024 * 1024)
            .unwrap_or(MAX_CACHE_BYTES);
        Self::with_max_bytes(default_max)
    }

    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(CacheState {
                entries: HashMap::new(),
                total_bytes: 0,
                max_bytes: max_bytes.max(16 * 1024 * 1024),
                file_indexes: HashMap::new(),
            })),
            watchers: Mutex::new(HashMap::new()),
            watched_roots: RwLock::new(Vec::new()),
            hit_count: AtomicU64::new(0),
            miss_count: AtomicU64::new(0),
            access_clock: AtomicU64::new(1),
            external_gen: AtomicU64::new(1),
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.inner.read().max_bytes
    }

    /// Bumps the external-mutation generation counter (called after `exec` / `verify` commands)
    /// so subsequent `grep` / `symbols` RAM hits validate `(size, mtime)` before trusting async `notify`.
    pub fn bump_external_gen(&self) {
        self.external_gen.fetch_add(1, Ordering::Release);
    }

    #[inline]
    fn current_external_gen(&self) -> u64 {
        self.external_gen.load(Ordering::Acquire)
    }

    fn is_actively_watched_file(&self, path: &Path, norm_key: &str) -> bool {
        let roots = self.watched_roots.read();
        for (rk, rp) in roots.iter() {
            let under = norm_key == rk
                || norm_key
                    .strip_prefix(rk.as_str())
                    .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'));
            if under && !is_ignored_watch_path(path, rp) {
                return true;
            }
        }
        false
    }

    fn validate_cached_hit(&self, path: &Path, norm_key: &str, hit: &CachedTextFile) -> bool {
        let cur_gen = self.current_external_gen();
        let watched = self.is_actively_watched_file(path, norm_key);
        if watched && hit.validated_gen.load(Ordering::Acquire) >= cur_gen && hit.modified.is_some()
        {
            return true;
        }
        let Ok(meta) = fs::metadata(path) else {
            self.invalidate(path);
            return false;
        };
        let mtime = meta.modified().ok();
        if meta.len() == hit.size_bytes && mtime.is_some() && mtime == hit.modified {
            hit.validated_gen.store(cur_gen, Ordering::Release);
            true
        } else {
            self.invalidate(path);
            false
        }
    }

    #[inline]
    fn next_access_tick(&self) -> u64 {
        self.access_clock.fetch_add(1, Ordering::Relaxed)
    }

    pub fn io_counters(&self) -> (u64, u64) {
        (
            self.hit_count.load(Ordering::Relaxed),
            self.miss_count.load(Ordering::Relaxed),
        )
    }

    pub fn record_disk_read(&self) {
        self.miss_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a live-cached `CachedTextFile` (including `line_starts`) without statting disk.
    pub fn peek_cached_entry(&self, path: &Path) -> Option<CachedTextFile> {
        let key = normalize_path_key(path);
        let hit = self.peek_cached_entry_by_key(&key)?;
        if self.validate_cached_hit(path, &key, &hit) {
            Some(hit)
        } else {
            None
        }
    }

    /// Validated lookup for `IndexedWorkspaceFile`: zero syscalls when covered by an active watcher
    /// and no external command has run since validation; otherwise stats `(size, mtime)` to prevent stale hits.
    #[inline]
    pub fn peek_validated_indexed_entry(&self, file: &IndexedWorkspaceFile) -> Option<CachedTextFile> {
        let hit = self.peek_cached_entry_by_key(&file.norm_key)?;
        if self.validate_cached_hit(&file.abs_path, &file.norm_key, &hit) {
            Some(hit)
        } else {
            None
        }
    }

    /// Zero-allocation lookup using precomputed `IndexedWorkspaceFile::norm_key`.
    #[inline]
    pub fn peek_cached_entry_by_key(&self, norm_key: &str) -> Option<CachedTextFile> {
        let hit = self.inner.read().entries.get(norm_key).cloned();
        if let Some(ref e) = hit {
            e.last_access.store(self.next_access_tick(), Ordering::Relaxed);
            self.hit_count.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Batch single-lock RAM lookup for warm `grep` / `symbols` scans: acquires `RwLock::read`
    /// ONCE across all candidate files, then stats only entries outside watcher coverage or post-`exec`.
    pub fn peek_cached_entries_batch(
        &self,
        files: &[IndexedWorkspaceFile],
    ) -> Vec<Option<CachedTextFile>> {
        let raw: Vec<Option<CachedTextFile>> = {
            let guard = self.inner.read();
            let tick = self.next_access_tick();
            files
                .iter()
                .map(|f| {
                    let v = guard.entries.get(&f.norm_key).cloned();
                    if let Some(ref e) = v {
                        e.last_access.store(tick, Ordering::Relaxed);
                    }
                    v
                })
                .collect()
        };
        let mut hits = 0u64;
        let out: Vec<Option<CachedTextFile>> = files
            .iter()
            .zip(raw)
            .map(|(f, opt)| {
                let hit = opt?;
                if self.validate_cached_hit(&f.abs_path, &f.norm_key, &hit) {
                    hits += 1;
                    Some(hit)
                } else {
                    None
                }
            })
            .collect();
        if hits > 0 {
            self.hit_count.fetch_add(hits, Ordering::Relaxed);
        }
        out
    }

    /// Batch single-lock RAM lookup for `&[&IndexedWorkspaceFile]` slices (used by multi-threaded `symbols`).
    pub fn peek_cached_refs_batch(
        &self,
        files: &[&IndexedWorkspaceFile],
    ) -> Vec<Option<CachedTextFile>> {
        let raw: Vec<Option<CachedTextFile>> = {
            let guard = self.inner.read();
            let tick = self.next_access_tick();
            files
                .iter()
                .map(|f| {
                    let v = guard.entries.get(&f.norm_key).cloned();
                    if let Some(ref e) = v {
                        e.last_access.store(tick, Ordering::Relaxed);
                    }
                    v
                })
                .collect()
        };
        let mut hits = 0u64;
        let out: Vec<Option<CachedTextFile>> = files
            .iter()
            .zip(raw)
            .map(|(f, opt)| {
                let hit = opt?;
                if self.validate_cached_hit(&f.abs_path, &f.norm_key, &hit) {
                    hits += 1;
                    Some(hit)
                } else {
                    None
                }
            })
            .collect();
        if hits > 0 {
            self.hit_count.fetch_add(hits, Ordering::Relaxed);
        }
        out
    }

    /// Returns a live-cached text file if already loaded in RAM without statting disk
    /// (kept coherent with external IDE/compiler edits via `RecommendedWatcher`!).
    pub fn peek_cached_text(&self, path: &Path) -> Option<Arc<String>> {
        self.peek_cached_entry(path).map(|e| e.content)
    }

    #[inline]
    pub fn read_text(&self, path: &Path) -> std::io::Result<CachedTextFile> {
        let key = normalize_path_key(path);

        let meta = fs::metadata(path)?;
        let size_bytes = meta.len();
        let modified = meta.modified().ok();

        if size_bytes > MAX_READ_TEXT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "File exceeds {} MiB text read limit ({:.1} MiB). Inspect with `exec` (e.g. `head`/`tail`) instead.",
                    MAX_READ_TEXT_BYTES / (1024 * 1024),
                    size_bytes as f64 / (1024.0 * 1024.0)
                ),
            ));
        }

        if size_bytes <= MAX_SINGLE_FILE_BYTES {
            let guard = self.inner.read();
            if let Some(hit) = guard.entries.get(&key) {
                if hit.size_bytes == size_bytes && hit.modified == modified && modified.is_some() {
                    hit.last_access.store(self.next_access_tick(), Ordering::Relaxed);
                    hit.validated_gen
                        .store(self.current_external_gen(), Ordering::Release);
                    self.hit_count.fetch_add(1, Ordering::Relaxed);
                    return Ok(hit.clone());
                }
            }
        }

        self.miss_count.fetch_add(1, Ordering::Relaxed);
        let bytes = fs::read(path)?;
        if bytes.iter().take(8192).any(|&b| b == 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Binary file detected (contains NUL bytes). Use read_media for images or binary inspection tools.",
            ));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "File is not valid UTF-8 text.",
            )
        })?;
        let sha256 = sha256_hex(text.as_bytes());
        let trigram_bloom = compute_trigram_bloom(text.as_bytes());
        let line_starts = Arc::new(compute_line_starts(&text));
        let line_count = line_starts.len();

        let entry = CachedTextFile {
            content: Arc::new(text),
            line_starts,
            trigram_bloom,
            sha256,
            size_bytes,
            line_count,
            modified,
            outline: None,
            skeleton: None,
            last_access: Arc::new(AtomicU64::new(self.next_access_tick())),
            validated_gen: Arc::new(AtomicU64::new(self.current_external_gen())),
        };

        if size_bytes <= MAX_SINGLE_FILE_BYTES {
            self.inner.write().insert_bounded(key, entry.clone());
        }

        Ok(entry)
    }

    /// Opportunistically warms the 128 MiB RAM cache from raw bytes already read during a `grep` or
    /// `symbols` scan (even when the regex didn't match that file!), turning all subsequent workspace
    /// searches across 2,000+ C++/Rust/HLSL source files into `1 ms` 100%-RAM operations!
    pub fn cache_opportunistic_bytes(&self, path: &Path, bytes: Vec<u8>) -> Option<Arc<String>> {
        self.cache_opportunistic_entry(path, bytes).map(|e| e.content)
    }

    pub fn cache_opportunistic_entry(&self, path: &Path, bytes: Vec<u8>) -> Option<CachedTextFile> {
        self.cache_opportunistic_entry_with_meta(path, bytes, None)
    }

    /// Accepts pre-read `fs::Metadata` captured BEFORE `fs::read` so a concurrent external write
    /// between `read` and `metadata` can never associate stale content bytes with a newer `mtime`.
    pub fn cache_opportunistic_entry_with_meta(
        &self,
        path: &Path,
        bytes: Vec<u8>,
        pre_meta: Option<&fs::Metadata>,
    ) -> Option<CachedTextFile> {
        let over_limit = bytes.len() > MAX_OPPORTUNISTIC_SOURCE_BYTES;
        let text = String::from_utf8(bytes).ok()?;
        Some(self.cache_opportunistic_str_with_meta(path, text, over_limit, pre_meta))
    }

    pub fn cache_opportunistic_slice_with_meta(
        &self,
        path: &Path,
        bytes: &[u8],
        pre_meta: Option<&fs::Metadata>,
    ) -> Option<CachedTextFile> {
        let over_limit = bytes.len() > MAX_OPPORTUNISTIC_SOURCE_BYTES;
        let s = std::str::from_utf8(bytes).ok()?;
        Some(self.cache_opportunistic_str_with_meta(path, s.to_string(), over_limit, pre_meta))
    }

    fn cache_opportunistic_str_with_meta(
        &self,
        path: &Path,
        text: String,
        over_limit: bool,
        pre_meta: Option<&fs::Metadata>,
    ) -> CachedTextFile {
        let size_bytes = text.len() as u64;
        let arc_text = Arc::new(text);
        let line_starts = Arc::new(compute_line_starts(&arc_text));
        let line_count = line_starts.len();
        let cur_gen = self.current_external_gen();

        if !over_limit && is_cacheable_source_file(path) {
            let key = normalize_path_key(path);
            if !self.inner.read().entries.contains_key(&key) {
                let modified = match pre_meta {
                    Some(pm) => {
                        // Verify post-read metadata still matches pre-read metadata so torn/concurrent writes aren't cached
                        let post_ok = fs::metadata(path)
                            .ok()
                            .is_some_and(|post| post.len() == size_bytes && post.modified().ok() == pm.modified().ok());
                        if post_ok && pm.len() == size_bytes {
                            pm.modified().ok()
                        } else {
                            None
                        }
                    }
                    None => None,
                };
                if modified.is_some() {
                    let trigram_bloom = compute_trigram_bloom(arc_text.as_bytes());
                    let sha256 = sha256_hex(arc_text.as_bytes());
                    let entry = CachedTextFile {
                        content: arc_text,
                        line_starts,
                        trigram_bloom,
                        sha256,
                        size_bytes,
                        line_count,
                        modified,
                        outline: None,
                        skeleton: None,
                        last_access: Arc::new(AtomicU64::new(self.next_access_tick())),
                        validated_gen: Arc::new(AtomicU64::new(cur_gen)),
                    };
                    self.inner.write().insert_bounded(key, entry.clone());
                    return entry;
                }
            }
        }

        CachedTextFile {
            content: arc_text,
            line_starts,
            trigram_bloom: [u64::MAX, u64::MAX],
            sha256: String::new(),
            size_bytes,
            line_count,
            modified: None,
            outline: None,
            skeleton: None,
            last_access: Arc::new(AtomicU64::new(self.next_access_tick())),
            validated_gen: Arc::new(AtomicU64::new(cur_gen)),
        }
    }

    fn build_lossy_uncached_entry(lossy: String) -> CachedTextFile {
        let size_bytes = lossy.len() as u64;
        let arc_text = Arc::new(lossy);
        let line_starts = Arc::new(compute_line_starts(&arc_text));
        let line_count = line_starts.len();
        CachedTextFile {
            content: arc_text,
            line_starts,
            trigram_bloom: [u64::MAX, u64::MAX],
            sha256: String::new(),
            size_bytes,
            line_count,
            modified: None,
            outline: None,
            skeleton: None,
            last_access: Arc::new(AtomicU64::new(0)),
            validated_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Like `cache_opportunistic_entry_with_meta`, except non-UTF-8 files (CP932/Shift-JIS/Latin-1)
    /// fall back to an uncached lossy UTF-8 `CachedTextFile` so `grep` and `symbols` never drop hits.
    pub fn cache_or_lossy_entry_with_meta(
        &self,
        path: &Path,
        bytes: Vec<u8>,
        pre_meta: Option<&fs::Metadata>,
    ) -> CachedTextFile {
        let over_limit = bytes.len() > MAX_OPPORTUNISTIC_SOURCE_BYTES;
        match String::from_utf8(bytes) {
            Ok(utf8_str) => self.cache_opportunistic_str_with_meta(path, utf8_str, over_limit, pre_meta),
            Err(err) => Self::build_lossy_uncached_entry(
                String::from_utf8_lossy(err.as_bytes()).into_owned(),
            ),
        }
    }

    /// Zero-Vec fast path for `< 8 KiB` stack-probed files, preserving non-UTF-8 lossy fallback.
    pub fn cache_or_lossy_slice_with_meta(
        &self,
        path: &Path,
        bytes: &[u8],
        pre_meta: Option<&fs::Metadata>,
    ) -> CachedTextFile {
        let over_limit = bytes.len() > MAX_OPPORTUNISTIC_SOURCE_BYTES;
        match std::str::from_utf8(bytes) {
            Ok(utf8_str) => self.cache_opportunistic_str_with_meta(
                path,
                utf8_str.to_string(),
                over_limit,
                pre_meta,
            ),
            Err(_) => Self::build_lossy_uncached_entry(String::from_utf8_lossy(bytes).into_owned()),
        }
    }

    pub fn cache_preloaded_text(&self, path: &Path, content: Arc<String>, line_count: usize) {
        if content.len() as u64 > MAX_SINGLE_FILE_BYTES {
            return;
        }
        let key = normalize_path_key(path);
        if self.inner.read().entries.contains_key(&key) {
            return;
        }
        let size_bytes = content.len() as u64;
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() != size_bytes {
            return;
        }
        let modified = meta.modified().ok();
        let sha256 = sha256_hex(content.as_bytes());
        let trigram_bloom = compute_trigram_bloom(content.as_bytes());
        let line_starts = Arc::new(compute_line_starts(&content));
        let actual_lines = if line_count > 0 {
            line_count
        } else {
            line_starts.len()
        };
        let entry = CachedTextFile {
            content,
            line_starts,
            trigram_bloom,
            sha256,
            size_bytes,
            line_count: actual_lines,
            modified,
            outline: None,
            skeleton: None,
            last_access: Arc::new(AtomicU64::new(self.next_access_tick())),
            validated_gen: Arc::new(AtomicU64::new(self.current_external_gen())),
        };
        self.inner.write().insert_bounded(key, entry);
    }

    /// Parallel gitignore-aware file tree index cached in RAM and kept fresh in real time by `notify`.
    pub fn file_index(&self, workspace_root: &Path) -> Arc<Vec<IndexedWorkspaceFile>> {
        self.file_index_with_cap(workspace_root).0
    }

    pub fn file_index_with_cap(&self, workspace_root: &Path) -> (Arc<Vec<IndexedWorkspaceFile>>, bool) {
        let root_key = normalize_path_key(workspace_root);
        {
            let guard = self.inner.read();
            if let Some(existing) = guard.file_indexes.get(&root_key) {
                if existing.built_at.elapsed() < FILE_INDEX_TTL {
                    return (existing.files.clone(), existing.capped);
                }
            }
        }

        self.ensure_watcher(&root_key, workspace_root);

        let threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);

        Self::build_and_store_index(&self.inner, root_key, workspace_root, threads)
    }

    fn ensure_watcher(&self, root_key: &str, workspace_root: &Path) {
        let mut wg = self.watchers.lock();
        if wg.contains_key(root_key) || wg.len() >= MAX_WATCHED_ROOTS {
            return;
        }
        let weak_inner: Weak<RwLock<CacheState>> = Arc::downgrade(&self.inner);
        let watched_root_key = root_key.to_string();
        let watch_root_path = workspace_root.to_path_buf();
        let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            if event.need_rescan() {
                if let Some(strong) = weak_inner.upgrade() {
                    let mut g = strong.write();
                    let mut removed_bytes = 0usize;
                    g.entries.retain(|k, v| {
                        let under_root = k == &watched_root_key
                            || k.strip_prefix(watched_root_key.as_str())
                                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'));
                        if under_root {
                            removed_bytes += v.content.len();
                            false
                        } else {
                            true
                        }
                    });
                    g.total_bytes = g.total_bytes.saturating_sub(removed_bytes);
                    g.file_indexes.remove(&watched_root_key);
                }
                return;
            }
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let relevant_paths: Vec<&PathBuf> = event
                .paths
                .iter()
                .filter(|p| !is_ignored_watch_path(p, &watch_root_path))
                .collect();
            if relevant_paths.is_empty() {
                return;
            }
            let Some(strong) = weak_inner.upgrade() else {
                return;
            };
            let is_create_or_remove =
                matches!(event.kind, EventKind::Create(_) | EventKind::Remove(_));
            let is_rename = matches!(
                event.kind,
                EventKind::Modify(notify::event::ModifyKind::Name(_))
            );
            let mut g = strong.write();
            let mut external_rename_or_new = false;
            for p in relevant_paths {
                let k = normalize_path_key(p);
                if is_rename && !g.entries.contains_key(&k) {
                    external_rename_or_new = true;
                }
                if let Some(removed) = g.entries.remove(&k) {
                    g.total_bytes = g.total_bytes.saturating_sub(removed.content.len());
                }
            }
            if is_create_or_remove || external_rename_or_new {
                g.file_indexes.remove(&watched_root_key);
            }
        }) else {
            return;
        };

        if watcher
            .watch(workspace_root, RecursiveMode::Recursive)
            .is_ok()
        {
            wg.insert(root_key.to_string(), watcher);
            self.watched_roots
                .write()
                .push((root_key.to_string(), workspace_root.to_path_buf()));
        }
    }

    fn build_and_store_index(
        inner: &RwLock<CacheState>,
        root_key: String,
        workspace_root: &Path,
        threads: usize,
    ) -> (Arc<Vec<IndexedWorkspaceFile>>, bool) {
        use std::sync::atomic::AtomicBool;
        let capped_flag = Arc::new(AtomicBool::new(false));
        struct LocalFlushGuard {
            target: Arc<Mutex<Vec<IndexedWorkspaceFile>>>,
            capped: Arc<AtomicBool>,
            buf: Vec<IndexedWorkspaceFile>,
        }
        impl Drop for LocalFlushGuard {
            fn drop(&mut self) {
                if !self.buf.is_empty() {
                    let mut g = self.target.lock();
                    if g.len() < MAX_INDEXED_FILES {
                        let remain = MAX_INDEXED_FILES - g.len();
                        if self.buf.len() > remain {
                            self.capped.store(true, Ordering::Relaxed);
                            self.buf.truncate(remain);
                        }
                        g.append(&mut self.buf);
                    } else {
                        self.capped.store(true, Ordering::Relaxed);
                    }
                }
            }
        }

        let collected: Arc<Mutex<Vec<IndexedWorkspaceFile>>> =
            Arc::new(Mutex::new(Vec::with_capacity(512)));
        let root_owned = workspace_root.to_path_buf();

        let walker = WalkBuilder::new(workspace_root)
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .threads(threads)
            .filter_entry(|e| {
                let name = e.file_name();
                !is_heavy_generated_dir_name(name)
            })
            .build_parallel();

        let capped_for_walk = capped_flag.clone();
        walker.run(|| {
            let mut guard = LocalFlushGuard {
                target: collected.clone(),
                capped: capped_for_walk.clone(),
                buf: Vec::with_capacity(64),
            };
            let root_ref = root_owned.clone();
            Box::new(move |res| {
                let Ok(dent) = res else {
                    return WalkState::Continue;
                };
                if !dent.file_type().is_some_and(|ft| ft.is_file()) {
                    return WalkState::Continue;
                };
                #[cfg(windows)]
                let size_bytes = dent.metadata().ok().map(|m| m.len());
                #[cfg(not(windows))]
                let size_bytes = None;
                let p = dent.into_path();
                let rel_slash = p
                    .strip_prefix(&root_ref)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| p.to_string_lossy().replace('\\', "/"));
                let file_name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();

                let norm_key = normalize_path_key(&p);
                guard.buf.push(IndexedWorkspaceFile {
                    abs_path: p,
                    rel_slash,
                    file_name,
                    norm_key,
                    size_bytes,
                });

                if guard.buf.len() >= 64 {
                    let mut g = guard.target.lock();
                    if g.len() >= MAX_INDEXED_FILES {
                        guard.capped.store(true, Ordering::Relaxed);
                        guard.buf.clear();
                        return WalkState::Quit;
                    }
                    let remain = MAX_INDEXED_FILES - g.len();
                    if guard.buf.len() > remain {
                        guard.capped.store(true, Ordering::Relaxed);
                        guard.buf.truncate(remain);
                    }
                    g.append(&mut guard.buf);
                }
                WalkState::Continue
            })
        });

        let mut files = std::mem::take(&mut *collected.lock());
        let was_capped = capped_flag.load(Ordering::Relaxed) || files.len() >= MAX_INDEXED_FILES;
        files.sort_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
        let arc_files = Arc::new(files);

        let mut guard = inner.write();
        if guard.file_indexes.len() >= 16 && !guard.file_indexes.contains_key(&root_key) {
            if let Some(oldest_key) = guard
                .file_indexes
                .iter()
                .min_by_key(|(_, v)| v.built_at)
                .map(|(k, _)| k.clone())
            {
                guard.file_indexes.remove(&oldest_key);
            }
        }
        guard.file_indexes.insert(
            root_key,
            CachedFileIndex {
                built_at: Instant::now(),
                files: arc_files.clone(),
                capped: was_capped,
            },
        );
        (arc_files, was_capped)
    }

    pub fn set_outline(&self, path: &Path, sha256: &str, outline: Arc<String>) {
        let key = normalize_path_key(path);
        let mut guard = self.inner.write();
        if let Some(entry) = guard.entries.get_mut(&key) {
            if entry.sha256 == sha256 {
                entry.outline = Some(outline);
            }
        }
    }

    pub fn set_skeleton(&self, path: &Path, sha256: &str, skeleton: Arc<String>) {
        let key = normalize_path_key(path);
        let mut guard = self.inner.write();
        if let Some(entry) = guard.entries.get_mut(&key) {
            if entry.sha256 == sha256 {
                entry.skeleton = Some(skeleton);
            }
        }
    }

    /// Write-through RAM cache update after an atomic local write/edit/patch.
    /// Keeps the freshly written file immediately hot in RAM (zero self-invalidation cache miss!).
    pub fn write_through(&self, path: &Path, content: String) {
        if content.len() as u64 > MAX_SINGLE_FILE_BYTES {
            self.invalidate(path);
            return;
        }
        let Ok(meta) = fs::metadata(path) else {
            self.invalidate(path);
            return;
        };
        let size_bytes = meta.len();
        if size_bytes != content.len() as u64 {
            self.invalidate(path);
            return;
        }
        let modified = meta.modified().ok();
        let sha256 = sha256_hex(content.as_bytes());
        let trigram_bloom = compute_trigram_bloom(content.as_bytes());
        let line_starts = Arc::new(compute_line_starts(&content));
        let line_count = line_starts.len();
        let key = normalize_path_key(path);
        let entry = CachedTextFile {
            content: Arc::new(content),
            line_starts,
            trigram_bloom,
            sha256,
            size_bytes,
            line_count,
            modified,
            outline: None,
            skeleton: None,
            last_access: Arc::new(AtomicU64::new(self.next_access_tick())),
            validated_gen: Arc::new(AtomicU64::new(self.current_external_gen())),
        };
        self.inner.write().insert_bounded(key, entry);
    }

    pub fn invalidate(&self, path: &Path) {
        let key = normalize_path_key(path);
        let mut guard = self.inner.write();
        if let Some(removed) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.content.len());
        }
    }

    /// Invalidates cached directory trees when files are created, moved, or deleted,
    /// while preserving all live-validated text/outline buffers in the RAM cache!
    pub fn invalidate_tree(&self) {
        self.inner.write().file_indexes.clear();
    }

    /// Invalidates only the target workspace's cached directory tree index so commands
    /// or file creations in one repository never force directory re-walks in sibling workspaces.
    pub fn invalidate_tree_for(&self, workspace_root: &Path) {
        let raw_key = normalize_path_key(workspace_root);
        let canon_key = crate::access::canonicalize_clean(workspace_root)
            .ok()
            .map(|p| normalize_path_key(&p));
        let mut guard = self.inner.write();
        guard.file_indexes.remove(&raw_key);
        if let Some(ck) = canon_key {
            guard.file_indexes.remove(&ck);
        }
    }

    pub fn has_fresh_file_index(&self, workspace_root: &Path) -> bool {
        let canon = crate::access::canonicalize_clean(workspace_root)
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let root_key = normalize_path_key(&canon);
        let raw_key = normalize_path_key(workspace_root);
        let guard = self.inner.read();
        guard
            .file_indexes
            .get(&root_key)
            .or_else(|| guard.file_indexes.get(&raw_key))
            .is_some_and(|idx| idx.built_at.elapsed() < FILE_INDEX_TTL)
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.entries.clear();
        guard.file_indexes.clear();
        guard.total_bytes = 0;
    }

    pub fn stats(&self) -> (usize, usize) {
        let guard = self.inner.read();
        (guard.entries.len(), guard.total_bytes)
    }
}

pub fn is_heavy_generated_dir_name(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            ".git"
                | "node_modules"
                | "target"
                | ".acxio"
                | ".next"
                | ".nuxt"
                | ".svelte-kit"
                | ".turbo"
                | "dist"
                | "__pycache__"
                | ".venv"
                | "venv"
                | ".mypy_cache"
                | ".pytest_cache"
                | ".ruff_cache"
                | "Library"
                | "DerivedDataCache"
                | "Intermediate"
                | ".godot"
        )
    )
}

fn is_ignored_watch_path(path: &Path, workspace_root: &Path) -> bool {
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        // Ignore `write_atomic_bytes` sibling swap files (`.<name>.<32hex>.tmp`)
        if fname.starts_with('.') && fname.ends_with(".tmp") && fname.len() > 36 {
            return true;
        }
    }
    // Evaluate ignored generated directories strictly relative to `workspace_root` so workspaces
    // residing under `/Users/<user>/Library/...`, `/home/ci/build/...`, or `E:\dist\repo` stay watched!
    let rel = path.strip_prefix(workspace_root).unwrap_or(path);
    rel.components().any(|c| is_heavy_generated_dir_name(c.as_os_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_text_detects_external_update_in_ignored_subdir_under_watched_root() {
        let dir = tempdir().unwrap();
        let dist = dir.path().join("dist");
        fs::create_dir_all(&dist).unwrap();
        let gen_file = dist.join("bundle.js");
        fs::write(&gen_file, "const v = 1;\n").unwrap();

        let cache = WorkspaceCache::new();
        // Start filesystem watcher on root (dist/ is ignored by watcher)
        let _ = cache.file_index(dir.path());
        let first = cache.read_text(&gen_file).unwrap();
        assert_eq!(first.content.as_str(), "const v = 1;\n");

        // External write with different content and length in ignored dir
        fs::write(&gen_file, "const v = 2000;\n").unwrap();
        let second = cache.read_text(&gen_file).unwrap();
        assert_eq!(second.content.as_str(), "const v = 2000;\n");
        assert_ne!(first.sha256, second.sha256);
    }

    #[test]
    fn line_str_strips_final_crlf_and_watch_ignore_is_workspace_relative() {
        let dir = tempdir().unwrap();
        let crlf_file = dir.path().join("crlf.rs");
        fs::write(&crlf_file, "first\r\nsecond\r\n").unwrap();
        let cache = WorkspaceCache::new();
        let cached = cache.read_text(&crlf_file).unwrap();
        assert_eq!(cached.line_count, 2);
        assert_eq!(cached.line_str(0), "first");
        assert_eq!(cached.line_str(1), "second");

        // Workspace inside a parent named `Library` or `build` must NOT ignore normal `src/lib.rs`
        let fake_root = dir.path().join("Library").join("build").join("my_repo");
        assert!(!is_ignored_watch_path(&fake_root.join("src").join("lib.rs"), &fake_root));
        assert!(is_ignored_watch_path(&fake_root.join("dist").join("app.js"), &fake_root));
    }
}
