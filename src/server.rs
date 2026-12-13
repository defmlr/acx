use crate::access::{AccessMode, DirectoryAccessPolicy, canonicalize_clean, save_directory_access_toml};
use crate::batch::{BatchOperation, execute_batch};
use crate::cache::{MAX_CACHE_BYTES, WorkspaceCache};
use crate::distill::distill_dev_output;
use crate::fs_tools::{
    EditReplacement, GrepOptions, ReadMode, ReadTarget, build_workspace_topology,
    execute_apply_patch, execute_edit, execute_glob, execute_grep_with_options, execute_ls,
    execute_read, execute_write,
};
use crate::profiles::SurfaceProfile;
use crate::runner::{ProcessSessionManager, ShortCommandInput, run_short_command};
use crate::util::suggest_near_miss_dir;
use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStats {
    pub profile: String,
    pub schema_bytes: usize,
    pub total_calls: u64,
    pub total_errors: u64,
    pub total_exec_ms: u64,
    pub total_resp_chars: u64,
    pub distilled_chars_saved: u64,
    pub dedup_stubs_emitted: u64,
    pub verify_runs: u64,
    pub verify_failures: u64,
    pub calls_by_tool: BTreeMap<String, u64>,
    pub ms_by_tool: BTreeMap<String, u64>,
}

pub struct AcxEngine {
    pub profile: SurfaceProfile,
    pub cache: Arc<WorkspaceCache>,
    pub access: DirectoryAccessPolicy,
    pub sessions: Arc<ProcessSessionManager>,
    pub default_root: Option<PathBuf>,
    pub session_roots: Mutex<HashMap<String, PathBuf>>,
    pub explicit_root: bool,
    pub http_token: Mutex<Option<String>>,
    pub safety_dir: PathBuf,
    /// Per-session seen file hashes (`session_key -> (canonical_path -> (sha256, seen_at))`) for automatic repeat-read dedup.
    pub seen_reads: Mutex<HashMap<String, HashMap<String, (String, std::time::Instant)>>>,
    pub stats: Mutex<EngineStats>,
}

impl AcxEngine {
    pub fn new(profile: SurfaceProfile, initial_root: Option<PathBuf>) -> Result<Arc<Self>> {
        let state_base = std::env::var("ACX_STATE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("ACX_HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| {
                dirs::data_local_dir()
                    .unwrap_or_else(std::env::temp_dir)
                    .join("acxio")
            });
        Self::new_with_state_dir(profile, initial_root, state_base)
    }

    pub fn new_with_state_dir(
        profile: SurfaceProfile,
        initial_root: Option<PathBuf>,
        state_base: PathBuf,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&state_base)?;
        let cfg_path = state_base.join("access.toml");
        if !cfg_path.exists() {
            let _ = save_directory_access_toml(&cfg_path, AccessMode::All, &[]);
        }
        let home_dir = dirs::home_dir().unwrap_or_else(|| state_base.clone());
        let access = DirectoryAccessPolicy::new(cfg_path, home_dir);
        let cache = Arc::new(WorkspaceCache::new());

        let explicit_root = initial_root.is_some();
        let bound_root = match initial_root {
            Some(r) => {
                let canon = canonicalize_clean(&r)
                    .with_context(|| format!("Invalid --root directory '{}'", r.display()))?;
                // Pre-warm file index in RAM immediately
                let _ = cache.file_index(&canon);
                Some(canon)
            }
            None => None,
        };

        let safety_dir = state_base.join("patch-backups");
        let _ = std::fs::create_dir_all(&safety_dir);

        let stats = EngineStats {
            profile: profile.as_str().to_string(),
            schema_bytes: profile.llm_schema_bytes(),
            ..Default::default()
        };

        Ok(Arc::new(Self {
            profile,
            cache,
            access,
            sessions: Arc::new(ProcessSessionManager::new()),
            default_root: bound_root,
            session_roots: Mutex::new(HashMap::new()),
            explicit_root,
            http_token: Mutex::new(None),
            safety_dir,
            seen_reads: Mutex::new(HashMap::new()),
            stats: Mutex::new(stats),
        }))
    }

    pub fn session_root(&self, session_key: &str) -> Option<PathBuf> {
        self.session_roots
            .lock()
            .get(session_key)
            .cloned()
            .or_else(|| self.default_root.clone())
    }

    pub fn set_session_root(&self, session_key: &str, root: PathBuf) {
        let mut g = self.session_roots.lock();
        if !g.contains_key(session_key) && g.len() >= 128 {
            if let Some(evict_key) = g
                .keys()
                .find(|k| k.as_str() != "stdio" && k.as_str() != session_key)
                .cloned()
            {
                g.remove(&evict_key);
            }
        }
        g.insert(session_key.to_string(), root);
    }

    fn resolve_root(
        &self,
        session_key: &str,
        maybe_path_hint: Option<&str>,
        is_stdio: bool,
    ) -> Result<PathBuf> {
        let current_root = self.session_root(session_key);

        if let Some(hint) = maybe_path_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let p = Path::new(hint);
            if p.is_absolute() || hint.starts_with("~/") || hint.starts_with("~\\") {
                if let Ok(canon) = self.access.authorize_path(hint, None) {
                    let needs_rebind = match &current_root {
                        None => true,
                        Some(existing) if !self.explicit_root => !canon.starts_with(existing),
                        Some(_) => false,
                    };
                    if needs_rebind {
                        let dir = if canon.is_dir() {
                            canon
                        } else {
                            canon
                                .parent()
                                .map(Path::to_path_buf)
                                .context("cannot infer workspace root from path")?
                        };
                        let home_canon = canonicalize_clean(self.access.home_dir())
                            .unwrap_or_else(|_| self.access.home_dir().to_path_buf());
                        let is_unsafe_root =
                            |p: &Path| p.parent().is_none() || p == home_canon;
                        let candidate_root = match current_root.as_ref() {
                            // When already bound to a workspace, only auto-rebind if the external
                            // path belongs to another `.git` repository (never rebind to /tmp,
                            // home_dir, or a filesystem root on a one-off external file read).
                            Some(_) => find_git_root(&dir).filter(|r| !is_unsafe_root(r)),
                            // When unbound, prefer git root; otherwise accept non-root, non-home dir.
                            None => find_git_root(&dir)
                                .or_else(|| (!is_unsafe_root(&dir)).then_some(dir)),
                        };
                        if let Some(ws_root) = candidate_root {
                            self.set_session_root(session_key, ws_root.clone());
                            return Ok(ws_root);
                        }
                    }
                }
            }
        }
        if let Some(root) = current_root {
            return Ok(root);
        }
        if is_stdio {
            let cwd = canonicalize_clean(&std::env::current_dir()?)?;
            self.set_session_root(session_key, cwd.clone());
            return Ok(cwd);
        }
        bail!(
            "No workspace root is bound to this HTTP session. Start `acx serve --root <dir>`, call `open_workspace`, or pass an absolute `path`."
        )
    }

    pub fn stats_snapshot(&self) -> Value {
        let g = self.stats.lock().clone();
        let (cached_files, cached_bytes) = self.cache.stats();
        let (hits, misses) = self.cache.io_counters();
        let active_root = self
            .default_root
            .clone()
            .or_else(|| {
                let roots = self.session_roots.lock();
                roots
                    .get("stdio")
                    .cloned()
                    .or_else(|| roots.values().next().cloned())
            })
            .map(|p| p.to_string_lossy().to_string());
        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "profile": g.profile,
            "schemaBytes": g.schema_bytes,
            "activeRoot": active_root,
            "stats": g,
            "cache": {
                "cachedFiles": cached_files,
                "cachedBytes": cached_bytes,
                "maxBytes": MAX_CACHE_BYTES,
                "hits": hits,
                "misses": misses,
            }
        })
    }
}

fn find_git_root(start_dir: &Path) -> Option<PathBuf> {
    let mut cur = start_dir;
    loop {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        let p = cur.parent()?;
        if p == cur {
            return None;
        }
        cur = p;
    }
}

fn normalize_batch_ops(ws_root: &Path, ops_val: &Value) -> Value {
    let Some(arr) = ops_val.as_array() else {
        return ops_val.clone();
    };
    Value::Array(
        arr.iter()
            .map(|item| {
                let Some(obj) = item.as_object() else {
                    return item.clone();
                };
                let mut next = obj.clone();
                // Alias `cmd` -> `command` and `glob` -> `pattern` inside batch items when needed.
                if !next.contains_key("command") {
                    if let Some(cmd_val) = next.get("cmd").cloned() {
                        next.insert("command".to_string(), cmd_val);
                    }
                }
                if let Some(op_str) = next.get("op").and_then(|v| v.as_str()) {
                    let cleaned = op_str.trim().to_ascii_lowercase().replace('-', "_");
                    let canonical = match cleaned.as_str() {
                        "bash" | "shell" | "exec" => "cmd",
                        "gitstatus" => "git_status",
                        other => other,
                    };
                    next.insert("op".to_string(), Value::String(canonical.to_string()));
                } else {
                    // Empirically hardened: infer omitted `op` when an LLM omits `"op"` inside `batch`/`inspect`.
                    let inferred = if next.get("pattern").and_then(|v| v.as_str()).is_some() {
                        "grep"
                    } else if let Some(g) = next.get("glob").cloned() {
                        next.insert("pattern".to_string(), g);
                        "glob"
                    } else if next.get("command").is_some() || next.get("program").is_some() {
                        "cmd"
                    } else if next.get("query").is_some() {
                        "symbols"
                    } else if let Some(p) = next.get("path").and_then(|v| v.as_str()) {
                        let candidate = ws_root.join(p);
                        if p == "." || p.ends_with('/') || p.ends_with('\\') || candidate.is_dir() {
                            "ls"
                        } else {
                            "read"
                        }
                    } else {
                        "git_status"
                    };
                    next.insert("op".to_string(), Value::String(inferred.to_string()));
                }
                Value::Object(next)
            })
            .collect(),
    )
}

/// Auto-attaches `+-3` numbered source lines from RAM for up to 3 compiler/test diagnostics
/// across Rust/Go/C/C++/Shaders (`file:line:col`), TypeScript/C#/MSBuild/HLSL (`file(line,col)`),
/// and Python tracebacks (`File "file.py", line N`).
fn extract_diagnostic_slices(
    cache: &WorkspaceCache,
    access: &DirectoryAccessPolicy,
    ws_root: &Path,
    output: &str,
) -> String {
    static COLON_RE: OnceLock<Regex> = OnceLock::new();
    static PAREN_RE: OnceLock<Regex> = OnceLock::new();
    static PY_RE: OnceLock<Regex> = OnceLock::new();

    let colon_re = COLON_RE.get_or_init(|| {
        Regex::new(
            r"(?:-->\s*|\b)((?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.(?:rs|ts|tsx|js|jsx|vue|svelte|py|go|c|cc|cpp|cxx|h|hpp|cs|hlsl|hlsli|glsl|wgsl|shader|vert|frag|comp|cu)):(\d+)(?::\d+)?",
        )
        .unwrap()
    });
    let paren_re = PAREN_RE.get_or_init(|| {
        Regex::new(
            r"\b((?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.(?:ts|tsx|js|jsx|cs|hlsl|hlsli|fx|shader|cpp|h))\((\d+)(?:,\d+)?\)",
        )
        .unwrap()
    });
    let py_re = PY_RE.get_or_init(|| {
        Regex::new(r#"File "([^"\r\n]+\.py)", line (\d+)"#).unwrap()
    });

    let mut candidates: Vec<(String, usize)> = Vec::new();
    for cap in colon_re.captures_iter(output) {
        if let Ok(n) = cap[2].parse::<usize>() {
            candidates.push((cap[1].to_string(), n));
        }
    }
    for cap in paren_re.captures_iter(output) {
        if let Ok(n) = cap[2].parse::<usize>() {
            candidates.push((cap[1].to_string(), n));
        }
    }
    for cap in py_re.captures_iter(output) {
        if let Ok(n) = cap[2].parse::<usize>() {
            candidates.push((cap[1].to_string(), n));
        }
    }

    let mut seen = Vec::new();
    let mut slices = Vec::new();
    for (raw_file, line_no) in candidates {
        let raw_file = raw_file.as_str();
        if line_no == 0 {
            continue;
        }
        let key = format!("{raw_file}:{line_no}");
        if seen.contains(&key) {
            continue;
        }
        let Ok(canon) = access.authorize_path(raw_file, Some(ws_root)) else {
            continue;
        };
        if !canon.is_file() {
            continue;
        }
        let Ok(cached) = cache.read_text(&canon) else {
            continue;
        };
        seen.push(key);
        let lines: Vec<&str> = cached.content.lines().collect();
        if line_no > lines.len() {
            continue;
        }
        let start = line_no.saturating_sub(3).max(1);
        let end = (line_no + 3).min(lines.len());
        let mut block = format!("\n[Error context `{raw_file}` L{start}..L{end}]\n");
        for ln in start..=end {
            let marker = if ln == line_no { ">" } else { " " };
            block.push_str(&format!("{marker}{ln:4}: {}\n", lines[ln - 1]));
        }
        slices.push(block);
        if slices.len() >= 3 {
            break;
        }
    }
    slices.concat()
}

async fn run_verify_step(
    engine: &AcxEngine,
    ws_root: &Path,
    verify_cmd: &str,
    timeout_secs: u64,
) -> Result<(String, bool)> {
    let res = run_short_command(ShortCommandInput {
        command: Some(verify_cmd.to_string()),
        program: None,
        arguments: Vec::new(),
        shell: Some("auto".to_string()),
        cwd: ws_root.to_path_buf(),
        workspace_root: ws_root.to_path_buf(),
        timeout_secs,
        full_output: false,
        max_output_chars: Some(16_000),
        interactive: false,
    })
    .await?;
    engine.cache.bump_external_gen();
    engine.cache.invalidate_tree_for(ws_root);

    let (distilled, saved) = distill_dev_output(&res.text);
    let ok = res.exit_code == Some(0);
    {
        let mut st = engine.stats.lock();
        st.verify_runs += 1;
        st.distilled_chars_saved += saved as u64;
        if !ok {
            st.verify_failures += 1;
        }
    }

    let mut out = format!("\n[verify `{verify_cmd}`]\n{distilled}");
    if !ok {
        out.push_str(&extract_diagnostic_slices(
            &engine.cache,
            &engine.access,
            ws_root,
            &res.text,
        ));
    }
    Ok((out, ok))
}

fn parse_read_mode(raw: Option<&str>) -> Option<ReadMode> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("skeleton") => Some(ReadMode::Skeleton),
        Some("outline") => Some(ReadMode::Outline),
        Some("content" | "full") => Some(ReadMode::Content),
        Some("auto") => Some(ReadMode::Auto),
        _ => None,
    }
}

struct CatchUnwindFuture<F>(F);

impl<F: std::future::Future> std::future::Future for CatchUnwindFuture<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.0) };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(std::task::Poll::Ready(val)) => std::task::Poll::Ready(Ok(val)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(panic_payload) => std::task::Poll::Ready(Err(panic_payload)),
        }
    }
}

pub async fn dispatch_tool(
    engine: &Arc<AcxEngine>,
    tool_name: &str,
    args: &Value,
    session_key: &str,
    is_stdio: bool,
) -> Result<(String, Value)> {
    let started = Instant::now();
    let res = match CatchUnwindFuture(dispatch_tool_inner(
        engine,
        tool_name,
        args,
        session_key,
        is_stdio,
    ))
    .await
    {
        Ok(r) => r,
        Err(panic_payload) => {
            let msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unexpected internal panic".to_string()
            };
            Err(anyhow::anyhow!("internal acx tool panic in '{tool_name}': {msg}"))
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let mut st = engine.stats.lock();
    st.total_calls += 1;
    st.total_exec_ms += elapsed_ms;
    *st.calls_by_tool.entry(tool_name.to_string()).or_insert(0) += 1;
    *st.ms_by_tool.entry(tool_name.to_string()).or_insert(0) += elapsed_ms;
    match &res {
        Ok((txt, _)) => {
            st.total_resp_chars += txt.len() as u64;
        }
        Err(_) => {
            st.total_errors += 1;
        }
    }
    drop(st);
    res
}

async fn render_workspace_overview(engine: &AcxEngine, ws_root: &Path) -> String {
    let topo = build_workspace_topology(&engine.cache, ws_root);
    let git_st = run_short_command(ShortCommandInput {
        command: Some("git status -sb".to_string()),
        program: None,
        arguments: Vec::new(),
        shell: Some("auto".to_string()),
        cwd: ws_root.to_path_buf(),
        workspace_root: ws_root.to_path_buf(),
        timeout_secs: 5,
        full_output: false,
        max_output_chars: Some(2000),
        interactive: false,
    })
    .await
    .map(|o| o.text)
    .unwrap_or_default();
    format!(
        "Workspace -> {}\n{}\n[Git]\n{}",
        ws_root.display(),
        topo.trim_end(),
        git_st.trim_end()
    )
}

async fn dispatch_tool_inner(
    engine: &Arc<AcxEngine>,
    tool_name: &str,
    args: &Value,
    session_key: &str,
    is_stdio: bool,
) -> Result<(String, Value)> {
    match tool_name {
        "open_workspace" => {
            let raw = args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or(".");
            let base = engine.session_root(session_key);
            let canon = engine.access.authorize_path(raw, base.as_deref())?;
            if !canon.is_dir() {
                if let Some(suggested) = suggest_near_miss_dir(&engine.access, &canon) {
                    bail!(
                        "Workspace path '{}' is not an existing directory. Did you mean '{}'?",
                        canon.display(),
                        suggested.display()
                    );
                }
                bail!("Workspace path '{}' is not an existing directory", canon.display());
            }
            engine.set_session_root(session_key, canon.clone());
            let text = render_workspace_overview(engine, &canon).await;
            Ok((text, json!({ "root": canon.to_string_lossy() })))
        }

        "inspect" | "batch" => {
            let maybe_ops = args.get("ops").or_else(|| args.get("operations"));
            let hint = args
                .get("path")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    maybe_ops
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|it| it.get("path"))
                        .and_then(|v| v.as_str())
                });
            let ws_root = engine.resolve_root(session_key, hint, is_stdio)?;

            if let Some(ops_val) = maybe_ops {
                let norm = normalize_batch_ops(&ws_root, ops_val);
                let operations: Vec<BatchOperation> = serde_json::from_value(norm)
                    .context("invalid `ops` / `operations` array in batch/inspect")?;
                if operations.is_empty() {
                    let text = render_workspace_overview(engine, &ws_root).await;
                    return Ok((text, json!({ "stepCount": 0 })));
                }
                let max_chars = args
                    .get("maxTotalChars")
                    .or_else(|| args.get("maxChars"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let (text, steps) = execute_batch(
                    engine.cache.clone(),
                    engine.access.clone(),
                    ws_root,
                    operations,
                    max_chars,
                )
                .await?;
                return Ok((text, json!({ "stepCount": steps.len() })));
            }

            // Flat shorthand inside `inspect`:
            if let Some(pattern) = args.get("pattern").and_then(|v| v.as_str()) {
                return run_grep_call(engine, &ws_root, pattern, args);
            }
            if let Some(glob_pat) = args.get("glob").and_then(|v| v.as_str()) {
                let scope = args.get("path").and_then(|v| v.as_str());
                let (text, count) =
                    execute_glob(&engine.cache, &engine.access, &ws_root, glob_pat, scope)?;
                return Ok((text, json!({ "matches": count })));
            }
            if args.get("path").is_some() || args.get("paths").is_some() {
                return run_read_call(engine, &ws_root, args, session_key);
            }

            let text = render_workspace_overview(engine, &ws_root).await;
            Ok((text, json!({ "overview": true })))
        }

        "read" => {
            let hint = args
                .get("path")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    args.get("paths")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|it| {
                            it.as_str()
                                .or_else(|| it.get("path").and_then(|v| v.as_str()))
                        })
                });
            let ws_root = engine.resolve_root(session_key, hint, is_stdio)?;
            run_read_call(engine, &ws_root, args, session_key)
        }

        "grep" => {
            let pattern = args
                .get("pattern")
                .or_else(|| args.get("query"))
                .and_then(|v| v.as_str())
                .context("`pattern` is required")?;
            let hint = args.get("path").and_then(|v| v.as_str());
            let ws_root = engine.resolve_root(session_key, hint, is_stdio)?;
            run_grep_call(engine, &ws_root, pattern, args)
        }

        "glob" => {
            let pattern = args
                .get("pattern")
                .or_else(|| args.get("glob"))
                .and_then(|v| v.as_str())
                .context("`pattern` is required")?;
            let scope = args.get("path").and_then(|v| v.as_str());
            let ws_root = engine.resolve_root(session_key, scope, is_stdio)?;
            let (text, count) =
                execute_glob(&engine.cache, &engine.access, &ws_root, pattern, scope)?;
            Ok((text, json!({ "matches": count })))
        }

        "ls" => {
            let rel = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let ws_root = engine.resolve_root(session_key, Some(rel), is_stdio)?;
            let (text, count) = execute_ls(&engine.access, &ws_root, rel)?;
            Ok((text, json!({ "entries": count })))
        }

        "mutate" | "edit" | "write" | "apply_patch" => {
            let hint = args
                .get("path")
                .or_else(|| args.get("filePath"))
                .or_else(|| args.get("file_path"))
                .and_then(|v| v.as_str());
            let ws_root = engine.resolve_root(session_key, hint, is_stdio)?;

            let mut summary_text = if let Some(patch_str) = args.get("patch").and_then(|v| v.as_str()) {
                let (txt, files, _, _) = execute_apply_patch(
                    &engine.cache,
                    &engine.access,
                    &ws_root,
                    &engine.safety_dir,
                    patch_str,
                )?;
                let mut g = engine.seen_reads.lock();
                if let Some(m) = g.get_mut(session_key) {
                    for f in &files {
                        let key = normalize_seen_key(&engine.access, &ws_root, &f.path);
                        m.remove(&key);
                    }
                }
                txt
            } else if let Some(edits_val) = args.get("edits") {
                let path = hint.context("`path` is required with `edits`")?;
                let edits: Vec<EditReplacement> =
                    serde_json::from_value(edits_val.clone()).context("invalid `edits` array")?;
                let (txt, _, _) =
                    execute_edit(&engine.cache, &engine.access, &ws_root, path, &edits)?;
                if let Some(m) = engine.seen_reads.lock().get_mut(session_key) {
                    let key = normalize_seen_key(&engine.access, &ws_root, path);
                    m.remove(&key);
                }
                txt
            } else if args.get("oldText").is_some()
                || args.get("old_string").is_some()
                || args.get("oldString").is_some()
            {
                // Single-edit flat compatibility alias (matches Claude Code `Edit(file_path, old_string, new_string)`)
                let path = hint.context("`path` / `file_path` is required")?;
                let single: EditReplacement = serde_json::from_value(args.clone())
                    .context("invalid single edit (`oldText`/`old_string` and `newText`/`new_string` required)")?;
                let (txt, _, _) =
                    execute_edit(&engine.cache, &engine.access, &ws_root, path, &[single])?;
                if let Some(m) = engine.seen_reads.lock().get_mut(session_key) {
                    let key = normalize_seen_key(&engine.access, &ws_root, path);
                    m.remove(&key);
                }
                txt
            } else if let Some(content_str) = args.get("content").and_then(|v| v.as_str()) {
                let path = hint.context("`path` is required with `content`")?;
                let (txt, _) =
                    execute_write(&engine.cache, &engine.access, &ws_root, path, content_str)?;
                if let Some(m) = engine.seen_reads.lock().get_mut(session_key) {
                    let key = normalize_seen_key(&engine.access, &ws_root, path);
                    m.remove(&key);
                }
                txt
            } else {
                bail!("Provide `edits` (with `path`), `content` (with `path`), or `patch`");
            };

            let mut verify_ok = true;
            if let Some(vcmd) = args
                .get("verify")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let verify_timeout_secs = args
                    .get("verifyTimeoutMs")
                    .or_else(|| args.get("timeoutMs"))
                    .and_then(|v| v.as_u64())
                    .map(|ms| (ms / 1000).clamp(1, 300))
                    .unwrap_or(120);
                match run_verify_step(engine, &ws_root, vcmd, verify_timeout_secs).await {
                    Ok((vout, ok)) => {
                        summary_text.push_str(&vout);
                        verify_ok = ok;
                    }
                    Err(err) => {
                        summary_text.push_str(&format!(
                            "\n[verify `{vcmd}` failed to start]\nError: {err:#}"
                        ));
                        verify_ok = false;
                    }
                }
            }
            Ok((summary_text, json!({ "verifyOk": verify_ok })))
        }

        "exec" => {
            let cwd_hint = args
                .get("cwd")
                .or_else(|| args.get("workdir"))
                .or_else(|| args.get("workingDirectory"))
                .and_then(|v| v.as_str());
            let ws_root = engine.resolve_root(session_key, cwd_hint, is_stdio)?;

            if let Some(sid) = args.get("sessionId").and_then(|v| v.as_u64()) {
                let input = args
                    .get("input")
                    .or_else(|| args.get("chars"))
                    .and_then(|v| v.as_str());
                let wait_ms = args
                    .get("timeoutMs")
                    .or_else(|| args.get("yieldTimeMs"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5_000);
                let snap = engine
                    .sessions
                    .poll_or_control(session_key, sid as u32, input, wait_ms, 24_000)
                    .await?;
                engine.cache.bump_external_gen();
                if !snap.running {
                    engine.cache.invalidate_tree_for(&ws_root);
                }
                let (distilled, saved) = distill_dev_output(&snap.output);
                engine.stats.lock().distilled_chars_saved += saved as u64;
                let status = if snap.running {
                    format!("[sessionId={} · running · {} ms]", snap.session_id, snap.wall_time_ms)
                } else {
                    format!(
                        "[sessionId={} · exited={:?} · {} ms]",
                        snap.session_id, snap.exit_code, snap.wall_time_ms
                    )
                };
                return Ok((
                    format!("{status}\n{distilled}"),
                    json!({ "sessionId": snap.session_id, "running": snap.running, "exitCode": snap.exit_code }),
                ));
            }

            let cwd = match cwd_hint.map(str::trim).filter(|s| !s.is_empty()) {
                Some(rel) => engine.access.authorize_path(rel, Some(&ws_root))?,
                None => engine
                    .access
                    .authorize_path(&ws_root.to_string_lossy(), None)?,
            };
            let cmd_str = args
                .get("cmd")
                .or_else(|| args.get("command"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let program = args
                .get("program")
                .and_then(|v| v.as_str())
                .map(String::from);
            let prog_args: Vec<String> = args
                .get("args")
                .or_else(|| args.get("arguments"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let shell = args
                .get("shell")
                .and_then(|v| v.as_str())
                .map(String::from);
            let background = args
                .get("background")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if background {
                let raw_cmd = cmd_str.context("`cmd` is required when `background: true`")?;
                let wait_ms = args
                    .get("timeoutMs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2_000);
                let snap = engine
                    .sessions
                    .start_command(
                        session_key,
                        &ws_root,
                        &cwd,
                        &raw_cmd,
                        shell.as_deref(),
                        wait_ms,
                        24_000,
                        false,
                    )
                    .await?;
                engine.cache.bump_external_gen();
                if !snap.running {
                    engine.cache.invalidate_tree_for(&ws_root);
                }
                let (distilled, saved) = distill_dev_output(&snap.output);
                engine.stats.lock().distilled_chars_saved += saved as u64;
                return Ok((
                    format!(
                        "[sessionId={} · running={} · exit={:?} · {} ms]\n{distilled}",
                        snap.session_id, snap.running, snap.exit_code, snap.wall_time_ms
                    ),
                    json!({ "sessionId": snap.session_id, "running": snap.running, "exitCode": snap.exit_code }),
                ));
            }

            let timeout_secs = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .map(|ms| (ms / 1000).clamp(1, 300))
                .unwrap_or(90);

            let res = run_short_command(ShortCommandInput {
                command: cmd_str,
                program,
                arguments: prog_args,
                shell,
                cwd,
                workspace_root: ws_root.clone(),
                timeout_secs,
                full_output: false,
                max_output_chars: Some(24_000),
                interactive: false,
            })
            .await?;
            engine.cache.bump_external_gen();
            engine.cache.invalidate_tree_for(&ws_root);

            let (mut out_text, saved) = distill_dev_output(&res.text);
            engine.stats.lock().distilled_chars_saved += saved as u64;
            if res.exit_code != Some(0) {
                out_text.push_str(&extract_diagnostic_slices(
                    &engine.cache,
                    &engine.access,
                    &ws_root,
                    &res.text,
                ));
            }
            Ok((out_text, json!({ "exitCode": res.exit_code })))
        }

        other => bail!("Unknown tool '{other}' for profile '{}'", engine.profile.as_str()),
    }
}

fn run_grep_call(
    engine: &AcxEngine,
    ws_root: &Path,
    pattern: &str,
    args: &Value,
) -> Result<(String, Value)> {
    let scope = args.get("path").and_then(|v| v.as_str());
    let include = args.get("include").and_then(|v| v.as_str());
    let opts = GrepOptions {
        context_lines: args
            .get("context")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize,
        max_matches: args
            .get("maxMatches")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize),
        max_chars: args
            .get("maxChars")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize),
        ignore_case: args
            .get("ignoreCase")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        files_only: args
            .get("filesOnly")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let (text, matches, files) = execute_grep_with_options(
        &engine.cache,
        &engine.access,
        ws_root,
        pattern,
        scope,
        include,
        opts,
    )?;
    Ok((text, json!({ "matches": matches, "files": files })))
}

fn normalize_seen_key(access: &DirectoryAccessPolicy, ws_root: &Path, raw_path: &str) -> String {
    match access.authorize_path(raw_path, Some(ws_root)) {
        Ok(canon) => canon.to_string_lossy().to_string(),
        Err(_) => raw_path.trim().replace('\\', "/"),
    }
}

fn parse_file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.trim();
    if let Some(rest) = raw.strip_prefix("file:///") {
        let decoded = rest.replace("%20", " ");
        #[cfg(windows)]
        {
            let p = PathBuf::from(decoded.replace('/', "\\"));
            if p.exists() {
                return Some(p);
            }
        }
        #[cfg(not(windows))]
        {
            let p = PathBuf::from(format!("/{decoded}"));
            if p.exists() {
                return Some(p);
            }
        }
    } else if !raw.is_empty() {
        let p = PathBuf::from(raw);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn run_read_call(
    engine: &AcxEngine,
    ws_root: &Path,
    args: &Value,
    session_key: &str,
) -> Result<(String, Value)> {
    let mode = parse_read_mode(args.get("mode").and_then(|v| v.as_str()));
    let symbol = args
        .get("symbol")
        .and_then(|v| v.as_str())
        .map(String::from);
    let start_line = args
        .get("startLine")
        .or_else(|| args.get("offset"))
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let end_line = args
        .get("endLine")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let limit = match (start_line, end_line, args.get("limit").and_then(|v| v.as_u64())) {
        (_, _, Some(l)) => Some(l as usize),
        (Some(s), Some(e), None) if e >= s => Some(e - s + 1),
        (None, Some(e), None) => Some(e),
        _ => None,
    };
    let fresh = args
        .get("fresh")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || (args.get("dedup").and_then(|v| v.as_bool()) == Some(false));
    let mode = if fresh && args.get("mode").is_none() {
        Some(ReadMode::Content)
    } else {
        mode
    };

    let mut targets = Vec::new();
    if let Some(arr) = args.get("paths").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p_str) = item.as_str() {
                targets.push(ReadTarget {
                    path: p_str.to_string(),
                    offset: start_line,
                    limit,
                    mode,
                    symbol: symbol.clone(),
                    max_chars: None,
                    known_sha256: None,
                });
            } else if let Ok(t) = serde_json::from_value::<ReadTarget>(item.clone()) {
                targets.push(t);
            }
        }
    } else if let Some(p_str) = args
        .get("path")
        .or_else(|| args.get("filePath"))
        .or_else(|| args.get("file_path"))
        .and_then(|v| v.as_str())
    {
        if p_str.trim().is_empty() || p_str.trim() == "." {
            let (text, count) = execute_ls(&engine.access, ws_root, ".")?;
            return Ok((text, json!({ "entries": count })));
        }
        let target_canon = engine.access.authorize_path(p_str, Some(ws_root))?;
        if target_canon.is_dir() {
            let (text, count) = execute_ls(&engine.access, ws_root, p_str)?;
            return Ok((text, json!({ "entries": count })));
        }
        targets.push(ReadTarget {
            path: p_str.to_string(),
            offset: start_line,
            limit,
            mode,
            symbol,
            max_chars: None,
            known_sha256: None,
        });
    } else {
        bail!("Provide `path` or `paths`");
    }

    // Populate `known_sha256` for full-file repeat reads in the same session unless `fresh: true`
    // or the seen entry has expired (10-minute TTL guards against post-compaction stale stubs).
    const SEEN_READ_TTL: std::time::Duration = std::time::Duration::from_secs(600);
    if !fresh {
        let g = engine.seen_reads.lock();
        if let Some(seen_map) = g.get(session_key) {
            for t in &mut targets {
                if t.known_sha256.is_none()
                    && t.offset.is_none()
                    && t.limit.is_none()
                    && t.symbol.is_none()
                    && matches!(t.mode, None | Some(ReadMode::Auto) | Some(ReadMode::Content))
                {
                    let key = normalize_seen_key(&engine.access, ws_root, &t.path);
                    if let Some((prev_sha, seen_at)) = seen_map.get(&key) {
                        if seen_at.elapsed() < SEEN_READ_TTL {
                            t.known_sha256 = Some(prev_sha.clone());
                        }
                    }
                }
            }
        }
    }

    let max_chars = args
        .get("maxChars")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let res = execute_read(&engine.cache, &engine.access, ws_root, &targets, max_chars)?;

    {
        const MAX_SEEN_READ_SESSIONS: usize = 128;
        const MAX_SEEN_READS_PER_SESSION: usize = 2_048;

        let mut g = engine.seen_reads.lock();
        if !g.contains_key(session_key) && g.len() >= MAX_SEEN_READ_SESSIONS {
            let evict_keys: Vec<String> = g
                .keys()
                .filter(|k| k.as_str() != "stdio")
                .take(MAX_SEEN_READ_SESSIONS / 2)
                .cloned()
                .collect();
            for k in evict_keys {
                g.remove(&k);
            }
        }
        let seen_map = g.entry(session_key.to_string()).or_default();
        if seen_map.len() >= MAX_SEEN_READS_PER_SESSION {
            seen_map.clear();
        }
        for f in &res.files {
            if f.mode_used == "unchanged_stub" {
                engine.stats.lock().dedup_stubs_emitted += 1;
            } else if f.mode_used == "content"
                && !f.truncated
                && f.start_line == 1
                && f.end_line >= f.total_lines
            {
                let key = normalize_seen_key(&engine.access, ws_root, &f.path);
                seen_map.insert(key, (f.sha256.clone(), std::time::Instant::now()));
            }
        }
    }

    Ok((res.text, json!({ "fileCount": res.files.len() })))
}

pub async fn handle_jsonrpc_message(
    engine: &Arc<AcxEngine>,
    msg: &Value,
    session_key: &str,
    is_stdio: bool,
) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");

    // Notifications (no `id` or `notifications/*` method) MUST yield no response frame
    if method.starts_with("notifications/") {
        return None;
    }
    let req_id = id?;

    match method {
        "initialize" => {
            engine.seen_reads.lock().remove(session_key);
            engine.session_roots.lock().remove(session_key);
            if !engine.explicit_root && engine.session_root(session_key).is_none() {
                let init_root = msg
                    .pointer("/params/rootPath")
                    .and_then(|v| v.as_str())
                    .and_then(parse_file_uri_to_path)
                    .or_else(|| {
                        msg.pointer("/params/rootUri")
                            .and_then(|v| v.as_str())
                            .and_then(parse_file_uri_to_path)
                    })
                    .or_else(|| {
                        msg.pointer("/params/workspaceFolders/0/uri")
                            .and_then(|v| v.as_str())
                            .and_then(parse_file_uri_to_path)
                    });
                if let Some(dir) = init_root {
                    if dir.is_dir() {
                        if let Ok(canon) = engine
                            .access
                            .authorize_path(&dir.to_string_lossy(), None)
                        {
                            engine.set_session_root(session_key, canon);
                        }
                    }
                }
            }
            let proto = msg
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26");
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "acx",
                        "title": "acxio — Agent Context I/O",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": engine.profile.instructions(),
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": engine.profile.tools()
            }
        })),
        "tools/call" => {
            let tool_name = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(engine, tool_name, &args, session_key, is_stdio).await {
                Ok((text, meta)) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": false,
                        "_meta": { "acx/meta": meta }
                    }
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("Error: {err:#}") }],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

pub fn run_stdio_server(engine: Arc<AcxEngine>) -> Result<()> {
    let _mcp_lease = crate::hooks::McpLivenessLease::acquire_in(None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let session_key = "stdio".to_string();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = rt.block_on(handle_jsonrpc_message(&engine, &parsed, &session_key, true))
        {
            let serialized = serde_json::to_string(&resp)?;
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn build_http_router(engine: Arc<AcxEngine>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(http_mcp_post)
                .get(http_mcp_get)
                .delete(http_mcp_delete)
                .options(http_mcp_options),
        )
        .route("/healthz", get(http_healthz))
        .route("/statsz", get(http_statsz))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(engine)
}

fn attach_loopback_cors_headers(req_headers: &HeaderMap, resp: &mut Response) {
    if let Some(origin) = req_headers.get("origin").and_then(|v| v.to_str().ok()) {
        if is_loopback_origin(origin) {
            if let Ok(hv) = origin.parse() {
                resp.headers_mut().insert("access-control-allow-origin", hv);
            }
            resp.headers_mut().insert(
                "access-control-allow-methods",
                "POST, GET, DELETE, OPTIONS".parse().unwrap(),
            );
            resp.headers_mut().insert(
                "access-control-allow-headers",
                "content-type, authorization, mcp-session-id".parse().unwrap(),
            );
            resp.headers_mut().insert(
                "access-control-expose-headers",
                "mcp-session-id".parse().unwrap(),
            );
        }
    }
}

async fn http_mcp_options(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
) -> Response {
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        if !is_loopback_host(host) {
            return (StatusCode::FORBIDDEN, "Forbidden Host header (loopback only)").into_response();
        }
    }
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if !is_loopback_origin(origin) {
            return (StatusCode::FORBIDDEN, "Forbidden cross-origin request").into_response();
        }
    }
    let _ = engine;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_loopback_cors_headers(&headers, &mut resp);
    resp
}

async fn http_healthz(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = validate_http_security(&headers, &engine, false) {
        return resp;
    }
    axum::Json(engine.stats_snapshot()).into_response()
}

async fn http_statsz(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = validate_http_security(&headers, &engine, false) {
        return resp;
    }
    axum::Json(engine.stats_snapshot()).into_response()
}

async fn http_mcp_get(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = validate_http_security(&headers, &engine, false) {
        return resp;
    }
    let mut resp = (StatusCode::METHOD_NOT_ALLOWED, "Use POST /mcp").into_response();
    attach_loopback_cors_headers(&headers, &mut resp);
    resp
}

async fn http_mcp_delete(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = validate_http_security(&headers, &engine, false) {
        return resp;
    }
    if let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        engine.seen_reads.lock().remove(sid);
        engine.session_roots.lock().remove(sid);
        engine.sessions.terminate_owner(sid);
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_loopback_cors_headers(&headers, &mut resp);
    resp
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        diff |= (av ^ bv) as usize;
    }
    diff == 0
}

fn is_loopback_host(raw: &str) -> bool {
    let h = raw.trim().to_ascii_lowercase();
    let host_only = if h.starts_with('[') {
        h.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        h.split(':').next().unwrap_or("")
    };
    matches!(host_only, "127.0.0.1" | "localhost" | "::1")
}

fn is_loopback_origin(raw: &str) -> bool {
    let o = raw.trim().to_ascii_lowercase();
    let rest = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"));
    let Some(authority) = rest.and_then(|r| r.split('/').next()) else {
        return false;
    };
    is_loopback_host(authority)
}

fn validate_http_security(
    headers: &HeaderMap,
    engine: &AcxEngine,
    require_json_content_type: bool,
) -> std::result::Result<(), Response> {
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        if !is_loopback_host(host) {
            return Err((StatusCode::FORBIDDEN, "Forbidden Host header (loopback only)").into_response());
        }
    }
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if !is_loopback_origin(origin) {
            return Err((StatusCode::FORBIDDEN, "Forbidden cross-origin request").into_response());
        }
    }
    if require_json_content_type {
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ct.contains("application/json") {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json",
            )
                .into_response());
        }
    }
    if let Some(expected) = engine.http_token.lock().as_deref() {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let provided = auth.strip_prefix("Bearer ").unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Err((StatusCode::UNAUTHORIZED, "Invalid or missing Bearer token").into_response());
        }
    }
    Ok(())
}

async fn http_mcp_post(
    State(engine): State<Arc<AcxEngine>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = validate_http_security(&headers, &engine, true) {
        return resp;
    }
    if body.len() > MAX_HTTP_BODY_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "Request body exceeds 4 MiB limit").into_response();
    }

    let sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| format!("sess-{}", uuid::Uuid::new_v4().simple()));

    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
    };

    let resp_opt = if let Some(arr) = payload.as_array() {
        let mut out = Vec::new();
        for item in arr {
            if let Some(r) = handle_jsonrpc_message(&engine, item, &sid, false).await {
                out.push(r);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(Value::Array(out))
        }
    } else {
        handle_jsonrpc_message(&engine, &payload, &sid, false).await
    };

    let mut resp = match resp_opt {
        Some(val) => {
            let mut r = axum::Json(val).into_response();
            if let Ok(hv) = sid.parse() {
                r.headers_mut().insert("mcp-session-id", hv);
            }
            r
        }
        None => {
            let mut r = StatusCode::ACCEPTED.into_response();
            if let Ok(hv) = sid.parse() {
                r.headers_mut().insert("mcp-session-id", hv);
            }
            r
        }
    };
    attach_loopback_cors_headers(&headers, &mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_infers_omitted_op_from_item_shape() {
        let root = std::env::current_dir().expect("cwd");
        let raw = json!([
            { "pattern": "WorkspaceCache", "path": "src/cache.rs", "maxMatches": 10 },
            { "glob": "src/*.rs" },
            { "path": "Cargo.toml", "startLine": 1, "endLine": 10 },
            { "path": "src" },
            { "cmd": "cargo --version" }
        ]);
        let norm = normalize_batch_ops(&root, &raw);
        let arr = norm.as_array().expect("array");
        assert_eq!(arr[0]["op"], "grep");
        assert_eq!(arr[1]["op"], "glob");
        assert_eq!(arr[1]["pattern"], "src/*.rs");
        assert_eq!(arr[2]["op"], "read");
        assert_eq!(arr[3]["op"], "ls");
        assert_eq!(arr[4]["op"], "cmd");
        assert_eq!(arr[4]["command"], "cargo --version");
    }

    #[tokio::test]
    async fn skeleton_read_does_not_poison_seen_reads_and_mutate_invalidates_normalized_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let file = src_dir.join("demo.rs");
        std::fs::write(
            &file,
            "pub fn alpha(x: i32) -> i32 {\n    let a = x + 1;\n    let b = a + 2;\n    let c = b + 3;\n    let d = c + 4;\n    d\n}\n",
        )
        .unwrap();

        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            Some(tmp.path().to_path_buf()),
            tmp.path().join(".acx-state"),
        )
        .unwrap();

        // 1. Skeleton read must NOT mark the file as fully read
        let (skel_text, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "src/demo.rs", "mode": "skeleton" }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(skel_text.contains("skeleton") || skel_text.contains("alpha"));

        // 2. Subsequent content read must return full content, NOT unchanged_stub
        let (content_text, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "src/demo.rs", "mode": "content" }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(content_text.contains("let c = b + 3;"));
        assert!(!content_text.contains("UNCHANGED"));

        // 3. Repeat full read via `./src/demo.rs` SHOULD deduplicate using canonical key
        let (dedup_text, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "./src/demo.rs" }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(dedup_text.contains("UNCHANGED") || dedup_text.contains("unchanged"));

        // 4. Mutating via absolute path must invalidate the seen_reads entry
        let _ = dispatch_tool(
            &engine,
            "mutate",
            &json!({
                "path": file.to_string_lossy(),
                "edits": [{ "oldText": "let c = b + 3;", "newText": "let c = b + 30;" }]
            }),
            "s1",
            true,
        )
        .await
        .unwrap();

        let (after_mut, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "src/demo.rs" }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(after_mut.contains("let c = b + 30;"));
    }

    #[tokio::test]
    async fn global_mode_rebinds_active_root_on_cross_repo_absolute_path() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_a = tmp.path().join("repo_a");
        let repo_b = tmp.path().join("repo_b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();
        let file_a = repo_a.join("a.txt");
        let file_b = repo_b.join("b.txt");
        std::fs::write(&file_a, "hello from A\n").unwrap();
        std::fs::write(&file_b, "hello from B\n").unwrap();

        // No explicit --root (simulates `--global` MCP startup)
        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            None,
            tmp.path().join(".acx-state"),
        )
        .unwrap();

        let (txt_a, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": file_a.to_string_lossy() }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(txt_a.contains("hello from A"));
        assert_eq!(
            engine.session_root("s1"),
            Some(canonicalize_clean(&repo_a).unwrap())
        );

        // Passing an absolute path inside repo_b on session s1 rebinds s1 cleanly
        let (txt_b, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": file_b.to_string_lossy() }),
            "s1",
            true,
        )
        .await
        .unwrap();
        assert!(txt_b.contains("hello from B"));
        assert_eq!(
            engine.session_root("s1"),
            Some(canonicalize_clean(&repo_b).unwrap())
        );
    }

    #[test]
    fn http_security_blocks_dns_rebinding_csrf_and_wrong_token() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            None,
            tmp.path().join(".acx-state"),
        )
        .unwrap();
        *engine.http_token.lock() = Some("secret-123".to_string());

        // Evil Host (DNS rebinding) -> 403
        let mut h_host = HeaderMap::new();
        h_host.insert("host", "evil.example.com:18765".parse().unwrap());
        h_host.insert("content-type", "application/json".parse().unwrap());
        h_host.insert("authorization", "Bearer secret-123".parse().unwrap());
        assert_eq!(
            validate_http_security(&h_host, &engine, true)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Evil Origin (CSRF from browser tab) -> 403
        let mut h_orig = HeaderMap::new();
        h_orig.insert("host", "127.0.0.1:18765".parse().unwrap());
        h_orig.insert("origin", "https://attacker.site".parse().unwrap());
        h_orig.insert("content-type", "application/json".parse().unwrap());
        h_orig.insert("authorization", "Bearer secret-123".parse().unwrap());
        assert_eq!(
            validate_http_security(&h_orig, &engine, true)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        // text/plain simple CORS POST -> 415
        let mut h_ct = HeaderMap::new();
        h_ct.insert("host", "127.0.0.1:18765".parse().unwrap());
        h_ct.insert("content-type", "text/plain".parse().unwrap());
        h_ct.insert("authorization", "Bearer secret-123".parse().unwrap());
        assert_eq!(
            validate_http_security(&h_ct, &engine, true)
                .unwrap_err()
                .status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // Missing token -> 401
        let mut h_noauth = HeaderMap::new();
        h_noauth.insert("host", "127.0.0.1:18765".parse().unwrap());
        h_noauth.insert("content-type", "application/json".parse().unwrap());
        assert_eq!(
            validate_http_security(&h_noauth, &engine, true)
                .unwrap_err()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Valid loopback JSON + Bearer token -> Ok
        h_noauth.insert("authorization", "Bearer secret-123".parse().unwrap());
        assert!(validate_http_security(&h_noauth, &engine, true).is_ok());

        // Constant-time comparison correctness
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret-123", b"secret-12"));
    }

    #[tokio::test]
    async fn exec_background_sessions_are_isolated_per_mcp_session() {
        let dir = tempfile::tempdir().unwrap();
        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            Some(dir.path().to_path_buf()),
            dir.path().join(".acx-state"),
        )
        .unwrap();

        let sleep_cmd = if cfg!(windows) {
            "ping -n 6 127.0.0.1 >nul"
        } else {
            "sleep 5"
        };

        let (_, meta) = dispatch_tool(
            &engine,
            "exec",
            &json!({ "cmd": sleep_cmd, "background": true, "timeoutMs": 300 }),
            "sess-alpha",
            false,
        )
        .await
        .unwrap();
        let sid = meta["sessionId"].as_u64().unwrap();

        // Another session must not be able to poll or kill sess-alpha's job
        let cross = dispatch_tool(
            &engine,
            "exec",
            &json!({ "sessionId": sid, "input": "\u{0003}" }),
            "sess-beta",
            false,
        )
        .await;
        assert!(cross.is_err(), "cross-session exec access must be rejected");

        // Owner session cleanup terminates the job
        assert_eq!(engine.sessions.terminate_owner("sess-alpha"), 1);
        assert_eq!(engine.sessions.running_count(), 0);
    }

    #[tokio::test]
    async fn limited_read_does_not_poison_seen_reads_and_notifications_never_reply() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("ten.txt");
        let content: String = (1..=10).map(|i| format!("line_{i}\n")).collect();
        std::fs::write(&file, content).unwrap();

        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            Some(tmp.path().to_path_buf()),
            tmp.path().join(".acx-state"),
        )
        .unwrap();

        // 1. Partial `limit: 3` read from line 1 must NOT mark the whole 10-line file as read
        let (part, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "ten.txt", "limit": 3 }),
            "s-partial",
            true,
        )
        .await
        .unwrap();
        assert!(part.contains("line_1") && !part.contains("line_10"));

        // 2. Subsequent full read MUST return all 10 lines, NOT an `unchanged` stub
        let (full, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "ten.txt" }),
            "s-partial",
            true,
        )
        .await
        .unwrap();
        assert!(
            full.contains("line_10") && !full.contains("identical to prior read"),
            "full read after partial read was poisoned: {full}"
        );

        // 3. Third full read now legitimately deduplicates
        let (dedup, _) = dispatch_tool(
            &engine,
            "read",
            &json!({ "path": "ten.txt" }),
            "s-partial",
            true,
        )
        .await
        .unwrap();
        assert!(dedup.contains("unchanged"));

        // 4. `notifications/*` must never emit a response frame even if `id: null` is sent
        let notif = json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "notifications/initialized"
        });
        assert!(handle_jsonrpc_message(&engine, &notif, "s-partial", true).await.is_none());
    }

    #[tokio::test]
    async fn out_of_scope_workspace_root_blocks_grep_glob_ls_and_exec() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.rs"), "pub fn OutOfScopeFn() {}\n").unwrap();

        let state_dir = tmp.path().join(".acx-state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let allowed_canon = canonicalize_clean(&allowed).unwrap();
        save_directory_access_toml(
            &state_dir.join("access.toml"),
            AccessMode::Selected,
            &[allowed_canon.to_string_lossy().to_string()],
        )
        .unwrap();

        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Granular10,
            Some(outside.clone()),
            state_dir,
        )
        .unwrap();

        assert!(dispatch_tool(&engine, "grep", &json!({ "pattern": "OutOfScopeFn" }), "s1", true).await.is_err());
        assert!(dispatch_tool(&engine, "glob", &json!({ "pattern": "*.rs" }), "s1", true).await.is_err());
        assert!(dispatch_tool(&engine, "ls", &json!({}), "s1", true).await.is_err());
        assert!(dispatch_tool(&engine, "exec", &json!({ "cmd": "pwd" }), "s1", true).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_sessions_isolate_workspace_roots_and_exec_bumps_cache_gen() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_a = tmp.path().join("repo_a");
        let repo_b = tmp.path().join("repo_b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();
        std::fs::write(repo_a.join("shared.txt"), "alpha_orig\n").unwrap();
        std::fs::write(repo_b.join("shared.txt"), "beta_orig\n").unwrap();

        let engine = AcxEngine::new_with_state_dir(
            SurfaceProfile::Lean5,
            None,
            tmp.path().join(".acx-state"),
        )
        .unwrap();

        // Session A binds to repo_a
        dispatch_tool(
            &engine,
            "open_workspace",
            &json!({ "path": repo_a.to_string_lossy() }),
            "sess-a",
            false,
        )
        .await
        .unwrap();

        // Session B reads an absolute file in repo_b (auto-binding sess-b to repo_b)
        let (b_read, _) = dispatch_tool(
            &engine,
            "inspect",
            &json!({ "path": repo_b.join("shared.txt").to_string_lossy() }),
            "sess-b",
            false,
        )
        .await
        .unwrap();
        assert!(b_read.contains("beta_orig"));

        // Session A relative mutate MUST still write into repo_a/shared.txt, NOT repo_b!
        dispatch_tool(
            &engine,
            "mutate",
            &json!({
                "path": "shared.txt",
                "oldText": "alpha_orig",
                "newText": "alpha_updated"
            }),
            "sess-a",
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(repo_a.join("shared.txt")).unwrap(),
            "alpha_updated\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo_b.join("shared.txt")).unwrap(),
            "beta_orig\n"
        );

        // DELETE /mcp for sess-b removes sess-b's session root without disturbing sess-a
        let mut del_headers = HeaderMap::new();
        del_headers.insert("host", "127.0.0.1:41937".parse().unwrap());
        del_headers.insert("mcp-session-id", "sess-b".parse().unwrap());
        let del_resp = http_mcp_delete(State(engine.clone()), del_headers).await;
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
        assert!(engine.session_root("sess-b").is_none());
        assert_eq!(
            engine.session_root("sess-a"),
            Some(canonicalize_clean(&repo_a).unwrap())
        );

        // Pre-cache an ignored/unwatched file via read, modify it via `exec`, and verify `grep` sees fresh bytes immediately
        std::fs::write(repo_a.join(".gitignore"), "gen_note.rs\n").unwrap();
        let gen_file = repo_a.join("gen_note.rs");
        std::fs::write(&gen_file, "pub fn state_v1() {}\n").unwrap();
        dispatch_tool(
            &engine,
            "inspect",
            &json!({ "path": "gen_note.rs" }),
            "sess-a",
            false,
        )
        .await
        .unwrap();
        let rewrite_cmd = if cfg!(windows) {
            "cmd /c \"echo pub fn state_v2() {} > gen_note.rs\""
        } else {
            "printf 'pub fn state_v2() {}\\n' > gen_note.rs"
        };
        dispatch_tool(
            &engine,
            "exec",
            &json!({ "cmd": rewrite_cmd }),
            "sess-a",
            false,
        )
        .await
        .unwrap();
        let (grep_after, _) = dispatch_tool(
            &engine,
            "inspect",
            &json!({ "pattern": "state_v2", "path": "gen_note.rs" }),
            "sess-a",
            false,
        )
        .await
        .unwrap();
        assert!(
            grep_after.contains("state_v2"),
            "expected post-exec grep to invalidate cached entry: {grep_after}"
        );
    }
}
