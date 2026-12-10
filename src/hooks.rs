//! Non-destructive multi-harness installer (`acx install` / `acx uninstall` / `acx status`),
//! config renderer (`acx init`), and `<2 ms` Fail-Open `PreToolUse` enforcement hook
//! (`acx hook pre-tool-use`) supporting Claude Code, OpenCode, OpenAI Codex, Google Antigravity (`agy`), Cursor, and DSH.

use crate::atomic_fs::write_atomic_str;
use crate::profiles::SurfaceProfile;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    Allow,
    Block { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookWireFormat {
    ClaudeExit2,
    CodexJson,
    AntigravityJson,
    CursorJson,
}

impl HookWireFormat {
    pub fn detect(explicit: Option<&str>, payload: &Value) -> Self {
        match explicit.map(|s| s.trim().to_ascii_lowercase()) {
            Some(ref s) if s == "antigravity" || s == "agy" => Self::AntigravityJson,
            Some(ref s) if s == "cursor" => Self::CursorJson,
            Some(ref s) if s == "codex" => Self::CodexJson,
            Some(ref s) if s == "claude" => Self::ClaudeExit2,
            _ => {
                if payload.get("toolCall").is_some() || payload.get("workspacePaths").is_some() {
                    Self::AntigravityJson
                } else if payload.get("hook_event_name").is_some()
                    && (payload.get("workspace_roots").is_some()
                        || payload.get("conversation_id").is_some())
                {
                    Self::CursorJson
                } else {
                    Self::ClaudeExit2
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallScope {
    Project,
    Global,
}

impl InstallScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Global => "global",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct InstallManifest {
    entries: BTreeMap<String, ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestEntry {
    agent: String,
    scope: String,
    target_path: String,
    profile: String,
    existed_before: bool,
    #[serde(default)]
    hooks_existed_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_tools_value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_codex_features: Option<BTreeMap<String, Option<bool>>>,
}

const OPENCODE_MANAGED_TOOL_KEYS: &[&str] = &[
    "bash", "execute", "read", "edit", "write", "grep", "glob", "list", "patch",
];

const CODEX_MANAGED_FEATURE_KEYS: &[(&str, bool)] = &[
    ("shell_tool", false),
    ("unified_exec", false),
    ("hooks", true),
];

const ANTIGRAVITY_PRETOOL_MATCHER: &str = "read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name|list_dir|write_to_file|replace_file_content|multi_replace_file_content|edit_file|run_command|run_shell_command";

/// RAII lease file registering a live `acx mcp` or `acx serve` process so `acx hook pre-tool-use`
/// can verify the MCP server is alive and automatically Fail-Open if the server crashed or never started.
pub struct McpLivenessLease {
    path: PathBuf,
}

impl McpLivenessLease {
    pub fn acquire_in(state_dir_override: Option<&Path>) -> Option<Self> {
        let base = match state_dir_override {
            Some(p) => p.to_path_buf(),
            None => resolve_acx_state_dir(None).ok()?,
        };
        let leases_dir = base.join("leases");
        fs::create_dir_all(&leases_dir).ok()?;
        let pid = std::process::id();
        let path = leases_dir.join(format!("mcp-{pid}.lease"));
        let _ = write_atomic_str(&path, &format!("{pid}\n"));
        Some(Self { path })
    }
}

impl Drop for McpLivenessLease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let mut code: u32 = 0;
            let alive = GetExitCodeProcess(handle, &mut code).is_ok() && code == STILL_ACTIVE;
            let _ = CloseHandle(handle);
            alive
        }
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        let rc = unsafe { kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM (1) means the process exists but belongs to another UID
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
}

/// Returns `true` if at least one local `acx mcp` / `acx serve` process currently holds a live PID lease.
/// Automatically prunes stale lease files left behind by crashed processes.
pub fn has_live_mcp_server(state_dir_override: Option<&Path>) -> bool {
    let base = match state_dir_override {
        Some(p) => p.to_path_buf(),
        None => match resolve_acx_state_dir(None) {
            Ok(p) => p,
            Err(_) => return false,
        },
    };
    let leases_dir = base.join("leases");
    let Ok(rd) = fs::read_dir(&leases_dir) else {
        return false;
    };
    let mut alive_found = false;
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(pid_str) = fname
            .strip_prefix("mcp-")
            .and_then(|s| s.strip_suffix(".lease"))
        else {
            continue;
        };
        if let Ok(pid) = pid_str.parse::<u32>() {
            if is_pid_alive(pid) {
                alive_found = true;
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
    alive_found
}

/// Returns true if runtime bypass (`ACX_DISABLE=1`, `ACX_BYPASS=1`, or `.no-acx` marker file) is active.
fn is_runtime_bypass_active(payload: &Value) -> bool {
    for var in ["ACX_DISABLE", "ACX_BYPASS"] {
        if let Ok(v) = std::env::var(var) {
            let t = v.trim();
            if t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes") {
                return true;
            }
        }
    }
    let cwd = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .or_else(|| {
            payload
                .pointer("/workspacePaths/0")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
        })
        .or_else(|| {
            payload
                .pointer("/workspace_roots/0")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
        })
        .or_else(|| std::env::current_dir().ok());
    if let Some(dir) = cwd {
        if dir.join(".no-acx").exists() {
            return true;
        }
    }
    false
}

fn extract_tool_name(payload: &Value) -> &str {
    if let Some(name) = payload
        .get("tool_name")
        .or_else(|| payload.pointer("/toolCall/name"))
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("tool"))
        .and_then(|v| v.as_str())
    {
        return name;
    }
    match payload.get("hook_event_name").and_then(|v| v.as_str()) {
        Some("beforeShellExecution") => "Shell",
        Some("beforeReadFile") => "Read",
        _ => "",
    }
}

fn extract_file_path(payload: &Value) -> &str {
    for ptr in [
        "/tool_input/file_path",
        "/tool_input/path",
        "/file_path",
        "/path",
        "/toolCall/args/AbsolutePath",
        "/toolCall/args/TargetFile",
        "/toolCall/args/file_path",
        "/toolCall/args/filePath",
        "/toolCall/args/path",
        "/input/file_path",
        "/input/path",
    ] {
        if let Some(s) = payload.pointer(ptr).and_then(|v| v.as_str()) {
            return s;
        }
    }
    ""
}

fn extract_shell_command(payload: &Value) -> &str {
    for ptr in [
        "/tool_input/command",
        "/tool_input/cmd",
        "/command",
        "/toolCall/args/CommandLine",
        "/toolCall/args/command",
        "/toolCall/args/cmd",
        "/input/command",
        "/input/cmd",
    ] {
        if let Some(s) = payload.pointer(ptr).and_then(|v| v.as_str()) {
            return s;
        }
    }
    ""
}

/// Evaluates a Claude Code / Codex / Google Antigravity / Cursor `PreToolUse` hook JSON payload.
/// - Immediately Fail-Opens (`Allow`) when `ACX_DISABLE=1` or `.no-acx` is present.
/// - Allows multimodal media reads (`.png`, `.webp`, `.exr`, `.pdf`, etc.), operational commands
///   (`docker`, `kubectl`, `ssh`, `gh`, `git push`, etc.), and any command carrying `# allow-shell`.
/// - Redirects stock local file/search/mutation/build tools to in-RAM `acx` primitives.
pub fn evaluate_pre_tool_use(payload: &Value, profile: SurfaceProfile) -> HookDecision {
    if is_runtime_bypass_active(payload) {
        return HookDecision::Allow;
    }

    let raw_tool = extract_tool_name(payload);
    if raw_tool.starts_with("mcp__acx__")
        || raw_tool.starts_with("acx_")
        || raw_tool.starts_with("acx:")
        || raw_tool.contains("__acx__")
    {
        return HookDecision::Allow;
    }
    // Strip optional namespace prefix (e.g. `default_api:view_file` -> `view_file`)
    let tool_name = raw_tool.rsplit(':').next().unwrap_or(raw_tool);

    let (explore_hint, mutate_hint, exec_hint) = match profile {
        SurfaceProfile::Capsule3 => (
            "`acx` `inspect` (`ops:[...]` or `{path, mode:\"skeleton\"}` / `{pattern, filesOnly:true}`)",
            "`acx` `mutate` (`{path, edits|content|patch, verify}`)",
            "`acx` `exec` (`{cmd}`)",
        ),
        SurfaceProfile::Lean5 => (
            "`acx` `batch` / `read` (`mode:\"skeleton\"`) / `grep` (`filesOnly:true`)",
            "`acx` `mutate` (`{path, edits|content|patch, verify}`)",
            "`acx` `exec` (`{cmd}`)",
        ),
        SurfaceProfile::Granular10 => (
            "`acx` `batch` / `read` / `grep`",
            "`acx` `edit` / `write` (with `verify`)",
            "`acx` `exec` (`{cmd}`)",
        ),
    };

    match tool_name {
        "Read" | "read" | "read_file" | "view_file" => {
            let target_path = extract_file_path(payload);
            if is_multimodal_or_binary_asset_path(target_path) {
                return HookDecision::Allow;
            }
            return HookDecision::Block {
                reason: format!(
                    "[acxio] Stock `{tool_name}` is replaced by in-RAM {explore_hint}."
                ),
            };
        }
        "Grep" | "grep" | "grep_search" | "Glob" | "glob" | "find_by_name" | "LS" | "ls"
        | "list_dir" | "view_file_outline" | "view_code_item" => {
            return HookDecision::Block {
                reason: format!(
                    "[acxio] Stock `{tool_name}` is replaced by in-RAM {explore_hint}."
                ),
            };
        }
        "Edit" | "MultiEdit" | "StrReplace" | "Write" | "edit" | "write" | "write_file"
        | "write_to_file" | "replace_file_content" | "multi_replace_file_content" | "edit_file"
        | "apply_patch" => {
            return HookDecision::Block {
                reason: format!(
                    "[acxio] Stock `{tool_name}` is replaced by atomic {mutate_hint} with same-turn `verify`."
                ),
            };
        }
        "Bash" | "bash" | "Shell" | "pwsh" | "powershell" | "shell" | "exec_command"
        | "run_command" | "run_shell_command" | "run_terminal_cmd" => {
            let cmd = extract_shell_command(payload);
            if cmd.contains("# allow-shell") {
                return HookDecision::Allow;
            }
            static OPS_PASSTHROUGH_RE: OnceLock<Regex> = OnceLock::new();
            let ops_re = OPS_PASSTHROUGH_RE.get_or_init(|| {
                Regex::new(
                    r"(?i)^\s*(docker|docker-compose|podman|kubectl|helm|terraform|ssh|scp|rsync|gh|aws|gcloud|az|oci|git\s+(push|pull|fetch|clone|checkout|switch|merge|rebase|tag|stash|remote))\b",
                )
                .unwrap()
            });
            if ops_re.is_match(cmd) {
                return HookDecision::Allow;
            }

            static SHELL_SCAN_RE: OnceLock<Regex> = OnceLock::new();
            let scan_re = SHELL_SCAN_RE.get_or_init(|| {
                Regex::new(
                    r"(?i)^\s*(rg|grep|find|cat|head|tail|ls|dir|tree|Get-ChildItem|Get-Content|Select-String|git\s+(status|log|rev-parse|branch|show))\b",
                )
                .unwrap()
            });
            if scan_re.is_match(cmd) {
                return HookDecision::Block {
                    reason: format!(
                        "[acxio] Use in-RAM {explore_hint} instead of `{}` (append `# allow-shell` to bypass).",
                        cmd.chars().take(48).collect::<String>()
                    ),
                };
            }
            return HookDecision::Block {
                reason: format!(
                    "[acxio] Use {exec_hint} (orphan-pipe cutoff + diagnostic-preserving output condensation; append `# allow-shell` or set `ACX_DISABLE=1` to bypass)."
                ),
            };
        }
        _ => {}
    }

    HookDecision::Allow
}

fn is_multimodal_or_binary_asset_path(raw: &str) -> bool {
    let Some(ext) = Path::new(raw.trim()).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "tiff"
            | "tif"
            | "tga"
            | "exr"
            | "hdr"
            | "pdf"
            | "mp3"
            | "wav"
            | "ogg"
            | "mp4"
            | "webm"
            | "mov"
    )
}

fn ps_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

/// Builds a shell-safe Fail-Open `PreToolUse` hook command for Claude Code or Codex.
/// - On Windows: emits PowerShell syntax (`if (Test-Path '...') { & '...' ...; exit $LASTEXITCODE }`),
///   matching Codex CLI's native PowerShell hook runner and Claude Code's `"shell": "powershell"` mode
///   (avoiding Git Bash vs `cmd.exe` syntax collisions).
/// - On Unix: emits POSIX `test ! -x ... || ...`.
pub fn build_fail_open_hook_command(
    exe_path: &Path,
    profile: SurfaceProfile,
    format_flag: Option<&str>,
) -> String {
    let prof = profile.as_str();
    let fmt_arg = format_flag
        .map(|f| format!(" --format {f}"))
        .unwrap_or_default();
    if cfg!(windows) {
        let ps_exe = ps_single_quote(&exe_path.to_string_lossy());
        format!(
            "if (Test-Path {ps_exe}) {{ & {ps_exe} hook pre-tool-use --profile {prof}{fmt_arg}; exit $LASTEXITCODE }}"
        )
    } else {
        let posix_exe = exe_path.to_string_lossy().replace('\\', "/");
        format!(
            "test ! -x \"{posix_exe}\" || \"{posix_exe}\" hook pre-tool-use --profile {prof}{fmt_arg}"
        )
    }
}

/// Builds a shell-safe Fail-Open `PreToolUse` hook command for Google Antigravity (`hooks.json`),
/// which requires stdout JSON `{"decision":"allow"}` + exit code `0` even when `acx` is absent.
pub fn build_antigravity_fail_open_hook_command(exe_path: &Path, profile: SurfaceProfile) -> String {
    let prof = profile.as_str();
    if cfg!(windows) {
        let win_exe = exe_path.to_string_lossy();
        // Keep `{win_exe}` outside parentheses so paths containing `)` (e.g. `Program Files (x86)`)
        // never prematurely close a `cmd.exe` block.
        format!(
            "if not exist \"{win_exe}\" (echo {{\"decision\":\"allow\"}} & exit /b 0) else \"{win_exe}\" hook pre-tool-use --format antigravity --profile {prof}"
        )
    } else {
        let posix_exe = exe_path.to_string_lossy().replace('\\', "/");
        format!(
            "if [ -x \"{posix_exe}\" ]; then \"{posix_exe}\" hook pre-tool-use --format antigravity --profile {prof}; else printf '{{\"decision\":\"allow\"}}\\n'; fi"
        )
    }
}

/// Builds a shell-safe Fail-Open hook command for Cursor (`hooks.json`), emitting
/// `{"permission":"allow"}` if the `acx` binary is absent.
pub fn build_cursor_fail_open_hook_command(exe_path: &Path, profile: SurfaceProfile) -> String {
    let prof = profile.as_str();
    if cfg!(windows) {
        let win_exe = exe_path.to_string_lossy();
        format!(
            "if not exist \"{win_exe}\" (echo {{\"permission\":\"allow\"}} & exit /b 0) else \"{win_exe}\" hook pre-tool-use --format cursor --profile {prof}"
        )
    } else {
        let posix_exe = exe_path.to_string_lossy().replace('\\', "/");
        format!(
            "if [ -x \"{posix_exe}\" ]; then \"{posix_exe}\" hook pre-tool-use --format cursor --profile {prof}; else printf '{{\"permission\":\"allow\"}}\\n'; fi"
        )
    }
}

fn build_claude_hook_handler(exe_path: &Path, profile: SurfaceProfile) -> Value {
    let cmd = build_fail_open_hook_command(exe_path, profile, None);
    if cfg!(windows) {
        json!({ "type": "command", "command": cmd, "shell": "powershell" })
    } else {
        json!({ "type": "command", "command": cmd })
    }
}

fn is_acx_hook_command_str(cmd: &str) -> bool {
    cmd.contains("hook pre-tool-use")
        && (cmd.contains("acx") || cmd.contains("--profile ") || cmd.contains("--format "))
}

fn is_acx_cursor_hook_entry(item: &Value) -> bool {
    item.get("command")
        .and_then(|c| c.as_str())
        .is_some_and(is_acx_hook_command_str)
}

fn is_acx_hook_entry(item: &Value) -> bool {
    let Some(hooks) = item.get("hooks").and_then(|v| v.as_array()) else {
        return false;
    };
    hooks.iter().any(|h| {
        h.get("command")
            .and_then(|c| c.as_str())
            .is_some_and(is_acx_hook_command_str)
    })
}

pub fn render_harness_config(
    agent: &str,
    exe_path: &Path,
    profile: SurfaceProfile,
    http_url: Option<&str>,
) -> Result<String> {
    let exe_str = exe_path.to_string_lossy().replace('\\', "/");
    let prof = profile.as_str();

    match canonical_agent_name(agent)? {
        "claude" => {
            let mcp_entry = match http_url {
                Some(url) => json!({ "type": "http", "url": url }),
                None => json!({
                    "command": exe_path.to_string_lossy(),
                    "args": ["mcp", "--profile", prof]
                }),
            };
            let hook_handler = build_claude_hook_handler(exe_path, profile);
            Ok(serde_json::to_string_pretty(&json!({
                "mcpServers": { "acx": mcp_entry },
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Read|Grep|Glob|LS|Edit|MultiEdit|Write|Bash",
                            "hooks": [hook_handler]
                        }
                    ]
                }
            }))?)
        }
        "dsh" => {
            let url = http_url.unwrap_or("http://127.0.0.1:18765/mcp");
            Ok(format!(
                concat!(
                    "- id: tool-pwsh\n  disabled: true\n",
                    "- id: tool-bash\n  disabled: true\n",
                    "- id: tool-jobs\n  disabled: true\n",
                    "- id: tool-fs\n  disabled: true\n",
                    "- id: tool-fs-search\n  disabled: true\n",
                    "- insert:\n",
                    "    - id: mcp-acx\n",
                    "      name: \"@deepseek-ai/dsh-mcp-client\"\n",
                    "      config:\n",
                    "        serverName: acx\n",
                    "        transport: streamable-http\n",
                    "        url: {url}\n"
                ),
                url = url
            ))
        }
        "opencode" => {
            let mcp_block = match http_url {
                Some(url) => json!({ "type": "remote", "url": url, "enabled": true }),
                None => json!({
                    "type": "local",
                    "command": [exe_path.to_string_lossy(), "mcp", "--profile", prof],
                    "enabled": true
                }),
            };
            let mut tools_map = Map::new();
            for &k in OPENCODE_MANAGED_TOOL_KEYS {
                tools_map.insert(k.to_string(), Value::Bool(false));
            }
            Ok(serde_json::to_string_pretty(&json!({
                "$schema": "https://opencode.ai/config.json",
                "tools": tools_map,
                "mcp": {
                    "acx": mcp_block
                }
            }))?)
        }
        "codex" => {
            let hook_cmd = build_fail_open_hook_command(exe_path, profile, Some("codex"));
            let hooks_json = serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "apply_patch|shell|exec_command|Bash",
                            "hooks": [{ "type": "command", "command": hook_cmd, "timeout": 15 }]
                        }
                    ]
                }
            }))?;
            Ok(format!(
                "# --- .codex/config.toml ---\n[features]\nshell_tool = false\nunified_exec = false\nhooks = true\n\n[mcp_servers.acx]\ncommand = \"{}\"\nargs = [\"mcp\", \"--profile\", \"{}\"]\n\n# --- .codex/hooks.json ---\n{}\n",
                exe_str, prof, hooks_json
            ))
        }
        "antigravity" => {
            let plugin_json = serde_json::to_string_pretty(&json!({
                "name": "acxio",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "In-memory context I/O replacing stock file, search, and shell tools.",
                "repository": "https://github.com/defmlr/acxio"
            }))?;
            let mcp_entry = match http_url {
                Some(url) => json!({ "url": url }),
                None => json!({
                    "command": exe_path.to_string_lossy(),
                    "args": ["mcp", "--profile", prof],
                    "env": {}
                }),
            };
            let mcp_json = serde_json::to_string_pretty(&json!({
                "mcpServers": { "acx": mcp_entry }
            }))?;
            let hooks_json = serde_json::to_string_pretty(&json!({
                "acxio": {
                    "PreToolUse": [
                        {
                            "matcher": ANTIGRAVITY_PRETOOL_MATCHER,
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": build_antigravity_fail_open_hook_command(exe_path, profile),
                                    "timeout": 15
                                }
                            ]
                        }
                    ]
                }
            }))?;
            Ok(format!(
                "// --- .agents/plugins/acxio/plugin.json ---\n{}\n\n// --- .agents/plugins/acxio/mcp_config.json ---\n{}\n\n// --- .agents/plugins/acxio/hooks.json ---\n{}\n",
                plugin_json, mcp_json, hooks_json
            ))
        }
        "cursor" => {
            let mcp_json = serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "acx": {
                        "command": exe_path.to_string_lossy(),
                        "args": ["mcp", "--profile", prof]
                    }
                }
            }))?;
            let hook_cmd = build_cursor_fail_open_hook_command(exe_path, profile);
            let hooks_json = serde_json::to_string_pretty(&json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "command": hook_cmd,
                            "matcher": "Shell|Read|Write|StrReplace|Edit|Grep|Glob|LS"
                        }
                    ],
                    "beforeShellExecution": [
                        {
                            "command": hook_cmd
                        }
                    ]
                }
            }))?;
            Ok(format!(
                "// --- .cursor/mcp.json ---\n{mcp_json}\n\n// --- .cursor/hooks.json ---\n{hooks_json}\n"
            ))
        }
        _ => unreachable!(),
    }
}

fn canonical_agent_name(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" => Ok("claude"),
        "opencode" => Ok("opencode"),
        "codex" | "openai-codex" => Ok("codex"),
        "antigravity" | "agy" | "google-antigravity" => Ok("antigravity"),
        "cursor" => Ok("cursor"),
        "dsh" | "deepseek" | "deepseek-harness" => Ok("dsh"),
        other => bail!(
            "Unsupported agent '{other}' (expected claude, opencode, codex, antigravity, cursor, or dsh)"
        ),
    }
}

fn resolve_acx_state_dir(home_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(h) = home_override {
        return Ok(h.join(".acxio"));
    }
    if let Ok(explicit) = std::env::var("ACX_HOME") {
        if !explicit.trim().is_empty() {
            return Ok(PathBuf::from(explicit));
        }
    }
    let home = dirs::home_dir().context("Could not determine user home directory")?;
    Ok(home.join(".acxio"))
}

fn resolve_user_home(home_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(h) = home_override {
        return Ok(h.to_path_buf());
    }
    dirs::home_dir().context("Could not determine user home directory")
}

pub fn resolve_harness_config_path(
    agent: &str,
    scope: InstallScope,
    project_root: &Path,
    home_override: Option<&Path>,
) -> Result<PathBuf> {
    let canon = canonical_agent_name(agent)?;
    let home = resolve_user_home(home_override)?;
    let path = match (canon, scope) {
        ("claude", InstallScope::Project) => project_root.join(".claude").join("settings.local.json"),
        ("claude", InstallScope::Global) => home.join(".claude").join("settings.json"),
        ("opencode", InstallScope::Project) => project_root.join("opencode.json"),
        ("opencode", InstallScope::Global) => home.join(".config").join("opencode").join("opencode.json"),
        ("codex", InstallScope::Project) => project_root.join(".codex").join("config.toml"),
        ("codex", InstallScope::Global) => home.join(".codex").join("config.toml"),
        ("antigravity", InstallScope::Project) => project_root
            .join(".agents")
            .join("plugins")
            .join("acxio")
            .join("plugin.json"),
        ("antigravity", InstallScope::Global) => home
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("acxio")
            .join("plugin.json"),
        ("cursor", InstallScope::Project) => project_root.join(".cursor").join("mcp.json"),
        ("cursor", InstallScope::Global) => home.join(".cursor").join("mcp.json"),
        ("dsh", _) => bail!(
            "DSH uses per-run YAML patch files; generate one with `acx init --agent dsh > acx-patch.yml`."
        ),
        _ => unreachable!(),
    };
    Ok(path)
}

fn resolve_companion_hooks_path(
    canon: &str,
    scope: InstallScope,
    project_root: &Path,
    home: &Path,
) -> Option<PathBuf> {
    match (canon, scope) {
        ("codex", InstallScope::Project) => Some(project_root.join(".codex").join("hooks.json")),
        ("codex", InstallScope::Global) => Some(home.join(".codex").join("hooks.json")),
        ("cursor", InstallScope::Project) => Some(project_root.join(".cursor").join("hooks.json")),
        ("cursor", InstallScope::Global) => Some(home.join(".cursor").join("hooks.json")),
        _ => None,
    }
}

fn load_manifest(state_dir: &Path) -> InstallManifest {
    let p = state_dir.join("install-manifest.json");
    fs::read_to_string(&p)
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

fn save_manifest(state_dir: &Path, manifest: &InstallManifest) -> Result<()> {
    fs::create_dir_all(state_dir)?;
    let p = state_dir.join("install-manifest.json");
    let body = serde_json::to_string_pretty(manifest)?;
    write_atomic_str(&p, &body)
}

/// Parses JSON or JSONC (tolerating `//` line comments, `/* */` block comments, and trailing commas).
fn parse_jsonc_object(raw: &str) -> Result<Map<String, Value>> {
    let stripped = strip_jsonc_comments_and_trailing_commas(raw);
    if stripped.trim().is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(&stripped)
        .context("Existing configuration is not valid JSON/JSONC; aborting to avoid data loss")?;
    let obj = val
        .as_object()
        .cloned()
        .context("Expected top-level JSON object in configuration file")?;
    Ok(obj)
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                no_comments.push(bytes[i]);
                no_comments.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            no_comments.push(bytes[i]);
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            no_comments.push(bytes[i]);
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(bytes[i]);
        i += 1;
    }

    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_str = false;
    while j < no_comments.len() {
        if in_str {
            if no_comments[j] == b'\\' && j + 1 < no_comments.len() {
                out.push(no_comments[j]);
                out.push(no_comments[j + 1]);
                j += 2;
                continue;
            }
            if no_comments[j] == b'"' {
                in_str = false;
            }
            out.push(no_comments[j]);
            j += 1;
            continue;
        }
        if no_comments[j] == b'"' {
            in_str = true;
            out.push(no_comments[j]);
            j += 1;
            continue;
        }
        if no_comments[j] == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(no_comments[j]);
        j += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Non-destructively merges `acx` into the target harness config file(s), saving backups
/// and recording exact pre-install state in `install-manifest.json` for 1-command reversal.
pub fn install_harness(
    agent: &str,
    scope: InstallScope,
    project_root: &Path,
    exe_path: &Path,
    profile: SurfaceProfile,
    http_url: Option<&str>,
    home_override: Option<&Path>,
) -> Result<PathBuf> {
    let canon = canonical_agent_name(agent)?;
    let home = resolve_user_home(home_override)?;
    let target = resolve_harness_config_path(canon, scope, project_root, home_override)?;
    let state_dir = resolve_acx_state_dir(home_override)?;
    let mut manifest = load_manifest(&state_dir);
    let manifest_key = target.to_string_lossy().to_string();

    let existed_before = target.exists();
    let existing_raw = if existed_before {
        let txt = fs::read_to_string(&target)
            .with_context(|| format!("Failed to read {}", target.display()))?;
        let backup = PathBuf::from(format!("{}.acx-backup", target.display()));
        if !backup.exists() {
            let _ = write_atomic_str(&backup, &txt);
        }
        txt
    } else {
        String::new()
    };

    let companion_hooks = resolve_companion_hooks_path(canon, scope, project_root, &home);
    let hooks_existed_now = companion_hooks.as_ref().is_some_and(|p| p.exists());

    let prof = profile.as_str();
    let mut prior_tools_snapshot: Option<Value> = manifest
        .entries
        .get(&manifest_key)
        .and_then(|e| e.prior_tools_value.clone());
    let mut prior_codex_features: Option<BTreeMap<String, Option<bool>>> = manifest
        .entries
        .get(&manifest_key)
        .and_then(|e| e.prior_codex_features.clone());

    if canon == "antigravity" {
        let plugin_dir = target
            .parent()
            .context("invalid Antigravity plugin target path")?;
        let plugin_manifest = serde_json::to_string_pretty(&json!({
            "name": "acxio",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "In-memory context I/O replacing stock file, search, and shell tools.",
            "repository": "https://github.com/defmlr/acxio"
        }))?;
        write_atomic_str(&target, &format!("{plugin_manifest}\n"))?;

        let mcp_entry = match http_url {
            Some(url) => json!({ "url": url }),
            None => json!({
                "command": exe_path.to_string_lossy(),
                "args": ["mcp", "--profile", prof],
                "env": {}
            }),
        };
        let mcp_body = serde_json::to_string_pretty(&json!({
            "mcpServers": { "acx": mcp_entry }
        }))?;
        write_atomic_str(&plugin_dir.join("mcp_config.json"), &format!("{mcp_body}\n"))?;

        let hooks_body = serde_json::to_string_pretty(&json!({
            "acxio": {
                "PreToolUse": [
                    {
                        "matcher": ANTIGRAVITY_PRETOOL_MATCHER,
                        "hooks": [
                            {
                                "type": "command",
                                "command": build_antigravity_fail_open_hook_command(exe_path, profile),
                                "timeout": 15
                            }
                        ]
                    }
                ]
            }
        }))?;
        write_atomic_str(&plugin_dir.join("hooks.json"), &format!("{hooks_body}\n"))?;
        write_atomic_str(
            &plugin_dir.join("rules").join("AGENTS.md"),
            &format!("# acxio Context I/O\n\n{}\n", profile.instructions()),
        )?;

        manifest.entries.insert(
            manifest_key.clone(),
            ManifestEntry {
                agent: canon.to_string(),
                scope: scope.as_str().to_string(),
                target_path: manifest_key,
                profile: prof.to_string(),
                existed_before: false,
                hooks_existed_before: false,
                prior_tools_value: None,
                prior_codex_features: None,
            },
        );
        save_manifest(&state_dir, &manifest)?;
        return Ok(plugin_dir.to_path_buf());
    } else if canon == "codex" {
        let mut doc: toml::Table = if existing_raw.trim().is_empty() {
            toml::Table::new()
        } else {
            toml::from_str(&existing_raw)
                .with_context(|| format!("Invalid TOML in {}", target.display()))?
        };

        // Snapshot pre-existing `[features]` flags on initial install so `uninstall` restores them verbatim
        if !manifest.entries.contains_key(&manifest_key) {
            let mut snap = BTreeMap::new();
            let feat_tbl = doc.get("features").and_then(|v| v.as_table());
            for &(k, _) in CODEX_MANAGED_FEATURE_KEYS {
                let prev = feat_tbl.and_then(|t| t.get(k)).and_then(|v| v.as_bool());
                snap.insert(k.to_string(), prev);
            }
            prior_codex_features = Some(snap);
        }

        // Disable Codex stock `shell_tool` and `unified_exec` + ensure `hooks = true`
        let features = doc
            .entry("features")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .context("`features` in config.toml is not a table")?;
        for &(k, val) in CODEX_MANAGED_FEATURE_KEYS {
            features.insert(k.to_string(), toml::Value::Boolean(val));
        }

        let mcp_servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .context("`mcp_servers` in config.toml is not a table")?;

        let mut acx_tbl = toml::Table::new();
        if let Some(url) = http_url {
            acx_tbl.insert("url".to_string(), toml::Value::String(url.to_string()));
        } else {
            acx_tbl.insert(
                "command".to_string(),
                toml::Value::String(exe_path.to_string_lossy().replace('\\', "/")),
            );
            acx_tbl.insert(
                "args".to_string(),
                toml::Value::Array(vec![
                    toml::Value::String("mcp".into()),
                    toml::Value::String("--profile".into()),
                    toml::Value::String(prof.into()),
                ]),
            );
        }
        mcp_servers.insert("acx".to_string(), toml::Value::Table(acx_tbl));

        let serialized = toml::to_string_pretty(&doc)?;

        // Pre-parse and prepare companion `.codex/hooks.json` BEFORE mutating `config.toml`
        // so a malformed existing `hooks.json` never leaves a half-installed configuration!
        let prepared_companion = if let Some(ref hp) = companion_hooks {
            let h_raw = fs::read_to_string(hp).unwrap_or_default();
            let mut h_root = parse_jsonc_object(&h_raw)?;
            let hooks_obj = h_root
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("`hooks` in hooks.json must be an object")?;
            let pre_arr = hooks_obj
                .entry("PreToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .context("`hooks.PreToolUse` in hooks.json must be an array")?;
            pre_arr.retain(|item| !is_acx_hook_entry(item));
            pre_arr.push(json!({
                "matcher": "apply_patch|shell|exec_command|Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": build_fail_open_hook_command(exe_path, profile, Some("codex")),
                        "timeout": 15
                    }
                ]
            }));
            let mut h_pretty = serde_json::to_string_pretty(&Value::Object(h_root))?;
            h_pretty.push('\n');
            Some((hp.clone(), h_pretty))
        } else {
            None
        };

        write_atomic_str(&target, &serialized)?;
        if let Some((hp, h_pretty)) = prepared_companion {
            write_atomic_str(&hp, &h_pretty)?;
        }
    } else {
        let mut root = parse_jsonc_object(&existing_raw)?;

        match canon {
            "claude" => {
                let mcp_entry = match http_url {
                    Some(url) => json!({ "type": "http", "url": url }),
                    None => json!({
                        "command": exe_path.to_string_lossy(),
                        "args": ["mcp", "--profile", prof]
                    }),
                };
                let servers = root
                    .entry("mcpServers")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .context("`mcpServers` must be an object")?;
                servers.insert("acx".to_string(), mcp_entry);

                let hooks_obj = root
                    .entry("hooks")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .context("`hooks` must be an object")?;
                let pre_arr = hooks_obj
                    .entry("PreToolUse")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .context("`hooks.PreToolUse` must be an array")?;
                pre_arr.retain(|item| !is_acx_hook_entry(item));
                pre_arr.push(json!({
                    "matcher": "Read|Grep|Glob|LS|Edit|MultiEdit|Write|Bash",
                    "hooks": [build_claude_hook_handler(exe_path, profile)]
                }));
            }
            "opencode" => {
                if !manifest.entries.contains_key(&manifest_key) {
                    prior_tools_snapshot = root.get("tools").cloned();
                }
                if !root.contains_key("$schema") {
                    root.insert(
                        "$schema".to_string(),
                        Value::String("https://opencode.ai/config.json".into()),
                    );
                }
                let tools_obj = root
                    .entry("tools")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .context("`tools` must be an object")?;
                for &k in OPENCODE_MANAGED_TOOL_KEYS {
                    tools_obj.insert(k.to_string(), Value::Bool(false));
                }

                let mcp_block = match http_url {
                    Some(url) => json!({ "type": "remote", "url": url, "enabled": true }),
                    None => json!({
                        "type": "local",
                        "command": [exe_path.to_string_lossy(), "mcp", "--profile", prof],
                        "enabled": true
                    }),
                };
                let mcp_obj = root
                    .entry("mcp")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .context("`mcp` must be an object")?;
                // Support both OpenCode v2 (`mcp.servers.<name>` with `disabled: false`)
                // and OpenCode v1 (`mcp.<name>` with `enabled: true`) cleanly without mixing shapes!
                if let Some(servers_obj) = mcp_obj.get_mut("servers").and_then(|v| v.as_object_mut())
                {
                    let v2_block = match http_url {
                        Some(url) => json!({ "type": "remote", "url": url, "disabled": false }),
                        None => json!({
                            "type": "local",
                            "command": [exe_path.to_string_lossy(), "mcp", "--profile", prof],
                            "disabled": false
                        }),
                    };
                    servers_obj.insert("acx".to_string(), v2_block);
                } else {
                    mcp_obj.insert("acx".to_string(), mcp_block);
                }
            }
            "antigravity" => unreachable!(),
            "cursor" => {
                let servers = root
                    .entry("mcpServers")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .context("`mcpServers` must be an object")?;
                servers.insert(
                    "acx".to_string(),
                    json!({
                        "command": exe_path.to_string_lossy(),
                        "args": ["mcp", "--profile", prof]
                    }),
                );

                // Merge companion `.cursor/hooks.json` (`preToolUse` + `beforeShellExecution`)
                if let Some(ref hp) = companion_hooks {
                    let h_raw = fs::read_to_string(hp).unwrap_or_default();
                    let mut h_root = parse_jsonc_object(&h_raw)?;
                    h_root.entry("version").or_insert_with(|| json!(1));
                    let hooks_obj = h_root
                        .entry("hooks")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .context("`hooks` in Cursor hooks.json must be an object")?;
                    let cursor_cmd = build_cursor_fail_open_hook_command(exe_path, profile);

                    let pre_arr = hooks_obj
                        .entry("preToolUse")
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .context("`hooks.preToolUse` in Cursor hooks.json must be an array")?;
                    pre_arr.retain(|item| !is_acx_cursor_hook_entry(item));
                    pre_arr.push(json!({
                        "command": cursor_cmd,
                        "matcher": "Shell|Read|Write|StrReplace|Edit|Grep|Glob|LS"
                    }));

                    let shell_arr = hooks_obj
                        .entry("beforeShellExecution")
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .context("`hooks.beforeShellExecution` in Cursor hooks.json must be an array")?;
                    shell_arr.retain(|item| !is_acx_cursor_hook_entry(item));
                    shell_arr.push(json!({
                        "command": cursor_cmd
                    }));

                    let mut h_pretty = serde_json::to_string_pretty(&Value::Object(h_root))?;
                    h_pretty.push('\n');
                    write_atomic_str(hp, &h_pretty)?;
                }
            }
            _ => unreachable!(),
        }

        let mut pretty = serde_json::to_string_pretty(&Value::Object(root))?;
        pretty.push('\n');
        write_atomic_str(&target, &pretty)?;
    }

    let existed_originally = manifest
        .entries
        .get(&manifest_key)
        .map(|e| e.existed_before)
        .unwrap_or(existed_before);
    let hooks_existed_originally = manifest
        .entries
        .get(&manifest_key)
        .map(|e| e.hooks_existed_before)
        .unwrap_or(hooks_existed_now);

    manifest.entries.insert(
        manifest_key.clone(),
        ManifestEntry {
            agent: canon.to_string(),
            scope: scope.as_str().to_string(),
            target_path: manifest_key,
            profile: prof.to_string(),
            existed_before: existed_originally,
            hooks_existed_before: hooks_existed_originally,
            prior_tools_value: prior_tools_snapshot,
            prior_codex_features,
        },
    );
    save_manifest(&state_dir, &manifest)?;

    Ok(target)
}

/// Surgically removes `acx` from the target harness configuration (including companion `hooks.json`
/// and `.agents/rules/acxio.md`), restoring all pre-existing flags and hooks verbatim.
pub fn uninstall_harness(
    agent: &str,
    scope: InstallScope,
    project_root: &Path,
    home_override: Option<&Path>,
) -> Result<(PathBuf, bool)> {
    let canon = canonical_agent_name(agent)?;
    let home = resolve_user_home(home_override)?;
    let target = resolve_harness_config_path(canon, scope, project_root, home_override)?;
    let companion_hooks = resolve_companion_hooks_path(canon, scope, project_root, &home);
    let state_dir = resolve_acx_state_dir(home_override)?;
    let mut manifest = load_manifest(&state_dir);
    let manifest_key = target.to_string_lossy().to_string();
    let recorded = manifest.entries.remove(&manifest_key);

    let mut changed = false;

    // Clean companion `hooks.json` for Codex / Antigravity
    if let Some(ref hp) = companion_hooks {
        if hp.exists() {
            if let Ok(h_raw) = fs::read_to_string(hp) {
                if let Ok(mut h_root) = parse_jsonc_object(&h_raw) {
                    let mut h_changed = false;
                    if canon == "antigravity" {
                        if h_root.remove("acxio").is_some() {
                            h_changed = true;
                        }
                    } else if canon == "codex" {
                        if let Some(hooks_obj) = h_root.get_mut("hooks").and_then(|v| v.as_object_mut())
                        {
                            if let Some(pre_arr) =
                                hooks_obj.get_mut("PreToolUse").and_then(|v| v.as_array_mut())
                            {
                                let before = pre_arr.len();
                                pre_arr.retain(|item| !is_acx_hook_entry(item));
                                if pre_arr.len() != before {
                                    h_changed = true;
                                }
                                if pre_arr.is_empty() {
                                    hooks_obj.remove("PreToolUse");
                                }
                            }
                            if hooks_obj.is_empty() {
                                h_root.remove("hooks");
                            }
                        }
                    } else if canon == "cursor" {
                        if let Some(hooks_obj) = h_root.get_mut("hooks").and_then(|v| v.as_object_mut())
                        {
                            for event_key in ["preToolUse", "beforeShellExecution", "beforeReadFile"] {
                                if let Some(arr) =
                                    hooks_obj.get_mut(event_key).and_then(|v| v.as_array_mut())
                                {
                                    let before = arr.len();
                                    arr.retain(|item| !is_acx_cursor_hook_entry(item));
                                    if arr.len() != before {
                                        h_changed = true;
                                    }
                                    if arr.is_empty() {
                                        hooks_obj.remove(event_key);
                                    }
                                }
                            }
                            if hooks_obj.is_empty() {
                                h_root.remove("hooks");
                            }
                        }
                        if h_root.len() == 1 && h_root.contains_key("version") {
                            h_root.clear();
                        }
                    }
                    let hooks_existed_before = recorded
                        .as_ref()
                        .map(|r| r.hooks_existed_before)
                        .unwrap_or(true);
                    if h_root.is_empty() && !hooks_existed_before {
                        let _ = fs::remove_file(hp);
                        changed = true;
                    } else if h_changed {
                        let mut h_pretty = serde_json::to_string_pretty(&Value::Object(h_root))?;
                        h_pretty.push('\n');
                        write_atomic_str(hp, &h_pretty)?;
                        changed = true;
                    }
                }
            }
        }
    }

    if canon == "antigravity" {
        if let Some(plugin_dir) = target.parent() {
            if plugin_dir.exists() {
                fs::remove_dir_all(plugin_dir)?;
                changed = true;
            }
            if let Some(plugins_parent) = plugin_dir.parent() {
                let _ = fs::remove_dir(plugins_parent);
                if scope == InstallScope::Project {
                    if let Some(agents_dir) = plugins_parent.parent() {
                        let _ = fs::remove_dir(agents_dir);
                    }
                }
            }
        }
        save_manifest(&state_dir, &manifest)?;
        return Ok((
            target.parent().unwrap_or(&target).to_path_buf(),
            changed,
        ));
    }

    if !target.exists() {
        save_manifest(&state_dir, &manifest)?;
        return Ok((target, changed));
    }

    let raw = fs::read_to_string(&target)?;

    if canon == "codex" {
        let mut doc: toml::Table = toml::from_str(&raw)
            .with_context(|| format!("Invalid TOML in {}", target.display()))?;
        if let Some(servers) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
            if servers.remove("acx").is_some() {
                changed = true;
            }
            if servers.is_empty() {
                doc.remove("mcp_servers");
            }
        }
        if let Some(features) = doc.get_mut("features").and_then(|v| v.as_table_mut()) {
            if let Some(prior_map) = recorded.as_ref().and_then(|r| r.prior_codex_features.as_ref())
            {
                for (k, prev_opt) in prior_map {
                    match prev_opt {
                        Some(b) => {
                            features.insert(k.clone(), toml::Value::Boolean(*b));
                        }
                        None => {
                            features.remove(k);
                        }
                    }
                    changed = true;
                }
            } else {
                for &(k, managed_val) in CODEX_MANAGED_FEATURE_KEYS {
                    if features.get(k).and_then(|v| v.as_bool()) == Some(managed_val) {
                        features.remove(k);
                        changed = true;
                    }
                }
            }
            if features.is_empty() {
                doc.remove("features");
            }
        }
        let existed_before = recorded.as_ref().map(|r| r.existed_before).unwrap_or(true);
        if doc.is_empty() && !existed_before {
            let _ = fs::remove_file(&target);
            let _ = fs::remove_dir(project_root.join(".codex"));
        } else if changed {
            write_atomic_str(&target, &toml::to_string_pretty(&doc)?)?;
        }
    } else {
        let mut root = parse_jsonc_object(&raw)?;
        match canon {
            "claude" | "cursor" | "antigravity" => {
                if let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
                    if servers.remove("acx").is_some() {
                        changed = true;
                    }
                    if servers.is_empty() {
                        root.remove("mcpServers");
                    }
                }
                if canon == "claude" {
                    if let Some(hooks_obj) = root.get_mut("hooks").and_then(|v| v.as_object_mut()) {
                        if let Some(pre_arr) =
                            hooks_obj.get_mut("PreToolUse").and_then(|v| v.as_array_mut())
                        {
                            let before = pre_arr.len();
                            pre_arr.retain(|item| !is_acx_hook_entry(item));
                            if pre_arr.len() != before {
                                changed = true;
                            }
                            if pre_arr.is_empty() {
                                hooks_obj.remove("PreToolUse");
                            }
                        }
                        if hooks_obj.is_empty() {
                            root.remove("hooks");
                        }
                    }
                }
            }
            "opencode" => {
                if let Some(mcp_obj) = root.get_mut("mcp").and_then(|v| v.as_object_mut()) {
                    if mcp_obj.remove("acx").is_some() {
                        changed = true;
                    }
                    if let Some(servers_obj) =
                        mcp_obj.get_mut("servers").and_then(|v| v.as_object_mut())
                    {
                        if servers_obj.remove("acx").is_some() {
                            changed = true;
                        }
                        if servers_obj.is_empty() {
                            mcp_obj.remove("servers");
                        }
                    }
                    if mcp_obj.is_empty() {
                        root.remove("mcp");
                    }
                }
                if let Some(ref entry) = recorded {
                    match &entry.prior_tools_value {
                        Some(prior) => {
                            root.insert("tools".to_string(), prior.clone());
                            changed = true;
                        }
                        None => {
                            if root.remove("tools").is_some() {
                                changed = true;
                            }
                        }
                    }
                } else if let Some(tools_obj) = root.get_mut("tools").and_then(|v| v.as_object_mut())
                {
                    for &k in OPENCODE_MANAGED_TOOL_KEYS {
                        if tools_obj.get(k) == Some(&Value::Bool(false)) {
                            tools_obj.remove(k);
                            changed = true;
                        }
                    }
                    if tools_obj.is_empty() {
                        root.remove("tools");
                    }
                }
            }
            _ => unreachable!(),
        }

        let existed_before = recorded.as_ref().map(|r| r.existed_before).unwrap_or(true);
        let effectively_empty = root.is_empty()
            || (canon == "opencode" && root.len() == 1 && root.contains_key("$schema"));
        if effectively_empty && !existed_before {
            let _ = fs::remove_file(&target);
            if canon == "antigravity" && scope == InstallScope::Project {
                let _ = fs::remove_dir(project_root.join(".agents"));
            } else if canon == "claude" && scope == InstallScope::Project {
                let _ = fs::remove_dir(project_root.join(".claude"));
            } else if canon == "cursor" && scope == InstallScope::Project {
                let _ = fs::remove_dir(project_root.join(".cursor"));
            }
        } else if changed {
            let mut pretty = serde_json::to_string_pretty(&Value::Object(root))?;
            pretty.push('\n');
            write_atomic_str(&target, &pretty)?;
        }
    }

    let backup = PathBuf::from(format!("{}.acx-backup", target.display()));
    if backup.exists() {
        let _ = fs::remove_file(&backup);
    }
    save_manifest(&state_dir, &manifest)?;

    Ok((target, changed))
}

pub fn render_install_status(project_root: &Path, home_override: Option<&Path>) -> Result<String> {
    let mut lines = Vec::new();
    for agent in ["claude", "opencode", "codex", "antigravity", "cursor"] {
        for scope in [InstallScope::Project, InstallScope::Global] {
            let path = resolve_harness_config_path(agent, scope, project_root, home_override)?;
            let installed = if !path.exists() {
                false
            } else if agent == "antigravity" {
                path.parent()
                    .is_some_and(|d| d.join("mcp_config.json").exists())
            } else if let Ok(raw) = fs::read_to_string(&path) {
                if agent == "codex" {
                    toml::from_str::<toml::Table>(&raw)
                        .ok()
                        .and_then(|t| t.get("mcp_servers")?.get("acx").cloned())
                        .is_some()
                } else if let Ok(obj) = parse_jsonc_object(&raw) {
                    if agent == "opencode" {
                        obj.get("mcp")
                            .and_then(|v| {
                                v.get("acx")
                                    .or_else(|| v.get("servers").and_then(|s| s.get("acx")))
                            })
                            .is_some()
                    } else {
                        obj.get("mcpServers").and_then(|v| v.get("acx")).is_some()
                    }
                } else {
                    false
                }
            } else {
                false
            };
            let state = if installed { "installed" } else { "-" };
            lines.push(format!(
                "  {:11} | {:7} | {:9} | {}",
                agent,
                scope.as_str(),
                state,
                path.display()
            ));
        }
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pre_tool_use_handles_claude_codex_and_antigravity_payloads() {
        // Claude / Codex style
        let blocked_read = evaluate_pre_tool_use(
            &json!({ "tool_name": "Read", "tool_input": { "file_path": "src/lib.rs" } }),
            SurfaceProfile::Lean5,
        );
        assert!(matches!(blocked_read, HookDecision::Block { .. }));

        // Multimodal image / PDF pass-through across both Claude (`Read`) and Antigravity (`view_file`)
        for payload in [
            json!({ "tool_name": "Read", "tool_input": { "file_path": "renders/frame_01.png" } }),
            json!({ "toolCall": { "name": "view_file", "args": { "AbsolutePath": "/work/docs/spec.pdf" } } }),
        ] {
            assert_eq!(
                evaluate_pre_tool_use(&payload, SurfaceProfile::Lean5),
                HookDecision::Allow
            );
        }

        // Antigravity camelCase `toolCall` (`run_command`, `replace_file_content`, `grep_search`)
        let agy_grep = json!({
            "toolCall": { "name": "grep_search", "args": { "Query": "WorkspaceCache" } }
        });
        assert!(matches!(
            evaluate_pre_tool_use(&agy_grep, SurfaceProfile::Lean5),
            HookDecision::Block { .. }
        ));
        assert_eq!(
            HookWireFormat::detect(None, &agy_grep),
            HookWireFormat::AntigravityJson
        );

        let agy_docker = json!({
            "toolCall": { "name": "run_command", "args": { "CommandLine": "docker compose up -d" } }
        });
        assert_eq!(
            evaluate_pre_tool_use(&agy_docker, SurfaceProfile::Lean5),
            HookDecision::Allow
        );

        // Codex `apply_patch` redirection
        let codex_patch = json!({
            "tool_name": "apply_patch",
            "tool_input": { "patch": "*** Begin Patch" }
        });
        assert!(matches!(
            evaluate_pre_tool_use(&codex_patch, SurfaceProfile::Lean5),
            HookDecision::Block { .. }
        ));
    }

    #[test]
    fn non_destructive_install_and_uninstall_across_claude_opencode_codex_and_antigravity() {
        let tmp = tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let proj = tmp.path().join("project");
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(fake_home.join(".config").join("opencode")).unwrap();
        fs::create_dir_all(fake_home.join(".codex")).unwrap();
        fs::create_dir_all(fake_home.join(".gemini").join("config")).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let fake_exe = tmp.path().join("acx");

        // 1. Codex global install preserves existing `memories` / `shell_snapshot` and restores `shell_tool` on uninstall
        let codex_cfg = fake_home.join(".codex").join("config.toml");
        fs::write(
            &codex_cfg,
            "model = \"gpt-6.2-astra\"\n\n[features]\nmemories = true\nshell_snapshot = true\nshell_tool = true\n",
        )
        .unwrap();

        install_harness(
            "codex",
            InstallScope::Global,
            &proj,
            &fake_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();

        let codex_after: toml::Table =
            toml::from_str(&fs::read_to_string(&codex_cfg).unwrap()).unwrap();
        assert_eq!(codex_after["features"]["memories"].as_bool(), Some(true));
        assert_eq!(codex_after["features"]["shell_tool"].as_bool(), Some(false));
        assert_eq!(codex_after["features"]["unified_exec"].as_bool(), Some(false));
        assert!(codex_after["mcp_servers"]["acx"].is_table());
        assert!(fake_home.join(".codex").join("hooks.json").exists());

        uninstall_harness("codex", InstallScope::Global, &proj, Some(&fake_home)).unwrap();
        let codex_restored: toml::Table =
            toml::from_str(&fs::read_to_string(&codex_cfg).unwrap()).unwrap();
        assert_eq!(codex_restored["features"]["memories"].as_bool(), Some(true));
        assert_eq!(codex_restored["features"]["shell_tool"].as_bool(), Some(true));
        assert!(codex_restored["features"].as_table().unwrap().get("unified_exec").is_none());
        assert!(codex_restored.get("mcp_servers").is_none());
        assert!(!fake_home.join(".codex").join("hooks.json").exists());

        // 2. Google Antigravity project install writes native plugin `.agents/plugins/acxio/{plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md}` and cleans cleanly on uninstall
        install_harness(
            "antigravity",
            InstallScope::Project,
            &proj,
            &fake_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();
        let agy_pdir = proj.join(".agents").join("plugins").join("acxio");
        assert!(agy_pdir.join("plugin.json").exists());
        assert!(agy_pdir.join("mcp_config.json").exists());
        assert!(agy_pdir.join("hooks.json").exists());
        assert!(agy_pdir.join("rules").join("AGENTS.md").exists());

        uninstall_harness("antigravity", InstallScope::Project, &proj, Some(&fake_home)).unwrap();
        assert!(!proj.join(".agents").exists(), "freshly created .agents dir must be cleanly removed");

        // 3. Cursor project install writes both `.cursor/mcp.json` and `.cursor/hooks.json`, and uninstall removes both cleanly
        install_harness(
            "cursor",
            InstallScope::Project,
            &proj,
            &fake_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();
        let cursor_mcp = proj.join(".cursor").join("mcp.json");
        let cursor_hooks = proj.join(".cursor").join("hooks.json");
        assert!(cursor_mcp.exists());
        assert!(cursor_hooks.exists());
        let cursor_hooks_json: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_hooks).unwrap()).unwrap();
        assert_eq!(cursor_hooks_json["version"], 1);
        assert!(cursor_hooks_json["hooks"]["preToolUse"].is_array());
        assert!(cursor_hooks_json["hooks"]["beforeShellExecution"].is_array());

        uninstall_harness("cursor", InstallScope::Project, &proj, Some(&fake_home)).unwrap();
        assert!(!cursor_mcp.exists());
        assert!(!cursor_hooks.exists());
        assert!(!proj.join(".cursor").exists());

        // 4. Cursor hook payload detection (`beforeShellExecution` & `preToolUse`)
        let cursor_shell = json!({
            "hook_event_name": "beforeShellExecution",
            "command": "cargo test",
            "workspace_roots": [proj.to_string_lossy()]
        });
        assert_eq!(
            HookWireFormat::detect(None, &cursor_shell),
            HookWireFormat::CursorJson
        );
        assert!(matches!(
            evaluate_pre_tool_use(&cursor_shell, SurfaceProfile::Lean5),
            HookDecision::Block { .. }
        ));
        let cursor_docker = json!({
            "hook_event_name": "beforeShellExecution",
            "command": "docker ps",
            "workspace_roots": [proj.to_string_lossy()]
        });
        assert_eq!(
            evaluate_pre_tool_use(&cursor_docker, SurfaceProfile::Lean5),
            HookDecision::Allow
        );

        // 5. Platform-correct Fail-Open hook command syntax (PowerShell on Windows, POSIX on Unix)
        let hook_cmd = build_fail_open_hook_command(&fake_exe, SurfaceProfile::Lean5, Some("codex"));
        if cfg!(windows) {
            assert!(hook_cmd.starts_with("if (Test-Path "));
            assert!(hook_cmd.contains("exit $LASTEXITCODE"));

            // Paths containing `)` (e.g. `Program Files (x86)`) must not sit inside `cmd.exe` parens
            let paren_exe = PathBuf::from(r"C:\Program Files (x86)\acx\acx.exe");
            let ag = build_antigravity_fail_open_hook_command(&paren_exe, SurfaceProfile::Lean5);
            let cur = build_cursor_fail_open_hook_command(&paren_exe, SurfaceProfile::Lean5);
            assert!(ag.starts_with("if not exist "));
            assert!(ag.contains(") else \"C:\\Program Files (x86)\\acx\\acx.exe\""));
            assert!(cur.starts_with("if not exist "));
            assert!(cur.contains(") else \"C:\\Program Files (x86)\\acx\\acx.exe\""));
        } else {
            assert!(hook_cmd.starts_with("test ! -x "));
        }
    }

    #[test]
    fn mcp_liveness_lease_tracks_live_server_and_prunes_stale_dead_pids() {
        let dir = tempdir().unwrap();
        assert!(!has_live_mcp_server(Some(dir.path())));

        // Stale lease for a non-existent PID must be pruned and return false
        let leases_dir = dir.path().join("leases");
        fs::create_dir_all(&leases_dir).unwrap();
        let stale = leases_dir.join("mcp-99999999.lease");
        fs::write(&stale, "99999999\n").unwrap();
        assert!(!has_live_mcp_server(Some(dir.path())));
        assert!(!stale.exists(), "stale dead-PID lease should be cleaned up");

        // Acquiring a lease for the current live PID returns true until dropped
        {
            let _lease = McpLivenessLease::acquire_in(Some(dir.path())).unwrap();
            assert!(has_live_mcp_server(Some(dir.path())));
        }
        assert!(!has_live_mcp_server(Some(dir.path())));
    }

    #[test]
    fn renamed_binary_hook_dedup_and_opencode_v2_servers_roundtrip() {
        let tmp = tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let proj = tmp.path().join("proj");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        // 1. Renamed binary (`ctx.exe` without `acx` substring) must deduplicate on re-install and clean up on uninstall
        let renamed_exe = tmp.path().join("ctx.exe");
        install_harness(
            "claude",
            InstallScope::Project,
            &proj,
            &renamed_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();
        install_harness(
            "claude",
            InstallScope::Project,
            &proj,
            &renamed_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();
        let claude_cfg = proj.join(".claude").join("settings.local.json");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(
            parsed["hooks"]["PreToolUse"].as_array().unwrap().len(),
            1,
            "renamed binary must not duplicate PreToolUse hook entries"
        );
        uninstall_harness("claude", InstallScope::Project, &proj, Some(&fake_home)).unwrap();
        assert!(!claude_cfg.exists());

        // 2. OpenCode v2 `mcp.servers` schema must merge into `mcp.servers.acx` and uninstall cleanly
        let oc_path = proj.join("opencode.json");
        fs::write(
            &oc_path,
            serde_json::to_string_pretty(&json!({
                "$schema": "https://opencode.ai/config.json",
                "mcp": {
                    "servers": {
                        "other": { "type": "local", "command": ["node", "-v"], "disabled": true }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        install_harness(
            "opencode",
            InstallScope::Project,
            &proj,
            &renamed_exe,
            SurfaceProfile::Lean5,
            None,
            Some(&fake_home),
        )
        .unwrap();
        let oc_after: Value = serde_json::from_str(&fs::read_to_string(&oc_path).unwrap()).unwrap();
        assert!(oc_after["mcp"].get("acx").is_none(), "must not mix v1 mcp.acx beside mcp.servers");
        assert!(oc_after["mcp"]["servers"]["acx"].is_object());
        assert!(oc_after["mcp"]["servers"]["other"].is_object());
        let status = render_install_status(&proj, Some(&fake_home)).unwrap();
        assert!(status.contains("opencode    | project | installed"));

        uninstall_harness("opencode", InstallScope::Project, &proj, Some(&fake_home)).unwrap();
        let oc_reverted: Value = serde_json::from_str(&fs::read_to_string(&oc_path).unwrap()).unwrap();
        assert!(oc_reverted["mcp"]["servers"].get("acx").is_none());
        assert!(oc_reverted["mcp"]["servers"]["other"].is_object());
    }
}
