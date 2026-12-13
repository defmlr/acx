use crate::guard::check_command_safety;
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use crate::access::{is_path_inside_root, strip_verbatim_prefix};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Notify;

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
const ORPHAN_PIPE_DRAIN_MS: u64 = 150;
const MAX_CAPTURE_BYTES: usize = 512 * 1024;
const CAPTURE_HEAD_BYTES: usize = 128 * 1024;
const CAPTURE_TAIL_BYTES: usize = MAX_CAPTURE_BYTES - CAPTURE_HEAD_BYTES;
const ADAPTIVE_SUCCESS_CHARS: usize = 10_000;
const ADAPTIVE_FAILURE_CHARS: usize = 22_000;
const FULL_OUTPUT_CHARS: usize = 40_000;

/// Bounded head+tail byte capture buffer: preserves up to `max_head` leading bytes AND
/// the most recent `max_tail` trailing bytes (ring buffer) so large build/test outputs (>512 KiB)
/// never drop the actual failure summary at the end of stdout/stderr.
struct HeadTailCapture {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    max_head: usize,
    max_tail: usize,
    omitted_bytes: usize,
    total_bytes: usize,
}

impl HeadTailCapture {
    fn new(max_head: usize, max_tail: usize) -> Self {
        Self {
            head: Vec::new(),
            tail: std::collections::VecDeque::new(),
            max_head,
            max_tail,
            omitted_bytes: 0,
            total_bytes: 0,
        }
    }

    fn push_slice(&mut self, data: &[u8]) {
        self.total_bytes += data.len();
        let mut rem = data;
        if self.head.len() < self.max_head {
            let take = rem.len().min(self.max_head - self.head.len());
            self.head.extend_from_slice(&rem[..take]);
            rem = &rem[take..];
        }
        if rem.is_empty() || self.max_tail == 0 {
            self.omitted_bytes += rem.len();
            return;
        }
        if rem.len() >= self.max_tail {
            self.omitted_bytes += self.tail.len() + (rem.len() - self.max_tail);
            self.tail.clear();
            self.tail.extend(&rem[rem.len() - self.max_tail..]);
        } else {
            let overflow = (self.tail.len() + rem.len()).saturating_sub(self.max_tail);
            if overflow > 0 {
                self.tail.drain(..overflow);
                self.omitted_bytes += overflow;
            }
            self.tail.extend(rem);
        }
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn materialize(&self) -> Vec<u8> {
        if self.tail.is_empty() {
            return self.head.clone();
        }
        let mut out = Vec::with_capacity(self.head.len() + self.tail.len() + 64);
        out.extend_from_slice(&self.head);
        if self.omitted_bytes > 0 {
            let marker = format!(
                "\n... [acx: omitted {} middle bytes] ...\n",
                self.omitted_bytes
            );
            out.extend_from_slice(marker.as_bytes());
        }
        let (a, b) = self.tail.as_slices();
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        out
    }

    fn drain_for_session(&mut self, still_running: bool) -> (String, bool) {
        if self.head.is_empty() && self.tail.is_empty() {
            return (String::new(), false);
        }
        let was_omitted = self.omitted_bytes > 0;
        let mut combined = self.materialize();
        self.head.clear();
        self.tail.clear();
        self.omitted_bytes = 0;
        self.total_bytes = 0;

        let decoded = drain_complete_utf8_bytes(&mut combined, still_running);
        if !combined.is_empty() {
            self.push_slice(&combined);
        }
        (decoded, was_omitted)
    }
}

const SAFE_ENV_NAMES: &[&str] = &[
    "ALLUSERSPROFILE",
    "ANDROID_HOME",
    "ANDROID_NDK_HOME",
    "ANDROID_SDK_ROOT",
    "APPDATA",
    "CARGO_HOME",
    "CC",
    "CMAKE_GENERATOR",
    "CMAKE_PREFIX_PATH",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMSPEC",
    "CUDA_PATH",
    "CXX",
    "DOTNET_ROOT",
    "DOTNET_ROOT(X86)",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_SSH",
    "GOBIN",
    "GOPATH",
    "GOROOT",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "INCLUDE",
    "JAVA_HOME",
    "JDK_HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LIB",
    "LIBPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "NVM_DIR",
    "NVM_HOME",
    "NVM_SYMLINK",
    "OS",
    "PATH",
    "PATHEXT",
    "PNPM_HOME",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PUBLIC",
    "PYENV_ROOT",
    "PYTHONHOME",
    "PYTHONIOENCODING",
    "PYTHONPATH",
    "RUSTUP_HOME",
    "SHELL",
    "SSH_AUTH_SOCK",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "TZ",
    "UCRTVERSION",
    "UNIVERSALCRTSDKDIR",
    "USER",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "VCINSTALLDIR",
    "VCTOOLSINSTALLDIR",
    "VCTOOLSVERSION",
    "VIRTUAL_ENV",
    "VISUALSTUDIOVERSION",
    "VCPKG_ROOT",
    "VSINSTALLDIR",
    "WINDIR",
    "WINDOWSSDKDIR",
    "WINDOWSSDKVERSION",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionDesktopInfo {
    pub window_station: String,
    pub desktop: String,
    pub full_name: String,
    pub is_interactive_default: bool,
}

/// Inspects the current daemon process's Win32 Window Station and Desktop (e.g. `WinSta0\Default`
/// vs an isolated sandbox desktop) so `open_workspace` and interactive GUI launches can surface
/// accurate execution topology immediately on Turn 1.
pub fn query_execution_desktop() -> ExecutionDesktopInfo {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::StationsAndDesktops::{
            GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, UOI_NAME,
        };
        use windows::Win32::System::Threading::GetCurrentThreadId;

        unsafe fn read_user_obj_name(raw: *mut core::ffi::c_void) -> Option<String> {
            if raw.is_null() {
                return None;
            }
            let mut needed = 0u32;
            let _ = unsafe {
                GetUserObjectInformationW(HANDLE(raw), UOI_NAME, None, 0, Some(&mut needed))
            };
            if needed == 0 {
                return None;
            }
            let cap_u16 = (needed as usize).div_ceil(2) + 2;
            let mut buf = vec![0u16; cap_u16];
            let ok = unsafe {
                GetUserObjectInformationW(
                    HANDLE(raw),
                    UOI_NAME,
                    Some(buf.as_mut_ptr().cast()),
                    (buf.len() * 2) as u32,
                    Some(&mut needed),
                )
            };
            if ok.is_err() {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }

        unsafe {
            let station = GetProcessWindowStation()
                .ok()
                .and_then(|h| read_user_obj_name(h.0))
                .unwrap_or_else(|| "WinSta0".to_string());
            let desktop = GetThreadDesktop(GetCurrentThreadId())
                .ok()
                .and_then(|h| read_user_obj_name(h.0))
                .unwrap_or_else(|| "Default".to_string());
            let is_interactive_default = station.eq_ignore_ascii_case("WinSta0")
                && desktop.eq_ignore_ascii_case("Default");
            let full_name = format!("{station}\\{desktop}");
            ExecutionDesktopInfo {
                window_station: station,
                desktop,
                full_name,
                is_interactive_default,
            }
        }
    }
    #[cfg(not(windows))]
    {
        ExecutionDesktopInfo {
            window_station: "posix".to_string(),
            desktop: "default".to_string(),
            full_name: "posix/default".to_string(),
            is_interactive_default: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortCommandInput {
    pub command: Option<String>,
    pub program: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
    pub shell: Option<String>,
    pub cwd: PathBuf,
    pub workspace_root: PathBuf,
    pub timeout_secs: u64,
    pub full_output: bool,
    pub max_output_chars: Option<usize>,
    #[serde(default)]
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortCommandOutput {
    pub text: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub wall_time_ms: u64,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub output_truncated: bool,
}

/// Windows Job Object RAII wrapper with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// Guarantees that cancelling or timing out a headless command terminates the entire
/// process tree including grandchildren.
pub struct WinJobObject {
    #[cfg(windows)]
    handle: isize,
}

unsafe impl Send for WinJobObject {}
unsafe impl Sync for WinJobObject {}

impl WinJobObject {
    pub fn create() -> Option<Self> {
        #[cfg(windows)]
        {
            use windows::Win32::System::JobObjects::{
                CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            };

            unsafe {
                let job = CreateJobObjectW(None, None).ok()?;
                if job.is_invalid() {
                    return None;
                }
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok.is_err() {
                    let _ = windows::Win32::Foundation::CloseHandle(job);
                    return None;
                }
                Some(Self {
                    handle: job.0 as isize,
                })
            }
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn assign_pid(&self, pid: u32) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{CloseHandle, HANDLE};
            use windows::Win32::System::JobObjects::AssignProcessToJobObject;
            use windows::Win32::System::Threading::{
                OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
            };

            unsafe {
                if let Ok(proc_handle) =
                    OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid)
                {
                    let job = HANDLE(self.handle as *mut core::ffi::c_void);
                    let _ = AssignProcessToJobObject(job, proc_handle);
                    let _ = CloseHandle(proc_handle);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
        }
    }

    pub fn terminate(&self) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::System::JobObjects::TerminateJobObject;
            unsafe {
                let job = HANDLE(self.handle as *mut core::ffi::c_void);
                let _ = TerminateJobObject(job, 1);
            }
        }
    }
}

impl Drop for WinJobObject {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{CloseHandle, HANDLE};
            unsafe {
                let job = HANDLE(self.handle as *mut core::ffi::c_void);
                let _ = CloseHandle(job);
            }
        }
    }
}

fn terminate_pid(pid: u32) {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
                let _ = TerminateProcess(h, 1);
                let _ = CloseHandle(h);
            }
        }
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        if let Ok(pgid) = i32::try_from(pid) {
            if pgid > 1 {
                unsafe {
                    // Kill entire process group (`-pgid`) spawned with `process_group(0)` + fallback direct PID
                    let _ = kill(-pgid, 9);
                    let _ = kill(pgid, 9);
                }
            }
        }
    }
}

pub fn build_sanitized_env() -> HashMap<String, String> {
    let mut out = HashMap::new();
    for &name in SAFE_ENV_NAMES {
        if let Ok(val) = env::var(name) {
            out.insert(name.to_string(), val);
        }
    }
    if let Ok(allowlist) = env::var("ACX_ENV_ALLOWLIST") {
        for raw in allowlist.split([',', ';']) {
            let key = raw.trim();
            if !key.is_empty() {
                if let Ok(val) = env::var(key) {
                    out.insert(key.to_string(), val);
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let inherited_path = out.get("PATH").cloned().unwrap_or_default();
        let merged_path = supplement_windows_user_path(&inherited_path, &out);
        if !merged_path.is_empty() {
            out.insert("PATH".to_string(), merged_path);
        }
    }
    #[cfg(not(windows))]
    {
        let inherited_path = out.get("PATH").cloned().unwrap_or_default();
        let merged_path = supplement_unix_user_path(&inherited_path, &out);
        if !merged_path.is_empty() {
            out.insert("PATH".to_string(), merged_path);
        }
    }
    // Non-interactive headless guardrails + wide 4096-column width so CLI/build tools never hard-wrap at 80 cols
    out.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    out.insert("GCM_INTERACTIVE".to_string(), "never".to_string());
    out.insert("GH_PROMPT_DISABLED".to_string(), "1".to_string());
    out.insert("CI".to_string(), "true".to_string());
    out.insert("NO_COLOR".to_string(), "1".to_string());
    out.insert("TERM".to_string(), "dumb".to_string());
    out.insert("COLUMNS".to_string(), "4096".to_string());
    out.insert("LINES".to_string(), "200".to_string());
    out.insert("PYTHONIOENCODING".to_string(), "utf-8".to_string());
    // Defense-in-depth: never leak acxio internal auth/override env vars to child processes
    out.remove("ACX_HTTP_TOKEN");
    out.remove("ACX_ALLOW_SECRETS");
    out
}

#[cfg(windows)]
fn read_hkcu_environment_path_raw() -> Option<String> {
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let subkey: Vec<u16> = "Environment\0".encode_utf16().collect();
    let val_name: Vec<u16> = "Path\0".encode_utf16().collect();

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }

        let mut val_type = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let q1 = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        );
        if q1.is_err() || byte_len < 2 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u8; byte_len as usize];
        let q2 = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        if q2.is_err() {
            return None;
        }

        let u16_len = (byte_len as usize) / 2;
        let wide: Vec<u16> = buf
            .chunks_exact(2)
            .take(u16_len)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        Some(String::from_utf16_lossy(&wide))
    }
}

#[cfg(windows)]
fn expand_percent_env_tokens(input: &str, env_map: &HashMap<String, String>) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                let resolved = env_map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(var_name))
                    .map(|(_, v)| v.clone())
                    .or_else(|| env::var(var_name).ok());
                if let Some(val) = resolved {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(var_name);
                    out.push('%');
                }
            } else {
                out.push('%');
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(windows)]
fn normalize_win_path_dedup_key(entry: &str) -> String {
    let trimmed = entry.trim().trim_matches('"').trim();
    let replaced = trimmed.replace('/', "\\");
    let stripped = replaced.trim_end_matches('\\');
    stripped.to_ascii_lowercase()
}

#[cfg(windows)]
fn merge_dedup_existing_path_entries(
    base_path: &str,
    extra_candidates: &[String],
) -> String {
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    let mut parts = Vec::new();

    for raw in base_path.split(';') {
        let clean = raw.trim().trim_matches('"').trim();
        if clean.is_empty() {
            continue;
        }
        let key = normalize_win_path_dedup_key(clean);
        if !key.is_empty() && seen.insert(key) {
            parts.push(clean.to_string());
        }
    }

    for cand in extra_candidates {
        let clean = cand.trim().trim_matches('"').trim();
        if clean.is_empty() {
            continue;
        }
        let key = normalize_win_path_dedup_key(clean);
        if !key.is_empty() && !seen.contains(&key) && Path::new(clean).is_dir() {
            seen.insert(key);
            parts.push(clean.to_string());
        }
    }

    parts.join(";")
}

#[cfg(not(windows))]
fn supplement_unix_user_path(inherited_path: &str, env_map: &HashMap<String, String>) -> String {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    for seg in inherited_path.split(':') {
        let clean = seg.trim();
        if !clean.is_empty() && seen.insert(clean.to_string()) {
            parts.push(clean.to_string());
        }
    }
    let mut extras = Vec::new();
    if let Some(ch) = env_map.get("CARGO_HOME") {
        extras.push(format!("{}/bin", ch.trim_end_matches('/')));
    }
    if let Some(home) = env_map.get("HOME") {
        let h = home.trim_end_matches('/');
        extras.push(format!("{h}/.cargo/bin"));
        extras.push(format!("{h}/.local/bin"));
        extras.push(format!("{h}/go/bin"));
    }
    extras.push("/opt/homebrew/bin".to_string());
    extras.push("/usr/local/bin".to_string());
    extras.push("/usr/bin".to_string());
    extras.push("/bin".to_string());
    for cand in extras {
        if !seen.contains(&cand) && Path::new(&cand).is_dir() {
            seen.insert(cand.clone());
            parts.push(cand);
        }
    }
    parts.join(":")
}

#[cfg(windows)]
fn supplement_windows_user_path(
    inherited_path: &str,
    env_map: &HashMap<String, String>,
) -> String {
    static CACHED_USER_DIRS: OnceLock<Mutex<Option<(Instant, Vec<String>)>>> = OnceLock::new();
    let cache = CACHED_USER_DIRS.get_or_init(|| Mutex::new(None));

    let cached_dirs = {
        let g = cache.lock();
        g.as_ref().and_then(|(ts, dirs)| {
            if ts.elapsed() < Duration::from_secs(30) {
                Some(dirs.clone())
            } else {
                None
            }
        })
    };

    let valid_user_dirs = if let Some(dirs) = cached_dirs {
        dirs
    } else {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        let mut verified = Vec::new();

        if let Some(raw_hkcu) = read_hkcu_environment_path_raw() {
            for seg in raw_hkcu.split(';') {
                let trimmed = seg.trim().trim_matches('"').trim();
                if trimmed.is_empty() {
                    continue;
                }
                let expanded = expand_percent_env_tokens(trimmed, env_map);
                let clean = expanded.trim().trim_matches('"').trim();
                if clean.is_empty() {
                    continue;
                }
                let key = normalize_win_path_dedup_key(clean);
                if !key.is_empty() && seen.insert(key) && Path::new(clean).is_dir() {
                    verified.push(clean.to_string());
                }
            }
        }

        // Also guard standard Cargo bin directory (`%CARGO_HOME%\bin` or `%USERPROFILE%\.cargo\bin`)
        let mut fallback_bins = Vec::new();
        if let Some(ch) = env_map.get("CARGO_HOME") {
            fallback_bins.push(format!("{}\\bin", ch.trim_end_matches(['\\', '/'])));
        }
        if let Some(up) = env_map.get("USERPROFILE") {
            fallback_bins.push(format!("{}\\.cargo\\bin", up.trim_end_matches(['\\', '/'])));
        }
        for fb in fallback_bins {
            let key = normalize_win_path_dedup_key(&fb);
            if !key.is_empty() && seen.insert(key) && Path::new(&fb).is_dir() {
                verified.push(fb);
            }
        }

        *cache.lock() = Some((Instant::now(), verified.clone()));
        verified
    };

    merge_dedup_existing_path_entries(inherited_path, &valid_user_dirs)
}

struct ResolvedSpawn {
    executable: String,
    args: Vec<String>,
    /// Verbatim tail argument appended via `CommandExt::raw_arg` on Windows without MSVCRT
    /// `\"` backslash-escaping (required for `cmd.exe /d /s /c "<script>"` so embedded quotes
    /// in `call "D:\Program Files\...\vcvars64.bat"` and `git commit -m "foo bar"` pass raw!).
    #[cfg_attr(not(windows), allow(dead_code))]
    raw_windows_arg: Option<String>,
    stdin_payload: Option<String>,
    safety_text: String,
    auto_direct_fallback: bool,
}

/// Normalizes multi-line `cmd.exe` snippets into a single `cmd /d /s /c "<script>"` payload
/// while leaving single-line commands 100% byte-for-byte untouched.
fn normalize_cmd_script(script: &str) -> String {
    if !script.contains('\n') && !script.contains('\r') {
        return script.to_string();
    }

    // Join `^` line continuations first
    let mut logical_lines: Vec<String> = Vec::new();
    let mut carry = String::new();
    for raw_line in script.lines() {
        let trimmed_end = raw_line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('^') {
            carry.push_str(prefix);
            continue;
        }
        carry.push_str(trimmed_end);
        let line = std::mem::take(&mut carry);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Strip batch comment lines (`:: ...` or `rem ...`) so joining with `&` doesn't comment out subsequent commands!
        let lower = t.to_ascii_lowercase();
        if t.starts_with("::")
            || lower == "rem"
            || lower.starts_with("rem ")
            || lower.starts_with("rem\t")
            || lower == "@rem"
            || lower.starts_with("@rem ")
        {
            continue;
        }
        logical_lines.push(t.to_string());
    }
    if !carry.trim().is_empty() {
        logical_lines.push(carry.trim().to_string());
    }
    if logical_lines.is_empty() {
        return String::new();
    }

    let mut joined = String::with_capacity(script.len());
    for (idx, line) in logical_lines.iter().enumerate() {
        if idx > 0 {
            let prev = logical_lines[idx - 1].as_str();
            if prev.ends_with('(') {
                joined.push(' ');
            } else if prev.ends_with('&') || prev.ends_with('|') || line.starts_with(')') {
                joined.push(' ');
            } else {
                joined.push_str(" & ");
            }
        }
        joined.push_str(line);
    }
    joined
}

fn looks_like_cmd_batch_invocation(script: &str) -> bool {
    let bytes = script.trim_start().as_bytes();
    bytes.len() >= 5
        && bytes[..4].eq_ignore_ascii_case(b"call")
        && (bytes[4].is_ascii_whitespace() || bytes[4] == b'"')
}

/// Returns `true` only when a double-quoted argument spans across a newline (`\n` / `\r`).
/// Single-line scripts and normal multi-line `cmd` scripts (where quotes close on each line)
/// return `false` immediately so `cmd.exe` keeps its zero-overhead native fast path.
fn has_newline_inside_double_quotes(script: &str) -> bool {
    let mut in_quotes = false;
    let mut backslashes = 0usize;
    for b in script.bytes() {
        match b {
            b'\\' if in_quotes => {
                backslashes += 1;
            }
            b'"' => {
                if !in_quotes || backslashes % 2 == 0 {
                    in_quotes = !in_quotes;
                }
                backslashes = 0;
            }
            b'\n' | b'\r' => {
                backslashes = 0;
                if in_quotes {
                    return true;
                }
            }
            _ => {
                backslashes = 0;
            }
        }
    }
    false
}

fn is_cmd_internal_builtin(prog: &str) -> bool {
    let stem = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog);
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "cmd"
            | "cmd.exe"
            | "call"
            | "echo"
            | "if"
            | "for"
            | "set"
            | "setlocal"
            | "endlocal"
            | "cd"
            | "chdir"
            | "dir"
            | "del"
            | "erase"
            | "copy"
            | "move"
            | "ren"
            | "rename"
            | "type"
            | "md"
            | "mkdir"
            | "rd"
            | "rmdir"
            | "pushd"
            | "popd"
            | "start"
            | "cls"
            | "exit"
            | "goto"
            | "shift"
            | "mklink"
            | "assoc"
            | "ftype"
            | "path"
            | "prompt"
            | "title"
            | "ver"
            | "vol"
    )
}

/// Parses a single direct command with multi-line quoted arguments (e.g. `python -c "import sys\n..."`
/// or `"C:\...\python.exe" -c "import subprocess\n..."`) into `(executable, args)` so the process
/// spawns directly without `cmd.exe` corrupting interior newlines into `" & "`.
/// Returns `None` if any unquoted shell operator or chaining is present.
fn try_parse_direct_multiline_argv(script: &str) -> Option<(String, Vec<String>)> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if !in_quotes {
            match ch {
                ' ' | '\t' => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                '\r' | '\n' | '&' | '|' | '<' | '>' | '(' | ')' | '%' | '^' | ';' | '$' | '`' => {
                    return None;
                }
                '"' => {
                    in_quotes = true;
                    in_token = true;
                }
                _ => {
                    cur.push(ch);
                    in_token = true;
                }
            }
        } else if ch == '\\' {
            let mut bs = 1usize;
            while chars.peek() == Some(&'\\') {
                chars.next();
                bs += 1;
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                for _ in 0..(bs / 2) {
                    cur.push('\\');
                }
                if bs % 2 == 0 {
                    in_quotes = false;
                } else {
                    cur.push('"');
                }
            } else {
                for _ in 0..bs {
                    cur.push('\\');
                }
            }
        } else if ch == '"' {
            if chars.peek() == Some(&'"') {
                chars.next();
                cur.push('"');
            } else {
                in_quotes = false;
            }
        } else if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            cur.push('\n');
        } else {
            cur.push(ch);
        }
    }

    if in_quotes {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    if tokens.is_empty() || is_cmd_internal_builtin(&tokens[0]) {
        return None;
    }
    let exe = tokens.remove(0);
    Some((exe, tokens))
}

/// In PowerShell, starting a command line with a quoted executable path (`"C:\...\python.exe" -c ...`)
/// without `&` fails with `Unexpected token`. Prepend `& ` only for unambiguous quoted executable invocations.
fn normalize_powershell_leading_quoted_exe(script: &str) -> String {
    let trimmed_start = script.trim_start();
    if let Some(after_open) = trimmed_start.strip_prefix('"') {
        if let Some(close_idx) = after_open.find('"') {
            let quoted_exe = &after_open[..close_idx];
            let rest = &after_open[close_idx + 1..];
            let lower_exe = quoted_exe.to_ascii_lowercase();
            let is_exe_path = !quoted_exe.contains('$')
                && !quoted_exe.contains('\n')
                && !quoted_exe.contains('\r')
                && (lower_exe.ends_with(".exe")
                    || lower_exe.ends_with(".bat")
                    || lower_exe.ends_with(".cmd")
                    || lower_exe.ends_with(".com"));
            let has_args_on_line = rest.starts_with([' ', '\t']) && {
                let r = rest.trim_start_matches([' ', '\t']);
                !r.is_empty() && !r.starts_with(['\r', '\n', '|', ';', '#'])
            };
            if is_exe_path && has_args_on_line {
                return format!("& {trimmed_start}");
            }
        }
    }
    script.to_string()
}

fn resolve_spawn(
    command: Option<&str>,
    program: Option<&str>,
    arguments: &[String],
    shell: Option<&str>,
) -> Result<ResolvedSpawn> {
    let cmd_opt = command.map(str::trim).filter(|s| !s.is_empty());
    let prog_opt = program.map(str::trim).filter(|s| !s.is_empty());
    if cmd_opt.is_some() == prog_opt.is_some() {
        bail!("Provide exactly one of `command` or `program`.");
    }

    if let Some(prog) = prog_opt {
        let safety_text = format!("{} {}", prog, arguments.join(" "));
        return Ok(ResolvedSpawn {
            executable: prog.to_string(),
            args: arguments.to_vec(),
            raw_windows_arg: None,
            stdin_payload: None,
            safety_text,
            auto_direct_fallback: false,
        });
    }

    let script = cmd_opt.unwrap();
    let requested_shell = shell.unwrap_or("auto").to_ascii_lowercase();
    if requested_shell == "auto" && !looks_like_cmd_batch_invocation(script) {
        if let Some(direct) = try_resolve_direct_external(script) {
            return Ok(direct);
        }
    }
    let mut effective_shell = if requested_shell == "auto" && looks_like_cmd_batch_invocation(script) {
        "cmd"
    } else {
        requested_shell.as_str()
    };
    if cfg!(windows)
        && effective_shell == "cmd"
        && (script.contains('\n') || script.contains('\r'))
        && has_newline_inside_double_quotes(script)
    {
        if let Some((executable, args)) = try_parse_direct_multiline_argv(script) {
            return Ok(ResolvedSpawn {
                executable,
                args,
                raw_windows_arg: None,
                stdin_payload: None,
                safety_text: script.to_string(),
                auto_direct_fallback: false,
            });
        }
        if !contains_cmd_percent_expansion(script) {
            effective_shell = "powershell";
        }
    }

    match effective_shell {
        "cmd" => {
            let normalized = normalize_cmd_script(script);
            #[cfg(windows)]
            {
                // `cmd.exe /d /s /c "<raw_script>"`: `/s` strips ONLY the outer quote pair and
                // passes all inner double quotes, spaces, `&&`, `|`, and `%VAR%` verbatim!
                Ok(ResolvedSpawn {
                    executable: "cmd.exe".to_string(),
                    args: vec!["/d".to_string(), "/s".to_string(), "/c".to_string()],
                    raw_windows_arg: Some(format!("\"{normalized}\"")),
                    stdin_payload: None,
                    safety_text: script.to_string(),
                    auto_direct_fallback: false,
                })
            }
            #[cfg(not(windows))]
            {
                Ok(ResolvedSpawn {
                    executable: "cmd.exe".to_string(),
                    args: vec![
                        "/d".to_string(),
                        "/s".to_string(),
                        "/c".to_string(),
                        normalized,
                    ],
                    raw_windows_arg: None,
                    stdin_payload: None,
                    safety_text: script.to_string(),
                    auto_direct_fallback: false,
                })
            }
        }
        "bash" | "sh" => {
            let sh_exe = if effective_shell == "sh" {
                detect_posix_sh_exe()
            } else {
                detect_bash_exe()
            };
            let flag = if cfg!(windows) { "-lc" } else { "-c" };
            Ok(ResolvedSpawn {
                executable: sh_exe,
                args: vec![flag.to_string(), script.to_string()],
                raw_windows_arg: None,
                stdin_payload: None,
                safety_text: script.to_string(),
                auto_direct_fallback: false,
            })
        }
        "auto" if !cfg!(windows) => {
            let sh_exe = detect_posix_sh_exe();
            Ok(ResolvedSpawn {
                executable: sh_exe,
                args: vec!["-c".to_string(), script.to_string()],
                raw_windows_arg: None,
                stdin_payload: None,
                safety_text: script.to_string(),
                auto_direct_fallback: false,
            })
        }
        "auto" | "powershell" | "pwsh" => {
            // Bootstrap UTF-8 stdin/stdout encoding BEFORE reading stdin, then compile and invoke
            // the full stdin stream as a single PowerShell ScriptBlock (avoiding `pwsh -Command -`
            // interactive REPL line-by-line truncation on multi-line blocks and interior blank lines),
            // plus PlainText rendering + 4096-col virtual host width so long lines never wrap.
            let pwsh_exe = detect_pwsh_exe();
            let bootstrap = "[Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; $ProgressPreference = 'SilentlyContinue'; if ($PSVersionTable.PSVersion.Major -ge 7) { $PSStyle.OutputRendering = 'PlainText' }; try { $raw = $Host.UI.RawUI; $bs = $raw.BufferSize; if ($bs.Width -lt 4096) { $bs.Width = 4096; $raw.BufferSize = $bs } } catch {}; $global:LASTEXITCODE = 0; & ([scriptblock]::Create([Console]::In.ReadToEnd())); if ($LASTEXITCODE) { exit $LASTEXITCODE } elseif (-not $?) { exit 1 }";
            Ok(ResolvedSpawn {
                executable: pwsh_exe,
                args: vec![
                    "-NoLogo".to_string(),
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-ExecutionPolicy".to_string(),
                    "Bypass".to_string(),
                    "-Command".to_string(),
                    bootstrap.to_string(),
                ],
                raw_windows_arg: None,
                stdin_payload: Some(format!("{}\n", normalize_powershell_leading_quoted_exe(script))),
                safety_text: script.to_string(),
                auto_direct_fallback: false,
            })
        }
        other => bail!("Unsupported shell '{other}' (use powershell, cmd, bash, or auto)"),
    }
}

/// Detects `cmd.exe` `%VAR%` or `%0`..`%9` expansions while permitting single `%` format
/// specifiers such as `git log -n 1 --format="%h %s"` or `git show -s --format=%H`.
fn contains_cmd_percent_expansion(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 1 < bytes.len() && (bytes[i + 1].is_ascii_digit() || bytes[i + 1] == b'~') {
                return true;
            }
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'(' | b')'))
            {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b'%' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Direct external process spawn fast-path: when `shell == "auto"` receives a single external CLI
/// invocation without shell operators, comments, wildcards, or variable expansion, spawn the
/// executable directly without login-shell startup overhead.
fn try_resolve_direct_external(script: &str) -> Option<ResolvedSpawn> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains([
        '|', '>', '<', '&', ';', '`', '$', '*', '?', '\n', '\r', '(', ')', '{', '}', '#',
    ]) || contains_cmd_percent_expansion(trimmed)
    {
        return None;
    }
    let tokens = tokenize_simple_argv(trimmed)?;
    if tokens.is_empty() {
        return None;
    }
    // Reject leading home-tilde expansion (`~`, `~/...`, `~\...`), while allowing `HEAD~1`!
    if tokens
        .iter()
        .any(|t| t == "~" || t.starts_with("~/") || t.starts_with("~\\"))
    {
        return None;
    }
    let prog = &tokens[0];
    // Skip paths with slashes or drive colons so PowerShell/cmd path resolution handles local scripts
    if prog.contains(['/', '\\', ':']) {
        return None;
    }
    let lower = prog.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(lower.as_str());
    let is_direct_pe = matches!(
        base,
        "git"
            | "cargo"
            | "rustc"
            | "rustup"
            | "rg"
            | "fd"
            | "python"
            | "python3"
            | "py"
            | "node"
            | "bun"
            | "uv"
            | "pytest"
            | "go"
            | "dotnet"
            | "cmake"
            | "ninja"
            | "clang"
            | "clang++"
            | "cl"
            | "gh"
            | "where"
            | "tasklist"
            | "findstr"
    );
    if !is_direct_pe {
        return None;
    }
    Some(ResolvedSpawn {
        executable: prog.clone(),
        args: tokens[1..].to_vec(),
        raw_windows_arg: None,
        stdin_payload: None,
        safety_text: trimmed.to_string(),
        auto_direct_fallback: true,
    })
}

fn tokenize_simple_argv(raw: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if q == '"' && ch == '\\' && chars.peek() == Some(&'"') {
                cur.push(chars.next().unwrap());
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_token = true;
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            in_token = true;
            cur.push(ch);
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    Some(tokens)
}

fn detect_pwsh_exe() -> String {
    if let Ok(explicit) = env::var("ACX_PWSH_PATH") {
        if Path::new(&explicit).is_file() {
            return explicit;
        }
    }
    let pf_pwsh = r"C:\Program Files\PowerShell\7\pwsh.exe";
    if Path::new(pf_pwsh).is_file() {
        return pf_pwsh.to_string();
    }
    "pwsh.exe".to_string()
}

fn detect_bash_exe() -> String {
    if let Ok(explicit) = env::var("ACX_BASH_PATH") {
        if Path::new(&explicit).is_file() {
            return explicit;
        }
    }
    #[cfg(windows)]
    {
        for candidate in [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ] {
            if Path::new(candidate).is_file() {
                return candidate.to_string();
            }
        }
        "bash.exe".to_string()
    }
    #[cfg(not(windows))]
    {
        for candidate in ["/bin/bash", "/usr/bin/bash", "/opt/homebrew/bin/bash"] {
            if Path::new(candidate).is_file() {
                return candidate.to_string();
            }
        }
        "/bin/sh".to_string()
    }
}

fn detect_posix_sh_exe() -> String {
    #[cfg(not(windows))]
    {
        if Path::new("/bin/bash").is_file() {
            return "/bin/bash".to_string();
        }
        "/bin/sh".to_string()
    }
    #[cfg(windows)]
    {
        detect_bash_exe()
    }
}

fn build_headless_tokio_command(
    resolved: &ResolvedSpawn,
    cwd: &Path,
    env_map: &HashMap<String, String>,
    piped_stdin: bool,
) -> Command {
    let mut std_cmd = std::process::Command::new(&resolved.executable);
    std_cmd
        .args(&resolved.args)
        .current_dir(cwd)
        .env_clear()
        .envs(env_map)
        .stdin(if piped_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Some(raw_tail) = &resolved.raw_windows_arg {
            std_cmd.raw_arg(raw_tail);
        }
        std_cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        std_cmd.process_group(0);
    }

    Command::from(std_cmd)
}

#[cfg(windows)]
struct Win32InteractiveChild {
    pid: u32,
    process_handle_raw: isize,
    desktop_routed: bool,
    stdin_file: Option<std::fs::File>,
    stdout_file: std::fs::File,
    stderr_file: std::fs::File,
}

#[cfg(windows)]
fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| b == b' ' || b == b'\t' || b == b'\n' || b == b'\x0b' || b == b'"')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(windows)]
fn build_win32_command_line(resolved: &ResolvedSpawn) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    let mut line = quote_win32_arg(&resolved.executable);
    for a in &resolved.args {
        line.push(' ');
        line.push_str(&quote_win32_arg(a));
    }
    if let Some(raw_tail) = &resolved.raw_windows_arg {
        line.push(' ');
        line.push_str(raw_tail);
    }
    std::ffi::OsStr::new(&line)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn build_win32_env_block(env_map: &HashMap<String, String>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    let mut pairs: Vec<(&String, &String)> = env_map.iter().collect();
    pairs.sort_by(|(a, _), (b, _)| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()));

    let mut block = Vec::with_capacity(4096);
    for (k, v) in pairs {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        let entry = format!("{k}={v}");
        block.extend(std::ffi::OsStr::new(&entry).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// Spawns a visible interactive GUI/desktop child explicitly routed onto `WinSta0\Default`
/// (`SW_SHOWNORMAL`, no `CREATE_NO_WINDOW`, no `KILL_ON_JOB_CLOSE`) so windows appear on the
/// user's physical monitor even when the supervisor daemon runs on an isolated desktop.
#[cfg(windows)]
fn spawn_win32_interactive_child(
    resolved: &ResolvedSpawn,
    cwd: &Path,
    env_map: &HashMap<String, String>,
) -> Result<Win32InteractiveChild> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation,
    };
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION, STARTF_USESHOWWINDOW,
        STARTF_USESTDHANDLES, STARTUPINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{PCWSTR, PWSTR};

    unsafe {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };

        let (mut stdin_rd, mut stdin_wr) = (HANDLE::default(), HANDLE::default());
        let (mut stdout_rd, mut stdout_wr) = (HANDLE::default(), HANDLE::default());
        let (mut stderr_rd, mut stderr_wr) = (HANDLE::default(), HANDLE::default());

        CreatePipe(&mut stdin_rd, &mut stdin_wr, Some(&sa), 0)
            .context("CreatePipe(stdin) failed")?;
        if let Err(e) = CreatePipe(&mut stdout_rd, &mut stdout_wr, Some(&sa), 0) {
            let _ = CloseHandle(stdin_rd);
            let _ = CloseHandle(stdin_wr);
            return Err(e).context("CreatePipe(stdout) failed");
        }
        if let Err(e) = CreatePipe(&mut stderr_rd, &mut stderr_wr, Some(&sa), 0) {
            let _ = CloseHandle(stdin_rd);
            let _ = CloseHandle(stdin_wr);
            let _ = CloseHandle(stdout_rd);
            let _ = CloseHandle(stdout_wr);
            return Err(e).context("CreatePipe(stderr) failed");
        }

        // Prevent child process from inheriting our parent-side pipe handles!
        let _ = SetHandleInformation(stdin_wr, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
        let _ = SetHandleInformation(stdout_rd, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
        let _ = SetHandleInformation(stderr_rd, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));

        let mut cmd_wide = build_win32_command_line(resolved);
        let env_block = build_win32_env_block(env_map);
        let cwd_wide: Vec<u16> = cwd
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut desktop_wide: Vec<u16> = "WinSta0\\Default\0".encode_utf16().collect();

        let mut si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
            dwFlags: STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
            wShowWindow: SW_SHOWNORMAL.0 as u16,
            hStdInput: stdin_rd,
            hStdOutput: stdout_wr,
            hStdError: stderr_wr,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        let mut desktop_routed = true;
        let first_try = CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_UNICODE_ENVIRONMENT,
            Some(env_block.as_ptr().cast()),
            PCWSTR(cwd_wide.as_ptr()),
            &si,
            &mut pi,
        );

        let spawn_res = match first_try {
            Ok(()) => Ok(()),
            Err(_) => {
                // Fallback to inherited desktop if running inside a non-interactive Session 0 service
                desktop_routed = false;
                let mut cmd_retry = build_win32_command_line(resolved);
                si.lpDesktop = PWSTR::null();
                CreateProcessW(
                    PCWSTR::null(),
                    Some(PWSTR(cmd_retry.as_mut_ptr())),
                    None,
                    None,
                    true,
                    CREATE_UNICODE_ENVIRONMENT,
                    Some(env_block.as_ptr().cast()),
                    PCWSTR(cwd_wide.as_ptr()),
                    &si,
                    &mut pi,
                )
            }
        };

        // Always close child-side pipe ends in parent so EOF triggers cleanly when child exits
        let _ = CloseHandle(stdin_rd);
        let _ = CloseHandle(stdout_wr);
        let _ = CloseHandle(stderr_wr);

        if let Err(err) = spawn_res {
            let _ = CloseHandle(stdin_wr);
            let _ = CloseHandle(stdout_rd);
            let _ = CloseHandle(stderr_rd);
            return Err(err)
                .with_context(|| format!("failed to spawn interactive '{}'", resolved.executable));
        }

        let _ = CloseHandle(pi.hThread);

        let stdin_file = std::fs::File::from_raw_handle(stdin_wr.0);
        let stdout_file = std::fs::File::from_raw_handle(stdout_rd.0);
        let stderr_file = std::fs::File::from_raw_handle(stderr_rd.0);

        Ok(Win32InteractiveChild {
            pid: pi.dwProcessId,
            process_handle_raw: pi.hProcess.0 as isize,
            desktop_routed,
            stdin_file: Some(stdin_file),
            stdout_file,
            stderr_file,
        })
    }
}

#[cfg(windows)]
fn wait_win32_process_handle(handle_raw: isize, close_on_finish: bool) -> Option<i32> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};

    unsafe {
        let h = HANDLE(handle_raw as *mut core::ffi::c_void);
        let _ = WaitForSingleObject(h, INFINITE);
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code).is_ok();
        if close_on_finish {
            let _ = CloseHandle(h);
        }
        if ok { Some(code as i32) } else { None }
    }
}

/// Executes a bounded synchronous command with an in-process micro-command fast path,
/// 150ms post-exit orphan-pipe cutoff, and diagnostic-preserving output condensation.
pub async fn run_short_command(input: ShortCommandInput) -> Result<ShortCommandOutput> {
    let is_auto_shell = input
        .shell
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("auto"))
        .unwrap_or(true);
    if !input.interactive && input.program.is_none() && is_auto_shell {
        if let Some(fast_out) = try_run_in_process_builtin(&input) {
            return Ok(fast_out);
        }
    }
    let mut resolved = resolve_spawn(
        input.command.as_deref(),
        input.program.as_deref(),
        &input.arguments,
        input.shell.as_deref(),
    )?;
    check_command_safety(&resolved.safety_text, &input.workspace_root)?;

    #[cfg(windows)]
    if input.interactive {
        return run_short_command_interactive_win32(input, resolved).await;
    }

    let started = Instant::now();
    let env_map = build_sanitized_env();
    let job = if input.interactive {
        None
    } else {
        WinJobObject::create()
    };

    let mut cmd = build_headless_tokio_command(
        &resolved,
        &input.cwd,
        &env_map,
        resolved.stdin_payload.is_some(),
    );

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_e) if resolved.auto_direct_fallback => {
            resolved = resolve_spawn(
                input.command.as_deref(),
                input.program.as_deref(),
                &input.arguments,
                Some(if cfg!(windows) { "powershell" } else { "sh" }),
            )?;
            let mut fb_cmd = build_headless_tokio_command(
                &resolved,
                &input.cwd,
                &env_map,
                resolved.stdin_payload.is_some(),
            );
            fb_cmd
                .spawn()
                .with_context(|| format!("failed to spawn '{}'", resolved.executable))?
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed to spawn '{}'", resolved.executable));
        }
    };
    if let (Some(j), Some(pid)) = (&job, child.id()) {
        j.assign_pid(pid);
    }

    if let Some(payload) = resolved.stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes()).await;
            drop(stdin);
        }
    }

    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();

    let stdout_buf = Arc::new(Mutex::new(HeadTailCapture::new(
        CAPTURE_HEAD_BYTES,
        CAPTURE_TAIL_BYTES,
    )));
    let stderr_buf = Arc::new(Mutex::new(HeadTailCapture::new(
        CAPTURE_HEAD_BYTES,
        CAPTURE_TAIL_BYTES,
    )));

    let out_clone = stdout_buf.clone();
    let stdout_task = tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        while let Ok(n) = stdout_pipe.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            total += n;
            out_clone.lock().push_slice(&chunk[..n]);
        }
        total
    });

    let err_clone = stderr_buf.clone();
    let stderr_task = tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        while let Ok(n) = stderr_pipe.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            total += n;
            err_clone.lock().push_slice(&chunk[..n]);
        }
        total
    });

    let timeout_dur = Duration::from_secs(input.timeout_secs.clamp(1, 300));
    let mut timed_out = false;
    let exit_code = match tokio::time::timeout(timeout_dur, child.wait()).await {
        Ok(Ok(status)) => status.code(),
        Ok(Err(err)) => bail!("process wait error: {err}"),
        Err(_) => {
            timed_out = true;
            if let Some(j) = &job {
                j.terminate();
            }
            if let Some(pid) = child.id() {
                terminate_pid(pid);
            }
            let _ = child.kill().await;
            None
        }
    };

    // 150ms post-exit orphan-pipe drain cutoff:
    // Never hang waiting for a background grandchild holding stdout/stderr handles open!
    let drain_deadline = Duration::from_millis(ORPHAN_PIPE_DRAIN_MS);
    let stdout_bytes = match tokio::time::timeout(drain_deadline, stdout_task).await {
        Ok(Ok(total)) => total,
        _ => stdout_buf.lock().total_bytes(),
    };
    let stderr_bytes = match tokio::time::timeout(drain_deadline, stderr_task).await {
        Ok(Ok(total)) => total,
        _ => stderr_buf.lock().total_bytes(),
    };

    let stdout_materialized = stdout_buf.lock().materialize();
    let stderr_materialized = stderr_buf.lock().materialize();
    let wall_time_ms = started.elapsed().as_millis() as u64;
    finalize_short_output(
        &input,
        &stdout_materialized,
        &stderr_materialized,
        stdout_bytes,
        stderr_bytes,
        exit_code,
        timed_out,
        wall_time_ms,
        None,
    )
}

#[cfg(windows)]
async fn run_short_command_interactive_win32(
    input: ShortCommandInput,
    resolved: ResolvedSpawn,
) -> Result<ShortCommandOutput> {
    use std::io::{Read, Write};

    let started = Instant::now();
    let env_map = build_sanitized_env();
    let mut child = spawn_win32_interactive_child(&resolved, &input.cwd, &env_map)?;
    let pid = child.pid;
    let desktop_routed = child.desktop_routed;
    let handle_raw = child.process_handle_raw;

    if let Some(mut stdin_f) = child.stdin_file.take() {
        if let Some(payload) = resolved.stdin_payload {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = stdin_f.write_all(payload.as_bytes());
                let _ = stdin_f.flush();
            })
            .await;
        }
    }

    let stdout_buf = Arc::new(Mutex::new(HeadTailCapture::new(
        CAPTURE_HEAD_BYTES,
        CAPTURE_TAIL_BYTES,
    )));
    let stderr_buf = Arc::new(Mutex::new(HeadTailCapture::new(
        CAPTURE_HEAD_BYTES,
        CAPTURE_TAIL_BYTES,
    )));

    let mut out_f = child.stdout_file;
    let out_clone = stdout_buf.clone();
    let stdout_task = tokio::task::spawn_blocking(move || {
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        while let Ok(n) = out_f.read(&mut chunk) {
            if n == 0 {
                break;
            }
            total += n;
            out_clone.lock().push_slice(&chunk[..n]);
        }
        total
    });

    let mut err_f = child.stderr_file;
    let err_clone = stderr_buf.clone();
    let stderr_task = tokio::task::spawn_blocking(move || {
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        while let Ok(n) = err_f.read(&mut chunk) {
            if n == 0 {
                break;
            }
            total += n;
            err_clone.lock().push_slice(&chunk[..n]);
        }
        total
    });

    let wait_task = tokio::task::spawn_blocking(move || wait_win32_process_handle(handle_raw, true));
    let timeout_dur = Duration::from_secs(input.timeout_secs.clamp(1, 30));

    let (exit_code, detached_still_running) = match tokio::time::timeout(timeout_dur, wait_task).await
    {
        Ok(Ok(code)) => (code, false),
        Ok(Err(e)) => bail!("interactive process wait error: {e}"),
        Err(_) => {
            // Interactive GUI process is still alive after startup check window: leave it open on user's desktop!
            (Some(0), true)
        }
    };

    let drain_deadline = Duration::from_millis(ORPHAN_PIPE_DRAIN_MS);
    let stdout_bytes = match tokio::time::timeout(drain_deadline, stdout_task).await {
        Ok(Ok(total)) => total,
        _ => stdout_buf.lock().total_bytes(),
    };
    let stderr_bytes = match tokio::time::timeout(drain_deadline, stderr_task).await {
        Ok(Ok(total)) => total,
        _ => stderr_buf.lock().total_bytes(),
    };

    let stdout_materialized = stdout_buf.lock().materialize();
    let stderr_materialized = stderr_buf.lock().materialize();
    let wall_time_ms = started.elapsed().as_millis() as u64;
    let desktop_label = if desktop_routed {
        "WinSta0\\Default"
    } else {
        "inherited-desktop"
    };
    let custom_header = if detached_still_running {
        Some(format!(
            "[Interactive GUI running on {desktop_label} · pid={pid} · {wall_time_ms} ms startup check OK (window left open)]"
        ))
    } else {
        Some(format!(
            "[Interactive desktop={desktop_label} · exit={} · {wall_time_ms} ms]",
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    };

    finalize_short_output(
        &input,
        &stdout_materialized,
        &stderr_materialized,
        stdout_bytes,
        stderr_bytes,
        exit_code,
        false,
        wall_time_ms,
        custom_header,
    )
}

/// Zero-spawn in-process fast path for read-only developer micro-builtins:
/// Executes `pwd`, `true`, `false`, `hostname`, `whoami`, `echo`, `printf`, `basename`, `dirname`,
/// `date`, `uname`, `ver`, `printenv`, `env`, `seq`, `test`/`[`, `wc`, `head`, `tail`, and `cat`
/// in ~0.03 ms without spawning `pwsh.exe` (~140 ms). All filesystem builtins enforce strict
/// `workspace_root` canonical path fencing (`is_path_inside_root`).
fn try_run_in_process_builtin(input: &ShortCommandInput) -> Option<ShortCommandOutput> {
    let raw = input.command.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    // Bail out to real shell if any shell metacharacter, comment (`#`), pipe, redirect, chain, wildcard, or variable expansion exists
    if raw.contains(['|', '>', '<', '&', ';', '`', '$', '*', '?', '\n', '\r', '#'])
        || contains_cmd_percent_expansion(raw)
    {
        return None;
    }
    if check_command_safety(raw, &input.workspace_root).is_err() {
        return None;
    }
    let started = Instant::now();
    let tokens = tokenize_simple_argv(raw)?;
    if tokens.is_empty()
        || tokens
            .iter()
            .any(|t| t == "~" || t.starts_with("~/") || t.starts_with("~\\"))
    {
        return None;
    }
    let cmd_word = tokens[0].to_ascii_lowercase();
    let args = &tokens[1..];

    let (stdout_str, exit_code) = match cmd_word.as_str() {
        "pwd" if args.is_empty() => (format!("{}\n", input.cwd.display()), 0),
        "true" | ":" if args.is_empty() => (String::new(), 0),
        "false" if args.is_empty() => (String::new(), 1),
        "hostname" if args.is_empty() => {
            let host = env::var("COMPUTERNAME")
                .or_else(|_| env::var("HOSTNAME"))
                .unwrap_or_else(|_| "localhost".to_string());
            (format!("{host}\n"), 0)
        }
        "whoami" if args.is_empty() => {
            let user = env::var("USERNAME")
                .or_else(|_| env::var("USER"))
                .unwrap_or_else(|_| "user".to_string());
            let dom = env::var("USERDOMAIN").unwrap_or_default();
            let full = if dom.is_empty() {
                user
            } else {
                format!("{dom}\\{user}")
            };
            (format!("{full}\n"), 0)
        }
        "uname" => {
            let flag = args.first().map(String::as_str).unwrap_or("-s");
            if args.len() > 1 {
                return None;
            }
            let arch = std::env::consts::ARCH;
            let sysname = if cfg!(windows) {
                "Windows_NT"
            } else if cfg!(target_os = "macos") {
                "Darwin"
            } else if cfg!(target_os = "linux") {
                "Linux"
            } else {
                std::env::consts::OS
            };
            let out = match flag {
                "-s" => format!("{sysname}\n"),
                "-m" => format!("{arch}\n"),
                "-a" => format!("{sysname} localhost {arch}\n"),
                _ => return None,
            };
            (out, 0)
        }
        #[cfg(windows)]
        "ver" if args.is_empty() => ("Microsoft Windows [NT 10.0]\n".to_string(), 0),
        "date" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if args.is_empty() || args == ["-u"] || args == ["-Iseconds"] {
                (format!("{}\n", crate::util::now_utc_iso()), 0)
            } else if args == ["+%s"] {
                (format!("{secs}\n"), 0)
            } else {
                return None;
            }
        }
        "echo" => {
            if args.first().map(String::as_str) == Some("-n") {
                (args[1..].join(" "), 0)
            } else if args.first().is_some_and(|a| a.starts_with('-')) {
                return None;
            } else {
                (format!("{}\n", args.join(" ")), 0)
            }
        }
        "printf" if args.len() == 1 || (args.len() == 2 && args[0] == "%s\\n") => {
            if args.len() == 2 {
                (format!("{}\n", args[1]), 0)
            } else if !args[0].contains('%') {
                let rendered = args[0].replace("\\n", "\n").replace("\\t", "\t");
                (rendered, 0)
            } else {
                return None;
            }
        }
        "basename" if !args.is_empty() && args.len() <= 2 && !args[0].starts_with('-') => {
            let trimmed = args[0].trim_end_matches(['/', '\\']);
            let mut base = Path::new(trimmed)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(trimmed)
                .to_string();
            if let Some(suf) = args.get(1) {
                if base.len() > suf.len() && base.ends_with(suf.as_str()) {
                    base.truncate(base.len() - suf.len());
                }
            }
            (format!("{base}\n"), 0)
        }
        "dirname" if args.len() == 1 && !args[0].starts_with('-') => {
            let trimmed = args[0].trim_end_matches(['/', '\\']);
            let parent = Path::new(trimmed)
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            (format!("{parent}\n"), 0)
        }
        "which" | "where" if args.len() == 1 && !args[0].starts_with('-') => {
            match resolve_in_path(&args[0]) {
                Some(p) => (format!("{}\n", p.display()), 0),
                None => (format!("{}: not found\n", args[0]), 1),
            }
        }
        "git" => match try_run_in_process_git(&input.cwd, args) {
            Some(out) => (out, 0),
            None => return None,
        },
        "printenv" | "env" => {
            let safe_env = build_sanitized_env();
            if args.is_empty() {
                let mut pairs: Vec<String> =
                    safe_env.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
                pairs.sort();
                (format!("{}\n", pairs.join("\n")), 0)
            } else if cmd_word == "printenv" && args.len() == 1 && !args[0].starts_with('-') {
                let target = &args[0];
                let val = safe_env
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(target))
                    .map(|(_, v)| v.clone());
                match val {
                    Some(v) => (format!("{v}\n"), 0),
                    None => (String::new(), 1),
                }
            } else {
                return None;
            }
        }
        "seq" if !args.is_empty() && args.len() <= 3 => {
            let (first, step, last): (i64, i64, i64) = match args.len() {
                1 => (1, 1, args[0].parse().ok()?),
                2 => (args[0].parse().ok()?, 1, args[1].parse().ok()?),
                3 => (
                    args[0].parse().ok()?,
                    args[1].parse().ok()?,
                    args[2].parse().ok()?,
                ),
                _ => return None,
            };
            if step == 0 {
                return None;
            }
            let first128 = first as i128;
            let step128 = step as i128;
            let last128 = last as i128;
            let count128 = if (step128 > 0 && last128 >= first128)
                || (step128 < 0 && last128 <= first128)
            {
                (last128 - first128) / step128 + 1
            } else {
                0
            };
            if count128 > 5_000 {
                return None;
            }
            let count = count128.max(0) as usize;
            let mut out = String::with_capacity(count * 4);
            for idx in 0..count {
                let v = (first128 + (idx as i128) * step128) as i64;
                out.push_str(&v.to_string());
                out.push('\n');
            }
            (out, 0)
        }
        "test" | "[" => {
            let eff = if cmd_word == "[" {
                if args.last().map(String::as_str) != Some("]") {
                    return None;
                }
                &args[..args.len() - 1]
            } else {
                args
            };
            let ok = match eff {
                [flag, p] if matches!(flag.as_str(), "-e" | "-f" | "-d" | "-s") => {
                    let target = resolve_fenced_builtin_path(input, p)?;
                    match flag.as_str() {
                        "-e" => target.exists(),
                        "-f" => target.is_file(),
                        "-d" => target.is_dir(),
                        "-s" => fs::metadata(&target).map(|m| m.len() > 0).unwrap_or(false),
                        _ => false,
                    }
                }
                [flag, s] if flag == "-z" => s.is_empty(),
                [flag, s] if flag == "-n" => !s.is_empty(),
                [lhs, op, rhs] if op == "=" || op == "==" => lhs == rhs,
                [lhs, op, rhs] if op == "!=" => lhs != rhs,
                _ => return None,
            };
            (String::new(), if ok { 0 } else { 1 })
        }
        "wc" if args.len() == 1 || (args.len() == 2 && matches!(args[0].as_str(), "-l" | "-c" | "-w")) => {
            let (mode, file_arg) = if args.len() == 2 {
                (args[0].as_str(), &args[1])
            } else {
                ("all", &args[0])
            };
            if file_arg.starts_with('-') {
                return None;
            }
            let path = resolve_fenced_builtin_path(input, file_arg)?;
            if is_builtin_sensitive_path(input, &path) {
                return Some(blocked_sensitive_builtin_output(started, file_arg));
            }
            let meta = fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
                return None;
            }
            let bytes = fs::read(&path).ok()?;
            let line_cnt = bytes.iter().filter(|&&b| b == b'\n').count();
            let byte_cnt = bytes.len();
            let out = match mode {
                "-l" => format!("{line_cnt} {file_arg}\n"),
                "-c" => format!("{byte_cnt} {file_arg}\n"),
                "-w" => {
                    let words = String::from_utf8_lossy(&bytes).split_whitespace().count();
                    format!("{words} {file_arg}\n")
                }
                _ => {
                    let words = String::from_utf8_lossy(&bytes).split_whitespace().count();
                    format!("{line_cnt} {words} {byte_cnt} {file_arg}\n")
                }
            };
            (out, 0)
        }
        "head" | "tail" => {
            let (n_lines, file_arg): (usize, &str) = match args {
                [p] if !p.starts_with('-') => (10, p.as_str()),
                [flag, n_str, p] if flag == "-n" && !p.starts_with('-') => {
                    (n_str.parse::<usize>().ok()?.min(5_000), p.as_str())
                }
                [flag, p]
                    if flag.starts_with('-')
                        && flag.len() > 1
                        && flag[1..].chars().all(|c| c.is_ascii_digit())
                        && !p.starts_with('-') =>
                {
                    (flag[1..].parse::<usize>().ok()?.min(5_000), p.as_str())
                }
                _ => return None,
            };
            let path = resolve_fenced_builtin_path(input, file_arg)?;
            if is_builtin_sensitive_path(input, &path) {
                return Some(blocked_sensitive_builtin_output(started, file_arg));
            }
            let meta = fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
                return None;
            }
            let bytes = fs::read(&path).ok()?;
            if bytes.iter().take(4096).any(|&b| b == 0) {
                return None;
            }
            let text = String::from_utf8(bytes).ok()?;
            let all_lines: Vec<&str> = text.lines().collect();
            let slice = if cmd_word == "head" {
                &all_lines[..n_lines.min(all_lines.len())]
            } else {
                let start = all_lines.len().saturating_sub(n_lines);
                &all_lines[start..]
            };
            (format!("{}\n", slice.join("\n")), 0)
        }
        "cat" if args.len() == 1 && !args[0].starts_with('-') => {
            let path = resolve_fenced_builtin_path(input, &args[0])?;
            if is_builtin_sensitive_path(input, &path) {
                return Some(blocked_sensitive_builtin_output(started, &args[0]));
            }
            let meta = fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > 64 * 1024 {
                return None;
            }
            let bytes = fs::read(&path).ok()?;
            if bytes.iter().take(4096).any(|&b| b == 0) {
                return None;
            }
            let text = String::from_utf8(bytes).ok()?;
            (text, 0)
        }
        _ => return None,
    };

    let wall_time_ms = started.elapsed().as_millis() as u64;
    let bytes = stdout_str.len();
    let text = if stdout_str.is_empty() {
        format!("[exit={exit_code} · {wall_time_ms} ms]")
    } else {
        format!(
            "[exit={exit_code} · {wall_time_ms} ms]\n{}",
            stdout_str.trim_end()
        )
    };
    Some(ShortCommandOutput {
        text,
        exit_code: Some(exit_code),
        timed_out: false,
        wall_time_ms,
        stdout_bytes: bytes,
        stderr_bytes: 0,
        output_truncated: false,
    })
}

fn resolve_fenced_builtin_path(input: &ShortCommandInput, raw_arg: &str) -> Option<PathBuf> {
    let candidate = Path::new(raw_arg);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        input.cwd.join(candidate)
    };
    // Canonicalize existing file or parent directory to block symlink/junction/.. traversal outside workspace_root
    let canon = if let Ok(c) = fs::canonicalize(&joined) {
        strip_verbatim_prefix(c)
    } else {
        let parent = joined.parent()?;
        let file_name = joined.file_name()?;
        if file_name == "." || file_name == ".." {
            return None;
        }
        let canon_parent = strip_verbatim_prefix(fs::canonicalize(parent).ok()?);
        canon_parent.join(file_name)
    };
    let canon_root = fs::canonicalize(&input.workspace_root)
        .map(strip_verbatim_prefix)
        .unwrap_or_else(|_| input.workspace_root.clone());
    if is_path_inside_root(&canon, &canon_root) {
        Some(canon)
    } else {
        None
    }
}

fn is_builtin_sensitive_path(input: &ShortCommandInput, canon_path: &Path) -> bool {
    let home_dir = dirs::home_dir().unwrap_or_else(|| input.workspace_root.clone());
    crate::access::is_sensitive_secret_path(canon_path, &home_dir)
}

fn blocked_sensitive_builtin_output(started: Instant, arg: &str) -> ShortCommandOutput {
    let wall_time_ms = started.elapsed().as_millis() as u64;
    let msg = format!("acx: access to sensitive credential/key path '{arg}' is blocked");
    ShortCommandOutput {
        text: format!("[exit=1 · {wall_time_ms} ms]\n{msg}"),
        exit_code: Some(1),
        timed_out: false,
        wall_time_ms,
        stdout_bytes: 0,
        stderr_bytes: msg.len(),
        output_truncated: false,
    }
}

fn resolve_in_path(cmd: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        let pe = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        pe.split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    let has_ext = Path::new(cmd).extension().is_some();
    for dir in env::split_paths(&path_var) {
        if has_ext || !cfg!(windows) {
            let cand = dir.join(cmd);
            if cand.is_file() {
                return Some(cand);
            }
        }
        if cfg!(windows) && !has_ext {
            for ext in &exts {
                let cand = dir.join(format!("{cmd}{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Resolves `(git_dir, common_dir)` for both standard `.git/` directories and linked `git worktree`
/// `.git` pointer files (`gitdir: ...` + `commondir`).
fn find_git_dirs(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = start;
    for _ in 0..10 {
        let dot_git = cur.join(".git");
        if dot_git.is_dir() {
            return Some((dot_git.clone(), dot_git));
        }
        if dot_git.is_file() {
            let txt = fs::read_to_string(&dot_git).ok()?;
            let gitdir_raw = txt.trim().strip_prefix("gitdir:")?.trim();
            let git_dir = {
                let p = Path::new(gitdir_raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cur.join(p)
                }
            };
            let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
                Ok(rel) => {
                    let rp = Path::new(rel.trim());
                    if rp.is_absolute() {
                        rp.to_path_buf()
                    } else {
                        git_dir.join(rp)
                    }
                }
                Err(_) => git_dir.clone(),
            };
            if git_dir.is_dir() && common_dir.is_dir() {
                return Some((git_dir, common_dir));
            }
        }
        cur = cur.parent()?;
    }
    None
}

#[derive(Debug, Clone)]
struct ParsedGitCommit {
    sha: String,
    parents: Vec<String>,
    author_name: String,
    author_email: String,
    committer_name: String,
    committer_email: String,
    committer_ts: i64,
    subject: String,
}

fn parse_ident_line(val: &str) -> (String, String, i64) {
    let Some(lt) = val.find('<') else {
        return (val.trim().to_string(), String::new(), 0);
    };
    let name = val[..lt].trim().to_string();
    let rest = &val[lt + 1..];
    let Some(gt) = rest.find('>') else {
        return (name, String::new(), 0);
    };
    let email = rest[..gt].to_string();
    let ts = rest[gt + 1..]
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    (name, email, ts)
}

fn decode_hex_20(hex40: &str) -> Option<[u8; 20]> {
    if hex40.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    hex::decode_to_slice(hex40.as_bytes(), &mut out).ok()?;
    Some(out)
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    // Skip source & target varint sizes
    for _ in 0..2 {
        let mut shift = 0u32;
        let mut val = 0usize;
        loop {
            let b = *delta.get(pos)?;
            pos += 1;
            val |= ((b & 0x7F) as usize) << shift;
            if (b & 0x80) == 0 {
                let _ = val;
                break;
            }
            shift += 7;
            if shift > 49 {
                return None;
            }
        }
    }
    let mut out = Vec::with_capacity(base.len() + 256);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let mut off = 0usize;
            let mut len = 0usize;
            for bit in 0..4 {
                if (cmd & (1 << bit)) != 0 {
                    off |= (*delta.get(pos)? as usize) << (bit * 8);
                    pos += 1;
                }
            }
            for bit in 0..3 {
                if (cmd & (1 << (4 + bit))) != 0 {
                    len |= (*delta.get(pos)? as usize) << (bit * 8);
                    pos += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            let slice = base.get(off..off.checked_add(len)?)?;
            out.extend_from_slice(slice);
        } else if cmd != 0 {
            let len = cmd as usize;
            let slice = delta.get(pos..pos.checked_add(len)?)?;
            out.extend_from_slice(slice);
            pos += len;
        } else {
            return None;
        }
    }
    Some(out)
}

fn read_pack_object_at(
    pack_file: &mut fs::File,
    pack_offset: u64,
    depth: usize,
) -> Option<(u8, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};
    if depth > 16 {
        return None;
    }
    pack_file.seek(SeekFrom::Start(pack_offset)).ok()?;
    let mut chunk = vec![0u8; 32 * 1024];
    let n = pack_file.read(&mut chunk).ok()?;
    if n == 0 {
        return None;
    }
    chunk.truncate(n);

    let mut pos = 0usize;
    let b0 = *chunk.get(pos)?;
    pos += 1;
    let obj_type = (b0 >> 4) & 0x07;
    let mut expected_size = (b0 & 0x0F) as usize;
    let mut shift = 4u32;
    let mut prev = b0;
    while (prev & 0x80) != 0 {
        prev = *chunk.get(pos)?;
        pos += 1;
        expected_size |= ((prev & 0x7F) as usize) << shift;
        shift += 7;
        if shift > 49 {
            return None;
        }
    }
    if expected_size > 2 * 1024 * 1024 {
        return None;
    }

    let base_delta_off = if obj_type == 6 {
        let mut c = *chunk.get(pos)?;
        pos += 1;
        let mut rel = (c & 0x7F) as u64;
        while (c & 0x80) != 0 {
            c = *chunk.get(pos)?;
            pos += 1;
            rel = ((rel + 1) << 7) | ((c & 0x7F) as u64);
        }
        Some(pack_offset.checked_sub(rel)?)
    } else if obj_type == 7 {
        return None;
    } else {
        None
    };

    // Inflate from `pack_offset + pos` directly via ZlibDecoder over a seeked file stream if >32KB
    let inflated = if expected_size <= 16 * 1024 {
        let mut dec = flate2::read::ZlibDecoder::new(&chunk[pos..]);
        let mut out = Vec::with_capacity(expected_size);
        if dec.read_to_end(&mut out).is_ok() && out.len() == expected_size {
            out
        } else {
            pack_file
                .seek(SeekFrom::Start(pack_offset + pos as u64))
                .ok()?;
            let mut dec2 = flate2::read::ZlibDecoder::new(&mut *pack_file);
            let mut out2 = Vec::with_capacity(expected_size);
            dec2.read_to_end(&mut out2).ok()?;
            out2
        }
    } else {
        pack_file
            .seek(SeekFrom::Start(pack_offset + pos as u64))
            .ok()?;
        let mut dec = flate2::read::ZlibDecoder::new(&mut *pack_file);
        let mut out = Vec::with_capacity(expected_size);
        dec.read_to_end(&mut out).ok()?;
        out
    };

    if let Some(base_off) = base_delta_off {
        let (base_ty, base_bytes) = read_pack_object_at(pack_file, base_off, depth + 1)?;
        let reconstructed = apply_git_delta(&base_bytes, &inflated)?;
        Some((base_ty, reconstructed))
    } else {
        Some((obj_type, inflated))
    }
}

fn lookup_in_packfiles(common_dir: &Path, sha40: &str) -> Option<(u8, Vec<u8>)> {
    let target_20 = decode_hex_20(sha40)?;
    let pack_dir = common_dir.join("objects").join("pack");
    let entries = fs::read_dir(&pack_dir).ok()?;
    for entry in entries.flatten() {
        let idx_path = entry.path();
        if idx_path.extension().and_then(|e| e.to_str()) != Some("idx") {
            continue;
        }
        let idx = fs::read(&idx_path).ok()?;
        if idx.len() < 1032 || &idx[0..8] != b"\xfftOc\x00\x00\x00\x02" {
            continue;
        }
        let fb = target_20[0] as usize;
        let lo = if fb == 0 {
            0usize
        } else {
            u32::from_be_bytes(idx[8 + (fb - 1) * 4..12 + (fb - 1) * 4].try_into().ok()?) as usize
        };
        let hi = u32::from_be_bytes(idx[8 + fb * 4..12 + fb * 4].try_into().ok()?) as usize;
        let total = u32::from_be_bytes(idx[8 + 255 * 4..12 + 255 * 4].try_into().ok()?) as usize;
        let sha_table_start = 1032usize;
        let crc_table_start = sha_table_start.checked_add(total.checked_mul(20)?)?;
        let off32_start = crc_table_start.checked_add(total.checked_mul(4)?)?;
        let off64_start = off32_start.checked_add(total.checked_mul(4)?)?;
        if idx.len() < off64_start || hi > total || lo > hi {
            continue;
        }

        let mut left = lo;
        let mut right = hi;
        let mut found_idx = None;
        while left < right {
            let mid = left + (right - left) / 2;
            let s_off = sha_table_start + mid * 20;
            let cand = &idx[s_off..s_off + 20];
            match cand.cmp(&target_20) {
                std::cmp::Ordering::Equal => {
                    found_idx = Some(mid);
                    break;
                }
                std::cmp::Ordering::Less => left = mid + 1,
                std::cmp::Ordering::Greater => right = mid,
            }
        }
        let Some(obj_i) = found_idx else {
            continue;
        };
        let o32 = u32::from_be_bytes(
            idx[off32_start + obj_i * 4..off32_start + (obj_i + 1) * 4]
                .try_into()
                .ok()?,
        );
        let pack_offset = if (o32 & 0x8000_0000) == 0 {
            o32 as u64
        } else {
            let i64_idx = (o32 & 0x7FFF_FFFF) as usize;
            let p64 = off64_start.checked_add(i64_idx.checked_mul(8)?)?;
            u64::from_be_bytes(idx.get(p64..p64 + 8)?.try_into().ok()?)
        };
        let pack_path = idx_path.with_extension("pack");
        let mut pack_file = fs::File::open(pack_path).ok()?;
        if let Some(res) = read_pack_object_at(&mut pack_file, pack_offset, 0) {
            return Some(res);
        }
    }
    None
}

fn read_git_commit_object(common_dir: &Path, sha40: &str) -> Option<ParsedGitCommit> {
    use std::io::Read;
    if sha40.len() != 40 || !sha40.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let sha_low = sha40.to_ascii_lowercase();
    let loose_path = common_dir
        .join("objects")
        .join(&sha_low[0..2])
        .join(&sha_low[2..]);
    let body_bytes = if loose_path.is_file() {
        let compressed = fs::read(loose_path).ok()?;
        let mut dec = flate2::read::ZlibDecoder::new(compressed.as_slice());
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw).ok()?;
        let nul_pos = memchr::memchr(0, &raw)?;
        let hdr = std::str::from_utf8(&raw[..nul_pos]).ok()?;
        if !hdr.starts_with("commit ") {
            return None;
        }
        raw[nul_pos + 1..].to_vec()
    } else {
        let (ty, raw) = lookup_in_packfiles(common_dir, &sha_low)?;
        if ty != 1 {
            return None;
        }
        raw
    };

    let text = String::from_utf8_lossy(&body_bytes);
    let (hdr_part, msg_part) = text.split_once("\n\n").unwrap_or((&text, ""));
    let mut parents = Vec::new();
    let mut author_name = String::new();
    let mut author_email = String::new();
    let mut committer_name = String::new();
    let mut committer_email = String::new();
    let mut committer_ts = 0i64;

    for line in hdr_part.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(p) = line.strip_prefix("parent ") {
            parents.push(p.trim().to_ascii_lowercase());
        } else if let Some(a) = line.strip_prefix("author ") {
            let (n, e, _) = parse_ident_line(a);
            author_name = n;
            author_email = e;
        } else if let Some(c) = line.strip_prefix("committer ") {
            let (n, e, ts) = parse_ident_line(c);
            committer_name = n;
            committer_email = e;
            committer_ts = ts;
        }
    }
    let mut subject_lines = Vec::new();
    let mut started_para = false;
    for raw_l in msg_part.lines() {
        let l = raw_l.trim_end_matches('\r');
        if l.trim().is_empty() {
            if started_para {
                break;
            }
            continue;
        }
        started_para = true;
        subject_lines.push(l.trim_end());
    }
    let subject = subject_lines.join(" ");

    Some(ParsedGitCommit {
        sha: sha_low,
        parents,
        author_name,
        author_email,
        committer_name,
        committer_email,
        committer_ts,
        subject,
    })
}

fn resolve_git_ref_to_sha(git_dir: &Path, common_dir: &Path, ref_name: &str) -> Option<String> {
    resolve_git_ref_to_sha_bounded(git_dir, common_dir, ref_name, 0)
}

fn resolve_git_ref_to_sha_bounded(
    git_dir: &Path,
    common_dir: &Path,
    ref_name: &str,
    depth: usize,
) -> Option<String> {
    if depth > 6
        || ref_name.is_empty()
        || ref_name.contains("..")
        || ref_name.starts_with('/')
        || ref_name.starts_with('\\')
    {
        return None;
    }
    for base in [git_dir, common_dir] {
        let p = base.join(ref_name);
        if let Ok(raw) = fs::read_to_string(&p) {
            let t = raw.trim();
            if let Some(sub) = t.strip_prefix("ref:") {
                return resolve_git_ref_to_sha_bounded(git_dir, common_dir, sub.trim(), depth + 1);
            }
            if t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(t.to_ascii_lowercase());
            }
        }
    }
    if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
        for line in packed.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, rname)) = line.split_once(' ') {
                if rname.trim() == ref_name
                    && sha.len() == 40
                    && sha.chars().all(|c| c.is_ascii_hexdigit())
                {
                    return Some(sha.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn is_shallow_git_repo(git_dir: &Path, common_dir: &Path) -> bool {
    git_dir.join("shallow").exists() || common_dir.join("shallow").exists()
}

fn repo_has_large_packfile(common_dir: &Path) -> bool {
    use std::io::Read;
    let pack_dir = common_dir.join("objects").join("pack");
    let Ok(entries) = fs::read_dir(pack_dir) else {
        return false;
    };
    let mut hdr = [0u8; 1032];
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("idx") {
            continue;
        }
        let Ok(mut f) = fs::File::open(p) else {
            continue;
        };
        if f.read_exact(&mut hdr).is_ok() && &hdr[0..8] == b"\xfftOc\x00\x00\x00\x02" {
            let total = u32::from_be_bytes([
                hdr[8 + 255 * 4],
                hdr[9 + 255 * 4],
                hdr[10 + 255 * 4],
                hdr[11 + 255 * 4],
            ]);
            if total > 8_192 {
                return true;
            }
        }
    }
    false
}

fn resolve_git_rev_sha(git_dir: &Path, common_dir: &Path, rev: &str) -> Option<String> {
    let (base_rev, parents_back) = if let Some((b, rest)) = rev.split_once('~') {
        let n = if rest.is_empty() {
            1usize
        } else {
            rest.parse::<usize>().ok()?
        };
        (if b.is_empty() { "HEAD" } else { b }, n)
    } else if rev.ends_with('^') && !rev.contains("^2") {
        let stripped = rev.trim_end_matches('^');
        let cnt = rev.len() - stripped.len();
        (if stripped.is_empty() { "HEAD" } else { stripped }, cnt)
    } else {
        (rev, 0usize)
    };

    if parents_back > 0 && is_shallow_git_repo(git_dir, common_dir) {
        return None;
    }

    let mut sha = if base_rev == "HEAD" {
        resolve_git_ref_to_sha(git_dir, common_dir, "HEAD")?
    } else if base_rev.len() == 40 && base_rev.chars().all(|c| c.is_ascii_hexdigit()) {
        base_rev.to_ascii_lowercase()
    } else if let Some(s) =
        resolve_git_ref_to_sha(git_dir, common_dir, &format!("refs/heads/{base_rev}"))
            .or_else(|| resolve_git_ref_to_sha(git_dir, common_dir, &format!("refs/tags/{base_rev}")))
            .or_else(|| resolve_git_ref_to_sha(git_dir, common_dir, base_rev))
    {
        s
    } else {
        return None;
    };

    for _ in 0..parents_back {
        let c = read_git_commit_object(common_dir, &sha)?;
        sha = c.parents.first()?.clone();
    }
    Some(sha)
}

fn format_git_commit_line(c: &ParsedGitCommit, fmt: &str) -> Option<String> {
    let mut out = String::with_capacity(fmt.len() + 64);
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%' {
            let next = *chars.get(i + 1)?;
            match next {
                'H' => out.push_str(&c.sha),
                'h' => out.push_str(&c.sha[..7.min(c.sha.len())]),
                's' => out.push_str(&c.subject),
                'a' => match *chars.get(i + 2)? {
                    'n' => out.push_str(&c.author_name),
                    'e' => out.push_str(&c.author_email),
                    _ => return None,
                },
                'c' => match *chars.get(i + 2)? {
                    'n' => out.push_str(&c.committer_name),
                    'e' => out.push_str(&c.committer_email),
                    _ => return None,
                },
                'P' => out.push_str(&c.parents.join(" ")),
                'p' => {
                    let shorts: Vec<&str> =
                        c.parents.iter().map(|p| &p[..7.min(p.len())]).collect();
                    out.push_str(&shorts.join(" "));
                }
                'n' => out.push('\n'),
                '%' => out.push('%'),
                _ => return None,
            }
            i += if matches!(next, 'a' | 'c') { 3 } else { 2 };
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Zero-process Pure-Rust Git fast path (~0.15-0.35 ms vs ~58 ms `git.exe` / ~530 ms `pwsh`):
/// Executes read-only `rev-parse`, `branch --show-current`, `log -n N --oneline` / `--format=...`,
/// and `show -s --format=...` directly from `.git` loose objects, `packed-refs`, and Packfile v2 `.idx`/`.pack`.
fn try_run_in_process_git(cwd: &Path, args: &[String]) -> Option<String> {
    let mut idx = 0usize;
    if args.get(idx).map(String::as_str) == Some("--no-pager") {
        idx += 1;
    }
    if args.get(idx).map(String::as_str) == Some("--no-optional-locks") {
        idx += 1;
    }
    let sub = args.get(idx)?.as_str();
    let rest = &args[idx + 1..];
    let (git_dir, common_dir) = find_git_dirs(cwd)?;
    if git_dir.join("reftable").exists() || common_dir.join("reftable").exists() {
        return None;
    }

    match sub {
        "branch" if rest == ["--show-current"] => {
            let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
            let branch = head
                .trim()
                .strip_prefix("ref: refs/heads/")
                .map(str::trim)
                .unwrap_or("");
            if branch == ".invalid" {
                return None;
            }
            if branch.is_empty() {
                Some(String::new())
            } else {
                Some(format!("{branch}\n"))
            }
        }
        "rev-parse" => {
            if rest == ["--abbrev-ref", "HEAD"] {
                // Ensure HEAD actually resolves (so unborn branches fall back to real `git` exit 128)
                let _ = resolve_git_ref_to_sha(&git_dir, &common_dir, "HEAD")?;
                let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
                let branch = head
                    .trim()
                    .strip_prefix("ref: refs/heads/")
                    .map(str::trim)
                    .unwrap_or("HEAD");
                if branch == ".invalid" {
                    return None;
                }
                return Some(format!("{branch}\n"));
            }
            let mut short_len: Option<usize> = None;
            let mut auto_short = false;
            let mut target_rev: Option<&str> = None;
            for a in rest {
                if a == "--short" {
                    short_len = Some(7);
                    auto_short = true;
                } else if let Some(n_str) = a.strip_prefix("--short=") {
                    short_len = Some(n_str.parse::<usize>().ok()?.clamp(4, 40));
                    auto_short = false;
                } else if a.starts_with('-') {
                    return None;
                } else if target_rev.is_none() {
                    target_rev = Some(a.as_str());
                } else {
                    return None;
                }
            }
            if auto_short && repo_has_large_packfile(&common_dir) {
                return None;
            }
            let sha = resolve_git_rev_sha(&git_dir, &common_dir, target_rev?)?;
            let out = match short_len {
                Some(k) => &sha[..k.min(sha.len())],
                None => sha.as_str(),
            };
            Some(format!("{out}\n"))
        }
        "log" | "show" => {
            let is_show = sub == "show";
            let mut limit: Option<usize> = if is_show { Some(1) } else { None };
            let mut saw_no_patch = false;
            let mut fmt: Option<String> = None;
            let mut rev: Option<&str> = None;
            let mut k = 0usize;
            while k < rest.len() {
                let a = rest[k].as_str();
                if a == "-s" || a == "--no-patch" {
                    saw_no_patch = true;
                } else if a == "--oneline" {
                    if fmt.is_some() {
                        return None;
                    }
                    fmt = Some("%h %s".to_string());
                } else if let Some(raw_f) = a
                    .strip_prefix("--format=")
                    .or_else(|| a.strip_prefix("--pretty="))
                {
                    let stripped = raw_f
                        .strip_prefix("tformat:")
                        .or_else(|| raw_f.strip_prefix("format:"))
                        .unwrap_or(raw_f);
                    if !stripped.contains('%') {
                        return None;
                    }
                    fmt = Some(stripped.to_string());
                } else if a == "-n" || a == "--max-count" {
                    k += 1;
                    limit = Some(rest.get(k)?.parse::<usize>().ok()?);
                } else if let Some(n_str) = a
                    .strip_prefix("-n")
                    .or_else(|| a.strip_prefix("--max-count="))
                {
                    limit = Some(n_str.parse::<usize>().ok()?);
                } else if a.starts_with('-') && a[1..].chars().all(|c| c.is_ascii_digit()) && a.len() > 1 {
                    limit = Some(a[1..].parse::<usize>().ok()?);
                } else if a.starts_with('-') {
                    return None;
                } else if rev.is_none() {
                    rev = Some(a);
                } else {
                    return None;
                }
                k += 1;
            }
            if is_show && !saw_no_patch {
                return None;
            }
            let max_n = limit.filter(|&n| (1..=64).contains(&n))?;
            if !is_show && max_n > 1 && is_shallow_git_repo(&git_dir, &common_dir) {
                return None;
            }
            let fmt_str = fmt?;
            if (fmt_str.contains("%h") || fmt_str.contains("%p"))
                && repo_has_large_packfile(&common_dir)
            {
                return None;
            }
            let start_sha = resolve_git_rev_sha(&git_dir, &common_dir, rev.unwrap_or("HEAD"))?;

            // Walk commit graph ordered by committer timestamp (matches `git log -n N` across merges!)
            #[derive(Clone)]
            struct CommitItem(i64, usize, ParsedGitCommit);
            impl PartialEq for CommitItem {
                fn eq(&self, other: &Self) -> bool {
                    self.0 == other.0 && self.1 == other.1
                }
            }
            impl Eq for CommitItem {}
            impl PartialOrd for CommitItem {
                fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                    Some(self.cmp(other))
                }
            }
            impl Ord for CommitItem {
                fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                    self.0.cmp(&other.0).then_with(|| self.1.cmp(&other.1))
                }
            }

            let start_commit = read_git_commit_object(&common_dir, &start_sha)?;
            let mut heap: std::collections::BinaryHeap<CommitItem> =
                std::collections::BinaryHeap::new();
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut seq = usize::MAX;
            seen.insert(start_commit.sha.clone());
            heap.push(CommitItem(start_commit.committer_ts, seq, start_commit));

            let mut lines = Vec::with_capacity(max_n);
            while lines.len() < max_n {
                let Some(CommitItem(_, _, commit)) = heap.pop() else {
                    break;
                };
                lines.push(format_git_commit_line(&commit, &fmt_str)?);
                if !is_show {
                    for p_sha in &commit.parents {
                        if seen.insert(p_sha.clone()) {
                            let p_commit = read_git_commit_object(&common_dir, p_sha)?;
                            seq = seq.saturating_sub(1);
                            heap.push(CommitItem(p_commit.committer_ts, seq, p_commit));
                        }
                    }
                }
            }
            if lines.is_empty() {
                Some(String::new())
            } else {
                Some(format!("{}\n", lines.join("\n")))
            }
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_short_output(
    input: &ShortCommandInput,
    stdout_raw: &[u8],
    stderr_raw: &[u8],
    stdout_bytes: usize,
    stderr_bytes: usize,
    exit_code: Option<i32>,
    timed_out: bool,
    wall_time_ms: u64,
    custom_header: Option<String>,
) -> Result<ShortCommandOutput> {
    let raw_out = strip_ansi(&decode_console_bytes(stdout_raw));
    let raw_err = strip_ansi(&decode_console_bytes(stderr_raw));

    let mut combined = String::new();
    if !raw_out.trim().is_empty() {
        combined.push_str(raw_out.trim_end());
    }
    if !raw_err.trim().is_empty() {
        if !combined.is_empty() {
            combined.push_str("\n--- stderr ---\n");
        }
        combined.push_str(raw_err.trim_end());
    }

    let failed = timed_out || exit_code.unwrap_or(1) != 0;
    let budget = input.max_output_chars.unwrap_or(if input.full_output {
        FULL_OUTPUT_CHARS
    } else if failed {
        ADAPTIVE_FAILURE_CHARS
    } else {
        ADAPTIVE_SUCCESS_CHARS
    });

    let (distilled, truncated) = distill_command_output(&combined, budget, failed);
    let status_header = if let Some(h) = custom_header {
        h
    } else if timed_out {
        format!(
            "[Timed out after {}s ({wall_time_ms} ms); use `exec_command` for long tasks]",
            input.timeout_secs
        )
    } else {
        format!(
            "[exit={} · {wall_time_ms} ms]",
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        )
    };

    let text = if distilled.is_empty() {
        status_header
    } else {
        format!("{status_header}\n{distilled}")
    };

    Ok(ShortCommandOutput {
        text,
        exit_code,
        timed_out,
        wall_time_ms,
        stdout_bytes,
        stderr_bytes,
        output_truncated: truncated
            || stdout_bytes > MAX_CAPTURE_BYTES
            || stderr_bytes > MAX_CAPTURE_BYTES,
    })
}

/// Distills command/build logs: collapses repetitive compiler progress noise (`Compiling ...`,
/// `Downloading ...`, carriage-return spinners) even on small outputs, and preserves head + tail
/// + diagnostic error lines on large outputs so compiler errors are never buried.
pub fn distill_command_output(raw: &str, max_chars: usize, prioritize_errors: bool) -> (String, bool) {
    let cleaned = collapse_routine_build_noise(raw);
    if cleaned.len() <= max_chars {
        return (cleaned, false);
    }

    let lines: Vec<&str> = cleaned.lines().collect();
    if lines.len() <= 20 {
        let mut end = max_chars.min(cleaned.len());
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        return (format!("{}\n... [output truncated]", &cleaned[..end]), true);
    }

    let head_budget = max_chars / 3;
    let tail_budget = max_chars / 2;
    let diag_budget = max_chars.saturating_sub(head_budget + tail_budget + 180);

    let mut head = String::new();
    let mut head_end_idx = 0usize;
    for (i, &l) in lines.iter().enumerate() {
        if head.len() + l.len() + 1 > head_budget {
            break;
        }
        head.push_str(l);
        head.push('\n');
        head_end_idx = i + 1;
    }

    let mut tail_lines = Vec::new();
    let mut tail_len = 0usize;
    let mut tail_start_idx = lines.len();
    for (i, &l) in lines.iter().enumerate().rev() {
        if i < head_end_idx || tail_len + l.len() + 1 > tail_budget {
            break;
        }
        tail_lines.push(l);
        tail_len += l.len() + 1;
        tail_start_idx = i;
    }
    tail_lines.reverse();

    let mut middle_diag = String::new();
    if prioritize_errors && diag_budget > 120 && tail_start_idx > head_end_idx {
        static ERR_RE: OnceLock<Regex> = OnceLock::new();
        let re = ERR_RE.get_or_init(|| {
            Regex::new(r"(?i)\b(error|failed|fatal|panic|exception|undefined|unresolved)\b").unwrap()
        });
        for (offset, &l) in lines[head_end_idx..tail_start_idx].iter().enumerate() {
            if re.is_match(l) {
                let entry = format!("L{}: {}\n", head_end_idx + offset + 1, l);
                if middle_diag.len() + entry.len() > diag_budget {
                    break;
                }
                middle_diag.push_str(&entry);
            }
        }
    }

    let omitted = tail_start_idx.saturating_sub(head_end_idx);
    let mut out = head;
    if !middle_diag.is_empty() {
        out.push_str(&format!(
            "... [{omitted} middle lines condensed; key diagnostics extracted below] ...\n{middle_diag}... [end middle diagnostics] ...\n"
        ));
    } else {
        out.push_str(&format!("... [{omitted} lines omitted] ...\n"));
    }
    out.push_str(&tail_lines.join("\n"));
    (out, true)
}

/// Strips ANSI escape codes and normalizes carriage returns (`\r\n`, `\r\r\n`, and intra-line
/// `\r` progress bar overwrites) without turning Windows `\r\r\n` build lines into blank lines!
pub fn strip_ansi(text: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07").unwrap()
    });
    let stripped = re.replace_all(text, "");
    if !stripped.contains('\r') {
        return stripped.into_owned();
    }
    let mut out = String::with_capacity(stripped.len());
    for (idx, raw_line) in stripped.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        // Strip ALL trailing `\r` characters so Windows `\r\r\n` sequences never erase the line!
        let trimmed_cr = raw_line.trim_end_matches('\r');
        let final_seg = if trimmed_cr.contains('\r') {
            trimmed_cr
                .rsplit('\r')
                .find(|seg| !seg.is_empty())
                .unwrap_or("")
        } else {
            trimmed_cr
        };
        out.push_str(final_seg);
    }
    out
}

/// Hybrid zero-mojibake Windows console decoder:
/// Fast-paths valid UTF-8 in a single SIMD pass; if mixed/legacy ANSI/OEM bytes exist (e.g. Japanese
/// CP932 diagnostics from `cmd.exe`, `cl.exe`, `msbuild`, or Win32 tools alongside UTF-8 lines),
/// decodes valid UTF-8 lines directly and converts non-UTF-8 lines via Win32 `MultiByteToWideChar(CP_ACP)`.
pub fn decode_console_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return valid.to_string();
    }

    let mut out = String::with_capacity(bytes.len());
    for (idx, line) in bytes.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Ok(valid_line) = std::str::from_utf8(line) {
            out.push_str(valid_line);
        } else {
            out.push_str(&decode_acp_line(line));
        }
    }
    out
}

fn decode_acp_line(bytes: &[u8]) -> String {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                dw_flags: u32,
                lp_multi_byte_str: *const u8,
                cb_multi_byte: i32,
                lp_wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
        const CP_ACP: u32 = 0;
        if !bytes.is_empty() && bytes.len() <= i32::MAX as usize {
            unsafe {
                let needed = MultiByteToWideChar(
                    CP_ACP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    std::ptr::null_mut(),
                    0,
                );
                if needed > 0 {
                    let mut wide = vec![0u16; needed as usize];
                    let written = MultiByteToWideChar(
                        CP_ACP,
                        0,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        wide.as_mut_ptr(),
                        needed,
                    );
                    if written > 0 {
                        return String::from_utf16_lossy(&wide[..written as usize]);
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Drains complete lines / UTF-8 codepoints from a streaming pipe buffer while retaining 1–3
/// trailing incomplete UTF-8 continuation bytes (or an unfinished non-UTF-8 CP932 line without `\n`)
/// if the child is still running.
fn drain_complete_utf8_bytes(buf: &mut Vec<u8>, still_running: bool) -> String {
    if buf.is_empty() {
        return String::new();
    }
    if !still_running {
        let all = std::mem::take(buf);
        return decode_console_bytes(&all);
    }

    let mut cut = buf.len();
    if cut > 0 && buf[cut - 1] == b'\r' {
        cut -= 1;
    }
    if cut == 0 {
        return String::new();
    }

    match std::str::from_utf8(&buf[..cut]) {
        Ok(_) => {}
        Err(err) if err.error_len().is_none() => {
            // Pure UTF-8 so far, just split inside a trailing 2–4 byte UTF-8 sequence
            cut = err.valid_up_to();
        }
        Err(_) => {
            // Contains non-UTF-8 (e.g. CP932/Shift-JIS) bytes: drain up to the last newline `\n`
            // so we never split a 2-byte DBCS character across streaming chunks!
            if let Some(nl_pos) = buf[..cut].iter().rposition(|&b| b == b'\n') {
                cut = nl_pos + 1;
            } else if cut < 4096 {
                return String::new();
            }
        }
    }
    if cut == 0 {
        return String::new();
    }

    let drained: Vec<u8> = buf.drain(..cut).collect();
    decode_console_bytes(&drained)
}

fn collapse_routine_build_noise(raw: &str) -> String {
    static PROGRESS_RE: OnceLock<Regex> = OnceLock::new();
    let re = PROGRESS_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:Compiling|Checking|Downloading|Downloaded|Fresh|Updating|Locking|Unpacking)\s+\S+\s+v?\d").unwrap()
    });

    let mut out = Vec::new();
    let mut run_count = 0usize;
    for line in raw.lines() {
        if re.is_match(line) {
            run_count += 1;
            if run_count <= 2 {
                out.push(line.to_string());
            }
        } else {
            if run_count > 3 {
                out.push(format!(
                    "   ... [{} routine build progress lines condensed]",
                    run_count - 2
                ));
            } else if run_count == 3 {
                out.push("   ...".to_string());
            }
            run_count = 0;
            out.push(line.to_string());
        }
    }
    if run_count > 2 {
        out.push(format!(
            "   ... [{} routine build progress lines condensed]",
            run_count - 2
        ));
    }
    out.join("\n")
}

// ============================================================================
// Asynchronous Process Sessions (`exec_command` + `write_stdin`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSessionSnapshot {
    pub session_id: u32,
    pub output: String,
    pub output_truncated: bool,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub wall_time_ms: u64,
    pub interactive_desktop: Option<String>,
}

struct SessionInner {
    workspace_id: String,
    started_at: Instant,
    finished_at: Option<Instant>,
    unread_capture: HeadTailCapture,
    running: bool,
    exit_code: Option<i32>,
    job: Option<Arc<WinJobObject>>,
    pid: Option<u32>,
    interactive_desktop: Option<String>,
}

struct ManagedSession {
    inner: Mutex<SessionInner>,
    notify: Notify,
}

const MAX_COMPLETED_SESSION_RECORDS: usize = 64;

#[derive(Clone)]
struct CompletedSessionRecord {
    workspace_id: String,
    exit_code: Option<i32>,
    wall_time_ms: u64,
    interactive_desktop: Option<String>,
}

pub struct ProcessSessionManager {
    sessions: Mutex<HashMap<u32, Arc<ManagedSession>>>,
    completed_sessions: Mutex<std::collections::VecDeque<(u32, CompletedSessionRecord)>>,
    next_id: Mutex<u32>,
}

const FINISHED_SESSION_TTL: Duration = Duration::from_secs(300);

impl Drop for ProcessSessionManager {
    fn drop(&mut self) {
        self.terminate_all();
    }
}

impl Default for ProcessSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSessionManager {
    pub fn new() -> Self {
        let seed = (rand::random::<u16>() as u32 % 8000) + 1000;
        Self {
            sessions: Mutex::new(HashMap::new()),
            completed_sessions: Mutex::new(std::collections::VecDeque::with_capacity(
                MAX_COMPLETED_SESSION_RECORDS,
            )),
            next_id: Mutex::new(seed),
        }
    }

    fn record_completed_session(&self, session_id: u32, rec: CompletedSessionRecord) {
        let mut guard = self.completed_sessions.lock();
        if let Some(existing) = guard.iter_mut().find(|(id, _)| *id == session_id) {
            existing.1 = rec;
            return;
        }
        if guard.len() >= MAX_COMPLETED_SESSION_RECORDS {
            guard.pop_front();
        }
        guard.push_back((session_id, rec));
    }

    pub fn running_count(&self) -> usize {
        self.sessions
            .lock()
            .values()
            .filter(|s| s.inner.lock().running)
            .count()
    }

    /// Reap exited sessions whose unread buffer was never polled within `FINISHED_SESSION_TTL`.
    pub fn reap_stale_sessions(&self) -> usize {
        let mut stale = Vec::new();
        let removed = {
            let mut map = self.sessions.lock();
            let before = map.len();
            map.retain(|&sid, s| {
                let g = s.inner.lock();
                if g.running {
                    true
                } else {
                    let keep = g
                        .finished_at
                        .map(|t| t.elapsed() < FINISHED_SESSION_TTL)
                        .unwrap_or(true);
                    if !keep {
                        stale.push((
                            sid,
                            CompletedSessionRecord {
                                workspace_id: g.workspace_id.clone(),
                                exit_code: g.exit_code,
                                wall_time_ms: g.started_at.elapsed().as_millis() as u64,
                                interactive_desktop: g.interactive_desktop.clone(),
                            },
                        ));
                    }
                    keep
                }
            });
            before - map.len()
        };
        for (sid, rec) in stale {
            self.record_completed_session(sid, rec);
        }
        removed
    }

    /// Terminate and remove all sessions owned by a given `workspace_id` / MCP session key.
    pub fn terminate_owner(&self, owner_id: &str) -> usize {
        self.completed_sessions
            .lock()
            .retain(|(_, rec)| rec.workspace_id != owner_id);
        let to_kill: Vec<Arc<ManagedSession>> = {
            let mut map = self.sessions.lock();
            let ids: Vec<u32> = map
                .iter()
                .filter(|(_, s)| s.inner.lock().workspace_id == owner_id)
                .map(|(&id, _)| id)
                .collect();
            ids.into_iter().filter_map(|id| map.remove(&id)).collect()
        };
        let count = to_kill.len();
        for s in to_kill {
            let (running, job, pid) = {
                let mut g = s.inner.lock();
                let r = g.running;
                g.running = false;
                if g.finished_at.is_none() {
                    g.finished_at = Some(Instant::now());
                }
                (r, g.job.clone(), g.pid)
            };
            if running {
                if let Some(j) = job {
                    j.terminate();
                } else if let Some(p) = pid {
                    terminate_pid(p);
                }
            }
            s.notify.notify_waiters();
        }
        count
    }

    /// Terminate all active background processes (called on `Drop` so server exit never orphans children).
    pub fn terminate_all(&self) {
        let all: Vec<Arc<ManagedSession>> = {
            let mut map = self.sessions.lock();
            map.drain().map(|(_, s)| s).collect()
        };
        for s in all {
            let (running, job, pid) = {
                let mut g = s.inner.lock();
                let r = g.running;
                g.running = false;
                (r, g.job.clone(), g.pid)
            };
            if running {
                if let Some(j) = job {
                    j.terminate();
                } else if let Some(p) = pid {
                    terminate_pid(p);
                }
            }
            s.notify.notify_waiters();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_command(
        &self,
        workspace_id: &str,
        workspace_root: &Path,
        cwd: &Path,
        command_str: &str,
        shell: Option<&str>,
        yield_time_ms: u64,
        max_output_chars: usize,
        interactive: bool,
    ) -> Result<ProcessSessionSnapshot> {
        check_command_safety(command_str, workspace_root)?;
        self.reap_stale_sessions();

        // Resource-aware concurrency admission (cap at 6 concurrent sessions)
        if self.running_count() >= 6 {
            bail!(
                "Process concurrency limit (6 active sessions) reached. Poll or terminate an existing session with `write_stdin` before starting another."
            );
        }

        let resolved = resolve_spawn(Some(command_str), None, &[], shell)?;
        let env_map = build_sanitized_env();

        let session_id = {
            let mut id_guard = self.next_id.lock();
            let id = *id_guard;
            *id_guard += 1;
            id
        };

        #[cfg(windows)]
        if interactive {
            use std::io::{Read, Write};

            let mut child = spawn_win32_interactive_child(&resolved, cwd, &env_map)?;
            let pid = child.pid;
            let handle_raw = child.process_handle_raw;
            let desktop_name = if child.desktop_routed {
                "WinSta0\\Default".to_string()
            } else {
                "inherited-desktop".to_string()
            };

            if let Some(mut stdin_f) = child.stdin_file.take() {
                if let Some(initial_script) = resolved.stdin_payload {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = stdin_f.write_all(initial_script.as_bytes());
                        let _ = stdin_f.flush();
                    })
                    .await;
                }
            }

            let session = Arc::new(ManagedSession {
                inner: Mutex::new(SessionInner {
                    workspace_id: workspace_id.to_string(),
                    started_at: Instant::now(),
                    finished_at: None,
                    unread_capture: HeadTailCapture::new(CAPTURE_HEAD_BYTES, CAPTURE_TAIL_BYTES),
                    running: true,
                    exit_code: None,
                    job: None,
                    pid: Some(pid),
                    interactive_desktop: Some(desktop_name),
                }),
                notify: Notify::new(),
            });
            self.sessions.lock().insert(session_id, session.clone());

            let mut out_f = child.stdout_file;
            let s_out = session.clone();
            let out_reader = tokio::task::spawn_blocking(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = out_f.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut g = s_out.inner.lock();
                    g.unread_capture.push_slice(&buf[..n]);
                    drop(g);
                    s_out.notify.notify_waiters();
                }
            });

            let mut err_f = child.stderr_file;
            let s_err = session.clone();
            let err_reader = tokio::task::spawn_blocking(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = err_f.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut g = s_err.inner.lock();
                    g.unread_capture.push_slice(&buf[..n]);
                    drop(g);
                    s_err.notify.notify_waiters();
                }
            });

            let s_wait = session.clone();
            tokio::spawn(async move {
                let code =
                    tokio::task::spawn_blocking(move || wait_win32_process_handle(handle_raw, true))
                        .await
                        .ok()
                        .flatten();
                let drain = Duration::from_millis(ORPHAN_PIPE_DRAIN_MS);
                let _ = tokio::time::timeout(drain, out_reader).await;
                let _ = tokio::time::timeout(drain, err_reader).await;
                let mut g = s_wait.inner.lock();
                g.running = false;
                g.finished_at = Some(Instant::now());
                g.exit_code = code;
                g.job.take();
                g.pid = None;
                drop(g);
                s_wait.notify.notify_waiters();
            });

            return self
                .wait_and_drain(
                    &session,
                    session_id,
                    yield_time_ms.clamp(250, 30_000),
                    max_output_chars,
                )
                .await;
        }

        let job = if interactive {
            None
        } else {
            WinJobObject::create().map(Arc::new)
        };

        let mut cmd = build_headless_tokio_command(&resolved, cwd, &env_map, true);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn '{}'", resolved.executable))?;
        let child_pid = child.id();
        if let (Some(j), Some(pid)) = (&job, child_pid) {
            j.assign_pid(pid);
        }

        let mut child_stdin = child.stdin.take().unwrap();
        if let Some(initial_script) = resolved.stdin_payload {
            let _ = child_stdin.write_all(initial_script.as_bytes()).await;
            let _ = child_stdin.flush().await;
            // Close stdin for PowerShell `-Command -` so it executes immediately
            drop(child_stdin);
        }

        let session = Arc::new(ManagedSession {
            inner: Mutex::new(SessionInner {
                workspace_id: workspace_id.to_string(),
                started_at: Instant::now(),
                finished_at: None,
                unread_capture: HeadTailCapture::new(CAPTURE_HEAD_BYTES, CAPTURE_TAIL_BYTES),
                running: true,
                exit_code: None,
                job: job.clone(),
                pid: child_pid,
                interactive_desktop: None,
            }),
            notify: Notify::new(),
        });

        self.sessions.lock().insert(session_id, session.clone());

        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let s_out = session.clone();
        let out_reader = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            while let Ok(n) = stdout.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut g = s_out.inner.lock();
                g.unread_capture.push_slice(&buf[..n]);
                drop(g);
                s_out.notify.notify_waiters();
            }
        });

        let s_err = session.clone();
        let err_reader = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut g = s_err.inner.lock();
                g.unread_capture.push_slice(&buf[..n]);
                drop(g);
                s_err.notify.notify_waiters();
            }
        });

        let s_wait = session.clone();
        tokio::spawn(async move {
            let code = child.wait().await.ok().and_then(|st| st.code());
            let drain = Duration::from_millis(ORPHAN_PIPE_DRAIN_MS);
            let _ = tokio::time::timeout(drain, out_reader).await;
            let _ = tokio::time::timeout(drain, err_reader).await;
            let mut g = s_wait.inner.lock();
            g.running = false;
            g.finished_at = Some(Instant::now());
            g.exit_code = code;
            g.job.take();
            g.pid = None;
            drop(g);
            s_wait.notify.notify_waiters();
        });

        self.wait_and_drain(
            &session,
            session_id,
            yield_time_ms.clamp(250, 30_000),
            max_output_chars,
        )
        .await
    }

    pub async fn poll_or_control(
        &self,
        workspace_id: &str,
        session_id: u32,
        chars: Option<&str>,
        yield_time_ms: u64,
        max_output_chars: usize,
    ) -> Result<ProcessSessionSnapshot> {
        self.reap_stale_sessions();
        let Some(session) = self.sessions.lock().get(&session_id).cloned() else {
            let completed = self
                .completed_sessions
                .lock()
                .iter()
                .find(|(id, _)| *id == session_id)
                .map(|(_, rec)| rec.clone());
            if let Some(rec) = completed {
                if rec.workspace_id != workspace_id {
                    bail!("sessionId {session_id} belongs to another workspace");
                }
                if let Some(input_chars) = chars.filter(|s| !s.is_empty()) {
                    if input_chars != "\u{0003}" {
                        bail!(
                            "Managed destructive-guard permits empty output polls and Ctrl-C (`\\u0003`) only on `write_stdin`."
                        );
                    }
                }
                return Ok(ProcessSessionSnapshot {
                    session_id,
                    output: String::new(),
                    output_truncated: false,
                    running: false,
                    exit_code: rec.exit_code,
                    wall_time_ms: rec.wall_time_ms,
                    interactive_desktop: rec.interactive_desktop,
                });
            }
            bail!("Unknown or expired process sessionId {session_id}");
        };

        {
            let g = session.inner.lock();
            if g.workspace_id != workspace_id {
                bail!("sessionId {session_id} belongs to another workspace");
            }
        }

        if let Some(input_chars) = chars.filter(|s| !s.is_empty()) {
            if input_chars == "\u{0003}" {
                let (job, pid) = {
                    let g = session.inner.lock();
                    (g.job.clone(), g.pid)
                };
                if let Some(j) = job {
                    j.terminate();
                } else if let Some(p) = pid {
                    terminate_pid(p);
                }
            } else {
                // Managed protect-roots guard permits empty polls and Ctrl-C (`\u0003`) only
                bail!(
                    "Managed destructive-guard permits empty output polls and Ctrl-C (`\\u0003`) only on `write_stdin`."
                );
            }
        }

        self.wait_and_drain(
            &session,
            session_id,
            yield_time_ms.clamp(100, 35_000),
            max_output_chars,
        )
        .await
    }

    async fn wait_and_drain(
        &self,
        session: &Arc<ManagedSession>,
        session_id: u32,
        wait_ms: u64,
        max_output_chars: usize,
    ) -> Result<ProcessSessionSnapshot> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notified = session.notify.notified();
            {
                let g = session.inner.lock();
                if !g.running {
                    break;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if tokio::time::timeout(deadline - now, notified).await.is_err() {
                break;
            }
        }

        let (
            raw_output,
            byte_capture_omitted,
            running,
            exit_code,
            wall_time_ms,
            interactive_desktop,
            ws_id,
        ) = {
            let mut g = session.inner.lock();
            let running = g.running;
            let (decoded, omitted) = g.unread_capture.drain_for_session(running);
            (
                strip_ansi(&decoded),
                omitted,
                running,
                g.exit_code,
                g.started_at.elapsed().as_millis() as u64,
                g.interactive_desktop.clone(),
                g.workspace_id.clone(),
            )
        };

        if !running {
            self.sessions.lock().remove(&session_id);
            self.record_completed_session(
                session_id,
                CompletedSessionRecord {
                    workspace_id: ws_id,
                    exit_code,
                    wall_time_ms,
                    interactive_desktop: interactive_desktop.clone(),
                },
            );
        }

        let failed = !running && exit_code.unwrap_or(1) != 0;
        let (output, truncated) = distill_command_output(&raw_output, max_output_chars, failed);

        Ok(ProcessSessionSnapshot {
            session_id,
            output,
            output_truncated: truncated || byte_capture_omitted,
            running,
            exit_code,
            wall_time_ms,
            interactive_desktop,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn short_command_runs_fast_without_shell_overhead() {
        let dir = tempdir().unwrap();
        let (prog, args) = if cfg!(windows) {
            (
                "cmd.exe".to_string(),
                vec!["/c".to_string(), "echo".to_string(), "hello-rust".to_string()],
            )
        } else {
            (
                "/bin/sh".to_string(),
                vec!["-c".to_string(), "echo hello-rust".to_string()],
            )
        };
        let res = run_short_command(ShortCommandInput {
            command: None,
            program: Some(prog),
            arguments: args,
            shell: None,
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 5,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res.exit_code, Some(0));
        assert!(res.text.contains("hello-rust"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn posix_auto_shell_executes_multiline_utf8_and_kills_process_group_on_timeout() {
        let dir = tempdir().unwrap();
        let res = run_short_command(ShortCommandInput {
            command: Some("msg='ARM64実測OK'\necho \"UNIX:$msg\"\n(exit 17)".to_string()),
            program: None,
            arguments: vec![],
            shell: Some("auto".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 5,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();
        assert_eq!(res.exit_code, Some(17));
        assert!(res.text.contains("UNIX:ARM64実測OK"));

        // Verify timeout kills background grandchild holding stdout open cleanly within ~1.2s
        let t0 = Instant::now();
        let timed = run_short_command(ShortCommandInput {
            command: Some("sleep 30 & wait".to_string()),
            program: None,
            arguments: vec![],
            shell: Some("auto".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 1,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();
        assert!(timed.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(4));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd_shell_preserves_embedded_double_quotes_and_spaces_verbatim() {
        let dir = tempdir().unwrap();
        let spaced_dir = dir.path().join("Program Files (VC Test)");
        std::fs::create_dir_all(&spaced_dir).unwrap();
        let bat_path = spaced_dir.join("vcvars mock.bat");
        std::fs::write(
            &bat_path,
            "@echo off\r\nset \"TEST_SDK_DIR=C:\\SDK Path With Spaces\\v1\"\r\necho ARG1=[%~1]\r\n",
        )
        .unwrap();

        let script = format!(
            "call \"{}\" \"commit message with spaces\" && set TEST_SDK_DIR",
            bat_path.display()
        );

        // 1. Explicit `shell: "cmd"`
        let res = run_short_command(ShortCommandInput {
            command: Some(script.clone()),
            program: None,
            arguments: vec![],
            shell: Some("cmd".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 5,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res.exit_code, Some(0), "cmd output: {}", res.text);
        assert!(res.text.contains("ARG1=[commit message with spaces]"), "got: {}", res.text);
        assert!(
            res.text.contains("TEST_SDK_DIR=C:\\SDK Path With Spaces\\v1"),
            "got: {}",
            res.text
        );

        // 2. `shell: "auto"` auto-routes `call "..."` batch invocations cleanly without retry!
        let res_auto = run_short_command(ShortCommandInput {
            command: Some(script),
            program: None,
            arguments: vec![],
            shell: Some("auto".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 5,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res_auto.exit_code, Some(0), "auto output: {}", res_auto.text);
        assert!(res_auto.text.contains("ARG1=[commit message with spaces]"));
        assert!(res_auto.text.contains("TEST_SDK_DIR=C:\\SDK Path With Spaces\\v1"));
    }

    #[test]
    fn strip_ansi_preserves_double_cr_lf_lines_without_blanking() {
        // Windows build tools frequently emit `\r\r\n`; previously `strip_suffix('\r')` + `rsplit('\r').next()`
        // wiped the entire line into `""`!
        let raw = "key1=alpha key2=beta\r\r\nprogress 10%\rprogress 100%\r\r\nkey3=gamma\r\n";
        let cleaned = strip_ansi(raw);
        assert_eq!(
            cleaned,
            "key1=alpha key2=beta\nprogress 100%\nkey3=gamma\n"
        );
    }

    #[test]
    fn streaming_utf8_drain_never_splits_multibyte_codepoints_or_crlf() {
        let sample = "シェーダー診断=OK\r\n";
        let bytes = sample.as_bytes();
        // Split right inside the 3-byte UTF-8 sequence for 'シ' (bytes 0..2, then rest)
        let mut buf = Vec::from(&bytes[..2]);
        assert_eq!(drain_complete_utf8_bytes(&mut buf, true), "");
        assert_eq!(buf.len(), 2);

        // Feed up to trailing `\r` before `\n`
        buf.extend_from_slice(&bytes[2..bytes.len() - 1]);
        let first = drain_complete_utf8_bytes(&mut buf, true);
        assert_eq!(first, "シェーダー診断=OK");
        assert_eq!(buf, b"\r");

        // Feed `\n` and finish
        buf.push(b'\n');
        let second = drain_complete_utf8_bytes(&mut buf, false);
        assert_eq!(strip_ansi(&second), "\n");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn powershell_does_not_hard_wrap_long_diagnostic_lines() {
        let dir = tempdir().unwrap();
        let long_kv: String = (0..32)
            .map(|i| format!("metric_{i:02}=0.9981234"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(long_kv.len() > 500);

        let script = format!("Write-Output '{long_kv}'");
        let res = run_short_command(ShortCommandInput {
            command: Some(script),
            program: None,
            arguments: vec![],
            shell: Some("powershell".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 10,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res.exit_code, Some(0));
        // Must appear on ONE single unbroken line with zero forced console-width wrapping!
        let body_lines: Vec<&str> = res.text.lines().skip(1).collect();
        assert_eq!(body_lines.len(), 1, "unexpected wrapping: {:?}", body_lines);
        assert_eq!(body_lines[0], long_kv);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn powershell_executes_multiline_blocks_with_blank_lines_and_utf8() {
        let dir = tempdir().unwrap();
        let script = "$val = 'マイドライブ実測OK'\nif ($val -like '*実測*') {\n\n  Write-Output \"BLOCK:$val\"\n}\nWrite-Output 'TAIL:DONE'";
        let res = run_short_command(ShortCommandInput {
            command: Some(script.to_string()),
            program: None,
            arguments: vec![],
            shell: Some("powershell".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 10,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res.exit_code, Some(0));
        let body_lines: Vec<&str> = res.text.lines().skip(1).collect();
        assert_eq!(body_lines, vec!["BLOCK:マイドライブ実測OK", "TAIL:DONE"]);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn powershell_propagates_native_nonzero_exit_code() {
        let dir = tempdir().unwrap();
        let res = run_short_command(ShortCommandInput {
            command: Some("cmd /c exit 42".to_string()),
            program: None,
            arguments: vec![],
            shell: Some("powershell".to_string()),
            cwd: dir.path().to_path_buf(),
            workspace_root: dir.path().to_path_buf(),
            timeout_secs: 10,
            full_output: false,
            max_output_chars: None,
            interactive: false,
        })
        .await
        .unwrap();

        assert_eq!(res.exit_code, Some(42));
    }

    #[test]
    fn looks_like_cmd_batch_invocation_handles_multibyte_utf8_safely() {
        assert!(!looks_like_cmd_batch_invocation("あいうえお"));
        assert!(!looks_like_cmd_batch_invocation("マイドライブ\\test"));
        assert!(!looks_like_cmd_batch_invocation("  あa"));
        assert!(looks_like_cmd_batch_invocation("call foo.bat"));
        assert!(looks_like_cmd_batch_invocation("  CALL \"a.bat\""));
    }

    #[cfg(windows)]
    #[test]
    fn user_path_expansion_and_dedup_prunes_missing_and_duplicates() {
        let dir = tempdir().unwrap();
        let existing_sub = dir.path().join("tools-bin");
        std::fs::create_dir_all(&existing_sub).unwrap();
        let missing_sub = dir.path().join("nonexistent-bin");

        let mut env_map = HashMap::new();
        env_map.insert(
            "TESTROOT".to_string(),
            dir.path().to_string_lossy().to_string(),
        );
        let expanded = expand_percent_env_tokens("%testroot%\\tools-bin", &env_map);
        assert_eq!(expanded, existing_sub.to_string_lossy());

        let base = format!(r"C:\Windows\system32;{}\", existing_sub.display());
        let extras = vec![
            existing_sub.to_string_lossy().to_string(),
            missing_sub.to_string_lossy().to_string(),
        ];
        let merged = merge_dedup_existing_path_entries(&base, &extras);
        let segs: Vec<&str> = merged.split(';').collect();
        assert_eq!(segs.len(), 2, "must deduplicate trailing-slash match and prune missing dir");
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_path_supplement_deduplicates_and_adds_user_cargo_bin() {
        let dir = tempdir().unwrap();
        let cargo_bin = dir.path().join(".cargo").join("bin");
        std::fs::create_dir_all(&cargo_bin).unwrap();
        let mut env_map = HashMap::new();
        env_map.insert("HOME".to_string(), dir.path().to_string_lossy().to_string());
        let merged = supplement_unix_user_path("/usr/bin:/usr/bin:/bin", &env_map);
        let segs: Vec<&str> = merged.split(':').collect();
        assert!(segs.contains(&cargo_bin.to_str().unwrap()));
        assert_eq!(segs.iter().filter(|&&s| s == "/usr/bin").count(), 1);
    }

    #[test]
    fn sanitized_env_strips_acx_internal_secrets() {
        let env_map = build_sanitized_env();
        assert!(!env_map.contains_key("ACX_HTTP_TOKEN"));
        assert!(!env_map.contains_key("ACX_ALLOW_SECRETS"));
    }

    #[test]
    fn head_tail_capture_preserves_head_and_real_tail_beyond_cap() {
        let mut cap = HeadTailCapture::new(32, 64);
        cap.push_slice(b"HEAD_MARKER_START_0123456789____");
        for i in 0..100 {
            cap.push_slice(format!("middle_noise_line_{i:04}\n").as_bytes());
        }
        cap.push_slice(b"test result: FAILED. 1 failed; TAIL_MARKER_END\n");

        let out = String::from_utf8_lossy(&cap.materialize()).to_string();
        assert!(out.starts_with("HEAD_MARKER_START_"));
        assert!(out.contains("omitted"));
        assert!(out.contains("test result: FAILED. 1 failed; TAIL_MARKER_END"));
        assert!(cap.total_bytes() > 1000);
    }

    #[tokio::test]
    async fn seq_extreme_i64_bounds_never_overflow_and_uname_matches_platform() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();

        // 1. `seq i64::MIN i64::MAX` must not overflow `last - first` (exceeds 5,000 cap -> falls back or errors cleanly, never panics)
        let mk_input = |cmd: &str| ShortCommandInput {
            command: Some(cmd.to_string()),
            program: None,
            arguments: Vec::new(),
            shell: Some("auto".to_string()),
            cwd: root.clone(),
            workspace_root: root.clone(),
            timeout_secs: 3,
            full_output: false,
            max_output_chars: Some(4000),
            interactive: false,
        };
        assert!(
            try_run_in_process_builtin(&mk_input("seq -9223372036854775808 9223372036854775807"))
                .is_none()
        );

        // 2. `seq (i64::MAX - 1) i64::MAX` must not overflow on final `v + step`
        let near_max =
            try_run_in_process_builtin(&mk_input("seq 9223372036854775806 9223372036854775807"))
                .expect("in-process seq");
        assert!(near_max.text.contains("9223372036854775806"));
        assert!(near_max.text.contains("9223372036854775807"));

        // 3. `uname -s` must report actual platform, never hardcoded Windows_NT on Unix
        let uname = try_run_in_process_builtin(&mk_input("uname -s")).expect("uname builtin");
        if cfg!(windows) {
            assert!(uname.text.contains("Windows_NT"));
        } else if cfg!(target_os = "linux") {
            assert!(uname.text.contains("Linux"));
        } else if cfg!(target_os = "macos") {
            assert!(uname.text.contains("Darwin"));
        }
    }

    #[tokio::test]
    async fn wave3_session_head_tail_capture_git_cycle_and_hash_comments() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();

        // 1. Self-referencing symbolic ref cycle must return None cleanly (no stack overflow)
        let git_dir = root.join(".git");
        fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/loop_a\n").unwrap();
        fs::write(git_dir.join("refs/heads/loop_a"), "ref: refs/heads/loop_b\n").unwrap();
        fs::write(git_dir.join("refs/heads/loop_b"), "ref: refs/heads/loop_a\n").unwrap();
        assert!(resolve_git_ref_to_sha(&git_dir, &git_dir, "HEAD").is_none());

        // 2. Shell `#` trailing comment must not be passed as literal arguments by builtin/direct fast path
        let comment_res = run_short_command(ShortCommandInput {
            command: Some("echo hello_token # trailing_comment_ignored".to_string()),
            program: None,
            arguments: Vec::new(),
            shell: Some("auto".to_string()),
            cwd: root.clone(),
            workspace_root: root.clone(),
            timeout_secs: 5,
            full_output: false,
            max_output_chars: Some(4000),
            interactive: false,
        })
        .await
        .unwrap();
        assert!(comment_res.text.contains("hello_token"));
        assert!(
            !comment_res.text.contains("trailing_comment_ignored"),
            "unquoted `#` comment leaked into stdout: {}",
            comment_res.text
        );

        // 3. In-process `cat` / `head` / `wc` builtin must block sensitive key files (`server.key`)
        fs::write(root.join("server.key"), "PRIVATE_KEY_MATERIAL\n").unwrap();
        let cat_key = try_run_in_process_builtin(&ShortCommandInput {
            command: Some("cat server.key".to_string()),
            program: None,
            arguments: Vec::new(),
            shell: Some("auto".to_string()),
            cwd: root.clone(),
            workspace_root: root.clone(),
            timeout_secs: 3,
            full_output: false,
            max_output_chars: Some(4000),
            interactive: false,
        })
        .expect("handled by builtin guard");
        assert_eq!(cat_key.exit_code, Some(1));
        assert!(!cat_key.text.contains("PRIVATE_KEY_MATERIAL"));

        // 4. Background session emitting >650 KiB must retain BOTH head and tail and set `output_truncated: true`
        let mgr = ProcessSessionManager::new();
        let (flood_cmd, flood_shell) = if cfg!(windows) {
            (
                "Write-Output 'BG_HEAD_START'; 1..9500 | ForEach-Object { Write-Output ('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_' + $_) }; Write-Output 'BG_TAIL_END_MARKER'",
                "powershell",
            )
        } else {
            (
                "echo BG_HEAD_START; i=0; while [ $i -lt 9500 ]; do echo 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_$i; i=$((i+1)); done; echo BG_TAIL_END_MARKER",
                "bash",
            )
        };
        let mut snap = mgr
            .start_command("ws-bg", &root, &root, flood_cmd, Some(flood_shell), 15_000, 40_000, false)
            .await
            .unwrap();
        let mut combined_out = snap.output.clone();
        let mut any_truncated = snap.output_truncated;
        while snap.running {
            snap = mgr
                .poll_or_control("ws-bg", snap.session_id, None, 10_000, 40_000)
                .await
                .unwrap();
            combined_out.push('\n');
            combined_out.push_str(&snap.output);
            any_truncated |= snap.output_truncated;
        }
        assert!(
            combined_out.contains("BG_TAIL_END_MARKER"),
            "background session dropped >512 KiB tail! len={}",
            combined_out.len()
        );
        assert!(any_truncated, "expected output_truncated=true on >650 KiB session");
    }

    #[test]
    fn multiline_quoted_cmd_parses_to_direct_argv_without_touching_normal_cmd() {
        assert!(!has_newline_inside_double_quotes(
            "call \"C:\\Program Files\\vcvars64.bat\"\ncl.exe /O2 main.cpp"
        ));
        assert!(has_newline_inside_double_quotes(
            "\"C:\\Python\\python.exe\" -c \"import sys\nvals = [1, 2, 3]\nprint(sum(vals))\""
        ));

        let (exe, args) = try_parse_direct_multiline_argv(
            "\"C:\\Python\\python.exe\" -c \"import sys\nvals = [1, 2, 3]\nprint('OK=' + str(sum(vals)))\"",
        )
        .unwrap();
        assert_eq!(exe, "C:\\Python\\python.exe");
        assert_eq!(
            args,
            vec![
                "-c".to_string(),
                "import sys\nvals = [1, 2, 3]\nprint('OK=' + str(sum(vals)))".to_string()
            ]
        );

        assert_eq!(
            normalize_powershell_leading_quoted_exe("\"C:\\Python\\python.exe\" -c \"print(1)\""),
            "& \"C:\\Python\\python.exe\" -c \"print(1)\""
        );
        assert_eq!(
            normalize_powershell_leading_quoted_exe("$x = \"hello.exe\""),
            "$x = \"hello.exe\""
        );
    }

    #[tokio::test]
    async fn write_stdin_post_exit_repoll_is_idempotent_and_workspace_isolated() {
        let dir = tempdir().unwrap();
        let mgr = ProcessSessionManager::new();
        let (cmd, sh) = if cfg!(windows) {
            ("cmd /C echo idempotent_done", "cmd")
        } else {
            ("echo idempotent_done", "sh")
        };
        let snap1 = mgr
            .start_command(
                "ws_alpha",
                dir.path(),
                dir.path(),
                cmd,
                Some(sh),
                2_000,
                8_000,
                false,
            )
            .await
            .unwrap();
        assert!(!snap1.running);
        assert_eq!(snap1.exit_code, Some(0));
        assert!(snap1.output.contains("idempotent_done"));

        // Follow-up poll after completion must succeed idempotently instead of throwing TOOL_ERROR
        let snap2 = mgr
            .poll_or_control("ws_alpha", snap1.session_id, None, 500, 8_000)
            .await
            .unwrap();
        assert!(!snap2.running);
        assert_eq!(snap2.exit_code, Some(0));
        assert!(snap2.output.is_empty());

        // Cross-workspace guard must still reject foreign workspaceId
        assert!(
            mgr.poll_or_control("ws_other", snap1.session_id, None, 500, 8_000)
                .await
                .is_err()
        );
        // Truly unknown sessionId must still error
        assert!(
            mgr.poll_or_control("ws_alpha", 999_999, None, 500, 8_000)
                .await
                .is_err()
        );
    }
}
