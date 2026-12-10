//! Competing MCP tool-surface profiles for empirical architecture evaluation:
//! - `Granular10` (`granular10`): 10 familiar single-purpose tools (`open_workspace`, `batch`, `read`, `grep`, `glob`, `ls`, `write`, `edit`, `apply_patch`, `exec`)
//! - `Lean5` (`lean5`): 5 orthogonal zero-ceremony Context I/O primitives (`batch`, `read`, `grep`, `mutate`, `exec`)
//! - `Capsule3` (`capsule3`): 3 ultra-compact primitives (`inspect`, `mutate`, `exec`)

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SurfaceProfile {
    Granular10,
    Lean5,
    Capsule3,
}

impl SurfaceProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "granular" | "granular10" | "full" | "10" => Some(Self::Granular10),
            "lean" | "lean5" | "5" | "default" => Some(Self::Lean5),
            "capsule" | "capsule3" | "triad" | "triad3" | "3" => Some(Self::Capsule3),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Granular10 => "granular10",
            Self::Lean5 => "lean5",
            Self::Capsule3 => "capsule3",
        }
    }

    pub fn instructions(&self) -> &'static str {
        match self {
            Self::Granular10 => concat!(
                "acxio (acx) in-RAM Context I/O active. ",
                "1) Combine multi-file reads/greps/globs/ls into ONE `batch({operations:[...]})` call (`op:\"skeleton\"` folds fn bodies -88%; `filesOnly:true` maps grep hit counts). ",
                "2) Mutate + compile-test in 1 turn via `edit`/`write`/`apply_patch` with `verify:\"cargo test ...\"` (auto-attaches +-3 error lines). ",
                "3) Use `exec` for builds/tests/git (`sessionId` polls running jobs)."
            ),
            Self::Lean5 => concat!(
                "acxio (acx) Lean-5 in-RAM Context I/O active (workspace pre-bound; zero shell ceremony). ",
                "1) Explore in 1 turn with `batch({ops:[...]})` (`op:\"skeleton\"` folds fn bodies -88%, `op:\"outline\"` lists symbols, `op:\"grep\"` with `filesOnly:true` maps hits, `op:\"read\"` with `symbol` slices 1 item). ",
                "2) Edit/create/patch + verify in 1 turn via `mutate({path, edits|content|patch, verify:\"cargo test ...\"})` (auto-attaches +-3 RAM error context). ",
                "3) Run commands/tests/git via `exec({cmd})` (or `sessionId` to poll)."
            ),
            Self::Capsule3 => concat!(
                "acxio (acx) Capsule-3 in-RAM Context I/O active (workspace pre-bound). ",
                "1) `inspect`: pass `ops:[{op:\"skeleton\"|\"read\"|\"grep\"|\"outline\"|\"glob\"|\"ls\"|\"git_status\", ...}]` for parallel multi-op queries, or flat `{pattern, filesOnly}` / `{path, mode:\"skeleton\", symbol}` (or `{}` for repo map). ",
                "2) `mutate`: `{path, edits:[{oldText,newText}] | content | patch, verify:\"cargo test ...\"}` mutates + verifies in 1 turn with +-3 error lines. ",
                "3) `exec`: `{cmd}` runs commands/tests/git (or `{sessionId}` to poll)."
            ),
        }
    }

    pub fn tools(&self) -> Vec<Value> {
        match self {
            Self::Granular10 => granular10_catalog(),
            Self::Lean5 => lean5_catalog(),
            Self::Capsule3 => capsule3_catalog(),
        }
    }

    /// Total UTF-8 bytes of LLM-facing schema (`name` + `description` + `inputSchema`).
    pub fn llm_schema_bytes(&self) -> usize {
        self.tools()
            .iter()
            .map(|t| {
                json!({
                    "name": t.get("name"),
                    "description": t.get("description"),
                    "inputSchema": t.get("inputSchema"),
                })
                .to_string()
                .len()
            })
            .sum()
    }
}

fn tool_def(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    let mut schema = serde_json::Map::with_capacity(4);
    schema.insert("type".to_string(), json!("object"));
    schema.insert("properties".to_string(), properties);
    if !required.is_empty() {
        schema.insert("required".to_string(), json!(required));
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": Value::Object(schema),
    })
}

fn batch_item_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "op": { "type": "string", "enum": ["read", "skeleton", "outline", "symbols", "grep", "glob", "ls", "git_status", "cmd"] },
            "path": { "type": "string" },
            "symbol": { "type": "string" },
            "mode": { "type": "string", "enum": ["auto", "content", "outline", "skeleton"] },
            "pattern": { "type": "string" },
            "query": { "type": "string" },
            "include": { "type": "string" },
            "filesOnly": { "type": "boolean" },
            "ignoreCase": { "type": "boolean" },
            "context": { "type": "integer" },
            "startLine": { "type": "integer" },
            "endLine": { "type": "integer" },
            "limit": { "type": "integer" },
            "maxMatches": { "type": "integer" },
            "command": { "type": "string" }
        },
        "required": ["op"]
    })
}

fn mutate_tool() -> Value {
    tool_def(
        "mutate",
        "Edit (`edits`), create/overwrite (`content`), or patch (`patch`) file(s) atomically + optional same-turn `verify` cmd (auto-attaches +-3 error lines on failure).",
        json!({
            "path": { "type": "string" },
            "edits": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "oldText": { "type": "string" },
                        "newText": { "type": "string" }
                    },
                    "required": ["oldText", "newText"]
                }
            },
            "content": { "type": "string" },
            "patch": { "type": "string" },
            "verify": { "type": "string" }
        }),
        &[],
    )
}

fn exec_tool() -> Value {
    tool_def(
        "exec",
        "Run command/build/test/git (`cmd` or `program`+`args`), or poll/send input to an active background job via `sessionId`.",
        json!({
            "cmd": { "type": "string" },
            "program": { "type": "string" },
            "args": { "type": "array", "items": { "type": "string" } },
            "cwd": { "type": "string" },
            "shell": { "type": "string", "enum": ["auto", "powershell", "cmd", "bash"] },
            "timeoutMs": { "type": "integer" },
            "background": { "type": "boolean" },
            "sessionId": { "type": "integer" },
            "input": { "type": "string" }
        }),
        &[],
    )
}

fn capsule3_catalog() -> Vec<Value> {
    vec![
        tool_def(
            "inspect",
            "In-RAM code explorer: pass `ops` (<=16 parallel read/skeleton/outline/symbols/grep/glob/ls/git_status/cmd), OR flat `pattern` (SIMD grep), OR `path` (`mode:\"skeleton\"|\"outline\"|\"content\"`, `symbol`, `startLine`..`endLine`), OR `glob`, OR `{}` for workspace topology.",
            json!({
                "ops": { "type": "array", "items": batch_item_schema() },
                "path": { "type": "string" },
                "mode": { "type": "string", "enum": ["auto", "content", "outline", "skeleton"] },
                "symbol": { "type": "string" },
                "startLine": { "type": "integer" },
                "endLine": { "type": "integer" },
                "fresh": { "type": "boolean" },
                "dedup": { "type": "boolean" },
                "pattern": { "type": "string" },
                "include": { "type": "string" },
                "filesOnly": { "type": "boolean" },
                "ignoreCase": { "type": "boolean" },
                "context": { "type": "integer" },
                "glob": { "type": "string" }
            }),
            &[],
        ),
        mutate_tool(),
        exec_tool(),
    ]
}

fn lean5_catalog() -> Vec<Value> {
    vec![
        tool_def(
            "batch",
            "Run <=16 parallel in-RAM ops (`read`, `skeleton`, `outline`, `symbols`, `grep`, `glob`, `ls`, `git_status`, `cmd`). Empty `ops` returns workspace topology.",
            json!({
                "ops": { "type": "array", "items": batch_item_schema() }
            }),
            &["ops"],
        ),
        tool_def(
            "read",
            "Read file(s) from RAM. `mode:\"skeleton\"` folds fn bodies (-88% tok), `mode:\"outline\"` lists symbols, `symbol` slices 1 item; unchanged re-reads auto-stub (`fresh:true` forces full).",
            json!({
                "path": { "type": "string" },
                "paths": { "type": "array", "items": { "type": "string" } },
                "mode": { "type": "string", "enum": ["auto", "content", "outline", "skeleton"] },
                "symbol": { "type": "string" },
                "startLine": { "type": "integer" },
                "endLine": { "type": "integer" },
                "limit": { "type": "integer" },
                "fresh": { "type": "boolean" },
                "dedup": { "type": "boolean" }
            }),
            &[],
        ),
        tool_def(
            "grep",
            "128-bit Bloom + SIMD regex search (definitions ranked first with `[in fn]` tags; `filesOnly:true` returns compact file+count map).",
            json!({
                "pattern": { "type": "string" },
                "path": { "type": "string" },
                "include": { "type": "string" },
                "filesOnly": { "type": "boolean" },
                "ignoreCase": { "type": "boolean" },
                "context": { "type": "integer" },
                "maxMatches": { "type": "integer" }
            }),
            &["pattern"],
        ),
        mutate_tool(),
        exec_tool(),
    ]
}

fn granular10_catalog() -> Vec<Value> {
    vec![
        tool_def(
            "open_workspace",
            "Bind/inspect workspace directory; returns file topology & Git status.",
            json!({ "path": { "type": "string" } }),
            &[],
        ),
        tool_def(
            "batch",
            "Run <=16 parallel ops (`read`, `skeleton`, `outline`, `symbols`, `grep`, `glob`, `ls`, `git_status`, `cmd`).",
            json!({
                "operations": { "type": "array", "items": batch_item_schema() }
            }),
            &["operations"],
        ),
        tool_def(
            "read",
            "Read file(s). `mode:\"skeleton\"` folds fn bodies (-88% tok), `mode:\"outline\"` maps symbols, `symbol` slices 1 declaration.",
            json!({
                "path": { "type": "string" },
                "mode": { "type": "string", "enum": ["auto", "content", "outline", "skeleton"] },
                "symbol": { "type": "string" },
                "startLine": { "type": "integer" },
                "endLine": { "type": "integer" },
                "limit": { "type": "integer" },
                "fresh": { "type": "boolean" },
                "dedup": { "type": "boolean" }
            }),
            &["path"],
        ),
        tool_def(
            "grep",
            "RAM-indexed regex search (definitions first, `[in fn]` tags; `filesOnly:true` for path+count map).",
            json!({
                "pattern": { "type": "string" },
                "path": { "type": "string" },
                "include": { "type": "string" },
                "filesOnly": { "type": "boolean" },
                "ignoreCase": { "type": "boolean" },
                "context": { "type": "integer" },
                "maxMatches": { "type": "integer" }
            }),
            &["pattern"],
        ),
        tool_def(
            "glob",
            "Gitignore-aware file glob search.",
            json!({
                "pattern": { "type": "string" },
                "path": { "type": "string" }
            }),
            &["pattern"],
        ),
        tool_def(
            "ls",
            "List directory entries & sizes.",
            json!({ "path": { "type": "string" } }),
            &[],
        ),
        tool_def(
            "write",
            "Create/overwrite file + optional `verify` cmd.",
            json!({
                "path": { "type": "string" },
                "content": { "type": "string" },
                "verify": { "type": "string" }
            }),
            &["path", "content"],
        ),
        tool_def(
            "edit",
            "CRLF/indent-resilient surgical text edits + optional `verify` cmd.",
            json!({
                "path": { "type": "string" },
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "oldText": { "type": "string" },
                            "newText": { "type": "string" }
                        },
                        "required": ["oldText", "newText"]
                    }
                },
                "verify": { "type": "string" }
            }),
            &["path", "edits"],
        ),
        tool_def(
            "apply_patch",
            "Apply `*** Begin Patch`...`*** End Patch` fuzzy diff + optional `verify` cmd.",
            json!({
                "patch": { "type": "string" },
                "verify": { "type": "string" }
            }),
            &["patch"],
        ),
        exec_tool(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_bytes_strictly_decrease_across_profiles() {
        let g10 = SurfaceProfile::Granular10.llm_schema_bytes();
        let l5 = SurfaceProfile::Lean5.llm_schema_bytes();
        let c3 = SurfaceProfile::Capsule3.llm_schema_bytes();
        println!("Schema bytes -> granular10={g10} B, lean5={l5} B, capsule3={c3} B");
        assert!(c3 < l5 && l5 < g10);
    }
}
