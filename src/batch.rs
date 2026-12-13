use crate::cache::WorkspaceCache;
use crate::fs_tools::{
    GrepPrepared, ReadMode, ReadTarget, compute_weighted_waterfill_caps,
    execute_glob, execute_grep_prepared_with_case, execute_ls, execute_read, execute_symbols,
    truncate_lines_clean,
};
use crate::runner::{ShortCommandInput, distill_command_output, run_short_command};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use crate::access::DirectoryAccessPolicy;
use tokio::task::JoinSet;

const MAX_BATCH_OPS: usize = 16;
const BASE_BATCH_CHARS: usize = 36_000;
const PER_EXTRA_OP_BATCH_CHARS: usize = 24_000;
const MAX_DEFAULT_BATCH_CHARS: usize = 160_000;
const MAX_EXPLICIT_BATCH_CHARS: usize = 250_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BatchOperation {
    Read {
        #[serde(
            alias = "file_path",
            alias = "filePath",
            alias = "file",
            alias = "target",
            alias = "include"
        )]
        path: String,
        #[serde(default, alias = "start_line", alias = "startLine")]
        offset: Option<usize>,
        #[serde(default, alias = "max_lines", alias = "maxLines")]
        limit: Option<usize>,
        #[serde(default, alias = "endLine")]
        end_line: Option<usize>,
        #[serde(default)]
        symbol: Option<String>,
        #[serde(default)]
        mode: Option<ReadMode>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Skeleton {
        #[serde(
            alias = "file_path",
            alias = "filePath",
            alias = "file",
            alias = "target",
            alias = "include"
        )]
        path: String,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Outline {
        #[serde(
            alias = "file_path",
            alias = "filePath",
            alias = "file",
            alias = "target",
            alias = "include"
        )]
        path: String,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Symbols {
        #[serde(alias = "pattern", alias = "symbol", alias = "name")]
        query: String,
        #[serde(default, alias = "file_path", alias = "filePath")]
        path: Option<String>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Grep {
        #[serde(alias = "query")]
        pattern: String,
        #[serde(default, alias = "file_path", alias = "filePath")]
        path: Option<String>,
        #[serde(default)]
        include: Option<String>,
        #[serde(default)]
        context: Option<usize>,
        #[serde(
            default,
            alias = "ignoreCase",
            alias = "case_insensitive",
            alias = "caseInsensitive"
        )]
        ignore_case: bool,
        #[serde(
            default,
            alias = "filesOnly",
            alias = "files_only"
        )]
        files_only: bool,
        #[serde(
            default,
            alias = "maxMatches",
            alias = "limit",
            alias = "max_results",
            alias = "maxResults"
        )]
        max_matches: Option<usize>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Glob {
        #[serde(alias = "query", alias = "glob")]
        pattern: String,
        #[serde(default, alias = "file_path", alias = "filePath")]
        path: Option<String>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    Ls {
        #[serde(default, alias = "file_path", alias = "filePath")]
        path: Option<String>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
    GitStatus,
    Cmd {
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        program: Option<String>,
        #[serde(default, deserialize_with = "deserialize_string_or_vec")]
        arguments: Vec<String>,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default, alias = "workingDirectory", alias = "workdir")]
        cwd: Option<String>,
        #[serde(default, alias = "maxChars")]
        max_chars: Option<usize>,
    },
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrVec {
        Vec(Vec<String>),
        Str(String),
    }
    match Option::<StrOrVec>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(StrOrVec::Vec(v)) => Ok(v),
        Some(StrOrVec::Str(s)) => Ok(s.split_whitespace().map(String::from).collect()),
    }
}

impl BatchOperation {
    pub fn first_path_hint(&self) -> Option<&str> {
        match self {
            Self::Read { path, .. }
            | Self::Skeleton { path, .. }
            | Self::Outline { path, .. } => Some(path.as_str()),
            Self::Symbols { path, .. }
            | Self::Grep { path, .. }
            | Self::Glob { path, .. }
            | Self::Ls { path, .. } => path.as_deref(),
            Self::GitStatus | Self::Cmd { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchStepSummary {
    pub index: usize,
    pub op: String,
    pub ok: bool,
    pub duration_ms: u64,
    #[serde(default)]
    pub truncated: bool,
}

enum StepPayload {
    Text {
        text: String,
        pre_truncated: bool,
    },
    Read {
        cache: Arc<WorkspaceCache>,
        access: DirectoryAccessPolicy,
        ws_root: PathBuf,
        target: ReadTarget,
        rendered: String,
        truncated: bool,
    },
    Grep {
        prepared: GrepPrepared,
        max_matches: Option<usize>,
        rendered: String,
        capped: bool,
    },
    Cmd {
        raw_text: String,
        failed: bool,
        pre_truncated: bool,
    },
}

impl StepPayload {
    fn natural_len(&self) -> usize {
        match self {
            Self::Text { text, .. } => text.len(),
            Self::Read { rendered, .. } => rendered.len(),
            Self::Grep { rendered, .. } => rendered.len(),
            Self::Cmd { raw_text, .. } => raw_text.len(),
        }
    }

    fn render_within(self, cap: usize) -> (String, bool) {
        match self {
            Self::Text {
                text,
                pre_truncated,
            } => {
                if text.len() <= cap {
                    (text, pre_truncated)
                } else {
                    (truncate_lines_clean(&text, cap), true)
                }
            }
            Self::Read {
                cache,
                access,
                ws_root,
                mut target,
                rendered,
                truncated,
            } => {
                if rendered.len() <= cap {
                    (rendered, truncated)
                } else {
                    target.max_chars = Some(cap);
                    match execute_read(&cache, &access, &ws_root, &[target], Some(cap)) {
                        Ok(re) => {
                            let any_trunc = re.files.iter().any(|f| f.truncated);
                            (re.text, any_trunc)
                        }
                        Err(_) => (truncate_lines_clean(&rendered, cap), true),
                    }
                }
            }
            Self::Grep {
                prepared,
                max_matches,
                rendered,
                capped,
            } => {
                if rendered.len() <= cap {
                    (rendered, capped)
                } else {
                    prepared.render_with_flag(cap, max_matches)
                }
            }
            Self::Cmd {
                raw_text,
                failed,
                pre_truncated,
            } => {
                if raw_text.len() <= cap {
                    (raw_text, pre_truncated)
                } else {
                    let (distilled, trunc) = distill_command_output(&raw_text, cap, failed);
                    (distilled, trunc || pre_truncated)
                }
            }
        }
    }
}

struct CompletedStep {
    index: usize,
    summary: BatchStepSummary,
    header: String,
    weight: u32,
    payload: StepPayload,
}

/// Parallel compound pipeline with Operation-Scaled Budgets & Two-Stage Weighted Water-Filling:
/// 1. Scales default total character budget dynamically (`28k ..= 120k`, explicit up to `250k`)
///    so 4–8 file C++ batches finish in 1 turn without pagination loops.
/// 2. Executes up to 16 steps concurrently without premature `total / N` starvation.
/// 3. Redistributes 100% of unused budget from small/error steps to larger `read`/`grep` steps,
///    and cleanly re-renders constrained `read` / `grep` steps with exact `next offset=...` headers!
pub async fn execute_batch(
    cache: Arc<WorkspaceCache>,
    access: DirectoryAccessPolicy,
    workspace_root: PathBuf,
    operations: Vec<BatchOperation>,
    max_total_chars: Option<usize>,
) -> Result<(String, Vec<BatchStepSummary>)> {
    if operations.is_empty() {
        bail!("operations array cannot be empty");
    }
    if operations.len() > MAX_BATCH_OPS {
        bail!("batch supports at most {MAX_BATCH_OPS} operations per call");
    }

    let scaled_default = (BASE_BATCH_CHARS
        + operations.len().saturating_sub(1) * PER_EXTRA_OP_BATCH_CHARS)
        .min(MAX_DEFAULT_BATCH_CHARS);
    let total_budget = max_total_chars
        .unwrap_or(scaled_default)
        .clamp(2_048, MAX_EXPLICIT_BATCH_CHARS);
    let soft_op_ceiling = ((total_budget * 4) / 5).max(8_192);

    let batch_started = Instant::now();

    let needs_index = operations
        .iter()
        .filter(|op| {
            matches!(
                op,
                BatchOperation::Grep { .. }
                    | BatchOperation::Glob { .. }
                    | BatchOperation::Symbols { .. }
            )
        })
        .count()
        > 1;
    if needs_index {
        let c_warm = cache.clone();
        let r_warm = workspace_root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = c_warm.file_index(&r_warm);
        })
        .await;
    }

    let mut join_set = JoinSet::new();

    for (index, op) in operations.into_iter().enumerate() {
        let cache = cache.clone();
        let access = access.clone();
        let ws_root = workspace_root.clone();

        join_set.spawn(async move {
            let started = Instant::now();
            let op_label = op_name(&op);
            let weight = op_priority_weight(&op);

            let outcome: Result<StepPayload> = match op {
                BatchOperation::Read {
                    path,
                    offset,
                    mut limit,
                    end_line,
                    symbol,
                    mode,
                    max_chars,
                } => {
                    if limit.is_none() {
                        if let Some(el) = end_line {
                            let start = offset.unwrap_or(1).max(1);
                            if el >= start {
                                limit = Some(el - start + 1);
                            }
                        }
                    }
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    let target = ReadTarget {
                        path,
                        offset,
                        limit,
                        mode: Some(mode.unwrap_or(ReadMode::Auto)),
                        symbol,
                        max_chars: Some(cap),
                        known_sha256: None,
                    };
                    tokio::task::spawn_blocking(move || {
                        let res = execute_read(&cache, &access, &ws_root, &[target.clone()], Some(cap))?;
                        let any_trunc = res.files.iter().any(|f| f.truncated);
                        Ok(StepPayload::Read {
                            cache,
                            access,
                            ws_root,
                            target,
                            rendered: res.text,
                            truncated: any_trunc,
                        })
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Skeleton { path, max_chars } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    let target = ReadTarget {
                        path,
                        offset: None,
                        limit: None,
                        mode: Some(ReadMode::Skeleton),
                        symbol: None,
                        max_chars: Some(cap),
                        known_sha256: None,
                    };
                    tokio::task::spawn_blocking(move || {
                        let res = execute_read(&cache, &access, &ws_root, &[target.clone()], Some(cap))?;
                        let any_trunc = res.files.iter().any(|f| f.truncated);
                        Ok(StepPayload::Read {
                            cache,
                            access,
                            ws_root,
                            target,
                            rendered: res.text,
                            truncated: any_trunc,
                        })
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Outline { path, max_chars } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    let target = ReadTarget {
                        path,
                        offset: None,
                        limit: None,
                        mode: Some(ReadMode::Outline),
                        symbol: None,
                        max_chars: Some(cap),
                        known_sha256: None,
                    };
                    tokio::task::spawn_blocking(move || {
                        let res = execute_read(&cache, &access, &ws_root, &[target.clone()], Some(cap))?;
                        let any_trunc = res.files.iter().any(|f| f.truncated);
                        Ok(StepPayload::Read {
                            cache,
                            access,
                            ws_root,
                            target,
                            rendered: res.text,
                            truncated: any_trunc,
                        })
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Symbols {
                    query,
                    path,
                    max_chars,
                } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    tokio::task::spawn_blocking(move || {
                        execute_symbols(&cache, &access, &ws_root, &query, path.as_deref()).map(
                            |(t, _)| {
                                let pre_truncated = t.len() > cap;
                                StepPayload::Text {
                                    text: truncate_lines_clean(&t, cap),
                                    pre_truncated,
                                }
                            },
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Grep {
                    pattern,
                    path,
                    include,
                    context,
                    ignore_case,
                    files_only,
                    max_matches,
                    max_chars,
                } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    tokio::task::spawn_blocking(move || {
                        let prepared = execute_grep_prepared_with_case(
                            &cache,
                            &access,
                            &ws_root,
                            &pattern,
                            path.as_deref(),
                            include.as_deref(),
                            context.unwrap_or(0),
                            ignore_case,
                        )?;
                        if files_only {
                            let (text, pre_truncated) =
                                prepared.render_files_summary_with_flag(cap, max_matches);
                            return Ok(StepPayload::Text {
                                text,
                                pre_truncated,
                            });
                        }
                        let (rendered, capped) = prepared.render_with_flag(cap, max_matches);
                        Ok(StepPayload::Grep {
                            prepared,
                            max_matches,
                            rendered,
                            capped,
                        })
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Glob {
                    pattern,
                    path,
                    max_chars,
                } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    tokio::task::spawn_blocking(move || {
                        execute_glob(&cache, &access, &ws_root, &pattern, path.as_deref()).map(
                            |(t, _)| {
                                let pre_truncated = t.len() > cap || t.contains("(capped at ");
                                StepPayload::Text {
                                    text: truncate_lines_clean(&t, cap),
                                    pre_truncated,
                                }
                            },
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::Ls { path, max_chars } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    tokio::task::spawn_blocking(move || {
                        execute_ls(&access, &ws_root, path.as_deref().unwrap_or(".")).map(
                            |(t, _)| {
                                let pre_truncated = t.len() > cap;
                                StepPayload::Text {
                                    text: truncate_lines_clean(&t, cap),
                                    pre_truncated,
                                }
                            },
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("task join error: {e}")))
                }

                BatchOperation::GitStatus => run_short_command(ShortCommandInput {
                    command: None,
                    program: Some("git".to_string()),
                    arguments: vec![
                        "--no-optional-locks".to_string(),
                        "status".to_string(),
                        "--short".to_string(),
                        "--branch".to_string(),
                        "--untracked-files=normal".to_string(),
                    ],
                    shell: None,
                    cwd: ws_root.clone(),
                    workspace_root: ws_root,
                    timeout_secs: 5,
                    full_output: false,
                    max_output_chars: Some(soft_op_ceiling),
                    interactive: false,
                })
                .await
                .map(|r| StepPayload::Cmd {
                    failed: r.timed_out || r.exit_code.unwrap_or(1) != 0,
                    pre_truncated: r.output_truncated,
                    raw_text: r.text,
                }),

                BatchOperation::Cmd {
                    command,
                    program,
                    arguments,
                    shell,
                    cwd,
                    max_chars,
                } => {
                    let cap = max_chars
                        .map(|c| c.clamp(256, total_budget))
                        .unwrap_or(soft_op_ceiling);
                    let resolved_cwd = match cwd.filter(|s| !s.trim().is_empty()) {
                        Some(rel) => match access.authorize_path(&rel, Some(&ws_root)) {
                            Ok(p) => p,
                            Err(e) => {
                                return CompletedStep {
                                    index,
                                    summary: BatchStepSummary {
                                        index,
                                        op: op_label.clone(),
                                        ok: false,
                                        duration_ms: started.elapsed().as_millis() as u64,
                                        truncated: false,
                                    },
                                    header: format!("--- [#{} {} · ERROR] ---\n", index + 1, op_label),
                                    weight: 10,
                                    payload: StepPayload::Text {
                                        text: format!("ERROR: {e:#}"),
                                        pre_truncated: false,
                                    },
                                };
                            }
                        },
                        None => ws_root.clone(),
                    };
                    let ws_root_after = ws_root.clone();
                    let cmd_res = run_short_command(ShortCommandInput {
                        command,
                        program,
                        arguments,
                        shell,
                        cwd: resolved_cwd,
                        workspace_root: ws_root,
                        timeout_secs: 10,
                        full_output: false,
                        max_output_chars: Some(cap),
                        interactive: false,
                    })
                    .await;
                    cache.bump_external_gen();
                    cache.invalidate_tree_for(&ws_root_after);
                    cmd_res.map(|r| StepPayload::Cmd {
                        failed: r.timed_out || r.exit_code.unwrap_or(1) != 0,
                        pre_truncated: r.output_truncated,
                        raw_text: r.text,
                    })
                }
            };

            let duration_ms = started.elapsed().as_millis() as u64;
            match outcome {
                Ok(payload) => CompletedStep {
                    index,
                    summary: BatchStepSummary {
                        index,
                        op: op_label.clone(),
                        ok: true,
                        duration_ms,
                        truncated: false,
                    },
                    header: format!("--- [#{} {} · {} ms] ---\n", index + 1, op_label, duration_ms),
                    weight,
                    payload,
                },
                Err(err) => CompletedStep {
                    index,
                    summary: BatchStepSummary {
                        index,
                        op: op_label.clone(),
                        ok: false,
                        duration_ms,
                        truncated: false,
                    },
                    header: format!("--- [#{} {} · ERROR] ---\n", index + 1, op_label),
                    weight: 10,
                    payload: StepPayload::Text {
                        text: err.to_string(),
                        pre_truncated: false,
                    },
                },
            }
        });
    }

    let mut ordered = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(step) = res {
            ordered.push(step);
        }
    }
    ordered.sort_by_key(|s| s.index);

    let ok_count = ordered.iter().filter(|s| s.summary.ok).count();
    let total_ms = batch_started.elapsed().as_millis();
    let top_header = format!(
        "[Batch completed: {}/{} succeeded in {} ms]\n\n",
        ok_count,
        ordered.len(),
        total_ms
    );

    let framing_overhead: usize = top_header.len()
        + ordered.iter().map(|s| s.header.len()).sum::<usize>()
        + ordered.len().saturating_sub(1) * 2;
    let net_body_budget = total_budget.saturating_sub(framing_overhead).max(512);

    let natural_lengths: Vec<usize> = ordered.iter().map(|s| s.payload.natural_len()).collect();
    let weights: Vec<u32> = ordered.iter().map(|s| s.weight).collect();
    let min_step_cap = (net_body_budget / ordered.len().max(1)).min(512).max(160);
    let allocated_caps =
        compute_weighted_waterfill_caps(&natural_lengths, &weights, net_body_budget, min_step_cap);

    let mut text = String::with_capacity(
        total_budget.min(framing_overhead + natural_lengths.iter().sum::<usize>() + 64),
    );
    text.push_str(&top_header);

    let mut summaries = Vec::with_capacity(ordered.len());
    for (idx, (mut step, cap)) in ordered.into_iter().zip(allocated_caps).enumerate() {
        if idx > 0 {
            text.push_str("\n\n");
        }
        text.push_str(&step.header);
        let (rendered_body, step_trunc) = step.payload.render_within(cap);
        step.summary.truncated = step_trunc;
        text.push_str(&rendered_body);
        summaries.push(step.summary);
    }

    Ok((text, summaries))
}

fn op_priority_weight(op: &BatchOperation) -> u32 {
    match op {
        BatchOperation::Read { .. }
        | BatchOperation::Skeleton { .. }
        | BatchOperation::Outline { .. } => 16,
        _ => 10,
    }
}

fn op_name(op: &BatchOperation) -> String {
    match op {
        BatchOperation::Read { path, symbol, .. } => match symbol {
            Some(sym) => format!("read({path}#{sym})"),
            None => format!("read({path})"),
        },
        BatchOperation::Skeleton { path, .. } => format!("skeleton({path})"),
        BatchOperation::Outline { path, .. } => format!("outline({path})"),
        BatchOperation::Symbols { query, .. } => format!("symbols({query})"),
        BatchOperation::Grep { pattern, .. } => format!("grep({pattern})"),
        BatchOperation::Glob { pattern, .. } => format!("glob({pattern})"),
        BatchOperation::Ls { path, .. } => format!("ls({})", path.as_deref().unwrap_or(".")),
        BatchOperation::GitStatus => "git_status".to_string(),
        BatchOperation::Cmd {
            program, command, ..
        } => {
            if let Some(p) = program {
                format!("cmd({p})")
            } else {
                let c = command.as_deref().unwrap_or("");
                let short: String = c.chars().take(24).collect();
                format!("cmd({short})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_tools::execute_write;
    use tempfile::tempdir;

    #[tokio::test]
    async fn batch_waterfill_protects_sibling_reads_from_huge_18k_line_grep() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let clean_root = crate::access::strip_verbatim_prefix(root);
        let cfg = clean_root.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::Selected,
            &[clean_root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, clean_root.clone());
        let cache = Arc::new(WorkspaceCache::new());

        let mut monster = String::with_capacity(18_500 * 64);
        monster.push_str("void DispatchMegaRenderPass(int frameId) {\n");
        for i in 0..18_500 {
            if i % 30 == 0 {
                monster.push_str(&format!(
                    "    // RenderPassHit_{i:05} bindDescriptorSet(frameId, {i});\n"
                ));
            } else {
                monster.push_str(&format!("    float state_{i} = float({i}) * 0.5f;\n"));
            }
        }
        monster.push_str("}\n");
        execute_write(&cache, &access, &clean_root, "src/a_monster_renderer.cpp", &monster)
            .unwrap();

        let shader_a = (1..=60)
            .map(|i| format!("float4 ComputeLighting_{i}(float3 n) {{ return float4(n, 1.0); }}"))
            .collect::<Vec<_>>()
            .join("\n");
        let shader_b = (1..=60)
            .map(|i| format!("void PostProcessStage_{i}(uint2 tid) {{ /* TAIL_SENTINEL_{i} */ }}"))
            .collect::<Vec<_>>()
            .join("\n");
        execute_write(&cache, &access, &clean_root, "shaders/z_lighting.hlsl", &shader_a).unwrap();
        execute_write(&cache, &access, &clean_root, "shaders/z_post.hlsl", &shader_b).unwrap();

        let (out, steps) = execute_batch(
            cache.clone(),
            access.clone(),
            clean_root.clone(),
            vec![
                BatchOperation::Grep {
                    pattern: "RenderPassHit_".to_string(),
                    path: None,
                    include: None,
                    context: Some(0),
                    ignore_case: false,
                    files_only: false,
                    max_matches: None,
                    max_chars: None,
                },
                BatchOperation::Read {
                    path: "shaders/does_not_exist.hlsl".to_string(),
                    offset: None,
                    limit: None,
                    end_line: None,
                    symbol: None,
                    mode: None,
                    max_chars: None,
                },
                BatchOperation::Read {
                    path: "shaders/z_lighting.hlsl".to_string(),
                    offset: None,
                    limit: None,
                    end_line: None,
                    symbol: None,
                    mode: None,
                    max_chars: None,
                },
                BatchOperation::Read {
                    path: "shaders/z_post.hlsl".to_string(),
                    offset: None,
                    limit: None,
                    end_line: None,
                    symbol: None,
                    mode: None,
                    max_chars: None,
                },
            ],
            Some(14_000),
        )
        .await
        .unwrap();

        assert_eq!(steps.len(), 4);
        assert!(steps[0].ok && !steps[1].ok && steps[2].ok && steps[3].ok);
        assert!(steps[0].truncated && !steps[2].truncated && !steps[3].truncated);
        assert!(
            out.contains("ComputeLighting_60"),
            "lighting.hlsl was truncated! len={}",
            out.len()
        );
        assert!(
            out.contains("TAIL_SENTINEL_60"),
            "trailing z_post.hlsl was chopped off at the end of batch! out:\n{out}"
        );
        assert!(out.contains("[Grep: 617 matches across 1 files"));

        execute_write(
            &cache,
            &access,
            &clean_root,
            "shaders/z_tail_hit.hlsl",
            "// RenderPassHit_SHADER_TAIL_UNIQUE\n",
        )
        .unwrap();
        let (div_out, _) = execute_batch(
            cache,
            access,
            clean_root,
            vec![BatchOperation::Grep {
                pattern: "RenderPassHit_".to_string(),
                path: None,
                include: None,
                context: None,
                ignore_case: false,
                files_only: false,
                max_matches: Some(12),
                max_chars: Some(4_000),
            }],
            None,
        )
        .await
        .unwrap();
        assert!(
            div_out.contains("RenderPassHit_SHADER_TAIL_UNIQUE"),
            "18.5k-line file monopolized multi-file grep! got:\n{div_out}"
        );
    }

    #[tokio::test]
    async fn batch_scales_default_budget_by_op_count_and_rerenders_constrained_reads_cleanly() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let clean_root = crate::access::strip_verbatim_prefix(root);
        let cfg = clean_root.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::Selected,
            &[clean_root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, clean_root.clone());
        let cache = Arc::new(WorkspaceCache::new());

        // 4 C++ files x ~14.5k chars each = ~58k chars (> old 36k cap, < new 4-op 70k scaled default)
        for file_idx in 0..4 {
            let mut body = String::with_capacity(15_000);
            for line_no in 1..=260 {
                body.push_str(&format!(
                    "void ObscuraLayerPass_{file_idx}_{line_no:03}(const RenderContext& ctx) {{ /* payload_padding_12345 */ }}\n"
                ));
            }
            body.push_str(&format!("// EOF_SENTINEL_FILE_{file_idx}\n"));
            execute_write(
                &cache,
                &access,
                &clean_root,
                &format!("tools/layer_pass_{file_idx}.cpp"),
                &body,
            )
            .unwrap();
        }

        let ops: Vec<BatchOperation> = (0..4)
            .map(|i| BatchOperation::Read {
                path: format!("tools/layer_pass_{i}.cpp"),
                offset: Some(1),
                limit: Some(300),
                end_line: None,
                symbol: None,
                mode: None,
                max_chars: None,
            })
            .collect();

        // 1) Default budget scales to 70,000 chars for 4 ops -> 0 truncations in 1 turn!
        let (full_out, full_steps) = execute_batch(
            cache.clone(),
            access.clone(),
            clean_root.clone(),
            ops.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(full_steps.len(), 4);
        for (i, step) in full_steps.iter().enumerate() {
            assert!(step.ok, "step {i} failed");
            assert!(
                !step.truncated,
                "step {i} unexpectedly truncated under 4-op scaled budget!"
            );
            assert!(
                full_out.contains(&format!("EOF_SENTINEL_FILE_{i}")),
                "missing tail of file {i}"
            );
        }

        // 2) Tight explicit budget re-renders Read steps cleanly with accurate `next offset=` header
        let (tight_out, tight_steps) =
            execute_batch(cache, access, clean_root, ops, Some(12_000))
                .await
                .unwrap();
        assert!(tight_steps.iter().all(|s| s.truncated));
        assert!(
            tight_out.contains("next offset="),
            "constrained read should emit accurate `next offset=` pagination hint! got:\n{tight_out}"
        );
        assert!(
            !tight_out.contains("lines 1-261 of 261"),
            "constrained read falsely claimed full 1-261 range while truncating!"
        );
    }

    #[tokio::test]
    async fn opportunistic_grep_warms_unmatched_sources_and_watcher_invalidates_external_edits() {
        let dir = tempdir().unwrap();
        let outer = crate::access::strip_verbatim_prefix(
            std::fs::canonicalize(dir.path()).unwrap(),
        );
        let clean_root = outer.join("ws");
        std::fs::create_dir_all(&clean_root).unwrap();
        let cfg = outer.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::Selected,
            &[clean_root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, clean_root.clone());
        let cache = Arc::new(WorkspaceCache::new());

        let src_dir = clean_root.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        for i in 0..5 {
            let unique = if i == 0 { "ONLY_IN_ZERO" } else { "UNMATCHED_COLD" };
            std::fs::write(
                src_dir.join(format!("module_{i}.cpp")),
                format!("// {unique}\nint SharedEngineSymbol_{i}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }

        // Cold grep #1: only module_0.cpp matches, but all 5 .cpp files must be warmed into RAM!
        let (out1, _) = execute_batch(
            cache.clone(),
            access.clone(),
            clean_root.clone(),
            vec![BatchOperation::Grep {
                pattern: "ONLY_IN_ZERO".to_string(),
                path: None,
                include: None,
                context: None,
                ignore_case: false,
                files_only: false,
                max_matches: None,
                max_chars: None,
            }],
            None,
        )
        .await
        .unwrap();
        assert!(out1.contains("module_0.cpp"));
        assert_eq!(
            cache.stats().0,
            5,
            "all 5 C++ files (including 4 regex misses) should be warmed in RAM"
        );
        let (hits_after_1, misses_after_1) = cache.io_counters();
        assert_eq!(misses_after_1, 5);

        // Warm grep #2: 100% RAM cache hits, 0 disk misses!
        let (out2, _) = execute_batch(
            cache.clone(),
            access.clone(),
            clean_root.clone(),
            vec![BatchOperation::Grep {
                pattern: "SharedEngineSymbol_".to_string(),
                path: None,
                include: None,
                context: None,
                ignore_case: false,
                files_only: false,
                max_matches: None,
                max_chars: None,
            }],
            None,
        )
        .await
        .unwrap();
        assert!(
            out2.contains("[Grep: 5 match(es) across 5 file(s)]"),
            "unexpected grep header: {out2}"
        );
        let (hits_after_2, misses_after_2) = cache.io_counters();
        assert_eq!(
            misses_after_2, misses_after_1,
            "second workspace grep incurred disk misses instead of hitting RAM!"
        );
        assert_eq!(hits_after_2 - hits_after_1, 5);

        // External edit outside acxio (`std::fs::write` directly on disk) -> `notify` watcher invalidates!
        let edited_path = src_dir.join("module_3.cpp");
        std::fs::write(
            &edited_path,
            "// EXTERNAL_COMPILER_OR_IDE_EDIT_TOKEN\nint SharedEngineSymbol_3() { return 42; }\n",
        )
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut invalidated = false;
        while std::time::Instant::now() < deadline {
            if cache.peek_cached_text(&edited_path).is_none() {
                invalidated = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            invalidated,
            "ReadDirectoryChangesW watcher did not invalidate externally modified module_3.cpp!"
        );

        let (out3, _) = execute_batch(
            cache,
            access,
            clean_root,
            vec![BatchOperation::Grep {
                pattern: "EXTERNAL_COMPILER_OR_IDE_EDIT_TOKEN".to_string(),
                path: None,
                include: None,
                context: None,
                ignore_case: false,
                files_only: false,
                max_matches: None,
                max_chars: None,
            }],
            None,
        )
        .await
        .unwrap();
        assert!(out3.contains("module_3.cpp"));
    }

    #[tokio::test]
    async fn batch_grep_expands_into_available_budget_above_14k_without_truncation() {
        let dir = tempdir().unwrap();
        let clean_root = crate::access::canonicalize_clean(dir.path()).unwrap();
        let cfg = clean_root.join("config.toml");
        crate::access::save_directory_access_toml(
            &cfg,
            crate::access::AccessMode::Selected,
            &[clean_root.to_string_lossy().into_owned()],
        )
        .unwrap();
        let access = DirectoryAccessPolicy::new(cfg, clean_root.clone());
        let cache = Arc::new(WorkspaceCache::new());

        let mut src = String::new();
        for i in 1..=240 {
            src.push_str(&format!(
                "pub fn batch_budget_expand_probe_fn_{i:03}(alpha: u32, beta: u32) -> u32 {{ alpha + beta + {i} }}\n"
            ));
        }
        crate::fs_tools::execute_write(&cache, &access, &clean_root, "src/lib.rs", &src).unwrap();

        let (out, steps) = execute_batch(
            cache,
            access,
            clean_root,
            vec![
                BatchOperation::Grep {
                    pattern: "pub fn batch_budget_expand_probe_fn_".to_string(),
                    path: None,
                    include: None,
                    context: None,
                    ignore_case: false,
                    files_only: false,
                    max_matches: None,
                    max_chars: None,
                },
                BatchOperation::Ls {
                    path: Some("src".to_string()),
                    max_chars: None,
                },
            ],
            None,
        )
        .await
        .unwrap();

        assert_eq!(steps.len(), 2);
        assert!(
            !steps[0].truncated,
            "2-op batch must not prematurely truncate ~24k grep at 14k! out len={}",
            out.len()
        );
        assert!(out.contains("batch_budget_expand_probe_fn_240"));
    }
}
