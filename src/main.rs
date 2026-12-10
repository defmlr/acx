use acxio::access::{AccessMode, DirectoryAccessPolicy, canonicalize_clean, save_directory_access_toml};
use acxio::cache::WorkspaceCache;
use acxio::fs_tools::{GrepOptions, extract_structural_skeleton, execute_grep_with_options};
use acxio::hooks::{
    HookDecision, HookWireFormat, InstallScope, evaluate_pre_tool_use, install_harness,
    render_harness_config, render_install_status, uninstall_harness,
};
use acxio::impact::analyze_change_impact;
use acxio::profiles::SurfaceProfile;
use acxio::runner::{ShortCommandInput, run_short_command};
use acxio::server::{AcxEngine, build_http_router, run_stdio_server};
use anyhow::{Context, Result, bail};
use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args.first().map(String::as_str).unwrap_or("--help");

    match sub {
        "-V" | "--version" | "version" => {
            println!("acx {} (acxio — Agent Context I/O)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "mcp" => {
            let prof_str = parse_flag_value(&args, "--profile").unwrap_or_else(|| "lean5".into());
            let profile = SurfaceProfile::parse(&prof_str)
                .with_context(|| format!("Unknown --profile '{prof_str}'"))?;
            let root = parse_flag_value(&args, "--root").map(PathBuf::from);
            let engine = AcxEngine::new(profile, root)?;
            run_stdio_server(engine)
        }
        "serve" => {
            let prof_str = parse_flag_value(&args, "--profile").unwrap_or_else(|| "lean5".into());
            let profile = SurfaceProfile::parse(&prof_str)
                .with_context(|| format!("Unknown --profile '{prof_str}'"))?;
            let port: u16 = parse_flag_value(&args, "--port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(18765);
            let root = parse_flag_value(&args, "--root").map(PathBuf::from);
            let http_token = parse_flag_value(&args, "--token")
                .or_else(|| std::env::var("ACX_HTTP_TOKEN").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let engine = AcxEngine::new(profile, root)?;
            if let Some(tok) = http_token {
                *engine.http_token.lock() = Some(tok);
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let _mcp_lease = acxio::hooks::McpLivenessLease::acquire_in(None);
                let addr = format!("127.0.0.1:{port}");
                let listener = tokio::net::TcpListener::bind(&addr).await?;
                eprintln!(
                    "[acx] serving profile={} ({} B schema) on http://{addr}/mcp",
                    profile.as_str(),
                    profile.llm_schema_bytes()
                );
                axum::serve(listener, build_http_router(engine)).await?;
                Ok(())
            })
        }
        "hook" => {
            let prof_str = parse_flag_value(&args, "--profile").unwrap_or_else(|| "lean5".into());
            let profile = SurfaceProfile::parse(&prof_str).unwrap_or(SurfaceProfile::Lean5);
            let fmt_flag = parse_flag_value(&args, "--format");
            let skip_liveness = args.iter().any(|a| a == "--no-liveness-check")
                || std::env::var("ACX_HOOK_SKIP_LIVENESS")
                    .ok()
                    .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

            let emit_allow = |wire: HookWireFormat| match wire {
                HookWireFormat::AntigravityJson => {
                    println!("{}", serde_json::json!({ "decision": "allow" }));
                }
                HookWireFormat::CursorJson => {
                    println!("{}", serde_json::json!({ "permission": "allow" }));
                }
                HookWireFormat::CodexJson | HookWireFormat::ClaudeExit2 => {}
            };

            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut input = String::new();
                const MAX_HOOK_STDIN_BYTES: u64 = 2 * 1024 * 1024;
                let _ = std::io::stdin()
                    .take(MAX_HOOK_STDIN_BYTES)
                    .read_to_string(&mut input);
                let payload: serde_json::Value =
                    serde_json::from_str(&input).unwrap_or_else(|_| serde_json::json!({}));
                let wire = HookWireFormat::detect(fmt_flag.as_deref(), &payload);

                // Automatic deadlock failsafe: if no local `acx mcp` / `acx serve` server is alive,
                // Fail-Open immediately so the host agent can fall back to its built-in tools.
                let decision = if !skip_liveness && !acxio::hooks::has_live_mcp_server(None) {
                    HookDecision::Allow
                } else {
                    evaluate_pre_tool_use(&payload, profile)
                };
                (wire, decision)
            }));

            match outcome {
                Err(_) => {
                    // Fail-Open on any unexpected panic so a hook bug never bricks the host agent
                    let fallback_wire =
                        HookWireFormat::detect(fmt_flag.as_deref(), &serde_json::json!({}));
                    emit_allow(fallback_wire);
                    Ok(())
                }
                Ok((wire, HookDecision::Allow)) => {
                    emit_allow(wire);
                    Ok(())
                }
                Ok((HookWireFormat::AntigravityJson, HookDecision::Block { reason })) => {
                    println!(
                        "{}",
                        serde_json::json!({ "decision": "deny", "reason": reason })
                    );
                    Ok(())
                }
                Ok((HookWireFormat::CursorJson, HookDecision::Block { reason })) => {
                    println!(
                        "{}",
                        serde_json::json!({ "permission": "deny", "agent_message": reason })
                    );
                    Ok(())
                }
                Ok((HookWireFormat::CodexJson, HookDecision::Block { reason })) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "deny",
                                "permissionDecisionReason": reason
                            }
                        })
                    );
                    Ok(())
                }
                Ok((HookWireFormat::ClaudeExit2, HookDecision::Block { reason })) => {
                    eprintln!("{reason}");
                    std::process::exit(2);
                }
            }
        }
        "init" => {
            let agent = parse_flag_value(&args, "--agent").unwrap_or_else(|| "claude".into());
            let prof_str = parse_flag_value(&args, "--profile").unwrap_or_else(|| "lean5".into());
            let profile = SurfaceProfile::parse(&prof_str)
                .with_context(|| format!("Unknown --profile '{prof_str}'"))?;
            let url = parse_flag_value(&args, "--url");
            let exe = std::env::current_exe()?;
            let rendered = render_harness_config(&agent, &exe, profile, url.as_deref())?;
            println!("{rendered}");
            Ok(())
        }
        "install" => {
            let agent = parse_flag_value(&args, "--agent").unwrap_or_else(|| "claude".into());
            let scope = if has_flag(&args, "--global")
                || parse_flag_value(&args, "--scope").as_deref() == Some("global")
            {
                InstallScope::Global
            } else {
                InstallScope::Project
            };
            let prof_str = parse_flag_value(&args, "--profile").unwrap_or_else(|| "lean5".into());
            let profile = SurfaceProfile::parse(&prof_str)
                .with_context(|| format!("Unknown --profile '{prof_str}'"))?;
            let url = parse_flag_value(&args, "--url");
            let root_raw = parse_flag_value(&args, "--root").unwrap_or_else(|| ".".into());
            let project_root = canonicalize_clean(&PathBuf::from(root_raw))?;
            let exe = std::env::current_exe()?;

            let target = install_harness(
                &agent,
                scope,
                &project_root,
                &exe,
                profile,
                url.as_deref(),
                None,
            )?;
            println!(
                "Installed acx ({}, {} scope) -> {}",
                profile.as_str(),
                scope.as_str(),
                target.display()
            );
            println!(
                "Revert anytime with: acx uninstall --agent {}{}",
                agent,
                if scope == InstallScope::Global { " --global" } else { "" }
            );
            Ok(())
        }
        "uninstall" => {
            let agent = parse_flag_value(&args, "--agent").unwrap_or_else(|| "all".into());
            let root_raw = parse_flag_value(&args, "--root").unwrap_or_else(|| ".".into());
            let project_root = canonicalize_clean(&PathBuf::from(root_raw))?;
            let scopes: Vec<InstallScope> = if has_flag(&args, "--global") {
                vec![InstallScope::Global]
            } else if has_flag(&args, "--project") {
                vec![InstallScope::Project]
            } else {
                vec![InstallScope::Project, InstallScope::Global]
            };
            let agents: Vec<&str> = if agent.eq_ignore_ascii_case("all") {
                vec!["claude", "opencode", "codex", "antigravity", "cursor"]
            } else {
                vec![agent.as_str()]
            };

            let mut removed_any = false;
            for a in agents {
                for &sc in &scopes {
                    let (target, changed) = uninstall_harness(a, sc, &project_root, None)?;
                    if changed {
                        println!("Uninstalled acx ({}, {}) -> {}", a, sc.as_str(), target.display());
                        removed_any = true;
                    }
                }
            }
            if !removed_any {
                println!("No active acx configuration entries found for requested target(s).");
            }
            Ok(())
        }
        "status" => {
            let root_raw = parse_flag_value(&args, "--root").unwrap_or_else(|| ".".into());
            let project_root = canonicalize_clean(&PathBuf::from(root_raw))?;
            println!("acx harness status (root: {}):", project_root.display());
            println!("{}", render_install_status(&project_root, None)?);
            Ok(())
        }
        "profiles" => {
            for p in [
                SurfaceProfile::Granular10,
                SurfaceProfile::Lean5,
                SurfaceProfile::Capsule3,
            ] {
                println!(
                    "{:11} | {:2} tools | {:5} B (~{:4} tok)",
                    p.as_str(),
                    p.tools().len(),
                    p.llm_schema_bytes(),
                    (p.llm_schema_bytes() + 3) / 4
                );
            }
            Ok(())
        }
        "doctor" => {
            let root_raw = parse_flag_value(&args, "--root").unwrap_or_else(|| ".".into());
            let root = canonicalize_clean(&PathBuf::from(root_raw))?;
            let tmp_cfg = std::env::temp_dir().join("acxio-doctor-access.toml");
            let _ = save_directory_access_toml(&tmp_cfg, AccessMode::All, &[]);
            let home_dir = dirs::home_dir().unwrap_or_else(|| root.clone());
            let access = DirectoryAccessPolicy::new(tmp_cfg, home_dir);
            let cache = WorkspaceCache::new();

            let t_idx = Instant::now();
            let files = cache.file_index(&root);
            let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;

            // Warm search once, then measure warm Bloom+SIMD latency
            let _ = execute_grep_with_options(
                &cache,
                &access,
                &root,
                "pub fn ",
                None,
                Some("*.rs"),
                GrepOptions::default(),
            );
            let t_grep = Instant::now();
            let (_, matches, _) = execute_grep_with_options(
                &cache,
                &access,
                &root,
                "WorkspaceCache",
                None,
                Some("*.rs"),
                GrepOptions::default(),
            )?;
            let grep_us = t_grep.elapsed().as_secs_f64() * 1_000_000.0;

            // Measure skeleton compression ratio on largest source file
            let mut largest_ratio = String::from("n/a");
            if let Some(big) = files
                .iter()
                .filter(|f| f.rel_slash.ends_with(".rs"))
                .max_by_key(|f| f.abs_path.metadata().map(|m| m.len()).unwrap_or(0))
            {
                if let Ok(cached) = cache.read_text(&big.abs_path) {
                    let skel = extract_structural_skeleton(&cached.content);
                    let pct = if cached.content.is_empty() {
                        0.0
                    } else {
                        (1.0 - (skel.len() as f64 / cached.content.len() as f64)) * 100.0
                    };
                    largest_ratio = format!(
                        "{} ({} B -> {} B, -{:.1}%)",
                        big.rel_slash,
                        cached.content.len(),
                        skel.len(),
                        pct
                    );
                }
            }

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let t_git = Instant::now();
            let git_out = rt.block_on(run_short_command(ShortCommandInput {
                command: Some("git log -n 1 --oneline".to_string()),
                program: None,
                arguments: Vec::new(),
                shell: Some("auto".to_string()),
                cwd: root.clone(),
                workspace_root: root.clone(),
                timeout_secs: 5,
                full_output: false,
                max_output_chars: None,
                interactive: false,
            }));
            let git_us = t_git.elapsed().as_secs_f64() * 1_000_000.0;

            println!("acx doctor -> {}", root.display());
            println!("  Indexed files        : {} ({:.2} ms)", files.len(), idx_ms);
            println!("  Warm Bloom+SIMD grep : {:.1} us ({} matches)", grep_us, matches);
            println!("  In-process Git log   : {:.1} us (ok={})", git_us, git_out.is_ok());
            println!("  Skeleton compression : {largest_ratio}");
            Ok(())
        }
        "impact" => {
            let target = args
                .get(1)
                .with_context(|| "Usage: acx impact <file> [start..end] [--root <dir>]")?;
            let range_str = args
                .get(2)
                .filter(|s| !s.starts_with("--"))
                .map(String::as_str)
                .unwrap_or("1..999999");
            let (start_line, end_line) = if let Some((a, b)) = range_str
                .split_once("..=")
                .or_else(|| range_str.split_once(".."))
                .or_else(|| range_str.split_once('-'))
            {
                (a.parse::<usize>().unwrap_or(1), b.parse::<usize>().unwrap_or(999_999))
            } else {
                let n = range_str.parse::<usize>().unwrap_or(1);
                (n, n)
            };
            let root_raw = parse_flag_value(&args, "--root").unwrap_or_else(|| ".".into());
            let root = canonicalize_clean(&PathBuf::from(root_raw))?;
            let tmp_cfg = std::env::temp_dir().join("acxio-impact-access.toml");
            let _ = save_directory_access_toml(&tmp_cfg, AccessMode::All, &[]);
            let home_dir = dirs::home_dir().unwrap_or_else(|| root.clone());
            let access = DirectoryAccessPolicy::new(tmp_cfg, home_dir);
            let cache = WorkspaceCache::new();
            let t0 = Instant::now();
            let report = analyze_change_impact(&cache, &access, &root, target, start_line, end_line)?;
            println!("{} ({:.2} ms)", report.render_compact(), t0.elapsed().as_secs_f64() * 1000.0);
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!(
                concat!(
                    "acx (acxio) — In-memory context I/O for coding agents\n\n",
                    "Usage:\n",
                    "  acx install --agent <claude|opencode|codex|antigravity|cursor> [--global] [--profile lean5]\n",
                    "  acx uninstall [--agent <claude|opencode|codex|antigravity|cursor|all>] [--global|--project]\n",
                    "  acx status [--root <dir>]\n",
                    "  acx mcp [--root <dir>] [--profile lean5|capsule3|granular10]\n",
                    "  acx serve [--port 18765] [--root <dir>] [--profile lean5|capsule3|granular10]\n",
                    "  acx init --agent <claude|opencode|codex|antigravity|cursor|dsh> [--profile ...]\n",
                    "  acx hook pre-tool-use [--format auto|claude|codex|antigravity|cursor] [--profile ...]\n",
                    "  acx impact <file> [start..end] [--root <dir>]\n",
                    "  acx profiles\n",
                    "  acx doctor [--root <dir>]\n"
                )
            );
            Ok(())
        }
        other => bail!("Unknown subcommand '{other}'. Run `acx --help`."),
    }
}
