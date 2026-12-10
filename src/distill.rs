//! Diagnostic-preserving developer-command output condensation across major ecosystems:
//! - Rust (`cargo test` / `cargo build`)
//! - Python (`pytest`)
//! - Web / TypeScript (`vitest` / `jest`)
//! - Native / 3D / C++ / C# (`cmake` / `ninja` `[ 12/340] Building...`, `[ 45%] Building...`)
//!
//! Unlike lossy regex shell filters that silently drop `DETACHED HEAD`, `.env`, `[CRITICAL]` logs,
//! `ignored`/`xfail` counts, or `file:line:col` spans, `distill_dev_output` ONLY folds provably
//! routine per-item pass/progress lines when 4-6+ consecutive clean lines appear, preserving 100%
//! of warnings, errors, skipped/ignored markers, file references, and summary counters verbatim.

/// Returns `(distilled_text, chars_saved)`.
pub fn distill_dev_output(text: &str) -> (String, usize) {
    if text.len() < 240 {
        return (text.to_string(), 0);
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut pending_cargo_ok: Vec<&str> = Vec::new();
    let mut pending_pytest_pass: Vec<&str> = Vec::new();
    let mut pending_js_pass: Vec<&str> = Vec::new();
    let mut pending_build_step: Vec<&str> = Vec::new();

    let flush_buf = |out: &mut Vec<String>, buf: &mut Vec<&str>, threshold: usize, label: &str| {
        if buf.len() >= threshold {
            out.push(format!("  ... [{} {} collapsed]", buf.len(), label));
        } else {
            for l in buf.iter() {
                out.push((*l).to_string());
            }
        }
        buf.clear();
    };

    for line in text.lines() {
        let trimmed = line.trim();

        // 1. Pure passing Rust libtest line: `test foo::bar ... ok` (NEVER collapse `ignored` or `FAILED`!)
        let is_pure_cargo_ok = trimmed.starts_with("test ")
            && trimmed.ends_with(" ... ok")
            && !contains_alert_token(trimmed);

        if is_pure_cargo_ok {
            flush_buf(&mut out_lines, &mut pending_pytest_pass, 6, "passing pytest lines");
            flush_buf(&mut out_lines, &mut pending_js_pass, 6, "passing test lines");
            flush_buf(&mut out_lines, &mut pending_build_step, 6, "routine compile progress lines");
            pending_cargo_ok.push(line);
            continue;
        } else if !pending_cargo_ok.is_empty() {
            flush_buf(&mut out_lines, &mut pending_cargo_ok, 4, "passing `test ... ok` lines");
        }

        // 2. Pure passing pytest verbose line: `tests/test_x.py::test_y PASSED [ 12%]`
        let is_pure_pytest_pass = trimmed.contains("::")
            && (trimmed.ends_with(" PASSED")
                || (trimmed.contains(" PASSED [") && trimmed.ends_with("%]")))
            && !contains_alert_token(trimmed);

        if is_pure_pytest_pass {
            flush_buf(&mut out_lines, &mut pending_js_pass, 6, "passing test lines");
            flush_buf(&mut out_lines, &mut pending_build_step, 6, "routine compile progress lines");
            pending_pytest_pass.push(line);
            continue;
        } else if !pending_pytest_pass.is_empty() {
            flush_buf(&mut out_lines, &mut pending_pytest_pass, 6, "passing pytest lines");
        }

        // 3. Pure passing Vitest / Jest per-test line: `✓ should render ... (4 ms)` or `√ ...`
        let is_pure_js_pass = (trimmed.starts_with("✓ ") || trimmed.starts_with("√ "))
            && !contains_alert_token(trimmed);

        if is_pure_js_pass {
            flush_buf(&mut out_lines, &mut pending_build_step, 6, "routine compile progress lines");
            pending_js_pass.push(line);
            continue;
        } else if !pending_js_pass.is_empty() {
            flush_buf(&mut out_lines, &mut pending_js_pass, 6, "passing test lines");
        }

        // 4. Pure routine Ninja / CMake / Cargo compile progress line:
        //    `[ 12/340] Building CXX object ...`, `[ 45%] Building C object ...`, `Compiling foo v0.1.0`
        let is_pure_build_step = is_routine_compile_progress_line(trimmed)
            && !contains_alert_token(trimmed);

        if is_pure_build_step {
            pending_build_step.push(line);
            continue;
        } else if !pending_build_step.is_empty() {
            flush_buf(&mut out_lines, &mut pending_build_step, 6, "routine compile progress lines");
        }

        out_lines.push(line.to_string());
    }

    if !pending_cargo_ok.is_empty() {
        flush_buf(&mut out_lines, &mut pending_cargo_ok, 4, "passing `test ... ok` lines");
    }
    if !pending_pytest_pass.is_empty() {
        flush_buf(&mut out_lines, &mut pending_pytest_pass, 6, "passing pytest lines");
    }
    if !pending_js_pass.is_empty() {
        flush_buf(&mut out_lines, &mut pending_js_pass, 6, "passing test lines");
    }
    if !pending_build_step.is_empty() {
        flush_buf(&mut out_lines, &mut pending_build_step, 6, "routine compile progress lines");
    }

    let mut joined = out_lines.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    if joined.len() < text.len() {
        let saved = text.len() - joined.len();
        (joined, saved)
    } else {
        (text.to_string(), 0)
    }
}

fn contains_alert_token(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("failed")
        || lower.contains("error")
        || lower.contains("warn")
        || lower.contains("ignored")
        || lower.contains("skip")
        || lower.contains("xfail")
        || lower.contains("todo")
        || lower.contains("panic")
        || lower.contains("critical")
}

fn is_routine_compile_progress_line(trimmed: &str) -> bool {
    if trimmed.starts_with("Compiling ") || trimmed.starts_with("Checking ") {
        // Cargo `Compiling serde v1.0.215` (never fold lines with colons/diagnostics)
        return !trimmed.contains(':');
    }
    // Ninja `[12/340] Building CXX object ...` or CMake `[ 45%] Building CXX object ...`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((bracket_inner, after)) = rest.split_once(']') {
            let clean_counter = bracket_inner
                .chars()
                .all(|c| c.is_ascii_digit() || c == '/' || c == '%' || c == ' ');
            let after_t = after.trim_start();
            if clean_counter
                && (after_t.starts_with("Building ")
                    || after_t.starts_with("Compiling ")
                    || after_t.starts_with("Generating "))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_passing_cargo_tests_while_preserving_ignored_failures_and_file_spans() {
        let mut raw = String::from("[exit=0 · 420 ms]\nrunning 12 tests\n");
        for i in 0..10 {
            raw.push_str(&format!("test engine::case_{i:02}_handles_edge_condition ... ok\n"));
        }
        raw.push_str("test engine::slow_network_fixture ... ignored\n");
        raw.push_str("warning: unused variable `x`\n  --> src/lib.rs:42:9\n");
        raw.push_str("test result: ok. 10 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n");

        let (distilled, saved) = distill_dev_output(&raw);
        assert!(saved > 200, "expected substantial compression, saved={saved}");
        assert!(distilled.contains("[10 passing `test ... ok` lines collapsed]"));
        assert!(distilled.contains("test engine::slow_network_fixture ... ignored"));
        assert!(distilled.contains("--> src/lib.rs:42:9"));
        assert!(distilled.contains("10 passed; 0 failed; 1 ignored"));
    }

    #[test]
    fn collapses_ninja_cmake_compile_progress_while_keeping_compiler_diagnostics() {
        let mut raw = String::new();
        for i in 1..=20 {
            raw.push_str(&format!("[{i}/120] Building CXX object src/CMakeFiles/engine.dir/mesh_{i}.cpp.o\n"));
        }
        raw.push_str("src/shader.cpp:88:12: warning: unused parameter 'uv' [-Wunused-parameter]\n");
        for i in 21..=30 {
            raw.push_str(&format!("[{i}/120] Building CXX object src/CMakeFiles/engine.dir/mesh_{i}.cpp.o\n"));
        }
        let (distilled, saved) = distill_dev_output(&raw);
        assert!(saved > 800);
        assert!(distilled.contains("[20 routine compile progress lines collapsed]"));
        assert!(distilled.contains("[10 routine compile progress lines collapsed]"));
        assert!(distilled.contains("src/shader.cpp:88:12: warning: unused parameter 'uv'"));
    }

    #[test]
    fn never_strips_detached_head_dotenv_or_critical_logs() {
        let raw = "HEAD detached at fef1b52\n.env\n.env.local\n[CRITICAL] database pool exhausted at src/db.rs:88:5\n".repeat(6);
        let (distilled, saved) = distill_dev_output(&raw);
        assert_eq!(saved, 0);
        assert_eq!(distilled, raw);
    }
}
