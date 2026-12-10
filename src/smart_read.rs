//! Domain-aware structured digest guards for text files that otherwise blow up agent context
//! windows across Web/TS, Python/AI, and 3D/Game/Native repositories:
//! - Jupyter Notebooks (`.ipynb`): strips Base64 images/HTML blobs while preserving all code/markdown cells & tracebacks
//! - 3D text assets (`.obj`, `.gltf`, `.usda`): summarizes geometry counts, bounding box, meshes, materials, and hierarchy
//! - Tabular/stream data & vectors (`.csv`/`.tsv`, `.jsonl`/`.ndjson`, `.svg`): extracts schema/headers + sample rows or SVG structure
//! - Lockfiles & minified bundles (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `*.min.js`, single-line bundles)
//!
//! Always bypassed when the caller requests an explicit line slice (`startLine`/`endLine`),
//! `mode: "content"`, or `fresh: true` (`dedup: false`).

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub struct StructuredGuardDigest {
    pub rendered: String,
    pub mode_used: &'static str,
}

pub fn try_render_structured_guard(
    path: &Path,
    display_rel: &str,
    content: &str,
    total_lines: usize,
    sha256: &str,
    budget: usize,
) -> Option<StructuredGuardDigest> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let fname_lower = fname.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let short_sha = &sha256[..sha256.len().min(12)];

    // 1. Jupyter Notebook (`.ipynb`) — always strip Base64 outputs even on small notebooks
    if ext == "ipynb" {
        if let Some(body) = render_ipynb_digest(content, budget) {
            return Some(StructuredGuardDigest {
                rendered: format!(
                    "=== {display_rel} (ipynb-clean, {total_lines} raw lines, {} B, sha256:{short_sha}; pass `fresh:true` for raw JSON) ===\n{body}",
                    content.len()
                ),
                mode_used: "ipynb_clean",
            });
        }
    }

    // 2. Lockfiles
    if is_lockfile(&fname_lower) && content.len() > 6_000 {
        let head: String = content
            .lines()
            .take(25)
            .enumerate()
            .map(|(i, l)| format!("{:>4}: {}", i + 1, truncate_str(l, 140)))
            .collect::<Vec<_>>()
            .join("\n");
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (lockfile-guard, {total_lines} lines, {} B, sha256:{short_sha}) ===\n\
                 [Lockfile omitted to protect context window. Use `grep` with `path:\"{display_rel}\"` to look up specific dependency versions, or pass `startLine`/`endLine` or `fresh:true` for raw lines.]\n\n\
                 [Head Preview]\n{head}",
                content.len()
            ),
            mode_used: "lockfile_guard",
        });
    }

    // 3. Minified bundles (`*.min.js`, `*.min.css`, `*.bundle.js`, or average line > 600 chars over 12 KB)
    let avg_line_len = content.len() / total_lines.max(1);
    if (fname_lower.ends_with(".min.js")
        || fname_lower.ends_with(".min.css")
        || fname_lower.ends_with(".bundle.js")
        || (content.len() > 12_000 && avg_line_len > 600))
        && content.len() > 4_000
    {
        let preview = truncate_str(content.lines().next().unwrap_or(""), 320);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (minified-guard, {total_lines} lines, {} B, avg {} B/line, sha256:{short_sha}) ===\n\
                 [Minified/bundled asset omitted to protect context window. Pass `fresh:true` if raw inspection is required.]\n\
                 [Sample] {preview}...",
                content.len(),
                avg_line_len
            ),
            mode_used: "minified_guard",
        });
    }

    // 4. Wavefront 3D `.obj` mesh
    if ext == "obj" && (content.len() > 8_000 || total_lines > 160) {
        let body = render_obj_digest(content);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (3d-obj-summary, {total_lines} lines, {} B, sha256:{short_sha}; pass `startLine`/`endLine` or `fresh:true` for raw vertices) ===\n{body}",
                content.len()
            ),
            mode_used: "obj_summary",
        });
    }

    // 5. glTF 2.0 `.gltf` scene JSON
    if ext == "gltf" && content.len() > 6_000 {
        if let Some(body) = render_gltf_digest(content) {
            return Some(StructuredGuardDigest {
                rendered: format!(
                    "=== {display_rel} (3d-gltf-summary, {total_lines} lines, {} B, sha256:{short_sha}; pass `startLine`/`endLine` or `fresh:true` for raw JSON) ===\n{body}",
                    content.len()
                ),
                mode_used: "gltf_summary",
            });
        }
    }

    // 6. Pixar OpenUSD ASCII `.usda`
    if ext == "usda" && (content.len() > 10_000 || total_lines > 200) {
        let body = render_usda_digest(content, budget);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (3d-usda-hierarchy, {total_lines} lines, {} B, sha256:{short_sha}; pass `startLine`/`endLine` or `fresh:true` for raw arrays) ===\n{body}",
                content.len()
            ),
            mode_used: "usda_summary",
        });
    }

    // 7. SVG vector asset (`.svg` > 8 KB)
    if ext == "svg" && content.len() > 8_000 {
        let body = render_svg_digest(content);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (svg-summary, {total_lines} lines, {} B, sha256:{short_sha}; pass `fresh:true` for raw path data) ===\n{body}",
                content.len()
            ),
            mode_used: "svg_summary",
        });
    }

    // 8. Tabular `.csv` / `.tsv` (> 12 KB or > 200 lines)
    if (ext == "csv" || ext == "tsv") && (content.len() > 12_000 || total_lines > 200) {
        let sep = if ext == "tsv" { '\t' } else { ',' };
        let body = render_csv_digest(content, total_lines, sep);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (tabular-summary, {total_lines} rows, {} B, sha256:{short_sha}; pass `startLine`/`endLine` for slices) ===\n{body}",
                content.len()
            ),
            mode_used: "tabular_summary",
        });
    }

    // 9. Streaming `.jsonl` / `.ndjson` (> 12 KB or > 150 lines)
    if (ext == "jsonl" || ext == "ndjson") && (content.len() > 12_000 || total_lines > 150) {
        let body = render_jsonl_digest(content, total_lines);
        return Some(StructuredGuardDigest {
            rendered: format!(
                "=== {display_rel} (jsonl-summary, {total_lines} lines, {} B, sha256:{short_sha}; pass `startLine`/`endLine` for slices) ===\n{body}",
                content.len()
            ),
            mode_used: "jsonl_summary",
        });
    }

    None
}

fn is_lockfile(fname_lower: &str) -> bool {
    matches!(
        fname_lower,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "cargo.lock"
            | "uv.lock"
            | "poetry.lock"
            | "bun.lock"
            | "composer.lock"
            | "gemfile.lock"
    )
}

fn truncate_str(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        return s;
    }
    let mut end = max_chars;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn join_json_lines(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(arr) = val.as_array() {
        let mut out = String::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push_str(s);
            }
        }
        return out;
    }
    String::new()
}

fn render_ipynb_digest(content: &str, budget: usize) -> Option<String> {
    let doc: Value = serde_json::from_str(content).ok()?;
    let cells = doc.get("cells")?.as_array()?;

    let mut code_cells = 0usize;
    let mut md_cells = 0usize;
    let mut stripped_blobs = 0usize;
    let mut out = String::new();

    for (idx, cell) in cells.iter().enumerate() {
        let ctype = cell
            .get("cell_type")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        match ctype {
            "code" => code_cells += 1,
            "markdown" => md_cells += 1,
            _ => {}
        }

        let src = cell.get("source").map(join_json_lines).unwrap_or_default();
        let mut cell_block = format!("# %% [cell {} · {}]\n{}\n", idx + 1, ctype, src.trim_end());

        if let Some(outputs) = cell.get("outputs").and_then(|v| v.as_array()) {
            for o in outputs {
                let otype = o.get("output_type").and_then(|v| v.as_str()).unwrap_or("");
                if otype == "error" {
                    let ename = o.get("ename").and_then(|v| v.as_str()).unwrap_or("Error");
                    let evalue = o.get("evalue").and_then(|v| v.as_str()).unwrap_or("");
                    cell_block.push_str(&format!("# [error] {ename}: {evalue}\n"));
                } else if otype == "stream" {
                    let txt = o.get("text").map(join_json_lines).unwrap_or_default();
                    let preview: Vec<&str> = txt.lines().take(6).collect();
                    if !preview.is_empty() {
                        cell_block.push_str(&format!(
                            "# [stdout] {}{}\n",
                            preview.join("\n#          "),
                            if txt.lines().count() > 6 { " ..." } else { "" }
                        ));
                    }
                } else if let Some(data) = o.get("data").and_then(|v| v.as_object()) {
                    for (mime, payload) in data {
                        if mime.starts_with("image/") || mime == "text/html" {
                            stripped_blobs += 1;
                        } else if mime == "text/plain" {
                            let txt = join_json_lines(payload);
                            let preview: Vec<&str> = txt.lines().take(5).collect();
                            if !preview.is_empty() {
                                cell_block.push_str(&format!(
                                    "# [result] {}\n",
                                    truncate_str(&preview.join(" | "), 220)
                                ));
                            }
                        }
                    }
                }
            }
        }
        cell_block.push('\n');
        if out.len() + cell_block.len() > budget.saturating_sub(240) {
            out.push_str(&format!(
                "# ... [remaining {} cell(s) omitted to fit budget]\n",
                cells.len() - idx
            ));
            break;
        }
        out.push_str(&cell_block);
    }

    let summary = format!(
        "[Notebook Summary: {} cells ({} code, {} markdown), {} embedded image/HTML output blob(s) stripped]\n\n",
        cells.len(),
        code_cells,
        md_cells,
        stripped_blobs
    );
    Some(format!("{summary}{}", out.trim_end()))
}

fn render_obj_digest(content: &str) -> String {
    let mut v_count = 0usize;
    let mut vt_count = 0usize;
    let mut vn_count = 0usize;
    let mut f_count = 0usize;
    let mut objects = Vec::new();
    let mut materials = Vec::new();
    let mut mtllibs = Vec::new();
    let mut min_xyz = [f64::INFINITY; 3];
    let mut max_xyz = [f64::NEG_INFINITY; 3];
    let mut header_sample = Vec::new();

    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("v ") {
            v_count += 1;
            let mut it = t[2..].split_whitespace();
            if let (Some(xs), Some(ys), Some(zs)) = (it.next(), it.next(), it.next()) {
                if let (Ok(x), Ok(y), Ok(z)) = (xs.parse::<f64>(), ys.parse::<f64>(), zs.parse::<f64>()) {
                    min_xyz[0] = min_xyz[0].min(x);
                    min_xyz[1] = min_xyz[1].min(y);
                    min_xyz[2] = min_xyz[2].min(z);
                    max_xyz[0] = max_xyz[0].max(x);
                    max_xyz[1] = max_xyz[1].max(y);
                    max_xyz[2] = max_xyz[2].max(z);
                }
            }
        } else if t.starts_with("vt ") {
            vt_count += 1;
        } else if t.starts_with("vn ") {
            vn_count += 1;
        } else if t.starts_with("f ") {
            f_count += 1;
        } else {
            if let Some(rest) = t.strip_prefix("o ").or_else(|| t.strip_prefix("g ")) {
                let name = rest.trim().to_string();
                if !name.is_empty() && objects.len() < 24 && !objects.contains(&name) {
                    objects.push(name);
                }
            } else if let Some(rest) = t.strip_prefix("usemtl ") {
                let m = rest.trim().to_string();
                if !m.is_empty() && materials.len() < 24 && !materials.contains(&m) {
                    materials.push(m);
                }
            } else if let Some(rest) = t.strip_prefix("mtllib ") {
                let m = rest.trim().to_string();
                if !m.is_empty() && mtllibs.len() < 8 && !mtllibs.contains(&m) {
                    mtllibs.push(m);
                }
            }
            if header_sample.len() < 12 {
                header_sample.push(truncate_str(t, 120).to_string());
            }
        }
    }

    let bbox = if v_count > 0 && min_xyz[0].is_finite() {
        format!(
            "[{:.4}, {:.4}, {:.4}] .. [{:.4}, {:.4}, {:.4}]",
            min_xyz[0], min_xyz[1], min_xyz[2], max_xyz[0], max_xyz[1], max_xyz[2]
        )
    } else {
        "n/a".to_string()
    };

    format!(
        "Vertices (v) : {v_count}\n\
         UVs (vt)     : {vt_count}\n\
         Normals (vn) : {vn_count}\n\
         Faces (f)    : {f_count}\n\
         AABB Bounds  : {bbox}\n\
         Objects/Grps : {}\n\
         Materials    : {} (mtllib: {})\n\
         Header Sample:\n  {}",
        if objects.is_empty() { "(default)".into() } else { objects.join(", ") },
        if materials.is_empty() { "(none)".into() } else { materials.join(", ") },
        if mtllibs.is_empty() { "(none)".into() } else { mtllibs.join(", ") },
        header_sample.join("\n  ")
    )
}

fn render_gltf_digest(content: &str) -> Option<String> {
    let doc: Value = serde_json::from_str(content).ok()?;
    let version = doc
        .pointer("/asset/version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let generator = doc
        .pointer("/asset/generator")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let collect_names = |key: &str| -> (usize, Vec<String>) {
        let Some(arr) = doc.get(key).and_then(|v| v.as_array()) else {
            return (0, Vec::new());
        };
        let names: Vec<String> = arr
            .iter()
            .enumerate()
            .take(16)
            .map(|(i, item)| {
                item.get("name")
                    .and_then(|n| n.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("#{i}"))
            })
            .collect();
        (arr.len(), names)
    };

    let (scenes_n, scenes) = collect_names("scenes");
    let (nodes_n, nodes) = collect_names("nodes");
    let (meshes_n, meshes) = collect_names("meshes");
    let (mats_n, mats) = collect_names("materials");
    let (anims_n, anims) = collect_names("animations");
    let buffers_info: Vec<String> = doc
        .get("buffers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .take(8)
                .map(|b| {
                    let len = b.get("byteLength").and_then(|v| v.as_u64()).unwrap_or(0);
                    let uri = b
                        .get("uri")
                        .and_then(|v| v.as_str())
                        .map(|u| {
                            if u.starts_with("data:") {
                                "data:<embedded-base64>"
                            } else {
                                u
                            }
                        })
                        .unwrap_or("(glb-chunk)");
                    format!("{uri} ({len} B)")
                })
                .collect()
        })
        .unwrap_or_default();

    Some(format!(
        "glTF Version : {version} (generator: {generator})\n\
         Scenes ({scenes_n})   : {}\n\
         Nodes ({nodes_n})    : {}\n\
         Meshes ({meshes_n})   : {}\n\
         Materials ({mats_n}): {}\n\
         Anims ({anims_n})    : {}\n\
         Buffers      : {}",
        scenes.join(", "),
        nodes.join(", "),
        meshes.join(", "),
        mats.join(", "),
        if anims.is_empty() { "(none)".into() } else { anims.join(", ") },
        if buffers_info.is_empty() { "(none)".into() } else { buffers_info.join(", ") }
    ))
}

fn render_usda_digest(content: &str, budget: usize) -> String {
    let mut out = String::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#')
            || t.starts_with("def ")
            || t.starts_with("over ")
            || t.starts_with("class ")
            || t.starts_with("prepend ")
            || t.starts_with("uniform ")
            || t.starts_with("custom ")
        {
            let entry = format!("{:>5}: {}\n", idx + 1, truncate_str(line, 140));
            if out.len() + entry.len() > budget.saturating_sub(200) {
                out.push_str("  ... [remaining USD prims omitted]\n");
                break;
            }
            out.push_str(&entry);
        }
    }
    if out.is_empty() {
        truncate_str(content, 1200).to_string()
    } else {
        out.trim_end().to_string()
    }
}

fn render_svg_digest(content: &str) -> String {
    let root_tag = content
        .find("<svg")
        .and_then(|start| {
            content[start..]
                .find('>')
                .map(|end| truncate_str(&content[start..=start + end], 280))
        })
        .unwrap_or("<svg>");

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1].is_ascii_alphabetic() {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            let tag = String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase();
            *counts.entry(tag).or_insert(0) += 1;
            i = end;
        } else {
            i += 1;
        }
    }
    let hist: Vec<String> = counts.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("Root Tag : {root_tag}\nElements : {}", hist.join(", "))
}

fn render_csv_digest(content: &str, total_lines: usize, sep: char) -> String {
    let mut lines = content.lines();
    let header = lines.next().unwrap_or("");
    let cols: Vec<&str> = header.split(sep).map(str::trim).collect();
    let mut sample = Vec::new();
    for (idx, row) in lines.take(10).enumerate() {
        sample.push(format!("{:>4}: {}", idx + 2, truncate_str(row, 160)));
    }
    format!(
        "Columns ({}) : {}\nData Rows   : ~{}\nSample Rows :\n{}",
        cols.len(),
        truncate_str(&cols.join(", "), 300),
        total_lines.saturating_sub(1),
        sample.join("\n")
    )
}

fn render_jsonl_digest(content: &str, total_lines: usize) -> String {
    let mut keys = Vec::new();
    let mut sample = Vec::new();
    for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).take(6).enumerate() {
        if keys.is_empty() {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) {
                keys = map.keys().cloned().collect();
            }
        }
        sample.push(format!("{:>4}: {}", idx + 1, truncate_str(line.trim(), 220)));
    }
    format!(
        "Total Records : ~{total_lines}\nFirst-Row Keys: {}\nSample Records:\n{}",
        if keys.is_empty() { "(non-object JSON)".into() } else { keys.join(", ") },
        sample.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_base64_images_from_ipynb_while_preserving_code_and_errors() {
        let big_b64 = "iVBORw0KGgoAAAANSUhEUgAA".repeat(500);
        let nb = json!({
            "cells": [
                {
                    "cell_type": "markdown",
                    "source": ["# Model Evaluation\n"]
                },
                {
                    "cell_type": "code",
                    "source": ["import torch\n", "x = torch.randn(4, 4)\n", "plot(x)\n"],
                    "outputs": [
                        {
                            "output_type": "display_data",
                            "data": {
                                "image/png": big_b64,
                                "text/plain": ["<Figure size 640x480>"]
                            }
                        },
                        {
                            "output_type": "error",
                            "ename": "RuntimeError",
                            "evalue": "CUDA out of memory"
                        }
                    ]
                }
            ]
        })
        .to_string();

        let digest = try_render_structured_guard(
            Path::new("train.ipynb"),
            "train.ipynb",
            &nb,
            1,
            "abcdef1234567890",
            16_000,
        )
        .expect("should guard ipynb");
        assert_eq!(digest.mode_used, "ipynb_clean");
        assert!(digest.rendered.len() < 1_000, "stripped notebook must be tiny");
        assert!(!digest.rendered.contains("iVBORw0KGgo"));
        assert!(digest.rendered.contains("import torch"));
        assert!(digest.rendered.contains("RuntimeError: CUDA out of memory"));
        assert!(digest.rendered.contains("1 embedded image/HTML output blob(s) stripped"));
    }

    #[test]
    fn summarizes_large_3d_obj_vertices_and_bounds() {
        let mut obj = String::from("mtllib scene.mtl\no HeroMesh\nusemtl SkinMat\n");
        for i in 0..300 {
            obj.push_str(&format!("v {:.2} {:.2} -1.50\n", i as f64, (i * 2) as f64));
        }
        obj.push_str("f 1 2 3\nf 2 3 4\n");

        let digest = try_render_structured_guard(
            Path::new("assets/hero.obj"),
            "assets/hero.obj",
            &obj,
            306,
            "1122334455667788",
            16_000,
        )
        .expect("should summarize 300+ line obj");
        assert_eq!(digest.mode_used, "obj_summary");
        assert!(digest.rendered.contains("Vertices (v) : 300"));
        assert!(digest.rendered.contains("Faces (f)    : 2"));
        assert!(digest.rendered.contains("HeroMesh"));
        assert!(digest.rendered.contains("SkinMat"));
        assert!(digest.rendered.contains("[0.0000, 0.0000, -1.5000] .. [299.0000, 598.0000, -1.5000]"));
    }
}
