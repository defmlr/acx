<div align="center">
  <img src="assets/icon.png" alt="acx" width="72">
  <h1>acx</h1>
  <p>コーディングハーネスのファイル読み書き・検索・コマンド実行を置き換え、ターン数・トークン消費・待機時間を減らすローカルI/O</p>
  <p>
    <a href="https://crates.io/crates/acx"><img src="https://img.shields.io/crates/v/acx?style=flat-square&label=crates.io&color=111827" alt="crates.io"></a>
    <a href="https://github.com/defmlr/acx/releases"><img src="https://img.shields.io/github/v/release/defmlr/acx?style=flat-square&label=release&color=374151" alt="Release"></a>
    <a href="https://github.com/defmlr/acx/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/defmlr/acx/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/defmlr/acx?style=flat-square&label=license&color=4b5563" alt="License: MIT"></a>
  </p>
  <p><a href="README.md">English</a> | Japanese</p>
</div>

- 未変更ファイルの再読を1行に省略し、大きなファイルは関数の骨格や対象シンボル単位で取得
- 複数の検索やファイル読み取りを1ターンで並列処理
- ファイル編集・テスト実行・エラー周辺行の抽出を1ターンで処理
- ビルドやテストの通過ログをたたみ、警告・失敗・集計行を保持
- ワークスペースをメモリ上にキャッシュして検索し、都度のシェル起動や終了後のパイプ残留を回避

対応OS: Windows (x64) / macOS (Apple Silicon, Intel) / Linux (x64, arm64)

## Install

```bash
# macOS / Linux
curl -fsSL https://acx.milu.dev/install.sh | sh

# Windows (PowerShell)
irm https://acx.milu.dev/install.ps1 | iex

# Cargo (Rust 1.85+)
cargo install acx
```

ハーネスへの導入:

```bash
# プロジェクト単位
acx install --agent <claude|opencode|codex|antigravity|cursor>

# グローバル設定
acx install --agent <claude|opencode|codex|antigravity|cursor> --global

# 状態確認・解除
acx status
acx uninstall
```

標準ツールと併用するとスキーマが重複するため、`acx install` は標準のローカルI/Oを無効化またはフック経由に切り替えます
`acx uninstall` で元の設定に戻ります

| Agent | Config |
| :--- | :--- |
| `claude` | `.claude/settings.local.json` または `~/.claude/settings.json`（画像・PDFは素通し） |
| `opencode` | `opencode.json` または `~/.config/opencode/opencode.json` |
| `codex` | `.codex/config.toml` + `hooks.json` |
| `antigravity` | `.agents/plugins/acxio/` または `~/.gemini/config/plugins/acxio/` |
| `cursor` | `.cursor/mcp.json` + `.cursor/hooks.json` |

## Tools

- `batch` — 複数の読み取り・検索・ディレクトリ一覧・`git status` を並列実行
- `read` — ファイル監視付きメモリキャッシュからの読み取り、骨格表示、シンボル切り出し
- `grep` — メモリ上のインデックスによる正規表現検索（定義行を優先表示）
- `mutate` — ファイル作成・差分編集・パッチ適用と同一ターンでの `verify` 実行
- `exec` — 非対話コマンド実行、残留パイプ切断、ビルド・テストログの圧縮

## Benchmarks (Preliminary)

定量評価はまだ初期の検証段階にあり、公平な計測方法自体も検討中です
以下の数値は正式なベンチマークではなく、ツール構成の設計比較として行った単発試行（`n = 1`・`dsh` 上で約 1,200 行の Rust モジュール新規実装＋単体テスト・上限 360 秒）の記録です

| Profile | Wall time | Step-1 prompt | Uncached input | Result |
| :--- | ---: | ---: | ---: | :--- |
| Vanilla（標準ツールのみ） | 360.1 s | 7,475 tok | 32,062+ tok | 時間切れ |
| Additive（標準 + `acx` 併用） | 360.1 s | 8,938 tok | 59,366+ tok | 時間切れ |
| `acx` 10 ツール置換 | 360.1 s | 4,531 tok | 39,180+ tok | 時間切れ |
| `acx` 5 ツール置換（既定） | 289.6 s | 4,334 tok | 27,067 tok | 完了（24/24 テスト通過） |
| `acx` 3 ツール置換 | 353.8 s | 4,185 tok | 33,555 tok | 完了（25/25 テスト通過） |

複数ハーネス・複数タスクでの反復計測は、検証手順が固まり次第追加する予定です

## CLI

```text
acx install --agent <claude|opencode|codex|antigravity|cursor> [--global]
acx uninstall [--agent <claude|opencode|codex|antigravity|cursor|all>] [--global|--project]
acx status [--root <dir>]
acx mcp [--root <dir>]
acx serve [--port 18765] [--root <dir>] [--token <secret>]
acx init --agent <claude|opencode|codex|antigravity|cursor|dsh>
acx impact <file> [start..end] [--root <dir>]    # Rust の変更影響解析
acx doctor [--root <dir>]
```

## Notes

- ローカル完結で動作（外部通信・APIキー・テレメトリなし）
- `docker`, `kubectl`, `terraform`, `ssh`, `gh`, `git push`/`pull`/`clone` はフックを通過
- 単発のシェル実行はコマンド末尾に `# allow-shell`、一時無効化は `ACX_DISABLE=1` またはワークスペース直下の `.no-acx`
- `~/.ssh`, `~/.aws`, `~/.gnupg`, `*.pem`, `*.key`, `id_rsa` 等は既定で `read` / `grep` の対象外（`ACX_ALLOW_SECRETS=1` で解除）

## License

MIT
