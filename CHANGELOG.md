# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-30

### Changed

- **Rewritten in pure Rust** — the CLI is now a single statically linked binary (x86_64 Linux musl,
  2,026,072 B / 2.0 MB, stripped) with one pure-Rust dependency (`regex =1.13.2`) and no Python runtime,
  no libc and no C compiler needed. The v0.1.0 Python implementation (zero dependencies) remains in git
  history at tag `v0.1.0`.
- CLI parity preserved 1:1: every command and flag (`scan`, `cmd`, `rules`, `version`, `--format`,
  `--fail-on`, `--ignore`, `--output`, `--version`, `--help`), the text/Markdown/JSON report formats,
  help/usage/error messages and exit codes (`0`/`1`/`2`) are byte-identical to v0.1.0 output (only the
  embedded version string changed to `0.2.0`) — verified by a 484-case Python-vs-Rust parity harness
  (484/484 identical stdout, stderr, exit codes and generated files, including a seeded fuzz corpus of
  generated shell lines, directory walks with skipped dirs/symlinks/CRLF/non-UTF-8 files and argparse
  error cases). Deliberate difference: long options must be spelled out in full (argparse's unambiguous
  prefix abbreviation is not accepted).
- Shell-aware parser ported faithfully: Python `shlex.split(posix=True)` tokenizer (including the
  whitespace-split fallback on unbalanced quotes), precise comment skipping, backslash continuations,
  `$(...)` / backtick substitution recursion (depth 4), `;`/`&&`/`||`/`|`/`&` segmentation, command-head
  resolution through assignments, `env`, keywords and `sudo`/`doas`/`pkexec` options, and all reported
  columns/offsets counted in Unicode code points like Python.
- Detection engine and all 13 rules unchanged (`SRL001`–`SRL013`), including once-per-line rule emission,
  inline `shell-risk-lint: ignore=...` suppression counting and severity thresholds. Secret patterns are
  the same; Python's quote backreference in the assignment / key-value patterns is spelled out as three
  quote alternatives with identical match spans, and masking output is unchanged.
- Report renderers (`text`, `markdown`, `json`, `rules` in all three formats) and the in-crate
  Python-compatible JSON serializer (insertion order, 2-space indent, non-ASCII preserved) reproduce
  v0.1.0 byte-for-byte.
- File discovery matches `os.walk` order (current directory sorted files first, then sorted subdirectories;
  skipped directories, symlinked directories not followed), Python UTF-8 text-mode newline translation
  (CRLF/CR → LF) and `Path` normalisation, and shebang detection on the first 200 bytes.
- Crate layout: `Cargo.toml`, `src/lib.rs` + `lib`/`main`, `tests/` (Rust integration tests replace the
  pytest suite), obsolete Python packaging (`pyproject.toml`, `src/shell_risk_lint/`, pytest tests,
  wheel/sdist) removed.
- `examples/run_demo.sh` runs the Rust binary (`SHELL_RISK_LINT_BIN` or `target/.../shell-risk-lint`) and
  all committed `examples/` outputs were regenerated for `0.2.0` (only the version line changed).
- `ci/ci.yml` rewritten for Rust CI: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test --locked`, release build, demo-reproducibility diff, CLI exit-code smoke tests, and a static
  `x86_64-unknown-linux-musl` build job that uploads the binary as an artifact.

### Added

- **Benchmarks (Python v0.1.0 → Rust v0.2.0, warm median of 3 runs, byte-identical output):** synthetic
  deterministic corpus (seed 20261230): 420 realistic shell scripts (3.48 MB, ~77k lines) and a
  120,000-line `agent_commands.txt` (4.39 MB).
  - `scan scripts/` text (1.7 MB output): **3.436 s → 0.320 s (10.8×)**
  - `scan scripts/` JSON (7.0 MB output): **3.469 s → 0.349 s (9.9×)**
  - `scan scripts/` Markdown: **3.448 s → 0.332 s (10.4×)**
  - `scan agent_commands.txt` JSON (39 MB output): **5.821 s → 0.884 s (6.6×)**
  - `scan scripts/ agent_commands.txt --fail-on medium --ignore SRL013` JSON: **9.342 s → 1.142 s (8.2×)**
  - `cmd '<5-command risky chain>'` JSON: **0.037 s → 0.006 s (5.8×)**
- 134 Rust tests (99 unit: parser, every rule positive/negative, secret patterns/masking, engine,
  renderers, JSON, CLI helpers; 30 CLI end-to-end tests; 5 bundled demo/examples tests) replacing the
  v0.1.0 pytest suite (250 tests).
- Prebuilt static binary asset attached to the GitHub Release:
  `shell-risk-lint-x86_64-unknown-linux-musl`.

## [0.1.0] - 2026-12-30

### Added

- `shell-risk-lint scan FILE_OR_DIR... [--format text|json|markdown] [--fail-on high|medium|low] [--ignore RULE] [--output FILE]`
  — scans explicit files (any extension) and directories (recursively, sorted; `*.sh`/`*.bash`/`*.zsh`/`*.ksh`/`*.dash` plus
  extension-less files with a shell shebang; skips `.git`, `node_modules`, `.venv`, `dist`, `build`, caches).
- `shell-risk-lint cmd "COMMAND" [--format ...] [--fail-on ...] [--ignore RULE] [--output FILE]` — checks a single command
  string (multi-line allowed) such as one an AI agent wants to execute; location is reported as `<cmd>`.
- `shell-risk-lint rules [--format text|json|markdown] [--output FILE]` — lists every rule with severity, title,
  description and fix suggestion; `shell-risk-lint version`, `--version`, `python -m shell_risk_lint`.
- 13 rules: `SRL001` rm-rf-critical (high), `SRL002` rm-variable-target (medium), `SRL003` pipe-remote-to-shell (high),
  `SRL004` eval (high), `SRL005` sudo-escalation (high), `SRL006` secret-exposure (high), `SRL007` disk-destroy (high),
  `SRL008` git-force-push (high; `--force-with-lease` allowed), `SRL009` chmod-wide-open (medium),
  `SRL010` find-delete (medium), `SRL011` git-destructive-reset (medium), `SRL012` dynamic-command-string (low),
  `SRL013` insecure-download (low).
- Shell-aware parsing: precise comment skipping (lines whose first non-whitespace character is `#`; shebang `#!` kept as
  code; trailing comments only at a `#` after whitespace and outside quotes, so `echo "a # b"`, `http://x/#frag` and
  `${#arr[@]}` keep their `#`), backslash line continuations joined and reported at the first line, `$(...)` and
  backtick command substitution analysed recursively, `;`/`&&`/`||`/`|`/`&` segmentation, command head resolution
  through assignments, `env`, keywords (`then`, `do`, `if`, …) and `sudo`/`doas`/`pkexec` options.
- Inline suppression `# shell-risk-lint: ignore=SRL002` (`ignore=SRL001,SRL005`, `ignore=all`, or bare `ignore`);
  suppressed hits are counted in `summary.suppressed` instead of being reported. `--ignore RULE` (repeatable,
  comma-separated, `ALL`) mutes rules for the whole run; an unknown rule id is an error (exit `2`).
- Secret masking: AWS/GitHub/OpenAI/Stripe/Slack/Google/JWT/private-key literals, secret `NAME=value` assignments,
  `Bearer`/`Basic` credentials, `Authorization:` headers, `token=…`/`password=…` values and URL credentials are masked
  (`ghp_****45`) in snippets, messages and every report format; raw values never appear in output.
- Report formats `text`, `markdown` (per-file table + "How to fix" list + summary) and `json` (tool/version/mode/targets/
  threshold/passed/summary/findings); `--output FILE` writes the report and notes it on stderr.
- Exit codes: `0` clean (no findings at/above `--fail-on`), `1` findings at/above threshold, `2` error (missing path,
  non-UTF-8 file, unknown rule id, unwritable output, invalid option). Default `--fail-on` is `high`.
- Demo assets under `examples/`: `risky.sh`, `safe.sh`, `agent_commands.txt`, `run_demo.sh`, and committed outputs
  `report.txt`, `report.md`, `report.json`, `safe_report.txt` (26 findings — 15 high, 9 medium, 2 low, 1 suppressed —
  on the risky targets; 0 findings on `safe.sh`).
- Test suite (`pytest`, 250 tests) covering comment/continuation/substitution parsing, every rule with positive and
  negative cases, suppression, masking, thresholds, report formats, CLI exit codes, directory discovery, error handling,
  and committed-example dogfooding.
- CI workflow template in `ci/ci.yml` (Python 3.10–3.13, ruff, pytest, demo diff, build).

[0.1.0]: https://github.com/partrita/shell-risk-lint/releases/tag/v0.1.0
[0.2.0]: https://github.com/partrita/shell-risk-lint/releases/tag/v0.2.0
