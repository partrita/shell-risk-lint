# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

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
