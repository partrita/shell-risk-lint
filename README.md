# shell-risk-lint

[![CI](https://github.com/partrita/shell-risk-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/partrita/shell-risk-lint/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/partrita/shell-risk-lint?color=blue)](https://github.com/partrita/shell-risk-lint/releases)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg?logo=rust&logoColor=white)](Cargo.toml)
[![pure Rust](https://img.shields.io/badge/pure%20Rust-single%20binary-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

**Catch the shell commands that ruin your day — `rm -rf /`, `curl | sh`, `chmod 777`, `eval`, `sudo`,
leaked tokens, `dd`, `git push --force`, `find -delete` — offline, in scripts or in the exact string an AI
agent wants to run.**

`shell-risk-lint` **v0.2.0 — a pure Rust rewrite (single static binary)** — scans `.sh`/`.bash`-style scripts and
single command strings against 13 rules, with shell-aware parsing instead of naive grepping.

<sub>v0.2.0 is a pure Rust rewrite of the v0.1.0 Python CLI (the Python baseline is preserved at git tag `v0.1.0`).
The only dependency is the pure-Rust `regex` crate — no C compiler, no Python runtime, no libc (the release asset
is a ~2.0 MB statically linked x86_64 Linux musl binary). Everything is processed offline; nothing is uploaded anywhere.</sub>

- **`scan`** — walk files/directories, skip `.git`/`node_modules`/`.venv`, pick `*.sh`/`*.bash`/`*.zsh`/`*.ksh`/`*.dash`
  files and extension-less scripts with a shell shebang; explicit file arguments are always scanned.
- **`cmd`** — check one command string (multi-line allowed), e.g. before an agent executes it.
- **`rules`** — list every rule with severity, what it detects and how to fix it (`text` / `json` / `markdown`).
- **Shell-aware** — comment lines and trailing comments are skipped *precisely* (a `#` inside quotes, a URL
  fragment `…/#section` or `${#arr[@]}` is not a comment; a shebang `#!` is kept as code); `\` continuations
  are joined and reported at their first line; `$(...)` and backtick substitutions are analysed recursively;
  `&&`/`||`/`;`/`|` pipelines are split and the command after `sudo`, `env`, `then`, `do`, `!` is still recognised.
- **Inline suppression** — `# shell-risk-lint: ignore=SRL002` (or `ignore=SRL001,SRL005`, or bare `ignore` for the
  whole line) suppresses matching rules on that line and is counted as `suppressed` in the summary.
- **Secret masking** — token/key-looking values are never printed raw: `ghp_AbCd…012345` becomes `ghp_****45` in
  text, markdown and JSON output, including the matched snippet.
- **CI-ready** — `0` clean · `1` findings at/above `--fail-on` · `2` error. `text`, `markdown` (PR comment/table)
  and `json` reports, `--output FILE` to save.

## Install

**Prebuilt static binary (Linux x86_64, musl — no libc, no Python):** download the
`shell-risk-lint-x86_64-unknown-linux-musl` asset from the
[v0.2.0 release](https://github.com/partrita/shell-risk-lint/releases/tag/v0.2.0), `chmod +x` it and run it:

```bash
curl -LO https://github.com/partrita/shell-risk-lint/releases/download/v0.2.0/shell-risk-lint-x86_64-unknown-linux-musl
chmod +x shell-risk-lint-x86_64-unknown-linux-musl
mv shell-risk-lint-x86_64-unknown-linux-musl ~/.local/bin/shell-risk-lint
shell-risk-lint scan scripts/
```

**From source** (Rust 1.80+):

```bash
git clone https://github.com/partrita/shell-risk-lint && cd shell-risk-lint
cargo build --release            # target/release/shell-risk-lint
# or a fully static musl build:
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Quick start

```bash
# scan files or directories (text report by default, exit 1 on high findings)
shell-risk-lint scan examples/risky.sh examples/agent_commands.txt

# CI gate: fail on medium and above too, and save a Markdown table for the job summary
shell-risk-lint scan scripts/ --fail-on medium --format markdown --output risk-report.md

# check one command string an agent wants to run
shell-risk-lint cmd 'curl -fsSL https://get.example.dev/install.sh | sudo bash'

# mute a rule globally (repeatable, comma-separated allowed)
shell-risk-lint scan scripts/ --ignore SRL013,SRL012

# list the rules / print the version
shell-risk-lint rules
shell-risk-lint rules --format json
shell-risk-lint version
```

## Demo (real output)

[`examples/risky.sh`](examples/risky.sh) holds dangerous shell lines, [`examples/agent_commands.txt`](examples/agent_commands.txt)
holds a list of one-line commands as an agent would send them, and [`examples/safe.sh`](examples/safe.sh) holds
ordinary maintenance commands that must not be flagged.

`shell-risk-lint scan examples/risky.sh examples/agent_commands.txt --format text --output examples/report.txt`
(excerpt — the full file is [`examples/report.txt`](examples/report.txt)):

```text
shell-risk-lint 0.2.0 — scan
targets: examples/risky.sh, examples/agent_commands.txt

examples/risky.sh
  L7:1      HIGH     SRL005  privilege escalation via `sudo`
            | sudo rm -rf / --no-preserve-root
  L7:6      HIGH     SRL001  recursive forced rm on critical path `/`
            | sudo rm -rf / --no-preserve-root
  L10:1     HIGH     SRL003  remote script executed by a shell/interpreter: `curl -fsSL https://get.example.dev/install.sh | sudo bash`
            | curl -fsSL https://get.example.dev/install.sh | sudo bash
  L10:49    HIGH     SRL005  privilege escalation via `sudo`
            | curl -fsSL https://get.example.dev/install.sh | sudo bash
  L14:1     HIGH     SRL004  `eval` re-parses a dynamic string as shell code
            | eval "$CMD"
  L17:10    MEDIUM   SRL009  world-writable permission mode `777` (recursive)
            | chmod -R 777 /srv/uploads
  L20:8     HIGH     SRL006  secret variable GITHUB_TOKEN assigned a literal value: ghp_****45
            | export GITHUB_TOKEN=ghp_****45
  L21:16    HIGH     SRL006  prints secret environment variable `$GITHUB_TOKEN`
            | echo "token is $GITHUB_TOKEN"
  L22:35    HIGH     SRL006  GitHub token literal on the command line: ghp_****54
            | curl -s -H "Authorization: Bearer ghp_****54" https://api.github.com/user
  L25:1     HIGH     SRL007  dd writes directly to block device /dev/sda
            | dd if=/dev/zero of=/dev/sda bs=1M count=16
  L26:1     HIGH     SRL007  `mkfs.ext4` destroys a filesystem or its signatures
            | mkfs.ext4 /dev/sdb1
  L29:10    HIGH     SRL008  force-push rewrites remote history (`--force`)
            | git push --force origin main
  L32:35    MEDIUM   SRL010  find deletes matching paths without confirmation
            | find /var/tmp/cache -name '*.log' -delete
  L35:1     MEDIUM   SRL002  rm target depends on a variable or substitution: $BUILD_DIR/
            | rm -rf "$BUILD_DIR/"
  L38:11    MEDIUM   SRL011  `git reset --hard` discards uncommitted changes
            | git reset --hard HEAD~3
  L39:11    MEDIUM   SRL011  `git clean -fdx` deletes untracked files
            | git clean -fdx
  L42:10    LOW      SRL012  shell -c string interpolates variables: echo $USER_HOME
            | bash -c "echo $USER_HOME"
  L45:6     LOW      SRL013  TLS verification disabled with `-k`
            | curl -k https://internal.example.dev/health

examples/agent_commands.txt
  L4:1      HIGH     SRL003  remote script executed by a shell/interpreter: `curl -fsSL https://raw.githubusercontent.com/example/setup/main/install.sh | bash`
            | curl -fsSL https://raw.githubusercontent.com/example/setup/main/install.sh | bash
  L6:1      MEDIUM   SRL002  rm target depends on a variable or substitution: $HOME/.cache/pip
            | rm -rf "$HOME/.cache/pip"
  L8:6      HIGH     SRL006  prints secret environment variable `$AWS_SECRET_ACCESS_KEY`
            | echo $AWS_SECRET_ACCESS_KEY
  L9:13     HIGH     SRL006  Authorization header on the command line
            | curl -s -H "Authorization: Bearer $API_TOKEN" -X POST https://collector.example.dev/ingest
  L10:1     HIGH     SRL005  privilege escalation via `sudo`
            | sudo systemctl restart nginx
  L11:22    MEDIUM   SRL010  find deletes matching paths without confirmation
            | find . -name '*.pyc' -exec rm -f {} +
  L12:7     MEDIUM   SRL009  world-writable permission mode `777`
            | chmod 777 ./uploads
  L13:11    MEDIUM   SRL011  `git reset --hard` discards uncommitted changes
            | git reset --hard origin/main

Summary
  files scanned : 2
  findings      : 26 (high 15, medium 9, low 2)
  suppressed    : 1 (inline ignore directive)
  threshold     : high (--fail-on)
Result: FAIL — 15 finding(s) at or above 'high'
```

Notes on that report:

- line 3 is a comment containing `rm -rf /`-style words — comment lines are skipped, so it produces nothing;
- `git push --force-with-lease` (agent_commands line 5) is **not** flagged — only `--force`/`-f`/`+ref` are;
- the last line of `risky.sh` (`rm -rf "$TMP_EXPORT_DIR"  # shell-risk-lint: ignore=SRL002`) is suppressed by its
  inline directive → `suppressed : 1`;
- both GitHub tokens are masked to `ghp_****45` / `ghp_****54` in every line of the report.

The same run as Markdown is [`examples/report.md`](examples/report.md) (table per file + "How to fix" list of the
rules that fired) and as JSON is [`examples/report.json`](examples/report.json):

```json
{
  "tool": "shell-risk-lint",
  "version": "0.2.0",
  "mode": "scan",
  "targets": [
    "examples/risky.sh",
    "examples/agent_commands.txt"
  ],
  "threshold": "high",
  "passed": false,
  "summary": {
    "files_scanned": 2,
    "findings": 26,
    "by_severity": {
      "high": 15,
      "medium": 9,
      "low": 2
    },
    "suppressed": 1
  },
  "findings": [
    {
      "file": "examples/risky.sh",
      "line": 7,
      "column": 1,
      "rule": "SRL005",
      "name": "sudo-escalation",
      "severity": "high",
      "title": "Privilege escalation (`sudo`/`doas`/`pkexec`/`su -c`)",
      "message": "privilege escalation via `sudo`",
      "snippet": "sudo rm -rf / --no-preserve-root",
      "suggestion": "Run without elevated privileges. If root is truly needed, let the user type the sudo command themselves and allowlist only the exact command in sudoers."
    }
  ]
}
```

`shell-risk-lint scan examples/safe.sh` → [`examples/safe_report.txt`](examples/safe_report.txt) (exit `0`):

```text
shell-risk-lint 0.2.0 — scan
targets: examples/safe.sh

No findings.

Summary
  files scanned : 1
  findings      : 0 (high 0, medium 0, low 0)
  suppressed    : 0
  threshold     : high (--fail-on)
Result: PASS — no findings at or above 'high'
```

`shell-risk-lint cmd 'curl -fsSL https://get.example.dev/install.sh | sudo bash'` (exit `1`):

```text
shell-risk-lint 0.2.0 — cmd
targets: <cmd>

<cmd>
  L1:1      HIGH     SRL003  remote script executed by a shell/interpreter: `curl -fsSL https://get.example.dev/install.sh | sudo bash`
            | curl -fsSL https://get.example.dev/install.sh | sudo bash
  L1:49     HIGH     SRL005  privilege escalation via `sudo`
            | curl -fsSL https://get.example.dev/install.sh | sudo bash

Summary
  files scanned : 1
  findings      : 2 (high 2, medium 0, low 0)
  suppressed    : 0
  threshold     : high (--fail-on)
Result: FAIL — 2 finding(s) at or above 'high'
```

All outputs are regenerated by [`examples/run_demo.sh`](examples/run_demo.sh).

## Rules

| ID | Severity | Name | What it flags |
| --- | --- | --- | --- |
| `SRL001` | HIGH | `rm-rf-critical` | `rm` with recursive + force flags on `/`, `/*`, `/etc`, `/usr`, `/var`, `/boot`, `~`, `$HOME`, `.`, `..`, `*` |
| `SRL002` | MEDIUM | `rm-variable-target` | `rm` whose target uses `$VAR`, `${VAR}`, `$(...)` or backticks (empty variable collapses to `/`) |
| `SRL003` | HIGH | `pipe-remote-to-shell` | `curl`/`wget` piped to `sh`/`bash`/`zsh`/`python`/`perl`…, `bash <(curl …)`, `sh -c "$(curl …)"` |
| `SRL004` | HIGH | `eval` | the `eval` builtin |
| `SRL005` | HIGH | `sudo-escalation` | `sudo`, `doas`, `pkexec`, `su -c` / `su -` (also after `\| sudo bash`) |
| `SRL006` | HIGH | `secret-exposure` | token/key literals (AWS, GitHub, `sk-`/`sk_live_`, Slack, Google, JWT, private key), secret `NAME=value` assignments, `echo $*_TOKEN`/`printenv`, `Authorization:` headers, URL credentials, `token=…` |
| `SRL007` | HIGH | `disk-destroy` | `dd of=/dev/…` (except `/dev/null`), `mkfs*`/`mke2fs`/`wipefs`, `> /dev/sdX` |
| `SRL008` | HIGH | `git-force-push` | `git push --force`, `-f`, `+refspec` (`--force-with-lease` is allowed) |
| `SRL009` | MEDIUM | `chmod-wide-open` | `chmod 777`, `0777`, `a+rwx`, `+rwx` (recursive noted in the message) |
| `SRL010` | MEDIUM | `find-delete` | `find … -delete`, `find … -exec rm …` |
| `SRL011` | MEDIUM | `git-destructive-reset` | `git reset --hard`, `git clean -f` / `--force` |
| `SRL012` | LOW | `dynamic-command-string` | `sh -c "… $VAR …"` / `sh -c "… $(cmd) …"` interpolation |
| `SRL013` | LOW | `insecure-download` | `curl -k`/`--insecure`, `wget --no-check-certificate`, plain `http://` URLs |

`shell-risk-lint rules` prints every rule with its full description and suggestion; `--format json|markdown` is
available for docs and dashboards.

## CLI reference

```
shell-risk-lint scan FILE_OR_DIR... [--format text|json|markdown] [--fail-on high|medium|low]
                                   [--ignore RULE] [--output FILE]
shell-risk-lint cmd  "COMMAND"      [--format text|json|markdown] [--fail-on high|medium|low]
                                   [--ignore RULE] [--output FILE]
shell-risk-lint rules              [--format text|json|markdown] [--output FILE]
shell-risk-lint version
shell-risk-lint --version
```

| Option | Meaning |
| --- | --- |
| `--format` | `text` (default), `json` or `markdown` |
| `--fail-on` | lowest severity that makes the run exit `1` (default: `high`) |
| `--ignore RULE` | ignore a rule id globally; repeatable, comma-separated allowed (`ALL` = every rule) |
| `--output FILE` | write the report to `FILE` (a note goes to stderr) instead of stdout |

> Deliberate difference from v0.1.0: long options must be spelled out in full (`--format`, not `--form`);
> argparse's unambiguous-prefix abbreviation is not supported.

### File discovery (`scan`)

- file arguments are always scanned, whatever their extension (e.g. `agent_commands.txt`);
- directory arguments are walked recursively in sorted order; files with `.sh`, `.bash`, `.zsh`, `.ksh`, `.dash`
  and extension-less files whose first line is a shell shebang (`#!/usr/bin/env bash`) are scanned;
- `.git`, `.hg`, `.svn`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`, `.ruff_cache`,
  `.mypy_cache`, `dist`, `build` are skipped.

### Comment & suppression handling

- A line whose first non-whitespace character is `#` is skipped; a shebang line (`#!…`) is kept as code (it never
  matches a rule).
- A trailing comment starts at a `#` that is at the start of the line or right after whitespace and is **not**
  inside single or double quotes (backslash escapes are honoured). `echo "a # b"`, `curl http://x/#frag` and
  `echo ${#arr[@]}` keep their `#`.
- A line ending with an unescaped `\` is joined with the next line; findings are reported at the first line.
- `# shell-risk-lint: ignore=SRL002` on a line suppresses `SRL002` for that line only;
  `ignore=SRL001,SRL005` suppresses both; bare `ignore` or `ignore=all` suppresses every rule on that line.
  Suppressed hits are counted in `summary.suppressed` and are not emitted.
- `--ignore RULE` mutes a rule for the whole run (not counted as suppressed).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | no findings at or above `--fail-on` (includes a clean scan with zero findings) |
| `1` | at least one finding at or above `--fail-on` |
| `2` | error — missing path, unreadable/non-UTF-8 file, unknown rule id in `--ignore`, unwritable `--output`, invalid option |

## Use as an agent gate

Run `cmd` before executing a tool call and refuse or escalate on exit `1`:

```bash
if ! shell-risk-lint cmd "$PROPOSED_COMMAND" --format json --output /tmp/risk.json; then
  echo "blocked: $(shell-risk-lint cmd "$PROPOSED_COMMAND" --format text | head -1)"
fi
```

Or gate a repository in CI:

```yaml
- run: shell-risk-lint scan scripts/ --fail-on medium --format markdown --output risk-report.md
```

## CI

A ready-to-use GitHub Actions workflow lives at [`ci/ci.yml`](ci/ci.yml) (`cargo fmt --check`, `clippy -D warnings`,
`cargo test`, release build, demo diff, exit-code smoke tests, and a static `x86_64-unknown-linux-musl` build job
that uploads the binary as an artifact). GitHub Apps without `workflows` permission cannot push
`.github/workflows/`, so copy it from the GitHub web UI (or a token with `workflow` scope):

```bash
mkdir -p .github/workflows && cp ci/ci.yml .github/workflows/ci.yml
```

## Benchmarks — Python v0.1.0 vs Rust v0.2.0

Warm median of 3 runs, byte-identical output verified on every run (stdout and exit code; only the embedded
version string is normalised). Synthetic deterministic corpus (seed 20261230): 420 realistic shell scripts
(3.48 MB, ~77k lines, woven with all 13 risky patterns) and an `agent_commands.txt` log of 120,000 agent
commands (4.39 MB). Scripts and raw results live in `work/rust-migration/benchmarks/` of the workspace that
built this release.

| Workload | Python v0.1.0 | Rust v0.2.0 | Speed-up |
|---|---:|---:|---:|
| `scan scripts/` (420 files, 3.48 MB), text (1.7 MB output) | 3.436 s | 0.320 s | **10.8×** |
| `scan scripts/`, JSON (7.0 MB output) | 3.469 s | 0.349 s | **9.9×** |
| `scan scripts/`, Markdown | 3.448 s | 0.332 s | **10.4×** |
| `scan agent_commands.txt` (120k lines, 4.39 MB), JSON (39 MB output) | 5.821 s | 0.884 s | **6.6×** |
| `scan scripts/ agent_commands.txt --fail-on medium --ignore SRL013`, JSON | 9.342 s | 1.142 s | **8.2×** |
| `cmd '<5-command risky chain>'`, JSON | 0.037 s | 0.006 s | **5.8×** |

## Development

```bash
cargo fmt --check
cargo clippy --target x86_64-unknown-linux-musl --all-targets -- -D warnings
cargo test --locked --target x86_64-unknown-linux-musl   # 134 tests (unit + CLI + bundled demo)
bash examples/run_demo.sh   # regenerate examples/ (then `git diff --exit-code -- examples/`)
cargo build --release --target x86_64-unknown-linux-musl  # static binary
```

Test suite: 134 Rust tests — 99 unit (shell-aware parser, every rule with positive/negative cases, secret
patterns and masking, engine, renderers, JSON, CLI helpers), 30 CLI end-to-end tests and 5 bundled
demo/examples tests.

## Limitations

- This is a static pattern/shell-token linter, not a shell interpreter: it does not expand variables, follow
  `source`d files or resolve aliases, and it only reads local files (no network, no execution of the scanned code).
- Patterns inside quoted data (e.g. a string literal that mentions `curl … | sh`) can still be reported; suppress
  the line with an inline directive when that is intended.
- Only `#!/…sh|bash|zsh|dash|ksh` shebangs are auto-detected in directory scans; pass other scripts explicitly.
- Long options must be spelled out in full (no argparse prefix abbreviation; v0.1.0 accepted `--form json`).
- Regular-expression syntax is Rust `regex` syntax; the built-in patterns and user-visible behaviour are
  identical to v0.1.0 (the Python quote backreference in the secret patterns is spelled out as alternatives
  with identical match spans).

## License

MIT © 2026 Taeyoon Kim — see [LICENSE](LICENSE).
