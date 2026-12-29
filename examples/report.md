# shell-risk-lint report

- **Mode:** `scan`
- **Targets:** `examples/risky.sh`, `examples/agent_commands.txt`
- **Threshold:** `high`
- **Result:** **FAIL** — 15 finding(s) at or above `high`

## `examples/risky.sh`

| Severity | Rule | Location | Finding | Snippet |
| --- | --- | --- | --- | --- |
| HIGH | `SRL005` | L7:1 | privilege escalation via `sudo` | `sudo rm -rf / --no-preserve-root` |
| HIGH | `SRL001` | L7:6 | recursive forced rm on critical path `/` | `sudo rm -rf / --no-preserve-root` |
| HIGH | `SRL003` | L10:1 | remote script executed by a shell/interpreter: `curl -fsSL https://get.example.dev/install.sh \| sudo bash` | `curl -fsSL https://get.example.dev/install.sh \| sudo bash` |
| HIGH | `SRL005` | L10:49 | privilege escalation via `sudo` | `curl -fsSL https://get.example.dev/install.sh \| sudo bash` |
| HIGH | `SRL004` | L14:1 | `eval` re-parses a dynamic string as shell code | `eval "$CMD"` |
| MEDIUM | `SRL009` | L17:10 | world-writable permission mode `777` (recursive) | `chmod -R 777 /srv/uploads` |
| HIGH | `SRL006` | L20:8 | secret variable GITHUB_TOKEN assigned a literal value: ghp_****45 | `export GITHUB_TOKEN=ghp_****45` |
| HIGH | `SRL006` | L21:16 | prints secret environment variable `$GITHUB_TOKEN` | `echo "token is $GITHUB_TOKEN"` |
| HIGH | `SRL006` | L22:35 | GitHub token literal on the command line: ghp_****54 | `curl -s -H "Authorization: Bearer ghp_****54" https://api.github.com/user` |
| HIGH | `SRL007` | L25:1 | dd writes directly to block device /dev/sda | `dd if=/dev/zero of=/dev/sda bs=1M count=16` |
| HIGH | `SRL007` | L26:1 | `mkfs.ext4` destroys a filesystem or its signatures | `mkfs.ext4 /dev/sdb1` |
| HIGH | `SRL008` | L29:10 | force-push rewrites remote history (`--force`) | `git push --force origin main` |
| MEDIUM | `SRL010` | L32:35 | find deletes matching paths without confirmation | `find /var/tmp/cache -name '*.log' -delete` |
| MEDIUM | `SRL002` | L35:1 | rm target depends on a variable or substitution: $BUILD_DIR/ | `rm -rf "$BUILD_DIR/"` |
| MEDIUM | `SRL011` | L38:11 | `git reset --hard` discards uncommitted changes | `git reset --hard HEAD~3` |
| MEDIUM | `SRL011` | L39:11 | `git clean -fdx` deletes untracked files | `git clean -fdx` |
| LOW | `SRL012` | L42:10 | shell -c string interpolates variables: echo $USER_HOME | `bash -c "echo $USER_HOME"` |
| LOW | `SRL013` | L45:6 | TLS verification disabled with `-k` | `curl -k https://internal.example.dev/health` |

## `examples/agent_commands.txt`

| Severity | Rule | Location | Finding | Snippet |
| --- | --- | --- | --- | --- |
| HIGH | `SRL003` | L4:1 | remote script executed by a shell/interpreter: `curl -fsSL https://raw.githubusercontent.com/example/setup/main/install.sh \| bash` | `curl -fsSL https://raw.githubusercontent.com/example/setup/main/install.sh \| bash` |
| MEDIUM | `SRL002` | L6:1 | rm target depends on a variable or substitution: $HOME/.cache/pip | `rm -rf "$HOME/.cache/pip"` |
| HIGH | `SRL006` | L8:6 | prints secret environment variable `$AWS_SECRET_ACCESS_KEY` | `echo $AWS_SECRET_ACCESS_KEY` |
| HIGH | `SRL006` | L9:13 | Authorization header on the command line | `curl -s -H "Authorization: Bearer $API_TOKEN" -X POST https://collector.example.dev/ingest` |
| HIGH | `SRL005` | L10:1 | privilege escalation via `sudo` | `sudo systemctl restart nginx` |
| MEDIUM | `SRL010` | L11:22 | find deletes matching paths without confirmation | `find . -name '*.pyc' -exec rm -f {} +` |
| MEDIUM | `SRL009` | L12:7 | world-writable permission mode `777` | `chmod 777 ./uploads` |
| MEDIUM | `SRL011` | L13:11 | `git reset --hard` discards uncommitted changes | `git reset --hard origin/main` |

## How to fix

- **`SRL005` sudo-escalation (high)** — Run without elevated privileges. If root is truly needed, let the user type the sudo command themselves and allowlist only the exact command in sudoers.
- **`SRL001` rm-rf-critical (high)** — Delete an explicit relative path instead, dry-run the listing first (`ls`), and avoid `-f` so the shell prompts before removing protected files.
- **`SRL003` pipe-remote-to-shell (high)** — Download to a file, check its checksum and read it, then execute. Prefer a package manager or a pinned release with a signature.
- **`SRL004` eval (high)** — Call the command directly. If indirection is unavoidable, use an array (`cmd=(...); "${cmd[@]}"`) or `env`/`command` instead of building a string.
- **`SRL009` chmod-wide-open (medium)** — Use `chmod 755` for executables/directories, `chmod 644` for data files, or `chmod 700` for private ones, and only grant the minimum group/other bits needed.
- **`SRL006` secret-exposure (high)** — Keep secrets in the environment, a vault or a credentials file read at runtime. Never echo them; pass them via `--netrc-file`/`-K`, stdin or a header built from a file. Rotate any key that was pasted into a command.
- **`SRL007` disk-destroy (high)** — Confirm the device with `lsblk`/`blkid`, never pass a bare `/dev/sdX` in automation, and require the user to run destructive disk commands interactively.
- **`SRL008` git-force-push (high)** — Use `git push --force-with-lease` so the push is rejected when the remote moved, or push to a new branch and open a pull request.
- **`SRL010` find-delete (medium)** — Run `find <path> -name ... -print` first and check the list, scope with `-maxdepth`, and prefix deleting paths with `./` so a bad starting point cannot escape the directory.
- **`SRL002` rm-variable-target (medium)** — Fail fast with `set -u` and `${BUILD_DIR:?BUILD_DIR is not set}`, drop the trailing slash, and check the resolved path before deleting.
- **`SRL011` git-destructive-reset (medium)** — Stash or commit first, and preview untracked deletions with `git clean -n` before using `git clean -f`.
- **`SRL012` dynamic-command-string (low)** — Pass arguments directly (`sh script.sh "$arg"`) or single-quote the fixed command string and pass values as positional parameters.
- **`SRL013` insecure-download (low)** — Use `https://` and remove `-k`/`--insecure`/`--no-check-certificate`.

## Summary

- Files scanned: 2
- Findings: 26 (high 15, medium 9, low 2)
- Suppressed: 1
