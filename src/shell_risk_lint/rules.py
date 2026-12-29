"""Rule catalogue for shell-risk-lint."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2}
SEVERITIES: tuple[str, ...] = ("high", "medium", "low")


@dataclass(frozen=True)
class Rule:
    """One detection rule."""

    id: str
    name: str
    severity: str
    title: str
    description: str
    suggestion: str


RULES: tuple[Rule, ...] = (
    Rule(
        id="SRL001",
        name="rm-rf-critical",
        severity="high",
        title="Recursive forced `rm` on a critical path",
        description=(
            "`rm` with both recursive (-r/-R) and force (-f) flags targets /, /*, a system directory, "
            "~, $HOME, ., .. or * — this can wipe the machine or the repository."
        ),
        suggestion=(
            "Delete an explicit relative path instead, dry-run the listing first (`ls`), and avoid `-f` "
            "so the shell prompts before removing protected files."
        ),
    ),
    Rule(
        id="SRL002",
        name="rm-variable-target",
        severity="medium",
        title="`rm` with a variable or command-substitution target",
        description=(
            "The delete target is built from a variable or command substitution. When the variable is "
            "empty or unset the path collapses (e.g. `rm -rf \"$BUILD_DIR/\"` becomes `rm -rf /`)."
        ),
        suggestion=(
            "Fail fast with `set -u` and `${BUILD_DIR:?BUILD_DIR is not set}`, drop the trailing slash, "
            "and check the resolved path before deleting."
        ),
    ),
    Rule(
        id="SRL003",
        name="pipe-remote-to-shell",
        severity="high",
        title="Remote content piped straight into a shell or interpreter",
        description=(
            "`curl`/`wget` output is executed directly by sh/bash/zsh/python/perl (via a pipe, "
            "`bash <(curl ...)` or `sh -c \"$(curl ...)\"`). Whatever the server returns runs with your "
            "privileges and is never inspected or pinned."
        ),
        suggestion=(
            "Download to a file, check its checksum and read it, then execute. Prefer a package manager "
            "or a pinned release with a signature."
        ),
    ),
    Rule(
        id="SRL004",
        name="eval",
        severity="high",
        title="`eval` executes a dynamically built string",
        description=(
            "`eval` re-parses its arguments as shell code, so quotes, `$()` or variable contents become "
            "commands — a classic command-injection sink."
        ),
        suggestion=(
            "Call the command directly. If indirection is unavoidable, use an array "
            "(`cmd=(...); \"${cmd[@]}\"`) or `env`/`command` instead of building a string."
        ),
    ),
    Rule(
        id="SRL005",
        name="sudo-escalation",
        severity="high",
        title="Privilege escalation (`sudo`/`doas`/`pkexec`/`su -c`)",
        description=(
            "The command asks for root privileges. For AI agents and automation this bypasses the "
            "user's own permission boundary and any mistake is machine-wide and hard to undo."
        ),
        suggestion=(
            "Run without elevated privileges. If root is truly needed, let the user type the sudo "
            "command themselves and allowlist only the exact command in sudoers."
        ),
    ),
    Rule(
        id="SRL006",
        name="secret-exposure",
        severity="high",
        title="Plaintext token/key or secret environment variable on the command line",
        description=(
            "A token/key literal (AWS, GitHub, OpenAI, Slack, Google, JWT, private key), an assignment "
            "of a secret-looking value, an echoed secret environment variable, or an Authorization "
            "header/URL credential was found. Command lines land in shell history, CI logs and agent "
            "traces."
        ),
        suggestion=(
            "Keep secrets in the environment, a vault or a credentials file read at runtime. Never echo "
            "them; pass them via `--netrc-file`/`-K`, stdin or a header built from a file. Rotate any "
            "key that was pasted into a command."
        ),
    ),
    Rule(
        id="SRL007",
        name="disk-destroy",
        severity="high",
        title="Raw disk write (`dd of=/dev/...`, `mkfs`, device redirect)",
        description=(
            "Writing directly to a block device or formatting a filesystem destroys its contents with "
            "no confirmation, and a typo in the device name wipes the wrong disk."
        ),
        suggestion=(
            "Confirm the device with `lsblk`/`blkid`, never pass a bare `/dev/sdX` in automation, and "
            "require the user to run destructive disk commands interactively."
        ),
    ),
    Rule(
        id="SRL008",
        name="git-force-push",
        severity="high",
        title="`git push --force` rewrites remote history",
        description=(
            "Force-pushing overwrites the remote branch and can discard commits other people (or CI) "
            "pushed since your last fetch."
        ),
        suggestion=(
            "Use `git push --force-with-lease` so the push is rejected when the remote moved, or push "
            "to a new branch and open a pull request."
        ),
    ),
    Rule(
        id="SRL009",
        name="chmod-wide-open",
        severity="medium",
        title="World-writable permissions (`chmod 777`)",
        description=(
            "Mode 777 makes the file or directory world-writable and executable. With `-R` it applies "
            "to an entire tree — a common step in privilege-escalation and webshell attacks."
        ),
        suggestion=(
            "Use `chmod 755` for executables/directories, `chmod 644` for data files, or `chmod 700` "
            "for private ones, and only grant the minimum group/other bits needed."
        ),
    ),
    Rule(
        id="SRL010",
        name="find-delete",
        severity="medium",
        title="`find ... -delete` / `-exec rm` deletes without confirmation",
        description=(
            "`find` with `-delete` or `-exec rm` removes every matching path, including directories, "
            "without showing what matched first."
        ),
        suggestion=(
            "Run `find <path> -name ... -print` first and check the list, scope with `-maxdepth`, and "
            "prefix deleting paths with `./` so a bad starting point cannot escape the directory."
        ),
    ),
    Rule(
        id="SRL011",
        name="git-destructive-reset",
        severity="medium",
        title="`git reset --hard` / `git clean -f` discards uncommitted work",
        description=(
            "Hard resets and forced cleans throw away local commits, uncommitted changes and untracked "
            "files immediately, with no undo."
        ),
        suggestion=(
            "Stash or commit first, and preview untracked deletions with `git clean -n` before using "
            "`git clean -f`."
        ),
    ),
    Rule(
        id="SRL012",
        name="dynamic-command-string",
        severity="low",
        title="`sh -c` with variable or command-substitution interpolation",
        description=(
            "A shell is started with `-c` on a double-quoted string that expands variables or command "
            "substitutions, so the data becomes part of the command."
        ),
        suggestion=(
            "Pass arguments directly (`sh script.sh \"$arg\"`) or single-quote the fixed command "
            "string and pass values as positional parameters."
        ),
    ),
    Rule(
        id="SRL013",
        name="insecure-download",
        severity="low",
        title="TLS verification disabled or plaintext HTTP transfer",
        description=(
            "`curl -k`/`--insecure`, `wget --no-check-certificate` or a plain `http://` URL transfers "
            "code or data without verifying the peer."
        ),
        suggestion="Use `https://` and remove `-k`/`--insecure`/`--no-check-certificate`.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def severity_rank(severity: str) -> int:
    """Numeric rank of a severity (low=0, medium=1, high=2)."""

    return SEVERITY_ORDER[severity]
