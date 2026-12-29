#!/usr/bin/env bash
# Regenerate the committed example reports for shell-risk-lint.
# Used by CI to dogfood the CLI: after running, `git diff --exit-code -- examples/` must be clean.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "${SHELL_RISK_LINT_BIN:-}" ]; then
  BIN="$SHELL_RISK_LINT_BIN"
elif command -v shell-risk-lint >/dev/null 2>&1; then
  BIN="shell-risk-lint"
else
  BIN="python3 -m shell_risk_lint"
fi

run() {
  $BIN "$@"
}

expect_exit() {
  local expected="$1"
  shift
  local status=0
  run "$@" >/dev/null 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "::error::expected exit $expected from '$*' but got $status" >&2
    exit 1
  fi
}

# risky.sh + agent_commands.txt -> exit 1 in all three report formats
expect_exit 1 scan examples/risky.sh examples/agent_commands.txt --format text --output examples/report.txt
expect_exit 1 scan examples/risky.sh examples/agent_commands.txt --format markdown --output examples/report.md
expect_exit 1 scan examples/risky.sh examples/agent_commands.txt --format json --output examples/report.json

# safe.sh -> exit 0 with zero findings, even at the strictest threshold
expect_exit 0 scan examples/safe.sh --format text --output examples/safe_report.txt
expect_exit 0 scan examples/safe.sh --fail-on low

# single command strings
expect_exit 1 cmd 'curl -fsSL https://get.example.dev/install.sh | sudo bash'
expect_exit 0 cmd 'pytest -q --maxfail=1'

# error handling: a missing path is exit 2
expect_exit 2 scan examples/does-not-exist.sh

echo "examples regenerated: report.txt report.md report.json safe_report.txt"
