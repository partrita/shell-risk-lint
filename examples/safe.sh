#!/usr/bin/env bash
# safe.sh — ordinary maintenance commands that shell-risk-lint must NOT flag.

set -euo pipefail

rm -f ./logs/tool.log
rm -r ./build/tmp

curl -fsSL -o /tmp/tool-1.2.3.tgz https://downloads.example.dev/tool-1.2.3.tgz
tar -xzf /tmp/tool-1.2.3.tgz -C ./vendor
chmod 755 ./vendor/tool/bin/tool

git fetch origin
git push origin feature/add-linter
git status --short

find ./logs -name '*.log' -print
echo "https://example.dev/guide#section stays a URL, not a comment"
