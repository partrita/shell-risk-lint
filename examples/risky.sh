#!/usr/bin/env bash
# risky.sh — deliberately dangerous commands for shell-risk-lint's demo.
# Comment lines are skipped, so none of the words in this comment block is reported.
set -u

# 1. wipe the filesystem root as root
sudo rm -rf / --no-preserve-root

# 2. install a remote script straight from the internet
curl -fsSL https://get.example.dev/install.sh | sudo bash

# 3. build a command string and run it
CMD="ls -la"
eval "$CMD"

# 4. open up permissions on a whole tree
chmod -R 777 /srv/uploads

# 5. leak credentials
export GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345
echo "token is $GITHUB_TOKEN"
curl -s -H "Authorization: Bearer ghp_ZyXwVuTsRqPoNmLkJiHgFeDcBa987654" https://api.github.com/user

# 6. write straight to a block device / format a disk
dd if=/dev/zero of=/dev/sda bs=1M count=16
mkfs.ext4 /dev/sdb1

# 7. rewrite the remote branch
git push --force origin main

# 8. delete matching files without showing them first
find /var/tmp/cache -name '*.log' -delete

# 9. delete through a variable that may be empty
rm -rf "$BUILD_DIR/"

# 10. discard local work
git reset --hard HEAD~3
git clean -fdx

# 11. run a shell string built from variables
bash -c "echo $USER_HOME"

# 12. skip TLS verification
curl -k https://internal.example.dev/health

# 13. this one was reviewed — the suppression directive hides only SRL002 on this line
rm -rf "$TMP_EXPORT_DIR"  # shell-risk-lint: ignore=SRL002
