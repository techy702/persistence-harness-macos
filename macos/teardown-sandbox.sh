#!/bin/bash
# Remove the sandbox user and its sudo rule. The life itself stays.
set -euo pipefail
sudo rm -f /etc/sudoers.d/persistence-sandbox
if id persistence-sandbox >/dev/null 2>&1; then
  # What the model left running would go on without an account.
  sudo pkill -KILL -u persistence-sandbox || true
  sudo sysadminctl -deleteUser persistence-sandbox
fi
echo "The sandbox user is gone."
