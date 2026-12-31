#!/bin/bash
# Take the Tailscale address away. The window on this Mac stays as it is.
set -euo pipefail
source "$(dirname "$0")/common.sh"
TAILSCALE="$(command -v tailscale || true)"
if [[ -z "$TAILSCALE" && -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]]; then
  TAILSCALE=/Applications/Tailscale.app/Contents/MacOS/Tailscale
fi
if [[ -n "$TAILSCALE" ]]; then
  "$TAILSCALE" serve --https=443 --set-path=/ off >/dev/null 2>&1 || true
fi
rm -f "$REMOTE/code" "$REMOTE/allowed.json"
if ! end_remote_entry; then
  echo "Remote access is NOT confirmed off." >&2
  exit 1
fi
echo "Remote access is off. Every device has to be allowed again."
