#!/bin/bash
# Let a phone or another computer reach the window through Tailscale Serve.
# The window stays on 127.0.0.1. Tailscale is not installed or signed in from here.
set -euo pipefail
source "$(dirname "$0")/common.sh"

TAILSCALE="$(command -v tailscale || true)"
if [[ -z "$TAILSCALE" && -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]]; then
  TAILSCALE=/Applications/Tailscale.app/Contents/MacOS/Tailscale
fi
if [[ -z "$TAILSCALE" ]]; then
  echo "Tailscale is not installed. Install it, sign in, then run this again." >&2
  exit 1
fi
if [[ ! -f "$SUPPORT/window.token" ]]; then
  echo "Start the window first, with macos/start.sh." >&2
  exit 1
fi

WHO="$("$TAILSCALE" status --json | "$PYTHON" "$ROOT/macos/remote_entry.py" --who)"
read -r HOST LOGIN <<<"$WHO"

# The devices and the code of an entry that runs live in its memory, so it is ended first.
end_remote_entry
umask 077
mkdir -p "$REMOTE" "$SUPPORT/logs"
chmod 700 "$REMOTE"
if [[ "${1:-}" != "--add" || ! -f "$REMOTE/allowed.json" ]]; then
  echo "[]" > "$REMOTE/allowed.json"
fi
chmod 600 "$REMOTE/allowed.json"
CODE="$("$PYTHON" "$ROOT/macos/remote_entry.py" --new-code)"
printf '%s\n' "$CODE" > "$REMOTE/code"

nohup "$PYTHON" "$ROOT/macos/remote_entry.py" \
  --ui-port 47631 --token-file "$SUPPORT/window.token" --host "$HOST" --login "$LOGIN" \
  --code-file "$REMOTE/code" --allowed "$REMOTE/allowed.json" --pid-file "$REMOTE/entry.pid" \
  >"$SUPPORT/logs/remote.log" 2>&1 &
for _ in {1..50}; do
  [[ -f "$REMOTE/entry.pid" ]] && break
  sleep 0.1
done
if [[ ! -f "$REMOTE/entry.pid" ]]; then
  echo "The remote entry did not start. See $SUPPORT/logs/remote.log" >&2
  exit 1
fi
if ! "$TAILSCALE" serve --bg --https=443 "http://127.0.0.1:$REMOTE_PORT"; then
  end_remote_entry || true
  echo "Tailscale Serve could not be switched on, so remote access stays off." >&2
  exit 1
fi
echo "On the other device, signed in to Tailscale as you, open https://$HOST/"
echo "and type this code: $CODE"
echo "It works once, for 10 minutes. For one more device, run macos/remote-on.sh --add."
echo "Without --add, every device allowed before is taken out. Stop this with macos/remote-off.sh."
