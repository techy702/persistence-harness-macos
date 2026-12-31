# Shared paths for the macOS scripts. Sourced, not run.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUPPORT="${HOME}/Library/Application Support/Persistence Harness"
LIFE="${PERSISTENCE_LIFE:-$SUPPORT/life}"
VENV="$ROOT/.venv"
PYTHON="$VENV/bin/python"
LABEL="local.persistence-harness"
# Kept outside ~/Library/LaunchAgents so launchd never loads it at login; start.sh loads it.
PLIST="${SUPPORT}/${LABEL}.plist"
REMOTE="$SUPPORT/remote"
REMOTE_PORT=47630

# End every remote entry of this account: the one on record and the one that listens. Fails when
# something still listens there afterwards, so that no script says "off" while a door is open.
end_remote_entry() {
  local pid pids sign
  for sign in TERM TERM KILL KILL; do
    pids="$(cat "$REMOTE/entry.pid" 2>/dev/null || true) $(lsof -nP -t -iTCP:$REMOTE_PORT -sTCP:LISTEN 2>/dev/null || true)"
    for pid in $pids; do
      # The record may name an id that another program has by now.
      if [[ "$pid" =~ ^[0-9]+$ ]] && ps -ww -o command= -p "$pid" 2>/dev/null | grep -q "remote_entry\.py"; then
        kill -s "$sign" "$pid" 2>/dev/null || true
      fi
    done
    sleep 0.3
    if ! lsof -nP -t -iTCP:$REMOTE_PORT -sTCP:LISTEN >/dev/null 2>&1; then
      rm -f "$REMOTE/entry.pid"
      return 0
    fi
  done
  echo "Something still listens on 127.0.0.1:$REMOTE_PORT:" >&2
  lsof -nP -iTCP:$REMOTE_PORT -sTCP:LISTEN >&2 || true
  return 1
}
