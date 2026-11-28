#!/usr/bin/env bash
# Starts the SPIFFE server and the portal for the localhost demo, then opens the portal.
# Usage: ./scripts/portal.sh "Your Name"   (typed-name mode; the name is recorded on approvals)
#        ./scripts/portal.sh               (Google sign-in mode: set GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET first)
# Stop both with Ctrl+C.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/_python.sh

# With Google sign-in configured the approver comes from your login; otherwise pass a name.
APPROVER="${1:-}"
CONFIG="${CONFIG:-examples/demo.config.json}"
export SPIFFE_ADMIN_TOKEN="${SPIFFE_ADMIN_TOKEN:-$("$PY" -c 'import secrets; print(secrets.token_urlsafe(32))')}"

"$PY" -m spiffe_identity.server --config "$CONFIG" &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null' EXIT
# Wait for the server to write the trust bundle named in this config (demo or laptop).
BUNDLE=$("$PY" -c 'import sys; from spiffe_identity import config as c; cfg=c.load(sys.argv[1]); print(c.resolve_path(cfg, cfg["client"]["bundle_file"]))' "$CONFIG")
for _ in $(seq 1 20); do [ -f "$BUNDLE" ] && break; sleep 0.25; done
sleep 0.5
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "error: the SPIFFE server did not start; see the message above." >&2
  exit 1
fi

URL="http://localhost:8765/"
(
  sleep 1.5
  if command -v open >/dev/null; then open "$URL"          # macOS
  elif command -v xdg-open >/dev/null; then xdg-open "$URL"  # Linux desktop
  fi
) >/dev/null 2>&1 &
if [ -n "$APPROVER" ]; then
  "$PY" -m spiffe_identity.cli portal --config "$CONFIG" --approver "$APPROVER"
else
  "$PY" -m spiffe_identity.cli portal --config "$CONFIG"
fi
