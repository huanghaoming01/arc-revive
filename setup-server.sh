#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${1:-$SCRIPT_DIR/config.yaml}"

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "ERROR: $CONFIG_FILE not found. Run: cp config.yaml.example config.yaml" >&2
  exit 1
fi

eval "$(python3 "$SCRIPT_DIR/client/patch.py" --dump-config "$CONFIG_FILE")"

IMAGE="${IMAGE:-firebase-auth:16}"
CONTAINER="${CONTAINER:-firebase-auth}"
EXPORT_DIR="${EXPORT_DIR:-$SCRIPT_DIR/export}"
PROJECT_ID="${PROJECT_ID:-bcny-arc-server}"
EMAIL="${EMAIL:-}"
DISPLAY_NAME="${DISPLAY_NAME:-ArcUser}"
PASSWORD="${PASSWORD:-}"

if [[ -z "$EMAIL" || "$EMAIL" == \<*\> ]]; then
  echo "ERROR: Please set a real email in $CONFIG_FILE (got: $EMAIL)" >&2
  exit 1
fi

echo "[1/4] Building Docker image ($IMAGE)..."
docker build -t "$IMAGE" "$SCRIPT_DIR/server"

echo "[2/4] Starting container ($CONTAINER on 127.0.0.1:9099)..."
mkdir -p "$EXPORT_DIR"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" --restart unless-stopped \
  -p 127.0.0.1:9099:9099 \
  -v "$EXPORT_DIR:/export" \
  "$IMAGE" >/dev/null

for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:9099/" >/dev/null 2>&1; then
    echo "      Emulator ready (${i}s)"
    break
  fi
  if [[ "$i" -eq 30 ]]; then
    echo "ERROR: Emulator did not become ready within 30s" >&2
    docker logs "$CONTAINER" --tail 30 >&2
    exit 1
  fi
  sleep 1
done

echo "[3/4] Creating account ($EMAIL / $DISPLAY_NAME)..."
if [[ -z "$PASSWORD" ]]; then
  PASSWORD="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
fi

SIGNUP_RESP="$(curl -sS -X POST "http://127.0.0.1:9099/identitytoolkit/v3/relyingparty/signupNewUser?key=local" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\",\"returnSecureToken\":true}")"

if echo "$SIGNUP_RESP" | grep -q '"EMAIL_EXISTS"'; then
  echo "      Account $EMAIL already exists in imported export; skipping creation."
else
  ID_TOKEN="$(python3 -c 'import sys, json; d = json.loads(sys.argv[1]); print(d["idToken"])' "$SIGNUP_RESP")"
  curl -sf -X POST "http://127.0.0.1:9099/identitytoolkit/v3/relyingparty/setAccountInfo?key=local" \
    -H 'Content-Type: application/json' \
    -d "{\"idToken\":\"$ID_TOKEN\",\"displayName\":\"$DISPLAY_NAME\",\"returnSecureToken\":true}" >/dev/null

  echo "[4/4] Exporting persistent state to $EXPORT_DIR & restarting..."
  docker exec "$CONTAINER" sh -c \
    "rm -rf /tmp/fb-out && firebase emulators:export --project $PROJECT_ID --force /tmp/fb-out && cp -a /tmp/fb-out/. /export/"
  python3 - "$EXPORT_DIR/auth_export/accounts.json" <<'PYEOF'
import json, os, sys
from pathlib import Path
p = Path(sys.argv[1])
if p.is_file():
    d = json.loads(p.read_text(encoding="utf-8"))
    for u in d.get("users", []):
        u["emailVerified"] = True
    p.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
PYEOF
  docker restart "$CONTAINER" >/dev/null
  echo ""
  echo "SERVER READY:"
  echo "  EMAIL:        $EMAIL"
  echo "  PASSWORD:     $PASSWORD"
  echo "  DISPLAY_NAME: $DISPLAY_NAME"
  echo "  LISTEN:       127.0.0.1:9099"
fi
