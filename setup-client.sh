#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="$SCRIPT_DIR/config.yaml"
KEEP_AUTH=0
NO_WAIT=0
SET_NICKNAME_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG_FILE="$2"
      shift 2
      ;;
    --keep-auth)
      KEEP_AUTH=1
      shift
      ;;
    --no-wait)
      NO_WAIT=1
      shift
      ;;
    --set-nickname)
      SET_NICKNAME_ONLY=1
      shift
      ;;
    -h|--help)
      echo "Usage: ./setup-client.sh [--config <path>] [--keep-auth] [--no-wait] [--set-nickname]"
      echo "  (default)        Backup -> patch -> re-sign -> verify -> reset auth -> launch Arc & sync display_name"
      echo "  --keep-auth      Keep existing StorableAuthState.json and keychain session"
      echo "  --no-wait        Do not wait for sign-in to auto-sync display_name"
      echo "  --set-nickname   Only update StorableAuthState.json user.name to display_name"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "ERROR: $CONFIG_FILE not found. Run: cp config.yaml.example config.yaml" >&2
  exit 1
fi

eval "$(python3 "$SCRIPT_DIR/client/patch.py" --dump-config "$CONFIG_FILE")"

ARC_APP="${ARC_APP:-/Applications/Arc.app}"
ARC_BACKUP="${ARC_BACKUP:-$HOME/Desktop/Arc.app.backup}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
EMAIL="${EMAIL:-}"
DISPLAY_NAME="${DISPLAY_NAME:-}"
AUTH_STATE="$HOME/Library/Application Support/Arc/StorableAuthState.json"

quit_arc() {
  if pgrep -f "$ARC_APP/Contents/MacOS/Arc" >/dev/null 2>&1; then
    osascript -e 'tell application "Arc" to quit' 2>/dev/null || true
    for _ in $(seq 1 20); do
      if ! pgrep -f "$ARC_APP/Contents/MacOS/Arc" >/dev/null 2>&1; then
        return 0
      fi
      sleep 0.5
    done
    echo "ERROR: Arc is still running. Please quit Arc manually and retry." >&2
    exit 1
  fi
}

write_nickname() {
  python3 - "$AUTH_STATE" "$1" <<'PYEOF'
import json, os, sys
from pathlib import Path

p = Path(sys.argv[1])
name = sys.argv[2]
d = json.loads(p.read_text(encoding="utf-8"))
if "session" not in d or "user" not in d["session"]:
    raise SystemExit("ERROR: No active session in StorableAuthState.json.")
d["session"]["user"]["name"] = name
p.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
os.chmod(p, 0o600)
print(f"Synced Arc nickname -> {name}")
PYEOF
}

if [[ "$SET_NICKNAME_ONLY" == "1" ]]; then
  if [[ -z "$DISPLAY_NAME" ]]; then
    echo "ERROR: display_name is empty in $CONFIG_FILE" >&2
    exit 1
  fi
  quit_arc
  write_nickname "$DISPLAY_NAME"
  open -a "$ARC_APP"
  exit 0
fi

quit_arc

echo "[1/5] Checking backup ($ARC_BACKUP)..."
if [[ -e "$ARC_BACKUP" ]]; then
  echo "      Using existing clean backup: $ARC_BACKUP"
else
  cp -a "$ARC_APP" "$ARC_BACKUP"
  echo "      Created backup: $ARC_BACKUP"
fi

echo "[2/5] Patching $ARC_APP..."
python3 "$SCRIPT_DIR/client/patch.py" --config "$CONFIG_FILE" --from-backup "$ARC_BACKUP"

echo "[3/5] Re-signing $ARC_APP..."
"$SCRIPT_DIR/client/sign.sh" "$ARC_APP" "$SIGN_IDENTITY"

echo "[4/5] Verifying patch & signature..."
python3 "$SCRIPT_DIR/client/patch.py" --config "$CONFIG_FILE" --verify --verify-codesign

if [[ "$KEEP_AUTH" == "0" ]]; then
  echo "[5/5] Resetting old auth state (preserving User Data & Sidebar)..."
  mkdir -p "$(dirname "$AUTH_STATE")"
  printf '{ "version" : 1 }\n' > "$AUTH_STATE"
  chmod 600 "$AUTH_STATE"
  GOOGLE_APP_ID="$(plutil -extract GOOGLE_APP_ID raw "$ARC_APP/Contents/Resources/GoogleService-Info.plist")"
  security delete-generic-password -s "firebase_auth_$GOOGLE_APP_ID" 2>/dev/null || true
else
  echo "[5/5] Keeping existing auth state (--keep-auth)."
fi

open -a "$ARC_APP"

if [[ "$NO_WAIT" == "0" && "$KEEP_AUTH" == "0" && -n "$DISPLAY_NAME" && "$DISPLAY_NAME" != "$EMAIL" ]]; then
  echo ""
  echo "Arc is now open. Sign in with your credentials from config.yaml."
  echo "Waiting for sign-in to auto-sync display_name to \"$DISPLAY_NAME\" (press Ctrl+C to skip)..."
  trap 'echo ""; echo "Skipped display_name sync; Arc is ready to use."; exit 0' INT
  while true; do
    if python3 - "$AUTH_STATE" <<'PYEOF' 2>/dev/null
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    sys.exit(1)
d = json.loads(p.read_text(encoding="utf-8"))
sys.exit(0 if d.get("session", {}).get("user", {}).get("id") else 1)
PYEOF
    then
      sleep 2
      quit_arc
      write_nickname "$DISPLAY_NAME"
      open -a "$ARC_APP"
      echo "All done! Arc has been relaunched."
      break
    fi
    sleep 1
  done
else
  echo ""
  echo "CLIENT READY: Arc has been launched."
fi
