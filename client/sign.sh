#!/usr/bin/env bash
set -euo pipefail

CLIENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$CLIENT_DIR/.." && pwd)"
if [[ -f "$REPO_ROOT/config.yaml" ]]; then
  eval "$(python3 "$CLIENT_DIR/patch.py" --dump-config "$REPO_ROOT/config.yaml")"
fi

APP="${1:-${ARC_APP:-/Applications/Arc.app}}"
IDENTITY="${2:-${SIGN_IDENTITY:--}}"
ARCH="${3:-arm64}"

if [[ ! -d "$APP" ]]; then
  echo "ERROR: App bundle not found: $APP" >&2
  exit 1
fi

BIN="$APP/Contents/MacOS/Arc"
if [[ ! -f "$BIN" ]]; then
  echo "ERROR: Mach-O executable not found: $BIN" >&2
  exit 1
fi

echo "[1/4] Clearing extended attributes (xattr -cr)..."
xattr -cr "$APP"

echo "[2/4] Re-signing without entitlements (identity: $IDENTITY)..."
codesign -f -s "$IDENTITY" --deep "$APP"

echo "[3/4] Verifying code signature & entitlements..."
codesign -vv "$APP"

ENTITLEMENTS="$(codesign -d --entitlements - "$APP" 2>&1 || true)"
if echo "$ENTITLEMENTS" | grep -qE "keychain-access-groups|com\.apple\.developer\.icloud|application-identifier"; then
  echo "ERROR: Restricted entitlements detected on re-signed app! This will trigger AMFI -420 / POSIX 163." >&2
  echo "$ENTITLEMENTS" >&2
  exit 1
fi

echo "[4/4] Verifying Mach-O chained fixups (dyld_info -arch $ARCH -fixups)..."
dyld_info -arch "$ARCH" -fixups "$BIN" >/dev/null

echo "SIGN OK: $APP is validly signed ($IDENTITY), free of restricted entitlements, and fixups-clean."
