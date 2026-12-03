#!/usr/bin/env bash
# Smoke-test for the macOS DMG package
set -euo pipefail

DMG_FILE="${1:-}"
if [ -z "$DMG_FILE" ] || [ ! -f "$DMG_FILE" ]; then
  echo "Usage: $0 <path/to/auth_verifier.dmg>" >&2
  exit 1
fi

echo "==========================================="
echo "Smoke-testing DMG: $DMG_FILE"
echo "==========================================="

MOUNT_POINT=$(mktemp -d)
trap 'hdiutil detach "$MOUNT_POINT" 2>/dev/null || true; rm -rf "$MOUNT_POINT"' EXIT

hdiutil attach "$DMG_FILE" -mountpoint "$MOUNT_POINT" -nobrowse -quiet

BIN=$(find "$MOUNT_POINT" -type f -name 'auth_verifier' | head -1)
if [ -z "$BIN" ]; then
  echo "ERROR: auth_verifier binary not found in DMG $DMG_FILE" >&2
  exit 1
fi
echo "Binary: $BIN"

file "$BIN"
otool -L "$BIN" || true

# No database, private key, public test fixture or dev configuration may be shipped
bash "$(dirname "${BASH_SOURCE[0]}")/check_package_contents.sh" "$MOUNT_POINT"

echo "==========================================="
echo "Smoke test PASSED for $DMG_FILE"
echo "==========================================="
