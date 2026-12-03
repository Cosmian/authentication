#!/usr/bin/env bash
# Fails when an extracted package (or any directory tree) contains material that must never be
# shipped: a database, the public test keys/certificates of the source tree, the development
# configuration, or any private key.
#
# Usage: check_package_contents.sh <extracted-root>
set -euo pipefail

ROOT="${1:-}"
if [ -z "$ROOT" ] || [ ! -d "$ROOT" ]; then
  echo "Usage: $0 <extracted-root>" >&2
  exit 1
fi

FOUND=""

# Names: databases, PKCS#12 bundles, test fixtures, development configuration.
NAMES=$(find "$ROOT" -type f \( -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' \
  -o -name '*.p12' -o -name '*.pfx' -o -name 'auth_verifier.dev.toml' \
  -o -name 'auth.*.pem' -o -path '*/tests/certificates/*' \) 2>/dev/null || true)
[ -z "$NAMES" ] || FOUND="$NAMES"

# Content: any private key (the sample configuration only references key paths).
KEYS=$(grep -rIl -E -e '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----' "$ROOT" 2>/dev/null || true)
[ -z "$KEYS" ] || FOUND="${FOUND:+$FOUND$'\n'}$KEYS"

if [ -n "$FOUND" ]; then
  echo "ERROR: the package ships files that must never be deployed:" >&2
  echo "$FOUND" >&2
  exit 1
fi
echo "Package content check PASSED (no database, private key, test fixture or dev configuration)"
