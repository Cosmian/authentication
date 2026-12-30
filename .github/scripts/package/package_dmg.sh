#!/usr/bin/env bash
# Build macOS DMG for Cosmian Authentication Server via cargo-packager inside nix-shell.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd)
cd "$REPO_ROOT"
source "$REPO_ROOT/.github/scripts/common.sh"

LINK="static"
VARIANT="default"
while [ $# -gt 0 ]; do
  case "$1" in
  -l | --link)
    LINK="${2:-}"
    shift 2 || true
    ;;
  --variant)
    VARIANT="${2:-}"
    shift 2 || true
    ;;
  *) shift ;;
  esac
done

case "$VARIANT" in
default) BUILD_TAG="$LINK" ;;
saml)
  if [ "$LINK" != "static" ]; then
    echo "Error: --variant saml is only available with --link static" >&2
    exit 1
  fi
  BUILD_TAG="static-saml"
  ;;
*)
  echo "Error: --variant must be 'default' or 'saml'" >&2
  exit 1
  ;;
esac

# Only supported on macOS
if [ "$(uname)" != "Darwin" ]; then
  echo "Error: DMG packaging is only supported on macOS." >&2
  exit 1
fi

ensure_macos_sdk_env
ensure_macos_frameworks_ldflags

VERSION_STR=$(bash "$REPO_ROOT/.github/scripts/release/get_version.sh")

# Build or reuse server binary via Nix
if [ "$VARIANT" = "saml" ]; then
  ATTR="auth-verifier-static-saml"
elif [ "$LINK" = "dynamic" ]; then
  ATTR="auth-verifier-dynamic-openssl"
else
  ATTR="auth-verifier-static-openssl"
fi
OUT_LINK="$REPO_ROOT/result-server-${BUILD_TAG}"
nix-build -I "nixpkgs=${PIN_URL}" -A "$ATTR" -o "$OUT_LINK"
REAL_OUT=$(readlink -f "$OUT_LINK" || echo "$OUT_LINK")
BIN_OUT="$REAL_OUT/bin/auth_verifier"

# Stage binary
HOST_TRIPLE=$(rustc -vV 2>/dev/null | awk '/host:/ {print $2}' || echo "")
mkdir -p "server/target/release" "target/release"
[ -n "$HOST_TRIPLE" ] && mkdir -p "server/target/$HOST_TRIPLE/release" && cp -f "$BIN_OUT" "server/target/$HOST_TRIPLE/release/auth_verifier"
cp -f "$BIN_OUT" "server/target/release/auth_verifier"
cp -f "$BIN_OUT" "target/release/auth_verifier"

export HOME="${TMPDIR:-/tmp}"
export CARGO_HOME="$HOME/cargo-home"
mkdir -p "$CARGO_HOME"
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

echo "Building DMG for auth_verifier v${VERSION_STR} (${BUILD_TAG})…"

# Use cargo-packager if available
if command -v cargo-packager >/dev/null 2>&1; then
  PACKAGER="cargo-packager"
else
  echo "cargo-packager not found; install it first or add it to nix shell" >&2
  exit 1
fi

# hdiutil intermittently fails with "Resource busy" on GitHub macOS runners: retry.
for attempt in 1 2 3; do
  if $PACKAGER \
    --manifest-path server/Cargo.toml \
    --release \
    --formats dmg; then
    break
  fi
  [ "$attempt" -lt 3 ] || exit 1
  echo "DMG packaging failed (attempt $attempt/3); retrying in 15s…" >&2
  # Drop partial images (create-dmg's rw.*.dmg) so the collection step below cannot pick them up.
  rm -f target/release/*.dmg
  sleep 15
done

OUT_DIR="$REPO_ROOT/result-dmg-${BUILD_TAG}"
mkdir -p "$OUT_DIR"
# Skip result-* dirs so a DMG collected by another build tag is not picked up again.
find "$REPO_ROOT" -maxdepth 4 -name '*.dmg' -not -path "$REPO_ROOT/result-*" -newer "$REPO_ROOT/Cargo.toml" 2>/dev/null | while IFS= read -r dmg; do
  name=$(basename "$dmg")
  if [ "$VARIANT" = "saml" ]; then name="${name%.dmg}-saml.dmg"; fi
  cp -f "$dmg" "$OUT_DIR/$name"
  sum=$(shasum -a 256 "$dmg" | awk '{print $1}')
  echo "$sum  $name" >"$OUT_DIR/$name.sha256"
  echo "Built DMG: $OUT_DIR/$name (sha256: $sum)"
done

# GPG sign
if [ -n "${GPG_SIGNING_KEY:-}" ] && command -v gpg >/dev/null 2>&1; then
  # (Re-)import the signing key in the current $HOME (export HOME="${TMPDIR}" above
  # means the default keyring is a fresh empty directory).
  if ! echo "$GPG_SIGNING_KEY" | gpg --batch --import 2>/dev/null; then
    echo "$GPG_SIGNING_KEY" | base64 --decode | gpg --batch --import
  fi
  find "$OUT_DIR" -name '*.dmg' | while IFS= read -r dmg; do
    if [ -n "${GPG_SIGNING_KEY_PASSPHRASE:-}" ]; then
      echo "$GPG_SIGNING_KEY_PASSPHRASE" | gpg --batch --yes \
        --passphrase-fd 0 --pinentry-mode loopback \
        --detach-sign --armor "$dmg"
    else
      gpg --batch --yes --detach-sign --armor "$dmg"
    fi
  done
fi
