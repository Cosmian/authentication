#!/usr/bin/env bash
set -euo pipefail

if [[ "${OLD_VERSION}" != "${NEW_VERSION}" ]]; then
  bash .github/scripts/release/release.sh "${OLD_VERSION}" "${NEW_VERSION}"
fi
