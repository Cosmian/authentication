#!/usr/bin/env bash
set -euo pipefail

python3 .github/scripts/release/verify_version.py
cargo test --workspace --lib --locked
