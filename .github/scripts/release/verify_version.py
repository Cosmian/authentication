#!/usr/bin/env python3
"""Verify the Authentication release metadata before creating a release branch."""

import json
import os
import re
import sys
import tomllib
from pathlib import Path


def main():
    version = os.environ['NEW_VERSION']
    with Path('Cargo.toml').open('rb') as manifest:
        workspace = tomllib.load(manifest)
    with Path('server/Cargo.toml').open('rb') as manifest:
        server = tomllib.load(manifest)
    if workspace['workspace']['package']['version'] != version:
        sys.exit('Workspace version does not match the release version.')
    if server['dependencies']['auth_client']['version'] != version:
        sys.exit('auth_client dependency version does not match the release version.')
    with Path('Cargo.lock').open('rb') as lockfile:
        packages = tomllib.load(lockfile)['package']
    for name in ('auth_client', 'auth_verifier'):
        if not any(p['name'] == name and p['version'] == version for p in packages):
            sys.exit(f"{name} in Cargo.lock does not match the release version.")
    for path in ('admin-ui/package.json', 'e2e/package.json'):
        if json.loads(Path(path).read_text())['version'] != version:
            sys.exit(f"{path} version does not match the release version.")
    chart = Path('charts/cosmian-auth-verifier/Chart.yaml').read_text().splitlines()
    required = (
        f"version: {version}",
        f"appVersion: {version}",
        f"      image: ghcr.io/cosmian/auth-verifier:{version}",
        f"      image: ghcr.io/cosmian/auth-verifier-saml:{version}",
    )
    if any(line not in chart for line in required):
        sys.exit('Helm chart versions do not match the release version.')
    heading = re.search(r'(?m)^## \[([^\]]+)\]', Path('CHANGELOG.md').read_text())
    if not heading or heading.group(1) != version:
        sys.exit('Prepare the release changelog before running the workflow.')
    if list(Path('CHANGELOG').glob('*.md')):
        sys.exit('Consolidate changelog fragments before running the workflow.')


if __name__ == '__main__':
    main()
