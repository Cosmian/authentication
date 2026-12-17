"""Tests for Authentication release metadata validation."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

VERIFY = Path(__file__).resolve().parents[1] / '.github/scripts/release/verify_version.py'


class ReleaseVersionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        files = {
            'Cargo.toml': '[workspace.package]\nversion = "1.2.3"\n',
            'server/Cargo.toml': '[dependencies.auth_client]\nversion = "1.2.3"\n',
            'Cargo.lock': (
                '[[package]]\nname = "auth_client"\nversion = "1.2.3"\n'
                '[[package]]\nname = "auth_verifier"\nversion = "1.2.3"\n'
            ),
            'admin-ui/package.json': '{"version":"1.2.3"}',
            'e2e/package.json': '{"version":"1.2.3"}',
            'charts/cosmian-auth-verifier/Chart.yaml': (
                'version: 1.2.3\nappVersion: 1.2.3\n'
                '      image: ghcr.io/cosmian/auth-verifier:1.2.3\n'
                '      image: ghcr.io/cosmian/auth-verifier-saml:1.2.3\n'
            ),
            'CHANGELOG.md': '# Changelog\n\n## [1.2.3] - 2026-01-01\n',
        }
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        (self.root / 'CHANGELOG').mkdir()

    def verify(self):
        return subprocess.run(
            [sys.executable, str(VERIFY)],
            cwd=self.root,
            env=os.environ | {'NEW_VERSION': '1.2.3'},
            capture_output=True,
            text=True,
        )

    def test_accepts_consistent_release(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_stale_version_in_each_release_file(self):
        for name in (
            'Cargo.toml',
            'server/Cargo.toml',
            'Cargo.lock',
            'admin-ui/package.json',
            'e2e/package.json',
            'charts/cosmian-auth-verifier/Chart.yaml',
            'CHANGELOG.md',
        ):
            with self.subTest(file=name):
                path = self.root / name
                original = path.read_text()
                path.write_text(original.replace('1.2.3', '1.2.2'))
                self.assertNotEqual(self.verify().returncode, 0)
                path.write_text(original)

    def test_rejects_a_single_stale_entry_in_a_multi_entry_file(self):
        stale = (
            ('Cargo.lock', 'name = "auth_client"\nversion = "1.2.3"'),
            ('Cargo.lock', 'name = "auth_verifier"\nversion = "1.2.3"'),
            ('charts/cosmian-auth-verifier/Chart.yaml', 'version: 1.2.3\nappVersion'),
            ('charts/cosmian-auth-verifier/Chart.yaml', 'appVersion: 1.2.3'),
            ('charts/cosmian-auth-verifier/Chart.yaml', 'auth-verifier:1.2.3'),
            ('charts/cosmian-auth-verifier/Chart.yaml', 'auth-verifier-saml:1.2.3'),
        )
        for name, fragment in stale:
            with self.subTest(file=name, fragment=fragment):
                path = self.root / name
                original = path.read_text()
                self.assertIn(fragment, original)
                path.write_text(original.replace(fragment, fragment.replace('1.2.3', '1.2.2')))
                self.assertNotEqual(self.verify().returncode, 0)
                path.write_text(original)

    def test_rejects_unconsolidated_changelog(self):
        (self.root / 'CHANGELOG/feature.md').write_text('pending')
        self.assertNotEqual(self.verify().returncode, 0)


if __name__ == '__main__':
    unittest.main()
