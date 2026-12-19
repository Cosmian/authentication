## CI

- Add a manual **Release (Git-flow)** workflow (`release.yml`) built on the shared `Cosmian/reusable_workflows` release workflow, so that a release is prepared on `release/X.Y.Z`, validated by the packaging CI, merged into `main`, tagged and merged back into `develop` with one dispatch that can be rerun after a failure.
- Validate the release metadata (workspace, package, lockfile, chart and changelog versions) with `.github/scripts/release/verify_version.py` and run its tests (`tests/release_test.py`) in CI and in pre-commit.
- Run the packaging workflow on `release/**` branches, and document the new release procedure in `AGENTS.md`.
