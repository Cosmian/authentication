# Cosmian Authentication Server — AI Agent Instructions

> **Purpose of this file**: Single source of truth for any AI agent
> (Copilot, Cursor, Cline, Claude Code, etc.) working on the Cosmian Authentication
> Server codebase. It explains project structure, build commands, CI workflows,
> coding conventions, and troubleshooting steps.

Cosmian Authentication Server is a high-performance authentication and session
management server written in **Rust**. It supports multiple database backends
(SQLite, PostgreSQL, MySQL), TOTP two-factor authentication, JWT-based sessions,
and a Redis session store.

---

## 1. Build & test cheatsheet

```bash
# ── Build ────────────────────────────────────────────────────────────────
cargo build                          # default features (OpenSSL, database)
cargo build --features rustls        # use rustls instead of OpenSSL

# ── Test ─────────────────────────────────────────────────────────────────
cargo test --workspace --lib         # run all library tests
cargo test -p auth_verifier            # single crate

# ── Lint ─────────────────────────────────────────────────────────────────
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# ── Run locally ──────────────────────────────────────────────────────────
cargo run --bin auth_verifier -- auth_verifier.toml

# ── Smoke-test (expect 200 or 404, not 500) ─────────────────────────────
curl -s http://localhost:8443/health
```

### Task runner (`mise`)

Nix-driven test/package/docker scripts are also reachable through
[mise](https://mise.jdx.dev) task shortcuts (`mise.toml`, `.mise/tasks/`).
These delegate to the same `.github/scripts/*` used directly above and by
CI — they add discoverability, not new behavior. Run `mise tasks` for the
full list.

```bash
mise run test:sqlite                        # == bash .github/scripts/nix.sh test sqlite
mise run test:psql
mise run package -- --link static deb       # == bash .github/scripts/nix.sh --link static package deb
mise run package -- --variant saml deb      # SAML build: result-deb-static-saml/*-saml.deb
mise run docker:load
mise run docker:test
mise run docker:test -- --variant saml      # SAML image (tag <version>-saml), checks the saml feature
mise run test:saml-e2e                      # SAML image vs a real Keycloak: curl checks + Playwright (e2e/)
mise run ui:lint                            # admin-ui: eslint + prettier + tsc
mise run ui:test                            # admin-ui: unit tests
mise run ui:build
mise run ui:e2e
mise run release:bump -- 0.5.0 0.6.0          # == bash .github/scripts/release/release.sh 0.5.0 0.6.0
```

`mise` only pins the admin-ui Node/pnpm toolchain (`[tools]` in `mise.toml`).
Rust stays pinned in `rust-toolchain.toml`, and Nix remains the actual build
engine — `mise` does not replace either.

### Pre-commit hooks

Always install and never bypass pre-commit hooks:

```sh
pip install pre-commit conventional-pre-commit
pre-commit install
pre-commit install --install-hooks -t commit-msg
```

Never use `git commit --no-verify` or `SKIP=...` to bypass hooks. Fix the
underlying issues instead.

---

## 2. Workspace layout

```text
client/             auth_client  — authentication client library
server/             auth_verifier  — server binary + lib
  src/
    main.rs         — binary entry point
    lib.rs          — library root
    database/       — database trait and backends (SQLite, PostgreSQL, MySQL)
    middleware/     — auth/JWT/session middleware
    response/       — HTTP response types
    server/         — server startup and config
    session/        — session management
    tests/          — integration tests
    tls/            — TLS helpers

e2e/                Playwright SAML end-to-end tests (run by `mise run test:saml-e2e`)

nix/                Nix build expressions and expected vendor hashes
  auth-verifier.nix   — Nix derivation for auth_verifier binary
  docker.nix        — Docker image derivation
  expected-hashes/  — expected sha256 hashes for reproducible builds
  signing-keys/     — GPG public keys for package verification

.github/
  scripts/          — CI and packaging scripts
    common.sh       — shared bash helpers
    nix.sh          — unified entrypoint for CI commands
    release/        — version extraction and release version bump (release.sh)
    package/        — DEB / RPM / DMG packaging scripts
    test/           — test scripts (sqlite, psql, docker)
  workflows/        — GitHub Actions workflows
  reusable_scripts/ — git submodule: shared scripts with Cosmian/reusable_scripts

default.nix         — top-level Nix derivation (pins nixpkgs, builds auth-verifier)
shell.nix           — Nix development shell
Cargo.toml          — workspace manifest
mise.toml           — mise task runner config ([tools], [task_config])
.mise/
  lib/common.sh     — shared bash helpers for mise tasks
  tasks/            — task entrypoints (test/, package, docker/, release/, hashes/, ui/)
```

---

## 3. Crate features

| Feature            | Default | Effect                                                      |
| ------------------ | ------- | ----------------------------------------------------------- |
| `openssl`          | **on**  | Use OpenSSL (vendored) for TLS; required for most deploys   |
| `rustls`           | off     | Use rustls instead of OpenSSL                               |
| `saml`             | off     | SAML 2.0 SP; needs bundled xmlsec (`nix/xmlsec-static.nix`) — Nix build `auth-verifier-static-saml` |
| `database`         | **on**  | Compile all database backends (SQLite, PostgreSQL, MySQL)   |
| `no_jwt_validation`| off     | Skip JWT expiry/issuer checks — **dev/test only**           |

---

## 4. Key file map

| Intent                          | File(s)                                      |
| ------------------------------- | -------------------------------------------- |
| Server startup                  | `server/src/main.rs`, `server/src/lib.rs`    |
| Server config struct            | `server/src/server/`                         |
| HTTP routes & handlers          | `server/src/server/`                         |
| Auth middleware (JWT, session)  | `server/src/middleware/`                     |
| Database trait & backends       | `server/src/database/`                       |
| Session management              | `server/src/session/`                        |
| TOTP support                    | `server/src/totp.rs`                         |
| **OpenAPI schema**              | **`server/documentation/openapi.yaml`**      |
| Nix derivation                  | `nix/auth-verifier.nix`                        |
| Nix top-level                   | `default.nix`                                |
| CI/packaging entrypoint         | `.github/scripts/nix.sh`                     |
| Packaging scripts (DEB/RPM/DMG) | `.github/scripts/package/`                  |
| Test scripts                    | `.github/scripts/test/`                      |

---

## 4a. API contract — keeping server, client and OpenAPI schema in sync

`server/documentation/openapi.yaml` is the **authoritative API contract**. Every
change that touches a route, request body, response body, or authentication
requirement **must** be reflected in all three layers at the same time:

```text
server/src/server/endpoints/   ←→   client/src/   ←→   server/documentation/openapi.yaml
```

### What must stay in sync

| Layer | What to check |
| ----- | ------------- |
| **Server routes** (`server/src/server/endpoints/*.rs`) | HTTP method, URL path, path parameters, query parameters, request body type, response status codes |
| **Server app** (`server/src/server/auth_verifier.rs`) | Scope prefix + middleware stack (which routes require `cookieAuth`) |
| **Client DTOs** (`client/src/dto/`, `client/src/models/`) | Struct field names and types that are serialized/deserialized over the wire |
| **Client methods** (`client/src/client/auth_client.rs`) | URL format strings, HTTP methods, request/response types |
| **OpenAPI schema** (`server/documentation/openapi.yaml`) | Paths, parameter names, schema component field names, security requirements, examples |
| **Admin UI** (`admin-ui/src/services/`, `admin-ui/src/types/api.ts`, `admin-ui/src/pages/`, `admin-ui/src/contexts/RealmContext.tsx`) | API calls, types and permission checks that depend on the changed route, field or rule (see rule 5) |

### Rules for agents

1. **Route change** (add, rename, remove a path or HTTP method):
   - Update the actix-web `#[get/post/put/delete("...")]` macro in the endpoint file.
   - Update `auth_verifier.rs` scope registration if the path prefix changes.
   - Update the matching URL format string in `auth_client.rs`.
   - Add/rename/delete the corresponding path entry in `openapi.yaml`.

2. **Request or response body change** (add, rename, or remove a field):
   - Update the Rust struct in `client/src/dto/` or `client/src/models/`.
   - Update the matching `components/schemas/` entry in `openapi.yaml`.
   - Update any inline examples in `openapi.yaml` that use the changed field.

3. **Authentication change** (a route gains or loses an auth requirement):
   - Update the middleware wrap chain in `auth_verifier.rs`.
   - Update the `security:` list on the corresponding path in `openapi.yaml`.

4. **New endpoint**:
   - Add the handler in the appropriate `*_endpoints.rs` file.
   - Register it in `auth_verifier.rs`.
   - Add the client method in `auth_client.rs`.
   - Add the full path entry (summary, operationId, parameters, requestBody,
     responses, security, example) in `openapi.yaml`.

5. **Authorization change** (who may call an endpoint, or what a list endpoint
   returns: `is_super_admin()`, `can_manage_realm`, `can_manage_admin_realms`,
   `realm_manageable_given_claims`, list filters):
   - List the admin UI pages, permission checks (`isSuperAdmin`, `isSuperAdminMode`,
     `canManageRealm`) and API calls that depend on the changed rule.
   - Say in the PR description and the branch changelog either `Admin UI impact:`
     followed by what breaks in the UI, or `No admin UI impact`. Never leave it unstated.
   - Updating the UI in the same change is welcome but not required. When it is not
     done, offer to open a follow-up issue instead of changing the UI unasked.

### Schema field naming conventions

- Path parameter names in route macros (`/{realm_id}/`) must match the
  `name:` of the corresponding `$ref: '#/components/parameters/...'` entry.
- Rust struct field names are serialized as-is (no `#[serde(rename)]` unless
  explicitly needed). OpenAPI `properties` keys must match exactly.
- `password` in `UserPass` is always a `Vec<u8>` / integer array on the wire —
  returned as `[]` on reads; never echoed back.

### Verification checklist (run after any API change)

```bash
# 1. Build compiles cleanly
cargo build --workspace

# 2. All tests pass
cargo test --workspace --lib

# 3. No clippy warnings
cargo clippy --workspace --all-targets -- -D warnings

# 4. Manually cross-check openapi.yaml against the endpoint files:
grep -r '#\[get\|#\[post\|#\[put\|#\[delete' server/src/server/endpoints/
#    Every route macro must have a matching path in openapi.yaml.
```

---

## 5. Nix derivation

`nix/auth-verifier.nix` builds the `auth_verifier` binary targeting glibc 2.34
(Rocky Linux 9 compatibility) on Linux. It uses:

- **Pinned nixpkgs** `8b27c1239e5c421a2bbc2c65d52e4a6fbf2ff296` (matches KMS repo)
- **nixpkgs 22.05** (glibc 2.34) as the Linux stdenv
- **Rust 1.86.0** via rust-overlay
- **Vendored OpenSSL** (compiled during cargo build, no external OpenSSL needed)
- `cmake` and `perl` as native build inputs (required by `aws-lc-sys` and openssl crate)

No FIPS / non-FIPS variants. The only build variant besides the default one is
**SAML**: the same server compiled with the `saml` Cargo feature and a statically
bundled xmlsec + libxml2 (`nix/xmlsec-static.nix`). It is static-only
(`--variant saml` with `--link dynamic` is rejected) and is tagged `static-saml`
in result directories, CI artifacts, hash files and publish folders.
Packages keep the package name; only the file name gets a `-saml` suffix.

```bash
# Build static binary
nix-build -A auth-verifier-static

# Build dynamic binary
nix-build -A auth-verifier-dynamic

# Build the SAML binary (static only)
nix-build -A auth-verifier-static-saml

# Build Docker image (Linux only); the SAML image is tagged <version>-saml locally and
# published as the separate GHCR package ghcr.io/cosmian/auth-verifier-saml:<version>
nix-build -A docker-image
nix-build -A docker-image-saml
```

---

## 6. Packaging

```bash
# Full packaging via nix.sh:
bash .github/scripts/nix.sh --link static package       # DEB + RPM on Linux, DMG on macOS
bash .github/scripts/nix.sh --link static package deb   # DEB only
bash .github/scripts/nix.sh --link static package rpm   # RPM only
bash .github/scripts/nix.sh --link static package dmg   # DMG only (macOS)
bash .github/scripts/nix.sh --variant saml package deb  # SAML build (static only)

# Docker (Linux only):
bash .github/scripts/nix.sh docker --load
bash .github/scripts/nix.sh --variant saml docker --load --test
```

### Expected hashes (`nix/expected-hashes/`)

| File                                        | Purpose                                    |
| ------------------------------------------- | ------------------------------------------ |
| `server.vendor.static.sha256`               | Cargo vendor hash for static builds        |
| `server.vendor.dynamic.sha256`              | Cargo vendor hash for dynamic builds       |
| `auth-verifier.<static\|dynamic\|static-saml>.<arch>.<os>.sha256` | Expected binary hash for determinism check |
| `admin-ui.pnpm.<linux-x86_64\|linux-aarch64\|darwin>.sha256` | pnpm deps hash for the Nix admin-ui build |

When `Cargo.lock` changes, the vendor hashes become stale. Regenerate:

```bash
# Put fake hash, run build, read "got:" error, paste correct hash
echo "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" > nix/expected-hashes/server.vendor.static.sha256
nix-build -A auth-verifier-static 2>&1 | grep "got:"
```

When `admin-ui/pnpm-lock.yaml` changes (including Dependabot PRs), the three
`admin-ui.pnpm.*` hashes become stale. They are usually equal, but do not assume it: take each
value from a build on that platform (`nix-build` locally on macOS for `darwin`, the `got:` line
of the failed `Packaging` job for `linux-x86_64` and `linux-aarch64`). Write it without a
trailing newline:

```bash
printf 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' > nix/expected-hashes/admin-ui.pnpm.darwin.sha256
nix-build -A admin-ui --no-out-link 2>&1 | grep "got:"
printf '<got hash>' > nix/expected-hashes/admin-ui.pnpm.darwin.sha256   # same for linux-x86_64 / linux-aarch64
```

---

## 7. CI overview

All CI runs go through `.github/scripts/nix.sh`:

```bash
bash .github/scripts/nix.sh [--link static|dynamic] [--variant default|saml] COMMAND [args]
```

| Command              | Description                                     |
| -------------------- | ----------------------------------------------- |
| `test`               | Run all tests in nix-shell                      |
| `test sqlite`        | SQLite backend tests only                       |
| `test psql`          | PostgreSQL backend tests (requires server)      |
| `package`            | Build all packages for this platform            |
| `package deb`        | Build Debian package                            |
| `package rpm`        | Build RPM package                               |
| `package dmg`        | Build macOS DMG (macOS only)                    |
| `docker [opts]`      | Build Docker image tarball (Linux only)         |
| `update-hashes`      | Regenerate expected binary hashes               |

### Workflow files

| Workflow                  | Purpose                                              |
| ------------------------- | ---------------------------------------------------- |
| `main.yml`                | Push/PR trigger; calls `main_base.yml`               |
| `main_base.yml`           | clippy, cargo-deny, cargo-test, packaging            |
| `packaging.yml`           | Multi-platform packaging (Linux/ARM/macOS) + Docker  |
| `packaging-tests.yml`     | Install packages in Docker containers and verify     |
| `release.yml`             | Manual Git-flow release (shared `reusable_workflows` release workflow) |

### Releasing

1. On `develop` (through a PR), fold `CHANGELOG/*.md` into the `## [X.Y.Z] - YYYY-MM-DD`
   entry of `CHANGELOG.md`, move those files to `CHANGELOG/X.Y.Z/` and link each of them
   from that entry (manual). If `CHANGELOG.md` already
   holds the `## [X.Y.Z]` heading, complete that entry instead of adding one. The workflow fails while
   `CHANGELOG/*.md` fragments remain at the top of `CHANGELOG/` or the top changelog
   heading differs from `X.Y.Z`.
2. Run the **Release (Git-flow)** workflow (`release.yml`, `workflow_dispatch`) with
   `old-version` (current `Cargo.toml` version) and `version` (`X.Y.Z`). It creates
   `release/X.Y.Z` from `develop`, bumps the versioned files with
   `.github/scripts/release/prepare.sh` (`release.sh`), runs `verify.sh` (version checks and
   tests), waits for `pr.yml` on the release branch, merges the exact release tree into `main`,
   tags `X.Y.Z`, merges the release into `develop` and deletes the branch. It uses the
   `PAT_TOKEN` organization secret.
3. The tag build publishes the GitHub release assets, the Docker images and the crates.
4. If a run fails, push a fix to `release/X.Y.Z` when its CI failed, then rerun the workflow
   with the same inputs: finished steps are skipped. Nothing is force-pushed.

`bash .github/scripts/release/release.sh <old> <new>` (`mise run release:bump`) runs the
version bump alone, for local checks. The release scripts are tested by
`python3 -m unittest discover -s tests -p release_test.py` (CI job `release-tests`,
pre-commit hook `release-tests`).

### Database test environment

For PostgreSQL tests:

| Variable         | Value                                      |
| ---------------- | ------------------------------------------ |
| `POSTGRES_HOST`  | `127.0.0.1`                                |
| `POSTGRES_PORT`  | `5432`                                     |

---

## 8. GitHub CLI — reading issues, PRs, and CI failures

**Always use `GH_PAGER=cat`** to prevent interactive pager. The repository is
`Cosmian/authentication`.

```bash
GH_PAGER=cat gh issue view <number> --repo Cosmian/authentication
GH_PAGER=cat gh pr view <number> --repo Cosmian/authentication
GH_PAGER=cat gh pr checks <number> --repo Cosmian/authentication
GH_PAGER=cat gh run view <run-id> --repo Cosmian/authentication --log-failed
```

---

## 9. Changelog & formatting (mandatory after every change)

### Changelog

Every agent-driven change **must** be recorded in the **single per-branch** changelog file.

- **File name**: `CHANGELOG/<branch-name>.md` — one file per branch, named after the current
  git branch with any `/` replaced by `_` (e.g. branch `spire` → `CHANGELOG/spire.md`,
  branch `fix/user-to-admin` → `CHANGELOG/fix_user-to-admin.md`). **Never** create a new
  file per change (no `<short_slug>.md` files).
- **Append, don't proliferate**: add each new entry as a bullet under the appropriate
  category heading in the existing branch file. Create the file only if it does not yet exist.
- **Format**: one or more category headings (`## Features`, `## Bug Fixes`, `## Refactor`,
  `## CI`, `## Docs`, `## Tests`) with bullet points beneath. Keep the file clear and compact:
  merge related bullets, avoid duplication, and group all changes of the same category together.
- Each bullet must be a single complete sentence summarising **what** changed and **why**,
  sufficient for a human to understand without reading the diff.
- Do not add a changelog entry for pure formatting/linting-only commits.

```text
CHANGELOG/<branch_name>.md
```

### Formatting (Rust)

After every edit to `.rs` files, run:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
```

Fix all clippy warnings before considering the task complete.

---

## 10. Coding rules

- **Function length**: keep functions under 100 lines; extract helpers for longer ones.
- **Imports**: Rust `use` statements go at the top of each file, never inline.
- **Error handling**: never ignore or skip errors in tests or builds — investigate and fix.
- **Commit scope**: minimal, focused changes. Do not refactor surrounding code alongside a bug fix.

---

## 10. Common issues

| Symptom                                                  | Cause                                              | Fix                                                  |
| -------------------------------------------------------- | -------------------------------------------------- | ---------------------------------------------------- |
| `aws-lc-sys` / `cmake` build failure                     | Missing cmake/go in build env                      | Add `cmake` and `go` to nativeBuildInputs / shell.nix |
| Stale Nix vendor hashes after `Cargo.lock` change        | Expected hash is outdated                          | Regenerate with fake-hash trick (see §6)             |
| `tokenExpired` / JWT validation error                    | Feature `no_jwt_validation` disabled in prod       | Check configuration; check token TTL                 |
| `gh` command hangs                                       | Interactive pager opened                           | Use `GH_PAGER=cat gh ...`                            |
| Rocky Linux GLIBC compatibility error                    | Binary compiled against glibc > 2.34               | Ensure pkgs234 (glibc 2.34) stdenv is used in Nix   |
| `refusing to start: … public test key(s)` at startup     | Config points at `server/src/tests/certificates/`  | Use real keys; dev/tests only: `insecure_allow_test_keys = true` |
| `admin` / `change_me` login returns 401                  | No default password since #137                     | Set `[bootstrap_admin]`, or read the generated password in the log |

---

## 11. Security advisory ledger (`SECURITY.md`)

`SECURITY.md` at the repo root is a **hand-maintained** security policy and
vulnerability-disclosure ledger. It is edited directly (unlike the generated
root `CHANGELOG.md`) and has three sections that must stay mutually consistent:
the table of contents, the per-advisory entries, and the bottom summary table.

### Advisory ID scheme

- IDs use the repo-scoped form `COSMIAN-AUTH-<YYYY>-<NNN>` (three-digit,
  zero-padded), distinct from the KMS repo's `COSMIAN-<YYYY>-<NNN>`.
- To allocate a new ID, read the highest existing `COSMIAN-AUTH-<YYYY>-NNN` for
  the current year and increment by one.

### When to add an entry (released vs unreleased)

- Add an entry **only** when the fix repairs a vulnerability that already shipped
  in a **tagged release**, so the `Affected` range points at real version tags
  (e.g. `from 0.1.0 before 0.3.0`).
- A bug that only ever lived on a branch and was fixed before any release gets
  **no** entry — no users were exposed.
- The entry lands **only after the fix is merged**. Never document an
  unfixed vulnerability here.

### How to add an entry

1. Add the `#### COSMIAN-AUTH-<YYYY>-NNN — <title>` heading with its field table
   (Severity / Published / Affected / Fixed in / Found by / References) followed
   by Summary / Impact / Mitigation prose.
2. Add the matching anchor link under the table of contents.
3. Add a matching row to the **Summary Table**.

All three updates are required for every advisory; there is no automated check,
so consistency is the author's responsibility.

### Relationship to the changelog

- `SECURITY.md` is never touched by changelog generation; edit it by hand.
- `Security` bullets in `CHANGELOG.md` and `CHANGELOG/<branch>.md` should cite
  the relevant `COSMIAN-AUTH-<YYYY>-NNN` IDs so the two stay cross-referenced.

> A generation prompt/skill and regression tests annotated with the advisory IDs
> are planned as future work; today the lifecycle is enforced by these rules and
> reviewer diligence.
