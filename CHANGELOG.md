# Changelog

All notable changes to this project will be documented in this file.

## [0.6.0] - 2026-12-19

### ⚠️ Breaking changes

- **No default `admin` / `change_me` super admin** (`COSMIAN-AUTH-2026-009`, #137, #144): the first start creates `admin` in realm `_` with the password from `[bootstrap_admin]` (`password` or `password_env`, at least 12 characters, `change_me` refused), or generates a random 24-character password logged once that must be changed at first login. Deployments, scripts, and tests relying on `admin`/`change_me` must set `[bootstrap_admin]` (Docker: `AUTH_BOOTSTRAP_ADMIN_PASSWORD`; Helm: `authVerifier.bootstrapAdmin.existingSecret`). `APP_REALM_ADMIN_INITIAL_PASSWORD` is removed, and seeding now runs at startup only when no admin exists yet.
- **Forced password change & realm `_` enforcement** (`COSMIAN-AUTH-2026-009`, #137, #144): realm `_` is seeded with `allow_expired_passwords: false`, existing databases are migrated to `false` at startup, and `PUT /admins/realms/_` with `true` returns `400`. `POST /login` returns `ChangePassword` with no session until repeated with `new_password` (at least 12 characters, not `change_me`, different from the current password). `auth_client::LoginRequest` gains `new_password: Option<String>` (breaking struct literals).
- **Public test keys refused at startup** (#137, #144): startup fails if `tls_params`, `session_jwt_params`, `certificate_jwt_params`, or `saml_sp_params` point to the public fixtures in `server/src/tests/certificates/` (detected by fingerprint even if renamed) unless `insecure_allow_test_keys = true` (dev/tests only).
- **Vault client routes under `/v1/auth/*` only** (#134): `approle/login`, `kubernetes/login`, and `token/*` are now served only under `/v1/auth/*`; unprefixed paths return `404`. Admin CRUD routes (`/auth/approle/role/...`, `/auth/kubernetes/role/...`) are unchanged.
- **Admin sessions, `/sessions/*` authorization, and `SessionInfo`** (`COSMIAN-AUTH-2026-005`, `COSMIAN-AUTH-2026-006`, #130, #132): admin endpoints accept only sessions opened on realm `_` (`401` otherwise). `/sessions/*` enforces per-caller authorization (own sessions, or managed realms for admins; `DELETE /sessions/expired` is super-admin-only) and returns `SessionInfo` without `cookie_string` (`AuthClient::get_session` / `get_session_with_action` return `SessionInfo`). `POST /sessions` and `UpsertSessionRequest` are removed.
- **2FA restricted to admin logins in `_`** (`COSMIAN-AUTH-2026-008`, #130, #132): 2FA is looked up via the authenticated admin login (fixing silent bypasses for JWT admins or mismatched IDs/logins) and refused (`400`) on non-`_` realms. `Database::delete_userpass_by_username` is removed.
- **MySQL plaintext RSA auth removed** (#142): upgrading to `sqlx` 0.9.1 drops the `rsa` crate from the MySQL driver; MySQL connections requiring RSA password exchange without TLS (`caching_sha2_password`/`sha256_password`) now fail — use TLS (`ssl-mode=preferred`) or `mysql_native_password`.
- **`POST /certify` issues X.509 certificates** (#149): it returns a standard X.509 v3 certificate (PEM) and its issuing CA (`{certificate, ca_certificate}`) instead of an ES256 JWT, so relying parties verify it like any other CA's certificate. Each realm has its own self-signed ECDSA P-384 CA (`CN=<realm_id>`, `pathlen:0`), derived by HKDF-SHA256 from a master key and the realm ID (nothing stored, identical on every replica, no root shared between realms; realm IDs over 64 characters get no CA), served by the new public `GET /.well-known/certify-ca/{realm_id}`. The certificate CN is `sub` (or with `exclude_sub` the key's SHA-256 fingerprint), its OU the session's authentication method; `claims` becomes a list of standard DN or subjectAltName attributes (OU excluded) filled from the session extra claim of the same name; values (and `sub`) that don't fit their attribute or that DN comparison would read as another value (invisible/formatting characters, non-U+0020 whitespace, leading/trailing/repeated spaces, non-NFKC) get `400`. `verification_key` must be a PEM P-384 `SubjectPublicKeyInfo`, and the certificate asserts `keyUsage digitalSignature` only. `[certificate_jwt_params]` becomes `[certificate_ca_params]` with a single `master_key` (PKCS#8 P-384), the Helm value `authVerifier.certificateJwt` becomes `authVerifier.certifyCa`, and `GET /.well-known/certificate-jwks.json` and `CertificateClaims` are removed.
- **Lowercase ASCII usernames** (#150, #154): `POST /realms/{realm_id}/userpass` rejects with `400` a username that is empty or not made of lowercase ASCII letters, digits and `._@+-` (e.g. `Alice`, `élise`, `alice smith`), so two usernames of a realm never differ only in case, which case-insensitive `/certify` subjects could not tell apart. Existing credentials keep their username and login. No admin UI impact: the credential form shows the server's `400` message.

### Security

- **Cross-realm admin impersonation (`COSMIAN-AUTH-2026-005`, #130, #132):** `AdminAuth` now maps only sessions opened in realm `_`, preventing users of other realms whose username matches an admin login from accessing admin endpoints.
- **Session authorization & credential leak (`COSMIAN-AUTH-2026-006`, #132):** authorized `/sessions/*` per caller, stripped `cookie_string` from session responses (`SessionInfo`), removed `POST /sessions`, and made `DELETE /sessions` skip foreign sessions rather than deleting them.
- **Global machine-role access (`COSMIAN-AUTH-2026-007`, #132):** `/auth/approle/*` and `/auth/kubernetes/*` management routes now require a super admin via `require_super_admin`.
- **Admin login, 2FA, and credential hardening (`COSMIAN-AUTH-2026-008`, #130, #132):** enforced the `_` login ownership rule across `/realms/_/*` and TOTP endpoints; validated `userpass`/`jwt`/`fido2`/`client_certificate` uniqueness with database unique indexes on `admin.userpass` and `admin.jwt` (`409` on conflict); refused ambiguous shared admin logins with `401` and a startup warning; scoped admin deletion cascade to the admin's own unshared `_` login; cleared password hashes from every credential list; prevented `totp_secret`/`totp_auth_url` from being serialized in responses or overwritten unverified via `POST`/`PUT /admins`.
- **Bootstrap super admin & forced password change (`COSMIAN-AUTH-2026-009`, #137, #144):** eliminated the hardcoded `admin`/`change_me` credential, added `[bootstrap_admin]` / one-time generated bootstrap passwords, enforced `change_password` at `/login` (with TOTP checked first), and locked realm `_` to `allow_expired_passwords: false`.
- **Login rate limiting & per-account backoff (`COSMIAN-AUTH-2026-010`, #137, #144):** shared the login rate limiter across Actix workers (previously multiplied by worker count), added `trusted_proxies` for right-to-left `X-Forwarded-For` client IP resolution (ignoring headers from untrusted peers), and added per-account exponential backoff (`login_account_max_failures`, default 5; `login_account_backoff_max_seconds`, default 900) across password, TOTP, and Vault userpass failures (`429` with `Retry-After`).
- **Atomic admin realm membership updates (`COSMIAN-AUTH-2026-011`, #144):** `PUT`/`DELETE /admins/{id}/realms/{realm_id}` now perform idempotent single-row operations (`Database::add_admin_realm` / `remove_admin_realm`) and return the stored admin, `_` login auto-link/unlink uses `set_admin_userpass`, and `update_admin` runs in a single transaction with row locking (`SELECT ... FOR UPDATE` on PostgreSQL), eliminating lost updates, truncated lists, and empty-realm `403` windows; a realm or admin deleted mid-request now returns `409` instead of `500`.
- **Repository & package hygiene (F-047, #137, #144):** untracked `auth_verifier.db`, ignored `*.db*`, added startup fingerprint refusal for `server/src/tests/certificates/`, and added package/Docker content checks (`check_package_contents.sh`) failing if a shipped artifact contains a database, private key, test fixture, or dev configuration.
- **Realm ID path confusion (#151, #156):** realm creation refuses with `400` any realm ID outside `[a-zA-Z0-9_-]+` on every backend, and the SQLite CHECK constraint now covers every character, so an ID like `a/b` can no longer address another realm's resources in URL paths.
- **RustCrypto upgrade (#149):** moved to `p384` 0.14, `x509-cert` 0.3 and `sha2` 0.11, whose `crypto-bigint` 0.7 is not affected by RUSTSEC-2026-0387 (non-constant-time arithmetic in `crypto-bigint` 0.5); updated yanked `chacha20` 0.10.2, `ecdsa` 0.17.1, `pin-project-lite` 0.2.19 and `sha2` 0.11.3 to clear all `cargo deny` advisory warnings (#158).
- **Dependency security fixes (#133, #141, #142):** bumped `actix-files` 0.7, `actix-web` 4.20.0, `actix-http` 3.22.1, `url` 2.5.9, and `cookie` 0.18.3 (RUSTSEC-2026-0443, -0446, -0448, -0455, -0552, -0553, -0554, -0592, -0594); dropped `actix-web`'s `cookies` feature to remove `cookie` 0.16.2 completely (removing its `deny.toml` exception); upgraded `sqlx` to 0.9.1 (removing RUSTSEC-2026-0459 and RUSTSEC-2023-0071 exceptions while keeping SQLite unlock-notify enabled); dropped obsolete RUSTSEC-2026-0258 ignore; accepted `RUSTSEC-2026-0543` (`chrono` unmaintained, no vulnerability) in `deny.toml`; overrode dev-only `minimatch >= 11.0.1` (GHSA-g3hv-75wg-m249) and cleared `source-map-js` in admin-ui.

### Features

- **Vault userpass login (#134):** added `POST`/`PUT /v1/auth/userpass/login/{username}` (`bao login -method=userpass`), backed by `vault_userpass_realm` (disabled when unset, `_` refused), with `AuthClient::vault_userpass_login` and OpenAPI spec.
- **Client forced-password-change helper (#144):** added `AuthClient::login_with_new_password`.
- **Certify client (#149):** `AuthClient` gains `certify` and `get_certify_ca` (realm ID sent as one percent-encoded path segment, as `get_saml_metadata` now does); `CertifyRequest`, `CertifyResponse` and `CertAttribute` move to the client crate's DTOs; `realm_id`, `auth_scheme` and `verification_key` are no longer reserved extra claim names (admin UI reserved list updated to match).
- **Admin listing for realm admins (#141):** `GET /admins` is now open to realm admins (returning admins whose realms they all administer, themselves included); super admins continue to see all admins (`GET /admins` and `GET /admins/{id}` readable for contact purposes, writes still governed by exclusive ownership).
- **Admin UI permission alignment & forced password change (#141, #144):**
  - Added the forced change-password step (`ChangePasswordForm`) to the login page (including fresh TOTP code when 2FA applies) and disabled "Allow expired passwords" for realm `_` in `RealmFormDrawer`.
  - Added `canManageRealm` (`useRealmPermissions` hook) and renamed `isSuperAdmin` → `isSuperAdminMode` / `isGlobalAdmin` → `isSuperAdmin` to match server terminology.
  - Opened the Realms and Admins pages to realm admins; marked claimed realms as read-only/claimed for super admins (disabling Edit, credential loading, session revocation, and claimed-realm selection in admin creation, while warning on delete); refreshed claimed-realm state after admin mutations; restricted realm TOTP settings to realm `_` while preserving stored TOTP settings on other realms; removed `totp_*` fields from admin payloads and switched UI `SessionData` to `SessionInfo`.
- **Docker & Helm (#144):** Docker built-in dev config supports `AUTH_BOOTSTRAP_ADMIN_PASSWORD`; Helm chart adds `trustedProxies`, `loginAccountThrottle`, and `bootstrapAdmin` (`existingSecret` / `secretKey`).

### Bug Fixes

- **TLS session resumption (#128, #142):** OpenSSL acceptor now sets a session ID context so browsers no longer fail with `ERR_SSL_PROTOCOL_ERROR` / alert 80 on resumed connections when client-certificate verification is enabled.
- **Concurrent first-start database initialization (#142, #144):** made `Database::initialize_db` and `seed_bootstrap_admin` idempotent under concurrent replica startup (`Conflict` treated as success when the row exists; only the replica that inserts the bootstrap admin logs its generated password).
- **MySQL backend startup & reads (#132):** removed invalid literal `TEXT` default and non-MySQL `ADD COLUMN IF NOT EXISTS` statements, and cast `JSON` and `BIGINT UNSIGNED` columns so MySQL initializes and reads realms/admins cleanly.
- **Admin UI fixes (#141):** kept realm admins with no remaining realms out of the Super-Admin view; created the `_` login before the admin record when a super admin onboards a realm's first admin (cleaning up on failure); handled 403 by refreshing claimed-realm state.
- **Dev seed (#132, #144):** optional dev-seed TOTP user is created as an admin login in realm `_`, and dev-seed accounts no longer set `change_password: true`.

### Build, CI, Tests, and Docs

- **Release workflow (#155):** added the manual **Release (Git-flow)** workflow (`release.yml`) built on the shared `Cosmian/reusable_workflows` release workflow (prepare `release/X.Y.Z`, validate with packaging CI, merge into `main`, tag, merge back into `develop`; rerunnable after a failure); release metadata is validated by `.github/scripts/release/verify_version.py` (tested by `tests/release_test.py` in CI and pre-commit), and packaging runs on `release/**` branches.
- **CI & packaging (#122, #126, #134, #141, #142, #144):** added combined mdBook docs build check on PRs (`main_base.yml`); pinned `cargo-deny` to `0.21.0` for Rust 1.94.1 compatibility; declared pnpm overrides in `admin-ui/pnpm-workspace.yaml` as well as `package.json` and refreshed `admin-ui.pnpm.*` Nix hashes; updated Docker and SAML e2e scripts to configure a bootstrap password and verify retired default rejection + clean image contents; added `.github/scripts/package/check_package_contents.sh` to DEB/RPM/DMG smoke tests; fixed Playwright realm-delete strict-mode flake (scoped locators) and SAML e2e admin-UI login race.
- **Admin UI dependencies (#135, #138, #139, #140, #148, #158):** bumped the `admin-ui-minor-patch` group (`antd`, `react-router`, `@playwright/test`, `@types/node`, `@types/react`, `eslint`, `jsdom`, `prettier`, `typescript-eslint`, `vite`) and regenerated the `admin-ui.pnpm.*` Nix hashes (#152); earlier: `antd` 6.7.1, `react-router` 8.5.2, `prettier` 3.10.1, `vite` 8.3.8, `vitest` 5.1.1, `eslint` 10.15.0, `typescript-eslint` 8.73.0, `@playwright/test` 1.65.1, `eslint-plugin-react-refresh` 0.5.8, `jsdom` 31.0.1, and `@testing-library/jest-dom` 8.0.0.
- **Tests:** added `certify_tests` (issued certificates verified with OpenSSL against the realm CA alone, rejected by another realm's CA, tampered leaf and leaf-signed certificate refused, plus claim value and `SystemTime` TTL overflow unit tests), `sessions_authz_tests`, `admin_logins_tests`, `login_protection_tests`, forced password-change / bootstrap / test-material / concurrent membership tests (HTTP and across SQLite, PostgreSQL, MySQL), and admin UI unit + Playwright tests for permissions, `LoginPage`, and `RealmFormDrawer`.
- **Docs:** documented the username alphabet and its `400` in the API reference and OpenAPI, scoped the `/certify` case caveat to legacy usernames and non-userpass subjects; updated authorization guide, API reference, OpenAPI (`new_password`, `ChangePassword`, `429`, `409`, `/v1/auth/userpass/login`), client library guide, installation, getting started, server configuration (Login Protection, Initial Super Admin, Public Test Keys), 2FA guide, SAML testing, Helm chart README, `DEV_GUIDE.md`, `AGENTS.md` (including the admin UI impact rule and common issues), and fixed a dead link in the SPIRE guide.
- **Test and packaging fixes:** renew the admin-ui pnpm Nix hashes after the Dependabot bump and allocate test server ports outside the ephemeral range to stop "Address already in use" test failures
- **Security:** bump `serde_json` to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), fixing the `cargo deny` advisories failure on CI
- **Packaging:** renew the admin-ui pnpm Nix hashes (linux-x86_64, linux-aarch64, darwin) after the `cross-spawn` / `minimatch` Dependabot bump (#146)

### Branch changelogs

- [feat/certify-x509](CHANGELOG/0.6.0/feat_certify-x509.md)
- [feat/shared-release-workflow](CHANGELOG/0.6.0/feat_shared-release-workflow.md)
- [fix/case-insensitive-usernames](CHANGELOG/0.6.0/fix_case-insensitive-usernames.md)
- [fix/deps-bump-157](CHANGELOG/0.6.0/fix_deps-bump-157.md)
- [fix/sqlite-realm-id-check](CHANGELOG/0.6.0/fix_sqlite-realm-id-check.md)

## [0.5.0] - 2026-10-26

Replaces the 0.5.0 tag of 2026-10-20, withdrawn because it was cut before the version bump: its packages and images reported version 0.4.0.

### ⚠️ Breaking changes

### SAML 2.0 single sign-on (#111)

- **Contract**: `AuthScheme::Saml` (`"sa"`) and `SamlParams` in `RealmAuthParams.saml_params`, mirrored in admin-ui types and `openapi.yaml`. `SamlParams.sp_signing_key` does not exist: the key is server configuration only.
- **Feature gate**: optional, off-by-default `saml` Cargo feature (`samael`); realm requests carrying `saml_params` get `400` on builds without it. SAML is never an administrator credential: no admin is found by `AuthScheme::Saml` and SAML on realm `_` is refused.
- **Endpoints** (under `/saml`, only when `[saml_sp_params]` is set, rate limited like `/login`): `GET /saml/{realm_id}/login` (checks `return_to` against the realm origin allowlist, stores the pending request for 10 min, redirects with an RSA-SHA256-signed `AuthnRequest`), `POST /saml/{realm_id}/acs` (`_ea_saml` cookie must match `RelayState` against login CSRF; issues the `_ea_` session and returns via a same-site page to keep the `SameSite=Strict` cookie) and `GET /saml/{realm_id}/metadata`.
- **Realm validation**: IdP entityID, HTTPS Redirect SSO URL, signing certificates and NameID format are always derived from the pasted metadata. Expired, oversized or multi-entity metadata, a wrong ACS URL, return URLs outside the https allowlist, bad claim names and transient NameIDs without a subject attribute get a field-named `400`.
- **SP key**: `[saml_sp_params]` (RSA key ≥ 2048 bits and matching certificate PEM paths) is checked at startup and required to enable SAML.
- **Response validation**: samael checks signature, `InResponseTo`, issuer, validity window, recipient, destination and status. We add: IdP certificate required, `AudienceRestriction` naming our entity ID and `AuthnStatement` required, RSA/ECDSA with SHA-256/384/512 only, replay rejection (5 min after `IssueInstant`, 3 min skew). Failures return `401` `AuthError::Saml`.
- **Identity mapping**: subject is the configured attribute (exactly one non-empty value) or the NameID (transient refused), optionally lowercased; roles come from the role attribute; only `attribute_claim_map` attributes become extra claims, within the 4 KiB budget.
- **`SamlRequestStore`**: pending `AuthnRequest`s and a per-realm replay cache on SQLite, PostgreSQL, MySQL and Redis; atomic single-use, expired entries refused, exact-match IDs on MySQL, periodic purge on the stale-session collector's interval.
- **Admin UI**: SAML realm settings with in-browser metadata parsing and preview, copyable SP entity ID/ACS URL, SP metadata download, per-field checks and server-error mapping; realm cards show a SAML tag and flag IdP certificates expiring within 30 days. `saml_params` is optional in `RealmAuthParams`, restoring the type-check. Fixed the realm drawer enabling TOTP when saving a realm whose `totp_params` the server omitted.
- **Packaging**: static OpenSSL-only xmlsec 1.3.5 / libxml2 2.13.4 (`nix/xmlsec-static.nix`); separate `auth-verifier-static-saml` and `docker-image-saml` Nix builds (default artifacts unchanged); `--variant default|saml` on `nix.sh`, packaging scripts and mise tasks (output `result-<format>-static-saml/`, `-saml` suffix; `--variant saml --link dynamic` rejected); the DMG script skips `result-*` dirs.
- **Helm chart** `charts/cosmian-auth-verifier`: renders `auth_verifier.toml`, injects DB/session-store URLs from Secrets, mounts TLS/JWT/certificate/SAML key Secrets, rejects settings the server would refuse, and switches to the `auth-verifier-saml` image when `saml.enabled`.
- **CI**: `cargo-saml` Nix job (clippy and tests with `--features saml`) on Linux x86_64/aarch64 and macOS, with `<nixpkgs>` pinned so macOS uses a Nix bash; `static-saml` packages (deb, rpm, dmg) built and published; image pushed as `ghcr.io/cosmian/auth-verifier-saml`; package tests start with `[saml_sp_params]` (`test_docker_image.sh` checks it when `EXPECT_SAML=1`); new `SAML e2e` workflow (Keycloak) on Linux x86_64/aarch64, weekly and on SAML-related pushes/PRs, uploading Playwright traces on failure.
- **Tests**: request-store suite (in-memory SQLite by default; PostgreSQL/MySQL/Redis via `TEST_SESSIONS_STORE`), xmlsec smoke test, settings-validation, response-validation (one broken property at a time) and identity-mapping tests, HTTPS end-to-end tests (signed redirect, login, replay, login-CSRF, return-URL allowlist, SP metadata, cross-realm ACS), a fake signing IdP helper (`tests::saml_idp`), admin UI tests with a Playwright realm-creation scenario, and real-Keycloak e2e (`mise run test:saml-e2e`, Keycloak 26.4 digest-pinned, new `e2e/` package).
- **Docs**: `docs/saml.md` and `server/saml_testing.md`; SAML added as flow 8 and to the config, flows, API and client references, overview and README; commented `[saml_sp_params]` in packaged/dev configs; `/saml` endpoints in `openapi.yaml` and proxied in admin-ui dev/preview servers; fixed broken Mermaid diagrams; ADR-0003 (`samael` with bundled xmlsec).

### Realm claim authorization (#89)

- **Claim model**: a realm is *unclaimed* until it has its first admin and *claimed* afterwards. Not persisted: recomputed on every request from the admins' `realms` lists, so removing a realm's last admin immediately restores super-admin access.
- **Access rule**: a direct member of a realm always has access. A super admin who is not a member has access only while the realm is unclaimed (bootstrap). Applies to `/realms/{realm}/…` (userpass, TOTP), `/sessions/…`, `PUT /admins/realms/{id}`, and admin CRUD whose target `realms` include the realm.
- **Permanent super-admin exemptions** (safety net against orphaned realms): `GET /admins/realms`, `GET /admins/realms/{id}` and `DELETE /admins/realms/{id}`. A realm's own admins may delete it too. Realm creation and first-admin bootstrap stay super-admin-only.
- **Admin CRUD**: the exclusive-ownership rule is claim-aware (every realm in the target's `realms` must pass the check; `PUT` checks current state and incoming body); an admin with an empty `realms` list is manageable by super admins only.
- **Behaviour changes**: realm admins can now `PUT` their own realm's config (was super-admin-only); the userpass list is filtered to realms the requester can manage, using one `list_admins()` call per request.
- **Code**: new `can_manage_realm`, `can_manage_admin_realms` and `realm_manageable_given_claims` in `server/src/server/endpoints/mod.rs`. `Admin::can_administer_realm` stays in the client crate as a static, DB-less UI hint, not an authorization decision.
- **Docs and tests**: `authorization_and_administration.md` gains a Realm-Claim Lifecycle section and updated diagrams; `openapi.yaml` updated; admin, super-admin and TOTP API tests rewritten for the claimed/unclaimed matrix.

### Credentialed CORS (#90)

- Admin scopes (`/whoami`, `/certify`, `/sessions/*`, `/admins/*`, `/admins/realms/*`, `/auth/approle/*`, `/auth/kubernetes/*`) now send `Access-Control-Allow-Credentials` for configured `allowed_origins` (`build_admin_cors()` was missing `.supports_credentials()`), so cross-origin admin UIs can read cookie-authenticated responses. Origins are always explicit, never `*`. `/login` was unaffected. This only helps same-site origins (e.g. another subdomain): the `_ea_` cookie is `SameSite=Strict`, so browsers withhold it on cross-site requests whatever the CORS headers say.

### Build, CI and dependencies (#88, #115, #117)

- **`mise` task runner** (`mise.toml`, `.mise/`): thin wrapper over `.github/scripts/nix.sh` plus `ui:*` admin-ui tasks; pins the admin-ui Node/pnpm toolchain while Rust stays in `rust-toolchain.toml` and Nix stays the build engine. Packaging workflows use `mise run …` via `jdx/mise-action@v2`, pinned to mise `2026.9.2` (`2026.9.3` binaries were unpublished, giving `404`). Documented in `AGENTS.md`, `.github/copilot-instructions.md` and `admin-ui/DEV_GUIDE.md`.
- **Release script**: `.github/scripts/release/release.sh <old> <new>` (`mise run release:bump`) bumps the version in `Cargo.toml`, the `auth_client` pin, `Cargo.lock`, the admin-ui and e2e `package.json` files and the Helm chart, fails when a listed file no longer carries the old version, and flags leftovers; writing the changelog stays manual. Documented in `AGENTS.md` §7.
- **Dependabot**: admin-ui npm minor/patch and security updates grouped into single PRs; PRs labelled `frontend` instead of the nonexistent `admin-ui`.
- **Admin UI dependencies** (#81–#83, #85–#87, #91–#94, #117): shipped UI `antd` 6.6.2 → 6.6.5, `@ant-design/icons` 6.3.2 → 6.3.4, `react`/`react-dom` 19.2.8 → 19.3.0, `react-router` 8.3.1 → 8.4.0; tooling `vite` 8.2.2 → 8.3.4, `vitest` 4.1.11 → 5.0.3 (major), `@playwright/test` 1.62.1 → 1.64.0, `@tailwindcss/vite` 4.2.2 → 4.3.3, `eslint` 10.9.1 → 10.12.0, `typescript-eslint` 8.68.0 → 8.71.1, `prettier` 3.8.1 → 3.9.10, `jsdom` 30.0.1 → 30.1.2, plus `globals`, `eslint-plugin-react-refresh` and `@types/*`.
- **Lockfile repairs**: restored the `overrides` pins (`ws`, `esbuild`, `js-yaml`, `postcss`) that Dependabot dropped from `admin-ui/pnpm-lock.yaml` (every Admin UI CI job failed with `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`); worked around pnpm losing them in the Nix sandbox (`nix/admin-ui.nix`); regenerated the stale `admin-ui.pnpm.*` Nix hashes, now documented in `AGENTS.md`, the expected-hashes README and the admin-ui agent instructions.
- **Pre-commit**: new `admin-ui-lockfile` hook (frozen, lockfile-only `pnpm install`); `pnpm-lock.yaml` excluded from `yamlfmt`; nested list in the admin-ui agent instructions flattened (markdownlint and prettier disagreed); Helm templates excluded from `check-yaml`/`yamlfmt`.
- **Security**: `rustls` 0.23.37 → 0.23.46 for RUSTSEC-2026-0285, RUSTSEC-2026-0349 and RUSTSEC-2026-0348 (the latter not reachable, `brotli` feature off), with `aws-lc-rs` 1.16.2 → 1.18.1 (`aws-lc-sys` 0.39.1 → 0.45.0); `webpki-roots` and `webpki-root-certs` 1.0.6 → 1.0.10 and `rustls-webpki` 0.103.13 → 0.103.16 for RUSTSEC-2026-0381, RUSTSEC-2026-0383 and RUSTSEC-2026-0382 (distrusted emSign intermediates); `tokio` 1.51.1 → 1.51.6 for RUSTSEC-2026-0386 (unsound `AsyncFd` constructors); `spin` moved off yanked 0.9.8; unused source orgs removed from `deny.toml`.
- **Admin UI tests**: fixed the `window is not defined` failure by no-op'ing antd static `message.*` toasts in test setup and keeping a 50 ms teardown settle.

### Docs and ADRs (#114)

- ADR-0001/0002 moved to `server/documentation/adr/`, outside the public mdBook; navigation links and code comments cleaned up.
- Initial super admin docs corrected: the server always creates `admin` / `change_me` in realm `_` (the documented `APP_REALM_ADMIN_USERNAME` / `APP_REALM_ADMIN_INITIAL_PASSWORD` environment variables never existed), and its `change_password` flag is not enforced because realm `_` accepts expired passwords; the installation guide now shows how to change the password.

## [0.4.0] - 2026-09-05

### Features

- **`POST /certify`**: a new authenticated (session-cookie) endpoint that certifies a caller-supplied verification key under the caller's own `realm_id`/`sub`/`auth_scheme`, returning a long-lived, ES256-signed certificate. It is signed with a dedicated certificate signing key (`certificate_jwt_params`), entirely separate from the session JWT key, so it can never be presented back as a session cookie/token even if algorithms collide.
- Added `GET /.well-known/certificate-jwks.json`, a JWKS document for the new certificate signing key, kept separate from the existing session `/.well-known/jwks.json` for the same isolation reason.
- Added a per-realm `certificate_max_age_seconds` field controlling how long issued certificates remain valid (defaults to one year), following the same pattern as the existing `session_max_age_seconds`.
- `POST /login`'s per-IP rate limiter is now configurable via `ServerParams::login_rate_limit_per_second` / `login_rate_limit_burst` (both optional, default to the previous hardcoded values: 5 req/s, burst of 10).
- `UserPass` gained `extra_claims`, arbitrary claims a realm admin sets at enrollment that are merged into the session JWT on username/password login (rejected with `400` on collision with a typed claim or if serialized size exceeds 4 KiB), and `POST /certify` gained a `claims` field (plus `exclude_sub`) to selectively copy a session's extra claims into an isolated, separately-signed certificate.
- `UserPass` gained `password_input`, a `PasswordInput` enum (`Plaintext(String)` or `Hashed(String)`) letting a caller provision a credential either from a plaintext password or from an already-computed Argon2id PHC string without ever sending its plaintext to this server; the latter is rejected with `400` unless it uses exactly this server's own algorithm/version/cost parameters.
- `CredentialModal` (create mode): added a plaintext/pre-hashed password toggle (`PasswordFields`) so an admin can provision a credential from an already-computed Argon2 PHC string instead of a plaintext password, and a key/value extra-claims editor (`ExtraClaimsEditor`) for `UserPass.extra_claims`, matching the new server-side `password_input`/`extra_claims` fields.

### Bug Fixes

- `POST /admins`, `POST /admins/realms`, and `POST /realms/{realm_id}/userpass` used to leak a raw `500` with database internals on a duplicate ID/username; all three now return a clean `409 Conflict` (the `userpass` case unconditionally, since distinguishing a genuine conflict from a byte-for-byte resubmission would require checking the submitted password against the stored hash on this unrate-limited, admin-authenticated endpoint, turning it into a password-guessing oracle).
- `CredentialModal`'s roles-fetch effect had no unmount guard: if the `list()` call resolved after the modal/component was torn down, the resulting `setAvailableRoles` call could fire against a dead environment. Added the same `cancelled` guard already used by the form-validity effect right below it.
- Column migrations (e.g. `userpass.roles`) now use the same atomic `ADD COLUMN IF NOT EXISTS` on PostgreSQL as other columns instead of a `SELECT`-then-`ALTER` check missing a schema filter, and all three backends (PostgreSQL, MySQL, SQLite) now propagate a failure of that check instead of silently treating it as "column missing".
- Plaintext passwords are now wrapped in `Zeroizing` through the HTTP Basic Auth extraction path and the `userpass` create/update handlers, reducing how long they remain in cleartext in application-held memory.
- Raised the server's Argon2id parameters to RFC 9106 §4's recommended `t=3, m=64 MiB (65536), p=4` (was `t=3, m=4 MiB (4096), p=1`, a wrongly-documented value inherited from the crate's own default) and now pin/validate the algorithm version (`v=19`) in addition to the variant and cost parameters when accepting a pre-hashed `password_input: { hashed: ... }`.
- Bumped `h2` from 0.4.13 to 0.4.16 (hyper/reqwest instance) to fix `RUSTSEC-2026-0258` (unbounded empty DATA frames, low severity); the other instance, pulled in transitively via `actix-http` 3.13.1 (pinned to `h2 ^0.3`, no patched 0.3.x release exists), is now explicitly ignored in `deny.toml`. Also removed a stale `RUSTSEC-2023-0071` ignore entry.
- Bumped eight `admin-ui` dependencies flagged by Dependabot to pick up upstream fixes: `antd`, `react-router`, `@testing-library/react`, `@types/react-dom`, `@types/node`, `eslint`, `eslint-plugin-react-refresh`, and `typescript-eslint`.

### Refactor

- Removed `public_key_pem` from `POST /login` and the `as_pk` private claim it populated on the session JWT: this was dead weight (no caller ever set it) and the wrong shape for the job — VELO, the intended consumer, now uses `/certify` instead, which produces a purpose-built, long-lived, cryptographically isolated certificate rather than piggybacking on the short-lived session token.
- `UserPass.password`/`hashed_password` (two separate, manually-mutually-exclusive fields) replaced by a single `password_input: Option<PasswordInput>` field, enforcing the plaintext-vs-pre-hashed exclusivity at the type level instead of at runtime — a request providing both is now structurally impossible rather than a `400` caught after the fact.
- Renamed `UserPass.password` to `password_hash` and changed its type from `Vec<u8>` to `String`: the stored value has always been the full Argon2id PHC string, so the old name/type obscured what it actually holds and forced an unnecessary byte/string round-trip. The three database backends still store it as a binary column (`BYTEA`/`BLOB`, unchanged — no migration needed) and convert at the Rust boundary.

### Tests

- Added `certify_tests.rs`: session requirement, empty-key rejection (400), missing server configuration (500), certificate JWKS availability, and cryptographic isolation (a certificate signed with the certificate key is rejected by the session JWT decoding key).
- Added a userpass duplicate-creation regression test and renamed a misleading pre-existing duplicate-admin test for clarity.
- Fixed a flaky `admin-ui` unit test (`window is not defined`, `RealmContext.test.tsx`) by guarding `RealmContext`'s `fetchRealms` against post-unmount `setState` and extending the scheduler-drain loop in `afterEach`.

### Docs

- Added `SECURITY.md`, a hand-maintained security policy and vulnerability-disclosure ledger, so the auth server has the same advisory-tracking surface as the KMS repository.
- Documented the advisory-ledger lifecycle in AGENTS.md §11 and mirrored a short pointer in `.github/copilot-instructions.md`, defining the `COSMIAN-AUTH-<YYYY>-NNN` ID scheme, the released-vs-unreleased rule, and the three-part internal-consistency requirement.

### CI

- Regenerated the Nix `admin-ui` pnpm dependencies hash (`nix/expected-hashes/admin-ui.pnpm.*.sha256`) for all three platforms after several Dependabot bumps to `admin-ui/pnpm-lock.yaml` went unmatched by a hash regeneration, breaking the Nix `Packaging` CI job; also corrected a stale `darwin` hash.
- Fixed the `admin-ui` package-update pipeline: regenerated `pnpm-lock.yaml` to record the `pnpm.overrides` block (was causing `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`), added a browser `User-Agent` to Nix's `fetchurl`/`importCargoLock` calls to stop crates.io HTTP 403s, and pinned `npm_config_node_version=22.12.0` so pnpm's engine check picks up the `@rolldown/binding-linux-x64-gnu` optional dependency.

### Security

- Recorded previously shipped and fixed vulnerabilities in `SECURITY.md`: COSMIAN-AUTH-2026-001 and COSMIAN-AUTH-2026-002 (plaintext password storage via the `create_userpass`/`update_userpass` endpoints), COSMIAN-AUTH-2026-003 (TLS private key baked into the Docker image), and COSMIAN-AUTH-2026-004 (vulnerable admin UI transitive dependencies).

## [0.3.0] - 2026-08-06

### Features

- **AppRole / Kubernetes / Token machine-auth API** (SPIRE/SPIFFE support): new database tables (`app_tokens`, `approle_roles`, `app_secret_ids`, `k8s_roles`); endpoints under `/auth/approle/`, `/auth/kubernetes/`, and `/auth/token/`; tokens stored as `SHA-256(hvs.<random>)`, never persisted raw; token-validation middleware inserts authenticated entity into request extensions.
- Kubernetes JWT validation: explicit algorithm allowlist (`RS256/RS384/RS512/ES256/ES384`), `nbf` claim validation, `kid`-based key pre-selection per RFC 7517 §4.5.
- **Machine Credentials admin UI page** (AppRole, Kubernetes, token self-service tabs) backed by new admin read endpoints; client DTOs and `openapi.yaml` updated.
- **Configurable log level** via optional `[log]` section in server TOML (`level`, defaults to `"info"`, overridable by `RUST_LOG`).
- **Admin-ui Nix derivation** (`nix/admin-ui.nix`) using `pnpm_9.fetchDeps` for hermetic builds; static assets bundled into Docker image (`/srv/admin-ui/`) and DEB/RPM packages (`/usr/share/auth_verifier/admin-ui/`).
- Docker image entrypoint generates self-signed TLS certificates at runtime; no private key baked into the image.

### Bug Fixes

- **Admin userpass auto-link**: server now auto-links/unlinks `admin.userpass` on `POST`/`DELETE /realms/_/userpass`; admin UI gained a "Credential" button and optional password fields in the "New Admin" drawer.
- **`create_userpass` / `update_userpass` now hash passwords before storage**: plaintext bytes were previously stored verbatim, breaking all logins for API-created credentials; empty `password: []` on update preserves the existing hash.
- **TOCTOU race in SQLite secret-ID consumption**: `consume_secret_id` now uses `BEGIN IMMEDIATE` + `rows_affected()` check to prevent two concurrent AppRole logins both succeeding against a single-use secret ID.
- Fixed `AppRoleLoginRequest.secret_id` as required `String` (broke `bind_secret_id: false` login); changed to `Option<String>` with `#[serde(default)]`.
- Removed fragile RS256 fallback loop in `validate_k8s_jwt` that silently accepted weak-algorithm tokens.
- Test harness: replaced fixed `AtomicU16` port counter with OS-assigned ephemeral ports; changed `host_name` to `"127.0.0.1"`; added `Drop` on `TestsContext` to stop server on panic.
- Resolved three Dependabot security advisories via pnpm overrides (`js-yaml@5.2.2`, `postcss@8.5.25`, `brace-expansion@5.0.9`); migrated to `react-router` v8.3.0 (GHSA-qwww-vcr4-c8h2); bumped `react`/`react-dom` to 19.2.8.
- Miscellaneous: fixed clippy `unnecessary_unwrap`, packaging `chown root:root`, admin-ui `chmod -R u+w` before cleanup, `/etc/cosmian/dev/` creation moved to `fakeRootCommands`.

### Refactor

- `auth_verifier.service` now runs as `root`, uses `StateDirectory=cosmian-auth` and `WorkingDirectory=/var/lib/cosmian-auth`; `postinst` simplified (no cosmian user/group creation).
- Docker image default port changed from `8443` to `8080`.

### Tests

- 17 integration tests (`app_auth_tests.rs`) covering AppRole, Kubernetes, and token self-service workflows.
- 13 database unit tests for all new machine-auth tables.
- Regression tests for password-hashing fix (`test_create/update_userpass_then_authenticate`); test helpers updated to send plaintext bytes.

### Docs

- `server/documentation/` restructured as an mdBook (pages under `docs/`, `nav.yml`, `book.toml`, `SUMMARY.md`, `doc-theme` submodule).
- Authentication flows doc extended to cover AppRole (Flow 5), Kubernetes (Flow 6), and token self-service (Flow 7).
- OpenAPI fixes: `secret_id` removed from `AppRoleLoginRequest.required`; `expected_issuer`/`bound_audiences` added to `K8sRoleRequest`; `/v1/auth/` paths corrected to `/auth/`.

### CI

- Added `.github/dependabot.yml` for weekly admin-ui npm updates.
- Added `verify_running_ui.sh`, admin-UI verification steps in `packaging-tests.yml`, and asset checks in DEB/RPM smoke tests.
- Added `build_admin_ui()` to `package_common.sh`; updated pnpm store hashes for all platforms; improved `test_docker_image.sh`.

### Security

- Ephemeral TLS certificate generation at container startup removes the private key that was previously baked into the Docker image.

## [0.2.1] - 2026-07-16

## Bug Fixes

- **`create_userpass` endpoint now hashes the password before storage**: previously the
  plaintext password bytes sent by the client were stored verbatim in the database, while
  `validate_userpass` compared the stored value against an Argon2 hash of the incoming
  password — causing all username/password logins for API-created credentials to fail.
  The endpoint now calls `hash_password_with_argon2` before passing the record to the
  database layer.

- **`update_userpass` endpoint now hashes the new password before storage**: same root
  cause as above. If the client sends non-empty password bytes (password reset), they are
  hashed before storage. If the client sends `password: []` (roles/flags-only update, the
  common case since GET always returns an empty password field), the existing hash is
  preserved so that authentication continues to work.

## Testing

- Added `test_create_userpass_then_authenticate` regression test: creates credentials via
  the HTTP endpoint with plaintext password bytes and asserts that a subsequent login with
  the same password succeeds.

- Added `test_update_userpass_then_authenticate` regression test: covers password update
  (old password rejected, new password accepted) and roles-only update (empty password
  field preserves existing hash and authentication continues to work).

- Updated all test helpers that built `UserPass` structs for HTTP API calls
  (`helpers::create_userpass`, `make_expired_userpass`) to send plaintext bytes instead of
  pre-hashed values, matching the intended client contract.

## [0.2.0] - 2026-07-14

### Bug Fixes

- `server/src/database/impls/{postgres,mysql}.rs`: fix a column-name mismatch in
  `get_admin` and `list_admins` where the row was read with
  `try_get("client_certificate")` while the `SELECT` projects the `certificate`
  column, causing a runtime "column not found" error that blocked admin lookups
  and session validation on PostgreSQL and MySQL backends (SQLite was unaffected).

## [0.1.0] - 2026-07-10

### 🚀 Features

- Add first version of the Cosmian Authentication Verifier with main features:
  - **Realm management** — isolated authentication domains, each with its own allowed
    auth methods, session lifetime, and TOTP configuration
  - **Username / password authentication** — Argon2id password hashing, per-realm
    allow-expired-passwords policy
  - **JWT / OIDC authentication** — JWKS validation against multiple IdPs per realm,
    configurable audience and auto-refreshing key cache
  - **mTLS client-certificate authentication** — EC P-256 client certificates verified
    during TLS handshake
  - **Two-factor authentication (TOTP)** — per-realm TOTP configuration (algorithm,
    time step), generate / verify / disable enrollment flow, TOTP challenge step in
    the login flow
  - **Server-side session management** — opaque `_ea_` session cookie, session
    validation endpoint (`GET /sessions/{id}`), per-realm and per-user bulk revocation,
    stale-session background collector
  - **Role-based claims** — roles stored per user credential, surfaced in the JWT
    issued at login
  - **Two-tier administration model** — super admins administer all realms; realm
    admins are scoped to their own realms with exclusive-ownership enforcement
  - **Multiple database backends** — SQLite, PostgreSQL, MySQL (runtime selection via
    configuration)
  - **Multiple session-store backends** — SQLite, PostgreSQL, MySQL, Redis
  - **Admin UI** — React / Ant Design web application for managing realms, credentials,
    admins, and sessions
