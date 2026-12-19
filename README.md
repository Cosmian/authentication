# authentication

`authentication` is a Rust workspace that provides:

- `auth_verifier`: a multi-realm authentication server supporting username/password, JWT/OIDC, mTLS, TOTP and SAML 2.0 single sign-on
- `auth_client`: a client library and shared types used to integrate with the server

## Documentation

Project documentation is in `server/documentation`:

- [Index](server/documentation/docs/index.md)
- [Getting Started](server/documentation/docs/getting_started.md)
- [API Reference](server/documentation/docs/api_reference.md)
- [Authentication Flows](server/documentation/docs/authentication_flows.md)
- [Session Management](server/documentation/docs/session_management.md)
- [Authorization and Administration](server/documentation/docs/authorization_and_administration.md)
- [Two-Factor Authentication](server/documentation/docs/two_factor_authentication.md)
- [Server Configuration](server/documentation/docs/server_configuration.md)
- [Client Library](server/documentation/docs/client_library.md)

## Build

From the workspace root:

```bash
# Build all workspace members
cargo build --workspace

# Build one crate
cargo build -p auth_verifier
cargo build -p auth_client
```

## Test

From the workspace root:

```bash
# Run all tests in the workspace
cargo test --workspace

# Run tests for a single crate
cargo test -p auth_verifier
cargo test -p auth_client
```

## Release

Releases are made with the **Release (Git-flow)** workflow (`.github/workflows/release.yml`, manual dispatch with `old-version` and `version`), which uses the `PAT_TOKEN` organization secret.

Before the first dispatch, consolidate the changelog on `develop`: fold `CHANGELOG/*.md` into the `## [X.Y.Z]` entry of `CHANGELOG.md` and delete the fragments. `develop` already holds a `## [0.6.0]` entry while `Cargo.toml` is at `0.5.0`, so the `0.6.0` release requires completing that entry and removing the fragments first; the workflow refuses to run otherwise. See "Releasing" in `AGENTS.md` for the full procedure.
