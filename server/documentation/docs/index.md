<!-- markdownlint-disable-next-line MD041 -->
<div class="ev-hero">
<p class="ev-eyebrow">Access control</p>

# Authentication Verifier

<p class="ev-lead">The Authentication Verifier handles many authentication methods while providing a simple and consistent interface for API servers to validate client sessions.</p>
<p class="ev-cta"><a class="ev-btn" href="getting_started.html">Get started</a><a class="ev-btn" href="https://eviden.com/en/contact/experts">Speak with an expert</a></p>
</div>

<p class="ev-eyebrow">Overview</p>

## Many ways to log in, one session check

The Authentication Verifier provides login mechanisms that issue a session cookie, which API servers then use to validate each incoming request. Clients authenticate in isolated realms, each with its own encryption key, session settings and allowed authentication methods.

Humans log in with a password and TOTP, a client certificate, an OpenID Connect token or SAML single sign-on; workloads use AppRole credentials or Kubernetes service-account tokens. Your API validates every session the same way, whatever the method.

<div class="ev-anim" data-product="auth" data-video-base="videos/"></div>

<p class="ev-eyebrow">Key features</p>

## What sets Authentication Verifier apart

<div class="ev-features">
<div class="ev-feature"><span class="ev-icon" data-icon="id"></span><h3>Many login methods</h3><p>Eight authentication methods are currently implemented.</p><ul class="ev-check"><li>Username and password (HTTP Basic Auth, Argon2id-hashed passwords)</li><li>OAuth2, OpenID Connect: JWT bearer token (RS256 / ES256, JWKS-based)</li><li>Client certificate (mTLS, EC P-256)</li><li>Two-factor authentication using TOTP (RFC 6238)</li><li>SAML 2.0 single sign-on</li><li>AppRole</li><li>Kubernetes service-account</li><li>Token self-service</li></ul></div>
<div class="ev-feature"><span class="ev-icon" data-icon="shield"></span><h3>Session validation for your APIs</h3><p>Once a client is authenticated, the server issues a session cookie that the client sends with each API request.</p><ul class="ev-check"><li>Your API validates the session cookie with the Authentication Verifier</li><li>The <a href="client_library.html"><code>auth_client</code> crate</a> provides session validation for API servers</li><li>Sessions are scoped to the realm the client logged into</li></ul></div>
<div class="ev-feature"><span class="ev-icon" data-icon="box"></span><h3>Machine identities</h3><p>Workloads authenticate without a password.</p><ul class="ev-check"><li>AppRole: <code>role_id</code> + <code>secret_id</code> exchanged for an opaque app token</li><li>Kubernetes service-account JWTs for workloads running inside a cluster</li><li>Token self-service: lookup, renew and revoke app tokens</li></ul></div>
<div class="ev-feature"><span class="ev-icon" data-icon="x"></span><h3>Cross-scheme logout</h3><p>Your API can list all active sessions of a client, whatever the authentication scheme, and revoke any of them.</p><ul class="ev-check"><li>Single active session enforcement</li><li>Security event response</li><li>Account takeover mitigation</li></ul></div>
</div>

<p class="ev-eyebrow">Benefits</p>

## Authentication that your APIs can trust

<div class="ev-benefits">
<div class="ev-benefit"><span class="ev-letter" aria-hidden="true">O</span><h3>One session check for every method</h3><p>Password, JWT, certificate, TOTP and SAML logins all end with the same session cookie.</p><ul class="ev-check"><li>Your API validates sessions one way, whatever the login method</li></ul></div>
<div class="ev-benefit"><span class="ev-letter" aria-hidden="true">Z</span><h3>Zero-trust APIs</h3><p>The API server validates every incoming request with the Authentication Verifier.</p><ul class="ev-check"><li>Revoked sessions are invalidated immediately</li><li>Clients of revoked sessions receive 401 on their next request</li></ul></div>
<div class="ev-benefit"><span class="ev-letter" aria-hidden="true">M</span><h3>Machines and humans alike</h3><p>People and workloads authenticate against the same server.</p><ul class="ev-check"><li>AppRole and Kubernetes service accounts for machines</li><li>Passwords, certificates, OpenID Connect and SAML for people</li></ul></div>
</div>

<p class="ev-eyebrow">Why Eviden</p>

## Why choose Authentication Verifier

<div class="ev-why">
<div><h3>Argon2id and RFC 6238</h3><p>Passwords are stored as Argon2id hashes, and two-factor authentication uses TOTP codes as defined in RFC 6238.</p></div>
<div><h3>Isolated realms</h3><p>Every authentication operation is scoped to a realm: an isolated authentication domain with its own encryption key, session settings and allowed authentication methods. Realm admins administer only their own realms.</p></div>
<div><h3>Works with Eviden KMS</h3><p>The Eviden KMS accepts Authentication Verifier tokens in its OPA-based <a href="../key_management_system/configuration/authorization/mode3.html">authorization mode 3</a>.</p></div>
</div>

<p class="ev-eyebrow">FAQ</p>

## Frequently asked questions

<div class="ev-faq">
<details><summary><span class="ev-faq__n">01</span><span>What is the Authentication Verifier?</span></summary><div class="ev-faq__a"><p>A server that handles many authentication methods while providing a simple and consistent interface for API servers to validate client sessions. After login, it issues a session cookie that API servers validate on each request.</p></div></details>
<details><summary><span class="ev-faq__n">02</span><span>Which authentication methods does it support?</span></summary><div class="ev-faq__a"><p>Currently implemented: username and password (Argon2id), OAuth2 / OpenID Connect JWT bearer tokens, client certificates (mTLS), TOTP two-factor authentication, SAML 2.0 single sign-on, AppRole, Kubernetes service accounts and token self-service.</p><p>Planned: OpenID4 Verifiable Proofs (decentralized identity), passwordless authentication (WebAuthn, hardware tokens), and two-factor authentication using WebAuthn, hardware tokens or OOB (SMS/Email).</p></div></details>
<details><summary><span class="ev-faq__n">03</span><span>How does an API validate a session?</span></summary><div class="ev-faq__a"><p>The client sends its session cookie with each request; the API server validates it with the Authentication Verifier, for example with the <a href="client_library.html"><code>auth_client</code> crate</a>. See <a href="session_management.html">Session management</a> for the validation strategies.</p></div></details>
<details><summary><span class="ev-faq__n">04</span><span>How do I force a user to log out everywhere?</span></summary><div class="ev-faq__a"><p>Call <code>POST /sessions/realms/{realm}/clients</code> to list the user's sessions across authentication schemes, then <code>DELETE /sessions</code> with the session IDs to revoke. Those clients receive 401 on their next request. See <a href="#cross-scheme-session-lookup-and-forced-logout">Cross-scheme session lookup and forced logout</a>.</p></div></details>
</div>

<p class="ev-eyebrow">Factsheet</p>

## At a glance

<div class="ev-factsheet">
<ul class="ev-check"><li><strong>Login methods</strong>: password, OpenID Connect JWT, mTLS, TOTP, SAML 2.0, AppRole, Kubernetes service accounts</li><li><strong>Session check</strong>: one session cookie, validated by your API on each request</li><li><strong>Isolation</strong>: realms with their own encryption key, session settings and methods</li><li><strong>Logout</strong>: list and revoke a user's sessions across every scheme</li></ul>
<p class="ev-cta"><a class="ev-btn" href="getting_started.html">Get started</a><a class="ev-btn" href="https://eviden.com/en/contact/experts">Speak with an expert</a></p>
</div>

<p class="ev-eyebrow">Discover</p>

## Other Eviden products

<div class="cards">
<a class="card" href="../key_management_system/index.html"><strong>Eviden KMS</strong><span>Open-source, scalable key management system, KMIP 1.x/2.x compliant</span></a>
<a class="card" href="../eviden_vm/index.html"><strong>Eviden VM</strong><span>Secure data in any running application in the cloud</span></a>
<a class="card" href="../eviden_ai/overview.html"><strong>Eviden AI</strong><span>Run AI models with built-in privacy and security features</span></a>
<a class="card" href="../eviden_enclave/overview.html"><strong>Eviden Enclave</strong><span>Protect algorithms and data in the cloud and on third-party premises</span></a>
<a class="card" href="../findex/index.html"><strong>Findex Server</strong><span>Run encrypted queries on an encrypted index</span></a>
<a class="card" href="../key_management_system/kms_clients/index.html"><strong>Eviden CLI</strong><span>Command-line interface for the KMS and Findex Server</span></a>
<a class="card" href="../encrypt/covercrypt.html"><strong>Covercrypt</strong><span>Post-quantum encryption with access policies and traceable keys</span></a>
</div>

## Documentation

<div class="cards">
<a class="card" href="installation.html"><strong>Installation</strong><span>This guide covers deploying the Authentication Verifier as a running service…</span></a>
<a class="card" href="getting_started.html"><strong>Getting started</strong><span>This guide walks through a first session with the Authentication Verifier…</span></a>
<a class="card" href="server_configuration.html"><strong>Server configuration</strong><span>The Authentication Verifier is configured entirely through a TOML file.</span></a>
<a class="card" href="authentication_flows.html"><strong>Authentication</strong><span>This document describes every authentication flow supported by the…</span></a>
<a class="card" href="authorization_and_administration.html"><strong>Authorization and administration</strong><span>This document explains Auth's two-tier authorization model, how super admins…</span></a>
<a class="card" href="client_library.html"><strong>Client library</strong><span>The auth_client crate provides an HTTP client and shared types for interacting…</span></a>
<a class="card" href="api_reference.html"><strong>API reference</strong><span>Complete reference for all HTTP endpoints exposed by the Authentication…</span></a>
</div>

## Introduction

The Authentication Verifier's **primary role** is to provide login mechanisms that issue a session cookie, which external Auth API servers then use to validate each incoming request.

The server manages client authentication in isolated realms. The following authentication methods are **currently implemented**:

- Username and password (HTTP Basic Auth, Argon2id-hashed passwords)
- OAuth2, OpenID Connect: JWT bearer token (RS256 / ES256, JWKS-based)
- Client certificate (mTLS, EC P-256)
- Two-factor authentication using TOTP (RFC 6238)
- **SAML 2.0 single sign-on** — browser login at the realm's enterprise identity provider (optional `saml` build feature)
- **AppRole** — machine-to-machine credentials; `role_id` + `secret_id` exchange for an opaque app token
- **Kubernetes service-account** — Kubernetes SA JWTs for workloads running inside a cluster
- **Token self-service** — lookup, renew, and revoke app tokens (all machine auth methods)

The following methods are **planned for future implementation**:

- Authentication using OpenID4 Verifiable Proofs (Decentralized Identity)
- Passwordless authentication (WebAuthn, Hardware Tokens)
- Two-factor authentication using WebAuthn, Hardware Tokens, or OOB (SMS/Email)

Once a client is authenticated, the server issues a session cookie which is returned to the client. This cookie is then used by the client to authenticate subsequent requests to an API server.
The API server validates the session cookie with the Authentication Verifier to ensure the client is authenticated.

> **Note on Users vs Clients:** `Admin` records (super admins and realm admins) are simply authenticated clients that also hold a `Admin` record granting them server-administration privileges. Every admin must still log in through the normal `/login` endpoint — there is no separate admin login path. A `Admin` record has no special meaning outside the Authentication Verifier's own administration APIs.

## Authentication Flow

```mermaid
sequenceDiagram
    participant Client
    participant AuthServer
    participant API
    participant Service

    Client->>AuthServer: 1. Authenticate (credentials)
    AuthServer->>AuthServer: 2. Validate Credentials
    AuthServer->>Client: 3. Session Cookie
    Client->>API: 4. API Request + Session Cookie
    API->>AuthServer: 5. Validate Session
    AuthServer->>API: 6. Session Valid
    API->>Service: 7. Call Service
    Service->>API: 8. Service Response
    API->>Client: 9. Response
```

**Flow Description:**

1. Client authenticates with one of the supported methods (username/password, JWT bearer, or client certificate)
2. Authentication server validates the provided credentials
3. Upon successful validation, session cookie is issued to the client
4. Client makes API request, including the session cookie
5. API server validates the session with Authentication Verifier
6. Authentication server confirms session is valid
7. API server calls the requested service
8. Service returns response to API server
9. API server returns final response to client

## Cross-Scheme Session Lookup and Forced Logout

Once a session has been validated on the Authentication Verifier, the API can use that session to query all active sessions belonging to the same client identity — regardless of which authentication scheme was used to create them. This enables scenarios such as enforcing a single active session, detecting concurrent logins from unexpected locations, or explicitly logging a client out from all other devices and methods.

The `POST /sessions/realms/{realm}/clients` endpoint accepts a list of `AuthenticatedClientScheme` entries — each combining a `username` with one of the supported authentication schemes (`up`, `jwt`, `cc`, `f2`, `dc`). It returns the matching session IDs across all those schemes. The API can then call `DELETE /sessions` with any subset of those IDs to selectively revoke them. These calls carry the *user's* `_ea_` cookie: a caller only reaches its own sessions, so acting on another user's sessions needs an admin session on `_` for that user's realm.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant API as Your API
    participant EA as Authentication Verifier
    participant SS as Session Store

    C->>API: GET /api/resource<br/>Cookie: _ea_=<encrypted_jwt>
    note over API: CookieAuthSameServer middleware<br/>validates cookie → ClientClaims{username, auth_scheme}

    API->>EA: POST /sessions/realms/{realm}/clients<br/>[{username, auth_scheme: "up"},<br/> {username, auth_scheme: "cc"},<br/> {username, auth_scheme: "jwt"}]
    note over EA: Query session store for all sessions<br/>matching any of the provided schemes
    EA->>SS: get_sessions_for_clients(realm, schemes)
    SS-->>EA: [session_id_A, session_id_B, session_id_C, …]
    EA-->>API: {"session_ids": ["session_id_A", "session_id_B", …]}

    note over API: API decides which sessions to keep<br/>(e.g. keep the current one, revoke all others)

    API->>EA: DELETE /sessions<br/>{"session_ids": ["session_id_B", "session_id_C"]}
    note over EA: Immediately invalidates the listed sessions
    EA->>SS: delete_sessions([session_id_B, session_id_C])
    SS-->>EA: OK
    EA-->>API: 200 OK

    API-->>C: 200 OK  {"data": …}
    note over C: Other sessions (other devices / schemes)<br/>are now invalidated — those clients<br/>will receive 401 on their next request
```

> **Typical use cases:**
>
> - **Single active session enforcement** — after a successful login, revoke all other sessions for the same user to prevent concurrent access.
> - **Security event response** — if anomalous activity is detected, revoke all sessions for a user across every authentication scheme in one call.
> - **Account takeover mitigation** — when a password or certificate change is detected, force re-authentication everywhere by revoking all existing sessions.

## Application Programming Interfaces (APIs)

The Authentication Verifier exposes a RESTful API.

The API is separated into 3 sections:

- the realm management API, open to super admins and, for their own realms, to realm admins,
- the admin management API, open to realm admins,
- and the authentication API, open to all clients.

Administrator clients authenticate against the special `_` realm. The API endpoint to authenticate is `/login?realm={realm}`.

---

## Terminology

| Term | Definition |
|------|------------|
| **Client** | Any entity that authenticates against `/login` and receives a session cookie: a human via browser, the Auth CLI, a machine/service account, etc. Represented in the code as `AuthenticatedClient` / `ClientClaims`. |
| **Admin** | An `Admin` database record representing an administrator account. Every `Admin` has a `realms` list that determines what it may administer. An `Admin` is always either a super admin or a realm admin — there are no non-admin `Admin` records. |
| **Super Admin** | An `Admin` whose `realms` list contains `"_"` (the `ADMIN_REALM`). Can administer every realm and every other `Admin` record. |
| **Realm Admin** | An `Admin` whose `realms` list contains one or more specific realm IDs (but not `"_"`). Can only administer the explicitly listed realms and the `Admin` records that belong exclusively to those realms. |
| **UserPass** | A credential record in the `userpass` table that stores an Argon2id-hashed password for a given username and realm. Referenced by `Admin.userpass` (a foreign key by username). |
| **Realm** | An isolated authentication domain with its own encryption key, session settings, and allowed authentication methods. The `_` realm is the administrative realm. |
| **Session** | A server-side record created on successful login, identified by a `session_id` and encrypted into the `_ea_` cookie. Scoped to the realm the client logged into. |

---

## Documentation Index

| Document | Description |
|----------|-------------|
| [Installation](installation.md) | Deploy the Authentication Verifier as a service: obtain the binary, TLS certificates, configuration file, first-admin bootstrap, running (foreground / systemd), and verification. |
| [Getting Started](getting_started.md) | First-run walkthrough: bootstrap, creating your first realm and user, verifying the setup. |
| [Server Configuration](server_configuration.md) | Complete reference for the `auth_verifier.toml` configuration file: TLS, database backends, session store, proxy, stale-session cleanup, and JWT signing keys. |
| [Authentication Flows](authentication_flows.md) | Sequence diagrams for every authentication method: username/password, JWT bearer, mTLS, TOTP, AppRole, Kubernetes service-account, and token self-service. Includes session lifecycle, endpoint reference tables, and a request-authentication decision flowchart. |
| [API Reference](api_reference.md) | Full HTTP endpoint reference: every route, request/response body schemas, status codes, and authentication requirements. |
| [Client Library](client_library.md) | How to use the `auth_client` crate in an API server: session validation, realm management, admin and credential management, TOTP management. |
| [Session Management](session_management.md) | Session lifecycle, validation strategies (cookie decryption, session endpoint, direct store query), session actions, stale-session cleanup. |
| [Two-Factor Authentication](two_factor_authentication.md) | TOTP implementation: module architecture, data model, enrollment flow (`POST /realms/{realm}/totp/generate` + `POST /realms/{realm}/totp/verify`), login-flow integration (`TotpRequired` step), disable endpoint (`DELETE /realms/{realm}/totp/{username}`), per-realm configuration (algorithm and time step), code path walkthrough, and security considerations. |
| [SAML 2.0 Single Sign-On](saml.md) | Enterprise single sign-on through the realm's SAML identity provider: build and SP signing key prerequisites, realm settings, IdP onboarding (SP metadata), the login flow, identity mapping, the security checks applied to every response, certificate rotation and troubleshooting. |
| [Authorization and Administration](authorization_and_administration.md) | The two-tier super admin / realm admin model, the exclusive-ownership rule, endpoint authorization matrix, how to bootstrap the first admin, how to create realm admins, and known caveats. |
| [AppRole, Kubernetes & Token Authentication](app_auth_api.md) | AppRole and Kubernetes service-account authentication, token self-service, database schema, and integration with the Cosmian KMS SPIRE crypto engines. |
