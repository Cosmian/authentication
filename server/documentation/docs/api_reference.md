# API Reference

Complete reference for all HTTP endpoints exposed by the Authentication Verifier.

All endpoints are served over **HTTPS only**. The base URL is `https://{host}:{port}`.

---

## Table of Contents

- [Public Endpoints](#public-endpoints)
- [Authentication — Login and Session Claims](#authentication--login-and-session-claims)
  - [`POST /certify`](#post-certify)
- [SAML 2.0 Single Sign-On](#saml-20-single-sign-on)
- [Session Management](#session-management)
- [Machine Authentication (AppRole / Kubernetes / Token)](#machine-authentication-approle--kubernetes--token)
- [Realm Administration](#realm-administration)
- [Admin Administration](#admin-administration)
- [Credential Management](#credential-management)
- [TOTP Management](#totp-management)
- [Common Response Codes](#common-response-codes)
- [Authentication for Admin Endpoints](#authentication-for-admin-endpoints)
- [Data Types](#data-types)

---

## Public Endpoints

No authentication required.

### `GET /public/version`

Returns the server version string.

#### Response

```text
HTTP/1.1 200 OK
Content-Type: text/plain

"0.1.2"
```

---

### `GET /.well-known/jwks.json`

Returns the JSON Web Key Set containing the server's public key(s) for JWT signature verification.

> **Note:** Only available in test builds. Production deployments expose JWKS through the Identity Provider's own JWKS endpoint.

#### Response

```json
{
  "keys": [
    {
      "kty": "EC",
      "crv": "P-256",
      "x": "...",
      "y": "...",
      "use": "sig"
    }
  ]
}
```

---

### `GET /.well-known/certify-ca/{realm_id}`

Returns the self-signed certificate of the realm's `POST /certify` CA, PEM
(`application/pem-certificate-chain`). This certificate, or its public key, is the realm's
trust anchor: a relying party pins it beforehand and verifies the realm's certificates
against it alone.

Each realm has its own ECDSA P-384 key pair, and every signature uses `ecdsa-with-SHA384`.
The CA (`CN=<realm_id>`, `CA:TRUE, pathlen:0`, `keyCertSign, cRLSign`, valid from
2026-01-01 to 9999-12-31) is derived from the `master_key` of `[certificate_ca_params]` and
the realm ID, so it is the same on every call, restart and replica, and nothing is stored.
A realm deleted and then recreated with the same ID gets the same CA back, which still
verifies the certificates issued before, until they expire: do not reuse a realm ID. Replacing
the master key replaces every realm's CA; use one master key per environment. The server
keeps no revocation list. A realm whose ID exceeds 64 characters, the bound of a
`commonName`, has no CA: both this endpoint and `POST /certify` answer 500 for it.

**Response — `404 Not Found`** — no such realm.

**Response — `500 Internal Server Error`** — no `[certificate_ca_params]` on this server.

---

## Authentication — Login and Session Claims

### `POST /login?realm={realm_id}`

Authenticate a client and issue a session cookie. The authentication method is determined by the `Authorization` header or the request body.

**Authentication methods:**

| Method             | How to supply credentials                          |
| ------------------ | -------------------------------------------------- |
| Username/Password  | `Authorization: Basic <base64(username:password)>` |
| JWT Bearer         | `Authorization: Bearer <jwt_token>`                |
| Client Certificate | Client certificate in TLS handshake                |

#### Request body (optional — TOTP code, new password)

```json
{
  "totp_code": "482913",
  "new_password": "a-new-password"
}
```

| Field          | Type               | Description                                                                                                  |
| -------------- | ------------------ | ------------------------------------------------------------------------------------------------------------ |
| `totp_code`    | `String` \| `null` | TOTP verification code for 2FA step                                                                          |
| `new_password` | `String` \| `null` | New password, sent after the server answered `ChangePassword`. At least 12 characters, not `change_me`, different from the current password; otherwise `400`. |

**Response — `200 OK`**

```json
{
  "next_step": "Authenticated",
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

Set-Cookie header: `_ea_=<cookie_string>; HttpOnly; Secure; SameSite=Strict`

| Field        | Type                                                        | Description                                                 |
| ------------ | ----------------------------------------------------------- | ----------------------------------------------------------- |
| `next_step`  | `"Authenticated"` \| `"TotpRequired"` \| `"ChangePassword"` | What the client should do next                              |
| `session_id` | `String` \| `null`                                          | UUID of the new session (only present when `Authenticated`) |

**Response — `200 OK` with `"next_step": "ChangePassword"`** — the password is right but must be changed (`change_password` is set, and the realm does not allow expired passwords; realm `_` never does). **No session is opened** and no cookie is set. Re-submit the request, with the same credentials, with `new_password`: the password is replaced and the session opened. When TOTP applies, the code is checked first.

**Response — `429 Too Many Requests`** — the per-IP limit, or the per-account backoff after repeated failures (with a `Retry-After` header), applies. See [Login Protection](server_configuration.md#login-protection).

**Response — `401 Unauthorized`** — credentials invalid or missing.

**Response — `200 OK` with `"next_step": "TotpRequired"`** — primary credentials valid but TOTP code is required. Re-submit the request with `totp_code`.

---

### `GET /whoami?realm={realm_id}`

Returns the JWT claims for the currently authenticated session.

**Authentication:** Session cookie (`_ea_` cookie).

**Response — `200 OK`**

```json
{
  "iss": "auth-auth",
  "sub": "alice",
  "aud": ["my-service"],
  "exp": 1745000000,
  "iat": 1744996400,
  "as_as": "up",
  "as_rid": "my-service"
}
```

See [Data Types — ClientClaims](#clientclaims) for the full field reference.

**Response — `401 Unauthorized`** — no valid session cookie.

---

### `POST /certify`

Certify a verification (public) key under the identity of the currently authenticated
session. Returns a standard X.509 v3 certificate issued by the session realm's CA (see
[`GET /.well-known/certify-ca/{realm_id}`](#get-well-knowncertify-carealm_id)). The
certificate contains only standard X.509 fields, so a relying party verifies it like any
other certificate.

The certificate carries no realm field: the realm is the issuing CA. A relying party
establishes it by verifying the certificate against that realm's CA certificate, pinned
beforehand. It must never read the realm from the issuer name or from a subject attribute:
any CA can write `CN=<realm_id>`.

The server takes no proof that the caller holds the private key of `verification_key`: a
caller can have someone else's public key certified under its own identity. The certificate
therefore asserts `digitalSignature` only, not `nonRepudiation`. A relying party must not
attribute content to the certificate's subject on the signature alone: it obtains proof of
possession itself (for example by having the holder sign a challenge), or requires the
signed content to name the certificate or its subject.

**Authentication:** Session cookie (`_ea_` cookie). The realm and `sub` come from the
session, never from the request.

**Request body:**

```json
{
  "verification_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "claims": ["serialNumber", "email"],
  "exclude_sub": false
}
```

| Field               | Type     | Description |
| ------------------- | -------- | ----------- |
| `verification_key`  | `String` | PEM P-384 public key (`SubjectPublicKeyInfo`, `-----BEGIN PUBLIC KEY-----`) to certify, at most 8192 bytes. |
| `claims`            | `array`  | Optional, default `[]`. Standard attributes to write (see the table below), each from the session's [extra claim](#userpass) of the same name. Only attributes whose claim is present in the session are written; nothing is by default. |
| `exclude_sub`       | `bool`   | Optional, default `false`. Leave `sub` out of the certificate. Requires at least one listed claim actually present in the session, since a certificate must identify its holder. |

The request chooses which attributes to fill, never which claim fills them: an attribute
always takes the extra claim of its own name, so the realm admin, who sets the extra claims,
decides what each attribute says.

| Attribute (= claim name) | Written to                                  | Max length |
| ------------------------ | ------------------------------------------- | ---------- |
| `organizationName`       | subject DN `O` (2.5.4.10)                   | 64         |
| `title`                  | subject DN `title` (2.5.4.12)               | 64         |
| `givenName`              | subject DN `givenName` (2.5.4.42)           | 32768      |
| `surname`                | subject DN `SN` (2.5.4.4)                   | 32768      |
| `pseudonym`              | subject DN `pseudonym` (2.5.4.65)           | 128        |
| `serialNumber`           | subject DN `serialNumber` (2.5.4.5), PrintableString | 64 |
| `email`                  | subjectAltName `rfc822Name`, RFC 5321 dot-atom mailbox | 255 |
| `uri`                    | subjectAltName `uniformResourceIdentifier`, absolute URI of RFC 3986 characters | 255 |

A claim value must be a JSON string or number (written as a string), non-empty, and within
the attribute's maximum length in characters (the upper bounds of RFC 5280 Appendix A for the
DN attributes). It must also be left unchanged by the RFC 4518 string preparation that DN
comparison applies, case folding aside: no control or formatting characters (such as
zero-width spaces, soft hyphens or bidi overrides), no whitespace other than U+0020, no
leading, trailing or repeated space, and in Unicode normalization form KC (so no full-width
letters, for example). The same holds for `sub` when it is the `CN`.

The certificate contains:

- **Subject:** the listed DN attributes, in the order of the table above, with `OU` after
  `O`, then `CN`. `OU` is the method the session authenticated with (`username-password`,
  `jwt`, `fido2`, `digital-credentials`, `client-certificate` or `saml`): the same `sub`
  authenticated by two methods is two identities, and gets two distinct subjects. `CN` is
  `sub` (64 characters at most). With `exclude_sub`, it is the hex SHA-256 of the certified
  key's DER `SubjectPublicKeyInfo`: no claim ever fills the `CN`. DN comparison ignores
  case: a username created through [`POST /realms/{realm_id}/userpass`](#post-realmsrealm_iduserpass)
  is lowercase ASCII, so two of them never give equal subjects, but a username created
  before that rule, and the `sub` of the other methods (taken as the identity provider
  gives it), may differ from another only in case. A relying party that tells holders
  apart by subject must not rely on case.
- **Issuer:** the realm's CA (`CN=<realm_id>`).
- **Validity:** from 5 minutes before now (clock skew) to now plus the realm's
  `certificate_max_age_seconds`, capped at the CA's own expiry.
- **Serial number:** 128 random bits.
- **Extensions:**
  - `basicConstraints CA:FALSE` and `keyUsage digitalSignature` (both critical);
  - subject and authority key identifiers;
  - `subjectAltName`, when `email` or `uri` is written.

**Response — `200 OK`**

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "ca_certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
}
```

| Field            | Type     | Description |
| ---------------- | -------- | ----------- |
| `certificate`    | `String` | The issued certificate, PEM |
| `ca_certificate` | `String` | The realm's CA certificate that issued it, PEM (the same as `/.well-known/certify-ca/{realm_id}`; take the anchor from there, not from this response) |

**Response — `400 Bad Request`** in any of these cases:

- `verification_key` is empty, longer than 8192 bytes, or not a PEM P-384
  `SubjectPublicKeyInfo`;
- `claims` names something other than an attribute of the table above;
- a claim value is not a string or a number, or doesn't fit its attribute;
- `sub` is longer than 64 characters or breaks the value rules above, without `exclude_sub`;
- `exclude_sub: true` while no listed claim is present in the session.

**Response — `401 Unauthorized`** — no valid session cookie.

**Response — `500 Internal Server Error`** — no `[certificate_ca_params]` on this server.

---

## SAML 2.0 Single Sign-On

Browser endpoints of the SAML Service Provider. They exist only on servers built with the
`saml` feature and configured with `[saml_sp_params]`; otherwise they return `404`. See
[SAML 2.0 single sign-on](saml.md) for setup and the validation rules.

### `GET /saml/{realm_id}/login`

Start a login at the realm's IdP. Meant to be opened by the browser, not called by API clients.

| Query parameter | Required | Description |
|-----------------|----------|-------------|
| `return_to` | No | Where the browser goes after login: an `https` URL under one of the realm's `allowed_return_origins`. Defaults to `default_return_url`. |

**Response — `302 Found`** — `Location` is the IdP sign-in URL carrying a signed `AuthnRequest`
(HTTP-Redirect binding) whose `RelayState` is the request ID. Also sets
`_ea_saml=<request ID>; Secure; HttpOnly; SameSite=None; Path=/; Max-Age=600`.

**Response — `400 Bad Request`** — unknown realm, realm without SAML, or `return_to` not allowed.

---

### `POST /saml/{realm_id}/acs`

Assertion Consumer Service: the IdP's response arrives here through the browser (HTTP-POST
binding, `application/x-www-form-urlencoded`).

| Form field | Description |
|------------|-------------|
| `SAMLResponse` | Base64-encoded SAML `<Response>` |
| `RelayState` | The request ID from the login redirect; must equal the `_ea_saml` cookie |

**Response — `200 OK`** — an HTML page sending the browser on to the login's return URL, with
`Set-Cookie: _ea_=<cookie_string>; HttpOnly; Secure; SameSite=Strict` (auth scheme `sa`) and
the `_ea_saml` cookie cleared.

**Response — `400 Bad Request`** — unknown realm or realm without SAML.

**Response — `401 Unauthorized`** — `"SAML error: <reason>"`: the login wasn't started from
this browser, the request is unknown, expired or already used, or the response fails
validation.

---

### `GET /saml/{realm_id}/metadata`

This server's SAML 2.0 SP metadata for the realm (entity ID, ACS URL, NameID format, signing
certificate, `AuthnRequestsSigned="true"`), to import into the IdP.

**Response — `200 OK`** — `Content-Type: application/samlmetadata+xml`.

**Response — `400 Bad Request`** — unknown realm or realm without SAML.

---

## Session Management

Every `/sessions` call needs a valid `_ea_` cookie. A caller reaches its **own** sessions (same realm and username, any auth scheme); admins also reach the sessions of the realms they may manage (a realm admin its own realms, the super admin `_` and the realms that have no admin of their own yet). A session the caller may not access is reported as not found, and a refused call returns `403`. `session_id` is the SHA-256 (hex) of the `_ea_` cookie value, and the cookie value itself is never returned.

### `GET /sessions/{session_id}`

Retrieve session data by session ID. Returns `null` (not an error) when the session does not exist, has expired, or is not one the caller may access.

**Response — `200 OK`** (session found)

```json
{
  "session_id": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "realm_id": "my-service",
  "username": "alice",
  "auth_scheme": "up",
  "max_age_seconds": 3600,
  "max_stale_age_seconds": 1800,
  "created_at": 1744996400
}
```

**Response — `200 OK`** (session not found)

```json
null
```

---

### `POST /sessions/{session_id}`

Retrieve session data and optionally apply a bulk logout action in the same request.

#### Request body

```json
{
  "authenticated_clients": [
    { "username": "alice", "auth_scheme": "UsernamePassword" }
  ],
  "sessions_action": "LogoutOtherSessions"
}
```

| Field                   | Type                                                       | Description                            |
| ----------------------- | ---------------------------------------------------------- | -------------------------------------- |
| `authenticated_clients` | `AuthenticatedClientScheme[]`                              | Clients whose sessions may be affected |
| `sessions_action`       | `"LogoutOtherSessions"` \| `"LogoutAllSessions"` \| `null` | Action to perform alongside the lookup |

**`sessions_action` values:**

| Value                   | Effect                                                                                                              |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `"LogoutOtherSessions"` | Delete all sessions for the given clients **except** the queried one                                                |
| `"LogoutAllSessions"`   | Delete **all** sessions for the given clients (including the queried one); session data is returned before deletion |

**Response — `200 OK`** — same shape as `GET /sessions/{id}`.

---

### `POST /sessions/realms/{realm_id}/clients`

Return all session IDs for a set of authenticated clients in a realm. Admins of the realm may ask for any client; everybody else only for their own username (`403` otherwise).

#### Request body

```json
[
  { "username": "alice", "auth_scheme": "UsernamePassword" },
  { "username": "alice", "auth_scheme": "Jwt" }
]
```

**Response — `200 OK`**

```json
{
  "session_ids": [
    "550e8400-e29b-41d4-a716-446655440000",
    "660f9511-f3ac-52e5-c827-557766551111"
  ]
}
```

---

### `DELETE /sessions`

Delete sessions by ID. Every session must be the caller's own or belong to a realm the caller administers; otherwise the request is refused with `403` and nothing is deleted.

#### Request body

```json
{
  "session_ids": [
    "550e8400-e29b-41d4-a716-446655440000"
  ]
}
```

**Response — `204 No Content`** — empty body.

---

### `DELETE /sessions/expired`

Delete all expired sessions from the session store. Super admins only.

**Response — `204 No Content`** — empty body.

---

### `DELETE /sessions/realms/{realm_id}`

Delete all sessions for a given realm (administrative bulk logout). Admins of that realm only.

**Response — `204 No Content`** — empty body.

---

## Machine Authentication (AppRole / Kubernetes / Token)

Endpoints for machine-to-machine authentication. These sit under the `/auth/` prefix. Login endpoints are **unauthenticated** (the credential is the request body). Role management endpoints require a super admin session cookie. Token self-service endpoints require a valid `X-Vault-Token` header.

For complete request/response examples and field descriptions see [app_auth_api.md](app_auth_api.md).

### `POST /v1/auth/approle/login`

Exchange a `role_id` + `secret_id` pair for an opaque app token. Also accepts `PUT` (SPIRE compatibility).

#### Request body

```json
{
  "role_id": "a5d7e2f1-0c3b-4a8d-9e6f-1234567890ab",
  "secret_id": "b7c4e9d2-1a2b-4c3d-8e5f-fedcba987654"
}
```

`secret_id` is optional when the role has `bind_secret_id: false`.

#### Response — `200 OK`

```json
{
  "auth": {
    "client_token": "hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob",
    "renewable": true,
    "lease_duration": 3600,
    "policies": ["default"],
    "metadata": { "role_name": "spire-server" }
  }
}
```

**Error responses:** `400 Bad Request` (invalid role_id or secret_id), `403 Forbidden` (secret_id exhausted).

---

### `POST /auth/approle/role/{name}`

Create or update an AppRole role. Requires admin session cookie.

#### Path parameter

`name` — role name (unique identifier for this role)

#### Request body

```json
{
  "token_ttl": 3600,
  "secret_id_ttl": 86400,
  "token_policies": ["default"],
  "bind_secret_id": true
}
```

| Field            | Type    | Default | Description |
|------------------|---------|---------|-------------|
| `token_ttl`      | integer | 3600    | Token lifetime in seconds |
| `secret_id_ttl`  | integer | 0       | Secret ID lifetime in seconds; `0` = no expiry |
| `token_policies` | array   | `[]`    | Policies attached to every issued token |
| `bind_secret_id` | boolean | true    | If `false`, login succeeds with `role_id` alone |

**Response — `204 No Content`**

---

### `GET /auth/approle/role/{name}/role-id`

Read the stable `role_id` for a role. Requires admin session cookie.

#### Response — `200 OK`

```json
{ "data": { "role_id": "a5d7e2f1-0c3b-4a8d-9e6f-1234567890ab" } }
```

---

### `POST /auth/approle/role/{name}/secret-id`

Generate a new `secret_id` for a role. Requires admin session cookie.

#### Request body

```json
{ "ttl": 0, "num_uses": 1 }
```

| Field      | Type    | Default | Description |
|------------|---------|---------|-------------|
| `ttl`      | integer | 0       | Per-secret-ID TTL override in seconds; `0` = use role default |
| `num_uses` | integer | 0       | Max login uses; `0` = unlimited |

#### Response — `200 OK`

```json
{
  "data": {
    "secret_id": "b7c4e9d2-1a2b-4c3d-8e5f-fedcba987654",
    "secret_id_accessor": "9f8e7d6c-5b4a-3c2d-1e0f-abcdef012345"
  }
}
```

Save the `secret_id` — it cannot be retrieved again. Use the `secret_id_accessor` to destroy it without knowing the value.

---

### `POST /auth/approle/role/{name}/secret-id/destroy`

Invalidate a `secret_id` by its accessor. Requires admin session cookie.

#### Request body

```json
{ "secret_id_accessor": "9f8e7d6c-5b4a-3c2d-1e0f-abcdef012345" }
```

**Response — `204 No Content`**

---

### `DELETE /auth/approle/role/{name}`

Delete a role and all its secret IDs (cascade). Requires admin session cookie.

**Response — `204 No Content`**

---

### `GET /auth/approle/role?list=true`

List all AppRole role names. Requires admin session cookie.

#### Response — `200 OK`

```json
{ "data": { "keys": ["spire-server", "mistral-agents"] } }
```

---

### `POST /v1/auth/kubernetes/login`

Exchange a Kubernetes service-account JWT for an app token.

#### Request body

```json
{
  "role": "my-k8s-role",
  "jwt": "<service-account JWT from /var/run/secrets/kubernetes.io/serviceaccount/token>"
}
```

#### Response — `200 OK`

```json
{
  "auth": {
    "client_token": "hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob",
    "renewable": true,
    "lease_duration": 3600,
    "policies": [],
    "metadata": {}
  }
}
```

**Error responses:** `400 Bad Request` (invalid JWT or role), `403 Forbidden` (SA name / namespace not in allow-list).

---

### `POST /auth/kubernetes/role/{name}`

Create or update a Kubernetes auth role. Requires admin session cookie.

#### Request body

```json
{
  "jwks_url": "https://kubernetes.default.svc/.well-known/jwks.json",
  "bound_service_account_names": ["my-app"],
  "bound_service_account_namespaces": ["production"],
  "token_ttl": 3600
}
```

| Field | Type | Description |
|-------|------|-------------|
| `jwks_url` | string | URL of the Kubernetes JWKS endpoint |
| `bound_service_account_names` | array | Allowed SA names; `["*"]` = any |
| `bound_service_account_namespaces` | array | Allowed namespaces; `["*"]` = any |
| `token_ttl` | integer | Token lifetime in seconds |
| `expected_issuer` | string (optional) | If set, validates JWT `iss` claim |
| `bound_audiences` | array (optional) | If set, validates JWT `aud` claim |

**Response — `204 No Content`**

---

### `DELETE /auth/kubernetes/role/{name}`

Delete a Kubernetes role. Requires admin session cookie.

**Response — `204 No Content`**

---

### `GET /v1/auth/token/lookup-self`

Validate an app token and return its metadata.

#### Request header

```http
X-Vault-Token: hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob
```

#### Response — `200 OK`

```json
{
  "data": {
    "id": "hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob",
    "entity_id": "spire-server",
    "policies": ["default"],
    "renewable": true,
    "ttl": 3541,
    "creation_time": 1753670400
  }
}
```

**Error response:** `403 Forbidden` — token missing, invalid, expired, or revoked.

---

### `POST /v1/auth/token/renew-self`

Extend a renewable token's TTL back to its configured `lease_duration`.

#### Request header

```http
X-Vault-Token: hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob
```

#### Response — `200 OK`

```json
{
  "auth": {
    "client_token": "hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob",
    "renewable": true,
    "lease_duration": 3600,
    "policies": ["default"],
    "metadata": {}
  }
}
```

**Error response:** `403 Forbidden` — token not found, expired, or not renewable.

---

### `POST /v1/auth/token/revoke-self`

Immediately invalidate the current token.

#### Request header

```http
X-Vault-Token: hvs.AAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob
```

**Response — `204 No Content`**

---

## Realm Administration

Realm CRUD endpoints live under `/admins/realms`. Creating, updating, and deleting realms requires **super admin** privileges. Listing and getting a single realm is accessible to any authenticated admin (filtered to their administered realms).

### `POST /admins/realms`

Create a new realm. Super admin only. The realm ID must be non-empty and use only ASCII
letters, digits, `_` and `-`.

#### Request body

```json
{
  "id": "my-service",
  "auth_params": {
    "username_password_params": {
      "allow_expired_passwords": false
    }
  },
  "session_max_age_seconds": 3600,
  "session_max_stale_age_seconds": 1800
}
```

**Response — `201 Created`** — created `Realm` object.

**Response — `400 Bad Request`** — invalid realm ID.

**Response — `409 Conflict`** — realm ID already exists.

---

### `GET /admins/realms/{realm_id}`

Retrieve a realm by ID. Realm admins may only retrieve realms they administer.

**Response — `200 OK`**

```json
{
  "id": "my-service",
  "auth_params": { "username_password_params": { "allow_expired_passwords": false } },
  "session_max_age_seconds": 3600,
  "session_max_stale_age_seconds": 1800
}
```

**Response — `404 Not Found`** — realm does not exist.

---

### `PUT /admins/realms/{realm_id}`

Replace a realm's configuration. An admin of the realm, or a super admin while the realm has no admin of its own. Returns the updated realm.

#### Request body — same shape as `POST /admins/realms`

**Response — `200 OK`** — updated `Realm` object.

---

### `DELETE /admins/realms/{realm_id}`

Delete a realm and all associated data. An admin of the realm, or a super admin (always, even when the realm has its own admins).

**Response — `204 No Content`** — empty body.

---

### `GET /admins/realms`

List all realms. Super admins see all realms; realm admins see only their administered realms.

**Response — `200 OK`**

```json
[
  {
    "id": "_",
    "auth_params": {},
    "session_max_age_seconds": 3600,
    "session_max_stale_age_seconds": 3600
  },
  {
    "id": "my-service",
    ...
  }
]
```

---

### `GET /admins/userpass`

List all username/password credentials across every realm. Super admin only.

**Response — `200 OK`** — array of `UserPass` objects. The `password_hash` field is always returned as an empty string.

---

## Admin Administration

### `POST /admins`

Create a new `Admin` record. Super admins may create any admin. Realm admins may create an admin only if every realm in the new admin's `realms` list is one they administer.

A `userpass` may only name a login the caller manages (the [`_` login rule](authorization_and_administration.md#the-_-login-rule): every admin already using it, or a super admin when none does) and that no other admin is linked to (`409`). A `jwt`, `fido2` or `client_certificate` already used by another admin is refused: `403` if the caller does not manage that admin, else `409`. Anything in `totp_*` is ignored: 2FA is enabled through the TOTP endpoints only.

#### Request body

```json
{
  "id": "bob",
  "realms": ["my-service"],
  "userpass": "bob",
  "jwt": null,
  "fido2": null,
  "digital_credentials": null,
  "client_certificate": null
}
```

| Field                 | Type               | Description                                                |
| --------------------- | ------------------ | ---------------------------------------------------------- |
| `id`                  | `String`           | Unique user identifier                                     |
| `realms`              | `String[]`         | Realms this user administers. Use `["_"]` for super admin. |
| `userpass`            | `String` \| `null` | Username of the admin's `_` login (see above)              |
| `jwt`                 | `String` \| `null` | JWT subject identifier                                     |
| `fido2`               | `String` \| `null` | FIDO2 identifier (future)                                  |
| `digital_credentials` | `Object` \| `null` | Key-value map of digital credential identifiers (future)   |
| `client_certificate`  | `String` \| `null` | Client certificate identifier                              |
| `totp_enabled`        | `bool` \| `null`   | Read-only: whether TOTP is active. Ignored in request bodies. The TOTP secret is never returned. |

**Response — `201 Created`** — created `Admin` object.

---

### `GET /admins/{admin_id}`

Retrieve an admin by ID.

**Response — `200 OK`** — `Admin` object.

**Response — `404 Not Found`** — admin does not exist.

---

### `PUT /admins/{admin_id}`

Replace an admin record. Returns the updated admin.

#### Request body — same shape as `POST /admins`

**Response — `200 OK`** — updated `Admin` object.

---

### `DELETE /admins/{admin_id}`

Delete an admin record.

**Response — `204 No Content`** — empty body.

---

### `GET /admins`

List admins. A super admin gets every admin; a realm admin gets the admins whose realms it all administers (itself included).

**Response — `200 OK`** — array of `Admin` objects.

---

### `PUT /admins/{admin_id}/realms/{realm_id}`

Add a realm to an admin's `realms` list. Only this membership is written, so concurrent calls changing the memberships of one admin all take effect.

**Response — `200 OK`** — the `Admin` object as stored after the change.

**Response — `409 Conflict`** — the admin or the realm was deleted while the request ran.

---

### `DELETE /admins/{admin_id}/realms/{realm_id}`

Remove a realm from an admin's `realms` list. Only this membership is deleted, like in the `PUT` above.

**Response — `200 OK`** — the `Admin` object as stored after the change.

---

## Credential Management

All `/realms/{realm}` endpoints require a valid session from a user who administers the given realm (see [authorization_and_administration.md](authorization_and_administration.md)).

### `POST /realms/{realm_id}/userpass`

Create a username/password credential in a realm.

#### Request body

```json
{
  "realm": "my-service",
  "username": "alice",
  "password_hash": "",
  "password_input": { "plaintext": "secret" },
  "change_password": false,
  "roles": ["CryptoOfficer"],
  "extra_claims": { "as_registrant": "acme-corp" }
}
```

| Field              | Type               | Description                                                                                                                                  |
| ------------------ | ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `realm`            | `String`           | Realm ID (must match path parameter)                                                                                                          |
| `username`         | `String`           | Credential username: lowercase ASCII letters, digits and `._@+-` only, so that two usernames of a realm never differ only in case. Rejected with `400` otherwise. |
| `password_hash`    | `String`           | Server-computed stored password hash (a PHC string). Ignored on input — use `password_input` instead. Always empty in responses.              |
| `password_input`   | `object` \| absent | How to set the password: `{ "plaintext": "<password>" }`, hashed with Argon2id by the server before storage; or `{ "hashed": "<PHC string>" }`, stored as-is — for provisioning a credential without ever sending its plaintext to this server, and must use exactly this server's own Argon2id cost parameters (`m=65536,t=3,p=4`). Rejected with `400` if it doesn't parse as PHC, isn't `argon2id`, or its cost parameters don't match exactly. Required on create.                            |
| `change_password`  | `bool`             | When `true`, the next login returns the `"ChangePassword"` next step (and opens no session) until the password is changed, unless the realm allows expired passwords |
| `roles`            | `String[]`         | Optional, default `[]`. RBAC roles assigned to this user, emitted in the session JWT's `roles` claim.                                         |
| `extra_claims`     | `object` \| `null` | Optional. Arbitrary extra claims merged into the session JWT on username/password login, and, when named like a certificate attribute (`email`, `serialNumber`, …), written into a [`POST /certify`](#post-certify) certificate that lists that attribute. Rejected with `400` if it also uses a reserved claim name, or if its serialized size exceeds 4 KiB. |

**Response — `201 Created`** — created `UserPass` object.

**Response — `400 Bad Request`** — `username` is empty or not made of lowercase ASCII
letters, digits and `._@+-`; or `password_input` or `extra_claims` is invalid (see above).

**Response — `409 Conflict`** — a credential for this `(realm, username)` already exists,
including on a byte-for-byte resubmission of the same data: telling the two cases apart
would require verifying the submitted password against the stored hash on this
unrate-limited, admin-authenticated endpoint, turning it into a password-guessing oracle.
Use `PUT /realms/{realm_id}/userpass/{username}` to update an existing credential.

---

### `GET /realms/{realm_id}/userpass`

List all credentials in a realm.

**Response — `200 OK`** — array of `UserPass` objects. The `password_hash` field is always empty.

---

### `GET /realms/{realm_id}/userpass/{username}`

Retrieve a single credential.

**Response — `200 OK`** — `UserPass` object. The `password_hash` field is always empty.

**Response — `404 Not Found`** — credential does not exist.

---

### `PUT /realms/{realm_id}/userpass/{username}`

Update a credential (typically to change the password or set `change_password`/`roles`).

#### Request body — same shape as `POST /realms/{realm}/userpass`

Omit `password_input` to keep the existing password unchanged and only apply
`roles`/`change_password`.

**Response — `200 OK`** — updated `UserPass` object.

---

### `DELETE /realms/{realm_id}/userpass/{username}`

Delete a credential.

**Response — `204 No Content`** — empty body.

---

## TOTP Management

See [two_factor_authentication.md](two_factor_authentication.md) for the full enrollment flow.

2FA exists only for **admin logins**, in realm `_`, and is stored on the admin record using the login. The caller must manage that login (the [`_` login rule](authorization_and_administration.md#the-_-login-rule)), otherwise `403`. In any other realm the three endpoints answer `400`.

### `POST /realms/{realm_id}/totp/generate`

Generate a TOTP secret for an admin login. The secret is **not stored** at this point — it is only persisted after a successful verification call.

**Query parameters:** `realm={realm_id}`

#### Request body

```json
{
  "username": "alice",
  "issuer": "My Application"
}
```

**Response — `200 OK`**

```json
{
  "secret_base32": "JBSWY3DPEHPK3PXP",
  "otpauth_url": "otpauth://totp/My%20Application:alice?secret=JBSWY3DPEHPK3PXP&issuer=My%20Application&algorithm=SHA1&digits=6&period=30"
}
```

---

### `POST /realms/{realm_id}/totp/verify`

Verify a TOTP code and enable TOTP for the user. Call this after `generate` to confirm the user has enrolled their authenticator app.

**Query parameters:** `realm={realm_id}`

#### Request body

```json
{
  "username": "alice",
  "token": "482913",
  "secret": "JBSWY3DPEHPK3PXP",
  "issuer": "My Application"
}
```

**Response — `200 OK`** — empty body. TOTP is now active for the user.

**Response — `400 Bad Request`** — TOTP token is invalid.

---

### `DELETE /realms/{realm_id}/totp/{username}`

Disable TOTP for a user.

**Query parameters:** `realm={realm_id}`

**Response — `200 OK`** — empty body.

---

## Common Response Codes

| Code                        | Meaning                                                                             |
| --------------------------- | ----------------------------------------------------------------------------------- |
| `200 OK`                    | Success                                                                             |
| `400 Bad Request`           | Malformed request body or invalid parameter                                         |
| `401 Unauthorized`          | Missing or invalid credentials                                                      |
| `403 Forbidden`             | Authenticated but not authorised (e.g., realm admin trying to modify another realm) |
| `404 Not Found`             | Resource does not exist                                                             |
| `409 Conflict`              | Resource already exists (duplicate ID)                                              |
| `500 Internal Server Error` | Unexpected server error                                                             |

---

## Authentication for Admin Endpoints

Admin endpoints (`/admins`, `/admins/realms`, `/realms`) require a valid session cookie obtained by logging into the `_` realm (super admin) or the target realm (realm admin).

```bash
# Log in as super admin
curl --cacert ca.cert.pem \
     -X POST "https://localhost:8443/login?realm=_" \
     -u "admin:password" \
     -c cookies.txt

# Use the session cookie for admin calls
curl --cacert ca.cert.pem \
     -b cookies.txt \
     https://localhost:8443/admins/realms
```

See [authorization_and_administration.md](authorization_and_administration.md) for the full authorization matrix.

---

## Data Types

### `Realm`

```json
{
  "id": "my-service",
  "auth_params": {
    "username_password_params": { "allow_expired_passwords": false },
    "jwt_params": {
      "idp_params": [
        {
          "jwt_issuer_uri": "https://accounts.google.com",
          "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
          "jwt_audience": "my-client-id.apps.googleusercontent.com"
        }
      ],
      "smallest_refresh_interval_seconds": 300
    },
    "totp_params": { "algorithm": "SHA1", "step": 30 }
  },
  "session_max_age_seconds": 3600,
  "session_max_stale_age_seconds": 1800
}
```

`auth_params.saml_params` (omitted when unset) enables SAML single sign-on; its fields are
described in [SAML 2.0 single sign-on](saml.md#step-2--configure-the-realm).

### `Admin`

```json
{
  "id": "alice",
  "realms": ["my-service"],
  "userpass": "alice",
  "jwt": null,
  "fido2": null,
  "digital_credentials": null,
  "client_certificate": null,
  "totp_enabled": false
}
```

`totp_enabled` is read-only; the TOTP secret and enrolment URL are never returned, and 2FA fields in request bodies are ignored.

### `UserPass`

```json
{
  "realm": "my-service",
  "username": "alice",
  "password_hash": "",
  "change_password": false,
  "roles": ["CryptoOfficer"],
  "extra_claims": { "as_registrant": "acme-corp" }
}
```

> The `password_hash` field is always returned as an empty string from GET endpoints, and
> `password_input` is never returned. Send `{ "plaintext": "<password>" }` or
> `{ "hashed": "<PHC string>" }` in `password_input` on create/update — see
> [`POST /realms/{realm_id}/userpass`](#post-realmsrealm_iduserpass).

### `SessionInfo`

```json
{
  "session_id": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "realm_id": "my-service",
  "username": "alice",
  "auth_scheme": "up",
  "max_age_seconds": 3600,
  "max_stale_age_seconds": 1800,
  "created_at": 1744996400
}
```

| Field         | Description                                                                                             |
| ------------- | ------------------------------------------------------------------------------------------------------- |
| `auth_scheme` | `"up"` username/password · `"jwt"` JWT · `"cc"` client cert · `"f2"` FIDO2 · `"dc"` digital credentials · `"sa"` SAML |

### `AuthenticatedClientScheme`

```json
{ "username": "alice", "auth_scheme": "UsernamePassword" }
```

`auth_scheme` values: `"UsernamePassword"`, `"Jwt"`, `"ClientCertificate"`, `"Fido2"`, `"DigitalCredentials"`, `"Saml"`

### `ClientClaims`

The JWT payload returned by `GET /whoami`:

| Claim    | Type       | Description                                                                                                          |
| -------- | ---------- | ---------------------------------------------------------------------------------------------------------------------- |
| `iss`    | `String`   | Issuer                                                                                                                |
| `sub`    | `String`   | Subject (authenticated username)                                                                                     |
| `aud`    | `String[]` | Audience list                                                                                                         |
| `exp`    | `i64`      | Expiration (Unix seconds)                                                                                             |
| `nbf`    | `i64`      | Not-before (Unix seconds)                                                                                             |
| `iat`    | `i64`      | Issued-at (Unix seconds)                                                                                              |
| `jti`    | `String`   | JWT ID                                                                                                                |
| `roles`  | `String[]` | RBAC roles (e.g. `["CryptoOfficer"]`), sourced from `UserPass.roles` for username/password sessions and from the realm's `role_attribute` for SAML sessions. Absent/empty means no roles (fail-closed in OPA). Empty for all other auth schemes. |
| `as_as`  | `String`   | Auth scheme used (`up`/`jwt`/`cc`/`f2`/`dc`/`sa`)                                                                     |
| `as_rid` | `String`   | Realm ID                                                                                                              |

Any keys from `UserPass.extra_claims` are also present as top-level claims for
username/password sessions, and the attributes mapped by the realm's `attribute_claim_map`
for SAML sessions.
