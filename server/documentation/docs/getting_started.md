# Getting Started

This guide walks through a first session with the Authentication Verifier using `curl` and the `auth_client` crate.

---

## Prerequisites

A running Authentication Verifier: follow [Installation](./installation.md) up to **7. Verify**. The commands below reuse its `ca.cert.pem` and the bootstrap admin password.

---

## 1. Log In as Super Admin

```bash
curl --cacert ca.cert.pem \
     -X POST "https://localhost:8443/login?realm=_" \
     -u "admin:$AUTH_BOOTSTRAP_ADMIN_PASSWORD" \
     -c cookies.txt \
     -v
```

A successful response returns HTTP `200` with:

```json
{
  "next_step": "Authenticated",
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

and sets the `_ea_` session cookie (stored in `cookies.txt`).

---

## 2. Create Your First Realm

With the admin session cookie:

```bash
curl --cacert ca.cert.pem \
     -X POST "https://localhost:8443/admins/realms" \
     -b cookies.txt \
     -H "Content-Type: application/json" \
     -d '{
       "id": "my-service",
       "auth_params": {
         "username_password_params": {
           "allow_expired_passwords": false
         }
       },
       "session_max_age_seconds": 3600,
       "session_max_stale_age_seconds": 1800
     }'
```

---

## 3. Create a Client Credential

```bash
# Create a username/password credential for "alice" in "my-service"
curl --cacert ca.cert.pem \
     -X POST "https://localhost:8443/realms/my-service/userpass" \
     -b cookies.txt \
     -H "Content-Type: application/json" \
     -d '{
       "realm": "my-service",
       "username": "alice",
       "password": [115,101,99,114,101,116],
       "change_password": false
     }'
```

> The `password` field is a JSON byte array of the UTF-8 encoded plaintext password. The server hashes it with Argon2id.

---

## 4. Authenticate as a Client

```bash
curl --cacert ca.cert.pem \
     -X POST "https://localhost:8443/login?realm=my-service" \
     -u "alice:secret" \
     -c client_cookies.txt
# → {"next_step":"Authenticated","session_id":"…"}
```

---

## 5. Validate the Session from Your API Server

In your API server code, use the `auth_client` crate:

```rust
use auth_client::{AuthClient, AuthClientScheme, SessionInfo};

let client = AuthClient::new(
    "https://localhost:8443",
    &std::fs::read_to_string("ca.cert.pem")?,
    AuthClientScheme::None,
)?;

// the user's _ea_ cookie value, forwarded to the Authentication Verifier
// (a caller only sees its own sessions); session_id = hex(sha256(cookie))
let response = client
    .get_raw_with_header(
        &format!("/sessions/{session_id}"),
        "Cookie",
        &format!("_ea_={cookie_value}"),
    )
    .await?;
let session: Option<SessionInfo> = response.json().await?;
match session {
    None    => { /* session not found or expired — return 401 */ }
    Some(s) => println!("Request from {} in realm {}", s.username, s.realm_id),
}
```

See [client_library.md](client_library.md) for the full API server integration guide.

---

## Next Steps

| Goal | Document |
|------|----------|
| Configure PostgreSQL / Redis backends | [Server Configuration](server_configuration.md) |
| Set up JWT / OAuth2 authentication | [Authentication Flows](authentication_flows.md) |
| Set up mTLS client certificates | [Authentication Flows](authentication_flows.md) |
| Enable TOTP two-factor authentication | [Two-Factor Authentication](two_factor_authentication.md) |
| Set up AppRole / Kubernetes machine auth | [AppRole, Kubernetes & Token Authentication](app_auth_api.md) |
| Understand session handling | [Session Management](session_management.md) |
| Set up realm admins | [Authorization and Administration](authorization_and_administration.md) |
| Use the full client library | [Client Library](client_library.md) |
