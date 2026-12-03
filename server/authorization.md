# Authorization Model

<!-- TODO(staleness): This file is not linked from documentation/index.md, AGENTS.md, or
     copilot-instructions.md and appears to be an orphaned duplicate of
     documentation/authorization_and_administration.md. It predates the "Reworked REST API"
     commit (df357f2) and the User->Admin rename (548c9c0): several paths below still used
     `/admin/realm*`, `/admins/admin/{id}`, `/admin/userpass`, and `POST /login/{realm}` from
     before those changes. Paths have been corrected here to match the current routes in
     server/src/server/auth_verifier.rs, but prefer documentation/authorization_and_administration.md
     as the source of truth and consider deleting this file to avoid future drift. -->

This document describes the two-tier authorization model for the authentication server.

> **Terminology:** A **client** is any entity that authenticates against `/login` (a human, a service, the CLI). A **`Admin` record** is an administrator account stored in the database — every `Admin` is either a super admin or a realm admin. See the [documentation index](documentation/index.md#terminology) for the full glossary.

---

## Concepts

### Super Admin

A **super admin** is a `Admin` record whose `realms` list contains the special sentinel value `"_"` (the `ADMIN_REALM` constant).

Super admins can perform **all** management operations: create, read, update, and delete realms and `Admin` records.

The initial super admin (seeded at first start) is the `Admin` record `admin` (`APP_REALM_ADMIN_USERNAME`), whose password comes from the `[bootstrap_admin]` setting or, without it, is generated and logged once (there is no default password).

```rust
pub fn is_super_admin(&self) -> bool {
    self.realms.contains(&ADMIN_REALM.to_string())  // ADMIN_REALM = "_"
}
```

### Realm Admin

A **realm admin** is a `Admin` record whose `realms` list contains one or more realm IDs (but not `"_"`). It may only administer the realms explicitly listed on the record.

The check is performed via:

```rust
pub fn can_administer_realm(&self, realm: &str) -> bool {
    self.realms.contains(&ADMIN_REALM.to_string())
        || self.realms.contains(&realm.to_string())
}
```

A super admin always satisfies `can_administer_realm` for any realm. It is a static hint that knows nothing about realm claims (a realm that has admins of its own): the handlers decide with the claim-aware `can_manage_realm` instead, see [authorization_and_administration.md](documentation/docs/authorization_and_administration.md).

---

## Endpoint Authorization Matrix

### Realm Management (`/admins/realms`)

| Method | Path | Who may call it |
|--------|------|-----------------|
| `POST` | `/admins/realms` | Super admin |
| `GET` | `/admins/realms/{id}` | Admin of `id` **or** super admin |
| `PUT` | `/admins/realms/{id}` | Admin of `id` **or** super admin, but only while `id` has no admin of its own |
| `DELETE` | `/admins/realms/{id}` | Admin of `id` **or** super admin (always, to clean up an abandoned realm) |
| `GET` | `/admins/realms` | Any authenticated admin (filtered) |

> `GET /admins/realms` returns **all** realms for super admins and only the
> administered realms for realm admins.

### Admin Management (`/admins/*`)

| Method | Path | Who may call it |
|--------|------|-----------------|
| `POST` | `/admins` | Super admin **or** realm admin (see below) |
| `GET` | `/admins/{id}` | Any super admin (read-only, claimed realms included) **or** realm admin (see below) |
| `PUT` | `/admins/{id}` | Super admin **or** realm admin (see below) |
| `DELETE` | `/admins/{id}` | Super admin **or** realm admin (see below) |
| `GET` | `/admins` | Super admin (all admins) **or** realm admin (the admins it owns, see below) |
| `PUT` | `/admins/{id}/realms/{realm_id}` | Admin of `realm_id` **or** super admin |
| `DELETE` | `/admins/{id}/realms/{realm_id}` | Admin of `realm_id` **or** super admin |

#### Exclusive-Ownership Rule

For `POST /admins`, `GET /admins/{id}`, `PUT /admins/{id}`, and `DELETE /admins/{id}`, a realm admin is permitted **only when every realm in the target `Admin` record's `realms` list is administered by the requester** and the list is non-empty:

```rust
!target.realms.is_empty()
    && target.realms.iter().all(|r| requester.can_administer_realm(r))
```

In other words, a realm admin may create, read, or delete a `Admin` record that belongs **exclusively** to realm(s) they control. If the `Admin` record belongs to any realm the requester does not administer — including `"_"` — the request is rejected with HTTP 403.

For `PUT /admins/{id}` specifically, the check is applied **twice**:

1. **Against the current DB state** of the user (same as GET/DELETE) — the requester must own the user as it currently exists.
2. **Against the incoming request body** — the new `realms` list submitted in the body must also be entirely within the requester's authority. This prevents a realm admin from silently escalating a user's privileges by injecting `"_"` or a foreign realm into the update body.

```rust
// Check 1: requester must own the current user.
!target.realms.is_empty()
    && target.realms.iter().all(|r| requester.can_administer_realm(r))

// Check 2: new realms in the body must also be within the requester's authority.
!user.realms.is_empty()
    && user.realms.iter().all(|r| requester.can_administer_realm(r))
```

The two realm-membership endpoints (`PUT` / `DELETE` on `.../realm/{realm_id}`) allow realm admins to grant or revoke access to **their own realm only**. They have no visibility into other realms.

### Credential Management (`/realms/*`)

These endpoints manage `UserPass` (username/password) credentials stored per realm.

| Method | Path | Who may call it |
|--------|------|-----------------|
| `POST` | `/realms/{realm}/userpass` | Admin of `realm` **or** super admin |
| `GET` | `/realms/{realm}/userpass/{username}` | Admin of `realm` **or** super admin |
| `PUT` | `/realms/{realm}/userpass/{username}` | Admin of `realm` **or** super admin |
| `DELETE` | `/realms/{realm}/userpass/{username}` | Admin of `realm` **or** super admin |
| `GET` | `/realms/{realm}/userpass` | Admin of `realm` **or** super admin |
| `GET` | `/admins/userpass` | Super admin only |

> **Admin logins (realm `_`):** the credentials of `_` are the admins' logins, and each one is managed per login: the caller must manage every admin record whose `userpass` or id is that login, or be a super admin when none does. A realm admin therefore manages its own and its colleagues' logins and 2FA (`/realms/_/totp/*`); the super admin does not manage those of a claimed realm's admins. `GET /realms/_/userpass` is open to every admin and lists only the logins it manages. 2FA exists only in `_`; the TOTP endpoints answer `400` elsewhere.
>
> **Admin sessions come from `_`:** admin endpoints (`/admins/*`, `/realms/*`, `/auth/approle/*`, `/auth/kubernetes/*`) only accept a session opened on realm `_` by an admin; a session of any other realm gets `401`. A `_` session authorises calls on `/realms/{R}/…` for every realm the admin may manage (`can_manage_realm`).

---

## Authorization Decision Flow

```mermaid
flowchart TD
    A[Incoming request] --> B{Authenticated?}
    B -- No --> Z[HTTP 401 Unauthorized]
    B -- Yes --> C{Endpoint type}

    C -- Super-admin-only endpoint --> D{is_super_admin?}
    D -- No --> E[HTTP 403 Forbidden]
    D -- Yes --> F[Proceed]

    C -- Realm-scoped endpoint --> G{can_administer_realm?}
    G -- No --> E
    G -- Yes --> F

    C -- "create/get/delete user" --> RA{is_super_admin?}
    RA -- Yes --> F
    RA -- No --> OWN{"target.realms non-empty\nAND all realms administered\nby requester?"}
    OWN -- No --> E
    OWN -- Yes --> UPDBODY{"PUT only:\nbody.realms non-empty\nAND all realms administered\nby requester?"}
    UPDBODY -- No --> E
    UPDBODY -- Yes --> F

    C -- list_realms --> H{is_super_admin?}
    H -- Yes --> I[Return all realms]
    H -- No --> J[Return only administered realms]
```

---

## Authentication Mechanism

All management operations use the `AdminAuth` middleware, which:

1. Reads the `_ea_` session cookie (set by `POST /login?realm={realm}`).
2. Resolves the session to a `ClientClaims` object (the authenticated client's identity).
3. Calls `database.find_admins_by_auth_scheme(scheme, value)` to load the matching `Admin` record.
4. Injects the loaded `Admin` record into the Actix request extensions.

Endpoint handlers retrieve the `Admin` record with the `admin_from_request(&req)` helper.

---

## Creating a Realm Admin

To configure a `Admin` record as a realm admin (e.g., for `my_realm`):

1. **Create credentials** in `ADMIN_REALM` so the user can log in:

   ```http
   POST /realms/_/userpass
   Content-Type: application/json

   {
     "realm": "_",
     "username": "alice",
     "password": "<hashed via Argon2id>",
     "change_password": false
   }
   ```

   > Use `UserPass::new("_", "alice", "plain_password", false)` in Rust to hash the password correctly.

2. **Create the `Admin` record** and link the realm memberships and credentials:

   ```http
   POST /admins
   Content-Type: application/json

   {
     "id": "alice_user",
     "realms": ["my_realm"],
     "userpass": "alice"
   }
   ```

   The `userpass` field is the **username** (acting as a foreign key into the `userpass` table). It is **not** the password itself.

3. **Authenticate** via `POST /login?realm=_` with `username=alice` and `password=<plain>`.
   The resulting `_ea_` session cookie authorises any requests scoped to `my_realm`.

---

## Notes

- `Admin.realms` contains realm IDs the `Admin` record **administers**, not realms it is a *member of* in the business sense.
- Adding `"_"` to a `Admin` record's `realms` list promotes the associated client to super admin — handle with care. The `update_admin` endpoint defends against this for realm admins by validating the body's `realms` list (check 2 of the exclusive-ownership rule above).
- Every `Admin` record in the system represents an administrator of some scope. There are no non-admin or read-only account types: a `Admin` record is either a **super admin** (administers all realms) or a **realm admin** (administers one or more specific realms).
- `delete_admin` deletes the admin's own `_` login (the credential named by `Admin.userpass`) unless another `Admin` record still uses it. Credentials with the same name in other realms are never deleted.
- Passwords are hashed with **Argon2id** using a per-user salt derived from the username (SHA-256 → base64).
- Access control is two-tier (super admin vs. realm admin). Future extensions that require finer-grained roles should add explicit role fields rather than overloading `realms`.
- A cookie decryption failure (wrong realm key) returns **HTTP 401** — it is treated as an authentication failure, not a server error.
