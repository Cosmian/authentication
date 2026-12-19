## Bug Fixes

- **Breaking:** `POST /realms/{realm_id}/userpass` rejects with 400 a username that is empty or not made of lowercase ASCII letters, digits and `._@+-` (e.g. `Alice`, `élise`, `alice smith`), so that two usernames of a realm never differ only in case, which `/certify` subjects, compared ignoring case, could not tell apart (#150). Clients creating such usernames must lowercase them or pick another; credentials created before keep their username and login.

## Docs

- The API reference and OpenAPI document the username alphabet on create and the new 400, and the `/certify` caveat now covers only usernames created before the rule and the `sub` of the other authentication methods.

No admin UI impact: the credential creation form shows the server's 400 message.
