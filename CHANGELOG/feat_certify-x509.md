## Features

- **Breaking:** `POST /certify` returns a standard X.509 v3 certificate (PEM) and its issuing CA (`{certificate, ca_certificate}`) instead of an ES256 JWT, so that relying parties verify it like a certificate from any other CA.
- **Breaking:** each realm has its own self-signed ECDSA P-384 CA (`CN=<realm_id>`, `pathlen:0`), derived by HKDF-SHA256 from a master key and the realm ID so that nothing is stored and every replica serves the same CA, and the new public `GET /.well-known/certify-ca/{realm_id}` serves it as the realm's trust anchor, with no root shared between realms (a realm ID over 64 characters, the commonName bound, gets no CA).
- **Breaking:** the certificate holds only standard X.509 fields: its CN is `sub` (or with `exclude_sub` the key's SHA-256 fingerprint, never a claim), its OU is the session's authentication method so that the same `sub` from two methods gives two distinct subjects, `claims` becomes a list of standard DN or subjectAltName attributes (OU excluded) each filled from the session extra claim of the same name, and claim values (and `sub`) that don't fit their attribute, including malformed emails or URIs and values that DN comparison would read as another one (invisible or formatting characters, whitespace other than U+0020, leading, trailing or repeated spaces, values not in NFKC), are rejected with 400.
- **Breaking:** `verification_key` must be a PEM P-384 `SubjectPublicKeyInfo`, and since no proof of possession is required the certificate asserts `keyUsage digitalSignature` only.
- **Breaking:** the `[certificate_jwt_params]` config section becomes `[certificate_ca_params]` with a single `master_key` (PKCS#8 P-384), and the Helm value `authVerifier.certificateJwt` becomes `authVerifier.certifyCa`.
- `AuthClient` gains `certify` and `get_certify_ca` (which sends the realm ID as one percent-encoded path segment, as `get_saml_metadata` now does), and `CertifyRequest`, `CertifyResponse` and `CertAttribute` move to the client crate's DTOs.

## Refactor

- `x509-cert` moves to 0.3 and `sha2` to 0.11, the RustCrypto generation of `p384` 0.14 used by `/certify`, whose `crypto-bigint` 0.7 is not affected by RUSTSEC-2026-0387 (non-constant-time arithmetic in `crypto-bigint` 0.5).
- **Breaking:** removed `GET /.well-known/certificate-jwks.json` and `CertificateClaims`, since there is no certificate JWT any more.
- `realm_id`, `auth_scheme` and `verification_key` are no longer reserved extra claim names, since they were reserved only as `CertificateClaims` fields, and the admin UI's reserved list is updated to match (no other admin UI impact).

## Tests

- `certify_tests.rs` verifies the issued certificates with OpenSSL against the realm CA alone, including rejection by another realm's CA, of a tampered leaf and of a certificate signed by a leaf, and unit tests cover claim value checks and a TTL overflowing `SystemTime`.
