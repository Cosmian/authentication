# TEST ONLY — public keys, never deploy

Everything in this directory (CA, TLS, JWT and SAML keys and certificates, PKCS#12 bundles) is
test and local-development material. **The private keys are public: anyone can read them in the
repository.**

- They are not part of any package, Docker image or Helm chart.
- The server refuses to start with them (see `server/src/server/test_material.rs`) unless
  `insecure_allow_test_keys = true` is set, which only `server/auth_verifier.dev.toml` and the
  test servers do.
- Regenerating them (`ec/generate_certs_p256.sh`, `ec/generate_certify_master.sh`,
  `rsa/generate_certs_rsa4096.sh`) changes their fingerprints: update
  `TEST_MATERIAL_FINGERPRINTS` with the list printed by the
  `fixtures_match_the_known_fingerprints` test.

For a real deployment, create your own keys and certificates.
