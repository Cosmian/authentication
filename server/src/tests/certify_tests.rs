//! Integration tests for `POST /certify` and `GET /.well-known/certify-ca/{realm_id}`.
//!
//! Each test spins up a fresh in-memory server, authenticates as the seeded
//! `admin` user (realm `_`), and exercises the certificate issuance flow. Certificates are
//! verified with OpenSSL against the realm CA alone.

use crate::{
    AuthError, AuthResult, AuthenticationNextStep, CertAttribute, CertifyRequest, CertifyResponse,
    Realm,
    client::{AuthClient, AuthClientScheme},
    database::APP_REALM_ADMIN_USERNAME,
    models::{ADMIN_REALM, PasswordInput, UserPass},
    tests::TEST_BOOTSTRAP_ADMIN_PASSWORD,
    tests::{
        get_default_server_params, get_default_server_params_with_certify, helpers::test_realm,
        start_test_server,
    },
};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509Builder, X509StoreContext};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::time::Duration;
use x509_cert::Certificate;
use x509_cert::der::asn1::{ObjectIdentifier, PrintableStringRef, Utf8StringRef};
use x509_cert::der::{Decode, DecodePem, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectAltName};

const CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const O: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const OU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// Default `Realm::certificate_max_age_seconds`, plus the clock skew `notBefore` allows.
const DEFAULT_VALIDITY: Duration = Duration::from_secs(365 * 24 * 3600 + 300);

/// Creates a username/password credential with the given `extra_claims` in `ADMIN_REALM`
/// (already username/password-enabled, since the seeded `admin` account logs in via it),
/// and returns an `AuthClientScheme` ready to log in as that new user.
async fn create_user_with_extra_claims(
    admin_client: &AuthClient,
    username: &str,
    password: &str,
    extra_claims: HashMap<String, serde_json::Value>,
) -> AuthResult<AuthClientScheme> {
    let userpass = UserPass {
        realm: ADMIN_REALM.to_string(),
        username: username.to_string(),
        password_hash: String::new(),
        password_input: Some(PasswordInput::Plaintext(password.to_string())),
        change_password: false,
        roles: vec![],
        extra_claims: Some(extra_claims),
    };
    admin_client
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await?;
    Ok(AuthClientScheme::UsernamePassword {
        username: username.to_string(),
        password: password.to_string(),
    })
}

/// A fresh P-384 key pair.
fn p384_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");

    PKey::from_ec_key(EcKey::generate(&group).expect("P-384 key")).expect("PKey")
}

/// The SPKI PEM of `key`.
fn public_pem(key: &PKey<Private>) -> String {
    String::from_utf8(key.public_key_to_pem().expect("PEM")).expect("UTF-8")
}

fn certify_request(
    key: &PKey<Private>,
    claims: &[CertAttribute],
    exclude_sub: bool,
) -> CertifyRequest {
    CertifyRequest {
        verification_key: public_pem(key),
        claims: claims.to_vec(),
        exclude_sub,
    }
}

fn parse(pem: &str) -> Certificate {
    Certificate::from_pem(pem.as_bytes()).expect("PEM X.509 certificate")
}

/// Whether OpenSSL verifies `leaf`, through the `untrusted` intermediates, with `anchor` as
/// the only trusted certificate.
fn verifies(anchor: &str, untrusted: &[&str], leaf: &str) -> bool {
    let mut store = X509StoreBuilder::new().expect("store");
    store
        .add_cert(X509::from_pem(anchor.as_bytes()).expect("anchor"))
        .expect("add anchor");
    let store = store.build();
    let mut chain = Stack::new().expect("stack");
    for cert in untrusted {
        chain
            .push(X509::from_pem(cert.as_bytes()).expect("untrusted"))
            .expect("push untrusted");
    }

    let leaf = X509::from_pem(leaf.as_bytes()).expect("leaf");
    let mut context = X509StoreContext::new().expect("context");

    context
        .init(&store, &leaf, &chain, |c| c.verify_cert())
        .expect("verify")
}

/// The values of a subject DN attribute.
fn dn_values(cert: &Certificate, oid: ObjectIdentifier) -> Vec<String> {
    cert.tbs_certificate()
        .subject()
        .iter()
        .filter(|atv| atv.oid == oid)
        .map(|atv| {
            atv.value
                .decode_as::<Utf8StringRef<'_>>()
                .map(|s| s.as_str().to_string())
                .or_else(|_| {
                    atv.value
                        .decode_as::<PrintableStringRef<'_>>()
                        .map(|s| s.as_str().to_string())
                })
                .expect("UTF8String or PrintableString")
        })
        .collect()
}

fn extension(cert: &Certificate, oid: ObjectIdentifier) -> Option<&[u8]> {
    cert.tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .find(|ext| ext.extn_id == oid)
        .map(|ext| ext.extn_value.as_bytes())
}

fn validity(cert: &Certificate) -> Duration {
    let validity = cert.tbs_certificate().validity();

    validity.not_after.to_unix_duration() - validity.not_before.to_unix_duration()
}

fn assert_status(err: &AuthError, status: &str) {
    assert!(
        matches!(err, AuthError::FailedHttpStatus(m) if m.contains(status)),
        "Expected {status}, got: {err:?}"
    );
}

fn admin_scheme() -> AuthClientScheme {
    AuthClientScheme::UsernamePassword {
        username: APP_REALM_ADMIN_USERNAME.to_string(),
        password: TEST_BOOTSTRAP_ADMIN_PASSWORD.to_string(),
    }
}

const SAMPLE_VERIFICATION_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----";

/// The certificate is a standard X.509 leaf for the submitted key, naming the caller (from the
/// session, never the request), issued by the realm's self-signed P-384 CA, which the realm CA
/// endpoint publishes and which alone verifies it.
#[actix_web::test]
async fn test_certify_issues_x509_verified_by_realm_ca() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    let (result, _cookie) = client.login(ADMIN_REALM, None).await?;
    assert!(matches!(
        result.next_step,
        AuthenticationNextStep::Authenticated
    ));

    let key = p384_key();
    let response = client.certify(&certify_request(&key, &[], false)).await?;
    let anchor = ctx
        .get_test_client(AuthClientScheme::None)
        .get_certify_ca(ADMIN_REALM)
        .await?;
    assert_eq!(anchor, response.ca_certificate);
    assert!(verifies(&anchor, &[], &response.certificate));

    let leaf = parse(&response.certificate);
    let realm_ca = parse(&anchor);
    assert_eq!(dn_values(&leaf, CN), vec!["admin"]);
    assert_eq!(dn_values(&realm_ca, CN), vec![ADMIN_REALM]);
    assert_eq!(
        realm_ca.tbs_certificate().issuer(),
        realm_ca.tbs_certificate().subject()
    );
    assert_eq!(
        leaf.tbs_certificate().issuer(),
        realm_ca.tbs_certificate().subject()
    );
    assert_eq!(leaf.signature_algorithm().oid, ECDSA_WITH_SHA384);
    assert_eq!(realm_ca.signature_algorithm().oid, ECDSA_WITH_SHA384);
    assert_eq!(
        realm_ca
            .tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|curve| curve.decode_as::<ObjectIdentifier>().ok()),
        Some(SECP384R1)
    );
    assert_eq!(
        leaf.tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .expect("encode SPKI"),
        key.public_key_to_der().expect("DER")
    );

    let ca_constraints = BasicConstraints::from_der(
        extension(&realm_ca, BASIC_CONSTRAINTS).expect("basicConstraints present"),
    )
    .expect("decode basicConstraints");
    assert!(ca_constraints.ca);
    assert_eq!(ca_constraints.path_len_constraint, Some(0));

    let leaf_constraints = BasicConstraints::from_der(
        extension(&leaf, BASIC_CONSTRAINTS).expect("basicConstraints present"),
    )
    .expect("decode basicConstraints");
    assert!(!leaf_constraints.ca);

    let key_usage = KeyUsage::from_der(extension(&leaf, KEY_USAGE).expect("keyUsage present"))
        .expect("decode keyUsage");
    assert_eq!(key_usage, KeyUsage(KeyUsages::DigitalSignature.into()));
    assert!(extension(&leaf, SUBJECT_ALT_NAME).is_none());
    assert_eq!(validity(&leaf), DEFAULT_VALIDITY);

    ctx.stop_server().await
}

/// `POST /certify` must require an authenticated session, exactly like `/whoami`.
#[actix_web::test]
async fn test_certify_requires_session() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let unauthenticated_client = ctx.get_test_client(AuthClientScheme::None);

    let body = serde_json::json!({ "verification_key": SAMPLE_VERIFICATION_KEY });
    let err = unauthenticated_client
        .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
        .await
        .expect_err("certify should fail without a session cookie");

    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("401")),
        "Expected 401, got: {err:?}"
    );

    ctx.stop_server().await
}

/// An empty `verification_key` must be rejected with 400.
#[actix_web::test]
async fn test_certify_rejects_empty_verification_key() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let body = serde_json::json!({ "verification_key": "" });
    let err = client
        .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
        .await
        .expect_err("certify should reject an empty verification_key");

    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400")),
        "Expected 400, got: {err:?}"
    );

    ctx.stop_server().await
}

/// When the server has no `certificate_ca_params` configured, `/certify` and the realm CA
/// endpoint must fail closed with 500 rather than silently signing with an unintended key.
#[actix_web::test]
async fn test_certify_without_configured_key_fails() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let body = serde_json::json!({ "verification_key": SAMPLE_VERIFICATION_KEY });
    let err = client
        .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
        .await
        .expect_err("certify should fail when certificate signing is not configured");

    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("500")),
        "Expected 500, got: {err:?}"
    );

    let err = client
        .get_certify_ca(ADMIN_REALM)
        .await
        .expect_err("the realm CA endpoint should fail when certificate signing is not configured");
    assert_status(&err, "500");

    ctx.stop_server().await
}

/// A `verification_key` longer than the accepted maximum must be rejected with 400.
#[actix_web::test]
async fn test_certify_rejects_oversized_verification_key() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let oversized = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        "A".repeat(9000)
    );
    let body = serde_json::json!({ "verification_key": oversized });
    let err = client
        .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
        .await
        .expect_err("certify should reject an oversized verification_key");

    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400")),
        "Expected 400, got: {err:?}"
    );

    ctx.stop_server().await
}

/// A `verification_key` that isn't a PEM P-384 public key must be rejected with 400: not PEM,
/// truncated, RSA, P-256, Ed25519.
#[actix_web::test]
async fn test_certify_rejects_non_pem_verification_key() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let rsa_pem = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/tests/certificates/rsa/auth.server.key.pem"
    ))
    .expect("RSA fixture");
    let rsa_key = PKey::private_key_from_pem(&rsa_pem).expect("RSA key");
    let p256_key =
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256"))
            .expect("P-256 key");
    let ed25519_key = PKey::generate_ed25519().expect("Ed25519 key");
    let invalid_keys = [
        "not-a-pem-key-at-all".to_string(),
        SAMPLE_VERIFICATION_KEY.to_string(),
        public_pem(&rsa_key),
        String::from_utf8(p256_key.public_key_to_pem().expect("P-256 PEM")).expect("UTF-8"),
        public_pem(&ed25519_key),
    ];
    for key in invalid_keys {
        let body = serde_json::json!({ "verification_key": key });
        let err = client
            .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
            .await
            .expect_err("certify should reject a verification_key that isn't a P-384 PEM key");

        assert_status(&err, "400");
    }

    ctx.stop_server().await
}

/// The issuing CA and the TTL must be the session realm's — never the `?realm=` query
/// parameter's, which a caller could set to a different, more permissive realm.
#[actix_web::test]
async fn test_certify_uses_session_realm_not_query_realm() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    // A realm with a deliberately short certificate TTL, distinct from ADMIN_REALM's.
    let other_realm_id = "certify-mismatch-realm";
    client
        .create_realm_as_super_admin(&Realm {
            certificate_max_age_seconds: 60,
            ..test_realm(other_realm_id)
        })
        .await?;

    // Still authenticated to ADMIN_REALM (`_`), but pass the other realm in the query string.
    let response: CertifyResponse = client
        .post(
            &format!("/certify?realm={other_realm_id}"),
            &certify_request(&p384_key(), &[], false),
        )
        .await?;

    assert_eq!(
        dn_values(&parse(&response.ca_certificate), CN),
        vec![ADMIN_REALM]
    );
    assert_eq!(
        validity(&parse(&response.certificate)),
        DEFAULT_VALIDITY,
        "expected ADMIN_REALM's certificate TTL, not the query-param realm's"
    );

    ctx.stop_server().await
}

/// A realm's CA is the same across server instances (derived, not stored), differs between
/// realms, rejects the other realm's certificates, and is 404 for an unknown realm, including
/// one that a non-encoded URL would truncate to an existing realm's ID.
#[actix_web::test]
async fn test_certify_ca_is_deterministic_and_isolated_per_realm() -> AuthResult<()> {
    let other_realm_id = "certify-ca-realm";
    let mut anchors = Vec::new();
    for _ in 0..2 {
        let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
        let client = ctx.get_test_client(admin_scheme());
        client.login(ADMIN_REALM, None).await?;
        client
            .create_realm_as_super_admin(&test_realm(other_realm_id))
            .await?;

        let public_client = ctx.get_test_client(AuthClientScheme::None);
        let admin_anchor = public_client.get_certify_ca(ADMIN_REALM).await?;
        let other_anchor = public_client.get_certify_ca(other_realm_id).await?;
        let response = client
            .certify(&certify_request(&p384_key(), &[], false))
            .await?;

        assert!(verifies(&admin_anchor, &[], &response.certificate));
        assert!(!verifies(&other_anchor, &[], &response.certificate));
        assert!(!verifies(
            &other_anchor,
            &[&response.ca_certificate],
            &response.certificate
        ));

        let err = public_client
            .get_certify_ca("no-such-realm")
            .await
            .expect_err("an unknown realm has no CA");
        assert_status(&err, "404");

        // The client sends the realm ID as one path segment: `#` must not cut it to an
        // existing realm's ID.
        let err = public_client
            .get_certify_ca(&format!("{other_realm_id}#suffix"))
            .await
            .expect_err("the realm ID is not truncated at '#'");
        assert_status(&err, "404");

        anchors.push((admin_anchor, other_anchor));
        ctx.stop_server().await?;
    }

    assert_eq!(anchors[0], anchors[1]);
    assert_ne!(anchors[0].0, anchors[0].1);

    Ok(())
}

/// A tampered leaf is rejected, and so is a certificate signed by a leaf: a leaf is no CA.
#[actix_web::test]
async fn test_certify_tampered_leaf_and_leaf_as_issuer_rejected() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let key = p384_key();
    let response = client.certify(&certify_request(&key, &[], false)).await?;
    let anchor = &response.ca_certificate;

    let mut der = parse(&response.certificate).to_der().expect("DER");
    let last = der.len() - 1;
    der[last] ^= 1;
    let tampered = X509::from_der(&der)
        .expect("still DER")
        .to_pem()
        .expect("PEM");
    assert!(!verifies(
        anchor,
        &[],
        &String::from_utf8(tampered).expect("UTF-8")
    ));

    let leaf = X509::from_pem(response.certificate.as_bytes()).expect("leaf");
    let mut builder = X509Builder::new().expect("builder");
    builder.set_version(2).expect("v3");
    builder
        .set_subject_name(leaf.subject_name())
        .expect("subject");
    builder
        .set_issuer_name(leaf.subject_name())
        .expect("issuer");
    builder.set_pubkey(&p384_key()).expect("pubkey");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("time"))
        .expect("notBefore");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("time"))
        .expect("notAfter");
    builder.sign(&key, MessageDigest::sha384()).expect("sign");
    let forged = String::from_utf8(builder.build().to_pem().expect("PEM")).expect("UTF-8");

    assert!(!verifies(anchor, &[&response.certificate], &forged));

    ctx.stop_server().await
}

/// Each requested attribute takes the session extra claim of the same name, in `CertAttribute`
/// order with the authentication method as OU after the O and the CN last; a requested attribute whose claim is absent is ignored, and numbers
/// are written as strings.
#[actix_web::test]
async fn test_certify_copies_only_requested_and_present_extra_claims() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let admin_client = ctx.get_test_client(admin_scheme());
    admin_client.login(ADMIN_REALM, None).await?;

    let scheme = create_user_with_extra_claims(
        &admin_client,
        "certify-claims-user",
        "certify-claims-pw-1!",
        HashMap::from([
            ("serialNumber".to_string(), serde_json::json!("V-42")),
            ("email".to_string(), serde_json::json!("voter@acme.com")),
            ("organizationName".to_string(), serde_json::json!(7)),
            (
                "uri".to_string(),
                serde_json::json!("https://acme.com/voters/42"),
            ),
        ]),
    )
    .await?;
    let client = ctx.get_test_client(scheme);
    client.login(ADMIN_REALM, None).await?;

    let response = client
        .certify(&certify_request(
            &p384_key(),
            &[
                CertAttribute::SerialNumber,
                CertAttribute::Email,
                CertAttribute::OrganizationName,
                CertAttribute::GivenName,
            ],
            false,
        ))
        .await?;
    let leaf = parse(&response.certificate);
    let dn_order: Vec<ObjectIdentifier> = leaf
        .tbs_certificate()
        .subject()
        .iter()
        .map(|atv| atv.oid)
        .collect();

    assert_eq!(dn_order, vec![O, OU, SERIAL_NUMBER, CN]);
    assert_eq!(dn_values(&leaf, CN), vec!["certify-claims-user"]);
    assert_eq!(dn_values(&leaf, SERIAL_NUMBER), vec!["V-42"]);
    assert_eq!(dn_values(&leaf, O), vec!["7"]);
    assert_eq!(dn_values(&leaf, OU), vec!["username-password"]);

    let san = SubjectAltName::from_der(
        extension(&leaf, SUBJECT_ALT_NAME).expect("subjectAltName present"),
    )
    .expect("decode subjectAltName");
    assert!(
        matches!(
            san.0.as_slice(),
            [GeneralName::Rfc822Name(mail)] if mail.as_str() == "voter@acme.com"
        ),
        "only requested attributes are written"
    );

    ctx.stop_server().await
}

/// `exclude_sub: true` is only honored when the requested/present intersection of `claims`
/// actually yields something — a certificate must identify its holder by at least one claim,
/// so a session with no extra claims at all must be rejected with 400.
#[actix_web::test]
async fn test_certify_exclude_sub_rejected_without_a_present_claim() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let body = serde_json::json!({
        "verification_key": public_pem(&p384_key()),
        "exclude_sub": true,
    });
    let err = client
        .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
        .await
        .expect_err("exclude_sub without any present claim must be rejected");

    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400")),
        "Expected 400, got: {err:?}"
    );

    ctx.stop_server().await
}

/// `exclude_sub: true` together with a requested claim present in the session produces a
/// certificate carrying that claim, with the key's fingerprint as CN and no `sub` anywhere.
#[actix_web::test]
async fn test_certify_exclude_sub_omits_subject_when_claim_present() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let admin_client = ctx.get_test_client(admin_scheme());
    admin_client.login(ADMIN_REALM, None).await?;

    let username = "certify-exclude-sub-user";
    let scheme = create_user_with_extra_claims(
        &admin_client,
        username,
        "certify-exclude-sub-pw-1!",
        HashMap::from([("serialNumber".to_string(), serde_json::json!("V-43"))]),
    )
    .await?;
    let client = ctx.get_test_client(scheme);
    client.login(ADMIN_REALM, None).await?;

    let key = p384_key();
    let response = client
        .certify(&certify_request(&key, &[CertAttribute::SerialNumber], true))
        .await?;
    let leaf = parse(&response.certificate);
    let fingerprint = hex::encode(Sha256::digest(key.public_key_to_der().expect("DER")));

    assert_eq!(dn_values(&leaf, CN), vec![fingerprint]);
    assert_eq!(dn_values(&leaf, SERIAL_NUMBER), vec!["V-43"]);
    assert!(
        !String::from_utf8_lossy(&leaf.to_der().expect("DER")).contains(username),
        "sub must not appear in the certificate"
    );

    ctx.stop_server().await
}

/// Requesting anything but a supported attribute must be rejected with 400: the request
/// chooses which attributes to fill, never which claim fills them, and never the CN.
#[actix_web::test]
async fn test_certify_rejects_unknown_attribute_in_claims() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let client = ctx.get_test_client(admin_scheme());
    client.login(ADMIN_REALM, None).await?;

    let key = public_pem(&p384_key());
    for claims in [
        serde_json::json!(["commonName"]),
        serde_json::json!(["auth_scheme"]),
        serde_json::json!({ "manager": "commonName" }),
    ] {
        let body = serde_json::json!({ "verification_key": key, "claims": claims });
        let err = client
            .post::<_, serde_json::Value>(&format!("/certify?realm={ADMIN_REALM}"), &body)
            .await
            .expect_err("an unknown attribute in 'claims' must be rejected");

        assert_status(&err, "400");
    }

    ctx.stop_server().await
}

/// A claim value that doesn't fit its attribute is rejected with 400 (the cases are
/// unit-tested in `certify`).
#[actix_web::test]
async fn test_certify_rejects_invalid_claim_value() -> AuthResult<()> {
    let ctx = start_test_server(get_default_server_params_with_certify()?).await?;
    let admin_client = ctx.get_test_client(admin_scheme());
    admin_client.login(ADMIN_REALM, None).await?;

    let scheme = create_user_with_extra_claims(
        &admin_client,
        "certify-bad-value-user",
        "certify-bad-value-pw-1!",
        HashMap::from([(
            "email".to_string(),
            serde_json::json!("voter\u{0}@acme.com"),
        )]),
    )
    .await?;
    let client = ctx.get_test_client(scheme);
    client.login(ADMIN_REALM, None).await?;

    let err = client
        .certify(&certify_request(
            &p384_key(),
            &[CertAttribute::Email],
            false,
        ))
        .await
        .expect_err("an invalid claim value must be rejected");
    assert_status(&err, "400");

    ctx.stop_server().await
}
