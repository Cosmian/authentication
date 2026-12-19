//! API tests for the super-admin realm endpoints (`/admins/realms/*`).
//!
//! Each test:
//! 1. Starts a fresh in-memory test server.
//! 2. Authenticates as the seeded `admin` user via [`AuthClient::authenticate`], which stores
//!    the resulting `_ea_` session cookie in the client's cookie jar.
//! 3. Makes subsequent requests with the **same** [`AuthClient`] instance so the cookie is
//!    automatically sent on every call.

#[cfg(feature = "saml")]
use crate::tests::helpers::test_saml_sp_params;
use crate::{
    AuthError, AuthResult,
    models::ADMIN_REALM,
    tests::{
        helpers::{
            authenticate_as_admin, create_and_authenticate_realm_admin, create_userpass, is_http,
            test_admin, test_realm,
        },
        init_test_logging, start_default_test_server,
    },
};
use crate::{
    server::parameters::SamlSpParams,
    tests::{get_default_server_params, start_test_server},
};
use cosmian_logger::info;

// Alias for backwards-compatibility with local call sites.
fn create_user(
    realm: &str,
    username: &str,
    password: &str,
    change_password: bool,
) -> AuthResult<crate::models::UserPass> {
    create_userpass(realm, username, password, change_password)
}

// ── GET /admins/realms ────────────────────────────────────────────────────────

/// After authentication the realm list must include at least the seeded `_` realm.
#[actix_web::test]
async fn test_list_realms() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let realms = client.list_realms_as_super_admin().await?;

    assert!(
        !realms.is_empty(),
        "Expected at least one realm in the list"
    );
    assert!(
        realms.iter().any(|r| r.id == ADMIN_REALM),
        "Expected the default '{}' realm to be present",
        ADMIN_REALM
    );
    info!("list_realms returned {} realm(s)", realms.len());

    ctx.stop_server().await
}

// ── GET /admins/realms/{id} ──────────────────────────────────────────────────

/// Fetching the seeded `_` realm must succeed and return its ID.
#[actix_web::test]
async fn test_get_realm() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let realm = client.get_realm_as_super_admin(ADMIN_REALM).await?;

    assert_eq!(realm.id, ADMIN_REALM, "Expected realm ID to match");
    assert!(
        realm.session_max_age_seconds > 0,
        "Expected a positive session max age"
    );
    info!("get_realm returned realm: {}", realm.id);

    ctx.stop_server().await
}

/// Requesting a realm that does not exist must return an error.
#[actix_web::test]
async fn test_get_realm_not_found() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let result = client
        .get_realm_as_super_admin("realm_that_does_not_exist")
        .await;

    assert!(
        result.is_err(),
        "Expected an error for a non-existent realm"
    );
    info!("get_realm_not_found returned expected error");

    ctx.stop_server().await
}

// ── PUT /admins/realms/{id} ──────────────────────────────────────────────────

/// Updating the `_` realm with a new `session_max_age_seconds` must succeed and
/// the change must be visible on a subsequent GET.
#[actix_web::test]
async fn test_update_realm() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    // Fetch current state
    let mut realm = client.get_realm_as_super_admin(ADMIN_REALM).await?;
    let original = realm.session_max_age_seconds;
    let updated_max_age = original + 100;
    realm.session_max_age_seconds = updated_max_age;

    // Issue the update
    let updated = client
        .update_realm_as_super_admin(ADMIN_REALM, &realm)
        .await?;

    assert_eq!(updated.id, ADMIN_REALM);
    assert_eq!(
        updated.session_max_age_seconds, updated_max_age,
        "Response must reflect the new max_age"
    );

    // Verify the change was persisted
    let re_fetched = client.get_realm_as_super_admin(ADMIN_REALM).await?;
    assert_eq!(
        re_fetched.session_max_age_seconds, updated_max_age,
        "Persisted max_age must match what was written"
    );
    info!(
        "update_realm: session_max_age_seconds changed from {} to {}",
        original, updated_max_age
    );

    ctx.stop_server().await
}

// ── DELETE /admins/realms/{id} ───────────────────────────────────────────────

/// Deleting a realm that does not exist returns HTTP 204 (the underlying SQL
/// DELETE is a no-op and does not raise an error).
#[actix_web::test]
async fn test_delete_realm_nonexistent_is_idempotent() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    client
        .delete_realm_as_super_admin("realm_that_never_existed")
        .await?;

    info!("delete_realm for a non-existent realm succeeded (no-op, idempotent)");

    ctx.stop_server().await
}

// ── POST /admins/realms ──────────────────────────────────────────────────────

#[actix_web::test]
async fn test_create_realm() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let result = client
        .create_realm_as_super_admin(&test_realm("new_realm_under_test"))
        .await;

    assert!(
        result.is_ok(),
        "Expected create_realm to succeed: {:?}",
        result
    );
    info!(
        "create_realm returned expected result: {:?}",
        result.unwrap()
    );

    ctx.stop_server().await
}

/// A realm ID outside `[a-zA-Z0-9_-]+` is refused with 400 on every backend, since it is
/// used as a single URL path segment.
#[actix_web::test]
async fn test_create_realm_requires_a_valid_id() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    for refused in ["", "a/b", "tenant#production", "a b", "a.b", "é"] {
        let result = client
            .create_realm_as_super_admin(&test_realm(refused))
            .await;
        assert!(is_http(&result, 400), "'{refused}': {result:?}");
    }

    client
        .create_realm_as_super_admin(&test_realm("Tenant_2-prod"))
        .await?;

    ctx.stop_server().await
}

/// Creating a realm whose ID already exists must return a clean `409 Conflict`,
/// not a `500` leaking the underlying database error.
#[actix_web::test]
async fn test_create_duplicate_realm_fails() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    // The `_` admin realm is always seeded — trying to create it again must fail.
    let result = client
        .create_realm_as_super_admin(&test_realm(ADMIN_REALM))
        .await;

    let err = result.expect_err("Expected an error when creating a duplicate realm");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("409")),
        "Expected a 409 Conflict, got: {err:?}"
    );
    info!("create_duplicate_realm returned expected error: {err:?}");

    ctx.stop_server().await
}

/// Without the `saml` feature, create and update must refuse SAML settings with a 400
/// rather than store configuration that nothing can validate or use.
#[cfg(not(feature = "saml"))]
#[actix_web::test]
async fn test_saml_params_rejected_without_saml_feature() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let mut new_realm = test_realm("realm_with_saml");
    new_realm.auth_params.saml_params = Some(crate::SamlParams::default());
    let err = client
        .create_realm_as_super_admin(&new_realm)
        .await
        .expect_err("Expected create_realm to refuse SAML settings");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400")),
        "Expected a 400 Bad Request on create, got: {err:?}"
    );

    let mut existing = client.get_realm_as_super_admin(ADMIN_REALM).await?;
    existing.auth_params.saml_params = Some(crate::SamlParams::default());
    let err = client
        .update_realm_as_super_admin(ADMIN_REALM, &existing)
        .await
        .expect_err("Expected update_realm to refuse SAML settings");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400")),
        "Expected a 400 Bad Request on update, got: {err:?}"
    );

    assert!(
        client
            .get_realm_as_super_admin("realm_with_saml")
            .await
            .is_err(),
        "The refused realm must not have been created"
    );
    assert!(
        client
            .get_realm_as_super_admin(ADMIN_REALM)
            .await?
            .auth_params
            .saml_params
            .is_none(),
        "The refused update must not have been stored"
    );

    ctx.stop_server().await
}

/// Without the `saml` feature, a SAML signing key in the configuration stops the server
/// from starting instead of being silently ignored.
#[cfg(not(feature = "saml"))]
#[actix_web::test]
async fn test_server_refuses_saml_sp_params_without_saml_feature() -> AuthResult<()> {
    init_test_logging(None);
    let mut params = get_default_server_params()?;
    params.saml_sp_params = Some(SamlSpParams {
        saml_rsa_private_key: "unused.key.pem".to_string(),
        saml_certificate: "unused.cert.pem".to_string(),
    });
    assert!(
        start_test_server(params).await.is_err(),
        "The server must refuse to start with saml_sp_params and no saml feature"
    );
    Ok(())
}

/// A SAML signing key whose certificate belongs to another key stops the server from
/// starting.
#[cfg(feature = "saml")]
#[actix_web::test]
async fn test_server_refuses_a_bad_saml_signing_key() -> AuthResult<()> {
    init_test_logging(None);
    let mut params = get_default_server_params()?;
    let good = test_saml_sp_params();
    params.saml_sp_params = Some(SamlSpParams {
        saml_certificate: good
            .saml_certificate
            .replace("auth.server.cert", "auth.user1.cert"),
        ..good
    });
    assert!(
        start_test_server(params).await.is_err(),
        "The server must refuse to start with a mismatched SAML certificate"
    );
    Ok(())
}

/// SAML realms need the server's SP signing key: without `saml_sp_params` they are refused
/// with a 400 that says what to configure.
#[cfg(feature = "saml")]
#[actix_web::test]
async fn test_saml_params_refused_without_sp_signing_key() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let mut realm = test_realm("realm_saml_no_key");
    realm.auth_params.saml_params =
        Some(crate::tests::helpers::test_saml_params("realm_saml_no_key"));
    let err = client
        .create_realm_as_super_admin(&realm)
        .await
        .expect_err("Expected create_realm to refuse SAML without a signing key");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400") && m.contains("saml_sp_params")),
        "Expected a 400 naming saml_sp_params, got: {err:?}"
    );

    ctx.stop_server().await
}

/// With the `saml` feature, valid SAML settings are stored with their IdP fields derived
/// from the metadata, and invalid ones are refused with a 400 naming the field.
#[cfg(feature = "saml")]
#[actix_web::test]
async fn test_saml_params_validated_on_realm_create_and_update() -> AuthResult<()> {
    init_test_logging(None);
    let mut server_params = get_default_server_params()?;
    server_params.saml_sp_params = Some(test_saml_sp_params());
    let ctx = start_test_server(server_params).await?;
    let client = authenticate_as_admin(&ctx).await?;

    let mut realm = test_realm("realm_saml_valid");
    let mut params = crate::tests::helpers::test_saml_params("realm_saml_valid");
    params.idp_sso_url = "https://attacker.example.com/sso".to_string();
    realm.auth_params.saml_params = Some(params);
    client.create_realm_as_super_admin(&realm).await?;

    let stored = client
        .get_realm_as_super_admin("realm_saml_valid")
        .await?
        .auth_params
        .saml_params
        .expect("SAML settings must be stored");
    assert_eq!(stored.idp_entity_id, "https://idp.example.com/metadata");
    assert_eq!(
        stored.idp_sso_url, "https://idp.example.com/sso",
        "the SSO URL must come from the metadata, not the request"
    );
    assert_eq!(stored.idp_signing_certificates.len(), 1);

    let mut invalid = test_realm("realm_saml_invalid");
    let mut params = crate::tests::helpers::test_saml_params("realm_saml_invalid");
    params.sp_acs_url = "https://auth.example.com/saml/another_realm/acs".to_string();
    invalid.auth_params.saml_params = Some(params);
    let err = client
        .create_realm_as_super_admin(&invalid)
        .await
        .expect_err("Expected create_realm to refuse invalid SAML settings");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400") && m.contains("saml_params.sp_acs_url")),
        "Expected a 400 naming sp_acs_url, got: {err:?}"
    );

    let mut update = client.get_realm_as_super_admin("realm_saml_valid").await?;
    if let Some(params) = update.auth_params.saml_params.as_mut() {
        params.metadata_xml = Some("<not-saml/>".to_string());
    }
    let err = client
        .update_realm_as_super_admin("realm_saml_valid", &update)
        .await
        .expect_err("Expected update_realm to refuse invalid metadata");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400") && m.contains("saml_params.metadata_xml")),
        "Expected a 400 naming metadata_xml, got: {err:?}"
    );

    ctx.stop_server().await
}

/// SAML is never an administrator credential, so the admin realm `_` refuses SAML settings
/// even when they are otherwise valid.
#[cfg(feature = "saml")]
#[actix_web::test]
async fn test_saml_params_refused_on_admin_realm() -> AuthResult<()> {
    init_test_logging(None);
    let mut server_params = get_default_server_params()?;
    server_params.saml_sp_params = Some(test_saml_sp_params());
    let ctx = start_test_server(server_params).await?;
    let client = authenticate_as_admin(&ctx).await?;

    let mut admin_realm = client.get_realm_as_super_admin(ADMIN_REALM).await?;
    admin_realm.auth_params.saml_params =
        Some(crate::tests::helpers::test_saml_params(ADMIN_REALM));
    let err = client
        .update_realm_as_super_admin(ADMIN_REALM, &admin_realm)
        .await
        .expect_err("Expected update_realm to refuse SAML on the admin realm");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("400") && m.contains("admin realm")),
        "Expected a 400 naming the admin realm, got: {err:?}"
    );
    assert!(
        client
            .get_realm_as_super_admin(ADMIN_REALM)
            .await?
            .auth_params
            .saml_params
            .is_none(),
        "The refused update must not have been stored"
    );

    ctx.stop_server().await
}

// ── Authorization enforcement ────────────────────────────────────────────────

/// A realm admin (non-super-admin) must not be able to update any realm (HTTP 403).
#[actix_web::test]
async fn test_update_own_realm_by_realm_admin_succeeds() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    // Once a realm has its own admin, that admin — not the super admin — owns
    // updating its config.
    let realm_admin = create_and_authenticate_realm_admin(&ctx, "realm_update_owner").await?;
    let mut realm = realm_admin
        .get_realm_as_super_admin("realm_update_owner")
        .await?;
    let updated_max_age = realm.session_max_age_seconds + 100;
    realm.session_max_age_seconds = updated_max_age;

    let updated = realm_admin
        .update_realm_as_super_admin("realm_update_owner", &realm)
        .await?;

    assert_eq!(
        updated.session_max_age_seconds, updated_max_age,
        "Realm admin's update must be applied"
    );
    info!("Realm admin successfully updated their own realm");

    ctx.stop_server().await
}

/// A realm admin must not be able to update a realm they do not administer
/// (HTTP 403), even once it has its own admin.
#[actix_web::test]
async fn test_update_realm_forbidden_for_foreign_realm_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    create_and_authenticate_realm_admin(&ctx, "realm_update_guard").await?;
    let realm_admin = create_and_authenticate_realm_admin(&ctx, "realm_update_other").await?;
    let realm = test_realm("realm_update_guard");

    let result = realm_admin
        .update_realm_as_super_admin("realm_update_guard", &realm)
        .await;

    assert!(
        result.is_err(),
        "Expected an error when a realm admin tries to update a realm they don't administer"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("403"),
        "Expected HTTP 403 in error message, got: {msg}"
    );
    info!("update_realm correctly rejected foreign realm admin with 403");

    ctx.stop_server().await
}

/// A realm admin can now delete their own realm once they administer it.
#[actix_web::test]
async fn test_delete_own_realm_by_realm_admin_succeeds() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let realm_admin = create_and_authenticate_realm_admin(&ctx, "realm_delete_owner").await?;

    realm_admin
        .delete_realm_as_super_admin("realm_delete_owner")
        .await?;

    // Verified with the super admin, not `realm_admin`: the super admin
    // permanently keeps `get_realm` access regardless of claim status, so
    // its result unambiguously reflects whether the realm still exists —
    // unlike `realm_admin`, whose own authorization to the (possibly still
    // claimed-looking) realm id could itself be in question here.
    let super_admin = authenticate_as_admin(&ctx).await?;
    let result = super_admin
        .get_realm_as_super_admin("realm_delete_owner")
        .await;
    assert!(result.is_err(), "Realm must be gone after self-deletion");
    info!("Realm admin successfully deleted their own realm");

    ctx.stop_server().await
}

/// A realm admin must not be able to delete a realm they do not administer
/// (HTTP 403), even once it has its own admin.
#[actix_web::test]
async fn test_delete_realm_forbidden_for_foreign_realm_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    create_and_authenticate_realm_admin(&ctx, "realm_delete_guard").await?;
    let realm_admin = create_and_authenticate_realm_admin(&ctx, "realm_delete_other").await?;

    let result = realm_admin
        .delete_realm_as_super_admin("realm_delete_guard")
        .await;

    assert!(
        result.is_err(),
        "Expected an error when a realm admin tries to delete a realm they don't administer"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("403"),
        "Expected HTTP 403 in error message, got: {msg}"
    );
    info!("delete_realm correctly rejected foreign realm admin with 403");

    ctx.stop_server().await
}

/// `list_realms` must return only the realms administered by the caller when the
/// caller is not a super admin.
#[actix_web::test]
async fn test_list_realms_filtered_for_realm_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    // create_and_authenticate_realm_admin creates "realm_visible" and makes this client its admin
    let realm_admin = create_and_authenticate_realm_admin(&ctx, "realm_visible").await?;

    // Super admin creates a second realm that the realm admin has no rights to
    let super_admin = authenticate_as_admin(&ctx).await?;
    super_admin
        .create_realm_as_super_admin(&test_realm("realm_invisible"))
        .await?;

    let visible = realm_admin.list_realms_as_super_admin().await?;

    assert!(
        visible.iter().any(|r| r.id == "realm_visible"),
        "Realm admin must see their own realm"
    );
    assert!(
        !visible.iter().any(|r| r.id == "realm_invisible"),
        "Realm admin must NOT see a realm they don't administer"
    );
    assert!(
        !visible.iter().any(|r| r.id == ADMIN_REALM),
        "Realm admin must NOT see the super-admin realm '{}' unless they administer it",
        ADMIN_REALM
    );
    info!(
        "list_realms filtered: realm admin sees {:?}",
        visible.iter().map(|r| &r.id).collect::<Vec<_>>()
    );

    ctx.stop_server().await
}

// ── Userpass endpoint authorisation ──────────────────────────────────────────

/// A realm admin for realm X must not be able to manage credentials in the admin
/// realm `_` because they do not administer it.
///
/// `create_admin_credentials_in_realm(ADMIN_REALM, …)` calls
/// `POST /realms/_/userpass?realm=_`.  The cookie used was issued by `_` (so
/// decryption succeeds), but the authorisation check — `can_administer_realm("_")`
/// — is false for the realm admin → HTTP 403.
#[actix_web::test]
async fn test_userpass_endpoints_require_realm_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    // realm admin for "rp_realm" does NOT administer ADMIN_REALM ("_")
    let realm_admin = create_and_authenticate_realm_admin(&ctx, "rp_realm").await?;

    let userpass = create_user(ADMIN_REALM, "some_user", "some_pass", false)?;
    let result = realm_admin
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await;

    assert!(
        result.is_err(),
        "Expected an error when realm admin creates credentials in a realm they don't administer"
    );
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("403"), "Expected HTTP 403, got: {msg}");
    info!("userpass endpoint correctly rejected realm admin with 403");

    ctx.stop_server().await
}

/// Once a realm has its own admin, the super admin can no longer manage its
/// userpass credentials — only that realm's own admin(s) can.
#[actix_web::test]
async fn test_userpass_endpoints_forbidden_for_super_admin_once_realm_claimed() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let realm_admin = create_and_authenticate_realm_admin(&ctx, "claimed_userpass_realm").await?;
    let super_admin = authenticate_as_admin(&ctx).await?;

    let userpass = create_user("claimed_userpass_realm", "some_user", "some_pass", false)?;
    let result = super_admin
        .create_admin_credentials_in_realm("claimed_userpass_realm", &userpass)
        .await;

    assert!(
        result.is_err(),
        "Expected an error when the super admin creates credentials in an already-claimed realm"
    );
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("403"), "Expected HTTP 403, got: {msg}");

    // The realm's own admin can still do it.
    realm_admin
        .create_admin_credentials_in_realm("claimed_userpass_realm", &userpass)
        .await?;
    info!(
        "Super admin correctly locked out of a claimed realm's userpass; realm admin still can act"
    );

    ctx.stop_server().await
}

// ── Userpass CRUD (super admin in their own realm) ────────────────────────────

/// Super admin can create, retrieve, update, and delete credentials in `_`.
#[actix_web::test]
async fn test_userpass_crud_by_super_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let userpass = create_user(ADMIN_REALM, "crud_test_user", "initial_pass", false)?;

    // CREATE
    client
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await?;
    info!("userpass created");

    // READ
    let fetched = client
        .get_admin_credentials_in_realm(ADMIN_REALM, "crud_test_user")
        .await?;
    assert_eq!(fetched.username, "crud_test_user");
    assert_eq!(fetched.realm, ADMIN_REALM);
    info!("userpass retrieved");

    // UPDATE
    let new_pass = create_user(ADMIN_REALM, "crud_test_user", "updated_pass", false)?;
    let updated = client
        .update_admin_credentials_in_realm(ADMIN_REALM, "crud_test_user", &new_pass)
        .await?;
    assert_eq!(updated.username, "crud_test_user");
    info!("userpass updated");

    // LIST BY REALM
    let list = client.list_admin_credentials_in_realm(ADMIN_REALM).await?;
    assert!(
        list.iter().any(|u| u.username == "crud_test_user"),
        "crud_test_user must appear in the realm list"
    );
    info!("userpass listed by realm ({} entries)", list.len());

    // LIST ALL (super admin only)
    let all = client.list_all_userpass_as_super_admin().await?;
    assert!(
        all.iter().any(|u| u.username == "crud_test_user"),
        "crud_test_user must appear in the global list"
    );
    info!("list_all_userpass returned {} entries", all.len());

    // DELETE
    client
        .delete_admin_credentials_in_realm(ADMIN_REALM, "crud_test_user")
        .await?;
    info!("userpass deleted");

    // Must be gone
    let result = client
        .get_admin_credentials_in_realm(ADMIN_REALM, "crud_test_user")
        .await;
    assert!(result.is_err(), "Expected not-found after deletion");
    info!("userpass CRUD roundtrip complete");

    ctx.stop_server().await
}

/// Re-provisioning credentials for an existing `(realm, username)` pair must
/// return a clean `409 Conflict`, not a `500` leaking the underlying database
/// error — and must not double as a password oracle by distinguishing a
/// byte-for-byte resubmission from a genuine conflict.
#[actix_web::test]
async fn test_create_duplicate_userpass_fails() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    let userpass = create_user(
        ADMIN_REALM,
        "duplicate_userpass_test",
        "initial_pass",
        false,
    )?;
    client
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await?;

    let result = client
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await;

    let err = result.expect_err("Expected an error when re-provisioning existing credentials");
    assert!(
        matches!(err, AuthError::FailedHttpStatus(ref m) if m.contains("409")),
        "Expected a 409 Conflict, got: {err:?}"
    );
    info!("create_duplicate_userpass returned expected error: {err:?}");

    ctx.stop_server().await
}

// ── list_all_userpass requires super admin ────────────────────────────────────

/// `GET /admins/userpass` is in the `/admins` scope which hosts super-admin-only
/// endpoints.  A realm admin calling it must receive HTTP 403.
#[actix_web::test]
async fn test_list_all_userpass_requires_super_admin() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let realm_admin = create_and_authenticate_realm_admin(&ctx, "list_all_up_guard").await?;

    let result = realm_admin.list_all_userpass_as_super_admin().await;

    assert!(
        result.is_err(),
        "Expected an error when realm admin calls list_all_userpass"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("403"),
        "Expected HTTP 403 in error message, got: {msg}"
    );
    info!("list_all_userpass correctly rejected non-super-admin with 403");

    ctx.stop_server().await
}

// ── Unauthenticated access to protected scopes ────────────────────────────────

/// All `/admins/realms/*` endpoints must return HTTP 401 for a client that has never
/// authenticated (no session cookie, no credentials).
#[actix_web::test]
async fn test_unauthenticated_access_to_admin_endpoints() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let unauthenticated = ctx.get_test_client(crate::client::AuthClientScheme::None);

    // GET /admins/realms/_
    let result = unauthenticated.get_realm_as_super_admin(ADMIN_REALM).await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("401"),
        "Expected 401 for unauthenticated GET /admins/realms/_, got: {msg}"
    );

    // GET /admins/realms
    let result = unauthenticated.list_realms_as_super_admin().await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("401"),
        "Expected 401 for unauthenticated GET /admins/realms, got: {msg}"
    );

    // GET /admins/userpass
    let result = unauthenticated.list_all_userpass_as_super_admin().await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("401"),
        "Expected 401 for unauthenticated GET /admins/userpass, got: {msg}"
    );

    info!("All /admins/realms/* endpoints correctly returned 401 for unauthenticated requests");

    ctx.stop_server().await
}

/// All `/realms/*` credential endpoints must return HTTP 401 for a client that
/// has never authenticated.
#[actix_web::test]
async fn test_unauthenticated_access_to_realms_endpoints() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let unauthenticated = ctx.get_test_client(crate::client::AuthClientScheme::None);

    // GET /realms/_/userpass/someuser?realm=_
    let result = unauthenticated
        .get_admin_credentials_in_realm(ADMIN_REALM, "someuser")
        .await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("401"),
        "Expected 401 for unauthenticated GET /realms/_, got: {msg}"
    );

    // GET /realms/_/userpass?realm=_
    let result = unauthenticated
        .list_admin_credentials_in_realm(ADMIN_REALM)
        .await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("401"),
        "Expected 401 for unauthenticated GET /realms/_/userpass, got: {msg}"
    );

    info!("All /realms/* endpoints correctly returned 401 for unauthenticated requests");

    ctx.stop_server().await
}

// ── updateUserpass cannot change realm ───────────────────────────────────────

/// Even if the PUT body contains a different `realm` value, the handler
/// overwrites it with the realm from the URL path.  This prevents a credential
/// from being silently moved to a different realm.
#[actix_web::test]
async fn test_update_userpass_cannot_change_realm() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    // Create credentials in the admin realm.
    let userpass = create_user(ADMIN_REALM, "realm_change_user", "initial_pass", false)?;
    client
        .create_admin_credentials_in_realm(ADMIN_REALM, &userpass)
        .await?;

    // Create a second realm to smuggle the credential into.
    client
        .create_realm_as_super_admin(&test_realm("realm_change_target"))
        .await?;

    // Craft a body that claims to belong to "realm_change_target".
    let smuggled = create_user(
        "realm_change_target",
        "realm_change_user",
        "new_pass",
        false,
    )?;

    // Update via the `_` path — the endpoint must keep realm = "_".
    let updated = client
        .update_admin_credentials_in_realm(ADMIN_REALM, "realm_change_user", &smuggled)
        .await?;

    assert_eq!(
        updated.realm, ADMIN_REALM,
        "Realm must be taken from the URL path, not the body; got: {}",
        updated.realm
    );
    assert_eq!(updated.username, "realm_change_user");
    info!("update_userpass correctly ignores the realm in the body; uses path realm");

    ctx.stop_server().await
}

// Test that the user that authenticates against a particular realm (mot being the ADMIN realm) cannot perform an operation on another realm.
// For example, a user that authenticates against realm "A" cannot perform an operation on realm "B".
#[actix_web::test]
async fn test_realm_admin_cannot_operate_on_other_realms() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;
    let client = authenticate_as_admin(&ctx).await?;

    // Create realm B
    client
        .create_realm_as_super_admin(&test_realm("realm_b"))
        .await?;

    // Create a realm admin for realm A
    let realm_admin_a = create_and_authenticate_realm_admin(&ctx, "realm_a").await?;

    // Attempt to create credentials in realm B using realm admin A - should fail with 403
    let userpass = create_user("realm_b", "user_in_b", "password", false)?;
    let result = realm_admin_a
        .create_admin_credentials_in_realm("realm_b", &userpass)
        .await;
    assert!(
        result.is_err(),
        "Expected an error when realm admin tries to operate on another realm"
    );
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("403"), "Expected HTTP 403, got: {msg}");
    info!(
        "Realm admin for realm_a correctly received 403 when trying to create credentials in realm_b"
    );
    Ok(())
}

// ── Realm-claim lifecycle ──────────────────────────────────────────────────────

/// The realm-claim rule is dynamic, not a one-way flag: once a realm's last
/// admin removes themselves, the realm becomes admin-less again and the super
/// admin immediately regains bootstrap access to it.
#[actix_web::test]
async fn test_realm_access_restored_after_last_admin_removed() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_default_test_server().await?;

    let realm_admin = create_and_authenticate_realm_admin(&ctx, "unclaim_realm").await?;
    let radmin_id = "unclaim_realm_radmin_user";

    // While the realm has an admin, the super admin cannot create another one.
    let super_admin = authenticate_as_admin(&ctx).await?;
    let mut blocked = test_admin("unclaim_blocked");
    blocked.realms = vec!["unclaim_realm".to_string()];
    let result = super_admin.create_admin_as_super_admin(&blocked).await;
    assert!(
        result.is_err(),
        "Expected an error creating an admin in an already-claimed realm"
    );

    // The realm admin removes themselves — the realm becomes admin-less.
    realm_admin
        .remove_admin_from_realm(radmin_id, "unclaim_realm")
        .await?;

    // The super admin now regains bootstrap access.
    let created = super_admin.create_admin_as_super_admin(&blocked).await?;
    assert_eq!(created.id, "unclaim_blocked");
    info!("Super admin regained access to 'unclaim_realm' after its last admin was removed");

    ctx.stop_server().await
}
