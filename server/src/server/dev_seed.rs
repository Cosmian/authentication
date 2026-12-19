use crate::{
    AuthResult,
    database::{Database, hash_password_with_argon2},
    models::{ADMIN_REALM, Admin, Realm, UserPass},
    server::parameters::DevSeedParams,
    {RealmAuthParams, UsernamePasswordParams},
};
use cosmian_logger::info;

/// Seeds a realm and a realm-scoped admin account for development use.
/// All operations are idempotent — nothing is overwritten if it already exists.
pub(super) async fn seed_dev_realm_admin(
    db: &dyn Database,
    seed: &DevSeedParams,
) -> AuthResult<()> {
    // 1. Create the realm if it does not exist.
    if db.get_realm(&seed.realm_id).await?.is_none() {
        let realm = Realm {
            id: seed.realm_id.clone(),
            auth_params: RealmAuthParams {
                username_password_params: Some(UsernamePasswordParams {
                    allow_expired_passwords: false,
                }),
                ..Default::default()
            },
            session_max_age_seconds: 3600,
            session_max_stale_age_seconds: 3600,
            certificate_max_age_seconds: 365 * 24 * 3600,
        };
        db.create_realm(&realm).await.map_err(|e| {
            crate::AuthError::Init(format!(
                "dev_seed: failed to create realm '{}': {e}",
                seed.realm_id
            ))
        })?;
        info!("dev_seed: created realm '{}'", seed.realm_id);
    }

    // 2. Create the credential in the admin realm if it does not exist.
    if db
        .get_userpass(ADMIN_REALM, &seed.admin_username)
        .await?
        .is_none()
    {
        let admin_password = seed.resolve_admin_password()?;
        let hashed = hash_password_with_argon2(&admin_password).map_err(|e| {
            crate::AuthError::Init(format!(
                "dev_seed: failed to hash password for '{}': {e}",
                seed.admin_username
            ))
        })?;
        let userpass = UserPass {
            realm: ADMIN_REALM.to_string(),
            username: seed.admin_username.clone(),
            password_hash: hashed,
            password_input: None,
            change_password: false,
            roles: Vec::new(),
            extra_claims: None,
        };
        db.create_userpass(&userpass).await.map_err(|e| {
            crate::AuthError::Init(format!(
                "dev_seed: failed to create credential for '{}': {e}",
                seed.admin_username
            ))
        })?;
        info!("dev_seed: created credential for '{}'", seed.admin_username);
    }

    // 3. Create the admin record if it does not exist.
    if db.get_admin(&seed.admin_username).await?.is_none() {
        let admin = Admin {
            id: seed.admin_username.clone(),
            realms: vec![seed.realm_id.clone()],
            userpass: Some(seed.admin_username.clone()),
            jwt: None,
            fido2: None,
            digital_credentials: None,
            client_certificate: None,
            totp_enabled: None,
            totp_secret: None,
            totp_auth_url: None,
        };
        db.create_admin(&admin).await.map_err(|e| {
            crate::AuthError::Init(format!(
                "dev_seed: failed to create admin '{}': {e}",
                seed.admin_username
            ))
        })?;
        info!(
            "dev_seed: created realm-admin '{}' for realm '{}'",
            seed.admin_username, seed.realm_id
        );
    }

    // 4. Optionally create a TOTP-enabled admin login. 2FA only exists for admin logins, which
    // live in the admin realm `_`, and the admin record holds the 2FA.
    if let (Some(totp_username), Some(totp_password)) = (&seed.totp_username, &seed.totp_password) {
        if db.get_userpass(ADMIN_REALM, totp_username).await?.is_none() {
            let hashed = hash_password_with_argon2(totp_password).map_err(|e| {
                crate::AuthError::Init(format!(
                    "dev_seed: failed to hash password for TOTP user '{}': {e}",
                    totp_username
                ))
            })?;
            let userpass = UserPass {
                realm: ADMIN_REALM.to_string(),
                username: totp_username.clone(),
                password_hash: hashed,
                password_input: None,
                change_password: false,
                roles: Vec::new(),
                extra_claims: None,
            };
            db.create_userpass(&userpass).await.map_err(|e| {
                crate::AuthError::Init(format!(
                    "dev_seed: failed to create TOTP user '{}': {e}",
                    totp_username
                ))
            })?;
            info!(
                "dev_seed: created TOTP login '{}' in the admin realm",
                totp_username
            );
        }

        // Create the admin record for the TOTP user if it does not exist (required for TOTP fields in DB).
        if db.get_admin(totp_username).await?.is_none() {
            let admin = Admin {
                id: totp_username.clone(),
                realms: Vec::new(), // not an admin of any realms
                userpass: Some(totp_username.clone()),
                jwt: None,
                fido2: None,
                digital_credentials: None,
                client_certificate: None,
                totp_enabled: None,
                totp_secret: None,
                totp_auth_url: None,
            };
            db.create_admin(&admin).await.map_err(|e| {
                crate::AuthError::Init(format!(
                    "dev_seed: failed to create admin record for TOTP user '{}': {e}",
                    totp_username
                ))
            })?;
            info!(
                "dev_seed: created admin record for TOTP user '{}'",
                totp_username
            );
        }

        // Enable TOTP for the user (idempotent: skip if already enabled).
        let already_enabled = db
            .is_totp_enabled(ADMIN_REALM, totp_username)
            .await?
            .unwrap_or(false);
        if !already_enabled {
            let secret = if let Some(s) = &seed.totp_secret {
                s.clone()
            } else {
                let generated = crate::totp::Totps::new()
                    .map_err(|e| {
                        crate::AuthError::Init(format!(
                            "dev_seed: failed to generate TOTP secret: {e}"
                        ))
                    })?
                    .generate_secret();
                info!(
                    "dev_seed: generated TOTP secret for '{}': {}",
                    totp_username, generated
                );
                generated
            };
            db.enable_totp(ADMIN_REALM, totp_username, &secret, ADMIN_REALM)
                .await
                .map_err(|e| {
                    crate::AuthError::Init(format!(
                        "dev_seed: failed to enable TOTP for '{}': {e}",
                        totp_username
                    ))
                })?;
            info!(
                "dev_seed: TOTP enabled for login '{}' in the admin realm",
                totp_username
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::seed_dev_realm_admin;
    use crate::{
        AuthScheme, DatabaseBackend, DatabaseParams, database::create_database,
        models::ADMIN_REALM, server::parameters::DevSeedParams,
    };

    /// 2FA only exists for admin logins, so the seeded TOTP user is a login of the admin realm
    /// whose admin record holds the 2FA.
    #[tokio::test]
    async fn test_seeded_totp_user_is_an_admin_login_with_2fa() {
        let db = create_database(&DatabaseParams {
            backend: DatabaseBackend::SQLite,
            connection_url: "sqlite::memory:".to_string(),
            max_connections: 5,
            min_connections: 1,
            connect_timeout_secs: 30,
            idle_timeout_secs: 300,
            auto_init_schema: true,
        })
        .await
        .expect("database");
        let seed = DevSeedParams {
            realm_id: "dev-realm".to_string(),
            admin_username: "realm-admin".to_string(),
            admin_password: Some("change_me".to_string()),
            admin_password_env: None,
            totp_username: Some("totp-user".to_string()),
            totp_password: Some("change_me".to_string()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
        };

        seed_dev_realm_admin(db.as_ref(), &seed)
            .await
            .expect("seed");

        assert!(
            db.get_userpass(ADMIN_REALM, "totp-user")
                .await
                .expect("get_userpass")
                .is_some(),
            "the TOTP login must live in the admin realm"
        );
        let admins = db
            .find_admins_by_auth_scheme(AuthScheme::UsernamePassword, "totp-user")
            .await
            .expect("find_admins_by_auth_scheme");
        assert_eq!(admins.len(), 1);
        assert_eq!(admins[0].totp_enabled, Some(true));
    }
}
