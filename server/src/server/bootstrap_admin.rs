//! First-start setup of the admin realm `_`: the bootstrap super admin and the enforcement of
//! password changes.

use cosmian_logger::{info, warn};
use rand::distr::{Alphanumeric, SampleString};

use crate::{
    AuthResult,
    database::{
        APP_REALM_ADMIN_USERNAME, AuthDbError, Database, conflict_is_ok_if_exists,
        hash_password_with_argon2,
    },
    models::{ADMIN_REALM, Admin, UserPass},
    server::parameters::BootstrapAdminParams,
};

/// Length of a generated bootstrap password.
const GENERATED_PASSWORD_LENGTH: usize = 24;

/// Makes sure the admin realm `_` makes an account change a password flagged as expired.
///
/// Realm `_` used to be created with `allow_expired_passwords: true`, which let the
/// `change_password` flag of its accounts (the bootstrap admin included) be ignored: the
/// setting of such a database is corrected here.
pub(super) async fn enforce_admin_realm_password_change(db: &dyn Database) -> AuthResult<()> {
    let Some(mut realm) = db.get_realm(ADMIN_REALM).await? else {
        return Ok(());
    };
    let Some(params) = realm.auth_params.username_password_params.as_mut() else {
        return Ok(());
    };
    if params.allow_expired_passwords {
        params.allow_expired_passwords = false;
        db.update_realm(&realm).await?;
        warn!(
            "The admin realm '{ADMIN_REALM}' allowed expired passwords: this is now refused, \
             accounts flagged `change_password` must change it at their next login"
        );
    }
    Ok(())
}

/// Creates the super admin `admin` on the first start, i.e. when no admin exists yet.
///
/// The password comes from the `bootstrap_admin` settings. Without one, a random password is
/// generated, logged once, and must be changed at the first login. There is no default password.
pub(super) async fn seed_bootstrap_admin(
    db: &dyn Database,
    params: Option<&BootstrapAdminParams>,
) -> AuthResult<()> {
    if db.get_realm(ADMIN_REALM).await?.is_none() || !db.list_admins().await?.is_empty() {
        return Ok(());
    }
    let provided = params
        .map(BootstrapAdminParams::resolve_password)
        .transpose()?
        .flatten();
    let (password, generated) = match provided {
        Some(password) => (password, false),
        None => (
            Alphanumeric.sample_string(&mut rand::rng(), GENERATED_PASSWORD_LENGTH),
            true,
        ),
    };

    let userpass = UserPass {
        realm: ADMIN_REALM.to_string(),
        username: APP_REALM_ADMIN_USERNAME.to_string(),
        password_hash: hash_password_with_argon2(&password)?,
        password_input: None,
        change_password: generated,
        roles: Vec::new(),
        extra_claims: None,
    };
    // Another replica starting at the same time may seed the account between the check above
    // and this insert. It then owns the password, so this one must not log its own.
    match db.create_userpass(&userpass).await {
        Err(AuthDbError::Conflict(_))
            if db
                .get_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME)
                .await?
                .is_some() =>
        {
            info!("The super admin was created by another instance");
            return Ok(());
        }
        other => other?,
    }
    let admin = Admin {
        id: APP_REALM_ADMIN_USERNAME.to_string(),
        realms: vec![ADMIN_REALM.to_string()],
        userpass: Some(APP_REALM_ADMIN_USERNAME.to_owned()),
        jwt: None,
        fido2: None,
        digital_credentials: None,
        client_certificate: None,
        totp_enabled: None,
        totp_secret: None,
        totp_auth_url: None,
    };
    conflict_is_ok_if_exists(db.create_admin(&admin).await, async {
        Ok(db.get_admin(APP_REALM_ADMIN_USERNAME).await?.is_some())
    })
    .await?;

    if generated {
        warn!(
            "Created the super admin '{APP_REALM_ADMIN_USERNAME}' in realm '{ADMIN_REALM}' with the \
             generated password '{password}'. This password is shown only once and must be changed \
             at the first login."
        );
    } else {
        info!(
            "Created the super admin '{APP_REALM_ADMIN_USERNAME}' in realm '{ADMIN_REALM}' with the \
             password from the `bootstrap_admin` settings"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        database::{APP_REALM_ADMIN_USERNAME, Database, create_database},
        models::ADMIN_REALM,
        server::parameters::{BootstrapAdminParams, DatabaseBackend, DatabaseParams},
    };

    use super::{enforce_admin_realm_password_change, seed_bootstrap_admin};

    async fn empty_db() -> std::sync::Arc<dyn Database> {
        create_database(&DatabaseParams {
            backend: DatabaseBackend::SQLite,
            connection_url: "sqlite::memory:".to_owned(),
            ..Default::default()
        })
        .await
        .expect("in-memory database")
    }

    /// One connection queues every concurrent caller's existence check before any insert, so
    /// all of them reliably see the empty database and race on the inserts.
    async fn single_connection_db() -> std::sync::Arc<dyn Database> {
        create_database(&DatabaseParams {
            backend: DatabaseBackend::SQLite,
            connection_url: "sqlite::memory:".to_owned(),
            max_connections: 1,
            min_connections: 1,
            connect_timeout_secs: 30,
            ..Default::default()
        })
        .await
        .expect("in-memory database")
    }

    fn provided(password: &str) -> BootstrapAdminParams {
        BootstrapAdminParams {
            password: Some(password.to_owned()),
            password_env: None,
        }
    }

    #[tokio::test]
    async fn operator_password_is_used_as_is() {
        let db = empty_db().await;
        seed_bootstrap_admin(db.as_ref(), Some(&provided("operator-chosen-secret")))
            .await
            .unwrap();
        let userpass = db
            .get_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME)
            .await
            .unwrap()
            .unwrap();
        assert!(!userpass.change_password);
        assert!(
            db.validate_userpass(
                ADMIN_REALM,
                APP_REALM_ADMIN_USERNAME,
                "operator-chosen-secret"
            )
            .await
            .is_ok()
        );
        assert!(
            db.validate_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME, "change_me")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn generated_password_must_be_changed_and_is_not_the_retired_default() {
        let db = empty_db().await;
        seed_bootstrap_admin(db.as_ref(), None).await.unwrap();
        let userpass = db
            .get_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME)
            .await
            .unwrap()
            .unwrap();
        assert!(userpass.change_password);
        assert!(
            db.validate_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME, "change_me")
                .await
                .is_err()
        );
        assert!(
            db.get_admin(APP_REALM_ADMIN_USERNAME)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn weak_operator_passwords_are_refused() {
        let db = empty_db().await;
        for weak in ["change_me", "short"] {
            let result = seed_bootstrap_admin(db.as_ref(), Some(&provided(weak))).await;
            assert!(result.is_err(), "'{weak}' must be refused");
        }
        assert!(db.list_admins().await.unwrap().is_empty());
    }

    /// Instances starting together on an empty database: whoever loses the insert race must
    /// neither fail nor leave a second, different password behind.
    #[tokio::test]
    async fn concurrent_first_starts_create_one_admin() {
        let db = single_connection_db().await;
        let results =
            futures::future::join_all((0..4).map(|_| seed_bootstrap_admin(db.as_ref(), None)))
                .await;
        for result in results {
            result.expect("a lost race is not an error");
        }
        assert_eq!(db.list_admins().await.unwrap().len(), 1);
        assert_eq!(db.list_all_userpass().await.unwrap().len(), 1);
    }

    /// An installation that has any admin is not a first start: the `admin` account is not
    /// recreated, so deleting it cannot bring back a credential nobody chose.
    #[tokio::test]
    async fn no_account_is_created_when_another_admin_exists() {
        let db = empty_db().await;
        let mut other = crate::tests::helpers::test_admin("someone-else");
        other.userpass = Some("someone-else".to_owned());
        db.create_admin(&other).await.unwrap();

        seed_bootstrap_admin(db.as_ref(), None).await.unwrap();

        assert!(
            db.get_userpass(ADMIN_REALM, APP_REALM_ADMIN_USERNAME)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.get_admin(APP_REALM_ADMIN_USERNAME)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_existing_installation_is_left_alone() {
        let db = empty_db().await;
        seed_bootstrap_admin(db.as_ref(), Some(&provided("first-start-password")))
            .await
            .unwrap();
        // A later start, with another password configured, does not touch the account.
        seed_bootstrap_admin(db.as_ref(), Some(&provided("another-password-123")))
            .await
            .unwrap();
        assert!(
            db.validate_userpass(
                ADMIN_REALM,
                APP_REALM_ADMIN_USERNAME,
                "first-start-password"
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn admin_realm_allowing_expired_passwords_is_corrected() {
        let db = empty_db().await;
        let mut realm = db.get_realm(ADMIN_REALM).await.unwrap().unwrap();
        realm
            .auth_params
            .username_password_params
            .as_mut()
            .unwrap()
            .allow_expired_passwords = true;
        db.update_realm(&realm).await.unwrap();

        enforce_admin_realm_password_change(db.as_ref())
            .await
            .unwrap();

        let realm = db.get_realm(ADMIN_REALM).await.unwrap().unwrap();
        assert!(
            !realm
                .auth_params
                .username_password_params
                .unwrap()
                .allow_expired_passwords
        );
    }
}
