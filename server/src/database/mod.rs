mod error;
pub use error::{AuthDbError, AuthDbResult};

mod factory;
pub use factory::create_database;

mod impls;
pub use impls::{MySqlDatabase, PostgresDatabase, SqliteDatabase};

mod passwords;
pub use passwords::{
    hash_password_with_argon2, validate_argon2_phc_string, verify_password_argon2,
};

mod r#trait;
pub(crate) use r#trait::conflict_is_ok_if_exists;
pub use r#trait::{APP_REALM_ADMIN_USERNAME, AppRole, AppSecretId, AppToken, Database, K8sRole};

#[cfg(test)]
mod tests;
