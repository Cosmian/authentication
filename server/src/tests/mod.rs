mod auth_client_tests;

mod app_auth_tests;

mod context;
pub use context::TestsContext;

mod certify_tests;

mod cors_tests;

mod cookie_auth_tests;

mod dummy_idp;
#[allow(unused_imports)]
pub use dummy_idp::{EcIdp, IdP, RsaIdp};

mod endpoints;
pub use endpoints::jwks_endpoint;

pub mod helpers;

mod jwt_tests;

mod logging;

mod login_protection_tests;
pub use logging::init_test_logging;

mod params;
pub use params::{
    TEST_BOOTSTRAP_ADMIN_PASSWORD, get_default_server_params,
    get_default_server_params_with_certify,
};

mod sessions_api;

mod sessions_store;

#[cfg(feature = "saml")]
mod saml_flow;
#[cfg(feature = "saml")]
pub mod saml_idp;
#[cfg(feature = "saml")]
mod saml_request_store;

mod super_admin_api;

mod test_server;
#[allow(unused_imports)]
pub use test_server::{start_default_test_server, start_test_server};

mod totp_tests;

mod admin_api;

mod username_password_tests;

mod sessions_authz_tests;

mod admin_logins_tests;
