//! Regression tests for the login throttling of issue #137 (F-020): the per-IP limit follows the
//! client address forwarded by trusted proxies only, and failures on one account are throttled
//! whatever the source IP.

use std::fs;

use reqwest::StatusCode;

use crate::{
    AuthResult,
    database::APP_REALM_ADMIN_USERNAME,
    server::parameters::ServerParams,
    tests::{
        TEST_BOOTSTRAP_ADMIN_PASSWORD, TestsContext, get_default_server_params, init_test_logging,
        start_test_server,
    },
};

/// Server params with a given per-IP limit and account throttle, and `127.0.0.1` (the test
/// client) as a trusted proxy when `trust_loopback` is set.
fn params(
    trust_loopback: bool,
    per_second: u32,
    burst: u32,
    account_max_failures: u32,
) -> AuthResult<ServerParams> {
    let mut params = get_default_server_params()?;
    params.login_rate_limit_per_second = per_second;
    params.login_rate_limit_burst = burst;
    params.login_account_max_failures = account_max_failures;
    if trust_loopback {
        params.trusted_proxies = vec!["127.0.0.1".to_owned()];
    }
    Ok(params)
}

/// `POST /login?realm=_` as `credentials`, appearing to come from `forwarded_for`.
async fn login(
    ctx: &TestsContext,
    credentials: Option<(&str, &str)>,
    forwarded_for: &str,
) -> StatusCode {
    let ca = fs::read("src/tests/certificates/ec/auth.ca.pem").expect("CA certificate");
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).expect("CA certificate"))
        .build()
        .expect("HTTP client");
    let mut request = client
        .post(format!("{}/login?realm=_", ctx.get_client_url()))
        .header("X-Forwarded-For", forwarded_for)
        .json(&serde_json::json!({}));
    if let Some((username, password)) = credentials {
        request = request.basic_auth(username, Some(password));
    }
    request.send().await.expect("login request").status()
}

/// Failures on one account are throttled whatever the source IP, while other accounts are
/// unaffected.
#[actix_web::test]
async fn test_failures_on_one_account_are_throttled_across_source_ips() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_test_server(params(true, 1000, 1000, 3)?).await?;

    for ip in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        let status = login(&ctx, Some((APP_REALM_ADMIN_USERNAME, "wrong")), ip).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // The right password from a fourth address is refused too: the account is throttled.
    let status = login(
        &ctx,
        Some((APP_REALM_ADMIN_USERNAME, TEST_BOOTSTRAP_ADMIN_PASSWORD)),
        "198.51.100.4",
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // Another account is not affected.
    let status = login(&ctx, Some(("somebody-else", "wrong")), "198.51.100.4").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    ctx.stop_server().await
}

/// Flooding from one client behind a trusted proxy limits that client only.
#[actix_web::test]
async fn test_flood_from_one_proxied_client_does_not_lock_out_others() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_test_server(params(true, 1, 3, 1000)?).await?;

    let mut statuses = Vec::new();
    for _ in 0..6 {
        statuses.push(login(&ctx, None, "198.51.100.7").await);
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));

    let status = login(
        &ctx,
        Some((APP_REALM_ADMIN_USERNAME, TEST_BOOTSTRAP_ADMIN_PASSWORD)),
        "198.51.100.8",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    ctx.stop_server().await
}

/// Negative test: `X-Forwarded-For` from a peer that is not a trusted proxy is ignored, so
/// varying it does not escape the limit.
#[actix_web::test]
async fn test_forwarded_header_from_an_untrusted_peer_is_ignored() -> AuthResult<()> {
    init_test_logging(None);
    let ctx = start_test_server(params(false, 1, 2, 1000)?).await?;

    let mut statuses = Vec::new();
    for i in 0..5 {
        statuses.push(login(&ctx, None, &format!("198.51.100.{i}")).await);
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));

    ctx.stop_server().await
}
