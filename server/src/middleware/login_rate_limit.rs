//! Per-IP rate limiting middleware for the `/login` endpoint.
//!
//! Built directly on the MIT-licensed `governor` crate to avoid the
//! GPL-3.0-only `actix-governor` dependency.
//!
//! The key is the connecting peer, or, when the peer is a configured trusted proxy, the
//! client address it forwards in `X-Forwarded-For`.

use std::{
    net::IpAddr,
    num::NonZeroU32,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use actix_web::{
    Error, HttpResponse,
    body::{BoxBody, EitherBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
};
use futures::{
    Future,
    future::{Ready, ok},
};
use governor::{
    Quota, RateLimiter, clock::DefaultClock, middleware::NoOpMiddleware,
    state::keyed::DefaultKeyedStateStore,
};
use ipnet::IpNet;

use crate::{AuthError, AuthResult};

type Limiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock, NoOpMiddleware>;

/// Parses the `trusted_proxies` setting: each entry is an IP address or a CIDR range.
pub fn parse_trusted_proxies(entries: &[String]) -> AuthResult<Vec<IpNet>> {
    entries
        .iter()
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| {
                    AuthError::Init(format!(
                        "trusted_proxies: '{entry}' is neither an IP address nor a CIDR range"
                    ))
                })
        })
        .collect()
}

fn is_trusted(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    trusted_proxies.iter().any(|net| net.contains(&ip))
}

/// The address of the client behind `peer`.
///
/// `X-Forwarded-For` is only read when `peer` is a trusted proxy; the client is then the first
/// address, from the right, that is not itself a trusted proxy. A header that does not parse
/// as a list of IP addresses is ignored.
fn resolve_client_ip(
    peer: IpAddr,
    forwarded_for: Option<&str>,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer = peer.to_canonical();
    if !is_trusted(peer, trusted_proxies) {
        return peer;
    }
    let Some(forwarded_for) = forwarded_for else {
        return peer;
    };
    let hops: Result<Vec<IpAddr>, _> = forwarded_for
        .split(',')
        .map(|hop| hop.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()))
        .collect();
    let Ok(hops) = hops else {
        return peer;
    };
    hops.iter()
        .rev()
        .find(|hop| !is_trusted(**hop, trusted_proxies))
        .or_else(|| hops.first())
        .copied()
        .unwrap_or(peer)
}

/// Per-IP rate limiter for the `/login` endpoint.
///
/// Uses a token-bucket algorithm (via `governor`) keyed by the client IP address
/// (see the module documentation). Requests exceeding the quota receive
/// `429 Too Many Requests`.
///
/// # Example
/// ```ignore
/// // 5 req/s with a burst capacity of 10, no trusted proxy
/// let rl = LoginRateLimit::new(5, 10, Vec::new());
/// let scope = web::scope("/login").wrap(rl);
/// ```
#[derive(Clone)]
pub struct LoginRateLimit {
    limiter: Arc<Limiter>,
    trusted_proxies: Arc<Vec<IpNet>>,
}

impl LoginRateLimit {
    /// Creates a new rate limiter.
    ///
    /// * `requests_per_second` — sustained throughput per IP; clamped to `[1, 1_000_000_000]`.
    /// * `burst_size` — maximum burst above the sustained rate; clamped to `[1, u32::MAX]`.
    /// * `trusted_proxies` — peers whose `X-Forwarded-For` header is honoured.
    #[must_use]
    pub fn new(requests_per_second: u32, burst_size: u32, trusted_proxies: Vec<IpNet>) -> Self {
        // requests_per_second must stay in [1, 1_000_000_000] — above that bound,
        // Duration::from_secs(1) / requests_per_second truncates to zero, which
        // Quota::with_period rejects (panics via .expect below). 1e9 req/s/IP is
        // already far beyond any meaningful limit, so clamping here is safe.
        let period = Duration::from_secs(1) / requests_per_second.clamp(1, 1_000_000_000);
        let quota = Quota::with_period(period)
            .expect("valid non-zero period")
            .allow_burst(NonZeroU32::new(burst_size.max(1)).expect("nonzero burst"));
        Self {
            limiter: Arc::new(RateLimiter::keyed(quota)),
            trusted_proxies: Arc::new(trusted_proxies),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for LoginRateLimit
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
{
    type Error = Error;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;
    type InitError = ();
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Transform = LoginRateLimitMiddleware<S>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(LoginRateLimitMiddleware {
            service: Rc::new(service),
            limiter: self.limiter.clone(),
            trusted_proxies: self.trusted_proxies.clone(),
        })
    }
}

/// Inner service produced by [`LoginRateLimit`].
pub struct LoginRateLimitMiddleware<S> {
    service: Rc<S>,
    limiter: Arc<Limiter>,
    trusted_proxies: Arc<Vec<IpNet>>,
}

impl<S, B> Service<ServiceRequest> for LoginRateLimitMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
{
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;

    fn poll_ready(&self, ctx: &mut Context) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let limiter = self.limiter.clone();
        let trusted_proxies = self.trusted_proxies.clone();

        Box::pin(async move {
            // The connection IP, unless it is a trusted proxy forwarding the client address:
            // a forwarded header from any other peer can be spoofed and is ignored.
            let peer_ip: IpAddr = req
                .peer_addr()
                .map(|addr| addr.ip())
                .unwrap_or(IpAddr::from([127, 0, 0, 1]));
            let forwarded_for = req
                .headers()
                .get_all("X-Forwarded-For")
                .filter_map(|value| value.to_str().ok())
                .collect::<Vec<_>>()
                .join(",");
            let client_ip = resolve_client_ip(
                peer_ip,
                (!forwarded_for.is_empty()).then_some(forwarded_for.as_str()),
                &trusted_proxies,
            );

            if limiter.check_key(&client_ip).is_err() {
                let (request, _payload) = req.into_parts();
                let response = HttpResponse::TooManyRequests()
                    .body("Rate limit exceeded — please slow down.")
                    .map_into_right_body();
                return Ok(ServiceResponse::new(request, response));
            }

            service.call(req).await.map(|res| res.map_into_left_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{LoginRateLimit, parse_trusted_proxies, resolve_client_ip};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn proxies(entries: &[&str]) -> Vec<ipnet::IpNet> {
        parse_trusted_proxies(&entries.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap()
    }

    /// `requests_per_second` is admin-configurable (`ServerParams`); an out-of-range value
    /// must not panic the server at startup. Above 1_000_000_000, `Duration::from_secs(1) /
    /// requests_per_second` used to truncate to zero, which `Quota::with_period` rejects.
    #[test]
    fn new_does_not_panic_on_extreme_requests_per_second() {
        let _ = LoginRateLimit::new(0, 10, Vec::new());
        let _ = LoginRateLimit::new(1_000_000_000, 10, Vec::new());
        let _ = LoginRateLimit::new(u32::MAX, 10, Vec::new());
        let _ = LoginRateLimit::new(5, 0, Vec::new());
        let _ = LoginRateLimit::new(5, u32::MAX, Vec::new());
    }

    #[test]
    fn forwarded_header_from_an_untrusted_peer_is_ignored() {
        let trusted = proxies(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("198.51.100.1"), &trusted),
            ip("203.0.113.9")
        );
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("198.51.100.1"), &[]),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn trusted_proxy_forwards_the_client_address() {
        let trusted = proxies(&["10.0.0.0/8", "192.168.1.1"]);
        assert_eq!(
            resolve_client_ip(ip("10.1.2.3"), Some("198.51.100.1"), &trusted),
            ip("198.51.100.1")
        );
        // The rightmost untrusted hop wins: anything to its left is client-controlled.
        assert_eq!(
            resolve_client_ip(
                ip("10.1.2.3"),
                Some("1.1.1.1, 198.51.100.1, 192.168.1.1"),
                &trusted
            ),
            ip("198.51.100.1")
        );
        assert_eq!(
            resolve_client_ip(ip("10.1.2.3"), Some("10.9.9.9, 10.8.8.8"), &trusted),
            ip("10.9.9.9")
        );
    }

    #[test]
    fn malformed_or_missing_forwarded_header_falls_back_to_the_peer() {
        let trusted = proxies(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.1.2.3"), Some("not-an-ip"), &trusted),
            ip("10.1.2.3")
        );
        assert_eq!(
            resolve_client_ip(ip("10.1.2.3"), Some("198.51.100.1, ,"), &trusted),
            ip("10.1.2.3")
        );
        assert_eq!(
            resolve_client_ip(ip("10.1.2.3"), None, &trusted),
            ip("10.1.2.3")
        );
    }

    #[test]
    fn invalid_trusted_proxy_entries_are_rejected() {
        assert!(parse_trusted_proxies(&["10.0.0.0/33".to_owned()]).is_err());
        assert!(parse_trusted_proxies(&["proxy.example.com".to_owned()]).is_err());
        assert_eq!(parse_trusted_proxies(&["::1".to_owned()]).unwrap().len(), 1);
    }
}
