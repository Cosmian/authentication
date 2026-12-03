//! Per-account backoff for failed logins.
//!
//! The per-IP rate limit does not stop password guessing spread over many source addresses.
//! This throttle keys on the account (realm + username) instead: once an account has
//! accumulated `max_failures` consecutive failures, further attempts are refused for a delay
//! that starts at one second and doubles with each extra failure, up to `max_backoff`.
//! A successful login resets the account.
//!
//! The state is in memory and per server instance.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Upper bound on the tracked accounts, so that attempts on random usernames cannot grow the
/// map without limit.
const MAX_TRACKED_ACCOUNTS: usize = 100_000;

#[derive(Debug)]
struct Entry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_failure: Instant,
}

#[derive(Debug)]
pub struct AccountThrottle {
    max_failures: u32,
    max_backoff: Duration,
    entries: Mutex<HashMap<(String, String), Entry>>,
}

impl AccountThrottle {
    #[must_use]
    pub fn new(max_failures: u32, max_backoff_seconds: u64) -> Self {
        Self {
            max_failures: max_failures.max(1),
            max_backoff: Duration::from_secs(max_backoff_seconds.max(1)),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn key(realm: &str, username: &str) -> (String, String) {
        (realm.to_owned(), username.to_lowercase())
    }

    /// `Err(delay)` when the account is currently blocked, with the time left.
    pub fn check(&self, realm: &str, username: &str) -> Result<(), Duration> {
        let now = Instant::now();
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        match entries
            .get(&Self::key(realm, username))
            .and_then(|entry| entry.blocked_until)
        {
            Some(until) if until > now => Err(until - now),
            _ => Ok(()),
        }
    }

    /// Records a failed attempt (wrong password or wrong TOTP code).
    pub fn record_failure(&self, realm: &str, username: &str) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= MAX_TRACKED_ACCOUNTS {
            let window = self.max_backoff;
            entries.retain(|_, entry| now.duration_since(entry.last_failure) < window);
        }
        let key = Self::key(realm, username);
        if entries.len() >= MAX_TRACKED_ACCOUNTS && !entries.contains_key(&key) {
            return;
        }
        let entry = entries.entry(key).or_insert(Entry {
            failures: 0,
            blocked_until: None,
            last_failure: now,
        });
        // Failures older than the longest backoff no longer count.
        if now.duration_since(entry.last_failure) >= self.max_backoff {
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = now;
        if entry.failures >= self.max_failures {
            let exponent = (entry.failures - self.max_failures).min(20);
            let delay = Duration::from_secs(1u64 << exponent).min(self.max_backoff);
            entry.blocked_until = Some(now + delay);
        }
    }

    /// Resets the account after a successful login.
    pub fn record_success(&self, realm: &str, username: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&Self::key(realm, username));
    }
}

#[cfg(test)]
mod tests {
    use super::AccountThrottle;

    #[test]
    fn blocks_an_account_after_max_failures_only() {
        let throttle = AccountThrottle::new(3, 900);
        for _ in 0..2 {
            throttle.record_failure("_", "alice");
            assert!(throttle.check("_", "alice").is_ok());
        }
        throttle.record_failure("_", "alice");
        assert!(throttle.check("_", "alice").is_err());
        // Other accounts and other realms are not affected.
        assert!(throttle.check("_", "bob").is_ok());
        assert!(throttle.check("other", "alice").is_ok());
    }

    #[test]
    fn username_case_does_not_bypass_the_throttle() {
        let throttle = AccountThrottle::new(1, 900);
        throttle.record_failure("_", "Alice");
        assert!(throttle.check("_", "alice").is_err());
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let throttle = AccountThrottle::new(1, 4);
        let delay =
            |throttle: &AccountThrottle| throttle.check("_", "alice").unwrap_err().as_secs();
        throttle.record_failure("_", "alice");
        assert!(delay(&throttle) <= 1);
        throttle.record_failure("_", "alice");
        assert!((1..=2).contains(&delay(&throttle)));
        for _ in 0..10 {
            throttle.record_failure("_", "alice");
        }
        assert!(delay(&throttle) <= 4);
    }

    #[test]
    fn success_resets_the_account() {
        let throttle = AccountThrottle::new(1, 900);
        throttle.record_failure("_", "alice");
        assert!(throttle.check("_", "alice").is_err());
        throttle.record_success("_", "alice");
        assert!(throttle.check("_", "alice").is_ok());
    }
}
