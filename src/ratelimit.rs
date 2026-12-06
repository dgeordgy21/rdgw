use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_TRACKED_ENTRIES: usize = 10_000;
const MAX_CHALLENGE_REQUESTS_PER_WINDOW: u32 = 60;

#[derive(Clone, Debug)]
struct IpState {
    window_start: Instant,
    request_count: u32,
    failures: u32,
    failure_window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Clone, Debug)]
struct UserState {
    window_start: Instant,
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
struct RateLimitInner {
    ips: HashMap<IpAddr, IpState>,
    users: HashMap<String, UserState>,
}

#[derive(Debug, Clone, Copy)]
pub struct FailureRecord {
    pub ip_failures: u32,
    pub max_failures: u32,
    pub locked_for_secs: Option<u64>,
}

pub struct AuthRateLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    inner: Mutex<RateLimitInner>,
}

impl AuthRateLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        Self {
            max_failures,
            window,
            lockout,
            inner: Mutex::new(RateLimitInner::default()),
        }
    }

    pub fn check_ip_allowed(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        Self::prune_if_needed(&mut guard, now, self.window);

        let entry = guard.ips.entry(ip).or_insert(IpState {
            window_start: now,
            request_count: 0,
            failures: 0,
            failure_window_start: now,
            locked_until: None,
        });

        if let Some(until) = entry.locked_until {
            if now < until {
                return Err(until.saturating_duration_since(now).as_secs().max(1));
            }
            entry.locked_until = None;
            entry.failures = 0;
            entry.failure_window_start = now;
        }

        if now.duration_since(entry.window_start) >= self.window {
            entry.window_start = now;
            entry.request_count = 0;
        }

        entry.request_count = entry.request_count.saturating_add(1);
        if entry.request_count > MAX_CHALLENGE_REQUESTS_PER_WINDOW {
            return Err(self
                .window
                .saturating_sub(now.duration_since(entry.window_start))
                .as_secs()
                .max(1));
        }

        Ok(())
    }

    pub fn check_user_allowed(&self, username: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if let Some(state) = guard.users.get_mut(username) {
            if let Some(until) = state.locked_until {
                if now < until {
                    return Err(until.saturating_duration_since(now).as_secs().max(1));
                }
                state.locked_until = None;
                state.failures = 0;
                state.window_start = now;
            }
        }
        Ok(())
    }

    pub fn record_auth_failure(&self, ip: IpAddr, username: Option<&str>) -> FailureRecord {
        let now = Instant::now();
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        Self::prune_if_needed(&mut guard, now, self.window);

        let ip_entry = guard.ips.entry(ip).or_insert(IpState {
            window_start: now,
            request_count: 0,
            failures: 0,
            failure_window_start: now,
            locked_until: None,
        });

        if now.duration_since(ip_entry.failure_window_start) >= self.window {
            ip_entry.failure_window_start = now;
            ip_entry.failures = 0;
        }
        ip_entry.failures = ip_entry.failures.saturating_add(1);
        let ip_failures = ip_entry.failures;

        let mut locked_for_secs = None;
        if ip_entry.failures >= self.max_failures {
            ip_entry.locked_until = Some(now + self.lockout);
            locked_for_secs = Some(self.lockout.as_secs());
        }

        if let Some(user) = username {
            if !user.is_empty() && guard.users.len() < MAX_TRACKED_ENTRIES {
                let user_entry = guard.users.entry(user.to_string()).or_insert(UserState {
                    window_start: now,
                    failures: 0,
                    locked_until: None,
                });
                if now.duration_since(user_entry.window_start) >= self.window {
                    user_entry.window_start = now;
                    user_entry.failures = 0;
                }
                user_entry.failures = user_entry.failures.saturating_add(1);
                let user_threshold = self.max_failures.saturating_mul(2);
                if user_entry.failures >= user_threshold {
                    let user_lockout = Duration::from_secs(60).min(self.lockout);
                    user_entry.locked_until = Some(now + user_lockout);
                }
            }
        }

        FailureRecord {
            ip_failures,
            max_failures: self.max_failures,
            locked_for_secs,
        }
    }

    pub fn record_auth_success(&self, ip: IpAddr, username: &str) {
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if let Some(ip_entry) = guard.ips.get_mut(&ip) {
            ip_entry.failures = 0;
            ip_entry.locked_until = None;
        }
        guard.users.remove(username);
    }

    fn prune_if_needed(inner: &mut RateLimitInner, now: Instant, window: Duration) {
        if inner.ips.len() >= MAX_TRACKED_ENTRIES {
            inner.ips.retain(|_, v| {
                v.locked_until.is_some_and(|u| now < u)
                    || now.duration_since(v.window_start) < window
            });
            if inner.ips.len() >= MAX_TRACKED_ENTRIES {
                inner.ips.clear();
            }
        }
        if inner.users.len() >= MAX_TRACKED_ENTRIES {
            inner.users.retain(|_, v| {
                v.locked_until.is_some_and(|u| now < u)
                    || now.duration_since(v.window_start) < window
            });
            if inner.users.len() >= MAX_TRACKED_ENTRIES {
                inner.users.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_out_ip_after_max_failures_and_resets_on_success() {
        let rl = AuthRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(120));
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        assert!(rl.check_ip_allowed(ip).is_ok());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());
        assert_eq!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs, Some(120));
        assert!(rl.check_ip_allowed(ip).is_err());

        rl.record_auth_success(ip, "alice");
        assert!(rl.check_ip_allowed(ip).is_ok());
    }
}
