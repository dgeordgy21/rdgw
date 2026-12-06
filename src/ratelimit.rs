use std::collections::{BTreeMap, HashMap};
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
    lru_seq: u64,
}

#[derive(Clone, Debug)]
struct UserState {
    window_start: Instant,
    failures: u32,
    locked_until: Option<Instant>,
    lru_seq: u64,
}

#[derive(Default)]
struct RateLimitInner {
    next_seq: u64,
    ips: HashMap<IpAddr, IpState>,
    ip_lru: BTreeMap<u64, IpAddr>,
    users: HashMap<String, UserState>,
    user_lru: BTreeMap<u64, String>,
}

impl RateLimitInner {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn touch_ip(&mut self, ip: IpAddr, now: Instant) -> &mut IpState {
        let seq = self.alloc_seq();
        if let Some(existing) = self.ips.get_mut(&ip) {
            self.ip_lru.remove(&existing.lru_seq);
            existing.lru_seq = seq;
            self.ip_lru.insert(seq, ip);
            return self.ips.get_mut(&ip).unwrap();
        }
        self.ip_lru.insert(seq, ip);
        self.ips.entry(ip).or_insert(IpState {
            window_start: now,
            request_count: 0,
            failures: 0,
            failure_window_start: now,
            locked_until: None,
            lru_seq: seq,
        })
    }

    fn evict_ips_if_full(&mut self, max_entries: usize, now: Instant, window: Duration) {
        if self.ips.len() < max_entries {
            return;
        }
        self.ips.retain(|_, v| {
            v.locked_until.is_some_and(|u| now < u) || now.duration_since(v.window_start) < window
        });
        self.ip_lru.retain(|_, k| self.ips.contains_key(k));

        while self.ips.len() >= max_entries {
            // Prefer evicting the oldest unlocked IP so active bans cannot be flushed by a flood.
            let candidate = self
                .ip_lru
                .iter()
                .find(|(_, ip)| {
                    self.ips
                        .get(*ip)
                        .is_none_or(|st| st.locked_until.is_none_or(|u| now >= u))
                })
                .map(|(seq, ip)| (*seq, *ip))
                .or_else(|| self.ip_lru.iter().next().map(|(seq, ip)| (*seq, *ip)));

            let Some((seq, ip)) = candidate else {
                break;
            };
            self.ip_lru.remove(&seq);
            self.ips.remove(&ip);
        }
    }

    fn evict_users_if_full(&mut self, max_entries: usize, now: Instant, window: Duration) {
        if self.users.len() < max_entries {
            return;
        }
        self.users.retain(|_, v| {
            v.locked_until.is_some_and(|u| now < u) || now.duration_since(v.window_start) < window
        });
        self.user_lru.retain(|_, k| self.users.contains_key(k));

        while self.users.len() >= max_entries {
            let candidate = self
                .user_lru
                .iter()
                .find(|(_, user)| {
                    self.users
                        .get(user.as_str())
                        .is_none_or(|st| st.locked_until.is_none_or(|u| now >= u))
                })
                .map(|(seq, user)| (*seq, user.clone()))
                .or_else(|| {
                    self.user_lru
                        .iter()
                        .next()
                        .map(|(seq, user)| (*seq, user.clone()))
                });

            let Some((seq, user)) = candidate else {
                break;
            };
            self.user_lru.remove(&seq);
            self.users.remove(&user);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FailureRecord {
    pub ip_failures: u32,
    pub max_failures: u32,
    pub locked_for_secs: Option<u64>,
}

pub struct AuthRateLimiter {
    max_failures: u32,
    max_entries: usize,
    window: Duration,
    lockout: Duration,
    inner: Mutex<RateLimitInner>,
}

impl AuthRateLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        Self::with_max_entries(max_failures, window, lockout, MAX_TRACKED_ENTRIES)
    }

    pub fn with_max_entries(
        max_failures: u32,
        window: Duration,
        lockout: Duration,
        max_entries: usize,
    ) -> Self {
        Self {
            max_failures,
            max_entries: max_entries.max(1),
            window,
            lockout,
            inner: Mutex::new(RateLimitInner::default()),
        }
    }

    /// Verifies whether an IP is currently banned without mutating rate-limit counters.
    pub fn check_ip_banned(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if let Some(entry) = guard.ips.get_mut(&ip) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    return Err(until.saturating_duration_since(now).as_secs().max(1));
                }
                entry.locked_until = None;
                entry.failures = 0;
                entry.failure_window_start = now;
            }
        }
        Ok(())
    }

    /// Enforces both IP ban status and per-window request rate limit (increments once).
    pub fn check_request_rate(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if !guard.ips.contains_key(&ip) {
            guard.evict_ips_if_full(self.max_entries, now, self.window);
        }

        let entry = guard.touch_ip(ip, now);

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
        let inner = &mut *guard;
        if !inner.ips.contains_key(&ip) {
            inner.evict_ips_if_full(self.max_entries, now, self.window);
        }

        let max_failures = self.max_failures;
        let window = self.window;
        let lockout = self.lockout;

        let ip_failures;
        let mut locked_for_secs = None;
        {
            let ip_entry = inner.touch_ip(ip, now);
            if now.duration_since(ip_entry.failure_window_start) >= window {
                ip_entry.failure_window_start = now;
                ip_entry.failures = 0;
            }
            ip_entry.failures = ip_entry.failures.saturating_add(1);
            ip_failures = ip_entry.failures;

            if ip_entry.failures >= max_failures {
                ip_entry.locked_until = Some(now + lockout);
                locked_for_secs = Some(lockout.as_secs());
            }
        }

        if let Some(user) = username.filter(|u| !u.is_empty()) {
            if !inner.users.contains_key(user) {
                inner.evict_users_if_full(self.max_entries, now, window);
            }
            let seq = inner.alloc_seq();
            if let Some(user_entry) = inner.users.get_mut(user) {
                inner.user_lru.remove(&user_entry.lru_seq);
                user_entry.lru_seq = seq;
                inner.user_lru.insert(seq, user.to_string());
                if now.duration_since(user_entry.window_start) >= window {
                    user_entry.window_start = now;
                    user_entry.failures = 0;
                }
                user_entry.failures = user_entry.failures.saturating_add(1);
                let user_threshold = max_failures.saturating_mul(2);
                if user_entry.failures >= user_threshold {
                    let user_lockout = Duration::from_secs(60).min(lockout);
                    user_entry.locked_until = Some(now + user_lockout);
                }
            } else {
                inner.user_lru.insert(seq, user.to_string());
                inner.users.insert(
                    user.to_string(),
                    UserState {
                        window_start: now,
                        failures: 1,
                        locked_until: None,
                        lru_seq: seq,
                    },
                );
            }
        }

        FailureRecord {
            ip_failures,
            max_failures,
            locked_for_secs,
        }
    }

    pub fn record_auth_success(&self, ip: IpAddr, username: &str) {
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if let Some(ip_entry) = guard.ips.get_mut(&ip) {
            ip_entry.failures = 0;
            ip_entry.locked_until = None;
        }
        if let Some(removed) = guard.users.remove(username) {
            guard.user_lru.remove(&removed.lru_seq);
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

        assert!(rl.check_ip_banned(ip).is_ok());
        assert!(rl.check_request_rate(ip).is_ok());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());
        assert_eq!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs, Some(120));
        assert!(rl.check_ip_banned(ip).is_err());
        assert!(rl.check_request_rate(ip).is_err());

        rl.record_auth_success(ip, "alice");
        assert!(rl.check_ip_banned(ip).is_ok());
        assert!(rl.check_request_rate(ip).is_ok());
    }

    #[test]
    fn check_ip_banned_does_not_consume_request_rate_quota() {
        let rl = AuthRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(120));
        let ip: IpAddr = "203.0.113.20".parse().unwrap();

        for _ in 0..200 {
            assert!(rl.check_ip_banned(ip).is_ok());
        }
        for _ in 0..MAX_CHALLENGE_REQUESTS_PER_WINDOW {
            assert!(rl.check_request_rate(ip).is_ok());
        }
        assert!(rl.check_request_rate(ip).is_err());
    }

    #[test]
    fn lru_eviction_preserves_active_bans_during_ip_flood() {
        let rl = AuthRateLimiter::with_max_entries(3, Duration::from_secs(60), Duration::from_secs(300), 4);
        let attacker: IpAddr = "198.51.100.1".parse().unwrap();

        for _ in 0..3 {
            rl.record_auth_failure(attacker, Some("alice"));
        }
        assert!(rl.check_ip_banned(attacker).is_err());

        // Flood with more distinct IPs than max_entries (4)
        for octet in 10..20u8 {
            let flood_ip: IpAddr = format!("203.0.113.{octet}").parse().unwrap();
            assert!(rl.check_request_rate(flood_ip).is_ok());
        }

        // Banned attacker IP must remain banned
        assert!(rl.check_ip_banned(attacker).is_err());
    }
}
