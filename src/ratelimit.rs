use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_TRACKED_ENTRIES: usize = 10_000;
pub const MAX_AUTH_REQUESTS_PER_WINDOW: u32 = 180;
pub const MAX_INVALID_REQUESTS_PER_WINDOW: u32 = 30;

#[derive(Clone, Debug)]
struct IpState {
    auth_window_start: Instant,
    auth_count: u32,
    invalid_window_start: Instant,
    invalid_count: u32,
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
            auth_window_start: now,
            auth_count: 0,
            invalid_window_start: now,
            invalid_count: 0,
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
            v.locked_until.is_some_and(|u| now < u)
                || now.duration_since(v.auth_window_start) < window
                || now.duration_since(v.invalid_window_start) < window
                || now.duration_since(v.failure_window_start) < window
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

    /// Enforces IP ban status and the authentication handshake rate limit.
    pub fn check_auth_rate(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_bucket_rate(ip, true, MAX_AUTH_REQUESTS_PER_WINDOW)
    }

    /// Enforces IP ban status and a stricter rate limit for invalid/malformed HTTP requests (400/405).
    pub fn check_invalid_request_rate(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_bucket_rate(ip, false, MAX_INVALID_REQUESTS_PER_WINDOW)
    }

    fn check_bucket_rate(&self, ip: IpAddr, is_auth: bool, limit: u32) -> Result<(), u64> {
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

        let (window_start, count) = if is_auth {
            (&mut entry.auth_window_start, &mut entry.auth_count)
        } else {
            (&mut entry.invalid_window_start, &mut entry.invalid_count)
        };

        if now.duration_since(*window_start) >= self.window {
            *window_start = now;
            *count = 0;
        }

        *count = count.saturating_add(1);
        if *count > limit {
            return Err(self
                .window
                .saturating_sub(now.duration_since(*window_start))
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

    /// Clears only the per-user failure state on success.
    /// IP failure counters and IP lockouts remain strictly independent so a valid
    /// login from another user behind a shared NAT/proxy IP cannot reset IP brute-force protection.
    pub fn record_auth_success(&self, username: &str) {
        let mut guard = self.inner.lock().expect("ratelimit mutex poisoned");
        if let Some(removed) = guard.users.remove(username) {
            guard.user_lru.remove(&removed.lru_seq);
        }
    }
}

pub struct IpConnectionLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

pub struct IpConnGuard {
    limiter: Arc<IpConnectionLimiter>,
    ip: IpAddr,
}

impl IpConnectionLimiter {
    pub fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_ip: max_per_ip.max(1),
            counts: Mutex::new(HashMap::new()),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnGuard> {
        let mut guard = self.counts.lock().expect("ip connection limiter mutex poisoned");
        let current = guard.get(&ip).copied().unwrap_or(0);
        if current >= self.max_per_ip {
            return None;
        }
        guard.insert(ip, current + 1);
        Some(IpConnGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut guard = self
            .limiter
            .counts
            .lock()
            .expect("ip connection limiter mutex poisoned");
        if let Some(count) = guard.get_mut(&self.ip) {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_out_ip_on_max_failures_independently_of_user_success() {
        let rl = AuthRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(120));
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        assert!(rl.check_ip_banned(ip).is_ok());
        assert!(rl.check_auth_rate(ip).is_ok());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());
        assert!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs.is_none());

        // Another user succeeding on the same NAT IP must NOT reset IP failures
        rl.record_auth_success("bob");
        assert!(rl.check_ip_banned(ip).is_ok());

        // Next failure immediately triggers IP ban (3/3)
        assert_eq!(rl.record_auth_failure(ip, Some("alice")).locked_for_secs, Some(120));
        assert!(rl.check_ip_banned(ip).is_err());
        assert!(rl.check_auth_rate(ip).is_err());

        // User success does NOT unlock a banned IP
        rl.record_auth_success("alice");
        assert!(rl.check_user_allowed("alice").is_ok());
        assert!(rl.check_ip_banned(ip).is_err());
        assert!(rl.check_auth_rate(ip).is_err());
    }

    #[test]
    fn differentiates_auth_and_invalid_request_rate_limits() {
        let rl = AuthRateLimiter::new(5, Duration::from_secs(60), Duration::from_secs(120));
        let ip: IpAddr = "203.0.113.20".parse().unwrap();

        // Non-incrementing ban check never consumes either quota
        for _ in 0..300 {
            assert!(rl.check_ip_banned(ip).is_ok());
        }

        // Invalid request bucket is capped at 30 without impacting valid auth handshakes
        for _ in 0..MAX_INVALID_REQUESTS_PER_WINDOW {
            assert!(rl.check_invalid_request_rate(ip).is_ok());
        }
        assert!(rl.check_invalid_request_rate(ip).is_err());

        // Auth handshake quota remains fully intact and allows 180 req/window behind shared NAT
        for _ in 0..MAX_AUTH_REQUESTS_PER_WINDOW {
            assert!(rl.check_auth_rate(ip).is_ok());
        }
        assert!(rl.check_auth_rate(ip).is_err());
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
            assert!(rl.check_auth_rate(flood_ip).is_ok());
        }

        // Banned attacker IP must remain banned
        assert!(rl.check_ip_banned(attacker).is_err());
    }

    #[test]
    fn caps_concurrent_connections_per_ip_and_releases_on_drop() {
        let limiter = IpConnectionLimiter::new(2);
        let ip1: IpAddr = "198.51.100.5".parse().unwrap();
        let ip2: IpAddr = "198.51.100.6".parse().unwrap();

        let g1 = limiter.try_acquire(ip1).unwrap();
        let g2 = limiter.try_acquire(ip1).unwrap();
        assert!(limiter.try_acquire(ip1).is_none());
        assert!(limiter.try_acquire(ip2).is_some());

        drop(g1);
        assert!(limiter.try_acquire(ip1).is_some());
        drop(g2);
    }
}
