use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{Notify, mpsc};

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError {
    InvalidConnId,
    DuplicateId,
    GlobalQuotaExceeded,
    UserQuotaExceeded,
    WaitersQuotaExceeded,
    NotFound,
    AlreadyClaimed,
    OwnerMismatch,
}

struct SessionEntry {
    owner: String,
    client_ip: IpAddr,
    out_tx: mpsc::Sender<Bytes>,
    in_claimed: bool,
}

#[derive(Default)]
struct ManagerInner {
    sessions: HashMap<String, SessionEntry>,
    user_counts: HashMap<String, usize>,
    waiters: HashMap<String, Arc<Notify>>,
}

pub struct SessionManager {
    max_global: usize,
    max_per_user: usize,
    inner: Mutex<ManagerInner>,
}

pub struct SessionGuard {
    manager: Arc<SessionManager>,
    id: String,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.manager.remove(&self.id);
    }
}

pub struct ClaimedSession {
    pub owner: String,
    pub out_tx: mpsc::Sender<Bytes>,
}

impl SessionManager {
    pub fn new(max_global: usize, max_per_user: usize) -> Arc<Self> {
        Arc::new(Self {
            max_global,
            max_per_user,
            inner: Mutex::new(ManagerInner::default()),
        })
    }

    pub fn register(
        self: &Arc<Self>,
        id: &str,
        owner: &str,
        client_ip: IpAddr,
        out_tx: mpsc::Sender<Bytes>,
        in_claimed: bool,
    ) -> Result<SessionGuard, SessionError> {
        if !is_valid_conn_id(id) {
            return Err(SessionError::InvalidConnId);
        }

        let mut guard = self.inner.lock().expect("session mutex poisoned");
        if guard.sessions.contains_key(id) {
            return Err(SessionError::DuplicateId);
        }
        if guard.sessions.len() >= self.max_global {
            return Err(SessionError::GlobalQuotaExceeded);
        }
        let current_user_count = guard.user_counts.get(owner).copied().unwrap_or(0);
        if current_user_count >= self.max_per_user {
            return Err(SessionError::UserQuotaExceeded);
        }

        guard.sessions.insert(
            id.to_string(),
            SessionEntry {
                owner: owner.to_string(),
                client_ip,
                out_tx,
                in_claimed,
            },
        );
        *guard.user_counts.entry(owner.to_string()).or_insert(0) += 1;

        if let Some(notify) = guard.waiters.remove(id) {
            notify.notify_waiters();
        }

        Ok(SessionGuard {
            manager: Arc::clone(self),
            id: id.to_string(),
        })
    }

    pub fn remove(&self, id: &str) {
        let mut guard = self.inner.lock().expect("session mutex poisoned");
        if let Some(removed) = guard.sessions.remove(id) {
            if let Some(count) = guard.user_counts.get_mut(&removed.owner) {
                if *count <= 1 {
                    guard.user_counts.remove(&removed.owner);
                } else {
                    *count -= 1;
                }
            }
        }
        guard.waiters.remove(id);
    }

    pub async fn claim_in(
        &self,
        id: &str,
        owner: &str,
        client_ip: IpAddr,
        timeout: Duration,
    ) -> Result<ClaimedSession, SessionError> {
        if !is_valid_conn_id(id) {
            return Err(SessionError::InvalidConnId);
        }

        let max_waiters = self.max_global.saturating_mul(2).max(1);
        let deadline = Instant::now() + timeout;
        loop {
            let notify = {
                let mut guard = self.inner.lock().expect("session mutex poisoned");
                if let Some(entry) = guard.sessions.get_mut(id) {
                    if entry.owner != owner || entry.client_ip != client_ip {
                        return Err(SessionError::OwnerMismatch);
                    }

                    if entry.in_claimed {
                        return Err(SessionError::AlreadyClaimed);
                    }
                    entry.in_claimed = true;
                    return Ok(ClaimedSession {
                        owner: entry.owner.clone(),
                        out_tx: entry.out_tx.clone(),
                    });
                }

                if !guard.waiters.contains_key(id) && guard.waiters.len() >= max_waiters {
                    return Err(SessionError::WaitersQuotaExceeded);
                }

                guard
                    .waiters
                    .entry(id.to_string())
                    .or_insert_with(|| Arc::new(Notify::new()))
                    .clone()
            };

            let now = Instant::now();
            if now >= deadline
                || tokio::time::timeout(deadline.saturating_duration_since(now), notify.notified())
                    .await
                    .is_err()
            {
                let mut guard = self.inner.lock().expect("session mutex poisoned");
                if let Some(entry) = guard.sessions.get_mut(id) {
                    if entry.owner != owner || entry.client_ip != client_ip {
                        return Err(SessionError::OwnerMismatch);
                    }
                    if entry.in_claimed {
                        return Err(SessionError::AlreadyClaimed);
                    }
                    entry.in_claimed = true;
                    return Ok(ClaimedSession {
                        owner: entry.owner.clone(),
                        out_tx: entry.out_tx.clone(),
                    });
                }
                if guard
                    .waiters
                    .get(id)
                    .is_some_and(|w| Arc::ptr_eq(w, &notify) && Arc::strong_count(w) <= 2)
                {
                    guard.waiters.remove(id);
                }
                return Err(SessionError::NotFound);
            }
        }
    }
}

pub fn is_valid_conn_id(id: &str) -> bool {
    let inner = if let Some(stripped) = id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        stripped
    } else {
        id
    };

    if inner.len() != 36 {
        return false;
    }

    for (idx, b) in inner.bytes().enumerate() {
        let is_dash_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash_pos {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_per_user_quota_and_single_claim_and_raii_cleanup() {
        let mgr = SessionManager::new(10, 1);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);

        let id1 = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
        let id2 = "{11111111-2222-3333-4444-555555555555}";

        let guard1 = mgr.register(id1, "alice", ip, tx1, false).unwrap();
        assert_eq!(
            mgr.register(id2, "alice", ip, tx2.clone(), false).err(),
            Some(SessionError::UserQuotaExceeded)
        );

        let other_ip: IpAddr = "203.0.113.99".parse().unwrap();
        assert_eq!(
            mgr.claim_in(id1, "alice", other_ip, Duration::from_millis(20)).await.err(),
            Some(SessionError::OwnerMismatch)
        );
        // Same NAT IP but different authenticated user must also be rejected
        assert_eq!(
            mgr.claim_in(id1, "bob", ip, Duration::from_millis(20)).await.err(),
            Some(SessionError::OwnerMismatch)
        );

        assert!(mgr.claim_in(id1, "alice", ip, Duration::from_millis(20)).await.is_ok());
        assert_eq!(
            mgr.claim_in(id1, "alice", ip, Duration::from_millis(20)).await.err(),
            Some(SessionError::AlreadyClaimed)
        );

        drop(guard1);
        assert!(mgr.register(id2, "alice", ip, tx2, false).is_ok());
    }

    #[tokio::test]
    async fn limits_pending_waiters_and_cleans_up_on_timeout() {
        let mgr = Arc::clone(&SessionManager::new(1, 1));
        let ip: IpAddr = "203.0.113.5".parse().unwrap();

        let id1 = "{11111111-1111-1111-1111-111111111111}";
        let id2 = "{22222222-2222-2222-2222-222222222222}";
        let id3 = "{33333333-3333-3333-3333-333333333333}";

        let m1 = Arc::clone(&mgr);
        let h1 = tokio::spawn(async move {
            m1.claim_in(id1, "alice", ip, Duration::from_millis(80)).await
        });
        let m2 = Arc::clone(&mgr);
        let h2 = tokio::spawn(async move {
            m2.claim_in(id2, "alice", ip, Duration::from_millis(80)).await
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(
            mgr.claim_in(id3, "alice", ip, Duration::from_millis(80))
                .await
                .err(),
            Some(SessionError::WaitersQuotaExceeded)
        );

        assert_eq!(h1.await.unwrap().err(), Some(SessionError::NotFound));
        assert_eq!(h2.await.unwrap().err(), Some(SessionError::NotFound));

        // Timed-out waiters must be cleaned up so new waiters can proceed.
        assert_eq!(
            mgr.claim_in(id3, "alice", ip, Duration::from_millis(10))
                .await
                .err(),
            Some(SessionError::NotFound)
        );
    }
}
