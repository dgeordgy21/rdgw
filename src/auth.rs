use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sspi::{
    AuthIdentity, AuthIdentityBuffers, BufferType, CredentialUse, DataRepresentation, Ntlm,
    SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi, SspiEx, SspiImpl, UsernameParts,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::ratelimit::AuthRateLimiter;

const CHALLENGE_TTL: Duration = Duration::from_secs(30);
const MAX_PENDING_CHALLENGES: usize = 1024;
const MAX_PENDING_PER_IP: usize = 5;
const DUMMY_PASSWORD: &str = "rdgw-constant-time-dummy-password-32b";
const NTLM_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NTLM_MSG_NEGOTIATE: u32 = 1;
const NTLM_MSG_AUTHENTICATE: u32 = 3;

#[derive(Debug)]
pub enum AuthOutcome {
    Authenticated(String),
    Challenge(String),
    Unauthorized,
    RateLimited(u64),
}

struct PendingChallenge {
    ntlm: Ntlm,
    credentials_handle: Option<AuthIdentityBuffers>,
    expires_at: Instant,
}

pub struct AuthService {
    users: HashMap<String, Zeroizing<String>>,
    allow_basic: bool,
    debug: bool,
    ratelimit: Arc<AuthRateLimiter>,
    pending: Mutex<HashMap<(&'static str, IpAddr, String), PendingChallenge>>,
}

impl AuthService {
    pub fn new(config: &Config, ratelimit: Arc<AuthRateLimiter>) -> Self {
        Self {
            users: config.users.clone(),
            allow_basic: config.allow_basic,
            debug: config.debug,
            ratelimit,
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn authenticate_header(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        scope: &'static str,
        auth_header: Option<&str>,
    ) -> AuthOutcome {
        if let Err(retry_after) = self.ratelimit.check_auth_rate(client_ip) {
            eprintln!(
                "[SECURITY] BLOCKED_IP client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id} retry_after={retry_after}s"
            );
            return AuthOutcome::RateLimited(retry_after);
        }

        let Some(header) = auth_header.map(str::trim).filter(|h| !h.is_empty()) else {
            return AuthOutcome::Unauthorized;
        };

        let Some((scheme, token)) = header.split_once(char::is_whitespace) else {
            if self.debug {
                eprintln!(
                    "[DEBUG] auth malformed Authorization header client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
                );
            }
            return AuthOutcome::Unauthorized;
        };
        let token = token.trim();
        if token.is_empty() {
            if self.debug {
                eprintln!(
                    "[DEBUG] auth empty Authorization token client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
                );
            }
            return AuthOutcome::Unauthorized;
        }

        if scheme.eq_ignore_ascii_case("NTLM") {
            return self.handle_ntlm(client_ip, peer_ip, conn_id, scope, "NTLM", token);
        }
        if scheme.eq_ignore_ascii_case("Negotiate") {
            return self.handle_ntlm(client_ip, peer_ip, conn_id, scope, "Negotiate", token);
        }
        if scheme.eq_ignore_ascii_case("Basic") {
            if self.allow_basic {
                return self.handle_basic(client_ip, peer_ip, conn_id, token);
            }
            if self.debug {
                eprintln!(
                    "[DEBUG] auth Basic disabled, requesting NTLM client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
                );
            }
            return AuthOutcome::Unauthorized;
        }

        if self.debug {
            eprintln!(
                "[DEBUG] auth unsupported scheme, requesting NTLM client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
            );
        }
        AuthOutcome::Unauthorized
    }

    fn handle_basic(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        token: &str,
    ) -> AuthOutcome {
        let Ok(raw) = BASE64.decode(token) else {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "invalid Basic base64");
        };
        let Ok(text) = std::str::from_utf8(&raw) else {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "invalid Basic UTF-8");
        };
        let Some((user, pass)) = text.split_once(':') else {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "malformed Basic credentials");
        };
        if let Err(retry_after) = self.ratelimit.check_user_allowed(user) {
            eprintln!(
                "[SECURITY] USER_LOCKED client_ip={client_ip} peer_ip={peer_ip} user={user:?} retry_after={retry_after}s"
            );
            return AuthOutcome::RateLimited(retry_after);
        }
        let (user_exists, expected_bytes): (bool, &[u8]) = match self.users.get(user) {
            Some(expected) => (true, expected.as_bytes()),
            None => (false, DUMMY_PASSWORD.as_bytes()),
        };
        let password_matches: bool = pass.as_bytes().ct_eq(expected_bytes).into();
        if user_exists && password_matches {
            self.ratelimit.record_auth_success(user);
            eprintln!(
                "[AUTH] OK method=Basic client_ip={client_ip} peer_ip={peer_ip} user={user:?} conn_id={conn_id}"
            );
            return AuthOutcome::Authenticated(user.to_string());
        }
        self.fail_and_maybe_ban(
            client_ip,
            peer_ip,
            conn_id,
            Some(user),
            "invalid Basic credentials",
        )
    }

    fn handle_ntlm(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        scope: &'static str,
        scheme: &str,
        token: &str,
    ) -> AuthOutcome {
        let Ok(data) = BASE64.decode(token) else {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "invalid NTLM base64");
        };
        if data.is_empty() {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "empty NTLM token");
        }
        // Reject SPNEGO ASN.1 wrapper so mstsc.exe falls back to raw NTLMSSP.
        if data[0] == 0x60 {
            if self.debug {
                eprintln!(
                    "[DEBUG] auth {scheme}: SPNEGO token received, requesting raw NTLM client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
                );
            }
            return AuthOutcome::Unauthorized;
        }
        if data.len() < 12 || &data[..8] != NTLM_SIGNATURE {
            return self.fail_and_maybe_ban(client_ip, peer_ip, conn_id, None, "invalid NTLMSSP header");
        }

        let msg_type = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        match msg_type {
            NTLM_MSG_NEGOTIATE => self.ntlm_type1(client_ip, peer_ip, conn_id, scope, scheme, data),
            NTLM_MSG_AUTHENTICATE => self.ntlm_type3(client_ip, peer_ip, conn_id, scope, scheme, data),
            _ => self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                None,
                "unsupported NTLM message type",
            ),
        }
    }

    fn ntlm_type1(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        scope: &'static str,
        scheme: &str,
        token_bytes: Vec<u8>,
    ) -> AuthOutcome {
        let mut ntlm = Ntlm::new();
        let mut acq = match ntlm
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .execute(&mut ntlm)
        {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[ERROR] sspi acquire_credentials_handle error: {e}");
                return AuthOutcome::Unauthorized;
            }
        };

        let mut input = [SecurityBuffer::new(token_bytes, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::with_capacity(512), BufferType::Token)];

        let builder = ntlm
            .accept_security_context()
            .with_credentials_handle(&mut acq.credentials_handle)
            .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);

        let result = match ntlm
            .accept_security_context_impl(builder)
            .and_then(|mut g| g.resolve_to_result())
        {
            Ok(r) => r,
            Err(e) => {
                return self.fail_and_maybe_ban(
                    client_ip,
                    peer_ip,
                    conn_id,
                    None,
                    &format!("NTLM Type 1 rejected: {e}"),
                );
            }
        };

        if result.status != SecurityStatus::ContinueNeeded || output[0].buffer.is_empty() {
            return AuthOutcome::Unauthorized;
        }

        let challenge_b64 = BASE64.encode(&output[0].buffer);
        self.store_pending(
            scope,
            client_ip,
            conn_id.to_string(),
            PendingChallenge {
                ntlm,
                credentials_handle: acq.credentials_handle,
                expires_at: Instant::now() + CHALLENGE_TTL,
            },
        );

        if self.debug {
            eprintln!(
                "[DEBUG] auth {scheme}({scope}): Type 1 -> Type 2 challenge client_ip={client_ip} peer_ip={peer_ip} conn_id={conn_id}"
            );
        }
        AuthOutcome::Challenge(format!("{scheme} {challenge_b64}"))
    }

    fn ntlm_type3(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        scope: &'static str,
        scheme: &str,
        token_bytes: Vec<u8>,
    ) -> AuthOutcome {
        let Some(mut pending) = self.take_pending(scope, client_ip, conn_id) else {
            return self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                None,
                "NTLM Type 3 without active challenge (expired, replayed, or IP mismatch)",
            );
        };

        let mut input = [SecurityBuffer::new(token_bytes, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let builder = pending
            .ntlm
            .accept_security_context()
            .with_credentials_handle(&mut pending.credentials_handle)
            .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);

        let result = match pending
            .ntlm
            .accept_security_context_impl(builder)
            .and_then(|mut g| g.resolve_to_result())
        {
            Ok(r) => r,
            Err(e) => {
                return self.fail_and_maybe_ban(
                    client_ip,
                    peer_ip,
                    conn_id,
                    None,
                    &format!("NTLM Type 3 parse failed: {e}"),
                );
            }
        };

        if !matches!(
            result.status,
            SecurityStatus::CompleteNeeded | SecurityStatus::CompleteAndContinue
        ) {
            return self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                None,
                "NTLM Type 3 incomplete state",
            );
        }

        let names = match pending.ntlm.query_context_names() {
            Ok(n) => n,
            Err(e) => {
                return self.fail_and_maybe_ban(
                    client_ip,
                    peer_ip,
                    conn_id,
                    None,
                    &format!("NTLM missing identity: {e}"),
                );
            }
        };

        let (lookup_key, wire_domain) = match names.username.parts() {
            UsernameParts::DownLevelLogonName(parts) => (
                parts.account_name().to_string(),
                parts.netbios_domain().unwrap_or("").to_string(),
            ),
            UsernameParts::UserPrincipalName(parts) => {
                let key = if self.users.contains_key(parts.upn()) {
                    parts.upn().to_string()
                } else {
                    parts.account_name().to_string()
                };
                (key, parts.suffix().to_string())
            }
        };

        if lookup_key.is_empty() {
            return self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                None,
                "NTLM Type 3 empty username",
            );
        }

        if let Err(retry_after) = self.ratelimit.check_user_allowed(&lookup_key) {
            eprintln!(
                "[SECURITY] USER_LOCKED client_ip={client_ip} peer_ip={peer_ip} user={lookup_key:?} domain={wire_domain:?} retry_after={retry_after}s"
            );
            return AuthOutcome::RateLimited(retry_after);
        }

        let (user_exists, candidate_password) = match self.users.get(&lookup_key) {
            Some(expected) => (true, expected.as_str()),
            None => (false, DUMMY_PASSWORD),
        };

        let auth_id = AuthIdentity {
            username: names.username,
            password: candidate_password.to_string().into(),
        };

        if let Err(e) = pending.ntlm.custom_set_auth_identity(auth_id) {
            return self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                Some(&lookup_key),
                &format!("NTLM set_auth_identity failed: {e}"),
            );
        }

        match pending.ntlm.complete_auth_token(&mut []) {
            Ok(SecurityStatus::Ok) if user_exists => {
                self.ratelimit.record_auth_success(&lookup_key);
                eprintln!(
                    "[AUTH] OK method={scheme} client_ip={client_ip} peer_ip={peer_ip} user={lookup_key:?} domain={wire_domain:?} conn_id={conn_id}"
                );
                AuthOutcome::Authenticated(lookup_key)
            }
            Ok(SecurityStatus::Ok) => self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                Some(&lookup_key),
                "authentication failed",
            ),
            Ok(other) => self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                Some(&lookup_key),
                &format!("unexpected NTLM completion status {other:?}"),
            ),
            Err(e) => self.fail_and_maybe_ban(
                client_ip,
                peer_ip,
                conn_id,
                Some(&lookup_key),
                &format!("invalid password or MIC ({e})"),
            ),
        }
    }

    fn fail_and_maybe_ban(
        &self,
        client_ip: IpAddr,
        peer_ip: IpAddr,
        conn_id: &str,
        user: Option<&str>,
        reason: &str,
    ) -> AuthOutcome {
        let rec = self.ratelimit.record_auth_failure(client_ip, user);
        let user_label = user.unwrap_or("-");
        eprintln!(
            "[AUTH] FAIL client_ip={client_ip} peer_ip={peer_ip} user={user_label:?} conn_id={conn_id} reason={reason:?} failures={}/{}",
            rec.ip_failures, rec.max_failures
        );
        if let Some(lock_secs) = rec.locked_for_secs {
            eprintln!(
                "[SECURITY] IP_BANNED client_ip={client_ip} peer_ip={peer_ip} user={user_label:?} lockout={lock_secs}s failures={}/{}",
                rec.ip_failures, rec.max_failures
            );
            return AuthOutcome::RateLimited(lock_secs);
        }
        AuthOutcome::Unauthorized
    }

    fn store_pending(
        &self,
        scope: &'static str,
        client_ip: IpAddr,
        conn_id: String,
        entry: PendingChallenge,
    ) {
        let now = Instant::now();
        let mut guard = self.pending.lock().expect("pending ntlm mutex poisoned");
        guard.retain(|_, v| now < v.expires_at);
        guard.remove(&(scope, client_ip, conn_id.clone()));

        while guard.keys().filter(|(_, ip, _)| *ip == client_ip).count() >= MAX_PENDING_PER_IP {
            let oldest_key = guard
                .iter()
                .filter(|((_, ip, _), _)| *ip == client_ip)
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone());
            let Some(key) = oldest_key else {
                break;
            };
            guard.remove(&key);
        }

        while guard.len() >= MAX_PENDING_CHALLENGES {
            let oldest_key = guard
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone());
            let Some(key) = oldest_key else {
                break;
            };
            guard.remove(&key);
        }

        guard.insert((scope, client_ip, conn_id), entry);
    }

    fn take_pending(
        &self,
        scope: &'static str,
        client_ip: IpAddr,
        conn_id: &str,
    ) -> Option<PendingChallenge> {
        let now = Instant::now();
        let mut guard = self.pending.lock().expect("pending ntlm mutex poisoned");
        guard.retain(|_, v| now < v.expires_at);
        guard.remove(&(scope, client_ip, conn_id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::TargetAllowlist;
    use sspi::{ClientRequestFlags, Username};

    fn test_auth_service() -> AuthService {
        let mut users = HashMap::new();
        users.insert("alice".to_string(), Zeroizing::new("Str0ng#Pass1".to_string()));
        let config = Config {
            listen_addr: "127.0.0.1:13389".parse().unwrap(),
            users,
            allowlist: TargetAllowlist::parse("192.168.1.10").unwrap(),
            trusted_proxies: Vec::new(),
            max_tcp_connections: 256,
            max_tcp_per_ip: 32,
            max_global_sessions: 10,
            max_user_sessions: 2,
            auth_max_failures: 3,
            auth_window: Duration::from_secs(60),
            auth_lockout: Duration::from_secs(300),
            allow_basic: false,
            allow_origins: Vec::new(),
            debug: false,
        };
        let rl = Arc::new(AuthRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(300)));
        AuthService::new(&config, rl)
    }

    fn run_client_ntlm(
        auth: &AuthService,
        ip: IpAddr,
        conn_id: &str,
        user: &str,
        pass: &str,
    ) -> AuthOutcome {
        let mut client = Ntlm::new();
        let identity = AuthIdentity {
            username: Username::parse(user).unwrap(),
            password: pass.to_string().into(),
        };
        let mut creds = client
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&identity)
            .execute(&mut client)
            .unwrap();

        let mut out1 = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut b1 = client
            .initialize_security_context()
            .with_credentials_handle(&mut creds.credentials_handle)
            .with_context_requirements(ClientRequestFlags::CONFIDENTIALITY | ClientRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_output(&mut out1);
        client
            .initialize_security_context_impl(&mut b1)
            .unwrap()
            .resolve_to_result()
            .unwrap();

        let hdr1 = format!("NTLM {}", BASE64.encode(&out1[0].buffer));
        let AuthOutcome::Challenge(cha_hdr) =
            auth.authenticate_header(ip, ip, conn_id, "OUT", Some(&hdr1))
        else {
            panic!("expected NTLM Type 2 challenge");
        };

        let type2 = BASE64.decode(cha_hdr.strip_prefix("NTLM ").unwrap()).unwrap();
        let mut in2 = [SecurityBuffer::new(type2, BufferType::Token)];
        let mut out2 = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut b2 = client
            .initialize_security_context()
            .with_credentials_handle(&mut creds.credentials_handle)
            .with_context_requirements(ClientRequestFlags::CONFIDENTIALITY | ClientRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut in2)
            .with_output(&mut out2);
        client
            .initialize_security_context_impl(&mut b2)
            .unwrap()
            .resolve_to_result()
            .unwrap();

        let hdr3 = format!("NTLM {}", BASE64.encode(&out2[0].buffer));
        auth.authenticate_header(ip, ip, conn_id, "OUT", Some(&hdr3))
    }

    #[test]
    fn rejects_all_wrong_passwords_and_bans_ip_on_third_failure() {
        let auth = test_auth_service();
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let cid = "{11111111-2222-3333-4444-555555555555}";

        // Valid passwords succeed (with or without domain prefix)
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "Str0ng#Pass1"),
            AuthOutcome::Authenticated(ref u) if u == "alice"
        ));
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "CORP\\alice", "Str0ng#Pass1"),
            AuthOutcome::Authenticated(ref u) if u == "alice"
        ));

        // Unknown user fails cleanly without panic or bypass
        let other_ip: IpAddr = "198.51.100.43".parse().unwrap();
        assert!(matches!(
            run_client_ntlm(&auth, other_ip, cid, "unknown", "Str0ng#Pass1"),
            AuthOutcome::Unauthorized
        ));

        // Wrong passwords are strictly rejected and trigger IP ban at 3 failures
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "wrong1"),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", ""),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "Str0ng#Pass2"),
            AuthOutcome::RateLimited(300)
        ));

        // Even the real password is now blocked while IP is banned
        assert!(matches!(
            auth.authenticate_header(ip, ip, cid, "OUT", None),
            AuthOutcome::RateLimited(_)
        ));
    }

    #[test]
    fn caps_pending_challenges_per_ip_and_evicts_oldest() {
        let auth = test_auth_service();
        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let type1_msg = BASE64.encode(b"NTLMSSP\0\x01\0\0\0\x07\x82\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        let hdr = format!("NTLM {type1_msg}");

        for idx in 0..7 {
            let cid = format!("{{00000000-0000-0000-0000-00000000000{idx}}}");
            let res = auth.authenticate_header(ip, ip, &cid, "OUT", Some(&hdr));
            assert!(matches!(res, AuthOutcome::Challenge(_)));
        }

        let guard = auth.pending.lock().unwrap();
        assert_eq!(guard.len(), MAX_PENDING_PER_IP);
    }

    #[test]
    fn does_not_ban_ip_for_unsupported_pre_credential_schemes() {
        let auth = test_auth_service();
        let ip: IpAddr = "198.51.100.88".parse().unwrap();
        let cid = "{22222222-3333-4444-5555-666666666666}";

        for _ in 0..5 {
            assert!(matches!(
                auth.authenticate_header(ip, ip, cid, "IN", Some("Bearer foo")),
                AuthOutcome::Unauthorized
            ));
            assert!(matches!(
                auth.authenticate_header(ip, ip, cid, "OUT", Some("Digest bar")),
                AuthOutcome::Unauthorized
            ));
        }

        // Real NTLM auth must still succeed without being banned
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "Str0ng#Pass1"),
            AuthOutcome::Authenticated(ref u) if u == "alice"
        ));
    }
}
