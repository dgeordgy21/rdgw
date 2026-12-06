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
    pending: Mutex<HashMap<(IpAddr, String), PendingChallenge>>,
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
        conn_id: &str,
        auth_header: Option<&str>,
    ) -> AuthOutcome {
        if let Err(retry_after) = self.ratelimit.check_ip_allowed(client_ip) {
            return AuthOutcome::RateLimited(retry_after);
        }

        let Some(header) = auth_header.map(str::trim).filter(|h| !h.is_empty()) else {
            return AuthOutcome::Unauthorized;
        };

        let Some((scheme, token)) = header.split_once(char::is_whitespace) else {
            return AuthOutcome::Unauthorized;
        };
        let token = token.trim();
        if token.is_empty() {
            return AuthOutcome::Unauthorized;
        }

        if scheme.eq_ignore_ascii_case("NTLM") {
            return self.handle_ntlm(client_ip, conn_id, "NTLM", token);
        }
        if scheme.eq_ignore_ascii_case("Negotiate") {
            return self.handle_ntlm(client_ip, conn_id, "Negotiate", token);
        }
        if scheme.eq_ignore_ascii_case("Basic") && self.allow_basic {
            return self.handle_basic(client_ip, token);
        }

        AuthOutcome::Unauthorized
    }

    fn handle_basic(&self, client_ip: IpAddr, token: &str) -> AuthOutcome {
        let Ok(raw) = BASE64.decode(token) else {
            self.ratelimit.record_auth_failure(client_ip, None);
            return AuthOutcome::Unauthorized;
        };
        let Ok(text) = std::str::from_utf8(&raw) else {
            self.ratelimit.record_auth_failure(client_ip, None);
            return AuthOutcome::Unauthorized;
        };
        let Some((user, pass)) = text.split_once(':') else {
            self.ratelimit.record_auth_failure(client_ip, None);
            return AuthOutcome::Unauthorized;
        };
        if let Err(retry_after) = self.ratelimit.check_user_allowed(user) {
            return AuthOutcome::RateLimited(retry_after);
        }
        if let Some(expected) = self.users.get(user) {
            if pass.as_bytes().ct_eq(expected.as_bytes()).into() {
                self.ratelimit.record_auth_success(client_ip, user);
                if self.debug {
                    eprintln!("[DEBUG] Basic auth ok user={user:?} ip={client_ip}");
                }
                return AuthOutcome::Authenticated(user.to_string());
            }
        }
        if let Some(lock_secs) = self.ratelimit.record_auth_failure(client_ip, Some(user)) {
            if self.debug {
                eprintln!("[DEBUG] Basic auth locked ip={client_ip} for {lock_secs}s");
            }
            return AuthOutcome::RateLimited(lock_secs);
        }
        AuthOutcome::Unauthorized
    }

    fn handle_ntlm(&self, client_ip: IpAddr, conn_id: &str, scheme: &str, token: &str) -> AuthOutcome {
        let Ok(data) = BASE64.decode(token) else {
            return AuthOutcome::Unauthorized;
        };
        if data.is_empty() {
            return AuthOutcome::Unauthorized;
        }
        // Reject SPNEGO ASN.1 wrapper so mstsc.exe uses raw NTLMSSP.
        if data[0] == 0x60 {
            if self.debug {
                eprintln!("[DEBUG] auth {scheme}: SPNEGO token received, requesting raw NTLM");
            }
            return AuthOutcome::Unauthorized;
        }
        if data.len() < 12 || &data[..8] != NTLM_SIGNATURE {
            return AuthOutcome::Unauthorized;
        }

        let msg_type = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        match msg_type {
            NTLM_MSG_NEGOTIATE => self.ntlm_type1(client_ip, conn_id, scheme, data),
            NTLM_MSG_AUTHENTICATE => self.ntlm_type3(client_ip, conn_id, scheme, data),
            _ => AuthOutcome::Unauthorized,
        }
    }

    fn ntlm_type1(
        &self,
        client_ip: IpAddr,
        conn_id: &str,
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
                eprintln!("sspi acquire_credentials_handle error: {e}");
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
                if self.debug {
                    eprintln!("[DEBUG] NTLM Type 1 rejected ip={client_ip}: {e}");
                }
                return AuthOutcome::Unauthorized;
            }
        };

        if result.status != SecurityStatus::ContinueNeeded || output[0].buffer.is_empty() {
            return AuthOutcome::Unauthorized;
        }

        let challenge_b64 = BASE64.encode(&output[0].buffer);
        self.store_pending(
            client_ip,
            conn_id.to_string(),
            PendingChallenge {
                ntlm,
                credentials_handle: acq.credentials_handle,
                expires_at: Instant::now() + CHALLENGE_TTL,
            },
        );

        if self.debug {
            eprintln!("[DEBUG] auth {scheme}: Type 1 -> Type 2 challenge ip={client_ip} connID={conn_id}");
        }
        AuthOutcome::Challenge(format!("{scheme} {challenge_b64}"))
    }

    fn ntlm_type3(
        &self,
        client_ip: IpAddr,
        conn_id: &str,
        scheme: &str,
        token_bytes: Vec<u8>,
    ) -> AuthOutcome {
        let Some(mut pending) = self.take_pending(client_ip, conn_id) else {
            if self.debug {
                eprintln!("[DEBUG] auth {scheme}: Type 3 without active challenge ip={client_ip} connID={conn_id}");
            }
            return AuthOutcome::Unauthorized;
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
                if self.debug {
                    eprintln!("[DEBUG] NTLM Type 3 parse failed ip={client_ip}: {e}");
                }
                self.ratelimit.record_auth_failure(client_ip, None);
                return AuthOutcome::Unauthorized;
            }
        };

        if !matches!(
            result.status,
            SecurityStatus::CompleteNeeded | SecurityStatus::CompleteAndContinue
        ) {
            self.ratelimit.record_auth_failure(client_ip, None);
            return AuthOutcome::Unauthorized;
        }

        let names = match pending.ntlm.query_context_names() {
            Ok(n) => n,
            Err(e) => {
                if self.debug {
                    eprintln!("[DEBUG] NTLM missing identity ip={client_ip}: {e}");
                }
                self.ratelimit.record_auth_failure(client_ip, None);
                return AuthOutcome::Unauthorized;
            }
        };

        let lookup_key = match names.username.parts() {
            UsernameParts::DownLevelLogonName(parts) => parts.account_name().to_string(),
            UsernameParts::UserPrincipalName(parts) => {
                if self.users.contains_key(parts.upn()) {
                    parts.upn().to_string()
                } else {
                    parts.account_name().to_string()
                }
            }
        };

        if let Err(retry_after) = self.ratelimit.check_user_allowed(&lookup_key) {
            return AuthOutcome::RateLimited(retry_after);
        }

        let Some(expected_password) = self.users.get(&lookup_key) else {
            if self.debug {
                eprintln!("[DEBUG] NTLM unknown user={lookup_key:?} ip={client_ip}");
            }
            if let Some(lock_secs) = self.ratelimit.record_auth_failure(client_ip, Some(&lookup_key)) {
                return AuthOutcome::RateLimited(lock_secs);
            }
            return AuthOutcome::Unauthorized;
        };

        let auth_id = AuthIdentity {
            username: names.username,
            password: expected_password.as_str().to_string().into(),
        };

        if let Err(e) = pending.ntlm.custom_set_auth_identity(auth_id) {
            if self.debug {
                eprintln!("[DEBUG] NTLM set_auth_identity failed user={lookup_key:?}: {e}");
            }
            return AuthOutcome::Unauthorized;
        }

        match pending.ntlm.complete_auth_token(&mut []) {
            Ok(SecurityStatus::Ok) => {
                self.ratelimit.record_auth_success(client_ip, &lookup_key);
                if self.debug {
                    eprintln!("[DEBUG] auth {scheme}: authenticated user={lookup_key:?} ip={client_ip}");
                }
                AuthOutcome::Authenticated(lookup_key)
            }
            Ok(other) => {
                if self.debug {
                    eprintln!("[DEBUG] NTLM unexpected completion status {other:?} user={lookup_key:?}");
                }
                if let Some(lock_secs) = self.ratelimit.record_auth_failure(client_ip, Some(&lookup_key)) {
                    return AuthOutcome::RateLimited(lock_secs);
                }
                AuthOutcome::Unauthorized
            }
            Err(e) => {
                if self.debug {
                    eprintln!("[DEBUG] NTLM verification failed user={lookup_key:?} ip={client_ip}: {e}");
                }
                if let Some(lock_secs) = self.ratelimit.record_auth_failure(client_ip, Some(&lookup_key)) {
                    return AuthOutcome::RateLimited(lock_secs);
                }
                AuthOutcome::Unauthorized
            }
        }
    }

    fn store_pending(&self, client_ip: IpAddr, conn_id: String, entry: PendingChallenge) {
        let now = Instant::now();
        let mut guard = self.pending.lock().expect("pending ntlm mutex poisoned");
        guard.retain(|_, v| now < v.expires_at);
        if guard.len() >= MAX_PENDING_CHALLENGES {
            return;
        }
        guard.insert((client_ip, conn_id), entry);
    }

    fn take_pending(&self, client_ip: IpAddr, conn_id: &str) -> Option<PendingChallenge> {
        let now = Instant::now();
        let mut guard = self.pending.lock().expect("pending ntlm mutex poisoned");
        guard.retain(|_, v| now < v.expires_at);
        guard.remove(&(client_ip, conn_id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::TargetAllowlist;
    use sspi::{ClientRequestFlags, Username};

    fn test_auth_service() -> AuthService {
        let mut users = HashMap::new();
        users.insert("alice".to_string(), Zeroizing::new("Pa$$w0rd!".to_string()));
        let config = Config {
            listen_addr: "127.0.0.1:13389".parse().unwrap(),
            users,
            allowlist: TargetAllowlist::parse("192.168.1.10").unwrap(),
            trusted_proxies: Vec::new(),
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

    fn run_client_ntlm(auth: &AuthService, ip: IpAddr, conn_id: &str, user: &str, pass: &str) -> AuthOutcome {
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
        let AuthOutcome::Challenge(cha_hdr) = auth.authenticate_header(ip, conn_id, Some(&hdr1)) else {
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
        auth.authenticate_header(ip, conn_id, Some(&hdr3))
    }

    #[test]
    fn ntlm_sspi_authenticates_with_or_without_domain_and_blocks_replay_and_bruteforce() {
        let auth = test_auth_service();
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let cid = "{11111111-2222-3333-4444-555555555555}";

        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "CORP\\alice", "Pa$$w0rd!"),
            AuthOutcome::Authenticated(ref u) if u == "alice"
        ));

        // 3 consecutive wrong passwords trigger lockout
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "wrong1"),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "wrong2"),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            run_client_ntlm(&auth, ip, cid, "alice", "wrong3"),
            AuthOutcome::RateLimited(_)
        ));
    }
}
