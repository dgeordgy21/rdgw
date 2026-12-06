use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use zeroize::Zeroizing;

use crate::policy::TargetAllowlist;

#[derive(Clone)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub users: HashMap<String, Zeroizing<String>>,
    pub allowlist: TargetAllowlist,
    pub trusted_proxies: Vec<IpNet>,
    pub max_tcp_connections: usize,
    pub max_tcp_per_ip: usize,
    pub max_global_sessions: usize,
    pub max_user_sessions: usize,
    pub auth_max_failures: u32,
    pub auth_window: Duration,
    pub auth_lockout: Duration,
    pub allow_basic: bool,
    pub allow_origins: Vec<String>,
    pub debug: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let listen_raw = env_or_default("RDGW_LISTEN", "127.0.0.1:13389");
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|e| format!("invalid RDGW_LISTEN {listen_raw:?}: {e}"))?;

        let creds_raw = env::var("RDGW_CREDENTIALS").unwrap_or_default();
        let users = parse_credentials(&creds_raw)?;

        let allow_raw = env::var("RDGW_ALLOW_TARGETS").unwrap_or_default();
        let allowlist = TargetAllowlist::parse(&allow_raw)?;
        if allowlist.is_empty() {
            return Err(
                "RDGW_ALLOW_TARGETS is required (deny-by-default SSRF policy: specify allowed RDP IPs, CIDRs, or hostnames)".to_string(),
            );
        }
        if allowlist.has_hostnames() {
            eprintln!(
                "[WARN] RDGW_ALLOW_TARGETS contains DNS hostname(s); all resolved A records are validated against explicit CIDRs (or non-private ranges if no CIDR is set), prefer static IPv4s"
            );
        }

        let proxies_raw = env_or_default("RDGW_TRUSTED_PROXIES", "127.0.0.1/32,::1/128");
        let trusted_proxies = parse_ipnets(&proxies_raw)?;

        let max_tcp_connections = parse_usize_env("RDGW_MAX_TCP_CONNECTIONS", 256, 16, 8192)?;
        let max_tcp_per_ip = parse_usize_env("RDGW_MAX_TCP_PER_IP", 32, 2, 1024)?;
        let max_global_sessions = parse_usize_env("RDGW_MAX_GLOBAL_SESSIONS", 64, 1, 4096)?;
        let max_user_sessions = parse_usize_env("RDGW_MAX_USER_SESSIONS", 2, 1, 128)?;
        let auth_max_failures = parse_u32_env("RDGW_AUTH_MAX_FAILURES", 5, 1, 100)?;
        let auth_window_secs = parse_u64_env("RDGW_AUTH_WINDOW_SECS", 60, 5, 3600)?;
        let auth_lockout_secs = parse_u64_env("RDGW_AUTH_LOCKOUT_SECS", 300, 10, 86400)?;
        let allow_basic = parse_bool_env("RDGW_ALLOW_BASIC", false);
        let debug = parse_bool_env("RDGW_DEBUG", false);

        let allow_origins = env::var("RDGW_ALLOW_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();

        Ok(Self {
            listen_addr,
            users,
            allowlist,
            trusted_proxies,
            max_tcp_connections,
            max_tcp_per_ip,
            max_global_sessions,
            max_user_sessions,
            auth_max_failures,
            auth_window: Duration::from_secs(auth_window_secs),
            auth_lockout: Duration::from_secs(auth_lockout_secs),
            allow_basic,
            allow_origins,
            debug,
        })
    }

    pub fn is_trusted_proxy(&self, peer_ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(&peer_ip))
    }
}

pub fn parse_credentials(raw: &str) -> Result<HashMap<String, Zeroizing<String>>, String> {
    let mut users = HashMap::new();
    for entry in raw.split([',', '\n']) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((user, pass)) = trimmed.split_once(':') else {
            return Err("invalid RDGW_CREDENTIALS entry (expected user:password)".to_string());
        };
        if user.is_empty() || pass.is_empty() {
            return Err("invalid RDGW_CREDENTIALS entry (empty username or password)".to_string());
        }
        if user.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("invalid RDGW_CREDENTIALS username".to_string());
        }
        users.insert(user.to_string(), Zeroizing::new(pass.to_string()));
    }
    if users.is_empty() {
        return Err("RDGW_CREDENTIALS must define at least one user:password entry".to_string());
    }
    Ok(users)
}

pub fn parse_ipnets(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for part in raw.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        if let Ok(net) = entry.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            return Err(format!("invalid trusted proxy IP/CIDR: {entry:?}"));
        }
    }
    Ok(nets)
}

fn env_or_default(key: &str, fallback: &str) -> String {
    match env::var(key) {
        Ok(val) if !val.trim().is_empty() => val.trim().to_string(),
        _ => fallback.to_string(),
    }
}

fn parse_bool_env(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        Err(_) => default,
    }
}

fn parse_usize_env(key: &str, default: usize, min: usize, max: usize) -> Result<usize, String> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => {
            let parsed: usize = v
                .trim()
                .parse()
                .map_err(|e| format!("invalid {key}: {e}"))?;
            if parsed < min || parsed > max {
                return Err(format!("{key} must be between {min} and {max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn parse_u32_env(key: &str, default: u32, min: u32, max: u32) -> Result<u32, String> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => {
            let parsed: u32 = v
                .trim()
                .parse()
                .map_err(|e| format!("invalid {key}: {e}"))?;
            if parsed < min || parsed > max {
                return Err(format!("{key} must be between {min} and {max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn parse_u64_env(key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => {
            let parsed: u64 = v
                .trim()
                .parse()
                .map_err(|e| format!("invalid {key}: {e}"))?;
            if parsed < min || parsed > max {
                return Err(format!("{key} must be between {min} and {max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_empty_or_malformed_credentials() {
        assert!(parse_credentials("").is_err());
        assert!(parse_credentials("alice:").is_err());
        assert!(parse_credentials(":secret").is_err());
        assert!(parse_credentials("alice").is_err());
        let ok = parse_credentials("alice:Str0ng#Pass1,bob:Another#Pass2").unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok.get("alice").unwrap().as_str(), "Str0ng#Pass1");
    }
}
