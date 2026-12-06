use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use ipnet::Ipv4Net;

#[derive(Clone, Debug)]
pub enum TargetMatcher {
    Cidr(Ipv4Net),
    Host(String),
}

#[derive(Clone, Debug, Default)]
pub struct TargetAllowlist {
    matchers: Vec<TargetMatcher>,
}

impl TargetAllowlist {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut matchers = Vec::new();
        for raw in spec.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if entry.contains('/') {
                let net: Ipv4Net = entry
                    .parse()
                    .map_err(|e| format!("invalid IPv4 CIDR {entry:?}: {e}"))?;
                matchers.push(TargetMatcher::Cidr(net));
                continue;
            }
            if let Ok(ip) = entry.parse::<IpAddr>() {
                let IpAddr::V4(ip4) = ip else {
                    return Err(format!("only IPv4 targets are supported: {entry:?}"));
                };
                matchers.push(TargetMatcher::Cidr(Ipv4Net::from(ip4)));
                continue;
            }
            if !is_valid_hostname(entry) {
                return Err(format!("invalid target hostname in allowlist: {entry:?}"));
            }
            matchers.push(TargetMatcher::Host(entry.to_ascii_lowercase()));
        }
        Ok(Self { matchers })
    }

    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    pub fn has_hostnames(&self) -> bool {
        self.matchers
            .iter()
            .any(|m| matches!(m, TargetMatcher::Host(_)))
    }

    pub fn matches(&self, raw_host: &str, ip: Ipv4Addr) -> bool {
        if is_forbidden_ipv4(ip) {
            return false;
        }
        let lower_host = raw_host.to_ascii_lowercase();
        self.matchers.iter().any(|m| match m {
            TargetMatcher::Host(allowed) => allowed == &lower_host,
            TargetMatcher::Cidr(net) => net.contains(&ip),
        })
    }
}

pub fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
}

pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub async fn resolve_and_validate_target(
    allowlist: &TargetAllowlist,
    host: &str,
    port: u16,
) -> Result<SocketAddr, String> {
    if port != 3389 {
        return Err(format!("disallowed destination port: {port}"));
    }
    let trimmed = host.trim();
    if !is_valid_hostname(trimmed) {
        return Err("invalid target host".to_string());
    }
    if allowlist.is_empty() {
        return Err("target allowlist is empty".to_string());
    }

    let candidate_ips: Vec<Ipv4Addr> = if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip4) => vec![ip4],
            IpAddr::V6(_) => return Err("IPv6 targets are not supported".to_string()),
        }
    } else {
        let resolved = tokio::net::lookup_host((trimmed, port))
            .await
            .map_err(|e| format!("dns lookup failed for {trimmed:?}: {e}"))?;
        let ips: Vec<Ipv4Addr> = resolved
            .filter_map(|sa| match sa {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
            .collect();
        if ips.is_empty() {
            return Err(format!("no IPv4 address resolved for {trimmed:?}"));
        }
        ips
    };

    for ip in candidate_ips {
        if allowlist.matches(trimmed, ip) {
            return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }

    Err(format!("target {trimmed:?}:{port} blocked by network policy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_non_3389_loopback_metadata_and_unlisted_targets() {
        let allow = TargetAllowlist::parse("192.168.50.0/24,rdp-srv.internal").unwrap();

        assert!(resolve_and_validate_target(&allow, "192.168.50.10", 22)
            .await
            .is_err());
        assert!(resolve_and_validate_target(&allow, "127.0.0.1", 3389)
            .await
            .is_err());
        assert!(resolve_and_validate_target(&allow, "169.254.169.254", 3389)
            .await
            .is_err());
        assert!(resolve_and_validate_target(&allow, "10.0.0.15", 3389)
            .await
            .is_err());

        let ok = resolve_and_validate_target(&allow, "192.168.50.10", 3389)
            .await
            .unwrap();
        assert_eq!(ok.to_string(), "192.168.50.10:3389");
    }

    #[tokio::test]
    async fn blocks_loopback_even_under_broad_cidr() {
        let allow = TargetAllowlist::parse("0.0.0.0/0").unwrap();
        assert!(resolve_and_validate_target(&allow, "127.0.0.1", 3389)
            .await
            .is_err());
        assert!(resolve_and_validate_target(&allow, "169.254.169.254", 3389)
            .await
            .is_err());
        assert!(resolve_and_validate_target(&allow, "0.0.0.0", 3389)
            .await
            .is_err());
    }

    #[test]
    fn enforces_rfc1123_hostnames() {
        assert!(is_valid_hostname("rdp-srv.internal"));
        assert!(is_valid_hostname("192.168.1.50"));
        assert!(is_valid_hostname("win11-pc01"));

        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("*.internal"));
        assert!(!is_valid_hostname("host;id"));
        assert!(!is_valid_hostname("host?name"));
        assert!(!is_valid_hostname("-bad.host"));
        assert!(!is_valid_hostname("bad-.host"));
        assert!(!is_valid_hostname("a..b"));
        assert!(!is_valid_hostname("host/path"));
    }
}
