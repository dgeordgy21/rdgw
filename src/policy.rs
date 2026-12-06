use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use ipnet::Ipv4Net;

#[derive(Clone, Debug, Default)]
pub struct TargetAllowlist {
    cidrs: Vec<Ipv4Net>,
    hosts: Vec<String>,
}

impl TargetAllowlist {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut cidrs = Vec::new();
        let mut hosts = Vec::new();
        for raw in spec.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if entry.contains('/') {
                let net: Ipv4Net = entry
                    .parse()
                    .map_err(|e| format!("invalid IPv4 CIDR {entry:?}: {e}"))?;
                cidrs.push(net);
                continue;
            }
            if let Ok(ip) = entry.parse::<IpAddr>() {
                let IpAddr::V4(ip4) = ip else {
                    return Err(format!("only IPv4 targets are supported: {entry:?}"));
                };
                cidrs.push(Ipv4Net::from(ip4));
                continue;
            }
            if !is_valid_hostname(entry) {
                return Err(format!("invalid target hostname in allowlist: {entry:?}"));
            }
            hosts.push(entry.to_ascii_lowercase());
        }
        Ok(Self { cidrs, hosts })
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty() && self.hosts.is_empty()
    }

    pub fn has_hostnames(&self) -> bool {
        !self.hosts.is_empty()
    }

    pub fn contains_host(&self, raw_host: &str) -> bool {
        let lower_host = raw_host.to_ascii_lowercase();
        self.hosts.iter().any(|h| h == &lower_host)
    }

    pub fn matches_direct_ip(&self, ip: Ipv4Addr) -> bool {
        !is_forbidden_ipv4(ip) && self.cidrs.iter().any(|net| net.contains(&ip))
    }

    pub fn validate_dns_records(&self, raw_host: &str, ips: &[Ipv4Addr]) -> Result<Ipv4Addr, String> {
        if !self.contains_host(raw_host) {
            return Err(format!("hostname {raw_host:?} not in target allowlist"));
        }
        if ips.is_empty() {
            return Err(format!("no IPv4 address resolved for {raw_host:?}"));
        }

        // Every returned A record must satisfy the network policy to prevent mixed-record DNS rebinding.
        for &ip in ips {
            if is_forbidden_ipv4(ip) {
                return Err(format!("resolved IP {ip} for {raw_host:?} is forbidden"));
            }
            if !self.cidrs.is_empty() {
                if !self.cidrs.iter().any(|net| net.contains(&ip)) {
                    return Err(format!(
                        "resolved IP {ip} for {raw_host:?} is outside authorized CIDRs"
                    ));
                }
            } else if is_private_or_reserved_ipv4(ip) {
                return Err(format!(
                    "resolved IP {ip} for {raw_host:?} is in a private/reserved range not covered by an explicit CIDR"
                ));
            }
        }

        Ok(ips[0])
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

pub fn is_private_or_reserved_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_future_reserved = o[0] >= 240;

    is_forbidden_ipv4(ip)
        || ip.is_private()
        || is_cgnat
        || is_benchmark
        || is_ietf_protocol
        || is_future_reserved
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

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let IpAddr::V4(ip4) = ip else {
            return Err("IPv6 targets are not supported".to_string());
        };
        if allowlist.matches_direct_ip(ip4) {
            return Ok(SocketAddr::V4(SocketAddrV4::new(ip4, port)));
        }
        return Err(format!("target {trimmed:?}:{port} blocked by network policy"));
    }

    if !allowlist.contains_host(trimmed) {
        return Err(format!("target {trimmed:?}:{port} blocked by network policy"));
    }

    let resolved = tokio::net::lookup_host((trimmed, port))
        .await
        .map_err(|e| format!("dns lookup failed for {trimmed:?}: {e}"))?;
    let ips: Vec<Ipv4Addr> = resolved
        .filter_map(|sa| match sa {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect();

    let validated_ip = allowlist.validate_dns_records(trimmed, &ips)?;
    Ok(SocketAddr::V4(SocketAddrV4::new(validated_ip, port)))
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

    #[test]
    fn validates_all_dns_a_records_against_cidrs_and_private_ranges() {
        // With explicit CIDR, DNS host can only resolve into that CIDR
        let with_cidr = TargetAllowlist::parse("192.168.50.0/24,rdp-srv.internal").unwrap();
        assert_eq!(
            with_cidr
                .validate_dns_records("rdp-srv.internal", &[Ipv4Addr::new(192, 168, 50, 10)])
                .unwrap(),
            Ipv4Addr::new(192, 168, 50, 10)
        );
        // Any private IP outside 192.168.50.0/24 is rejected
        assert!(with_cidr
            .validate_dns_records("rdp-srv.internal", &[Ipv4Addr::new(10, 0, 0, 5)])
            .is_err());
        // Mixed record (1 allowed + 1 unauthorized) is rejected as a whole
        assert!(with_cidr
            .validate_dns_records(
                "rdp-srv.internal",
                &[
                    Ipv4Addr::new(192, 168, 50, 10),
                    Ipv4Addr::new(10, 0, 0, 5)
                ]
            )
            .is_err());

        // Without explicit CIDRs, DNS hostname blocks all private/CGNAT ranges
        let host_only = TargetAllowlist::parse("rdp.example.net").unwrap();
        assert!(host_only
            .validate_dns_records("rdp.example.net", &[Ipv4Addr::new(10, 0, 0, 5)])
            .is_err());
        assert!(host_only
            .validate_dns_records("rdp.example.net", &[Ipv4Addr::new(172, 16, 0, 10)])
            .is_err());
        assert!(host_only
            .validate_dns_records("rdp.example.net", &[Ipv4Addr::new(192, 168, 1, 50)])
            .is_err());
        assert!(host_only
            .validate_dns_records("rdp.example.net", &[Ipv4Addr::new(100, 64, 0, 1)])
            .is_err());
        // Public non-reserved IP passes
        assert_eq!(
            host_only
                .validate_dns_records("rdp.example.net", &[Ipv4Addr::new(93, 184, 216, 34)])
                .unwrap(),
            Ipv4Addr::new(93, 184, 216, 34)
        );
    }
}
