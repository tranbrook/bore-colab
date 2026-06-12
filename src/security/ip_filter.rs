//! IP-based access control with CIDR support.
//!
//! Supports allowlist and blocklist modes:
//! - Allowlist: deny by default, only allow matching IPs/CIDRs
//! - Blocklist: allow by default, block matching IPs/CIDRs
//!
//! Uses the `ipnet` crate for efficient CIDR matching.

use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;
use tracing::info;

/// IP access control filter with allowlist and blocklist.
#[derive(Clone, Debug)]
pub struct IpFilter {
    /// If non-empty, only these IPs/CIDRs are allowed (deny-by-default).
    allowlist: Vec<IpNet>,
    /// These IPs/CIDRs are always blocked (takes priority over allowlist).
    blocklist: Vec<IpNet>,
}

impl IpFilter {
    /// Create a new IP filter with empty lists (allow-all).
    pub fn new() -> Self {
        IpFilter {
            allowlist: Vec::new(),
            blocklist: Vec::new(),
        }
    }

    /// Parse a CIDR or IP string into an IpNet.
    fn parse_net(s: &str) -> Result<IpNet> {
        // Try as CIDR first
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(net);
        }
        // Try as single IP (auto-convert to /32 or /128)
        let ip: IpAddr = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP or CIDR: {}", s))?;
        let cidr: IpNet = match ip {
            IpAddr::V4(_) => format!("{}/32", s)
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid CIDR"))?,
            IpAddr::V6(_) => format!("{}/128", s)
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid CIDR"))?,
        };
        Ok(cidr)
    }

    /// Add CIDRs/IPs to the allowlist from a comma-separated string.
    pub fn extend_allowlist(&mut self, entries: &[String]) -> Result<()> {
        for entry in entries {
            let net = Self::parse_net(entry.trim())?;
            info!(%net, "added to IP allowlist");
            self.allowlist.push(net);
        }
        Ok(())
    }

    /// Add CIDRs/IPs to the blocklist from a comma-separated string.
    pub fn extend_blocklist(&mut self, entries: &[String]) -> Result<()> {
        for entry in entries {
            let net = Self::parse_net(entry.trim())?;
            info!(%net, "added to IP blocklist");
            self.blocklist.push(net);
        }
        Ok(())
    }

    /// Check if a given IP address is allowed.
    ///
    /// Blocklist takes priority: if IP matches any blocklist entry, denied.
    /// If allowlist is non-empty, IP must match at least one entry.
    /// If allowlist is empty, all non-blocked IPs are allowed.
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        // Blocklist has highest priority
        for net in &self.blocklist {
            if net.contains(&ip) {
                return false;
            }
        }

        // If allowlist is empty, allow all (that aren't blocked)
        if self.allowlist.is_empty() {
            return true;
        }

        // Must match at least one allowlist entry
        self.allowlist.iter().any(|net| net.contains(&ip))
    }

    /// Returns true if no filtering rules are configured (allow-all).
    pub fn is_empty(&self) -> bool {
        self.allowlist.is_empty() && self.blocklist.is_empty()
    }

    /// Returns the number of allowlist + blocklist rules.
    pub fn rule_count(&self) -> (usize, usize) {
        (self.allowlist.len(), self.blocklist.len())
    }
}

impl Default for IpFilter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_empty_filter_allows_all() {
        let filter = IpFilter::new();
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(filter.is_empty());
    }

    #[test]
    fn test_allowlist_only() {
        let mut filter = IpFilter::new();
        filter.extend_allowlist(&["10.0.0.0/8".to_string()]).unwrap();

        // Within CIDR
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));

        // Outside CIDR
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
    }

    #[test]
    fn test_blocklist_priority() {
        let mut filter = IpFilter::new();
        filter.extend_allowlist(&["10.0.0.0/8".to_string()]).unwrap();
        filter.extend_blocklist(&["10.0.0.100".to_string()]).unwrap();

        // Allowed by allowlist
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));

        // Blocked even though in allowlist
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100))));
    }

    #[test]
    fn test_blocklist_only() {
        let mut filter = IpFilter::new();
        filter.extend_blocklist(&["192.168.1.0/24".to_string()]).unwrap();

        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254))));
    }

    #[test]
    fn test_ipv6() {
        let mut filter = IpFilter::new();
        filter
            .extend_allowlist(&["::1/128".to_string(), "fd00::/8".to_string()])
            .unwrap();

        assert!(filter.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(filter.is_allowed(IpAddr::V6("fd00::1".parse().unwrap())));
        assert!(!filter.is_allowed(IpAddr::V6("fe80::1".parse().unwrap())));
    }

    #[test]
    fn test_single_ip_parsing() {
        let mut filter = IpFilter::new();
        filter
            .extend_allowlist(&["1.2.3.4".to_string()])
            .unwrap();
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))));
    }

    #[test]
    fn test_invalid_cidr() {
        let mut filter = IpFilter::new();
        assert!(filter.extend_allowlist(&["not-an-ip".to_string()]).is_err());
        assert!(filter.extend_allowlist(&["999.999.999.999".to_string()]).is_err());
    }

    #[test]
    fn test_multiple_allowlist_entries() {
        let mut filter = IpFilter::new();
        filter
            .extend_allowlist(&[
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ])
            .unwrap();

        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 1))));
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 1))));
        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn test_loopback_blocklist() {
        let mut filter = IpFilter::new();
        filter
            .extend_blocklist(&["127.0.0.0/8".to_string(), "::1/128".to_string()])
            .unwrap();

        assert!(!filter.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!filter.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(filter.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    }
}
