//! Which hosts the agent may call (`requirement/agent-dials-only-named-hosts`).
//!
//! The origin in a request frame comes from Socket0. The agent still checks
//! it, because it is the last program that can: HTTPS only, port 443, a public
//! address, and on the machine's own allow-list when one is set. The address
//! check runs on the addresses the name actually resolves to, through
//! [`PublicOnlyResolver`], not only on the name.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// A refusal the caller is told about by code. No network connection was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadOrigin,
    NotHttps,
    NotPort443,
    NotPublic,
    NotAllowed,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::BadOrigin => "origin_malformed",
            Self::NotHttps => "origin_not_https",
            Self::NotPort443 => "origin_not_port_443",
            Self::NotPublic => "origin_not_public",
            Self::NotAllowed => "origin_not_on_allow_list",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HostPolicy {
    /// Hosts this machine agrees to call. Empty means any public host.
    pub allow: Vec<String>,
    /// One exact origin exempt from every check, for local development against
    /// a stand-in provider. The command line offers it in debug builds only.
    pub development_origin: Option<String>,
}

impl HostPolicy {
    /// The origin to call, or why not.
    pub fn check(&self, origin: &str) -> Result<Url, Refusal> {
        let url = Url::parse(origin).map_err(|_| Refusal::BadOrigin)?;
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
            return Err(Refusal::BadOrigin);
        }
        if self.is_development_origin(origin) {
            return Ok(url);
        }
        if url.scheme() != "https" {
            return Err(Refusal::NotHttps);
        }
        if url.port_or_known_default() != Some(443) {
            return Err(Refusal::NotPort443);
        }
        let host = match url.host() {
            Some(Host::Domain(name)) => name.to_ascii_lowercase(),
            Some(Host::Ipv4(ip)) if is_public(IpAddr::V4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) if is_public(IpAddr::V6(ip)) => ip.to_string(),
            Some(_) => return Err(Refusal::NotPublic),
            None => return Err(Refusal::BadOrigin),
        };
        if host == "localhost" || host.ends_with(".localhost") {
            return Err(Refusal::NotPublic);
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|allowed| allowed.eq_ignore_ascii_case(&host)) {
            return Err(Refusal::NotAllowed);
        }
        Ok(url)
    }

    pub fn is_development_origin(&self, origin: &str) -> bool {
        self.development_origin
            .as_deref()
            .is_some_and(|allowed| allowed.trim_end_matches('/') == origin.trim_end_matches('/'))
    }
}

/// True for an address on the public internet: not loopback, private,
/// link-local, shared (CGNAT), multicast, documentation, or unspecified.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // 100.64.0.0/10, shared address space
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24, protocol assignments
        || (a == 198 && (18..20).contains(&b)) // 198.18.0.0/15, benchmarking
        || a >= 240) // reserved
}

/// IPv6 is an allow-list: global unicast `2000::/3` only, minus the ranges inside it
/// that are not ordinary hosts or that carry an IPv4 address of someone's choosing.
/// Everything outside `2000::/3` is refused, which covers loopback, unspecified,
/// IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, unique local,
/// link-local, site-local and multicast.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    if (first & 0xe000) != 0x2000 {
        return false;
    }
    !((first == 0x2001 && second < 0x0200) // 2001::/23, protocol assignments, Teredo included
        || (first == 0x2001 && second == 0x0db8) // 2001:db8::/32, documentation
        || first == 0x2002 // 2002::/16, 6to4: embeds an IPv4 address
        || (first == 0x3fff && second < 0x1000)) // 3fff::/20, documentation
}

/// A resolver that drops every non-public address, so a public name that
/// resolves to an internal address is not called. With `allow_all` it passes
/// everything through, for the development origin.
#[derive(Debug, Clone, Default)]
pub struct PublicOnlyResolver {
    pub allow_all: bool,
}

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_all = self.allow_all;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let kept: Vec<SocketAddr> = found.filter(|address| allow_all || is_public(address.ip())).collect();
            if kept.is_empty() {
                return Err("no public address for this host".into());
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> HostPolicy {
        HostPolicy::default()
    }

    #[test]
    fn a_public_https_origin_is_allowed() {
        assert!(policy().check("https://api.hubapi.com").is_ok());
        assert!(policy().check("https://api.hubapi.com:443/").is_ok());
    }

    #[test]
    fn plain_http_and_other_ports_are_refused() {
        assert_eq!(policy().check("http://api.hubapi.com").unwrap_err(), Refusal::NotHttps);
        assert_eq!(policy().check("https://api.hubapi.com:8443").unwrap_err(), Refusal::NotPort443);
    }

    #[test]
    fn an_origin_with_a_path_or_credentials_is_malformed() {
        assert_eq!(policy().check("https://api.hubapi.com/v1").unwrap_err(), Refusal::BadOrigin);
        assert_eq!(policy().check("https://user@api.hubapi.com").unwrap_err(), Refusal::BadOrigin);
        assert_eq!(policy().check("not a url").unwrap_err(), Refusal::BadOrigin);
    }

    #[test]
    fn private_and_loopback_literals_are_refused() {
        for origin in [
            "https://127.0.0.1",
            "https://10.0.0.5",
            "https://192.168.1.1",
            "https://172.16.0.1",
            "https://169.254.169.254",
            "https://100.64.0.1",
            "https://[::1]",
            "https://[fd00::1]",
            "https://[fe80::1]",
            "https://[::ffff:10.0.0.1]",
            "https://localhost",
            "https://db.localhost",
        ] {
            assert_eq!(policy().check(origin).unwrap_err(), Refusal::NotPublic, "{origin}");
        }
    }

    #[test]
    fn the_allow_list_is_exact_and_case_insensitive() {
        let policy = HostPolicy {
            allow: vec!["API.hubapi.com".into()],
            development_origin: None,
        };
        assert!(policy.check("https://api.hubapi.com").is_ok());
        assert_eq!(policy.check("https://evil.hubapi.com").unwrap_err(), Refusal::NotAllowed);
    }

    #[test]
    fn the_development_origin_is_one_exact_origin() {
        let policy = HostPolicy {
            allow: vec![],
            development_origin: Some("http://127.0.0.1:8798".into()),
        };
        assert!(policy.check("http://127.0.0.1:8798").is_ok());
        assert_eq!(policy.check("http://127.0.0.1:8799").unwrap_err(), Refusal::NotHttps);
    }

    #[test]
    fn public_addresses_are_public() {
        assert!(is_public("8.8.8.8".parse().unwrap()));
        assert!(is_public("2606:4700:4700::1111".parse().unwrap()));
        assert!(is_public("2a00:1450:4001:81b::200e".parse().unwrap()));
        for hidden in [
            "64:ff9b::a00:1",   // NAT64 to 10.0.0.1
            "64:ff9b:1::a00:1", // local-use NAT64
            "::10.0.0.1",       // IPv4-compatible
            "::ffff:127.0.0.1", // IPv4-mapped loopback
            "2002:a00:1::1",    // 6to4 to 10.0.0.1
            "2001::a00:1",      // Teredo
            "2001:db8::1",      // documentation
            "3fff::1",          // documentation
            "fec0::1",          // site-local
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::1",
            "::",
        ] {
            assert!(!is_public(hidden.parse().unwrap()), "{hidden}");
        }
    }
}
