//! The addresses known to serve a listed domain, as 0.6.0 keeps them (core/ai_dlp.py
//! `ai_addresses`, `_learn`, `_resolve_once`, `_resolve_loop`):
//! - the resolved addresses of every listed domain, of `api.<domain>` and of `www.<domain>`
//!   (re-resolved every `RESOLVE_EVERY` seconds, each lookup limited to 5 s);
//! - the destination of every connection whose ClientHello named a listed domain.
//!
//! The set only grows, up to `AI_ADDRESSES_MAX` entries (0.6.0 never forgets an address).
//! A connection with no server name, or with Encrypted Client Hello, to one of them is
//! intercepted ([`crate::decision`]); so is plain HTTP to one, whatever its Host
//! (`http::inspected`); non-TLS bytes that are not HTTP are closed (R-2.5).

use crate::Shared;
use aidlp_scan::rules_data::{AI_ADDRESSES_MAX, RESOLVE_EVERY};
use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long one DNS lookup may take (0.6.0's `asyncio.wait_for(..., 5)`).
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// The set of known AI addresses. Keys are the text 0.6.0 compares: an address as Python
/// prints it (canonical, which `IpAddr` also gives), or, for a destination given as a name
/// (the CONNECT front-end), the name exactly as sent.
#[derive(Debug, Default)]
pub struct Addresses {
    set: Mutex<HashSet<String>>,
}

/// `host` as a key: an IP address in canonical form, anything else unchanged.
fn key(host: &str) -> String {
    host.parse::<std::net::IpAddr>().map_or_else(
        |_| host.to_string(),
        |ip| match ip {
            // A dual-stack listener shows an IPv4 peer as ::ffff:a.b.c.d.
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
            ip => ip.to_string(),
        },
    )
}

impl Addresses {
    pub fn new() -> Addresses {
        Addresses::default()
    }

    /// Adds `host` (an address, or a destination name) unless the set is full.
    pub fn learn(&self, host: &str) {
        if host.is_empty() {
            return;
        }
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        if (set.len() as i64) < AI_ADDRESSES_MAX {
            set.insert(key(host));
        }
    }

    /// How many addresses are known (the set only grows: a change shows as a new count).
    pub fn count(&self) -> usize {
        self.set.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether `host` is a known AI address.
    pub fn contains(&self, host: &str) -> bool {
        self.set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&key(host))
    }
}

/// The names 0.6.0 resolves for each listed domain.
fn names(domain: &str) -> [String; 3] {
    [
        domain.to_string(),
        format!("api.{domain}"),
        format!("www.{domain}"),
    ]
}

/// One refresh: every listed domain's three names, resolved with `lookup` (a name to its
/// addresses); a failure or a lookup over 5 s is skipped, as in 0.6.0.
pub async fn resolve_once<F, Fut>(addresses: &Addresses, domains: &[String], lookup: F)
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<std::net::IpAddr>>>,
{
    for domain in domains {
        for name in names(domain) {
            if let Ok(Ok(found)) = tokio::time::timeout(LOOKUP_TIMEOUT, lookup(name)).await {
                for ip in found {
                    addresses.learn(&ip.to_string());
                }
            }
        }
    }
}

/// The system resolver on port 443, as `getaddrinfo(name, 443, SOCK_STREAM)`.
async fn system_lookup(name: String) -> std::io::Result<Vec<std::net::IpAddr>> {
    Ok(tokio::net::lookup_host((name.as_str(), 443))
        .await?
        .map(|a| a.ip())
        .collect())
}

/// Refreshes the set now and then every `RESOLVE_EVERY` seconds, for as long as the proxy runs.
pub(crate) async fn resolve_loop(shared: Arc<Shared>) {
    loop {
        let listed = shared.domains.current().await.inspect.clone();
        resolve_once(&shared.addresses, &listed, system_lookup).await;
        tokio::time::sleep(Duration::from_secs(RESOLVE_EVERY as u64)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn learns_and_matches_canonical_addresses() {
        let a = Addresses::new();
        assert!(!a.contains("127.0.0.4"));
        a.learn("127.0.0.4");
        a.learn("2001:0db8:0:0:0:0:0:1");
        assert!(a.contains("127.0.0.4"));
        assert!(a.contains("2001:db8::1"));
        assert!(!a.contains("127.0.0.5"));
        // An IPv4-mapped IPv6 address is the IPv4 address, either way round.
        a.learn("::ffff:192.0.2.7");
        assert!(a.contains("192.0.2.7"));
        a.learn("192.0.2.8");
        assert!(a.contains("::ffff:192.0.2.8"));
        assert!(!a.contains("::ffff:192.0.2.9"));
        a.learn("");
        assert!(!a.contains(""));
    }

    #[tokio::test]
    async fn resolves_three_names_per_domain_and_skips_failures() {
        let a = Addresses::new();
        let seen = Mutex::new(Vec::new());
        let lookup = |name: String| {
            seen.lock().unwrap().push(name.clone());
            async move {
                match name.as_str() {
                    "example.test" => Ok(vec!["192.0.2.1".parse::<IpAddr>().unwrap()]),
                    "api.example.test" => Ok(vec![
                        "192.0.2.2".parse().unwrap(),
                        "2001:db8::2".parse().unwrap(),
                    ]),
                    _ => Err(std::io::Error::other("no such name")),
                }
            }
        };
        resolve_once(&a, &["example.test".to_string()], lookup).await;
        assert_eq!(
            *seen.lock().unwrap(),
            ["example.test", "api.example.test", "www.example.test"]
        );
        for ip in ["192.0.2.1", "192.0.2.2", "2001:db8::2"] {
            assert!(a.contains(ip), "{ip}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_over_five_seconds_is_skipped() {
        let a = Addresses::new();
        let lookup = |name: String| async move {
            if name == "slow.test" {
                std::future::pending::<()>().await;
            }
            Ok(vec!["192.0.2.9".parse::<IpAddr>().unwrap()])
        };
        resolve_once(&a, &["slow.test".to_string()], lookup).await;
        // slow.test timed out; api.slow.test and www.slow.test answered.
        assert!(a.contains("192.0.2.9"));
    }

    #[test]
    fn the_set_stops_growing_at_the_cap() {
        let a = Addresses::new();
        {
            let mut set = a.set.lock().unwrap();
            for i in 0..AI_ADDRESSES_MAX {
                set.insert(format!("n{i}"));
            }
        }
        a.learn("192.0.2.1");
        assert!(!a.contains("192.0.2.1"));
        assert!(a.contains("n0"));
    }
}
