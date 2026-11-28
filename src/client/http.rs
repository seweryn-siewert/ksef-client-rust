//! Transport: HTTP clients, URL policy, response size limits and polling budgets.
//!
//! The library uses two separate HTTP clients:
//!
//! * the **API client** talks only to the configured KSeF base URL. It never follows redirects,
//!   so a bearer token or a signed XAdES document is never sent to another address;
//! * the **storage client** uploads batch parts and downloads export parts from the pre-signed
//!   URLs returned by KSeF. It has no default headers, no cookie store and never sends
//!   credentials. Every URL (and every redirect target) is checked against the
//!   [`TransportPolicy`] before a request is made.

use crate::client::error::{ErrorBody, IntegrityProblem, KsefError};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Response, Url};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// KSeF: at most 10 000 invoices per export package, plus `_metadata.json`.
const MAX_INVOICES_PER_PACKAGE: usize = 10_000;
/// Margin over the KSeF limits for the default archive entry count.
const ARCHIVE_ENTRY_MARGIN: usize = 100;
/// Part transfers (up to 50 MB) get at least this much time, whatever the API timeout.
const MIN_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

/// Size limits for data read from the network and from archives. The defaults follow the KSeF
/// limits (invoice up to 3 MB with attachments, export parts up to 50 MB, at most 10 000
/// invoices per export package) with a margin.
#[derive(Debug, Clone)]
pub struct Limits {
    /// JSON responses of the API.
    pub json_response: u64,
    /// Error responses (longer bodies are cut, not rejected).
    pub error_body: u64,
    /// Single documents: invoice XML, UPO.
    pub document: u64,
    /// One encrypted export part as downloaded.
    pub export_part: u64,
    /// One file unpacked from an export package (invoice XML).
    pub archive_entry: u64,
    /// `_metadata.json` unpacked from an export package.
    pub archive_metadata: u64,
    /// All files unpacked from one export package together.
    pub archive_total: u64,
    /// Number of entries in one export package.
    pub archive_entries: usize,
    /// Export packages processed at the same time by one client.
    pub concurrent_imports: usize,
}

impl Default for Limits {
    fn default() -> Self {
        const MIB: u64 = 1024 * 1024;
        Self {
            json_response: 16 * MIB,
            error_body: 64 * 1024,
            document: 64 * MIB,
            export_part: 64 * MIB,
            archive_entry: 16 * MIB,
            archive_metadata: 128 * MIB,
            archive_total: 2048 * MIB,
            archive_entries: MAX_INVOICES_PER_PACKAGE + 1 + ARCHIVE_ENTRY_MARGIN,
            concurrent_imports: 2,
        }
    }
}

/// Attempts and time allowed for polling an asynchronous operation.
#[derive(Debug, Clone, Copy)]
pub struct PollPolicy {
    pub max_attempts: u32,
    pub interval: Duration,
    pub max_elapsed: Duration,
}

impl Default for PollPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 60,
            interval: Duration::from_secs(2),
            max_elapsed: Duration::from_secs(300),
        }
    }
}

/// Result of one polling step.
pub(crate) enum Poll<T> {
    Done(T),
    Pending,
}

/// Repeats `step` until it returns [`Poll::Done`], an error, or the [`PollPolicy`] budget
/// (attempts or time) runs out — then [`KsefError::PollingBudgetExhausted`] with `operation`
/// and `reference_number`.
pub(crate) async fn poll<T, F, Fut>(
    policy: PollPolicy,
    operation: &'static str,
    reference_number: &str,
    mut step: F,
) -> Result<T, KsefError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Poll<T>, KsefError>>,
{
    let start = std::time::Instant::now();
    let mut attempts = 0;
    loop {
        attempts += 1;
        if let Poll::Done(value) = step().await? {
            return Ok(value);
        }
        if attempts >= policy.max_attempts || start.elapsed() + policy.interval > policy.max_elapsed
        {
            return Err(KsefError::PollingBudgetExhausted {
                operation,
                reference_number: reference_number.to_string(),
                attempts,
                elapsed: start.elapsed(),
            });
        }
        tokio::time::sleep(policy.interval).await;
    }
}

/// Rules for the addresses the client may connect to.
#[derive(Debug, Clone)]
pub struct TransportPolicy {
    pub(crate) allow_http: bool,
    pub(crate) storage_hosts: Vec<String>,
    pub(crate) block_private_networks: bool,
    pub(crate) max_storage_redirects: usize,
    pub(crate) timeout: Duration,
    pub(crate) use_system_proxy: bool,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self::production()
    }
}

impl TransportPolicy {
    /// HTTPS only; storage URLs only on hosts in the `mf.gov.pl` domain; private, loopback and
    /// link-local addresses blocked for storage transfers.
    pub fn production() -> Self {
        Self {
            allow_http: false,
            storage_hosts: vec![".mf.gov.pl".to_string()],
            block_private_networks: true,
            max_storage_redirects: 3,
            timeout: Duration::from_secs(30),
            use_system_proxy: true,
        }
    }

    /// For tests against local servers only: allows plain HTTP and local addresses. No storage
    /// host is allowed until added with [`TransportPolicy::allow_storage_host`].
    pub fn local_testing() -> Self {
        Self {
            allow_http: true,
            storage_hosts: Vec::new(),
            block_private_networks: false,
            max_storage_redirects: 3,
            timeout: Duration::from_secs(10),
            use_system_proxy: false,
        }
    }

    /// Allows storage URLs on `host` (exact name or IP) or, when it starts with a dot, on any
    /// subdomain of it (e.g. `.blob.core.windows.net`).
    pub fn allow_storage_host(mut self, host: impl Into<String>) -> Self {
        self.storage_hosts.push(host.into().to_ascii_lowercase());
        self
    }

    /// Blocks (or allows) storage transfers to loopback, private, link-local and other
    /// non-public addresses. The check runs on IP literals in URLs and on every DNS result.
    /// With an HTTP proxy the target name is resolved by the proxy, so the DNS check does not
    /// apply; enabling the block therefore also disables system proxies for storage transfers.
    pub fn block_private_networks(mut self, block: bool) -> Self {
        self.block_private_networks = block;
        self
    }

    pub(crate) fn check_base_url(&self, url: &Url) -> Result<(), KsefError> {
        self.check_common(url, "base URL")?;
        if url.query().is_some() {
            return reject("base URL", "query string not allowed");
        }
        if url.cannot_be_a_base() {
            return reject("base URL", "not a base URL");
        }
        Ok(())
    }

    pub(crate) fn check_storage_url(&self, url: &Url) -> Result<(), KsefError> {
        self.check_common(url, "storage URL")?;
        let host = match host_ip(url) {
            Some(ip) => ip.to_string(),
            None => match url.host_str() {
                Some(d) => d.to_ascii_lowercase(),
                None => return reject("storage URL", "missing host"),
            },
        };
        let allowed = self.storage_hosts.iter().any(|rule| {
            if let Some(suffix) = rule.strip_prefix('.') {
                host.ends_with(rule.as_str()) && host.len() > rule.len() || host == suffix
            } else {
                host == *rule
            }
        });
        if !allowed {
            return Err(KsefError::UrlRejected {
                context: "storage URL",
                reason: format!(
                    "host {} is not on the allowed list",
                    crate::client::error::sanitize_for_log(&host, 80)
                ),
            });
        }
        if self.block_private_networks
            && let Some(ip) = host_ip(url)
            && is_non_public(ip)
        {
            return reject("storage URL", "non-public IP address");
        }
        Ok(())
    }

    fn check_common(&self, url: &Url, context: &'static str) -> Result<(), KsefError> {
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            _ => return reject(context, "scheme must be https"),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return reject(context, "credentials in URL not allowed");
        }
        if url.host().is_none() {
            return reject(context, "missing host");
        }
        if url.fragment().is_some() {
            return reject(context, "fragment not allowed");
        }
        Ok(())
    }

    pub(crate) fn build_api_client(&self) -> Result<reqwest::Client, KsefError> {
        let mut builder = reqwest::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!self.allow_http);
        if !self.use_system_proxy {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|e| KsefError::RuntimeError(format!("HTTP client: {}", e.without_url())))
    }

    pub(crate) fn build_storage_client(self: &Arc<Self>) -> Result<reqwest::Client, KsefError> {
        let policy = Arc::clone(self);
        let redirect = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > policy.max_storage_redirects {
                attempt.error("too many redirects")
            } else if policy.check_storage_url(attempt.url()).is_err() {
                attempt.error("redirect target rejected by the transport policy")
            } else {
                attempt.follow()
            }
        });
        let mut builder = reqwest::Client::builder()
            .timeout(self.timeout.max(MIN_TRANSFER_TIMEOUT))
            .redirect(redirect)
            .referer(false)
            .https_only(!self.allow_http);
        if self.block_private_networks {
            builder = builder
                .no_proxy()
                .dns_resolver(Arc::new(PublicOnlyResolver));
        } else if !self.use_system_proxy {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|e| KsefError::RuntimeError(format!("HTTP client: {}", e.without_url())))
    }
}

fn reject<T>(context: &'static str, reason: &str) -> Result<T, KsefError> {
    Err(KsefError::UrlRejected {
        context,
        reason: reason.to_string(),
    })
}

fn host_ip(url: &Url) -> Option<IpAddr> {
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.parse().ok()
}

/// Loopback, private, link-local, shared (CGNAT), documentation, multicast, broadcast,
/// unspecified and reserved addresses, including IPv4 addresses embedded in IPv6
/// (IPv4-mapped, IPv4-compatible, NAT64, 6to4).
pub(crate) fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_v4(v4);
    }
    // IPv4-compatible (deprecated) ::a.b.c.d
    if seg[..6].iter().all(|s| *s == 0) && !ip.is_loopback() && !ip.is_unspecified() {
        let o = ip.octets();
        return is_non_public_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // NAT64 64:ff9b::/96
    if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6].iter().all(|s| *s == 0) {
        let o = ip.octets();
        return is_non_public_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // 6to4 2002::/16
    if seg[0] == 0x2002 {
        let o = ip.octets();
        return is_non_public_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // unique local
        || (seg[0] & 0xffc0) == 0xfe80 // link-local
        || (seg[0] & 0xffc0) == 0xfec0 // site-local (deprecated)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        || (seg[0] == 0x2001 && seg[1] < 0x0200) // IETF protocol assignments (Teredo, ...)
}

/// DNS resolver that fails when any resolved address is non-public, so a public name cannot be
/// pointed at an internal address.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err("no addresses".into());
            }
            if addrs.iter().any(|a| is_non_public(a.ip())) {
                return Err("name resolves to a non-public address".into());
            }
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Reads a response body, failing as soon as more than `limit` bytes arrive (also when the
/// `Content-Length` header is missing or wrong).
pub(crate) async fn read_limited(
    mut resp: Response,
    limit: u64,
    what: &'static str,
) -> Result<Vec<u8>, KsefError> {
    if let Some(len) = resp.content_length()
        && len > limit
    {
        return Err(KsefError::ResponseTooLarge { what, limit });
    }
    let initial = resp.content_length().unwrap_or(0).min(limit).min(1 << 20);
    let mut buf = Vec::with_capacity(initial as usize);
    while let Some(chunk) = resp.chunk().await? {
        if buf.len() as u64 + chunk.len() as u64 > limit {
            return Err(KsefError::ResponseTooLarge { what, limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Reads at most `limit` bytes of an error response; never fails.
pub(crate) async fn read_error_body(mut resp: Response, limit: u64) -> ErrorBody {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let room = limit.saturating_sub(buf.len() as u64) as usize;
                if chunk.len() > room {
                    buf.extend_from_slice(&chunk[..room]);
                    truncated = true;
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                truncated = true;
                break;
            }
        }
    }
    ErrorBody::new(buf, truncated)
}

/// Reads a document (invoice XML, UPO) and checks it against the `x-ms-meta-hash` header
/// (SHA-256, Base64). The header is described by the API but not declared mandatory, so a
/// missing header is accepted and reported as `None`; a present header that is malformed or
/// does not match is an integrity error.
pub(crate) async fn read_document(
    resp: Response,
    limit: u64,
    what: &'static str,
) -> Result<(Vec<u8>, Option<String>), KsefError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let header = match resp.headers().get("x-ms-meta-hash") {
        None => None,
        Some(v) => Some(
            v.to_str()
                .map_err(|_| integrity(what, IntegrityProblem::HashMismatch))?
                .to_string(),
        ),
    };
    let content = read_limited(resp, limit, what).await?;
    if let Some(expected) = &header {
        let expected = STANDARD
            .decode(expected.trim())
            .map_err(|_| integrity(what, IntegrityProblem::HashMismatch))?;
        if expected.as_slice() != openssl::sha::sha256(&content).as_slice() {
            return Err(integrity(what, IntegrityProblem::HashMismatch));
        }
    }
    Ok((content, header))
}

pub(crate) fn integrity(what: impl Into<String>, problem: IntegrityProblem) -> KsefError {
    KsefError::Integrity {
        what: what.into(),
        problem,
    }
}

/// JSON decoding error without fragments of the input (they could contain tokens or personal
/// data): only the category and the position.
pub(crate) fn json_error(e: serde_json::Error) -> KsefError {
    KsefError::InvalidResponse(format!(
        "invalid JSON ({:?}) at line {} column {}",
        e.classify(),
        e.line(),
        e.column()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert!(is_non_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "195.164.0.1", "2a00:1450:4001::1"] {
            assert!(!is_non_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn storage_url_policy() {
        let p = TransportPolicy::production();
        let ok = Url::parse("https://storage.ksef.mf.gov.pl/a?sig=x").unwrap();
        p.check_storage_url(&ok).unwrap();
        for bad in [
            "http://storage.ksef.mf.gov.pl/a",
            "https://evil.example/a",
            "https://mf.gov.pl.evil.example/a",
            "https://user:pw@storage.ksef.mf.gov.pl/a",
            "https://127.0.0.1/a",
            "https://storage.ksef.mf.gov.pl/a#frag",
        ] {
            assert!(
                p.check_storage_url(&Url::parse(bad).unwrap()).is_err(),
                "{bad}"
            );
        }
        let local = TransportPolicy::local_testing().allow_storage_host("127.0.0.1");
        local
            .check_storage_url(&Url::parse("http://127.0.0.1:9/a").unwrap())
            .unwrap();
        let local_blocking = local.clone().block_private_networks(true);
        assert!(
            local_blocking
                .check_storage_url(&Url::parse("http://127.0.0.1:9/a").unwrap())
                .is_err()
        );
    }

    #[test]
    fn base_url_policy() {
        let p = TransportPolicy::production();
        p.check_base_url(&Url::parse("https://api.ksef.mf.gov.pl/api").unwrap())
            .unwrap();
        for bad in [
            "http://api.ksef.mf.gov.pl/api",
            "https://u:p@api.ksef.mf.gov.pl/api",
            "https://api.ksef.mf.gov.pl/api?x=1",
            "https://api.ksef.mf.gov.pl/api#x",
        ] {
            assert!(
                p.check_base_url(&Url::parse(bad).unwrap()).is_err(),
                "{bad}"
            );
        }
    }
}
