//! The ai-dlp CA, as core/make_ca.py writes it in mitmproxy's confdir layout:
//! `mitmproxy-ca.pem` holds the private key and the certificate. The certificate carries a
//! critical name constraint whose permitted subtrees are the listed (and relay) domains.
//!
//! [`Ca::leaf`] makes the certificate an intercepted connection is served with, shaped as
//! mitmproxy's `certs.dummy_cert` shapes it (0.6.0 runs mitmproxy with upstream_cert=false):
//! - the CA's own public key (mitmproxy reuses the CA key for every leaf);
//! - issuer: the CA's subject; subject: CN = the first name, when shorter than 64 characters;
//! - subjectAltName: the server name (DNS or IP), then the destination address, deduplicated
//!   (critical only when there is no CN);
//! - extendedKeyUsage serverAuth; authorityKeyIdentifier = the CA's subjectKeyIdentifier;
//!   no subjectKeyIdentifier, no basicConstraints, no keyUsage;
//! - valid from 2 days ago for 199 days; a random 159-bit serial; SHA-256 signature;
//! - served with the CA certificate after it, as mitmproxy's chain.
//!
//! Leaves are cached in a bounded LRU ([`LEAF_CACHE`] entries), and made again after
//! [`REISSUE_AFTER`], well before they expire.

use crate::inputs::{FileStamp, settled, stamp};
use crate::log;
use crate::lru::Lru;
use rcgen::PublicKeyData;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// The file in the confdir that holds the CA's key and certificate.
pub const CA_FILE: &str = "mitmproxy-ca.pem";
/// How many leaf certificates are kept.
pub const LEAF_CACHE: usize = 1024;
/// mitmproxy's CERT_VALIDITY_OFFSET: leaves are valid from 2 days ago (clock skew).
const VALIDITY_OFFSET: Duration = Duration::from_secs(2 * 86_400);
/// mitmproxy's CERT_EXPIRY.
const LEAF_EXPIRY: Duration = Duration::from_secs(199 * 86_400);
/// A cached leaf older than this is made again (it still has months left).
pub const REISSUE_AFTER: Duration = Duration::from_secs(30 * 86_400);

/// Why the CA cannot be used, or a leaf not made.
#[derive(Debug)]
pub enum CaError {
    Read(PathBuf, std::io::Error),
    /// The file holds no usable certificate or key.
    Content(PathBuf, String),
    /// A leaf could not be made.
    Leaf(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaError::Read(path, e) => write!(f, "cannot read {}: {e}", path.display()),
            CaError::Content(path, why) => write!(f, "{}: {why}", path.display()),
            CaError::Leaf(why) => write!(f, "cannot make a certificate: {why}"),
        }
    }
}

impl std::error::Error for CaError {}

/// What a leaf is made for: the name it is checked against, and the destination address.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct LeafKey {
    name: String,
    address: Option<IpAddr>,
}

pub struct Ca {
    path: PathBuf,
    cert: CertificateDer<'static>,
    /// Signs the leaves: the CA's subject and key identifier, and its key.
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    /// The CA's public key, which every leaf carries.
    public_key: rcgen::SubjectPublicKeyInfo,
    /// The same key, for rustls to sign handshakes with.
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    /// The DNS names of the name constraint's permitted subtrees, lowercased, without a
    /// leading dot; None when the CA has no name constraint (it may vouch for any name).
    permitted: Option<Vec<String>>,
    provider: Arc<CryptoProvider>,
    cache: Mutex<Lru<LeafKey, (Arc<CertifiedKey>, Instant)>>,
}

impl fmt::Debug for Ca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ca")
            .field("path", &self.path)
            .field("permitted", &self.permitted)
            .finish_non_exhaustive()
    }
}

impl Ca {
    /// Reads `<confdir>/mitmproxy-ca.pem`.
    pub fn load(confdir: &Path, provider: Arc<CryptoProvider>) -> Result<Ca, CaError> {
        let path = confdir.join(CA_FILE);
        let pem = std::fs::read(&path).map_err(|e| CaError::Read(path.clone(), e))?;
        Ca::from_pem(&path, &pem, provider)
    }

    /// The CA from the contents of a `mitmproxy-ca.pem` (`path` is for messages).
    pub fn from_pem(path: &Path, pem: &[u8], provider: Arc<CryptoProvider>) -> Result<Ca, CaError> {
        let bad = |why: String| CaError::Content(path.to_path_buf(), why);
        let cert = CertificateDer::pem_slice_iter(pem)
            .next()
            .ok_or_else(|| bad("no certificate".into()))?
            .map_err(|e| bad(format!("certificate: {e}")))?;
        let key = PrivateKeyDer::from_pem_slice(pem).map_err(|e| bad(format!("key: {e}")))?;
        let signing_key = provider
            .key_provider
            .load_private_key(key.clone_key())
            .map_err(|e| bad(format!("key: {e}")))?;
        let key_pair = rcgen::KeyPair::try_from(&key).map_err(|e| bad(format!("key: {e}")))?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert)
            .map_err(|e| bad(format!("certificate: {e}")))?;
        if parsed.public_key().raw != key_pair.subject_public_key_info().as_slice() {
            return Err(bad("the key does not belong to the certificate".into()));
        }
        let public_key = rcgen::SubjectPublicKeyInfo::from_der(parsed.public_key().raw)
            .map_err(|e| bad(format!("certificate key: {e}")))?;
        let permitted = permitted_names(&parsed);
        let issuer = rcgen::Issuer::from_ca_cert_der(&cert, key_pair)
            .map_err(|e| bad(format!("certificate: {e}")))?;
        Ok(Ca {
            path: path.to_path_buf(),
            cert: cert.into_owned(),
            issuer,
            public_key,
            signing_key,
            permitted,
            provider,
            cache: Mutex::new(Lru::new(LEAF_CACHE)),
        })
    }

    /// The file the CA was read from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The CA certificate.
    pub fn cert(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    /// The permitted DNS names (see the field), as 0.6.0's `ca_permitted_names` reads them.
    pub fn permitted(&self) -> Option<&[String]> {
        self.permitted.as_deref()
    }

    /// Whether the CA may vouch for `host`: it has no name constraint, or `host` (lowercased,
    /// trailing dots dropped) is a permitted name or under one. 0.6.0's `_covered`.
    pub fn covers(&self, host: &str) -> bool {
        covered(host, self.permitted.as_deref())
    }

    /// The certificate for a connection whose client asked for `name` (its SNI, or the
    /// address it connected to) and that is headed for `address`: made, or from the cache.
    pub fn leaf(&self, name: &str, address: Option<IpAddr>) -> Result<Arc<CertifiedKey>, CaError> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let key = LeafKey { name, address };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((leaf, made)) = cache.get(&key)
            && made.elapsed() < REISSUE_AFTER
        {
            return Ok(leaf);
        }
        drop(cache);
        let leaf = Arc::new(self.make_leaf(&key)?);
        cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(key, (leaf.clone(), Instant::now()));
        Ok(leaf)
    }

    fn make_leaf(&self, key: &LeafKey) -> Result<CertifiedKey, CaError> {
        let mut sans = vec![san(&key.name)?];
        if let Some(ip) = key.address {
            let ip = rcgen::SanType::IpAddress(ip);
            if !sans.contains(&ip) {
                sans.push(ip);
            }
        }
        let mut params = rcgen::CertificateParams::default();
        // mitmproxy: the CN is the first name, when it is shorter than 64 characters.
        let cn = match &sans[0] {
            rcgen::SanType::IpAddress(ip) => ip.to_string(),
            _ => key.name.clone(),
        };
        params.distinguished_name = rcgen::DistinguishedName::new();
        if cn.len() < 64 {
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
        }
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = SystemTime::now();
        let from = now - VALIDITY_OFFSET;
        params.not_before = from.into();
        params.not_after = (from + LEAF_EXPIRY).into();
        params.serial_number = Some(self.serial()?.into());
        let cert = params
            .signed_by(&self.public_key, &self.issuer)
            .map_err(|e| CaError::Leaf(e.to_string()))?;
        Ok(CertifiedKey::new(
            vec![cert.der().clone(), self.cert.clone()],
            self.signing_key.clone(),
        ))
    }

    /// A random positive 159-bit serial (mitmproxy: `x509.random_serial_number()`). Every
    /// leaf has the same key, so the serial is what tells two leaves apart.
    fn serial(&self) -> Result<Vec<u8>, CaError> {
        let mut serial = vec![0u8; 20];
        self.provider
            .secure_random
            .fill(&mut serial)
            .map_err(|_| CaError::Leaf("no random serial".into()))?;
        serial[0] = (serial[0] & 0x7f).max(1);
        Ok(serial)
    }
}

/// A subjectAltName for `name`: an IP address, or a DNS name.
fn san(name: &str) -> Result<rcgen::SanType, CaError> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(rcgen::SanType::IpAddress(ip));
    }
    let dns = name
        .to_string()
        .try_into()
        .map_err(|e: rcgen::Error| CaError::Leaf(format!("{name:?}: {e}")))?;
    Ok(rcgen::SanType::DnsName(dns))
}

/// 0.6.0's `_covered`: no constraint, or `host` is a permitted name or under one (the
/// match of [`crate::domains::host_matches`], the one domains.txt's lists use).
pub fn covered(host: &str, permitted: Option<&[String]>) -> bool {
    permitted.is_none_or(|names| crate::domains::host_matches(host, names))
}

/// 0.6.0's `ca_permitted_names`: the DNS names of the permitted subtrees, lowercased and
/// without leading dots; None when the certificate has no (readable) name constraint.
fn permitted_names(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<Vec<String>> {
    use x509_parser::extensions::GeneralName;
    let nc = cert.name_constraints().ok()??;
    let names = nc
        .value
        .permitted_subtrees
        .iter()
        .flatten()
        .filter_map(|t| match t.base {
            GeneralName::DNSName(name) => {
                Some(name.to_lowercase().trim_start_matches('.').to_string())
            }
            _ => None,
        })
        .collect();
    Some(names)
}

/// The most a CA file may be: a CA certificate with its key is a few KiB.
const CA_FILE_MAX: u64 = 1 << 20;

/// A CA file's bytes, at most [`CA_FILE_MAX`] of them (a longer file is an error).
fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(CA_FILE_MAX + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CA_FILE_MAX {
        return Err(std::io::Error::other("larger than 1 MiB"));
    }
    Ok(bytes)
}

/// The permitted names of the certificate in `path` (core/ai_dlp.py's `CA_FILE`, the copy
/// of the CA certificate the system trusts): `Ok(None)` when it has no name constraint.
/// 0.6.0's `ca_permitted_names` is this with every error taken as None.
pub fn permitted_names_of(path: &Path) -> Result<Option<Vec<String>>, CaError> {
    let bytes = read_bounded(path).map_err(|e| CaError::Read(path.to_path_buf(), e))?;
    let bad = |why: String| CaError::Content(path.to_path_buf(), why);
    let cert = CertificateDer::pem_slice_iter(&bytes)
        .next()
        .ok_or_else(|| bad("no certificate".into()))?
        .map_err(|e| bad(format!("certificate: {e}")))?;
    let (_, parsed) =
        x509_parser::parse_x509_certificate(&cert).map_err(|e| bad(format!("certificate: {e}")))?;
    Ok(permitted_names(&parsed))
}

/// The CA the proxy signs with, and what it covers, as of one moment: published whole, so a
/// connection never sees one CA with another's coverage.
#[derive(Debug)]
pub struct CaSnap {
    /// The CA leaves are made with; None when it cannot be read (listed and relayed
    /// connections are then closed, never passed through).
    pub ca: Option<Arc<Ca>>,
    /// What decides whether a listed domain is inspected: the constraint of the certificate
    /// in AI_DLP_CA (0.6.0's coverage), or the signing CA's own when that file is absent.
    /// None: no constraint.
    coverage: Option<Vec<String>>,
    /// Hosts whose connection was closed because the signing CA could not vouch for them
    /// (logged once each, at most [`MISMATCH_LOGGED`] of them).
    mismatched: Mutex<std::collections::HashSet<String>>,
    /// Counts the published snapshots: what is derived from one (the domain lists) is
    /// read again when it changes.
    pub generation: u64,
}

/// How many hosts' mismatches a snapshot logs.
const MISMATCH_LOGGED: usize = 256;

impl CaSnap {
    /// 0.6.0's `_covered` against AI_DLP_CA: whether a listed domain is inspected. A domain it
    /// does not cover is passed through ("NOT inspecting"), as 0.6.0 does.
    pub fn covers(&self, host: &str) -> bool {
        covered(host, self.coverage.as_deref())
    }

    /// Whether the signing CA can vouch for `host`. When AI_DLP_CA covers a host and the
    /// signing CA does not, the files disagree mid-renewal: 0.6.0 would intercept and the
    /// client would refuse the leaf, so the connection is closed, never passed through.
    pub fn signs(&self, host: &str) -> bool {
        self.ca.as_ref().is_none_or(|ca| ca.covers(host))
    }

    /// Logs (once per host) that a connection to `host` is closed for the mismatch.
    pub fn log_mismatch(&self, host: &str) {
        let mut seen = self.mismatched.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() < MISMATCH_LOGGED && seen.insert(host.to_string()) {
            log::line(format_args!(
                "ai-dlp: closing connections to {host}: the CA in use does not cover it, but the \
                 CA certificate does (a renewal in progress?)"
            ));
        }
    }
}

/// One watched file: the stamp it was last read at, and whether that read may be kept
/// ([`settled`]); or, after a failed read, the stamp that failed and when to try again.
#[derive(Clone, Copy, Default)]
struct Seen {
    read: Option<(Option<FileStamp>, bool)>,
    /// The stamp whose failure was logged (once).
    failed: Option<Option<FileStamp>>,
    /// A failed read: (the stamp, not before, how many failures in a row at it).
    retry: Option<(Option<FileStamp>, Instant, u32)>,
}

/// How long to wait before trying a failed read again, by the number of failures so far: a
/// failure that is not a change of the file (EMFILE, a chmod after the write) is retried.
const RETRY_AFTER: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];

impl Seen {
    /// Whether nothing needs reading: it was read at this stamp and may be kept, or it failed
    /// at this stamp and the back-off has not passed.
    fn fresh(&self, now: &Option<FileStamp>) -> bool {
        match &self.retry {
            Some((s, not_before, _)) => s == now && Instant::now() < *not_before,
            None => matches!(&self.read, Some((s, true)) if s == now),
        }
    }

    fn succeeded(&mut self, stamp: Option<FileStamp>) {
        self.retry = None;
        self.read = Some((stamp, settled(&stamp)));
    }

    /// Records a failed read at `stamp`; true the first time at that stamp (to log it).
    fn failed_at(&mut self, stamp: Option<FileStamp>) -> bool {
        let before = match &self.retry {
            Some((s, _, n)) if *s == stamp => *n,
            _ => 0,
        };
        let wait = RETRY_AFTER[(before as usize).min(RETRY_AFTER.len() - 1)];
        self.retry = Some((stamp, Instant::now() + wait, before + 1));
        self.read = None;
        let first = self.failed != Some(stamp);
        self.failed = Some(stamp);
        first
    }
}

struct Watched {
    snap: Arc<CaSnap>,
    key: Seen,
    cert: Seen,
    /// The names of the last good AI_DLP_CA certificate, and whether there is one.
    cert_names: Option<Vec<String>>,
    cert_present: bool,
}

/// The CA, read again whenever `<confdir>/mitmproxy-ca.pem` (key and certificate: what
/// signs) or AI_DLP_CA (the certificate the system trusts: 0.6.0's coverage) changes, keyed
/// as domains.txt is ([`FileStamp`], [`settled`]).
///
/// A new CA applies to connections made after it is published; a connection already
/// intercepted finishes on the CA it started with. Its leaf cache is the new CA's own, so a
/// swap clears it. A file that cannot be read leaves the last good CA (logged once per
/// change); with no good one there is no CA, and connections that need one are closed.
///
/// [`CaWatch::current`] takes two `stat`s on the runtime and a short lock; a read of a file
/// (at most 1 MiB) runs on a blocking thread, one at a time.
pub struct CaWatch {
    key_path: PathBuf,
    cert_path: PathBuf,
    provider: Arc<CryptoProvider>,
    state: Mutex<Watched>,
    reading: tokio::sync::Mutex<()>,
}

impl CaWatch {
    /// Watches `<confdir>/mitmproxy-ca.pem` and `cert_path`, reading both now (blocking).
    pub fn new(confdir: &Path, cert_path: PathBuf, provider: Arc<CryptoProvider>) -> CaWatch {
        let watch = CaWatch {
            key_path: confdir.join(CA_FILE),
            cert_path,
            provider,
            state: Mutex::new(Watched {
                snap: Arc::new(CaSnap {
                    ca: None,
                    coverage: None,
                    mismatched: Mutex::default(),
                    generation: 0,
                }),
                key: Seen::default(),
                cert: Seen::default(),
                cert_names: None,
                cert_present: false,
            }),
            reading: tokio::sync::Mutex::new(()),
        };
        watch.read(stamp(&watch.key_path), stamp(&watch.cert_path));
        watch
    }

    #[cfg(test)]
    /// No CA and no constraint, nothing to read (tests that never intercept).
    pub(crate) fn none() -> CaWatch {
        CaWatch::new(
            Path::new("/nonexistent-ai-dlp-test"),
            PathBuf::from("/nonexistent-ai-dlp-test/ca.pem"),
            provider(),
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Watched> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The CA and its coverage as of now, read again first if a file changed.
    pub async fn current(self: &Arc<Self>) -> Arc<CaSnap> {
        let (key, cert) = (stamp(&self.key_path), stamp(&self.cert_path));
        if let Some(snap) = self.hit(&key, &cert) {
            return snap;
        }
        let _reading = self.reading.lock().await;
        let (key, cert) = (stamp(&self.key_path), stamp(&self.cert_path));
        if let Some(snap) = self.hit(&key, &cert) {
            return snap;
        }
        let this = self.clone();
        match tokio::task::spawn_blocking(move || this.read(key, cert)).await {
            Ok(snap) => snap,
            Err(_) => self.lock().snap.clone(),
        }
    }

    fn hit(&self, key: &Option<FileStamp>, cert: &Option<FileStamp>) -> Option<Arc<CaSnap>> {
        let state = self.lock();
        (state.key.fresh(key) && state.cert.fresh(cert)).then(|| state.snap.clone())
    }

    /// Reads what changed (blocking), as of the stamps, and publishes the result.
    fn read(&self, key: Option<FileStamp>, cert: Option<FileStamp>) -> Arc<CaSnap> {
        let (old, mut key_seen, mut cert_seen, mut names, mut present) = {
            let s = self.lock();
            (
                s.snap.clone(),
                s.key,
                s.cert,
                s.cert_names.clone(),
                s.cert_present,
            )
        };
        let mut ca = old.ca.clone();
        if !key_seen.fresh(&key) {
            let loaded = read_bounded(&self.key_path)
                .map_err(|e| CaError::Read(self.key_path.clone(), e))
                .and_then(|pem| {
                    // The same certificate again (a file changed within the last second and
                    // found the same, or touched): the CA, its key and leaves stay.
                    let same = CertificateDer::pem_slice_iter(&pem)
                        .next()
                        .and_then(Result::ok)
                        .is_some_and(|c| ca.as_ref().is_some_and(|ca| *ca.cert() == c));
                    if same {
                        return Ok(None);
                    }
                    Ca::from_pem(&self.key_path, &pem, self.provider.clone()).map(Some)
                });
            match loaded {
                Ok(None) => key_seen.succeeded(key),
                Ok(Some(new)) => {
                    log::line(format_args!(
                        "ai-dlp: {}CA read from {}",
                        if ca.is_some() { "new " } else { "" },
                        self.key_path.display()
                    ));
                    ca = Some(Arc::new(new));
                    key_seen.succeeded(key);
                }
                Err(e) => {
                    // Not marked read: tried again after a back-off, or when the file changes.
                    if key_seen.failed_at(key) {
                        if ca.is_some() {
                            log::line(format_args!("ai-dlp: {e}; keeping the CA read before"));
                        } else {
                            log::line(format_args!(
                                "ai-dlp: no CA: {e}; listed and relayed domains are closed, not inspected"
                            ));
                        }
                    }
                }
            }
        }
        if !cert_seen.fresh(&cert) {
            match permitted_names_of(&self.cert_path) {
                Ok(read) => {
                    names = read;
                    present = true;
                    cert_seen.succeeded(cert);
                }
                // 0.6.0: no such file, no constraint from it.
                Err(CaError::Read(_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    names = None;
                    present = false;
                    cert_seen.succeeded(cert);
                }
                Err(e) => {
                    if cert_seen.failed_at(cert) {
                        log::line(format_args!(
                            "ai-dlp: {e}; keeping the coverage read before"
                        ));
                    }
                }
            }
        }
        // AI_DLP_CA decides what is inspected (0.6.0); without that file, the signing CA's own
        // constraint does.
        let coverage = if present {
            names.clone()
        } else {
            ca.as_ref()
                .and_then(|ca| ca.permitted())
                .map(<[String]>::to_vec)
        };
        let same_ca = match (&old.ca, &ca) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        let mut state = self.lock();
        state.key = key_seen;
        state.cert = cert_seen;
        state.cert_names = names;
        state.cert_present = present;
        if !(same_ca && coverage == old.coverage) && state.snap.generation == old.generation {
            state.snap = Arc::new(CaSnap {
                ca,
                coverage,
                mismatched: Mutex::default(),
                generation: old.generation + 1,
            });
        }
        state.snap.clone()
    }
}

/// The crypto provider every TLS connection uses: aws-lc-rs (see proxy/Cargo.toml), with
/// X25519MLKEM768 preferred, then X25519 and the NIST curves. rcgen signs leaves with
/// aws-lc-rs as well.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};

    /// A CA as make_ca.py makes it (critical basicConstraints pathlen 0, keyCertSign and
    /// cRLSign, a critical name constraint on `domains`, a subjectKeyIdentifier), with an
    /// ECDSA P-256 key, quick to make. Returns the `mitmproxy-ca.pem` contents (key, then
    /// certificate). [`test_ca_pem_with`] takes the key (an RSA-3072 one, as make_ca.py's).
    pub(crate) fn test_ca_pem(domains: &[&str]) -> String {
        test_ca_pem_with(rcgen::KeyPair::generate().unwrap(), domains)
    }

    pub(crate) fn test_ca_pem_with(key: rcgen::KeyPair, domains: &[&str]) -> String {
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ai-dlp test CA");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        if !domains.is_empty() {
            params.name_constraints = Some(rcgen::NameConstraints {
                permitted_subtrees: domains
                    .iter()
                    .map(|d| rcgen::GeneralSubtree::DnsName(d.to_string()))
                    .collect(),
                excluded_subtrees: vec![],
            });
        }
        // make_ca.py's key identifier method (SHA-1, RFC 5280 method 1) differs from rcgen's
        // default; any value works as long as the leaf's AKI copies it.
        params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(vec![7; 20]);
        let cert = params.self_signed(&key).unwrap();
        format!("{}{}", key.serialize_pem(), cert.pem())
    }

    pub(crate) fn test_ca(domains: &[&str]) -> Ca {
        Ca::from_pem(
            Path::new("test-ca.pem"),
            test_ca_pem(domains).as_bytes(),
            provider(),
        )
        .unwrap()
    }

    /// Verifies `leaf` for `name` as a rustls client trusting only the CA would.
    fn verify(ca: &Ca, leaf: &CertifiedKey, name: &str) -> Result<(), rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert().clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        verifier
            .verify_server_cert(
                &leaf.cert[0],
                &leaf.cert[1..],
                &ServerName::try_from(name.to_string()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    #[test]
    fn leaves_chain_to_the_ca_within_its_constraints() {
        let ca = test_ca(&["anthropic.com", "relay.test"]);
        let ip: IpAddr = "127.0.0.3".parse().unwrap();
        for name in ["api.anthropic.com", "anthropic.com", "relay.test"] {
            let leaf = ca.leaf(name, Some(ip)).unwrap();
            verify(&ca, &leaf, name).unwrap_or_else(|e| panic!("{name}: {e}"));
            // The destination address is in the leaf too (an IP SAN is outside the DNS-only
            // constraint, so it is allowed).
            verify(&ca, &leaf, "127.0.0.3").unwrap_or_else(|e| panic!("{name} by IP: {e}"));
        }
        // A name outside the constraint gets a leaf the client refuses.
        let leaf = ca.leaf("example.org", None).unwrap();
        assert!(verify(&ca, &leaf, "example.org").is_err());
        // No server name: the leaf is for the address.
        let leaf = ca
            .leaf("127.0.0.4", Some("127.0.0.4".parse().unwrap()))
            .unwrap();
        verify(&ca, &leaf, "127.0.0.4").unwrap();
    }

    /// make_ca.py's key: RSA-3072 in PKCS#8. It loads, and its leaves (RSA, SHA-256) chain.
    #[test]
    fn rsa_3072_ca_like_make_ca_signs_leaves() {
        let key =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)
                .unwrap();
        let pem = test_ca_pem_with(key, &["anthropic.com"]);
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"), "PKCS#8");
        let ca = Ca::from_pem(Path::new("rsa.pem"), pem.as_bytes(), provider()).unwrap();
        let leaf = ca.leaf("api.anthropic.com", None).unwrap();
        verify(&ca, &leaf, "api.anthropic.com").unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf.cert[0]).unwrap();
        assert_eq!(
            cert.signature_algorithm.algorithm,
            x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA
        );
        // rustls can sign a handshake with the key (TLS 1.3 needs RSA-PSS).
        let signer = leaf
            .key
            .choose_scheme(&[rustls::SignatureScheme::RSA_PSS_SHA256])
            .expect("an RSA-PSS signer");
        assert!(!signer.sign(b"handshake").unwrap().is_empty());
    }

    #[test]
    fn post_quantum_key_exchange_is_offered_first() {
        let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups[0], rustls::NamedGroup::X25519MLKEM768, "{groups:?}");
        assert!(groups.contains(&rustls::NamedGroup::X25519));
    }

    #[test]
    fn leaf_shape_follows_mitmproxy() {
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        let ca = test_ca(&["anthropic.com"]);
        let leaf = ca
            .leaf("API.Anthropic.com.", Some("127.0.0.2".parse().unwrap()))
            .unwrap();
        assert_eq!(leaf.cert.len(), 2, "leaf, then the CA");
        assert_eq!(leaf.cert[1], *ca.cert());
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf.cert[0]).unwrap();
        let (_, ca_cert) = x509_parser::parse_x509_certificate(ca.cert()).unwrap();
        assert_eq!(cert.issuer().as_raw(), ca_cert.subject().as_raw());
        assert_eq!(
            cert.public_key().raw,
            ca_cert.public_key().raw,
            "the CA's key"
        );
        let cn: Vec<_> = cert
            .subject()
            .iter_common_name()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(cn, ["api.anthropic.com"]);
        let validity = cert.validity();
        let days = (validity.not_after.timestamp() - validity.not_before.timestamp()) / 86_400;
        assert_eq!(days, 199);
        let age = UnixTime::now().as_secs() as i64 - validity.not_before.timestamp();
        assert!((2 * 86_400 - 60..2 * 86_400 + 60).contains(&age), "{age}");
        let mut seen = Vec::new();
        for ext in cert.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => {
                    assert!(!ext.critical, "a CN is present: SAN not critical");
                    let names: Vec<String> = san
                        .general_names
                        .iter()
                        .map(|n| match n {
                            GeneralName::DNSName(d) => d.to_string(),
                            GeneralName::IPAddress(ip) => format!("{ip:?}"),
                            other => panic!("{other:?}"),
                        })
                        .collect();
                    assert_eq!(names, ["api.anthropic.com", "[127, 0, 0, 2]"]);
                    seen.push("san");
                }
                ParsedExtension::ExtendedKeyUsage(eku) => {
                    assert!(eku.server_auth && !eku.client_auth && !ext.critical);
                    seen.push("eku");
                }
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    assert_eq!(aki.key_identifier.as_ref().unwrap().0, [7u8; 20]);
                    seen.push("aki");
                }
                other => panic!("unexpected extension {other:?}"),
            }
        }
        assert_eq!(seen.len(), 3);
        // A serial each, positive.
        let other = ca.leaf("claude.anthropic.com", None).unwrap();
        let (_, other) = x509_parser::parse_x509_certificate(&other.cert[0]).unwrap();
        assert_ne!(cert.raw_serial(), other.raw_serial());
        assert!(cert.raw_serial()[0] & 0x80 == 0);
    }

    #[test]
    fn long_names_get_no_cn_and_a_critical_san() {
        let ca = test_ca(&["anthropic.com"]);
        let name = format!("{}.anthropic.com", "a".repeat(60));
        let leaf = ca.leaf(&name, None).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf.cert[0]).unwrap();
        assert_eq!(cert.subject().iter_common_name().count(), 0);
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert!(san.critical);
        verify(&ca, &leaf, &name).unwrap();
    }

    #[test]
    fn leaves_are_cached() {
        let ca = test_ca(&["anthropic.com"]);
        let a = ca.leaf("api.anthropic.com", None).unwrap();
        let b = ca.leaf("API.anthropic.com.", None).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let c = ca
            .leaf("api.anthropic.com", Some("127.0.0.2".parse().unwrap()))
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &c));
        for i in 0..LEAF_CACHE + 10 {
            ca.leaf(&format!("h{i}.anthropic.com"), None).unwrap();
        }
        assert_eq!(ca.cache.lock().unwrap().len(), LEAF_CACHE);
    }

    #[test]
    fn coverage_is_0_6_0s() {
        let ca = test_ca(&["anthropic.com", ".Relay.Test"]);
        assert_eq!(
            ca.permitted(),
            Some(&["anthropic.com".to_string(), "relay.test".to_string()][..])
        );
        assert!(ca.covers("anthropic.com"));
        assert!(ca.covers("API.ANTHROPIC.COM."));
        assert!(ca.covers("x.relay.test"));
        assert!(!ca.covers("evilanthropic.com"));
        assert!(!ca.covers("newai.test"));
        // No name constraint: anything is covered (0.6.0: None, unrestricted).
        let open = test_ca(&[]);
        assert_eq!(open.permitted(), None);
        assert!(open.covers("newai.test"));
    }

    #[test]
    fn unusable_files_are_refused() {
        let path = Path::new("x.pem");
        let pem = test_ca_pem(&["anthropic.com"]);
        let cert_only = &pem[pem.find("-----BEGIN CERTIFICATE").unwrap()..];
        let key_only = &pem[..pem.find("-----BEGIN CERTIFICATE").unwrap()];
        let other_key = test_ca_pem(&["anthropic.com"]);
        let other_key = &other_key[..other_key.find("-----BEGIN CERTIFICATE").unwrap()];
        for (what, text) in [
            ("empty", String::new()),
            ("no key", cert_only.to_string()),
            ("no certificate", key_only.to_string()),
            ("another key", format!("{other_key}{cert_only}")),
        ] {
            assert!(
                Ca::from_pem(path, text.as_bytes(), provider()).is_err(),
                "{what}"
            );
        }
        let missing = Ca::load(Path::new("/nonexistent-aidlp-confdir"), provider());
        assert!(matches!(missing, Err(CaError::Read(..))));
    }

    /// The certificate alone (what AI_DLP_CA holds), from a `mitmproxy-ca.pem` text.
    fn cert_only(pem: &str) -> String {
        pem[pem.find("BEGIN CERTIFICATE").unwrap() - 5..].to_string()
    }

    fn put(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
    }

    /// The CA is read again when `mitmproxy-ca.pem` changes: new snapshots get the new CA
    /// (its own leaf cache), the one already taken keeps the old (a connection on it
    /// finishes), a file that cannot be read leaves the last good CA, and a CA that was
    /// never read is replaced when a good one appears.
    #[tokio::test]
    async fn a_replaced_ca_is_swapped_and_the_old_one_stays_usable() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = dir.path().join(CA_FILE);
        let watch = Arc::new(CaWatch::new(
            dir.path(),
            dir.path().join("ca.pem"),
            provider(),
        ));
        // Never a CA: none (fail closed), and no constraint of its own.
        let none = watch.current().await;
        assert!(none.ca.is_none());

        put(&key, &test_ca_pem(&["anthropic.com"]));
        let first = watch.current().await;
        assert!(first.generation > none.generation);
        let old = first.ca.clone().expect("the CA that appeared");
        let leaf = old.leaf("api.anthropic.com", None).unwrap();

        // The same file read again (touched): the same CA, its cache and generation kept.
        let again = watch.current().await;
        assert!(Arc::ptr_eq(&old, again.ca.as_ref().unwrap()));
        assert_eq!(again.generation, first.generation);

        // A new CA: new snapshots use it; the old one still signs and verifies on its own.
        put(&key, &test_ca_pem(&["anthropic.com", "newai.test"]));
        let second = watch.current().await;
        let new = second.ca.clone().unwrap();
        assert!(!Arc::ptr_eq(&old, &new));
        assert!(second.generation > first.generation);
        assert!(second.covers("newai.test") && !first.covers("newai.test"));
        verify(&old, &leaf, "api.anthropic.com").unwrap();
        let fresh = new.leaf("api.anthropic.com", None).unwrap();
        assert!(
            !Arc::ptr_eq(&leaf, &fresh),
            "the leaf cache is the new CA's"
        );
        verify(&new, &fresh, "api.anthropic.com").unwrap();
        assert!(verify(&old, &fresh, "api.anthropic.com").is_err());

        // Unreadable: the last good CA stays, however the file is broken.
        for broken in ["", "not a pem", "BEGIN CERTIFICATE"] {
            put(&key, broken);
            let kept = watch.current().await;
            assert!(Arc::ptr_eq(&new, kept.ca.as_ref().unwrap()), "{broken:?}");
            assert_eq!(kept.generation, second.generation);
        }
        std::fs::remove_file(&key).unwrap();
        assert!(Arc::ptr_eq(
            &new,
            watch.current().await.ca.as_ref().unwrap()
        ));
        // Larger than 1 MiB is refused too.
        put(&key, &"x".repeat(2 << 20));
        assert!(Arc::ptr_eq(
            &new,
            watch.current().await.ca.as_ref().unwrap()
        ));
        // And a good one is taken again.
        put(&key, &test_ca_pem(&["anthropic.com"]));
        let third = watch.current().await;
        assert!(!Arc::ptr_eq(&new, third.ca.as_ref().unwrap()));
    }

    /// AI_DLP_CA decides what is inspected (0.6.0): a name it does not cover is passed through,
    /// whatever the signing CA says. A name it covers that the signing CA does not is a
    /// mid-renewal disagreement (`signs` is false: the connection is closed). Without
    /// AI_DLP_CA the signing CA's own constraint decides.
    #[tokio::test]
    async fn the_certificate_file_decides_coverage_and_a_disagreement_is_visible() {
        let dir = tempfile::TempDir::new().unwrap();
        let (key, cert) = (dir.path().join(CA_FILE), dir.path().join("ca.pem"));
        let old = test_ca_pem(&["anthropic.com"]);
        let new = test_ca_pem(&["anthropic.com", "newai.test"]);
        put(&key, &old);
        let watch = Arc::new(CaWatch::new(dir.path(), cert.clone(), provider()));
        let snap = watch.current().await;
        assert!(snap.covers("anthropic.com") && !snap.covers("newai.test"));

        put(&cert, &cert_only(&old));
        assert!(!watch.current().await.covers("newai.test"));
        // The signing CA first: the certificate does not cover it yet, so it is passed through.
        put(&key, &new);
        let snap = watch.current().await;
        assert!(!snap.covers("newai.test") && snap.signs("newai.test"));
        put(&cert, &cert_only(&new));
        let both = watch.current().await;
        assert!(both.covers("newai.test") && both.signs("newai.test"));
        assert!(both.covers("x.newai.test") && !both.covers("evil.test"));

        // Going back, the certificate first: it no longer covers the name (passed through).
        put(&cert, &cert_only(&old));
        let half = watch.current().await;
        assert!(!half.covers("newai.test") && half.generation > both.generation);
        // The certificate ahead of the signing CA: covered, but not signed for (closed).
        put(&key, &old);
        put(&cert, &cert_only(&new));
        let ahead = watch.current().await;
        assert!(ahead.covers("newai.test") && !ahead.signs("newai.test"));
        assert!(ahead.signs("anthropic.com"));

        // A certificate file that cannot be read keeps the coverage read before; one that is
        // gone leaves the signing CA's own constraint.
        put(&cert, "garbage");
        assert!(watch.current().await.covers("newai.test"));
        std::fs::remove_file(&cert).unwrap();
        let gone = watch.current().await;
        assert!(gone.covers("anthropic.com") && !gone.covers("newai.test"));
    }

    /// A read that failed is tried again, without the file changing (a chmod after the write,
    /// EMFILE): after a back-off of 1 s, not never.
    #[tokio::test]
    async fn a_failed_read_is_retried_when_nothing_changed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let (key, cert) = (dir.path().join(CA_FILE), dir.path().join("ca.pem"));
        let pem = test_ca_pem(&["anthropic.com"]);
        put(&key, &pem);
        put(&cert, &cert_only(&pem));
        for file in [&key, &cert] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        if std::fs::read(&key).is_ok() {
            eprintln!("skipped: permissions do not apply (root)");
            return;
        }
        let watch = Arc::new(CaWatch::new(dir.path(), cert.clone(), provider()));
        assert!(watch.current().await.ca.is_none(), "unreadable: no CA");
        let mtime = std::fs::metadata(&key).unwrap().modified().unwrap();
        for file in [&key, &cert] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(std::fs::metadata(&key).unwrap().modified().unwrap(), mtime);
        let until = Instant::now() + Duration::from_secs(4);
        loop {
            let snap = watch.current().await;
            if snap.ca.is_some() {
                assert!(snap.covers("anthropic.com") && !snap.covers("evil.test"));
                break;
            }
            assert!(Instant::now() < until, "never retried");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The back-off lengthens with each failure at one stamp, and starts again at a new one.
    #[test]
    fn the_retry_back_off_grows_and_resets() {
        let mut seen = Seen::default();
        let at = stamp(Path::new("/"));
        let wait = |seen: &Seen| seen.retry.unwrap().1.duration_since(Instant::now());
        assert!(seen.failed_at(at));
        assert!(wait(&seen) <= Duration::from_secs(1));
        assert!(!seen.failed_at(at), "logged once per stamp");
        assert!(wait(&seen) > Duration::from_secs(4));
        seen.failed_at(at);
        assert!(wait(&seen) > Duration::from_secs(25));
        seen.failed_at(at);
        assert!(
            wait(&seen) > Duration::from_secs(25),
            "stays at the longest"
        );
        assert!(seen.failed_at(None));
        assert!(
            wait(&seen) <= Duration::from_secs(1),
            "a new stamp starts again"
        );
        seen.succeeded(None);
        assert!(seen.retry.is_none());
    }
}
