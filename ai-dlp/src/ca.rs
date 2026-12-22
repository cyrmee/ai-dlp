//! The ai-dlp CA, as 0.6.0's core/make_ca.py makes, keeps and checks it. The files are
//! 0.6.0's, so either version keeps the other's CA:
//! - `mitmproxy-ca.pem`: the private key (PKCS#8) and the certificate, 0600;
//! - `mitmproxy-ca-cert.pem`: the certificate, 0644.
//!
//! The CA may vouch only for the listed domains and their subdomains: a critical name
//! constraint, DNS names only. [`new_ca`] checks what it made with [`verify`] before anyone
//! gets it, so no CA without exactly that constraint ever reaches the disk.
//!
//! The private key is in no message and in no type that has `Debug`.

use crate::admin::{read_bounded, read_private, write_temp};
use proxy::domains::Lists;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, X509Extension};
use x509_parser::oid_registry::{
    OID_X509_EXT_BASIC_CONSTRAINTS as BASIC_CONSTRAINTS, OID_X509_EXT_KEY_USAGE as KEY_USAGE,
    OID_X509_EXT_NAME_CONSTRAINTS as NAME_CONSTRAINTS, Oid,
};
use x509_parser::x509::X509Version;

/// The CA's subject (and issuer): its common name.
pub const SUBJECT: &str = "ai-dlp local inspection CA (listed AI domains only)";
/// The key and the certificate, in the state folder.
pub const KEY_FILE: &str = proxy::ca::CA_FILE;
/// The certificate alone, in the state folder.
pub const CERT_FILE: &str = "mitmproxy-ca-cert.pem";

const DAY: Duration = Duration::from_secs(86_400);
/// The most a CA file may be (a certificate and its key are a few KiB).
const FILE_LIMIT: u64 = 1 << 20;
/// The most a domain list may be.
const LIST_LIMIT: u64 = 16 << 20;

/// The CA [`ensure`] made or kept.
pub struct Ensured {
    /// Every listed domain, inspected and relayed.
    pub domains: Vec<String>,
    /// Whether it is a new CA.
    pub created: bool,
    /// The certificate, as in [`CERT_FILE`].
    pub cert_pem: Vec<u8>,
}

/// A CA just made. No `Debug`: it holds the private key.
pub struct NewCa {
    key_pem: String,
    cert_pem: String,
}

/// The domains the CA must cover (0.6.0's `ca_domains`): the inspected, then the relayed
/// ones, each once. The error is one line to print.
pub fn listed_domains(file: &Path) -> Result<Vec<String>, String> {
    let text = File::open(file)
        .and_then(|f| read_bounded(f, LIST_LIMIT))
        .map_err(|e| failed("cannot read the domain list", &e, file))?;
    let lists = Lists::parse(&String::from_utf8_lossy(&text), |_, _| {});
    let mut domains = lists.inspect;
    for name in lists.relay {
        if !domains.contains(&name) {
            domains.push(name);
        }
    }
    Ok(domains)
}

/// Keeps the CA in `state` when it is exactly right for the domains in `domains_file` and
/// its key belongs to it; else makes a new one, and removes what mitmproxy derived from the
/// old (`mitmproxy-*`). Then writes the certificate to `out`, when given.
///
/// The new files are written whole beside the old ones and renamed over them last, so a
/// failure leaves the old CA; a link in their place is replaced, never followed. The error
/// is one line to print.
pub fn ensure(domains_file: &Path, state: &Path, out: Option<&Path>) -> Result<Ensured, String> {
    let domains = listed_domains(domains_file)?;
    if domains.is_empty() {
        return Err(no_domains(domains_file));
    }
    make_folder(state)?;
    let (key_path, cert_path) = (state.join(KEY_FILE), state.join(CERT_FILE));
    let (created, cert_pem) = match kept(&key_path, &cert_path, &domains)? {
        Some(cert_pem) => (false, cert_pem),
        None => {
            let ca = new_ca(&domains)?;
            replace(state, &key_path, &cert_path, &ca)?;
            (true, ca.cert_pem.into_bytes())
        }
    };
    if let Some(out) = out {
        make_folder(out.parent().unwrap_or(Path::new("")))?;
        place(&[(out, &cert_pem, 0o644)], || Ok(()))
            .map_err(|e| failed("cannot write the CA certificate", &e, out))?;
    }
    Ok(Ensured {
        domains,
        created,
        cert_pem,
    })
}

/// What to print when `file` lists no domain (0.6.0's words).
pub fn no_domains(file: &Path) -> String {
    format!("No valid domains in {}", file.display())
}

fn failed(what: &str, e: &io::Error, path: &Path) -> String {
    format!("ai-dlp: {what}: {}", crate::admin::error_text(e, path))
}

fn make_folder(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| failed("cannot make the folder", &e, dir))
}

/// The certificate of the CA in place, when it is to be kept.
fn kept(key_path: &Path, cert_path: &Path, domains: &[String]) -> Result<Option<Vec<u8>>, String> {
    let read = |path: &Path| match read_private(path, FILE_LIMIT) {
        Ok(data) => Ok(Some(data)),
        // Missing, a link, or not a plain file: no CA. Another error (no permission, a
        // failing disk) must not replace a CA that may be fine.
        Err(e) => match e.raw_os_error() {
            None | Some(libc::ENOENT | libc::ELOOP | libc::ENXIO) => Ok(None),
            Some(_) => Err(failed("cannot read the CA", &e, path)),
        },
    };
    let (Some(key_pem), Some(cert_pem)) = (read(key_path)?, read(cert_path)?) else {
        return Ok(None);
    };
    let Ok(cert) = checked(&cert_pem, domains) else {
        return Ok(None);
    };
    // As the proxy reads it: the key loads, belongs to the certificate beside it, and that
    // is this certificate.
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let usable =
        proxy::ca::Ca::from_pem(key_path, &key_pem, provider).is_ok_and(|ca| *ca.cert() == cert);
    Ok(usable.then_some(cert_pem))
}

/// Puts `ca` in place of whatever CA is in `state`.
fn replace(state: &Path, key_path: &Path, cert_path: &Path, ca: &NewCa) -> Result<(), String> {
    let both = format!("{}{}", ca.key_pem, ca.cert_pem);
    let files = [
        (key_path, both.as_bytes(), 0o600),
        (cert_path, ca.cert_pem.as_bytes(), 0o644),
    ];
    place(&files, || remove_derived(state)).map_err(|e| failed("cannot write the CA", &e, state))
}

/// Writes each file (its path, content and mode) as a temp file beside it, then runs
/// `before`, then renames them all into place. Until the renames nothing has changed; on a
/// failure no temp file is left.
fn place(files: &[(&Path, &[u8], u32)], before: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let mut temps = Vec::new();
    let placed = (|| {
        for (path, data, mode) in files {
            temps.push((write_temp(path, data, *mode, None)?, *path));
        }
        before()?;
        for (tmp, path) in &temps {
            fs::rename(tmp, path)?;
        }
        Ok(())
    })();
    if placed.is_err() {
        for (tmp, _) in &temps {
            let _ = fs::remove_file(tmp);
        }
    }
    placed
}

/// Removes the `mitmproxy-*` entries of `state` other than the CA's two files, which must
/// not be folders (a rename could not replace them).
fn remove_derived(state: &Path) -> io::Result<()> {
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == KEY_FILE || name == CERT_FILE {
            if entry.file_type()?.is_dir() {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            }
        } else if name.as_encoded_bytes().starts_with(b"mitmproxy-") {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// A new CA for `domains`, shaped as 0.6.0's: RSA-3072, SHA-256, a random serial of at most
/// 159 bits, valid from yesterday until 3,650 days from now; critical basicConstraints
/// (CA, pathlen 0), keyUsage (keyCertSign, cRLSign) and name constraints; a subject key
/// identifier (SHA-1 of the key); no authority key identifier. Fails rather than give a CA
/// [`verify`] finds anything wrong with.
pub fn new_ca(domains: &[String]) -> Result<NewCa, String> {
    let cannot = |why: &dyn std::fmt::Display| format!("ai-dlp: cannot make the CA: {why}");
    if !domains.iter().all(|d| proxy::domains::valid_domain(d)) {
        return Err(cannot(&"a domain is not valid"));
    }
    let key = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)
        .map_err(|e| cannot(&e))?;
    let mut serial = [0u8; 20];
    aws_lc_rs::rand::fill(&mut serial).map_err(|_| cannot(&"no random serial"))?;
    // Positive, and in its shortest form.
    serial[0] = (serial[0] & 0x7f).max(1);
    let key_id = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        rcgen::PublicKeyData::der_bytes(&key),
    );
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, SUBJECT);
    let now = SystemTime::now();
    params.not_before = (now - DAY).into();
    params.not_after = (now + 3650 * DAY).into();
    params.serial_number = Some(serial.to_vec().into());
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.name_constraints = Some(rcgen::NameConstraints {
        permitted_subtrees: domains
            .iter()
            .map(|d| rcgen::GeneralSubtree::DnsName(d.clone()))
            .collect(),
        excluded_subtrees: Vec::new(),
    });
    params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(key_id.as_ref().to_vec());
    let cert_pem = params.self_signed(&key).map_err(|e| cannot(&e))?.pem();
    if let Some(problem) = verify(cert_pem.as_bytes(), domains).first() {
        return Err(cannot(problem));
    }
    Ok(NewCa {
        key_pem: key.serialize_pem(),
        cert_pem,
    })
}

/// What makes the certificate in `pem` unfit to be trusted as the ai-dlp CA for `domains`,
/// in 0.6.0's words (make_ca.py's `verify_ca_cert`); nothing when it is right.
pub fn verify(pem: &[u8], domains: &[String]) -> Vec<String> {
    checked(pem, domains).err().unwrap_or_default()
}

/// The one certificate in `pem`, when it is a proper ai-dlp CA for `domains`: a CA
/// (critical basicConstraints, pathlen 0) with keyCertSign, and a critical name constraint
/// whose permitted subtrees are exactly `domains`, as DNS names, with nothing excluded.
/// Else what is wrong with it.
///
/// Root runs this on what the proxy's user returned, before the system trusts it, so it is
/// stricter than 0.6.0 wherever another program could read the certificate in another way:
/// the constraints must be, byte for byte, the DER that says this and no more; there is no
/// data after the certificate, no extension twice, and the version is 3 (an older one has
/// no extensions to honour). With no `domains` nothing passes.
pub fn checked(pem: &[u8], domains: &[String]) -> Result<CertificateDer<'static>, Vec<String>> {
    let one = |problem: String| Err(vec![problem]);
    if domains.is_empty() {
        return one("the domain list is empty".into());
    }
    let mut certs = match CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>() {
        Ok(certs) if certs.is_empty() => {
            return one("not a PEM certificate: no certificate found".into());
        }
        Ok(certs) => certs,
        Err(e) => return one(format!("not a PEM certificate: {e}")),
    };
    if certs.len() != 1 {
        return one(format!(
            "expected exactly one certificate, found {}",
            certs.len()
        ));
    }
    let der = certs.remove(0).into_owned();
    let problems = match x509_parser::parse_x509_certificate(&der) {
        Ok(([], cert)) => problems(&cert, domains),
        Ok(_) => vec!["not a PEM certificate: data after the certificate".into()],
        Err(e) => vec![format!("not a PEM certificate: {e}")],
    };
    if problems.is_empty() {
        Ok(der)
    } else {
        Err(problems)
    }
}

/// `SEQUENCE { cA TRUE, pathLenConstraint 0 }`.
const CA_PATHLEN_0: &[u8] = &[0x30, 6, 1, 1, 0xff, 2, 1, 0];

fn problems(cert: &X509Certificate, domains: &[String]) -> Vec<String> {
    if cert.version() != X509Version::V3 {
        return vec!["not an X.509 version 3 certificate".into()];
    }
    if cert.extensions_map().is_err() {
        return vec!["an extension is there twice".into()];
    }
    let find = |oid: &Oid| -> Option<&X509Extension> {
        cert.extensions().iter().find(|ext| ext.oid == *oid)
    };
    let mut problems = Vec::new();
    match find(&BASIC_CONSTRAINTS) {
        Some(bc) if bc.critical && bc.value == CA_PATHLEN_0 => {}
        Some(_) => problems.push("basicConstraints must be critical, CA:TRUE, pathlen 0".into()),
        None => problems.push("no basicConstraints".into()),
    }
    match (find(&KEY_USAGE), cert.key_usage()) {
        (None, _) => problems.push("no keyUsage".into()),
        (_, Ok(Some(ku))) if ku.value.key_cert_sign() => {}
        _ => problems.push("keyUsage lacks keyCertSign".into()),
    }
    let Some(ext) = find(&NAME_CONSTRAINTS) else {
        problems.push("no name constraints: it could sign for ANY site".into());
        return problems;
    };
    if !ext.critical {
        problems.push("name constraints are not critical".into());
    }
    let Ok(Some(nc)) = cert.name_constraints() else {
        problems.push("name constraints cannot be read".into());
        return problems;
    };
    let permitted = nc.value.permitted_subtrees.as_deref().unwrap_or_default();
    let names: Vec<&str> = permitted
        .iter()
        .filter_map(|tree| match tree.base {
            GeneralName::DNSName(name) => Some(name),
            _ => None,
        })
        .collect();
    if names.len() != permitted.len() {
        problems.push("name constraints contain non-DNS entries".into());
    }
    if nc.value.excluded_subtrees.is_some() {
        problems.push("unexpected excluded subtrees".into());
    }
    let found: BTreeSet<String> = names.iter().map(|n| n.to_lowercase()).collect();
    if found != domains.iter().cloned().collect() {
        let shown: Vec<String> = found.iter().map(crate::py::repr).collect();
        problems.push(format!(
            "permitted names [{}] differ from the domain list",
            shown.join(", ")
        ));
    }
    if problems.is_empty() && ext.value != name_constraints_der(&names) {
        problems.push("name constraints hold more than the names".into());
    }
    problems
}

/// The DER of a NameConstraints that permits the DNS names `names` and says nothing else.
fn name_constraints_der(names: &[&str]) -> Vec<u8> {
    let trees: Vec<u8> = names
        .iter()
        .flat_map(|name| tlv(0x30, &tlv(0x82, name.as_bytes())))
        .collect();
    tlv(0x30, &tlv(0xa0, &trees))
}

/// A DER element: its tag, the length of `value` in its shortest form, `value`.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len().to_be_bytes();
    let len = &len[len.iter().take_while(|b| **b == 0).count()..];
    match len {
        [] => out.push(0),
        [n] if *n < 0x80 => out.push(*n),
        _ => {
            out.push(0x80 | len.len() as u8);
            out.extend_from_slice(len);
        }
    }
    out.extend_from_slice(value);
    out
}

/// `der` as a PEM certificate, as OpenSSL and 0.6.0 write one.
pub fn to_pem(der: &CertificateDer) -> String {
    let text = crate::net::base64(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.as_bytes().chunks(64) {
        out.extend(line.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_ca_without_exactly_the_listed_names() {
        let new = |names: &[&str]| {
            new_ca(&names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).map(|_| ())
        };
        for names in [
            &[][..],
            &[""],
            &["a.test", "*.b.test"],
            &["\u{e9}.test"],
            &["test"],
        ] {
            assert!(new(names).is_err(), "{names:?}");
        }
        assert!(new(&["a.test"]).is_ok());
    }

    /// The constraint's DER is rcgen's, over the lengths' one, two and three byte forms;
    /// the PEM is rcgen's too.
    #[test]
    fn der_and_pem_are_the_usual_ones() {
        for count in [1, 9, 300] {
            let names: Vec<String> = (0..count).map(|n| format!("name{n}.test")).collect();
            let ca = new_ca(&names).map_err(|e| panic!("{count}: {e}"));
            let Ok(ca) = ca;
            let der = checked(ca.cert_pem.as_bytes(), &names).unwrap();
            assert_eq!(to_pem(&der), ca.cert_pem);
        }
    }
}
