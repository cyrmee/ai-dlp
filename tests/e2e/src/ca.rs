//! Test certificate authorities, and reading names out of certificates.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A CA made for one test world, standing in for the public CAs real AI services use.
pub struct TestCa {
    cn: String,
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

impl TestCa {
    /// A new CA whose subject (and issuer) common name is `name`.
    pub fn new(name: &str) -> TestCa {
        let key = KeyPair::generate().expect("CA key");
        let cert = ca_params(name).self_signed(&key).expect("CA certificate");
        TestCa {
            cn: name.to_string(),
            issuer: Issuer::new(ca_params(name), key),
            pem: cert.pem(),
        }
    }

    /// A CA made earlier by `new` and saved (`pem` and `key_pem`), named `name` (the full
    /// tier makes its upstream CA once per container, because mitmproxy is told to trust it).
    pub fn load(name: &str, pem: &str, key_pem: &str) -> TestCa {
        let key = KeyPair::from_pem(key_pem).expect("CA key PEM");
        TestCa {
            cn: name.to_string(),
            issuer: Issuer::new(ca_params(name), key),
            pem: pem.to_string(),
        }
    }

    /// The CA's private key, PEM (to save it with `pem` for `load`).
    pub fn key_pem(&self) -> String {
        self.issuer.key().serialize_pem()
    }

    /// A server certificate for `names` (DNS names, or IP addresses), signed by this CA,
    /// and its key. The chain holds just the leaf.
    pub fn leaf(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let sans: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = CertificateParams::new(sans).expect("leaf names");
        if let Some(first) = names.first() {
            params.distinguished_name.push(DnType::CommonName, *first);
        }
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(&key, &self.issuer)
            .expect("leaf certificate");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    /// The CA certificate, PEM.
    pub fn pem(&self) -> String {
        self.pem.clone()
    }

    /// The CA's common name: what `Resp::peer_cert_issuer_cn` shows for a certificate it issued.
    pub fn cn(&self) -> &str {
        &self.cn
    }
}

/// The certificates in a PEM text, in order.
pub fn certs_from_pem(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("PEM certificates")
}

/// The issuer's common name (OID 2.5.4.3) of a DER certificate.
pub fn issuer_cn(der: &[u8]) -> Option<String> {
    name_cn(der, Field::Issuer)
}

/// The subject's common name of a DER certificate.
pub fn subject_cn(der: &[u8]) -> Option<String> {
    name_cn(der, Field::Subject)
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Issuer,
    Subject,
}

/// A small DER walk: Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version
/// OPTIONAL, serial INTEGER, signature AlgorithmIdentifier, issuer Name, validity,
/// subject Name, ... } ... }. Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value }.
fn name_cn(der: &[u8], which: Field) -> Option<String> {
    let (_, cert, _) = tlv(der)?;
    let (_, mut tbs, _) = tlv(cert)?;
    let mut fields = Vec::new();
    while !tbs.is_empty() {
        let (tag, value, rest) = tlv(tbs)?;
        fields.push((tag, value));
        tbs = rest;
    }
    let skip = usize::from(fields.first()?.0 == 0xa0); // explicit version
    let index = skip + if which == Field::Issuer { 2 } else { 4 };
    let (tag, mut name) = *fields.get(index)?;
    if tag != 0x30 {
        return None;
    }
    const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
    while !name.is_empty() {
        let (_, mut set, rest) = tlv(name)?;
        name = rest;
        while !set.is_empty() {
            let (_, atv, more) = tlv(set)?;
            set = more;
            let (oid_tag, oid, value) = tlv(atv)?;
            if oid_tag == 0x06 && oid == CN_OID {
                let (_, text, _) = tlv(value)?;
                return Some(String::from_utf8_lossy(text).into_owned());
            }
        }
    }
    None
}

/// (tag, contents, what follows) of the DER element at the start of `data`.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *data.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    Some((tag, data.get(header..end)?, &data[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_names_its_issuer() {
        let ca = TestCa::new("e2e unit CA");
        let (chain, _) = ca.leaf(&["api.example.net", "127.0.0.9"]);
        assert_eq!(issuer_cn(&chain[0]).as_deref(), Some("e2e unit CA"));
        assert_eq!(subject_cn(&chain[0]).as_deref(), Some("api.example.net"));
        let ca_der = &certs_from_pem(&ca.pem())[0];
        assert_eq!(subject_cn(ca_der).as_deref(), Some("e2e unit CA"));
        assert_eq!(issuer_cn(ca_der).as_deref(), Some("e2e unit CA"));
    }
}
