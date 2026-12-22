//! An X.509 name as Python's `cryptography` prints it (`Name.rfc4514_string`), which 0.6.0
//! shows a certificate's issuer with.

use x509_parser::asn1_rs::{Oid, Tag};
use x509_parser::x509::{AttributeTypeAndValue, X509Name};

/// The short names of RFC 4514; any other attribute is shown by its dotted OID.
const SHORT_NAMES: &[(&str, &str)] = &[
    ("2.5.4.3", "CN"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.6", "C"),
    ("2.5.4.9", "STREET"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
];

/// `name.rfc4514_string()`: the parts last to first, joined by `,`; the attributes of one
/// part joined by `+`, in their order. A value `cryptography` refuses (a string that does
/// not decode, or of a type it does not know) is shown as RFC 4514 has it: `#` and the hex
/// of its bytes.
pub fn rfc4514(name: &X509Name) -> String {
    let mut parts: Vec<String> = name
        .iter_rdn()
        .map(|rdn| rdn.iter().map(attribute).collect::<Vec<_>>().join("+"))
        .collect();
    parts.reverse();
    parts.join(",")
}

fn attribute(attr: &AttributeTypeAndValue) -> String {
    let oid = dotted(attr.attr_type());
    let name = SHORT_NAMES
        .iter()
        .find(|(id, _)| *id == oid)
        .map_or(oid.as_str(), |(_, short)| short);
    let value = match text(attr) {
        Some(text) => escape(&text),
        None => hex(attr.as_slice()),
    };
    format!("{name}={value}")
}

/// `oid` as numbers and dots. (`Oid::to_id_string` takes the first two numbers from the
/// first byte alone, so `2.999.1` comes out as `3.16.55.1`; it is used only for an OID with
/// a number over 128 bits, which `cryptography` refuses.)
fn dotted(oid: &Oid) -> String {
    let mut numbers: Vec<u128> = Vec::new();
    let mut number: u128 = 0;
    for &byte in oid.as_bytes() {
        if number > u128::MAX >> 7 {
            return oid.to_id_string();
        }
        number = number << 7 | u128::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            if numbers.is_empty() {
                // The first two numbers, X and Y, are written as 40 * X + Y; X is at most 2.
                let first = (number / 40).min(2);
                numbers.push(first);
                number -= 40 * first;
            }
            numbers.push(number);
            number = 0;
        }
    }
    let shown: Vec<_> = numbers.iter().map(u128::to_string).collect();
    shown.join(".")
}

/// The value as text: UTF-8, but for the two types with wide characters; None when it is not
/// text, or does not decode.
fn text(attr: &AttributeTypeAndValue) -> Option<String> {
    let data = attr.as_slice();
    match attr.attr_value().tag() {
        Tag::BmpString => {
            let (pairs, []) = data.as_chunks::<2>() else {
                return None;
            };
            char::decode_utf16(pairs.iter().map(|&p| u16::from_be_bytes(p)))
                .collect::<Result<String, _>>()
                .ok()
        }
        Tag::UniversalString => {
            let (quads, []) = data.as_chunks::<4>() else {
                return None;
            };
            quads
                .iter()
                .map(|&q| char::from_u32(u32::from_be_bytes(q)))
                .collect()
        }
        Tag::Utf8String
        | Tag::NumericString
        | Tag::PrintableString
        | Tag::T61String
        | Tag::Ia5String
        | Tag::VisibleString
        | Tag::OctetString
        | Tag::UtcTime
        | Tag::GeneralizedTime => String::from_utf8(data.to_vec()).ok(),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("#{digits}")
}

/// `cryptography`'s `_escape_dn_value`.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    if value.starts_with('#') || (value.starts_with(' ') && value.len() > 1) {
        out.push('\\');
    }
    for (at, c) in value.char_indices() {
        match c {
            '\\' | '"' | '+' | ',' | ';' | '<' | '>' => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\00"),
            ' ' if at + 1 == value.len() => out.push_str("\\ "),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids() {
        let shown = |bytes: &[u8]| dotted(&Oid::new(bytes.into()));
        for (bytes, want) in [
            (&[0x55, 4, 3][..], "2.5.4.3"),
            (&[0x2A, 0x86, 0x48], "1.2.840"),
            (&[0], "0.0"),
            (&[39], "0.39"),
            (&[40], "1.0"),
            (&[79], "1.39"),
            (&[80], "2.0"),
            (&[127, 1], "2.47.1"),
            (&[0x81, 0, 1], "2.48.1"),
            (&[0x88, 0x37, 1], "2.999.1"),
        ] {
            assert_eq!(shown(bytes), want);
        }
        // Over 128 bits: no panic.
        assert!(!shown(&[&[0x55][..], &[0xFF; 30], &[0x7F]].concat()).is_empty());
    }
}
