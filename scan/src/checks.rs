//! Check digits: `verhoeff_ok`, `luhn_ok`, `card_ok` and `iban_ok` in core/ai_dlp.py.
//!
//! Python's versions take a str and call int() on each character; ai_dlp only passes ASCII
//! digits (and, for iban_ok, ASCII letters, digits and spaces). Here any other byte makes
//! the check false, where Python would raise.

use crate::extract::{back_chars, ScanError};
use crate::present::number_rx;
use crate::pypatterns::{self as pp, _VERHOEFF_D, _VERHOEFF_P};
use crate::pyre::Rx;
use std::sync::OnceLock;

fn digit(b: u8) -> Option<usize> {
    b.is_ascii_digit().then(|| (b - b'0') as usize)
}

/// The Verhoeff check of a digit string (Fayda FIN/UIN, FAN/VID).
pub fn verhoeff_ok(digits: &[u8]) -> bool {
    let mut c = 0usize;
    for (i, &b) in digits.iter().rev().enumerate() {
        let Some(d) = digit(b) else { return false };
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][d] as usize] as usize;
    }
    c == 0
}

/// The Luhn check of a digit string.
pub fn luhn_ok(digits: &[u8]) -> bool {
    let mut total = 0usize;
    for (i, &b) in digits.iter().rev().enumerate() {
        let Some(d) = digit(b) else { return false };
        let n = d * if i % 2 == 1 { 2 } else { 1 };
        total += if n > 9 { n - 9 } else { n };
    }
    total.is_multiple_of(10)
}

fn id_label_rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx::pat(&pp::_ID_LABEL).expect("the pattern compiles"))
}

/// `id_plausible(secret, texts)`: a FIN/UIN or FAN/VID finding is kept if its check digit is
/// right or it is labelled (an ID label within 40 characters before an occurrence).
pub fn id_plausible(secret: &[u8], texts: &[Vec<u8>]) -> Result<bool, ScanError> {
    let digits: Vec<u8> = secret.iter().copied().filter(u8::is_ascii_digit).collect();
    if verhoeff_ok(&digits) {
        return Ok(true);
    }
    let rx = number_rx(secret)?;
    for t in texts {
        for m in rx.captures_iter(t)? {
            let start = m.start();
            if id_label_rx()
                .search_at(&t[back_chars(t, start, 40)..start], 0)?
                .is_some()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn prefix(digits: &[u8], n: usize) -> u32 {
    digits[..n.min(digits.len())]
        .iter()
        .fold(0, |v, &b| v * 10 + (b - b'0') as u32)
}

/// A card number: a known network's prefix and length, and a valid Luhn check digit.
pub fn card_ok(digits: &[u8]) -> bool {
    let n = digits.len();
    if !(13..=19).contains(&n) || !luhn_ok(digits) {
        return false;
    }
    let (p2, p3, p4, p6) = (
        prefix(digits, 2),
        prefix(digits, 3),
        prefix(digits, 4),
        prefix(digits, 6),
    );
    if digits[0] == b'4' {
        return matches!(n, 13 | 16 | 19); // Visa
    }
    if (51..=55).contains(&p2) || (2221..=2720).contains(&p4) {
        return n == 16; // Mastercard
    }
    if p2 == 34 || p2 == 37 {
        return n == 15; // American Express
    }
    if p4 == 6011
        || p2 == 65
        || (644..=649).contains(&p3)
        || (622126..=622925).contains(&p6)
        || p2 == 62
    {
        return (16..=19).contains(&n); // Discover, UnionPay
    }
    if (3528..=3589).contains(&p4) {
        return (16..=19).contains(&n); // JCB
    }
    if p2 == 36 || p2 == 38 || p2 == 39 || (300..=305).contains(&p3) || p4 == 3095 {
        return (14..=19).contains(&n); // Diners Club
    }
    false
}

/// The IBAN check (ISO 13616 mod 97), spaces ignored.
pub fn iban_ok(value: &[u8]) -> bool {
    let s: Vec<u8> = value.iter().copied().filter(|&b| b != b' ').collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let moved = s[4..].iter().chain(&s[..4]);
    let mut rem = 0u32;
    for &b in moved {
        let v = match (b as char).to_digit(36) {
            Some(v) => v,
            None => return false,
        };
        // int(c, 36) written out in decimal: one digit, or two for letters.
        rem = if v < 10 {
            (rem * 10 + v) % 97
        } else {
            (rem * 100 + v) % 97
        };
    }
    rem == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `body` with the Luhn check digit appended.
    fn with_luhn(body: &str) -> Vec<u8> {
        (b'0'..=b'9')
            .map(|d| [body.as_bytes(), &[d]].concat())
            .find(|n| luhn_ok(n))
            .unwrap()
    }

    #[test]
    fn known_values() {
        assert!(verhoeff_ok(b"2363")); // Verhoeff's example: 236 with check digit 3
        assert!(!verhoeff_ok(b"2364"));
        assert!(luhn_ok(b"79927398713")); // the Luhn article's example
        let visa = with_luhn(&format!("4{}", "2".repeat(14)));
        assert!(card_ok(&visa));
        let mut bad = visa.clone();
        bad[15] = b'0' + (bad[15] - b'0' + 1) % 10;
        assert!(!card_ok(&bad));
        assert!(!card_ok(&with_luhn(&format!("9{}", "2".repeat(14)))));
        // An IBAN made here: country XX, check digits chosen so that the mod 97 test holds.
        let bban = "ABCD0123456789012";
        let good = (0..100)
            .map(|c| format!("XX{c:02}{bban}"))
            .find(|v| iban_ok(v.as_bytes()))
            .unwrap();
        assert!(iban_ok(format!("{} {}", &good[..4], &good[4..]).as_bytes()));
        assert!(!iban_ok(format!("XX00{bban}").as_bytes()) || good.starts_with("XX00"));
    }
}
