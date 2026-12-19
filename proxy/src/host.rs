//! mitmproxy's `is_valid_host` (mitmproxy/net/check.py), which decides whether a ClientHello's
//! server name counts (`mitmproxy.tls.ClientHello.sni`), within the bounds of ruling R-2.3.
//!
//! `is_valid_host(host)` in mitmproxy:
//! 1. `host.decode("idna")` must succeed (Python's IDNA 2003 codec);
//! 2. at most 255 bytes;
//! 3. one trailing dot is dropped;
//! 4. every dot-separated label matches `[A-Z\d\-_]{1,63}$` (bytes, IGNORECASE: `$` also
//!    matches before one final newline), or else the host is an IP address as
//!    `ipaddress.ip_address` reads it.
//!
//! Step 1 here: the name must be ASCII (a bytes label is read as ASCII, so anything else
//! fails), and every label starting `xn--` (any case) must punycode-decode (RFC 3492, as
//! encodings/punycode.py), to something that is not all ASCII, and encode back to the same
//! label, case-insensitively.
//!
//! Divergence (R-2.3): Python's decode also runs nameprep (Unicode 3.2 stringprep and NFKC)
//! on such a label and refuses one that nameprep changes or prohibits (an uppercase or
//! compatibility character, a soft hyphen, `ß`, a bidi violation). That step is skipped: a
//! crafted `xn--` label that decodes but fails nameprep counts as a valid server name here,
//! where 0.6.0 reads the SNI as None. Only a deliberately malformed ClientHello has one. Every
//! host 0.6.0 accepts is accepted here.

use std::net::Ipv4Addr;

/// mitmproxy's `check.is_valid_host` on the bytes of a server name (see the module docs).
pub fn is_valid_host(host: &[u8]) -> bool {
    if !host.is_ascii() || host.len() > 255 {
        return false;
    }
    let ace_ok = host
        .split(|b| *b == b'.')
        .filter(|l| starts_with_ace(l))
        .all(ace_label_ok);
    if !ace_ok {
        return false;
    }
    let host = host.strip_suffix(b".").unwrap_or(host);
    if host.split(|b| *b == b'.').all(label_valid) {
        return true;
    }
    std::str::from_utf8(host).is_ok_and(is_ip_address)
}

/// `re.match(rb"[A-Z\d\-_]{1,63}$", label, re.IGNORECASE)`.
fn label_valid(label: &[u8]) -> bool {
    let core = label.strip_suffix(b"\n").unwrap_or(label);
    (1..=63).contains(&core.len())
        && core
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// `ipaddress.ip_address(text)` succeeds: an IPv4 or an IPv6 address as Python reads them.
fn is_ip_address(text: &str) -> bool {
    !text.contains('/') && (ipv4_ok(text) || ipv6_ok(text))
}

/// `IPv4Address(text)`: four decimal octets, no leading zeros, each at most 255.
fn ipv4_ok(text: &str) -> bool {
    let octets: Vec<&str> = text.split('.').collect();
    octets.len() == 4 && octets.iter().all(|o| octet_ok(o))
}

fn octet_ok(o: &str) -> bool {
    !o.is_empty()
        && o.len() <= 3
        && o.bytes().all(|b| b.is_ascii_digit())
        && (o == "0" || !o.starts_with('0'))
        && o.parse::<u16>().is_ok_and(|v| v <= 255)
}

/// `IPv6Address(text)`, with its optional `%scope` (not empty, no second `%`).
fn ipv6_ok(text: &str) -> bool {
    let addr = match text.split_once('%') {
        Some((addr, scope)) => {
            if scope.is_empty() || scope.contains('%') {
                return false;
            }
            addr
        }
        None => text,
    };
    if addr.is_empty() {
        return false;
    }
    let mut parts: Vec<String> = addr.split(':').map(String::from).collect();
    if parts.len() < 3 {
        return false;
    }
    if parts.last().is_some_and(|p| p.contains('.')) {
        let last = parts.pop().unwrap_or_default();
        let Ok(v4) = last.parse::<Ipv4Addr>() else {
            return false;
        };
        if !ipv4_ok(&last) {
            return false;
        }
        let o = v4.octets();
        parts.push(format!("{:x}", u16::from_be_bytes([o[0], o[1]])));
        parts.push(format!("{:x}", u16::from_be_bytes([o[2], o[3]])));
    }
    if parts.len() > 9 {
        return false;
    }
    let inner = &parts[1..parts.len() - 1];
    let empties: Vec<usize> = (0..inner.len()).filter(|i| inner[*i].is_empty()).collect();
    let skip = match empties.as_slice() {
        [] => None,
        [i] => Some(i + 1),
        _ => return false,
    };
    let hextet_ok =
        |h: &String| !h.is_empty() && h.len() <= 4 && h.bytes().all(|b| b.is_ascii_hexdigit());
    match skip {
        Some(skip) => {
            let mut hi = skip;
            let mut lo = parts.len() - skip - 1;
            if parts[0].is_empty() {
                if hi != 1 {
                    return false;
                }
                hi -= 1;
            }
            if parts[parts.len() - 1].is_empty() {
                if lo != 1 {
                    return false;
                }
                lo -= 1;
            }
            if hi + lo > 7 {
                return false;
            }
            parts[..hi].iter().all(hextet_ok) && parts[parts.len() - lo..].iter().all(hextet_ok)
        }
        None => parts.len() == 8 && parts.iter().all(hextet_ok),
    }
}

fn starts_with_ace(label: &[u8]) -> bool {
    label.len() >= 4 && label[..4].eq_ignore_ascii_case(b"xn--")
}

/// An ASCII label starting `xn--`: the rest decodes, to something not all ASCII (Python's
/// ToASCII would then give back the ASCII text, which never equals the label), and encodes
/// back to the same text, case-insensitively.
fn ace_label_ok(label: &[u8]) -> bool {
    let rest = &label[4..];
    match punycode_decode(rest) {
        Some(decoded) => {
            !decoded.iter().all(char::is_ascii)
                && punycode_encode(&decoded).eq_ignore_ascii_case(rest)
        }
        None => false,
    }
}

// --- punycode (RFC 3492), as encodings/punycode.py ------------------------------------

fn threshold(j: i128, bias: i128) -> i128 {
    (36 * (j + 1) - bias).clamp(1, 26)
}

fn adapt(delta: i128, first: bool, numchars: i128) -> i128 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / numchars;
    let mut divisions = 0;
    while delta > 455 {
        delta /= 35;
        divisions += 36;
    }
    divisions + (36 * delta / (delta + 38))
}

/// punycode.py `punycode_decode(text, "strict")` on ASCII bytes: None where it raises. A
/// decoded surrogate (Python allows one in a str) is refused: its idna decode then fails.
fn punycode_decode(text: &[u8]) -> Option<Vec<char>> {
    let (base, extended) = match text.iter().rposition(|b| *b == b'-') {
        Some(pos) => (&text[..pos], &text[pos + 1..]),
        None => (&text[..0], text),
    };
    let mut out: Vec<char> = base.iter().map(|b| char::from(*b)).collect();
    let extended = extended.to_ascii_uppercase();
    let (mut code, mut pos, mut bias, mut extpos) = (0x80i128, -1i128, 72i128, 0usize);
    while extpos < extended.len() {
        // decode_generalized_number
        let (mut result, mut w, mut j, mut at) = (0i128, 1i128, 0i128, extpos);
        let delta = loop {
            let c = *extended.get(at)?;
            at += 1;
            let digit = match c {
                b'A'..=b'Z' => i128::from(c - b'A'),
                b'0'..=b'9' => i128::from(c) - 22,
                _ => return None,
            };
            let t = threshold(j, bias);
            result = result.checked_add(digit.checked_mul(w)?)?;
            if digit < t {
                break result;
            }
            w = w.checked_mul(36 - t)?;
            j += 1;
        };
        let len = out.len() as i128 + 1;
        pos = pos.checked_add(delta + 1)?;
        code = code.checked_add(pos / len)?;
        if code > 0x10FFFF {
            return None;
        }
        pos %= len;
        out.insert(pos as usize, char::from_u32(code as u32)?);
        bias = adapt(delta, extpos == 0, out.len() as i128);
        extpos = at;
    }
    Some(out)
}

/// punycode.py `punycode_encode`.
fn punycode_encode(text: &[char]) -> Vec<u8> {
    const DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let base: Vec<u8> = text
        .iter()
        .filter(|c| c.is_ascii())
        .map(|c| *c as u8)
        .collect();
    let mut extended: Vec<char> = text.iter().copied().filter(|c| !c.is_ascii()).collect();
    extended.sort_unstable();
    extended.dedup();
    // insertion_unsort
    let mut deltas = Vec::new();
    let (mut oldchar, mut oldindex) = (0x80i128, -1i128);
    for c in extended {
        let ch = c as i128;
        let curlen = text.iter().filter(|x| (**x as i128) < ch).count() as i128;
        let mut delta = (curlen + 1) * (ch - oldchar);
        let mut index = -1i128;
        let mut seen_index = -1i128;
        for x in text {
            if *x == c {
                index = seen_index + 1;
                seen_index = index;
                delta += index - oldindex;
                deltas.push(delta - 1);
                oldindex = index;
                delta = 0;
            } else if *x < c {
                seen_index += 1;
            }
        }
        let _ = index;
        oldchar = ch;
    }
    // generate_integers
    let mut out = Vec::new();
    let mut bias = 72i128;
    for (points, delta) in deltas.iter().enumerate() {
        let mut n = *delta;
        let mut j = 0;
        loop {
            let t = threshold(j, bias);
            if n < t {
                out.push(DIGITS[n as usize]);
                break;
            }
            out.push(DIGITS[(t + (n - t) % (36 - t)) as usize]);
            n = (n - t) / (36 - t);
            j += 1;
        }
        bias = adapt(*delta, points == 0, (base.len() + points + 1) as i128);
    }
    if base.is_empty() {
        return out;
    }
    let mut all = base;
    all.push(b'-');
    all.extend(out);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each checked against mitmproxy 12.3.1's `check.is_valid_host` (Python 3.14).
    #[test]
    fn is_valid_host_like_mitmproxy() {
        let a63 = "a".repeat(63);
        let a64 = "a".repeat(64);
        let valid: Vec<Vec<u8>> = vec![
            b"example.org".to_vec(),
            b"EXAMPLE.org".to_vec(),
            b"a".to_vec(),
            b"a.".to_vec(),
            b"under_score.example".to_vec(),
            b"-lead.example".to_vec(),
            b"trail-.example".to_vec(),
            format!("{a63}.com").into_bytes(),
            a63.clone().into_bytes(),
            format!("{a63}.{a63}.{a63}.{a63}")
                .into_bytes()
                .split_at(253)
                .0
                .to_vec(),
            [b"a.".repeat(127), b"a".to_vec()].concat(),
            b"abc\n".to_vec(),
            b"abc\n.com".to_vec(),
            format!("{a63}\n.com").into_bytes(),
            b"1.2.3.4".to_vec(),
            b"256.1.1.1".to_vec(),
            b"1.2.3.4.5".to_vec(),
            b"::1".to_vec(),
            b"::1.".to_vec(),
            b"fe80::1%eth0".to_vec(),
            b"fe80::1%xn--bcher-kva".to_vec(),
            b"2001:db8::".to_vec(),
            b"1:2:3:4:5:6:7::".to_vec(),
            b"1:2:3:4:5:6:7:8".to_vec(),
            b"::ffff:1.2.3.4".to_vec(),
            b"xn--bcher-kva".to_vec(),
            b"xn--bcher-kva.example".to_vec(),
            b"XN--BCHER-KVA.example".to_vec(),
            b"xn--Bcher-kva".to_vec(),
            b"xn--bcher-KVA".to_vec(),
            b"axn--b.example".to_vec(),
            b"xn--4xa".to_vec(),         // σ
            b"xn--fiq228c".to_vec(),     // 中文
            b"xn--e1afmkfd".to_vec(),    // пример
            b"xn--mgbh0fb".to_vec(),     // مثال
            b"xn--9dbne9b".to_vec(),     // שלום
            b"xn--o3cw4h".to_vec(),      // ไทย
            b"xn--j2bd4cyah0f".to_vec(), // हिन्दी
            b"xn--9ca".to_vec(),         // é
            b"xn--e28h".to_vec(),        // an emoji (unassigned in Unicode 3.2)
            b"xn--tdaaaaaaaaaaaaaaaaaaaa".to_vec(),
        ];
        let invalid: Vec<Vec<u8>> = vec![
            b"a..".to_vec(),
            b".".to_vec(),
            b"..".to_vec(),
            b"".to_vec(),
            b".a".to_vec(),
            b"a..b".to_vec(),
            b"a b.example".to_vec(),
            b"a\tb".to_vec(),
            format!("{a64}.com").into_bytes(),
            a64.into_bytes(),
            format!("{a63}.{a63}.{a63}.{a63}.").into_bytes(),
            b"x".repeat(256),
            b"a.".repeat(128),
            b"ab\nc.com".to_vec(),
            b"abc\n\n".to_vec(),
            b"\n".to_vec(),
            b"abc\r".to_vec(),
            "café.example".as_bytes().to_vec(),
            b"\xff.example".to_vec(),
            b"fe80::1%".to_vec(),
            b"fe80::1%a%b".to_vec(),
            b"1:2:3:4:5:6:7:8::".to_vec(),
            b"::ffff:01.2.3.4".to_vec(),
            b"1::2::3".to_vec(),
            b":1::2".to_vec(),
            b"1:2:3:4:5:6:7".to_vec(),
            b"12345::1".to_vec(),
            b"[::1]".to_vec(),
            b"::g".to_vec(),
            b"xn--".to_vec(),
            b"xn--zz".to_vec(),
            b"xn--abc-".to_vec(),
            b"xn--xn--abc-".to_vec(),
            b"xn--strasse-".to_vec(), // decodes to all ASCII
            [b"xn--tda".to_vec(), b"a".repeat(59)].concat(), // 60 x ü: too long
            [b"xn--".to_vec(), b"a".repeat(60)].concat(),
            b"xn--bcher-kva-".to_vec(),
            b"xn--99999999999".to_vec(),
        ];
        for h in &valid {
            assert!(
                is_valid_host(h),
                "should be valid: {:?}",
                String::from_utf8_lossy(h)
            );
        }
        for h in &invalid {
            assert!(
                !is_valid_host(h),
                "should be invalid: {:?}",
                String::from_utf8_lossy(h)
            );
        }
    }

    /// R-2.3: nameprep is skipped, so these labels, which 0.6.0 refuses only because
    /// nameprep changes or prohibits what they decode to, count as valid here.
    #[test]
    fn nameprep_is_skipped() {
        for host in [
            &b"xn--strae-oqa"[..], // straße: nameprep folds ß to ss
            b"xn--3xa",            // ς: folded to σ
            b"xn--h0afmkfd",       // ПРИМЕР: not lowercase
            b"xn--a-ymcl5hc",      // Arabic then a Latin letter: bidi
            b"xn--e-xbb",          // e + combining acute: NFKC composes it
            b"xn--qi7cjb",         // fullwidth letters
            b"xn--jm6c",           // the fi ligature
            b"xn--ab-6da",         // a soft hyphen (mapped to nothing)
            b"xn--ab-g1t",         // a zero-width space (mapped to nothing)
            b"xn--a",              // U+0080, a control character: prohibited
        ] {
            assert!(is_valid_host(host), "{:?}", String::from_utf8_lossy(host));
        }
    }

    #[test]
    fn punycode_round_trips() {
        for word in ["bücher", "中文", "пример", "مثال", "ไทย", "हिन्दी", "ü"]
        {
            let chars: Vec<char> = word.chars().collect();
            let enc = punycode_encode(&chars);
            assert_eq!(punycode_decode(&enc), Some(chars), "{word}");
        }
        assert_eq!(
            punycode_encode(&"bücher".chars().collect::<Vec<_>>()),
            b"bcher-kva"
        );
    }
}
