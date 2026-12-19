//! The byte decoders Python's email package uses on a part's payload (`binascii`, `quopri`,
//! `email._encoded_words.decode_b`, `email.message._decode_uu`), with the same leniency.

use crate::tables::A2B_BASE64_STOPS_AT_PADDING as STOPS;

/// `binascii.a2b_base64(data, strict_mode=strict)`; Err is a `binascii.Error`.
pub fn a2b_base64(data: &[u8], strict: bool) -> Result<Vec<u8>, ()> {
    if strict && data.first() == Some(&b'=') {
        return Err(());
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut padding_started = false;
    let mut pads = 0usize;
    for (i, &c) in data.iter().enumerate() {
        if c == b'=' {
            padding_started = true;
            if strict && quad == 0 {
                return Err(());
            }
            if quad >= 2 {
                pads += 1;
                if quad as usize + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return Err(());
                    }
                    if STOPS {
                        // Python before 3.14: a complete pad sequence ends the data.
                        return Ok(out);
                    }
                }
            }
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                if strict {
                    return Err(());
                }
                continue;
            }
        };
        if strict && padding_started {
            return Err(());
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    // A pad sequence that completes the last quad is the end of the data; anything else
    // left over is an error.
    if quad == 1 || (quad != 0 && quad as usize + pads < 4) {
        return Err(());
    }
    Ok(out)
}

/// `base64.b64decode(s, validate=True)`.
pub fn b64decode_validate(s: &[u8]) -> Result<Vec<u8>, ()> {
    let data_end = s.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    if s.len() - data_end > 2
        || !s[..data_end]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(());
    }
    a2b_base64(s, true)
}

/// `email._encoded_words.decode_b(encoded)[0]`: base64 that forgives padding and stray
/// characters; what cannot be decoded at all comes back as it is.
pub fn decode_b(encoded: &[u8]) -> Vec<u8> {
    let pad_err = encoded.len() % 4;
    let mut padded = encoded.to_vec();
    if pad_err != 0 {
        padded.extend_from_slice(&b"==="[..4 - pad_err]);
    }
    if let Ok(v) = b64decode_validate(&padded) {
        return v;
    }
    if let Ok(v) = a2b_base64(encoded, false) {
        return v;
    }
    let mut two = encoded.to_vec();
    two.extend_from_slice(b"==");
    if let Ok(v) = a2b_base64(&two, false) {
        return v;
    }
    encoded.to_vec()
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

/// `binascii.a2b_qp(data)` (what `quopri.decodestring` calls).
pub fn a2b_qp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'=' {
            i += 1;
            if i >= data.len() {
                break;
            }
            if data[i] == b'\n' || data[i] == b'\r' {
                // A soft line break.
                if data[i] != b'\n' {
                    while i < data.len() && data[i] != b'\n' {
                        i += 1;
                    }
                }
                if i < data.len() {
                    i += 1;
                }
            } else if data[i] == b'=' {
                out.push(b'=');
                i += 1;
            } else if i + 1 < data.len() && hex(data[i]).is_some() && hex(data[i + 1]).is_some() {
                out.push(hex(data[i]).unwrap() * 16 + hex(data[i + 1]).unwrap());
                i += 2;
            } else {
                out.push(b'=');
            }
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

/// `binascii.a2b_uu(line)`.
pub fn a2b_uu(line: &[u8]) -> Result<Vec<u8>, ()> {
    let mut data = line;
    let mut bin_len = match data.first() {
        Some(&b) => ((b as i32 - 32) & 63) as usize,
        None => 0,
    };
    if !data.is_empty() {
        data = &data[1..];
    }
    let mut out = Vec::new();
    let mut leftbits = 0u32;
    let mut leftchar = 0u32;
    let mut i = 0usize;
    while bin_len > 0 {
        let c = data.get(i).copied();
        let v = match c {
            None | Some(b'\n') | Some(b'\r') => 0,
            Some(c) => {
                if !(b' '..=b' ' + 64).contains(&c) {
                    return Err(());
                }
                ((c as u32).wrapping_sub(32)) & 63
            }
        };
        leftchar = (leftchar << 6) | v;
        leftbits += 6;
        if leftbits >= 8 {
            leftbits -= 8;
            out.push(((leftchar >> leftbits) & 0xff) as u8);
            leftchar &= (1 << leftbits) - 1;
            bin_len -= 1;
        }
        i += 1;
    }
    for &c in data.get(i..).unwrap_or(&[]) {
        if c != b' ' && c != b' ' + 64 && c != b'\n' && c != b'\r' {
            return Err(());
        }
    }
    Ok(out)
}

/// `bytes.splitlines()`: split on \n, \r and \r\n; no empty last line.
pub fn splitlines(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let (mut s, mut i) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'\n' => {
                out.push(&b[s..i]);
                i += 1;
                s = i;
            }
            b'\r' => {
                out.push(&b[s..i]);
                i += 1;
                if b.get(i) == Some(&b'\n') {
                    i += 1;
                }
                s = i;
            }
            _ => i += 1,
        }
    }
    if s < b.len() {
        out.push(&b[s..]);
    }
    out
}

/// `int(mode, base=8)` succeeds on these bytes.
fn int_base8_ok(mode: &[u8]) -> bool {
    let ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    let start = mode.iter().position(|b| !ws(b)).unwrap_or(mode.len());
    let end = mode.iter().rposition(|b| !ws(b)).map_or(start, |i| i + 1);
    let mut s = &mode[start..end];
    if matches!(s.first(), Some(b'+') | Some(b'-')) {
        s = &s[1..];
    }
    let mut after_prefix = false;
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'o' || s[1] == b'O') {
        s = &s[2..];
        after_prefix = true;
    }
    if s.is_empty() {
        return false;
    }
    // Digits 0-7, with single underscores between digits (or right after the prefix).
    let mut prev_us = after_prefix;
    let mut first = true;
    for &b in s {
        if b == b'_' {
            if prev_us && !(after_prefix && first) {
                return false;
            }
            if first && !after_prefix {
                return false;
            }
            prev_us = true;
        } else if (b'0'..=b'7').contains(&b) {
            prev_us = false;
        } else {
            return false;
        }
        first = false;
    }
    !prev_us
}

/// `email.message._decode_uu(encoded)`; Err is a ValueError.
fn decode_uu(encoded: &[u8]) -> Result<Vec<u8>, ()> {
    let lines = splitlines(encoded);
    let mut it = lines.into_iter();
    let mut found = false;
    for line in it.by_ref() {
        if let Some(rest) = line.strip_prefix(b"begin ") {
            let mode = rest.split(|&b| b == b' ').next().unwrap_or(b"");
            if int_base8_ok(mode) {
                found = true;
                break;
            }
        }
    }
    if !found {
        return Err(());
    }
    let mut out = Vec::new();
    for line in it {
        if line.is_empty() {
            return Err(());
        }
        let stripped: &[u8] = {
            let t = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c');
            let s = line.iter().position(|b| !t(b)).unwrap_or(line.len());
            let e = line.iter().rposition(|b| !t(b)).map_or(s, |i| i + 1);
            &line[s..e]
        };
        if stripped == b"end" {
            break;
        }
        match a2b_uu(line) {
            Ok(d) => out.extend_from_slice(&d),
            Err(()) => {
                let nbytes = ((((line[0] as i32 - 32) & 63) * 4 + 5) / 3) as usize;
                out.extend_from_slice(&a2b_uu(&line[..nbytes.min(line.len())])?);
            }
        }
    }
    Ok(out)
}

/// What `Message.get_payload(decode=True)` returns for a payload under this
/// content-transfer-encoding (already lower-cased and stripped). `None` is a payload that
/// was never set; Python raises on it for the encodings that decode.
pub fn decode_payload(payload: Option<&[u8]>, cte: &str) -> Result<Vec<u8>, ()> {
    match cte {
        "quoted-printable" => Ok(a2b_qp(payload.ok_or(())?)),
        "base64" => {
            let p = payload.ok_or(())?;
            let joined: Vec<u8> = splitlines(p).concat();
            Ok(decode_b(&joined))
        }
        "x-uuencode" | "uuencode" | "uue" | "x-uue" => {
            let p = payload.ok_or(())?;
            Ok(decode_uu(p).unwrap_or_else(|()| p.to_vec()))
        }
        _ => Ok(payload.map(|p| p.to_vec()).unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_forgives_what_python_forgives() {
        assert_eq!(decode_b(b"aGVsbG8="), b"hello");
        assert_eq!(decode_b(b"aGVsbG8"), b"hello");
        assert_eq!(decode_b(b"aGV sbG8="), b"hello");
        assert_eq!(a2b_base64(b"aGVsbG8", false), Err(()));
    }

    #[test]
    fn quoted_printable() {
        assert_eq!(a2b_qp(b"a=3Db=\r\nc=zz"), b"a=bc=zz");
    }
}
