//! The structure of a protobuf message: which bytes are tags, lengths and numbers, and which
//! are the fields' contents. New; 0.6.0 reads such a body as one text, so a password rule
//! takes the next field's tag and length for the end of a password, and the message that is
//! sent on cannot be read (claude.ai's page sends its messages this way).

/// How deep messages in messages are followed.
const MAX_DEPTH: usize = 64;

/// `body` with every byte of its structure as a line end, so that each field is a text of its
/// own: the same length, every content byte in its place. None when it is not protobuf: a
/// plain message, or the 5-byte-headed ones of a gRPC or Connect stream.
pub fn contents(body: &[u8]) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }
    let mut out = body.to_vec();
    if message(body, 0, &mut out, 0) {
        return Some(out);
    }
    out.copy_from_slice(body);
    stream(body, &mut out).then_some(out)
}

/// `cleaned` (from [`contents`], values masked to their own length) with the structure of
/// `body` back in its place.
pub fn restore(body: &[u8], contents: &[u8], mut cleaned: Vec<u8>) -> Vec<u8> {
    for ((out, &was), &seen) in cleaned.iter_mut().zip(body).zip(contents) {
        if was != seen {
            *out = was;
        }
    }
    cleaned
}

/// Messages behind a flag byte (0: not compressed) and a 4-byte length each.
fn stream(body: &[u8], out: &mut [u8]) -> bool {
    let mut at = 0;
    while at < body.len() {
        let Some(&[flags, a, b, c, d]) = body.get(at..at + 5) else {
            return false;
        };
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        out[at..at + 5].fill(b'\n');
        at += 5;
        let Some(part) = at.checked_add(len).and_then(|end| body.get(at..end)) else {
            return false;
        };
        // A stream's last part (flag 2, or 128 in gRPC-web) is a text.
        if flags & 1 != 0 || (flags == 0 && !message(part, at, out, 0)) {
            return false;
        }
        at += len;
    }
    true
}

/// Whether all of `data` (at `base` of the body) is a message; its structure is blanked.
fn message(data: &[u8], base: usize, out: &mut [u8], depth: usize) -> bool {
    let mut blank = Vec::new();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let start = i;
        let Some(tag) = varint(data, &mut i) else {
            return false;
        };
        if tag >> 3 == 0 || tag >> 3 >= 1 << 29 {
            return false;
        }
        let len = match tag & 7 {
            0 => match varint(data, &mut i) {
                Some(_) => 0,
                None => return false,
            },
            1 => 8,
            5 => 4,
            2 => match varint(data, &mut i).and_then(|n| usize::try_from(n).ok()) {
                Some(n) => n,
                None => return false,
            },
            _ => return false,
        };
        let Some(end) = i.checked_add(len).filter(|&end| end <= data.len()) else {
            return false;
        };
        blank.push(start..i);
        if tag & 7 == 2 {
            parts.push(i..end);
        }
        i = end;
    }
    for r in blank {
        out[base + r.start..base + r.end].fill(b'\n');
    }
    if depth < MAX_DEPTH {
        for r in parts {
            if !r.is_empty() {
                message(&data[r.clone()], base + r.start, out, depth + 1);
            }
        }
    }
    true
}

fn varint(data: &[u8], i: &mut usize) -> Option<u64> {
    let mut n = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *data.get(*i)?;
        *i += 1;
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            return Some(n);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structure_is_blanked_and_restored() {
        let inner = b"\x0a\x05hello\x2a\x03abc\x30\x96\x01";
        let mut body = b"\x0a\x02ok\x12".to_vec();
        body.push(inner.len() as u8);
        body.extend_from_slice(inner);
        let seen = contents(&body).unwrap();
        assert_eq!(seen, b"\n\nok\n\n\n\nhello\n\nabc\n\n\n");
        let star = |b: &u8| if *b == b'l' { b'*' } else { *b };
        let back = restore(&body, &seen, seen.iter().map(star).collect());
        assert_eq!(back, body.iter().map(star).collect::<Vec<u8>>());
        // Two parts of a stream, and its end.
        let mut stream = Vec::new();
        for (flags, part) in [(0u8, &body[..]), (0, &body[..]), (2, &b"{}"[..])] {
            stream.push(flags);
            stream.extend((part.len() as u32).to_be_bytes());
            stream.extend_from_slice(part);
        }
        let seen = contents(&stream).unwrap();
        assert_eq!(seen.len(), stream.len());
        assert_eq!(restore(&stream, &seen, seen.clone()), stream);
        for not in [
            &b"plain text"[..],
            b"",
            b"\x0a\x09short",
            b"\x01\0\0\0\x01x",
        ] {
            assert!(contents(not).is_none(), "{not:?}");
        }
    }
}
