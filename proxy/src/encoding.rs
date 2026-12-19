//! `content-encoding` of an inspected request body.
//!
//! mitmproxy (0.6.0) decodes with mitmproxy/net/encoding.py: its own gzip, deflate
//! (zlib, or raw deflate when the zlib header is missing), br and zstd, `identity` and
//! `none`; and for any other name, Python's `codecs.decode`, which reaches the bytes
//! codecs base64, bz2, hex, quopri, uu and zlib (the others give text, which mitmproxy
//! refuses). Here (ruling R-2.15):
//! - [`Codings`]: gzip (and `x-gzip`), deflate, br and zstd are decoded and, after the
//!   scan, always re-encoded from what was scanned, never forwarded as they came: gzip as
//!   one member without FNAME, FCOMMENT or FEXTRA, brotli without metadata. Stacked codings
//!   (`gzip, br`) are decoded last-applied first, where mitmproxy cannot decode them (it
//!   reads the header as one name). Empty list elements are ignored (RFC 9110 5.6.1).
//! - [`Codec`]: the Python codecs are decoded for scanning: a body with a finding is
//!   replaced by the removal note, one without is re-encoded with the codec.
//! - [`Encoding::Unsupported`]: bz2 (no bzip2 crate) and compress (LZW, no crate) are not
//!   decoded here. A body that names either, alone or in a list, is refused (415, rulings
//!   R-2.14 and R-2.15), rather than sent unscanned.
//! - Every byte must be decoded, and must decode cleanly ([`DecodeError`]): a checksum
//!   that does not match, a truncated stream, data after the end of a stream, a zstd
//!   skippable frame, base64 after its padding, lines around a uu block. 0.6.0 forwards such
//!   bodies with what it did not decode (KNOWN_0_6_0_BUGS); the proxy refuses them (400).

use aidlp_scan::text::PyChar;
use hyper::body::Bytes;
use std::io::{Read, Write};

/// One content coding that is decoded and re-encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    Gzip,
    Deflate,
    Br,
    Zstd,
}

/// The codings of a body, in the order they were applied (the header's order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Codings(pub Vec<Coding>);

/// A Python bytes codec mitmproxy reaches through `codecs.decode` (bz2 aside).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Base64,
    Hex,
    Quopri,
    Uu,
    Zlib,
}

/// What a `content-encoding` value asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Encoding {
    Codings(Codings),
    Codec(Codec),
    /// A coding that is named but cannot be decoded here (`bz2`: any name Python maps to
    /// it; `compress`, `x-compress`), alone or in a list: refused.
    Unsupported(&'static str),
    /// Not decodable here: 0.6.0's raw-scan path.
    Unknown,
}

/// Why a body was not decoded. Either way the request is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// It does not decode, or not cleanly (a bad checksum, a truncated stream).
    Undecodable(String),
    /// It decodes, but not every byte of it is part of what was decoded.
    Unconsumed(String),
    /// It decodes to more than this many bytes (the decoding limit): decoding stopped there.
    TooLarge(usize),
}

/// The encoding a `content-encoding` value names: every value of the header joined with
/// ", " as mitmproxy joins them.
pub fn classify(value: &[u8]) -> Encoding {
    // Python decodes header bytes with surrogateescape; a byte that is not UTF-8 is never
    // alphanumeric there, as U+FFFD is not here.
    let lossy = String::from_utf8_lossy(value);
    if python_module(&lossy) == "bz2_codec"
        || lossy.split(',').any(|t| python_module(t) == "bz2_codec")
    {
        return Encoding::Unsupported("bz2");
    }
    if lossy.split(',').any(|t| {
        let t = t.trim().to_ascii_lowercase();
        t == "compress" || t == "x-compress"
    }) {
        return Encoding::Unsupported("compress");
    }
    let Ok(text) = std::str::from_utf8(value) else {
        return Encoding::Unknown;
    };
    if let Some(codings) = Codings::parse(text) {
        return Encoding::Codings(codings);
    }
    match python_codec(text) {
        Some(codec) => Encoding::Codec(codec),
        None => Encoding::Unknown,
    }
}

impl Codings {
    /// The codings a `content-encoding` value names. None: one of them is not one of these.
    pub fn parse(value: &str) -> Option<Codings> {
        let mut out = Vec::new();
        for token in value.split(',') {
            match token.trim().to_ascii_lowercase().as_str() {
                // An empty element (`gzip,`, an empty header value): ignored (RFC 9110
                // 5.6.1). An empty header means no encoding, as in mitmproxy.
                "" | "identity" | "none" => {}
                "gzip" | "x-gzip" => out.push(Coding::Gzip),
                "deflate" | "deflateraw" => out.push(Coding::Deflate),
                "br" => out.push(Coding::Br),
                "zstd" => out.push(Coding::Zstd),
                _ => return None,
            }
        }
        Some(Codings(out))
    }

    pub fn is_identity(&self) -> bool {
        self.0.is_empty()
    }

    /// The body before these codings were applied; every byte must be decoded, and no
    /// layer may decode to more than `limit` bytes.
    pub fn decode(&self, raw: &Bytes, limit: usize) -> Result<Bytes, DecodeError> {
        let mut data = raw.clone();
        for coding in self.0.iter().rev() {
            data = Bytes::from(decode_one(*coding, &data, limit)?);
        }
        Ok(data)
    }

    /// `data` with these codings applied, in order.
    pub fn encode(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = data.to_vec();
        for coding in &self.0 {
            out = encode_one(*coding, &out).map_err(|e| format!("{coding:?}: {e}"))?;
        }
        Ok(out)
    }
}

impl Codec {
    /// The body as Python's codec decodes it; every byte must be decoded. Only zlib can
    /// decode to more than it was; it may not decode to more than `limit` bytes.
    pub fn decode(&self, raw: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
        let bad = |why: &str| DecodeError::Undecodable(why.to_string());
        match self {
            // base64.decodebytes: binascii.a2b_base64, not strict. It skips any byte outside
            // the alphabet and stops at the first pad: only whitespace may stand outside
            // the alphabet, and nothing but padding and whitespace after a pad.
            Codec::Base64 => {
                let alphabet = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
                let space = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c');
                let pad = raw.iter().position(|&b| b == b'=').unwrap_or(raw.len());
                if raw[..pad].iter().any(|&b| !alphabet(b) && !space(b)) {
                    return Err(bad("a byte outside base64"));
                }
                if raw[pad..].iter().any(|&b| b != b'=' && !space(b)) {
                    return Err(DecodeError::Unconsumed("base64 after its padding".into()));
                }
                aidlp_scan::pybin::a2b_base64(raw, false).map_err(|_| bad("not base64"))
            }
            // binascii.a2b_hex: an even number of hex digits, nothing else.
            Codec::Hex => {
                if !raw.len().is_multiple_of(2) || !raw.iter().all(u8::is_ascii_hexdigit) {
                    return Err(bad("not hex"));
                }
                Ok(raw
                    .chunks(2)
                    .map(|p| {
                        let d = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                        d(p[0]) << 4 | d(p[1])
                    })
                    .collect())
            }
            // quopri.decode: binascii.a2b_qp.
            Codec::Quopri => Ok(aidlp_scan::pybin::a2b_qp(raw)),
            Codec::Uu => uu_decode(raw),
            // zlib.decompress.
            Codec::Zlib => inflate_exact(raw, true, "zlib", limit),
        }
    }

    /// `data` encoded with this codec, as Python's `codecs.encode` writes it (quopri: any
    /// valid quoted-printable; it decodes to the same bytes).
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        match self {
            // base64.encodebytes: lines of 76 characters, each ending in a newline.
            Codec::Base64 => {
                const B64: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut out = Vec::new();
                for line in data.chunks(57) {
                    for chunk in line.chunks(3) {
                        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | b as u32)
                            << (8 * (3 - chunk.len()));
                        for i in 0..4 {
                            out.push(match i <= chunk.len() {
                                true => B64[(n >> (18 - 6 * i) & 63) as usize],
                                false => b'=',
                            });
                        }
                    }
                    out.push(b'\n');
                }
                out
            }
            Codec::Hex => data
                .iter()
                .flat_map(|&b| [HEX[(b >> 4) as usize], HEX[(b & 15) as usize]])
                .collect(),
            // Letters and digits as they are, every other byte as =XX, soft line breaks.
            Codec::Quopri => {
                let mut out = Vec::new();
                let mut line = 0;
                for &b in data {
                    let piece: Vec<u8> = match b.is_ascii_alphanumeric() {
                        true => vec![b],
                        false => vec![
                            b'=',
                            HEX[(b >> 4) as usize].to_ascii_uppercase(),
                            HEX[(b & 15) as usize].to_ascii_uppercase(),
                        ],
                    };
                    if line + piece.len() > 72 {
                        out.extend_from_slice(b"=\n");
                        line = 0;
                    }
                    line += piece.len();
                    out.extend(piece);
                }
                out
            }
            // uu_codec.uu_encode: mode 666, name <data>, lines of 45 bytes.
            Codec::Uu => {
                let mut out = b"begin 666 <data>\n".to_vec();
                let c = |v: u32| b' ' + (v & 63) as u8;
                for chunk in data.chunks(45) {
                    out.push(c(chunk.len() as u32));
                    for group in chunk.chunks(3) {
                        let n = group.iter().fold(0u32, |n, &b| n << 8 | b as u32)
                            << (8 * (3 - group.len()));
                        out.extend([c(n >> 18), c(n >> 12), c(n >> 6), c(n)]);
                    }
                    out.push(b'\n');
                }
                out.extend_from_slice(b" \nend\n");
                out
            }
            // zlib.compress: level 6.
            Codec::Zlib => {
                let mut e =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
                let _ = e.write_all(data);
                e.finish().unwrap_or_default()
            }
        }
    }
}

/// Python's codec lookup for `name` (mitmproxy lowercases it first): the name normalised
/// as `encodings.normalize_encoding` does, then the aliases, then the module of that name.
/// Only the bytes codecs decoded here are named; anything else is None.
pub fn python_codec(name: &str) -> Option<Codec> {
    match python_module(name).as_str() {
        "base64_codec" => Some(Codec::Base64),
        "hex_codec" => Some(Codec::Hex),
        "quopri_codec" => Some(Codec::Quopri),
        "uu_codec" => Some(Codec::Uu),
        "zlib_codec" => Some(Codec::Zlib),
        // bz2_codec: refused (Encoding::Bz2); and every other module gives text.
        _ => None,
    }
}

/// The `encodings` module Python's lookup tries for `name` (empty: none).
fn python_module(name: &str) -> String {
    if name.contains('\0') {
        return String::new(); // codecs.lookup refuses it
    }
    let lower = name.to_lowercase();
    let mut norm = String::new();
    let mut punct = false;
    for c in lower.chars() {
        if PyChar::Char(c).is_alnum() || c == '.' {
            if punct && !norm.is_empty() {
                norm.push('_');
            }
            if c.is_ascii() {
                norm.push(c);
            }
            punct = false;
        } else {
            punct = true;
        }
    }
    let alias = |n: &str| match n {
        "base64" | "base_64" => Some("base64_codec"),
        "hex" => Some("hex_codec"),
        "quopri" | "quoted_printable" | "quotedprintable" => Some("quopri_codec"),
        "uu" => Some("uu_codec"),
        "zip" | "zlib" => Some("zlib_codec"),
        "bz2" => Some("bz2_codec"),
        _ => None,
    };
    let module = alias(&norm)
        .or_else(|| alias(&norm.replace('.', "_")))
        .unwrap_or(norm.as_str());
    module.to_string()
}

/// `uu_codec.uu_decode`, refusing what it would skip: lines before `begin`, data after the
/// `end` line, and lines it can only decode in part.
fn uu_decode(raw: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut lines = raw.split_inclusive(|&b| b == b'\n');
    let mut skipped = false;
    loop {
        match lines.next() {
            None => return Err(DecodeError::Undecodable("no begin line".into())),
            Some(line) if line.starts_with(b"begin") => break,
            Some(_) => skipped = true,
        }
    }
    if skipped {
        return Err(DecodeError::Unconsumed(
            "lines before the uu begin line".into(),
        ));
    }
    let mut out = Vec::new();
    loop {
        match lines.next() {
            None => return Err(DecodeError::Undecodable("no uu end line".into())),
            Some(b"end\n") => break,
            Some(line) => match aidlp_scan::pybin::a2b_uu(line) {
                Ok(data) => out.extend(data),
                // Python then decodes the start of the line only.
                Err(()) => return Err(DecodeError::Unconsumed("a uu line in part".into())),
            },
        }
    }
    if lines.next().is_some() {
        return Err(DecodeError::Unconsumed("data after the uu end line".into()));
    }
    Ok(out)
}

/// One deflate stream (zlib-wrapped, with its Adler-32 checked, or raw) at the start of
/// `data`: what it decodes to, and how many bytes it took. A stream that stops before its
/// end, or a checksum that does not match, is Undecodable; one that decodes to more than
/// `limit` bytes is TooLarge (and never holds much more than that in memory).
fn inflate(data: &[u8], zlib: bool, limit: usize) -> Result<(Vec<u8>, usize), DecodeError> {
    use flate2::{FlushDecompress, Status};
    let mut d = flate2::Decompress::new(zlib);
    let room = |len: usize| limit.saturating_add(1).saturating_sub(len).max(1);
    let mut out = Vec::with_capacity(data.len().saturating_mul(4).max(1024).min(room(0)));
    loop {
        let (taken, given) = (d.total_in() as usize, d.total_out());
        if out.len() == out.capacity() {
            out.reserve(out.len().max(64 * 1024).min(room(out.len())));
        }
        let status = d
            .decompress_vec(&data[taken..], &mut out, FlushDecompress::None)
            .map_err(|e| DecodeError::Undecodable(e.to_string()))?;
        if out.len() > limit {
            return Err(DecodeError::TooLarge(limit));
        }
        if status == Status::StreamEnd {
            return Ok((out, d.total_in() as usize));
        }
        let moved = d.total_in() as usize != taken || d.total_out() != given;
        if !moved && out.len() < out.capacity() {
            return Err(DecodeError::Undecodable(
                "the stream ends before its end".into(),
            ));
        }
    }
}

/// One deflate stream that must take every byte of `data`.
fn inflate_exact(
    data: &[u8],
    zlib: bool,
    what: &str,
    limit: usize,
) -> Result<Vec<u8>, DecodeError> {
    let (out, used) = inflate(data, zlib, limit)?;
    after(&data[used..], out, what)
}

/// `out`, if nothing is left of the input.
fn after(rest: &[u8], out: Vec<u8>, what: &str) -> Result<Vec<u8>, DecodeError> {
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(DecodeError::Unconsumed(format!(
            "{} bytes after the end of the {what} stream",
            rest.len()
        )))
    }
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Whether `data` starts with a zlib header (deflate, a valid check value).
fn zlib_header(data: &[u8]) -> bool {
    data.len() >= 2
        && data[0] & 0x0f == 8
        && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0
}

/// One gzip member (RFC 1952) at the start of `data`: its content (at most `limit` bytes)
/// and length. The header's fields are skipped (they are not content and never
/// forwarded); the CRC-32 and size in the trailer must match.
fn gunzip_member(data: &[u8], limit: usize) -> Result<(Vec<u8>, usize), DecodeError> {
    let bad = |why: &str| Err(DecodeError::Undecodable(why.to_string()));
    if data.len() < 10 || data[..2] != GZIP_MAGIC || data[2] != 8 {
        return bad("not a gzip member");
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        return bad("reserved gzip flags");
    }
    let mut at = 10;
    if flags & 4 != 0 {
        let Some(len) = data.get(at..at + 2) else {
            return bad("a truncated gzip header");
        };
        at += 2 + usize::from(u16::from_le_bytes([len[0], len[1]]));
    }
    for flag in [8u8, 16] {
        if flags & flag != 0 {
            match data.get(at..).and_then(|r| r.iter().position(|&b| b == 0)) {
                Some(end) => at += end + 1,
                None => return bad("a truncated gzip header"),
            }
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    if at > data.len() {
        return bad("a truncated gzip header");
    }
    let (out, used) = inflate(&data[at..], false, limit)?;
    at += used;
    let Some(trailer) = data.get(at..at + 8) else {
        return bad("a gzip member without its trailer");
    };
    let mut crc = flate2::Crc::new();
    crc.update(&out);
    let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc.sum() != u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]])
        || size != out.len() as u32
    {
        return bad("a gzip checksum that does not match");
    }
    Ok((out, at + 8))
}

fn decode_one(coding: Coding, data: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
    // mitmproxy: an empty body decodes to an empty body, whatever the coding.
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match coding {
        // zlib's auto-detection (wbits 47): a gzip header, else a zlib one. Every gzip
        // member is decoded, as `gzip.decompress` does (mitmproxy reads the first only).
        Coding::Gzip if data.starts_with(&GZIP_MAGIC) => {
            let (mut out, mut at) = (Vec::new(), 0);
            while at < data.len() {
                if !data[at..].starts_with(&GZIP_MAGIC) {
                    return after(&data[at..], out, "gzip");
                }
                let left = limit - out.len();
                let (member, used) = gunzip_member(&data[at..], left).map_err(|e| match e {
                    DecodeError::TooLarge(_) => DecodeError::TooLarge(limit),
                    DecodeError::Undecodable(why) | DecodeError::Unconsumed(why) if at > 0 => {
                        DecodeError::Unconsumed(format!("a gzip member: {why}"))
                    }
                    e => e,
                })?;
                out.extend(member);
                at += used;
            }
            Ok(out)
        }
        Coding::Gzip => inflate_exact(data, true, "zlib", limit),
        // zlib, else raw deflate (servers that leave out the header and checksum).
        Coding::Deflate if zlib_header(data) => {
            inflate_exact(data, true, "zlib", limit).or_else(|e| match e {
                DecodeError::Undecodable(_) => inflate_exact(data, false, "deflate", limit)
                    .map_err(|other| match other {
                        DecodeError::TooLarge(_) => other,
                        _ => e,
                    }),
                e => Err(e),
            })
        }
        Coding::Deflate => inflate_exact(data, false, "deflate", limit),
        Coding::Br => brotli_exact(data, limit),
        Coding::Zstd => zstd_exact(data, limit),
    }
}

/// One brotli stream that must take every byte, and decode to at most `limit` bytes.
fn brotli_exact(data: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
    use brotli::enc::StandardAlloc;
    use brotli::{BrotliDecompressStream, BrotliResult, BrotliState};
    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let (mut available_in, mut input_offset) = (data.len(), 0);
    let mut buf = vec![0u8; 64 * 1024];
    let mut out = Vec::new();
    loop {
        let (mut available_out, mut output_offset, mut total) = (buf.len(), 0, 0);
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buf,
            &mut total,
            &mut state,
        );
        out.extend_from_slice(&buf[..output_offset]);
        if out.len() > limit {
            return Err(DecodeError::TooLarge(limit));
        }
        match result {
            BrotliResult::ResultSuccess => break,
            BrotliResult::NeedsMoreOutput => continue,
            BrotliResult::NeedsMoreInput => {
                return Err(DecodeError::Undecodable("a truncated brotli stream".into()));
            }
            BrotliResult::ResultFailure => {
                return Err(DecodeError::Undecodable("not brotli".into()));
            }
        }
    }
    after(&data[input_offset..], out, "brotli")
}

/// zstd frames that must take every byte, and decode to at most `limit` bytes in all; a
/// skippable frame is refused (its content would go unscanned).
fn zstd_exact(data: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let rest = &data[at..];
        let magic = rest
            .get(..4)
            .map(|m| u32::from_le_bytes([m[0], m[1], m[2], m[3]]));
        if magic.is_some_and(|m| m & 0xFFFF_FFF0 == 0x184D_2A50) {
            return Err(DecodeError::Unconsumed("a zstd skippable frame".into()));
        }
        let fail = |why: String| match at {
            0 => DecodeError::Undecodable(why),
            _ => DecodeError::Unconsumed(format!("after a zstd frame: {why}")),
        };
        let size = zstd::zstd_safe::find_frame_compressed_size(rest)
            .map_err(|code| fail(zstd::zstd_safe::get_error_name(code).to_string()))?;
        // Read up to one byte past the limit: a frame that decodes further is not decoded
        // whole.
        let mut frame = zstd::stream::read::Decoder::with_buffer(&rest[..size])
            .map_err(|e| fail(e.to_string()))?
            .take(((limit - out.len()) as u64).saturating_add(1));
        frame
            .read_to_end(&mut out)
            .map_err(|e| fail(e.to_string()))?;
        if out.len() > limit {
            return Err(DecodeError::TooLarge(limit));
        }
        at += size;
    }
    Ok(out)
}

/// As mitmproxy encodes: the fastest level of each (gzip 1 with mtime 0, zlib 1, brotli
/// quality 0, zstd 1).
fn encode_one(coding: Coding, data: &[u8]) -> std::io::Result<Vec<u8>> {
    match coding {
        Coding::Gzip => {
            let mut e = flate2::GzBuilder::new()
                .mtime(0)
                .write(Vec::new(), flate2::Compression::new(1));
            e.write_all(data)?;
            e.finish()
        }
        Coding::Deflate => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(1));
            e.write_all(data)?;
            e.finish()
        }
        Coding::Br => {
            let mut out = Vec::new();
            {
                let mut w = brotli::CompressorWriter::new(&mut out, 4096, 0, 22);
                w.write_all(data)?;
                w.flush()?;
            }
            Ok(out)
        }
        Coding::Zstd => zstd::stream::encode_all(data, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(c: Coding, data: &[u8]) -> Vec<u8> {
        Codings(vec![c]).encode(data).unwrap()
    }

    fn dec(c: Coding, data: &[u8]) -> Result<Vec<u8>, DecodeError> {
        Codings(vec![c])
            .decode(&Bytes::copy_from_slice(data), usize::MAX)
            .map(|b| b.to_vec())
    }

    fn unconsumed(r: Result<Vec<u8>, DecodeError>) -> bool {
        matches!(r, Err(DecodeError::Unconsumed(_)))
    }

    #[test]
    fn header_values() {
        use Coding::*;
        let p = |s: &str| Codings::parse(s).map(|c| c.0);
        assert_eq!(p(""), Some(vec![]));
        assert_eq!(p("identity"), Some(vec![]));
        assert_eq!(p("GZIP"), Some(vec![Gzip]));
        assert_eq!(p("deflate"), Some(vec![Deflate]));
        assert_eq!(p("deflateraw"), Some(vec![Deflate]));
        assert_eq!(p("br"), Some(vec![Br]));
        assert_eq!(p("zstd"), Some(vec![Zstd]));
        assert_eq!(p("gzip, br"), Some(vec![Gzip, Br]));
        assert_eq!(p("gzip,identity"), Some(vec![Gzip]));
        assert_eq!(p("x-gzip"), Some(vec![Gzip]));
        assert_eq!(p("gzip,"), Some(vec![Gzip]));
        assert_eq!(p("gzip,,br"), Some(vec![Gzip, Br]));
        assert_eq!(p(", "), Some(vec![]));
        for unknown in ["x-unknown", "compress", "base64", "gzip, utf8"] {
            assert_eq!(p(unknown), None, "{unknown}");
        }
        assert_eq!(classify(b"base64"), Encoding::Codec(Codec::Base64));
        assert_eq!(classify(b"base64, gzip"), Encoding::Unknown);
        assert_eq!(classify(b"x-unknown"), Encoding::Unknown);
        for bz2 in [
            &b"bz2"[..],
            b"BZ2",
            b"bz2_codec",
            b" bz2 ",
            b"Bz2_Codec",
            b"gzip, bz2",
            b"bz2,identity",
            b"bz2\xff",
        ] {
            assert_eq!(classify(bz2), Encoding::Unsupported("bz2"), "{bz2:?}");
        }
        assert_eq!(classify(b"bz2.codec"), Encoding::Unknown);
        for compress in [&b"compress"[..], b"X-Compress", b"gzip, compress"] {
            assert_eq!(
                classify(compress),
                Encoding::Unsupported("compress"),
                "{compress:?}"
            );
        }
        assert_eq!(classify(b"\xffgzip"), Encoding::Unknown);
    }

    /// Each name's lookup as Python 3.14 gives it (`codecs.lookup(name.lower())`, then
    /// whether `codecs.decode` returns bytes): recorded with /usr/bin/python3.
    #[test]
    fn python_codec_names() {
        use Codec::*;
        let cases: &[(&str, Option<Codec>)] = &[
            ("base64", Some(Base64)),
            ("Base64", Some(Base64)),
            ("BASE_64", Some(Base64)),
            ("base-64", Some(Base64)),
            ("base 64", Some(Base64)),
            (" base64", Some(Base64)),
            ("base64 ", Some(Base64)),
            ("base.64", Some(Base64)),
            ("base64_codec", Some(Base64)),
            ("base64-codec", Some(Base64)),
            ("__base64__", Some(Base64)),
            ("-base64-", Some(Base64)),
            ("\tbase64", Some(Base64)),
            ("base64\u{e9}", Some(Base64)),
            ("base64.codec", None),
            ("base64.", None),
            ("b64", None),
            ("base64;q=1", None),
            ("b\u{e4}se64", None),
            ("base64\0", None),
            ("hex", Some(Hex)),
            ("HEX", Some(Hex)),
            ("hex_codec", Some(Hex)),
            ("hex.codec", None),
            ("quopri", Some(Quopri)),
            ("quoted-printable", Some(Quopri)),
            ("quoted_printable", Some(Quopri)),
            ("quotedprintable", Some(Quopri)),
            ("quoted printable", Some(Quopri)),
            ("quopri_codec", Some(Quopri)),
            ("uu", Some(Uu)),
            ("uu_codec", Some(Uu)),
            ("x-uuencode", None),
            ("zip", Some(Zlib)),
            ("ZIP", Some(Zlib)),
            ("zlib", Some(Zlib)),
            ("zlib_codec", Some(Zlib)),
            // bz2 is a bytes codec too, refused (classify); the rest give text.
            ("bz2", None),
            ("rot13", None),
            ("utf-8", None),
            ("latin1", None),
            ("idna", None),
            ("x-gzip", None),
            ("", None),
        ];
        for (name, want) in cases {
            assert_eq!(python_codec(name), *want, "{name:?}");
        }
    }

    /// The decoding limit (Task 7): a body that decodes past it is TooLarge in every codec,
    /// stacked or not, and one that decodes to exactly it is decoded.
    #[test]
    fn decoding_stops_at_the_limit() {
        let body = vec![b'a'; 1 << 20];
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            let coded = Bytes::from(enc(c, &body));
            assert!(coded.len() < 64 << 10, "{c:?}");
            let one = Codings(vec![c]);
            assert_eq!(
                one.decode(&coded, body.len()).unwrap().len(),
                body.len(),
                "{c:?}"
            );
            assert_eq!(
                one.decode(&coded, body.len() - 1),
                Err(DecodeError::TooLarge(body.len() - 1)),
                "{c:?}"
            );
        }
        // two gzip members, each within the limit, past it together
        let two = [enc(Coding::Gzip, &body), enc(Coding::Gzip, &body)].concat();
        assert_eq!(
            Codings(vec![Coding::Gzip]).decode(&Bytes::from(two), body.len() + 1),
            Err(DecodeError::TooLarge(body.len() + 1))
        );
        // stacked: each layer is bounded
        let stacked = Codings(vec![Coding::Gzip, Coding::Br]);
        let coded = Bytes::from(stacked.encode(&body).unwrap());
        assert!(matches!(
            stacked.decode(&coded, 1000),
            Err(DecodeError::TooLarge(1000))
        ));
        // the zlib codec
        let z = Codec::Zlib.encode(&body);
        assert_eq!(
            Codec::Zlib.decode(&z, 1000),
            Err(DecodeError::TooLarge(1000))
        );
    }

    #[test]
    fn every_coding_round_trips() {
        let body = br#"{"messages":[{"role":"user","content":"hello hello hello"}]}"#.repeat(50);
        for value in [
            "gzip",
            "deflate",
            "br",
            "zstd",
            "gzip, br",
            "zstd, deflate, gzip",
        ] {
            let c = Codings::parse(value).unwrap();
            let encoded = c.encode(&body).unwrap();
            assert_ne!(encoded, body, "{value}");
            assert_eq!(
                c.decode(&Bytes::from(encoded), usize::MAX).unwrap(),
                body,
                "{value}"
            );
        }
        let none = Codings::parse("identity").unwrap();
        assert_eq!(none.encode(b"abc").unwrap(), b"abc");
        assert_eq!(
            none.decode(&Bytes::from_static(b"abc"), usize::MAX)
                .unwrap(),
            &b"abc"[..]
        );
    }

    #[test]
    fn stacked_codings_are_undone_last_first() {
        let body = b"stacked body".to_vec();
        let gz_then_br = enc(Coding::Br, &enc(Coding::Gzip, &body));
        let c = Codings::parse("gzip, br").unwrap();
        assert_eq!(
            c.decode(&Bytes::from(gz_then_br.clone()), usize::MAX)
                .unwrap(),
            body
        );
        assert_eq!(c.encode(&body).unwrap(), gz_then_br);
        // An inner layer that does not decode is an error too.
        let br_of_text = enc(Coding::Br, b"plain text, not gzip");
        assert!(c.decode(&Bytes::from(br_of_text), usize::MAX).is_err());
    }

    #[test]
    fn what_mitmproxy_also_accepts() {
        let body = b"accepted as mitmproxy accepts it".to_vec();
        // gzip labelled data that is zlib, and deflate without the zlib header.
        let zlib = enc(Coding::Deflate, &body);
        assert_eq!(dec(Coding::Gzip, &zlib).unwrap(), body);
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        raw.write_all(&body).unwrap();
        let raw = raw.finish().unwrap();
        assert_eq!(dec(Coding::Deflate, &raw).unwrap(), body);
        // Two zstd frames.
        let mut two = zstd::stream::encode_all(&b"first "[..], 3).unwrap();
        two.extend(zstd::stream::encode_all(&b"second"[..], 3).unwrap());
        assert_eq!(dec(Coding::Zstd, &two).unwrap(), b"first second");
        // Empty bodies.
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            assert_eq!(dec(c, b"").unwrap(), b"");
        }
    }

    #[test]
    fn every_gzip_member_is_decoded() {
        let mut two = enc(Coding::Gzip, b"first member, ");
        two.extend(enc(Coding::Gzip, b"second member"));
        assert_eq!(
            dec(Coding::Gzip, &two).unwrap(),
            b"first member, second member"
        );
        // A second member that does not decode was sent after one that did.
        let mut bad = enc(Coding::Gzip, b"first");
        bad.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0]);
        assert!(unconsumed(dec(Coding::Gzip, &bad)));
    }

    #[test]
    fn bytes_after_the_end_are_refused() {
        let body = b"{\"text\":\"hello\"}";
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            for tail in [&b"x"[..], b" trailing plain text", &[0u8; 9]] {
                let mut data = enc(c, body);
                data.extend_from_slice(tail);
                assert!(unconsumed(dec(c, &data)), "{c:?} + {tail:?}");
            }
            // Exactly the stream: decoded.
            assert_eq!(dec(c, &enc(c, body)).unwrap(), body, "{c:?}");
        }
        // Raw deflate with a tail, zlib-labelled gzip with a tail.
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        raw.write_all(body).unwrap();
        let mut raw = raw.finish().unwrap();
        raw.extend_from_slice(b"tail");
        assert!(unconsumed(dec(Coding::Deflate, &raw)));
        let mut zlib = enc(Coding::Deflate, body);
        zlib.extend_from_slice(b"tail");
        assert!(unconsumed(dec(Coding::Gzip, &zlib)));
    }

    #[test]
    fn zstd_skippable_frames_are_refused() {
        let frame = zstd::stream::encode_all(&b"real"[..], 1).unwrap();
        let mut skippable = vec![0x5a, 0x2a, 0x4d, 0x18, 4, 0, 0, 0];
        skippable.extend_from_slice(b"skip");
        for data in [
            [skippable.clone(), frame.clone()].concat(),
            [frame.clone(), skippable.clone()].concat(),
        ] {
            assert!(unconsumed(dec(Coding::Zstd, &data)));
        }
    }

    #[test]
    fn garbage_does_not_decode() {
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            assert!(
                matches!(
                    dec(c, b"\x1f\x8bnot really"),
                    Err(DecodeError::Undecodable(_))
                ),
                "{c:?}"
            );
        }
    }

    /// What does not decode whole and cleanly is an error (R-2.15): bad checksums,
    /// truncated streams, deflate without a final block.
    #[test]
    fn broken_streams_are_errors() {
        let body = br#"{"text":"a body long enough to compress into several bytes"}"#;
        let gz = enc(Coding::Gzip, body);
        let mut bad_crc = gz.clone();
        let at = bad_crc.len() - 8;
        bad_crc[at] ^= 0xff;
        let mut bad_size = gz.clone();
        let at = bad_size.len() - 1;
        bad_size[at] ^= 0x01;
        let mut bad_adler = enc(Coding::Deflate, body);
        *bad_adler.last_mut().unwrap() ^= 1;
        let mut flushed = Vec::with_capacity(body.len() + 64);
        flate2::Compress::new(flate2::Compression::default(), false)
            .compress_vec(body, &mut flushed, flate2::FlushCompress::Sync)
            .unwrap();
        let mut flushed_junk = flushed.clone();
        flushed_junk.extend_from_slice(b"\xff\xfe junk");
        let br = enc(Coding::Br, body);
        let zs = enc(Coding::Zstd, body);
        for (what, c, data) in [
            ("gzip bad CRC", Coding::Gzip, bad_crc),
            ("gzip bad size", Coding::Gzip, bad_size),
            (
                "gzip without trailer",
                Coding::Gzip,
                gz[..gz.len() - 8].to_vec(),
            ),
            (
                "gzip cut in the stream",
                Coding::Gzip,
                gz[..gz.len() - 12].to_vec(),
            ),
            ("gzip cut in the header", Coding::Gzip, gz[..6].to_vec()),
            ("zlib bad Adler-32", Coding::Deflate, bad_adler),
            ("deflate without final block", Coding::Deflate, flushed),
            (
                "deflate without final block, junk",
                Coding::Deflate,
                flushed_junk,
            ),
            ("truncated br", Coding::Br, br[..br.len() - 3].to_vec()),
            ("truncated zstd", Coding::Zstd, zs[..zs.len() - 3].to_vec()),
        ] {
            assert!(dec(c, &data).is_err(), "{what}");
        }
    }

    /// gzip header fields are skipped, not content: the body decodes to the content alone
    /// (and so is re-encoded without them).
    #[test]
    fn gzip_header_fields_are_not_content() {
        let body = b"the content";
        let mut e = flate2::GzBuilder::new()
            .filename(&b"name-field"[..])
            .comment(&b"comment-field"[..])
            .extra(&b"extra-field"[..])
            .write(Vec::new(), flate2::Compression::default());
        e.write_all(body).unwrap();
        let gz = e.finish().unwrap();
        assert_eq!(dec(Coding::Gzip, &gz).unwrap(), body);
        let again = enc(Coding::Gzip, body);
        assert_eq!(again[3], 0, "re-encoded with no header fields");
    }

    /// The codecs' encoders: what Python's `codecs.encode` writes (base64, hex, uu), or a
    /// valid encoding that decodes to the same bytes (quopri, zlib).
    #[test]
    fn python_codecs_encode() {
        assert_eq!(Codec::Base64.encode(b"hello world"), b"aGVsbG8gd29ybGQ=\n");
        let lines = Codec::Base64.encode(&[b'x'; 60]);
        assert_eq!(lines.iter().filter(|&&b| b == b'\n').count(), 2);
        assert_eq!(Codec::Base64.encode(b""), b"");
        assert_eq!(Codec::Hex.encode(b"hello"), b"68656c6c6f");
        assert_eq!(
            Codec::Uu.encode(b"hello world"),
            b"begin 666 <data>\n+:&5L;&\\@=V]R;&0 \n \nend\n"
        );
        let long: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        let samples: [&[u8]; 5] = [
            b"",
            b"hello world",
            b"caf\xc3\xa9 = tabs\tand\r\nnewlines\n_",
            &[0u8, 1, 2, 255, 61, 95, 10, 13, 32, 9],
            &long,
        ];
        for data in samples {
            for codec in [
                Codec::Base64,
                Codec::Hex,
                Codec::Quopri,
                Codec::Uu,
                Codec::Zlib,
            ] {
                assert_eq!(
                    codec.decode(&codec.encode(data), usize::MAX).unwrap(),
                    data,
                    "{codec:?} {data:?}"
                );
            }
        }
    }

    #[test]
    fn base64_must_be_consumed_whole() {
        let d = |data: &[u8]| Codec::Base64.decode(data, usize::MAX);
        assert_eq!(d(b"aGk=\n\n").unwrap(), b"hi");
        assert_eq!(d(b"aGk=").unwrap(), b"hi");
        assert!(unconsumed(d(b"aGk=aGVsbG8=")));
        assert!(unconsumed(d(b"aGk=\nQUJD")));
        assert!(d(b"aGk!").is_err());
        assert!(d(b"aG k=").is_ok());
    }

    /// Recorded with /usr/bin/python3: `codecs.decode(data, name)`.

    #[test]
    fn python_codecs_decode() {
        let d = |c: Codec, data: &[u8]| c.decode(data, usize::MAX);
        assert_eq!(
            d(Codec::Base64, b"aGVsbG8gd29ybGQ=\n").unwrap(),
            b"hello world"
        );
        assert_eq!(
            d(Codec::Base64, b"aGVs bG8g\nd29y bGQ=").unwrap(),
            b"hello world"
        );
        assert!(d(Codec::Base64, b"aGVsbG8").is_err());
        assert_eq!(d(Codec::Hex, b"68656C6c6f").unwrap(), b"hello");
        assert!(d(Codec::Hex, b"68 65").is_err());
        assert!(d(Codec::Hex, b"686").is_err());
        assert_eq!(
            d(Codec::Quopri, b"caf=C3=A9 =\nok").unwrap(),
            "café ok".as_bytes()
        );
        let zlib = enc(Coding::Deflate, b"zipped");
        assert_eq!(d(Codec::Zlib, &zlib).unwrap(), b"zipped");
        assert!(unconsumed(d(
            Codec::Zlib,
            &[zlib.clone(), b"x".to_vec()].concat()
        )));
        assert!(matches!(
            d(Codec::Zlib, b"not zlib"),
            Err(DecodeError::Undecodable(_))
        ));
        // codecs.encode(b"hello world", "uu").
        let uu = b"begin 666 <data>\n+:&5L;&\\@=V]R;&0 \n \nend\n";
        assert_eq!(d(Codec::Uu, uu).unwrap(), b"hello world");
        assert!(unconsumed(d(
            Codec::Uu,
            &[b"x\n".to_vec(), uu.to_vec()].concat()
        )));
        assert!(unconsumed(d(
            Codec::Uu,
            &[uu.to_vec(), b"tail".to_vec()].concat()
        )));
        assert!(matches!(
            d(Codec::Uu, b"begin 666 x\n+:&5L\n"),
            Err(DecodeError::Undecodable(_))
        ));
        assert!(matches!(
            d(Codec::Uu, b"no begin\n"),
            Err(DecodeError::Undecodable(_))
        ));
    }
}
