//! `content-encoding` of an inspected request body.
//!
//! mitmproxy (0.6.0) decodes with mitmproxy/net/encoding.py: its own gzip, deflate
//! (zlib, or raw deflate when the zlib header is missing), br and zstd, `identity` and
//! `none`; and for any other name, Python's `codecs.decode`, which reaches the bytes
//! codecs base64, bz2, hex, quopri, uu and zlib (the others give text, which mitmproxy
//! refuses). Here:
//! - [`Codings`]: gzip, deflate, br and zstd are decoded and, when the scan changed the body,
//!   re-encoded. Stacked codings (`gzip, br`) are decoded last-applied first, where
//!   mitmproxy cannot decode them (it reads the header as one name).
//! - [`Codec`]: the Python codecs are decoded for scanning only: a body with a finding is
//!   replaced by the removal note, one without is forwarded as sent.
//! - [`Encoding::Bz2`]: bz2 is not decoded here (no bzip2 crate). A body that names it,
//!   alone or in a list, is refused (415, ruling R-2.14), rather than sent unscanned.
//! - Every byte must be decoded ([`DecodeError::Unconsumed`]): data after the end of a
//!   stream, a zstd skippable frame, lines around a uu block. 0.6.0's decoders skip such
//!   data and forward it unscanned (KNOWN_0_6_0_BUGS); the proxy refuses the request.
//!   Every gzip member is decoded.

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
    /// bz2 (any name Python maps to it, alone or in a list): refused.
    Bz2,
    /// Not decodable here: 0.6.0's raw-scan path.
    Unknown,
}

/// Why a body was not decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// It does not decode (0.6.0: the raw-scan path).
    Undecodable(String),
    /// It decodes, but not every byte of it is part of what was decoded: refused.
    Unconsumed(String),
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
        return Encoding::Bz2;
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
        // mitmproxy: an empty header means no encoding.
        if value.is_empty() {
            return Some(Codings(out));
        }
        for token in value.split(',') {
            match token.trim().to_ascii_lowercase().as_str() {
                "identity" | "none" => {}
                "gzip" => out.push(Coding::Gzip),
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

    /// The body before these codings were applied; every byte must be decoded.
    pub fn decode(&self, raw: &Bytes) -> Result<Bytes, DecodeError> {
        let mut data = raw.clone();
        for (i, coding) in self.0.iter().rev().enumerate() {
            data = match decode_one(*coding, &data) {
                Ok(out) => Bytes::from(out),
                // A layer under the first one that does not decode: its bytes were sent
                // inside a stream that did.
                Err(DecodeError::Undecodable(why)) if i > 0 => {
                    return Err(DecodeError::Unconsumed(format!("{coding:?}: {why}")));
                }
                Err(e) => return Err(e),
            };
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
    /// The body as Python's codec decodes it; every byte must be decoded.
    pub fn decode(&self, raw: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let bad = |why: &str| DecodeError::Undecodable(why.to_string());
        match self {
            // base64.decodebytes: binascii.a2b_base64, not strict.
            Codec::Base64 => {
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
            Codec::Zlib => zlib_exact(raw),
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

fn read_all(mut r: impl Read) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// One zlib stream that must take every byte.
fn zlib_exact(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut d = flate2::bufread::ZlibDecoder::new(data);
    let out = read_all(&mut d).map_err(|e| DecodeError::Undecodable(e.to_string()))?;
    after(d.into_inner(), out, "zlib")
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

fn decode_one(coding: Coding, data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    // mitmproxy: an empty body decodes to an empty body, whatever the coding.
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let undecodable = |e: std::io::Error| DecodeError::Undecodable(e.to_string());
    match coding {
        // zlib's auto-detection (wbits 47): a gzip header, else a zlib one. Every gzip
        // member is decoded, as `gzip.decompress` does (mitmproxy reads the first only).
        Coding::Gzip if data.starts_with(&GZIP_MAGIC) => {
            let (mut out, mut rest) = (Vec::new(), data);
            while !rest.is_empty() {
                let first = rest.len() == data.len();
                if !first && !rest.starts_with(&GZIP_MAGIC) {
                    return after(rest, out, "gzip");
                }
                let mut d = flate2::bufread::GzDecoder::new(rest);
                match d.read_to_end(&mut out) {
                    Ok(_) => rest = d.into_inner(),
                    Err(e) if first => return Err(undecodable(e)),
                    Err(e) => {
                        return Err(DecodeError::Unconsumed(format!("a gzip member: {e}")));
                    }
                }
            }
            Ok(out)
        }
        Coding::Gzip => zlib_exact(data),
        // zlib, else raw deflate (servers that leave out the header and checksum).
        Coding::Deflate => match zlib_exact(data) {
            Err(DecodeError::Undecodable(_)) => {
                let mut d = flate2::bufread::DeflateDecoder::new(data);
                let out = read_all(&mut d).map_err(undecodable)?;
                after(d.into_inner(), out, "deflate")
            }
            other => other,
        },
        Coding::Br => brotli_exact(data),
        Coding::Zstd => zstd_exact(data),
    }
}

/// One brotli stream that must take every byte.
fn brotli_exact(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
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

/// zstd frames that must take every byte; a skippable frame is refused (its content would
/// go unscanned).
fn zstd_exact(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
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
        let frame = zstd::stream::decode_all(&rest[..size]).map_err(|e| fail(e.to_string()))?;
        out.extend(frame);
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
            .decode(&Bytes::copy_from_slice(data))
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
        for unknown in [
            "x-unknown",
            "x-gzip",
            "compress",
            "base64",
            "gzip,,br",
            "gzip, utf8",
        ] {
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
            assert_eq!(classify(bz2), Encoding::Bz2, "{bz2:?}");
        }
        assert_eq!(classify(b"bz2.codec"), Encoding::Unknown);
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
            assert_eq!(c.decode(&Bytes::from(encoded)).unwrap(), body, "{value}");
        }
        let none = Codings::parse("identity").unwrap();
        assert_eq!(none.encode(b"abc").unwrap(), b"abc");
        assert_eq!(
            none.decode(&Bytes::from_static(b"abc")).unwrap(),
            &b"abc"[..]
        );
    }

    #[test]
    fn stacked_codings_are_undone_last_first() {
        let body = b"stacked body".to_vec();
        let gz_then_br = enc(Coding::Br, &enc(Coding::Gzip, &body));
        let c = Codings::parse("gzip, br").unwrap();
        assert_eq!(c.decode(&Bytes::from(gz_then_br.clone())).unwrap(), body);
        assert_eq!(c.encode(&body).unwrap(), gz_then_br);
        // The inner layer that does not decode was carried by one that did.
        let br_of_text = enc(Coding::Br, b"plain text, not gzip");
        assert!(matches!(
            c.decode(&Bytes::from(br_of_text)),
            Err(DecodeError::Unconsumed(_))
        ));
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

    /// Recorded with /usr/bin/python3: `codecs.decode(data, name)`.
    #[test]
    fn python_codecs_decode() {
        let d = |c: Codec, data: &[u8]| c.decode(data);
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
