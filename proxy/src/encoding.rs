//! `content-encoding` of an inspected request body, as mitmproxy (0.6.0) decodes and
//! re-encodes it (mitmproxy/net/encoding.py): gzip, deflate (zlib, or raw deflate when the
//! zlib header is missing), br and zstd; `identity` and `none` leave the body as it is.
//!
//! One difference, in the direction of scanning more: mitmproxy reads the whole header as
//! one name, so stacked encodings (`gzip, br`) are not decodable there and take the
//! raw-scan path. Here they are decoded in reverse order of application and re-encoded in
//! order. Python codecs mitmproxy would also try by name (`base64`, `bz2`, ...) are not
//! decoded: they take the raw-scan path ([`Codings::parse`] gives None).

use std::io::{Read, Write};

/// One content coding.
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

impl Codings {
    /// The codings a `content-encoding` value names (every value of the header, joined with
    /// ", " as mitmproxy joins them). None: one of them cannot be decoded here.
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

    /// The body before these codings were applied. Err: it does not decode.
    pub fn decode(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let mut data = raw.to_vec();
        for coding in self.0.iter().rev() {
            data = decode_one(*coding, &data).map_err(|e| format!("{coding:?}: {e}"))?;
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

fn read_all(mut r: impl Read) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

fn decode_one(coding: Coding, data: &[u8]) -> std::io::Result<Vec<u8>> {
    // mitmproxy: an empty body decodes to an empty body, whatever the coding.
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match coding {
        // zlib's auto-detection (wbits 47): a gzip header, else a zlib one.
        Coding::Gzip if data.starts_with(&[0x1f, 0x8b]) => {
            read_all(flate2::read::GzDecoder::new(data))
        }
        Coding::Gzip => read_all(flate2::read::ZlibDecoder::new(data)),
        // zlib, else raw deflate (servers that leave out the header and checksum).
        Coding::Deflate => read_all(flate2::read::ZlibDecoder::new(data))
            .or_else(|_| read_all(flate2::read::DeflateDecoder::new(data))),
        Coding::Br => read_all(brotli::Decompressor::new(data, 4096)),
        // Every frame, as Python's zstd.decompress.
        Coding::Zstd => zstd::stream::decode_all(data),
    }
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
            assert_eq!(c.decode(&encoded).unwrap(), body, "{value}");
        }
        let none = Codings::parse("identity").unwrap();
        assert_eq!(none.encode(b"abc").unwrap(), b"abc");
        assert_eq!(none.decode(b"abc").unwrap(), b"abc");
    }

    #[test]
    fn stacked_codings_are_undone_last_first() {
        let body = b"stacked body".to_vec();
        let gz = Codings(vec![Coding::Gzip]).encode(&body).unwrap();
        let gz_then_br = Codings(vec![Coding::Br]).encode(&gz).unwrap();
        let c = Codings::parse("gzip, br").unwrap();
        assert_eq!(c.decode(&gz_then_br).unwrap(), body);
        assert_eq!(c.encode(&body).unwrap(), gz_then_br);
    }

    #[test]
    fn what_mitmproxy_also_accepts() {
        let body = b"accepted as mitmproxy accepts it".to_vec();
        // gzip labelled data that is zlib, and deflate without the zlib header.
        let zlib = Codings(vec![Coding::Deflate]).encode(&body).unwrap();
        assert_eq!(Codings(vec![Coding::Gzip]).decode(&zlib).unwrap(), body);
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        raw.write_all(&body).unwrap();
        let raw = raw.finish().unwrap();
        assert_eq!(Codings(vec![Coding::Deflate]).decode(&raw).unwrap(), body);
        // Two zstd frames.
        let mut two = zstd::stream::encode_all(&b"first "[..], 3).unwrap();
        two.extend(zstd::stream::encode_all(&b"second"[..], 3).unwrap());
        assert_eq!(
            Codings(vec![Coding::Zstd]).decode(&two).unwrap(),
            b"first second"
        );
        // Empty bodies.
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            assert_eq!(Codings(vec![c]).decode(b"").unwrap(), b"");
        }
    }

    #[test]
    fn garbage_does_not_decode() {
        for c in [Coding::Gzip, Coding::Deflate, Coding::Br, Coding::Zstd] {
            assert!(
                Codings(vec![c]).decode(b"\x1f\x8bnot really").is_err(),
                "{c:?}"
            );
        }
    }
}
