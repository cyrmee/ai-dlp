//! The ClientHello peek: read a connection's first bytes until they hold a whole TLS
//! ClientHello, take its server name (SNI) and whether it offers Encrypted Client Hello,
//! and keep every byte read, so the connection can be handed on (passed through, or
//! intercepted) as if nothing had been read.
//!
//! The ClientHello is assembled from as many handshake records and TCP reads as it takes,
//! up to [`MAX_PEEK`] bytes and [`PEEK_TIMEOUT`]. Nothing is decided on a partial parse.

use crate::host;
use aidlp_scan::rules_data::ECH_EXTENSION;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest TLS record body (2^14 bytes, RFC 8446 5.1).
pub const MAX_RECORD: usize = 16 * 1024;
/// A TLS record header: type, version, length.
pub const RECORD_HEADER: usize = 5;
/// The most the peek reads: one full record and its header.
pub const MAX_PEEK: usize = MAX_RECORD + RECORD_HEADER;
/// How long a client may take to send its ClientHello.
pub const PEEK_TIMEOUT: Duration = Duration::from_secs(10);

const CONTENT_HANDSHAKE: u8 = 22;
const EXT_SERVER_NAME: u16 = 0;
const SERVER_NAME_HOST: u8 = 0;
const EXT_ALPN: u16 = 16;

/// What the peek learned from a ClientHello.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// The server name as mitmproxy's `ClientHello.sni` reads it (see `client_hello`): None
    /// unless a server_name extension holds exactly one host_name that `is_valid_host`
    /// accepts.
    pub sni: Option<String>,
    /// Whether the encrypted_client_hello extension (ECH_EXTENSION) is offered.
    pub ech: bool,
}

/// The outcome of [`peek`]. Every byte read is in the buffer it was given, in all cases.
#[derive(Debug, PartialEq, Eq)]
pub enum Peek {
    /// A whole ClientHello.
    Hello(ClientHello),
    /// The first bytes are not a TLS handshake record.
    NotTls,
    /// A TLS handshake that holds no valid ClientHello, or one larger than [`MAX_PEEK`].
    Malformed(&'static str),
    /// The client closed the connection before a whole ClientHello arrived.
    Closed,
    /// No whole ClientHello within [`PEEK_TIMEOUT`].
    TimedOut,
}

/// Reads from `conn` into `buf` (which may already hold bytes, read with the CONNECT
/// request) until it holds a whole ClientHello, or something that cannot become one.
pub async fn peek<R: AsyncRead + Unpin>(conn: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Peek> {
    peek_within(conn, buf, PEEK_TIMEOUT).await
}

/// [`peek`] with another time limit.
pub async fn peek_within<R: AsyncRead + Unpin>(
    conn: &mut R,
    buf: &mut Vec<u8>,
    limit: Duration,
) -> std::io::Result<Peek> {
    let read = async {
        loop {
            match parse(buf) {
                Parse::Done(peek) => return Ok(peek),
                Parse::NeedMore => {}
            }
            if buf.len() >= MAX_PEEK {
                return Ok(Peek::Malformed("ClientHello larger than one TLS record"));
            }
            let mut chunk = [0u8; 4096];
            let room = (MAX_PEEK - buf.len()).min(chunk.len());
            let n = conn.read(&mut chunk[..room]).await?;
            if n == 0 {
                return Ok(Peek::Closed);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    match tokio::time::timeout(limit, read).await {
        Ok(result) => result,
        Err(_) => Ok(Peek::TimedOut),
    }
}

/// Whether mitmproxy treats a stream whose first bytes are `data` (not TLS) as raw TCP,
/// not HTTP: `NextLayer`'s `probably_no_http` (addons/next_layer.py) with no server
/// greeting. mitmproxy reads the first chunk that arrives; this takes whatever is held.
pub fn is_raw_tcp(data: &[u8]) -> bool {
    let space = data.iter().position(|b| *b == b' ');
    let newline = data.iter().position(|b| *b == b'\n');
    data.len() < 3
        || space.is_none()
        // The space must come in the first line: Python's `find(b" ") > find(b"\n")`,
        // where a missing newline is -1.
        || space.map(|i| i as isize) > Some(newline.map_or(-1, |i| i as isize))
        || !data[..3].iter().all(u8::is_ascii_alphabetic)
        || data.starts_with(b"SSH")
}

enum Parse {
    Done(Peek),
    NeedMore,
}

/// Whether `data` starts like a TLS record (as mitmproxy's `is_tls_record_magic`: content
/// type handshake, major version 3, minor version 0 to 3), as far as it goes.
fn tls_magic(data: &[u8]) -> bool {
    data.first().is_none_or(|b| *b == CONTENT_HANDSHAKE)
        && data.get(1).is_none_or(|b| *b == 3)
        && data.get(2).is_none_or(|b| *b <= 3)
}

/// The ClientHello in `data`, if all of it has arrived: the handshake message is put
/// together from the fragments of consecutive handshake records.
fn parse(data: &[u8]) -> Parse {
    if !tls_magic(data) {
        return Parse::Done(Peek::NotTls);
    }
    let mut handshake = Vec::new();
    let mut at = 0;
    loop {
        let Some(header) = data.get(at..at + RECORD_HEADER) else {
            return Parse::NeedMore;
        };
        // As mitmproxy's handshake_record_contents: every record must start like a TLS
        // handshake record.
        if !tls_magic(header) {
            return Parse::Done(Peek::Malformed("a record that is not a handshake"));
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len == 0 || len > MAX_RECORD {
            return Parse::Done(Peek::Malformed("a record of invalid length"));
        }
        let Some(body) = data.get(at + RECORD_HEADER..at + RECORD_HEADER + len) else {
            return Parse::NeedMore;
        };
        handshake.extend_from_slice(body);
        at += RECORD_HEADER + len;
        if handshake.len() >= 4 {
            // The handshake type is not checked: mitmproxy parses the message as a
            // ClientHello whatever its type byte says.
            let msg_len = usize::from(handshake[1]) << 16
                | usize::from(handshake[2]) << 8
                | usize::from(handshake[3]);
            if 4 + msg_len <= handshake.len() {
                return Parse::Done(match client_hello(&handshake[4..4 + msg_len]) {
                    Some(hello) => Peek::Hello(hello),
                    None => Peek::Malformed("a ClientHello that cannot be parsed"),
                });
            }
            if RECORD_HEADER + 4 + msg_len > MAX_PEEK {
                return Parse::Done(Peek::Malformed("ClientHello larger than one TLS record"));
            }
        }
    }
}

/// A cursor over a ClientHello's bytes; every read checks the length.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// The SNI and ECH of a ClientHello body (after the 4-byte handshake header), parsed as
/// mitmproxy parses it (contrib/kaitaistruct/tls_client_hello.py), since 0.6.0 decides on
/// what mitmproxy reads; None where that parse fails (its EOFError: mitmproxy then refuses
/// the connection as an invalid ClientHello).
/// - The session id, cipher suite and compression lengths are not checked beyond the data
///   (`len // 2` cipher suites are read).
/// - The extensions' total length is read and ignored: extensions are read up to the end of
///   the body. Likewise a server_name extension's list length: its entries are read up to
///   the end of the extension.
/// - The bodies of server_name (0) and ALPN (16) extensions are parsed, so a truncated one
///   fails the whole ClientHello.
///
/// The SNI is mitmproxy's `ClientHello.sni`: the first server_name extension with exactly one
/// entry, of name type 0 (host_name), whose name passes `is_valid_host`; otherwise None.
/// ECH is any extension of type ECH_EXTENSION.
fn client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(body);
    r.take(2)?; // version
    r.take(32)?; // random
    r.vec8()?; // session id
    let suites = r.u16()?;
    r.take(usize::from(suites / 2) * 2)?;
    r.vec8()?; // compression methods
    let mut hello = ClientHello::default();
    if r.0.is_empty() {
        return Some(hello); // no extensions
    }
    r.u16()?; // the extensions' length, unused
    while !r.0.is_empty() {
        let kind = r.u16()?;
        let data = r.vec16()?;
        match kind {
            EXT_SERVER_NAME => {
                let names = server_names(data)?;
                if hello.sni.is_none()
                    && let [(SERVER_NAME_HOST, name)] = names.as_slice()
                    && host::is_valid_host(name)
                {
                    // is_valid_host only passes ASCII.
                    hello.sni = Some(String::from_utf8_lossy(name).into_owned());
                }
            }
            EXT_ALPN => alpn_well_formed(data)?,
            _ => {}
        }
        if i64::from(kind) == ECH_EXTENSION {
            hello.ech = true;
        }
    }
    Some(hello)
}

/// The (name type, name) entries of a server_name extension body: a list length (unused),
/// then entries up to the end.
fn server_names(data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut r = Reader(data);
    r.u16()?;
    let mut names = Vec::new();
    while !r.0.is_empty() {
        let kind = r.u8()?;
        names.push((kind, r.vec16()?));
    }
    Some(names)
}

/// An ALPN extension body: a length (unused), then protocol names up to the end.
fn alpn_well_formed(data: &[u8]) -> Option<()> {
    let mut r = Reader(data);
    r.u16()?;
    while !r.0.is_empty() {
        r.vec8()?;
    }
    Some(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const HANDSHAKE_CLIENT_HELLO: u8 = 1;

    /// A ClientHello handshake message (no record header) with `sni` and, if `ech`, an
    /// encrypted_client_hello extension; `pad` bytes of padding extension make it larger.
    pub(crate) fn hello_message(sni: Option<&str>, ech: bool, pad: usize) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![SERVER_NAME_HOST];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entry);
            exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        // supported_versions: TLS 1.3, as real clients send it.
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        if ech {
            exts.extend_from_slice(&(ECH_EXTENSION as u16).to_be_bytes());
            exts.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);
        }
        if pad > 0 {
            exts.extend_from_slice(&[0x00, 0x15]);
            exts.extend_from_slice(&(pad as u16).to_be_bytes());
            exts.extend(std::iter::repeat_n(0u8, pad));
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg = vec![HANDSHAKE_CLIENT_HELLO];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    /// `msg` in handshake records of at most `per_record` bytes each.
    pub(crate) fn records(msg: &[u8], per_record: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for piece in msg.chunks(per_record) {
            out.extend_from_slice(&[CONTENT_HANDSHAKE, 0x03, 0x01]);
            out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            out.extend_from_slice(piece);
        }
        out
    }

    /// A ClientHello in one record.
    pub(crate) fn hello_record(sni: Option<&str>, ech: bool) -> Vec<u8> {
        records(&hello_message(sni, ech, 0), MAX_RECORD)
    }

    fn parse_all(data: &[u8]) -> Peek {
        match parse(data) {
            Parse::Done(p) => p,
            Parse::NeedMore => panic!("parse wants more than the whole input"),
        }
    }

    #[test]
    fn sni_and_ech() {
        let hello = |sni: Option<&str>, ech| {
            Peek::Hello(ClientHello {
                sni: sni.map(String::from),
                ech,
            })
        };
        assert_eq!(
            parse_all(&hello_record(Some("api.anthropic.com"), false)),
            hello(Some("api.anthropic.com"), false)
        );
        assert_eq!(parse_all(&hello_record(None, false)), hello(None, false));
        assert_eq!(parse_all(&hello_record(None, true)), hello(None, true));
        assert_eq!(
            parse_all(&hello_record(Some("Example.ORG"), true)),
            hello(Some("Example.ORG"), true)
        );
        assert_eq!(
            parse_all(&hello_record(Some(""), false)),
            hello(None, false)
        );
    }

    /// A ClientHello body built as the one-off mitmproxy check built it: fixed version,
    /// random, a 32-byte session id, two cipher suites, null compression, then `exts`.
    fn body(exts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&[0x11; 32]);
        b.push(0x20);
        b.extend_from_slice(&[0x22; 32]);
        b.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00]);
        let all: Vec<u8> = exts.concat();
        b.extend_from_slice(&(all.len() as u16).to_be_bytes());
        b.extend_from_slice(&all);
        b
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut e = kind.to_be_bytes().to_vec();
        e.extend_from_slice(&(data.len() as u16).to_be_bytes());
        e.extend_from_slice(data);
        e
    }

    fn entry(name_type: u8, name: &[u8]) -> Vec<u8> {
        let mut e = vec![name_type];
        e.extend_from_slice(&(name.len() as u16).to_be_bytes());
        e.extend_from_slice(name);
        e
    }

    fn sni_ext(entries: &[Vec<u8>]) -> Vec<u8> {
        let list = entries.concat();
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ext(EXT_SERVER_NAME, &data)
    }

    fn sni_of(exts: &[Vec<u8>]) -> Option<Option<String>> {
        client_hello(&body(exts)).map(|h| h.sni)
    }

    /// Each case checked against mitmproxy 12.3.1's `ClientHello(body).sni` on the same bytes.
    #[test]
    fn sni_as_mitmproxy_reads_it() {
        let some = |s: &str| Some(Some(s.to_string()));
        assert_eq!(
            sni_of(&[sni_ext(&[entry(0, b"example.org")])]),
            some("example.org")
        );
        assert_eq!(
            sni_of(&[sni_ext(&[entry(0, b"example.org.")])]),
            some("example.org.")
        );
        // More than one name in one extension: none counts.
        assert_eq!(
            sni_of(&[sni_ext(&[entry(0, b"x.example"), entry(0, b"y.example")])]),
            Some(None)
        );
        // Name type other than host_name.
        assert_eq!(sni_of(&[sni_ext(&[entry(1, b"example.org")])]), Some(None));
        // Invalid hosts.
        assert_eq!(sni_of(&[sni_ext(&[entry(0, b"exa mple.org")])]), Some(None));
        let label64 = [b"a".repeat(64), b".org".to_vec()].concat();
        assert_eq!(sni_of(&[sni_ext(&[entry(0, &label64)])]), Some(None));
        assert_eq!(
            sni_of(&[sni_ext(&[entry(0, b"example.org..")])]),
            Some(None)
        );
        assert_eq!(
            sni_of(&[sni_ext(&[entry(0, "bücher.example".as_bytes())])]),
            Some(None)
        );
        assert_eq!(sni_of(&[sni_ext(&[entry(0, b"")])]), Some(None));
        assert_eq!(sni_of(&[sni_ext(&[])]), Some(None));
        // Duplicate server_name extensions: the first that counts wins.
        let two = sni_ext(&[entry(0, b"x.example"), entry(0, b"y.example")]);
        assert_eq!(
            sni_of(&[two, sni_ext(&[entry(0, b"claude.ai")])]),
            some("claude.ai")
        );
        assert_eq!(
            sni_of(&[
                sni_ext(&[entry(0, b"bad host")]),
                sni_ext(&[entry(0, b"claude.ai")])
            ]),
            some("claude.ai")
        );
        assert_eq!(
            sni_of(&[
                sni_ext(&[entry(0, b"first.example")]),
                sni_ext(&[entry(0, b"claude.ai")])
            ]),
            some("first.example")
        );
        // An IP address is a valid host.
        assert_eq!(sni_of(&[sni_ext(&[entry(0, b"::1")])]), some("::1"));
    }

    #[test]
    fn lengths_mitmproxy_ignores() {
        // The server_name list length and the extensions' total length are not checked.
        let mut data = 999u16.to_be_bytes().to_vec();
        data.extend_from_slice(&entry(0, b"example.org"));
        let parsed = client_hello(&body(&[ext(EXT_SERVER_NAME, &data)])).unwrap();
        assert_eq!(parsed.sni.as_deref(), Some("example.org"));
        let mut b = body(&[sni_ext(&[entry(0, b"example.org")])]);
        let at = b.len() - sni_ext(&[entry(0, b"example.org")]).len() - 2;
        b[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            client_hello(&b).unwrap().sni.as_deref(),
            Some("example.org")
        );
        // A 40-byte session id and empty cipher suite and compression lists parse.
        let mut long = vec![0x03, 0x03];
        long.extend_from_slice(&[0x11; 32]);
        long.push(40);
        long.extend_from_slice(&[0x22; 40]);
        long.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00]);
        long.extend_from_slice(&sni_ext(&[entry(0, b"example.org")]));
        assert_eq!(
            client_hello(&long).unwrap().sni.as_deref(),
            Some("example.org")
        );
        let mut empty = vec![0x03, 0x03];
        empty.extend_from_slice(&[0x11; 32]);
        empty.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        empty.extend_from_slice(&sni_ext(&[entry(0, b"example.org")]));
        assert_eq!(
            client_hello(&empty).unwrap().sni.as_deref(),
            Some("example.org")
        );
    }

    #[test]
    fn hellos_mitmproxy_cannot_parse() {
        // A truncated server_name entry, a one-byte server_name body, a truncated ALPN
        // protocol, one stray byte where the extensions would start.
        assert_eq!(
            client_hello(&body(&[ext(0, b"\x00\x05\x00\x00\x09abc")])),
            None
        );
        assert_eq!(client_hello(&body(&[ext(0, b"\x00")])), None);
        let bad_alpn = ext(EXT_ALPN, b"\x00\x05\x09ab");
        assert_eq!(
            client_hello(&body(&[sni_ext(&[entry(0, b"example.org")]), bad_alpn])),
            None
        );
        let mut stray = body(&[]);
        stray.truncate(stray.len() - 2);
        stray.push(0);
        assert_eq!(client_hello(&stray), None);
        let mut none = body(&[]);
        none.truncate(none.len() - 2);
        assert_eq!(client_hello(&none), Some(ClientHello::default()));
    }

    #[test]
    fn no_decision_on_a_partial_hello() {
        let whole = hello_record(Some("example.org"), false);
        for cut in 0..whole.len() {
            assert!(
                matches!(parse(&whole[..cut]), Parse::NeedMore),
                "decided after {cut} of {} bytes",
                whole.len()
            );
        }
    }

    #[test]
    fn hello_split_across_records_is_assembled() {
        let msg = hello_message(Some("split.example.org"), false, 3000);
        let data = records(&msg, 700);
        for cut in 0..data.len() {
            assert!(matches!(parse(&data[..cut]), Parse::NeedMore), "cut {cut}");
        }
        assert_eq!(
            parse_all(&data),
            Peek::Hello(ClientHello {
                sni: Some("split.example.org".into()),
                ech: false
            })
        );
    }

    #[test]
    fn raw_tcp_or_http_as_mitmproxy_decides() {
        for raw in [
            &b""[..],
            b"GE",
            b"\x00\x01binary\r\nmore",
            b"GET/ HTTP/1.1",
            b"GET / HTTP/1.1", // no newline yet: mitmproxy's find gives -1
            b"GET\nx y",
            b"12 3 4\n",
            b"SSH-2.0-OpenSSH_9.6 x\r\n",
            b"\xffET / HTTP/1.1\r\n",
        ] {
            assert!(is_raw_tcp(raw), "{raw:?}");
        }
        for http in [
            &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..],
            b"POST /v1 HTTP/1.1\n",
            b"BREW a b\n",
        ] {
            assert!(!is_raw_tcp(http), "{http:?}");
        }
    }

    #[test]
    fn not_tls() {
        assert_eq!(parse_all(b"GET / HTTP/1.1\r\n"), Peek::NotTls);
        assert_eq!(parse_all(&[0x16, 0x02]), Peek::NotTls);
        assert_eq!(parse_all(&[0x16, 0x03, 0x09]), Peek::NotTls);
        // Too short to tell: wait.
        assert!(matches!(parse(&[0x16, 0x03]), Parse::NeedMore));
    }

    #[test]
    fn malformed() {
        // A record longer than TLS allows.
        assert!(matches!(
            parse_all(&[0x16, 0x03, 0x01, 0x40, 0x01]),
            Peek::Malformed(_)
        ));
        // A second record that does not start like a TLS record.
        let msg = hello_message(Some("a.example"), false, 0);
        let mut two = records(&msg[..40], 40);
        two.extend_from_slice(&[0x16, 0x03, 0x09, 0x00, 0x02, 0, 0]);
        assert!(matches!(parse_all(&two), Peek::Malformed(_)));
        two.truncate(45);
        two.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0, 0]);
        assert!(matches!(parse_all(&two), Peek::Malformed(_)));
        // An empty record.
        assert!(matches!(
            parse_all(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            Peek::Malformed(_)
        ));
        // Garbage inside a well-framed ClientHello.
        let body = [HANDSHAKE_CLIENT_HELLO, 0, 0, 3, 1, 2, 3];
        assert!(matches!(
            parse_all(&records(&body, MAX_RECORD)),
            Peek::Malformed(_)
        ));
        // A ClientHello that cannot fit in MAX_PEEK.
        let big = [HANDSHAKE_CLIENT_HELLO, 0x00, 0x50, 0x00];
        assert!(matches!(
            parse_all(&records(&big, MAX_RECORD)),
            Peek::Malformed(_)
        ));
    }

    #[test]
    fn handshake_type_is_not_checked_as_in_mitmproxy() {
        // A ServerHello's type byte (2) over a ClientHello's body: mitmproxy reads it as a
        // ClientHello, so its server name decides.
        let mut msg = hello_message(Some("a.example"), false, 0);
        msg[0] = 2;
        assert_eq!(
            parse_all(&records(&msg, MAX_RECORD)),
            Peek::Hello(ClientHello {
                sni: Some("a.example".into()),
                ech: false
            })
        );
    }

    #[test]
    fn largest_single_record_hello_fits() {
        let msg = hello_message(Some("big.example.org"), false, 0);
        let pad = MAX_RECORD - msg.len() - 4;
        let msg = hello_message(Some("big.example.org"), false, pad);
        assert_eq!(msg.len(), MAX_RECORD);
        let data = records(&msg, MAX_RECORD);
        assert_eq!(data.len(), MAX_PEEK);
        assert!(matches!(parse_all(&data), Peek::Hello(_)));
    }

    #[tokio::test]
    async fn peek_keeps_every_byte_and_reads_across_writes() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let mut data = hello_record(Some("example.org"), false);
        data.extend_from_slice(b"after the hello");
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for part in data.chunks(40) {
                client.write_all(part).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            client
        });
        let mut buf = Vec::new();
        let got = peek(&mut server, &mut buf).await.unwrap();
        assert_eq!(
            got,
            Peek::Hello(ClientHello {
                sni: Some("example.org".into()),
                ech: false
            })
        );
        assert!(
            sent.starts_with(&buf),
            "the buffer holds exactly the bytes read, in order"
        );
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn peek_reports_close_and_timeout() {
        let (client, mut server) = tokio::io::duplex(1024);
        drop(client);
        let mut buf = vec![0x16];
        assert_eq!(peek(&mut server, &mut buf).await.unwrap(), Peek::Closed);

        let (_client, mut server) = tokio::io::duplex(1024);
        let mut buf = Vec::new();
        let got = peek_within(&mut server, &mut buf, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(got, Peek::TimedOut);
    }
}
