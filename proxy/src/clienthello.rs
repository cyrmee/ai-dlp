//! The ClientHello peek: read a connection's first bytes until they hold a whole TLS
//! ClientHello, take its server name (SNI) and whether it offers Encrypted Client Hello,
//! and keep every byte read, so the connection can be handed on (passed through, or
//! intercepted) as if nothing had been read.
//!
//! The ClientHello is assembled from as many handshake records and TCP reads as it takes,
//! up to [`MAX_PEEK`] bytes and [`PEEK_TIMEOUT`]. Nothing is decided on a partial parse.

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
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const SERVER_NAME_HOST: u8 = 0;

/// What the peek learned from a ClientHello.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// The first host_name of the server_name extension; None when there is none or it is
    /// empty.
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
        if header[0] != CONTENT_HANDSHAKE || header[1] != 3 {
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
            if handshake[0] != HANDSHAKE_CLIENT_HELLO {
                return Parse::Done(Peek::Malformed(
                    "the first handshake message is not a ClientHello",
                ));
            }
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

/// The SNI and ECH of a ClientHello body (RFC 8446 4.1.2); None if it is not well formed.
fn client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(body);
    r.take(2)?; // legacy_version
    r.take(32)?; // random
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return None;
    }
    let suites = r.vec16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return None;
    }
    if r.vec8()?.is_empty() {
        return None; // compression methods: at least "null"
    }
    let mut hello = ClientHello::default();
    if r.0.is_empty() {
        return Some(hello); // no extensions (TLS 1.2 and older may omit them)
    }
    let mut exts = Reader(r.vec16()?);
    if !r.0.is_empty() {
        return None;
    }
    let mut seen_sni = false;
    while !exts.0.is_empty() {
        let kind = exts.u16()?;
        let data = exts.vec16()?;
        if i64::from(kind) == ECH_EXTENSION {
            hello.ech = true;
        } else if kind == EXT_SERVER_NAME && !seen_sni {
            seen_sni = true;
            hello.sni = server_name(data)?;
        }
    }
    Some(hello)
}

/// The first host_name in a server_name extension (RFC 6066 3); `Some(None)` when there is
/// none or it is empty, None when the extension is not well formed or the name not ASCII.
fn server_name(data: &[u8]) -> Option<Option<String>> {
    let mut r = Reader(data);
    let mut list = Reader(r.vec16()?);
    if !r.0.is_empty() {
        return None;
    }
    while !list.0.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == SERVER_NAME_HOST {
            if !name.is_ascii() {
                return None;
            }
            let name = String::from_utf8(name.to_vec()).ok()?;
            return Some((!name.is_empty()).then_some(name));
        }
    }
    Some(None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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
        // A ServerHello (type 2), not a ClientHello.
        let mut msg = hello_message(Some("a.example"), false, 0);
        msg[0] = 2;
        assert!(matches!(
            parse_all(&records(&msg, MAX_RECORD)),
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
