//! The commands' HTTPS client ([`aidlp_cli::net`]) against local servers: its bounds, the
//! redirects it follows, the proxy settings as Python's urllib reads them, and which
//! certificates it trusts. Nothing here connects to another machine: see `common/local.rs`.
#![cfg(feature = "test-harness")]

mod common;
#[path = "common/local.rs"]
mod local;

use aidlp_cli::net::{Client, Environment, Error, MAX_REDIRECTS, Roots};
use common::Sandbox;
use local::{CLOSED, Front, Https, Route, TestCa, answer, header, https};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::ffi::OsString;
use std::io::Write;
use std::time::{Duration, Instant};

const LIMIT: usize = 1000;

/// An environment with these variables and no others.
fn env(vars: &[(&'static str, &str)]) -> Environment {
    let vars: Vec<(&str, OsString)> = vars.iter().map(|(k, v)| (*k, v.into())).collect();
    Environment::from_lookup(&move |name| {
        vars.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
    })
}

/// Trusts `ca` and nothing else.
fn only(ca: &TestCa) -> Roots {
    Roots::Only(vec![
        CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap(),
    ])
}

fn client(ca: &TestCa, env: Environment) -> Client {
    Client::new(only(ca), env, Duration::from_secs(20)).unwrap()
}

/// A server for `localhost` and `a.example`, and its CA.
fn server(answer: impl Fn(&str, &mut dyn Write) + Send + Sync + 'static) -> (TestCa, Https) {
    let ca = TestCa::named("net test CA");
    let config = ca.server(&["localhost", "a.example", "b.example"]);
    let server = https(config, move |got, to| {
        answer(got.head.split(' ').nth(1).unwrap(), to)
    });
    (ca, server)
}

fn send(to: &mut dyn Write, bytes: &[u8]) {
    let _ = to.write_all(bytes);
}

/// The answer's body is read up to the caller's limit, however it is framed; more is an
/// error, found without reading the rest.
#[test]
fn a_response_is_bounded() {
    let (ca, server) = server(|path, to| match path {
        "/exact" => send(to, &answer("200 OK", "", &[b'x'; LIMIT])),
        "/over" => send(to, &answer("200 OK", "", &[b'x'; LIMIT + 1])),
        // Neither ends by itself: only the limit does.
        "/chunked" => {
            send(to, b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
            while to.write_all(b"10\r\n0123456789abcdef\r\n").is_ok() {}
        }
        "/endless" => {
            send(to, b"HTTP/1.1 200 OK\r\n\r\n");
            while to.write_all(&[b'x'; 4096]).is_ok() {}
        }
        "/head" => {
            send(to, b"HTTP/1.1 200 OK\r\nx: ");
            while to.write_all(&[b'x'; 4096]).is_ok() {}
        }
        "/headers" => {
            let many = "x: y\r\n".repeat(200);
            send(to, &answer("200 OK", &many, b""));
        }
        path => panic!("{path}"),
    });
    let client = client(&ca, Environment::none());
    let url = |path: &str| format!("https://localhost:{}{path}", server.addr.port());
    assert_eq!(client.get(&url("/exact"), LIMIT).unwrap(), [b'x'; LIMIT]);
    for path in ["/over", "/chunked", "/endless"] {
        assert_eq!(
            client.get(&url(path), LIMIT),
            Err(Error::TooLarge(LIMIT)),
            "{path}"
        );
        // The server has taken the request: a long answer does not undo that.
        let posted = client.post(&url(path), &[], b"", LIMIT).unwrap();
        assert_eq!(posted.len(), LIMIT, "{path}");
    }
    assert_eq!(Error::TooLarge(LIMIT).to_string(), "larger than 1000 bytes");
    for path in ["/head", "/headers"] {
        let got = client.get(&url(path), LIMIT);
        assert!(matches!(got, Err(Error::Other(_))), "{path}: {got:?}");
    }
}

/// One deadline for the whole call: a server that stops, or that sends a little at a time
/// for ever (each read is quick), at every step and through redirects.
#[test]
fn the_time_is_bounded_in_all() {
    const TIMEOUT: Duration = Duration::from_millis(700);
    let slowly = |to: &mut dyn Write, bytes: &[u8]| {
        for byte in bytes.iter().cycle() {
            if to.write_all(&[*byte]).and_then(|()| to.flush()).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let (ca, server) = server(move |path, to| match path {
        "/silent" => std::thread::sleep(TIMEOUT * 3),
        "/head" => {
            send(to, b"HTTP/1.1 200 OK\r\nx: ");
            slowly(to, b"x");
        }
        "/body" => {
            send(to, b"HTTP/1.1 200 OK\r\ncontent-length: 900\r\n\r\n");
            slowly(to, b"x");
        }
        "/loop" => {
            std::thread::sleep(TIMEOUT / 3);
            send(to, &answer("302 Found", "location: /loop\r\n", b""));
        }
        path => panic!("{path}"),
    });
    let ends_in_time = |client: &Client, url: &str| {
        let start = Instant::now();
        assert_eq!(client.get(url, LIMIT), Err(Error::TimedOut), "{url}");
        assert!(
            start.elapsed() < TIMEOUT * 2,
            "{url}: {:?}",
            start.elapsed()
        );
    };
    let direct = Client::new(only(&ca), Environment::none(), TIMEOUT).unwrap();
    for path in ["/silent", "/head", "/body", "/loop"] {
        ends_in_time(
            &direct,
            &format!("https://localhost:{}{path}", server.addr.port()),
        );
    }
    // A server that accepts and never starts TLS, and a proxy that never answers.
    let mute = local::serve(|_conn| std::thread::sleep(TIMEOUT * 3));
    ends_in_time(&direct, &format!("https://localhost:{}/", mute.port()));
    let front = Front::new(Route::Silent);
    let proxied = Client::new(only(&ca), env(&[("https_proxy", &front.url())]), TIMEOUT).unwrap();
    ends_in_time(&proxied, "https://a.example/");
}

/// `get` follows redirects, at most 10, on https alone; `post` follows none; `head_location`
/// returns the first.
#[test]
fn redirects() {
    let (ca, server) = server(|path, to| {
        let to_url = |to: &mut dyn Write, status: &str, url: &str| {
            let location = format!("location: {url}\r\n");
            send(to, &answer(status, &location, b"moved"));
        };
        match path {
            "/a/1" => to_url(to, "301 Moved Permanently", "2?x=y"),
            "/a/2?x=y" => to_url(to, "303 See Other", "https://b.example:8443/c"),
            "/c" => send(to, &answer("200 OK", "", b"here")),
            "/http" => to_url(to, "302 Found", "http://a.example/c"),
            "/file" => to_url(to, "302 Found", "file:///etc/passwd"),
            "/none" => send(to, &answer("302 Found", "", b"")),
            "/gone" => send(to, &answer("410 Gone", "", b"")),
            path => match path.strip_prefix("/n/").unwrap().parse::<usize>().unwrap() {
                0 => send(to, &answer("200 OK", "", b"end")),
                n => to_url(to, "307 Temporary Redirect", &format!("/n/{}", n - 1)),
            },
        }
    });
    let front = Front::new(Route::To(server.addr));
    let client = client(&ca, env(&[("https_proxy", &front.url())]));
    let get = |path: &str| client.get(&format!("https://a.example{path}"), LIMIT);
    assert_eq!(get("/a/1").unwrap(), b"here");
    assert_eq!(
        front.hosts(),
        ["a.example:443", "a.example:443", "b.example:8443"]
    );
    assert_eq!(get(&format!("/n/{MAX_REDIRECTS}")).unwrap(), b"end");
    let got = get(&format!("/n/{}", MAX_REDIRECTS + 1));
    assert_eq!(got, Err(Error::Other("more than 10 redirects".into())));
    for path in ["/http", "/file"] {
        let why = "redirected to a URL that is not https";
        assert_eq!(get(path), Err(Error::Other(why.into())), "{path}");
    }
    let found = |code, reason: &str| Error::Status(code, reason.to_string());
    assert_eq!(get("/none"), Err(found(302, "Found")));
    assert_eq!(
        get("/gone").unwrap_err().to_string(),
        "HTTP Error 410: Gone"
    );

    server.got.lock().unwrap().clear();
    let posted = client.post("https://a.example/a/1", &[("x-a", "b")], b"body", LIMIT);
    assert_eq!(posted, Err(found(301, "Moved Permanently")));
    let head = |path: &str| client.head_location(&format!("https://a.example{path}"));
    assert_eq!(
        head("/a/1"),
        Ok(Some("https://a.example/a/2?x=y".to_string()))
    );
    assert_eq!(head("/c"), Ok(None));
    assert_eq!(head("/gone"), Err(found(410, "Gone")));
    let got = server.got.lock().unwrap();
    let sent: Vec<&str> = got.iter().map(|g| g.head.lines().next().unwrap()).collect();
    assert_eq!(
        sent,
        [
            "POST /a/1 HTTP/1.1",
            "HEAD /a/1 HTTP/1.1",
            "HEAD /c HTTP/1.1",
            "HEAD /gone HTTP/1.1"
        ]
    );
    assert_eq!(
        (&got[0].body[..], header(&got[0].head, "x-a")),
        (&b"body"[..], Some("b"))
    );
    assert_eq!(header(&got[0].head, "content-length"), Some("4"));
}

/// Only https, and nothing in a header that could start another one.
#[test]
fn what_is_refused_before_a_request() {
    let ca = TestCa::named("net test CA");
    let front = Front::new(Route::Silent);
    let client = client(&ca, env(&[("https_proxy", &front.url())]));
    for url in [
        "http://a.example/",
        "file:///etc/passwd",
        "a.example",
        "https://u:p@a.example/",
    ] {
        assert!(
            matches!(client.get(url, LIMIT), Err(Error::Other(_))),
            "{url}"
        );
    }
    let sent = client.post("https://a.example/", &[("x", "a\r\nb: c")], b"", LIMIT);
    assert!(matches!(sent, Err(Error::Other(_))));
    assert_eq!(front.hosts(), Vec::<String>::new());
    let direct = Client::new(only(&ca), Environment::none(), Duration::from_secs(20)).unwrap();
    assert_eq!(
        direct.get("https://a.example/", LIMIT),
        Err(Error::Other(
            "a test harness build connects only to this machine".into()
        ))
    );
}

/// Which proxy a request goes through, and what it is told, as urllib decides from the same
/// variables.
#[test]
fn proxy_settings_match_urllib() {
    // https_proxy, HTTPS_PROXY, no_proxy, NO_PROXY (`-`: not set), and the URL's host.
    let mut cases: Vec<[String; 5]> = Vec::new();
    let mut case = |vars: [&str; 4], host: &str| {
        cases.push([vars[0], vars[1], vars[2], vars[3], host].map(str::to_string));
    };
    for proxies in [
        ["-", "-"],
        ["http://low:1", "http://up:2"],
        ["-", "http://up:2"],
        ["", "http://up:2"],
        ["http://low:1", ""],
    ] {
        case([proxies[0], proxies[1], "-", "-"], "a.example");
    }
    for proxy in [
        "http://p",
        "http://p:3128/",
        "http://p:3128/x@y",
        "p:3128",
        "p",
        "HTTP://p:3128",
        "http://[::1]:3128",
        "http://user:pass@p:3128",
        "http://user:p%40s%3As@p:3128/x",
        "http://us%C3%A9r:a/b@p:3128",
        "http://user@p:3128",
        "http://:pass@p:3128",
        "http://user:@p:3128",
        "user:pass@p:3128",
        "http://a:b@c:d@p:3128",
    ] {
        case([proxy, "-", "-", "-"], "a.example");
    }
    for no_proxy in [
        "*",
        "*,x",
        "a.example",
        "example",
        ".example",
        "..example",
        "b.example",
        "xa.example",
        " a.example , b",
        "A.EXAMPLE",
        ",,",
        "a.example:443",
        "a.example:8443",
        "8443",
        "",
    ] {
        for host in ["a.example", "a.example:8443", "A.Example", "ba.example"] {
            case(["http://p:1", "-", no_proxy, "-"], host);
            case(["http://p:1", "-", "-", no_proxy], host);
        }
        case(["http://p:1", "-", no_proxy, "*"], "a.example");
    }
    case(["http://p:1", "-", "[::1]", "-"], "[::1]:8443");

    const URLLIB: &str = r#"
import http.client, os, urllib.request as u
os.environ.clear()
names = ["https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"]
for line in sys.argv[1].split("\n"):
    *values, host = line.split("|")
    for name, value in zip(names, values):
        os.environ.pop(name, None)
        if value != "-":
            os.environ[name] = value
    request = u.Request("https://" + host + "/")
    proxies = u.getproxies_environment()
    if "https" in proxies:
        u.ProxyHandler(proxies).proxy_open(request, proxies["https"], "https")
    if request._tunnel_host is None:
        print("direct")
    else:
        to = http.client.HTTPSConnection(request.host)
        auth = request.headers.get("Proxy-authorization", "-")
        print(to.host, to.port, auth)
"#;
    let sandbox = Sandbox::new("net-proxies");
    let lines: Vec<String> = cases.iter().map(|c| c.join("|")).collect();
    let urllib = common::run(
        sandbox.python_code(URLLIB, &[lines.join("\n").as_ref()]),
        None,
    );
    assert_eq!(urllib.code, 0, "{}", urllib.stderr());
    let want = urllib.stdout();
    assert_eq!(want.lines().count(), cases.len());
    for (case, want) in cases.iter().zip(want.lines()) {
        let names = ["https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"];
        let vars: Vec<(&'static str, &str)> = names
            .into_iter()
            .zip(case.iter().map(String::as_str))
            .filter(|(_, value)| *value != "-")
            .collect();
        let got = match env(&vars).proxy_for(&case[4]) {
            Ok(None) => "direct".to_string(),
            Ok(Some(p)) => {
                let auth = p.authorization.as_deref().unwrap_or("-");
                format!("{} {} {auth}", p.host, p.port)
            }
            Err(e) => e.to_string(),
        };
        assert_eq!(got, want, "{case:?}");
    }
    // Stricter than urllib, which talks plain HTTP to each of these.
    for bad in [
        "https://p:1",
        "socks5://p:1",
        "http:/p",
        "http://",
        "http://p:x",
        "http://p q:1",
    ] {
        assert!(
            env(&[("https_proxy", bad)]).proxy_for("a.example").is_err(),
            "{bad}"
        );
    }
}

/// What the proxy gets, and answers that are not a tunnel, one that does not end included.
#[test]
fn the_tunnel() {
    let (ca, server) = server(|_, to| send(to, &answer("200 OK", "", b"in")));
    let front = Front::new(Route::To(server.addr));
    let url = front.url().replace("http://", "http://user:pass@");
    let through = client(&ca, env(&[("https_proxy", &url)]));
    assert_eq!(through.get("https://a.example/x", LIMIT).unwrap(), b"in");
    let heads = front.heads.lock().unwrap().clone();
    assert_eq!(
        heads,
        ["CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\
          Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"]
    );
    // The server itself is not told the proxy's password.
    let got = server.got.lock().unwrap()[0].head.clone();
    assert_eq!(header(&got, "proxy-authorization"), None);
    assert!(header(&got, "user-agent").unwrap().starts_with("ai-dlp/0."));

    for (reply, why) in [
        (
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec(),
            "Tunnel connection failed: 407 Proxy Authentication Required",
        ),
        (b"HTTP/1.1 20".to_vec(), "the proxy closed the connection"),
        (
            b"SSH-2.0\r\n\r\n".to_vec(),
            "the proxy did not answer CONNECT with HTTP",
        ),
        (
            vec![b'x'; 200_000],
            "the proxy's answer to CONNECT is too long",
        ),
    ] {
        let front = Front::new(Route::Answer(reply));
        let client = client(&ca, env(&[("https_proxy", &front.url())]));
        assert_eq!(
            client.get("https://a.example/", LIMIT),
            Err(Error::Other(why.into()))
        );
    }
}

/// Which CAs are trusted: the given ones alone, or the files the caller names; a caller that
/// takes nothing from the environment ([`Environment::none`], root) never sees those.
#[test]
fn trust() {
    let (ca, server) = server(|_, to| send(to, &answer("200 OK", "", b"in")));
    let url = format!("https://localhost:{}/", server.addr.port());
    let another = TestCa::named("another CA");
    let get = |roots: Roots, env: Environment| {
        Client::new(roots, env, Duration::from_secs(20)).and_then(|c| c.get(&url, LIMIT))
    };
    let refused = |got: Result<Vec<u8>, Error>| {
        let why = got.unwrap_err().to_string();
        assert!(why.contains("UnknownIssuer"), "{why}");
    };
    assert_eq!(get(only(&ca), Environment::none()).unwrap(), b"in");
    refused(get(only(&another), Environment::none()));

    let sandbox = Sandbox::new("net-trust");
    let file = sandbox.write("ca/file.pem", &ca.cert_pem);
    sandbox.write("dir/89abcdef.0", format!("junk\n{}", ca.cert_pem));
    sandbox.write("names/ca.pem", &ca.cert_pem);
    sandbox.write("names/89ABCDEF.0", &ca.cert_pem);
    sandbox.write("names/89abcdef.r0", &ca.cert_pem);
    sandbox.write("names/89abcdef.", &ca.cert_pem);
    sandbox.write("names/089abcdef.0", &ca.cert_pem);
    let other = sandbox.write("other/ca.pem", &another.cert_pem);
    let path = |p: &std::path::Path| p.display().to_string();
    let (file, other) = (path(&file), path(&other));
    let (dir, none) = (path(&sandbox.path("dir")), path(&sandbox.path("none")));
    let system = |file: &str, dir: &str| {
        get(
            Roots::System,
            env(&[("SSL_CERT_FILE", file), ("SSL_CERT_DIR", dir)]),
        )
    };
    assert_eq!(system(&file, &none).unwrap(), b"in");
    assert_eq!(system(&none, &format!("{none}:{dir}")).unwrap(), b"in");
    refused(system(&other, &none));
    // Only a hash-named file of a folder is a CA of the system's, as in OpenSSL.
    refused(system(&other, &path(&sandbox.path("names"))));
    assert_eq!(
        system(&none, &none),
        Err(Error::Other("no trusted CA certificate found".into()))
    );
    // The variables do not widen a client that trusts given CAs only.
    refused(get(only(&another), env(&[("SSL_CERT_FILE", &file)])));
    // A certificate for another name.
    let wrong = client(&ca, Environment::none())
        .get(&format!("https://127.0.0.1:{}/", server.addr.port()), LIMIT);
    assert!(
        wrong
            .unwrap_err()
            .to_string()
            .contains("not valid for name")
    );
    let off = client(&ca, Environment::none()).get(&format!("https://{CLOSED}/"), LIMIT);
    assert_eq!(
        off,
        Err(Error::Other("[Errno 111] Connection refused".into()))
    );
}

/// Runs as a child of [`system_store`], with that test's environment: GETs
/// `AIDLP_CHILD_URL` with the system's CAs and nothing from the environment.
#[test]
#[ignore = "the child process of system_store"]
fn child_system_get() {
    let Ok(url) = std::env::var("AIDLP_CHILD_URL") else {
        return;
    };
    let got = Client::new(Roots::System, Environment::none(), Duration::from_secs(20))
        .and_then(|client| client.get(&url, LIMIT));
    println!("child: {got:?}");
}

/// What [`child_system_get`] says of `url`, run in `sandbox`.
fn system_get(sandbox: &Sandbox, url: &str) -> String {
    let mut child = sandbox.command(std::env::current_exe().unwrap());
    child
        .args(["child_system_get", "--exact", "--ignored", "--nocapture"])
        .env("AIDLP_CHILD_URL", url);
    let ran = common::run(child, None);
    let out = ran.stdout();
    let line = out.lines().find(|l| l.contains("child: ")).expect(&out);
    line.to_string()
}

/// The system's store as root uses it: its bundle and the hash-named files of its folders,
/// found under the test root, whatever `SSL_CERT_FILE` and `SSL_CERT_DIR` say; and of these
/// only certificates of CAs.
#[test]
fn system_store() {
    let (ca, server) = server(|_, to| send(to, &answer("200 OK", "", b"in")));
    let url = format!("https://localhost:{}/", server.addr.port());
    // The files under etc/ssl, and whether the server's CA is then trusted.
    type Files<'a> = &'a [(&'a str, &'a str)];
    let another = TestCa::named("another CA");
    let (good, bad) = (&ca.cert_pem[..], &another.cert_pem[..]);
    let cases: [(Files, bool); 6] = [
        (&[("certs/ca-certificates.crt", good)], true),
        (&[("cert.pem", good)], true),
        (&[("cert.pem", bad), ("certs/0123abcd.0", good)], true),
        (&[("cert.pem", bad), ("certs/0123abcd.12", good)], true),
        (&[("cert.pem", bad), ("certs/localhost.crt", good)], false),
        (&[("cert.pem", bad)], false),
    ];
    for (files, trusted) in cases {
        let sandbox = Sandbox::new("net-system");
        for (name, pem) in files {
            sandbox.write(&format!("sysroot/etc/ssl/{name}"), pem);
        }
        // The process's own variables name the server's CA: root must not see them.
        sandbox.write("etc/system-ca.pem", good);
        sandbox.write("etc/system-ca/0123abcd.0", good);
        let line = system_get(&sandbox, &url);
        assert_eq!(line.contains("child: Ok("), trusted, "{files:?}: {line}");
        assert!(trusted || line.contains("UnknownIssuer"), "{line}");
    }
}

/// A web server's certificate (`CA:FALSE`), or any other that is not a CA's, signs nothing,
/// wherever it is found: OpenSSL refuses the chain, and so does Python here. A CA without
/// the extension (an old v1 root) still counts.
#[test]
fn only_cas_are_anchors() {
    // openssl makes these: rcgen makes no v1 certificate and signs with no leaf.
    const MAKE: &str = r#"
set -e
cd "$1"
new() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "$@" 2>/dev/null; }
# An anchor NAME of each kind: its own certificate, self-signed or from another CA.
new -x509 -days 30 -subj /CN=top -keyout top.key -out top.pem -addext keyUsage=critical,keyCertSign
kind() { # NAME, then the lines of its extensions
    new -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
    printf '%b' "$2" > "$1.ext"
    openssl x509 -req -days 30 -in "$1.csr" -CA top.pem -CAkey top.key -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
kind leaf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:www.test\n'
kind plain 'subjectAltName=DNS:www.test\n'
kind nosign 'basicConstraints=CA:TRUE\nkeyUsage=digitalSignature\n'
kind ca 'basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n'
kind usage 'keyUsage=keyCertSign\n'
# Version 1, self-signed, no extensions: asked for by name, or (OpenSSL 3.0) the default.
new -subj /CN=v1 -keyout v1.key -out v1.csr
openssl req -x509 -x509v1 -days 30 -in v1.csr -key v1.key -out v1.pem 2>/dev/null \
    || openssl x509 -req -days 30 -in v1.csr -signkey v1.key -out v1.pem
openssl x509 -in v1.pem -noout -text | grep -q 'Version: 1 '
printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\n' > site.ext
for by in leaf plain nosign ca usage v1; do
    new -subj /CN=localhost -keyout "$by-site.key" -out site.csr
    openssl x509 -req -days 30 -in site.csr -CA $by.pem -CAkey $by.key -extfile site.ext -out "$by-site.pem" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$by-site.key" -out "$by-site.p8"
done
"#;
    const PYTHON: &str = "
import socket, ssl
host, port = sys.argv[2].split(':')
ctx = ssl.create_default_context(cafile=sys.argv[1])
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # 3.13's extra checks; 0.6.0 ran on 3.12
try:
    with socket.create_connection((host, int(port))) as s, ctx.wrap_socket(s, server_hostname='localhost'):
        print('trusted')
except ssl.SSLCertVerificationError as e:
    print(e.verify_message)
";
    let sandbox = Sandbox::new("net-anchors");
    let made = sandbox.path("made");
    std::fs::create_dir(&made).unwrap();
    let mut make = sandbox.command("/bin/bash");
    make.args(["-c", MAKE, "make"])
        .arg(&made)
        .env("PATH", "/usr/bin:/bin");
    let ran = common::run(make, None);
    assert_eq!(ran.code, 0, "{}{}", ran.stdout(), ran.stderr());
    for (by, trusted) in [
        ("leaf", false),
        ("plain", false),
        ("nosign", false),
        ("ca", true),
        ("usage", true),
        ("v1", true),
    ] {
        let read = |name: String| std::fs::read(made.join(name)).unwrap();
        let cert = CertificateDer::from_pem_slice(&read(format!("{by}-site.pem"))).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&read(format!("{by}-site.p8")));
        let server = https(local::server_config(cert, key.unwrap()), |_, to| {
            send(to, &answer("200 OK", "", b"in"))
        });
        let anchor = made.join(format!("{by}.pem"));
        // Python needs the whole chain, up to `top`, unless the anchor is a root.
        let bundle = sandbox.write(
            &format!("bundle-{by}.pem"),
            [read(format!("{by}.pem")), read("top.pem".into())].concat(),
        );
        let site = format!("127.0.0.1:{}", server.addr.port());
        let python = sandbox.python_code(PYTHON, &[bundle.as_os_str(), site.as_ref()]);
        let python = common::run(python, None);
        assert_eq!(
            python.stdout() == "trusted\n",
            trusted,
            "{by}: {}",
            python.stdout()
        );

        let hashed = sandbox.path(&format!("hashed-{by}"));
        std::fs::create_dir(&hashed).unwrap();
        std::fs::copy(&anchor, hashed.join("0123abcd.0")).unwrap();
        let path = |p: &std::path::Path| p.display().to_string();
        let none = path(&sandbox.path("none"));
        let given = CertificateDer::from_pem_slice(&read(format!("{by}.pem"))).unwrap();
        let url = format!("https://localhost:{}/", server.addr.port());
        for (how, roots, file, dir) in [
            ("given", Roots::Only(vec![given]), &none, &none),
            ("file", Roots::System, &path(&anchor), &none),
            ("folder", Roots::System, &none, &path(&hashed)),
        ] {
            let vars = env(&[("SSL_CERT_FILE", file), ("SSL_CERT_DIR", dir)]);
            let got = Client::new(roots, vars, Duration::from_secs(20))
                .and_then(|client| client.get(&url, LIMIT));
            assert_eq!(got.is_ok(), trusted, "{by}, {how}: {got:?}");
        }
        // The system's own store, with nothing from the environment: root's.
        for place in ["cert.pem", "certs/0123abcd.0"] {
            let root = Sandbox::new("net-anchors-root");
            let pem = read(format!("{by}.pem"));
            root.write(&format!("sysroot/etc/ssl/{place}"), pem);
            let line = system_get(&root, &url);
            assert_eq!(
                line.contains("child: Ok("),
                trusted,
                "{by}, {place}: {line}"
            );
        }
    }
}
