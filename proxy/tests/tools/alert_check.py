"""Cross-check of proxy/src/refusal.rs `ALERTS` against OpenSSL, mitmproxy and 0.6.0.

For each TLS alert a client can send during the handshake, a pyOpenSSL server (what
mitmproxy uses) is given a real ClientHello and then the alert, and:
  1. OpenSSL's error text must be the text in ALERTS (the wording of OpenSSL 3.5);
  2. mitmproxy's real `ClientTLSLayer.on_handshake_error` rewrites it, and 0.6.0's real
     `refusal_kind` (extracted from core/ai_dlp.py) must say "refused".
It also checks the hang-up ("connection closed" -> hangup) and the two "not a refusal"
texts ("connection closed early", "Cannot parse ClientHello").

Run (host Python 3.14 with pyOpenSSL and mitmproxy, an `openssl` binary):
    /usr/bin/python3 -I proxy/tests/tools/alert_check.py
Exit status 0: every row agrees. Not part of `cargo test` (it needs mitmproxy).
"""
import ast, pathlib, re, ssl, subprocess, sys, tempfile

from OpenSSL import SSL
from mitmproxy import connection, options
from mitmproxy.proxy import context, layer
from mitmproxy.proxy.layers import tls

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NUMBERS = {
    "UnexpectedMessage": 10, "BadRecordMac": 20, "HandshakeFailure": 40, "BadCertificate": 42,
    "UnsupportedCertificate": 43, "CertificateRevoked": 44, "CertificateExpired": 45,
    "CertificateUnknown": 46, "IllegalParameter": 47, "UnknownCA": 48, "AccessDenied": 49,
    "DecodeError": 50, "DecryptError": 51, "ProtocolVersion": 70, "InsufficientSecurity": 71,
    "InternalError": 80, "InappropriateFallback": 86, "UserCanceled": 90,
    "MissingExtension": 109, "UnsupportedExtension": 110, "UnrecognisedName": 112,
    "CertificateRequired": 116, "NoApplicationProtocol": 120,
}


def refusal_kind_of_0_6_0():
    tree = ast.parse((ROOT / "core" / "ai_dlp.py").read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "refusal_kind")
    ns: dict = {}
    exec(compile(ast.Module([fn], []), "refusal_kind", "exec"), ns)
    return ns["refusal_kind"]


def alerts_table():
    src = (ROOT / "proxy" / "src" / "refusal.rs").read_text()
    body = src.split("pub(crate) const ALERTS", 1)[1].split("];", 1)[0]
    return re.findall(r'AlertDescription::(\w+),\s*"([^"]+)"', body)


def mitmproxy_error(err):
    ctx = context.Context(connection.Client(peername=("1.1.1.1", 1), sockname=("2.2.2.2", 2)),
                          options.Options())
    ctx.layers = [layer.Layer(ctx), layer.Layer(ctx)]
    l = tls.ClientTLSLayer(ctx)
    l.conn.sni = "x.test"
    for _ in l.on_handshake_error(err):
        pass
    return l.conn.error


def client_hello():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2   # alerts are plaintext in 1.2
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(i, o, server_hostname="x.test")
    try:
        s.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return o.read()


def openssl_error(certdir, number):
    ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.use_certificate_file(f"{certdir}/c.pem")
    ctx.use_privatekey_file(f"{certdir}/k.pem")
    c = SSL.Connection(ctx)
    c.set_accept_state()
    c.bio_write(client_hello())
    try:
        c.do_handshake()
    except SSL.WantReadError:
        pass
    c.bio_read(65535)
    c.bio_write(bytes([21, 3, 3, 0, 2, 2, number]))   # a fatal alert
    try:
        c.do_handshake()
    except SSL.Error as e:
        return repr(e)
    return None


def main():
    refusal_kind = refusal_kind_of_0_6_0()
    bad = 0
    with tempfile.TemporaryDirectory() as certdir:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                        f"{certdir}/k.pem", "-out", f"{certdir}/c.pem", "-days", "2",
                        "-subj", "/CN=x.test"], check=True, capture_output=True)
        rows = alerts_table()
        assert len(rows) == len(NUMBERS), (len(rows), len(NUMBERS))
        for name, text in rows:
            got = openssl_error(certdir, NUMBERS[name])
            kind = refusal_kind(mitmproxy_error(
                "OpenSSL " + got if "tlsv1 alert unknown ca" not in got else "tlsv1 alert unknown ca"))
            ok = f"'{text}'" in got and kind == "refused"
            bad += not ok
            print("ok  " if ok else "FAIL", name, text, "->", kind)
    for raw, want in [("connection closed", "hangup"), ("connection closed early", None),
                      ("Cannot parse ClientHello: 00", None)]:
        kind = refusal_kind(mitmproxy_error(raw))
        ok = kind == want
        bad += not ok
        print("ok  " if ok else "FAIL", raw, "->", kind)
    sys.exit(1 if bad else 0)


main()
