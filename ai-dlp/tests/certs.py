"""Makes CAs for the tests: exec'd by ai-dlp/tests/ca.rs and tests/e2e/tests/installer.rs,
with the folder to write to as sys.argv[1].

make(file, ...) writes a CA for a.test and b.test with the shape of 0.6.0's, but for what
its arguments change.
"""
import base64
import datetime as dt
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

out = Path(sys.argv[1])
SUBJECT = "ai-dlp local inspection CA (listed AI domains only)"
def cn(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
def new_rsa(size=3072, e=65537):
    return rsa.generate_private_key(public_exponent=e, key_size=size)
key = new_rsa()
now = dt.datetime.now(dt.timezone.utc)
A, B = x509.DNSName("a.test"), x509.DNSName("b.test")
NC = x509.ObjectIdentifier("2.5.29.30")
OTHER = x509.ObjectIdentifier("1.2.3.4")
def nc(permitted, excluded=None):
    return x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=excluded)
def ku(sign, crl=True, digital=False):
    return x509.KeyUsage(digital, False, False, False, False, sign, crl, False, False)
def raw(oid, hexed):
    return (x509.UnrecognizedExtension(oid, bytes.fromhex(hexed)), True)
def ski_of(k):
    return (x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
def tlv(tag, value):
    size = len(value).to_bytes(4, "big").lstrip(b"\0") or b"\0"
    return bytes([tag]) + (size if len(value) < 128 else bytes([128 | len(size)]) + size) + value
def split(der):
    """The value of the element `der`, and the elements in it."""
    def take(b):
        n, h = b[1], 2
        if n >= 128:
            h += n & 127
            n = int.from_bytes(b[2:h], "big")
        return b[h:h + n], b[h + n:], b[:h + n]
    rest, parts = take(der)[0], []
    while rest:
        _, rest, whole = take(rest)
        parts.append(whole)
    return parts
def join(tag, parts):
    return tlv(tag, b"".join(parts))
def rebuilt(der, key, change):
    """`der` with its parts changed by change(tbs, after), and signed again."""
    tbs, alg, _ = split(der)
    tbs, after = split(tbs), []
    change(tbs, after)
    tbs = join(0x30, tbs)
    sig = tlv(3, b"\0" + key.sign(tbs, padding.PKCS1v15(), hashes.SHA256()))
    return join(0x30, [tbs, alg, sig] + after)
NULL = b"\5\0"
def part(n, new):
    """A change of the nth part of the certificate's body."""
    def change(tbs, after):
        tbs[n] = new(tbs[n])
    return change
def no_seconds(dates):
    first, last = split(dates)
    return join(0x30, [tlv(0x17, first[2:12] + b"Z"), last])
def in_extension(exts):
    exts = split(split(exts)[0])
    exts[0] = join(0x30, split(exts[0]) + [NULL])
    return tlv(0xa3, join(0x30, exts))
# Properly signed, and in the shape of a CA of ai-dlp but for its encoding. OpenSSL can read
# none of them; real p11-kit takes the first three into the bundle, which OpenSSL then
# cannot read at all.
UNREADABLE = {
    "empty-serial": part(1, lambda _: b"\2\0"),
    "padded-serial": part(1, lambda _: b"\2\2\0\1"),
    "no-seconds": part(4, no_seconds),
    "in-validity": part(4, lambda dates: join(0x30, split(dates) + [NULL])),
    "in-version": part(0, lambda version: join(0xa0, split(version) + [NULL])),
    "in-extension": part(7, in_extension),
    "after-signature": lambda tbs, after: after.append(NULL),
}
def make_unreadable():
    for name, change in UNREADABLE.items():
        make("odd-der-" + name, rebuild=change, days=(-1, 3000))
def make(file, bc=(x509.BasicConstraints(True, 0), True), usage=(ku(True), True),
         names=(nc([A, B]), True), ski=0, extra=None, edit=None, twice=False, key=key,
         signer=None, subject=SUBJECT, issuer=SUBJECT, days=(-1, 3650), hash=hashes.SHA256(),
         state=False, rebuild=None):
    b = (x509.CertificateBuilder().subject_name(cn(subject)).issuer_name(cn(issuer))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=days[0]))
         .not_valid_after(now + dt.timedelta(days=days[1])))
    for ext in (bc, usage, names, ski_of(key) if ski == 0 else ski, extra):
        if ext:
            b = b.add_extension(ext[0], critical=ext[1])
    der = b.sign(signer or key, hash).public_bytes(serialization.Encoding.DER)
    if edit:
        assert der.count(edit[0]) == 1
        der = der.replace(*edit)
    if rebuild:
        der = rebuilt(der, key, rebuild)
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    if state:
        (out / "mitmproxy-ca-cert.pem").write_bytes(pem)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()) + pem
    (out / file).write_bytes(pem * (2 if twice else 1))
