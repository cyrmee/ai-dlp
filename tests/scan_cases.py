"""Inputs and helpers for comparing the Python scanner with the Rust engine (aidlp_scan).

A Case is everything one redact() call takes; an Outcome is everything it gives back. The
case sources are the unit-test suite (every redact() call it makes), the detection corpus
and a seeded fuzzer. Comparisons use PARITY_KEY as the marker key (use_parity_key()).
No secret-shaped value is written in this file: fuzz values come from the seeded generator.

Importing this module imports tests/test_ai_dlp.py, so ai_dlp is set up exactly as the
suite sets it up (private state folder, stand-in gitleaks, marker ids off).
"""
from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import hashlib
import hmac
import inspect
import io
import os
import pickle
import random
import string
import sys
import tomllib
import unittest
import warnings
from pathlib import Path
from urllib.parse import quote_plus

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (HERE, ROOT / "core"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import test_ai_dlp as suite  # noqa: E402  (sets the hermetic environment, then imports ai_dlp)

dlp = suite.dlp
PARITY_KEY = bytes(range(32))
CACHE = ROOT / "scan" / "target" / "suite_cases.pickle"

# Case id -> why Rust differs from Python. Each entry must be a case where Rust redacts at
# least what Python redacts. The target is an empty dict.
KNOWN_DIVERGENCES: dict[str, str] = {}


@dataclasses.dataclass(frozen=True)
class Case:
    id: str
    body: bytes
    content_type: str = ""
    known: tuple[str, ...] = ()
    learned: tuple[tuple[str, str], ...] = ()
    allow: frozenset[str] = frozenset()
    pii: tuple[frozenset, tuple] | None = None
    media_text: dict[bytes, str] = dataclasses.field(default_factory=dict)   # sha256 digest -> OCR text


@dataclasses.dataclass(frozen=True)
class Outcome:
    cleaned: bytes
    counts: dict[str, int]
    notes: list[str]
    found: list[tuple[str, str]]
    loose: list[tuple[str, str, str]]

    def normalised(self):
        """What must be equal: found and loose are compared as sorted lists."""
        return (self.cleaned, dict(self.counts), list(self.notes), sorted(self.found), sorted(self.loose))

    def diff(self, other: "Outcome") -> list[str]:
        """The fields in which the two differ (empty when they agree)."""
        return [name for name, a, b in zip(("cleaned", "counts", "notes", "found", "loose"),
                                           self.normalised(), other.normalised()) if a != b]


@contextlib.contextmanager
def use_parity_key(ids: bool = False):
    """ai_dlp's marker key and marker-id setting for the duration, restored after."""
    saved = dlp._marker_key, dlp.MARKER_IDS
    dlp._marker_key, dlp.MARKER_IDS = PARITY_KEY, ids
    try:
        yield
    finally:
        dlp._marker_key, dlp.MARKER_IDS = saved


def parity_fingerprint(value: str) -> str:
    return hmac.new(PARITY_KEY, dlp._utf8(value), hashlib.sha256).hexdigest()


def python_outcome(case: Case, gitleaks=None) -> Outcome:
    """The Python scanner's result for a case (call inside use_parity_key())."""
    if case.media_text:
        raise NotImplementedError("media_text is supplied to the Rust engine; Python reads images itself (OCR)")
    notes: list = []
    found: list = []
    loose: list = []
    cleaned, counts = asyncio.run(dlp.redact(
        case.body, list(case.known), gitleaks or dlp.Gitleaks(), case.content_type, None, notes,
        learned=case.learned, allow=case.allow, found=found, loose=loose, pii=case.pii))
    return Outcome(cleaned, dict(counts), list(notes), list(found), list(loose))


def python_result(case: Case, gitleaks=None) -> "Outcome | Exception":
    """python_outcome, or the exception redact() raised, so a loop over many cases can
    report every failure instead of stopping at the first."""
    try:
        return python_outcome(case, gitleaks)
    except Exception as e:      # noqa: BLE001
        return e


def require_module():
    """The aidlp_scan module. When it is not available: skip, or fail when AI_DLP_REQUIRE_SCAN=1."""
    mod = dlp.scan_module()
    if mod is None:
        if os.environ.get("AI_DLP_REQUIRE_SCAN") == "1":
            raise AssertionError(f"aidlp_scan is required (AI_DLP_REQUIRE_SCAN=1) but not usable; see the log "
                                 f"(AI_DLP_LIB_DIR={dlp.SCAN_LIB_DIR})")
        raise unittest.SkipTest("aidlp_scan is not available")
    return mod


def wtf8(text: str) -> bytes:
    """A text as it crosses to the engine: its surrogatepass UTF-8 bytes (exact round trip)."""
    return text.encode("utf-8", "surrogatepass")


def from_wtf8(data: bytes) -> str:
    """A text the engine returns (surrogatepass UTF-8)."""
    return data.decode("utf-8", "surrogatepass")


def python_texts(case: Case) -> list[str]:
    """The texts the Python scanner scans for a case (texts_of), as Python holds them.
    Empty when texts_of raises ScanError."""
    try:
        return dlp.texts_of(case.body, case.content_type)
    except dlp.ScanError:
        return []


# --- the unit-test suite --------------------------------------------------------------

_suite_cases: list[Case] | None = None


def _suite_digest() -> str:
    h = hashlib.sha256()
    for path in (ROOT / "tests" / "test_ai_dlp.py", ROOT / "core" / "ai_dlp.py"):
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def _flatten(tests):
    for t in tests:
        if isinstance(t, unittest.TestSuite):
            yield from _flatten(t)
        else:
            yield t


def _record_suite() -> tuple[list[Case], int]:
    cases: list[Case] = []
    current = {"id": "", "n": 0}
    original = dlp.redact
    params = inspect.signature(original)

    async def recording(*args, **kw):
        a = params.bind(*args, **kw)
        a.apply_defaults()
        v = a.arguments
        cases.append(Case(
            id=f"suite:{current['id']}:{current['n']}", body=bytes(v["body"]),
            content_type=v["content_type"] or "", known=tuple(v["known"]),
            learned=tuple((r, s) for r, s in v["learned"]), allow=frozenset(v["allow"]),
            pii=None if v["pii"] is None else (frozenset(v["pii"][0]), tuple(v["pii"][1]))))
        current["n"] += 1
        return await original(*args, **kw)

    bad = 0
    dlp.redact = recording
    try:
        for test in _flatten(unittest.defaultTestLoader.loadTestsFromModule(suite)):
            current["id"], current["n"] = test.id().split(".", 1)[1], 0
            sink = io.StringIO()
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                result = unittest.TextTestRunner(stream=sink, verbosity=0).run(test)
            bad += len(result.failures) + len(result.errors)
    finally:
        dlp.redact = original
    return cases, bad


def suite_cases() -> list[Case]:
    """Every dlp.redact() call the tests in tests/test_ai_dlp.py make, recorded once per
    process (and cached in scan/target while the suite and ai_dlp.py stay unchanged).
    Calls that pass an OCR object are kept; their OCR text comes from media_cases."""
    global _suite_cases
    if _suite_cases is not None:
        return _suite_cases
    digest = _suite_digest()
    try:
        stored = pickle.loads(CACHE.read_bytes())    # our own cache file, written by this process earlier
        if stored[0] == digest:
            _suite_cases = stored[1]
            return _suite_cases
    except (OSError, pickle.PickleError, EOFError, IndexError, TypeError, AttributeError):
        pass
    cases, bad = _record_suite()
    if bad:
        warnings.warn(f"{bad} test(s) in tests/test_ai_dlp.py failed while recording; cases not cached")
    else:
        try:
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_bytes(pickle.dumps((digest, cases)))
        except OSError:
            pass
    _suite_cases = cases
    return cases


# --- the detection corpus -------------------------------------------------------------

def corpus_cases() -> list[Case]:
    """tests/corpus/cases.toml with its <fake:...> values filled, sent as a chat message."""
    saved = dict(os.environ)
    try:
        import corpus_score        # sets its own environment on import
    finally:
        os.environ.clear()
        os.environ.update(saved)
    import json
    out = []
    for c in tomllib.loads((ROOT / "tests" / "corpus" / "cases.toml").read_text(encoding="utf-8"))["case"]:
        text = corpus_score.Fakes(c["id"]).fill(c["text"])
        body = json.dumps({"model": "x", "messages": [{"role": "user", "content": text}]}).encode()
        out.append(Case(id=f"corpus:{c['id']}", body=body))
    return out


# --- the fuzzer -----------------------------------------------------------------------

ALNUM = string.ascii_letters + string.digits
WORDS = ("please", "deploy", "config", "server", "token", "build", "release", "notes", "user", "login",
         "staging", "database", "report", "invoice", "meeting", "account", "service", "error", "retry")
RULES = ("password-like", "aws-access-token", "generic-api-key", "github-pat", "token-like")
SENTINEL = ""        # becomes a lone \ud83d escape after JSON encoding


class Gen:
    """Fake values in real formats, all from one seeded generator."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.vals: list[str] = []          # secret-looking values made so far (known/learned draw from these)

    def s(self, n, abc=ALNUM):
        return "".join(self.r.choice(abc) for _ in range(n))

    def digits_ok(self, n, check):
        while True:
            d = str(self.r.randint(1, 9)) + self.s(n - 1, string.digits)
            if check(d):
                return d

    def keep(self, v):
        self.vals.append(v)
        return v

    def aws(self):
        return self.keep("AK" + "IA" + self.s(16, string.ascii_uppercase + "234567"))

    def github(self):
        return self.keep("gh" + "p_" + self.s(36))

    def password(self):
        return self.keep(self.s(self.r.randint(4, 8), string.ascii_lowercase) + self.s(3, string.digits)
                         + self.s(2, string.ascii_uppercase) + self.r.choice("!$#"))

    def fayda(self, good):
        n = self.r.choice((12, 16))
        return self.digits_ok(n, lambda d: dlp.verhoeff_ok(d) == good)

    def phone(self):
        return self.r.choice(("09", "07")) + self.s(8, string.digits) if self.r.random() < .5 else \
            f"+251 9{self.s(2, string.digits)} {self.s(3, string.digits)} {self.s(3, string.digits)}"

    def email(self):
        return f"{self.s(6, string.ascii_lowercase)}.{self.s(4, string.ascii_lowercase)}@mail-{self.s(4, string.ascii_lowercase)}.et"

    def card(self):
        d = self.digits_ok(16, dlp.luhn_ok)
        return " ".join(d[i:i + 4] for i in range(0, 16, 4)) if self.r.random() < .5 else d

    def basic(self):
        import base64
        return "Basic " + self.keep(base64.b64encode(f"{self.s(6, string.ascii_lowercase)}:{self.s(12)}".encode()).decode())

    def ethiopic(self):
        return "".join(chr(self.r.randint(0x1200, 0x135A)) for _ in range(self.r.randint(2, 12)))

    def emoji(self):
        return "".join(chr(self.r.randint(0x1F300, 0x1F64F)) for _ in range(self.r.randint(1, 4)))

    def marker_like(self):
        tag = "-".join(self.r.choice(WORDS) for _ in range(self.r.randint(1, 2)))
        id_ = ":" + self.s(4, "0123456789abcdef") if self.r.random() < .6 else ""
        return "[" + "REDACTED" + ":" + tag + id_ + "]"

    def filler(self):
        return " ".join(self.r.choice(WORDS) for _ in range(self.r.randint(3, 14)))

    def snippet(self):
        pw = lambda: self.keep(self.s(self.r.randint(5, 14)))      # noqa: E731
        makers = (
            lambda: f"AWS_ACCESS_KEY_ID={self.aws()}",
            lambda: f"export GITHUB_TOKEN={self.github()}",
            lambda: f"password={pw()}",
            lambda: f"db_password: {self.password()}",
            lambda: f"postgres://{self.s(5, string.ascii_lowercase)}:{pw()}@db.{self.s(5, string.ascii_lowercase)}.internal:5432/app",
            lambda: f"my FIN is {self.fayda(True)}",
            lambda: f"order {self.fayda(False)} shipped",
            lambda: f"call {self.phone()}",
            lambda: f"mail {self.email()}",
            lambda: f"card {self.card()}",
            lambda: f"Authorization: {self.basic()}",
            lambda: f"{self.ethiopic()} {self.emoji()} {self.filler()}",
            lambda: f"{self.filler()} {self.emoji()}",
            lambda: SENTINEL + self.filler(),
            lambda: self.marker_like(),
            lambda: f"id {self.s(self.r.randint(10, 14), string.digits)}",
            lambda: self.filler(),
            lambda: self.filler(),
        )
        return self.r.choice(makers)()

    def text(self, long=False):
        lines = [self.snippet() for _ in range(self.r.randint(1, 6))]
        if long:      # a stretch over GITLEAKS_STRETCH with no blank line, secrets inside
            size, target = sum(map(len, lines)), self.r.randint(20_500, 32_000)
            while size < target:
                lines.insert(self.r.randint(0, len(lines)), self.filler() * self.r.randint(1, 3))
                size += len(lines[-1])
            sep = "\n"
        else:
            sep = self.r.choice(("\n", "\n\n", " "))
        return sep.join(lines)

    # --- bodies ---

    def json_body(self):
        import json
        def content():
            t = self.text(self.r.random() < .06)
            return t if self.r.random() < .5 else [{"type": "text", "text": t}]
        doc = {"model": "claude-x", "messages": [
            {"role": self.r.choice(("user", "assistant")), "content": content()} for _ in range(self.r.randint(1, 3))]}
        if self.r.random() < .5:
            doc["max_tokens"] = self.r.choice((1024, 4096, int(self.fayda(self.r.random() < .5))))
        if self.r.random() < .5:       # bare numbers, some in a tools schema maximum
            doc["tools"] = [{"name": self.r.choice(WORDS), "input_schema": {"type": "object", "properties": {
                "limit": {"type": "integer", "maximum": int(self.fayda(self.r.random() < .5))}}}}]
            doc["n"] = int(self.digits_ok(self.r.choice((9, 10, 12, 16)), lambda d: True))
        text = json.dumps(doc, ensure_ascii=self.r.random() < .4)
        return text.replace(SENTINEL, "\\ud83d").replace("\\ue000", "\\ud83d").encode(), "application/json"

    def form_body(self):
        keys = ("prompt", "note", "password", "token", "q", "user")
        pairs = [f"{self.r.choice(keys)}={quote_plus(self.text().replace(SENTINEL, ''))}" for _ in range(self.r.randint(1, 4))]
        return "&".join(pairs).encode(), "application/x-www-form-urlencoded"

    def multipart_body(self):
        boundary = self.s(self.r.randint(8, 20))
        parts = []
        for i in range(self.r.randint(1, 3)):
            disp = f'form-data; name="{self.r.choice(WORDS)}"'
            if self.r.random() < .4:
                disp += f'; filename="{self.s(5, string.ascii_lowercase)}.txt"'
            parts.append(f"--{boundary}\r\nContent-Disposition: {disp}\r\n\r\n{self.text().replace(SENTINEL, '')}\r\n")
        parts.append(f"--{boundary}--\r\n")
        return "".join(parts).encode(), f"multipart/form-data; boundary={boundary}"

    def binary_body(self):
        chunks = [bytes(self.r.randrange(256) for _ in range(self.r.randint(0, 200)))
                  for _ in range(3)]
        text = self.text().replace(SENTINEL, "").encode()
        return chunks[0] + text + chunks[1] + chunks[2], "application/octet-stream"

    def case(self, id_):
        body, ctype = self.r.choice((self.json_body, self.json_body, self.json_body, self.form_body,
                                     self.multipart_body, self.binary_body))()
        pool = self.vals + [self.s(self.r.randint(3, 7)) for _ in range(2)]
        known = tuple(self.r.sample(pool, min(len(pool), self.r.randint(0, 2))))
        learned = tuple((self.r.choice(RULES), v) for v in self.r.sample(self.vals, min(len(self.vals), self.r.randint(0, 2))))
        allow = frozenset(parity_fingerprint(v) for v in self.r.sample(self.vals, min(len(self.vals), 1))) \
            if self.r.random() < .1 else frozenset()
        pii = None
        if self.r.random() < .2:
            enabled = frozenset(self.r.sample(sorted(dlp.PII_RULES), self.r.randint(0, len(dlp.PII_RULES))))
            pii = (enabled, tuple(self.r.sample(["example.org", "mail-test.et"], self.r.randint(0, 2))))
        return Case(id=id_, body=body, content_type=ctype, known=known, learned=learned, allow=allow, pii=pii)


def fuzz_cases(seed: int, n: int | None = None) -> list[Case]:
    """n seeded random cases (n defaults to AI_DLP_FUZZ_N, or 500): JSON chats, forms,
    multipart and raw binary, mixing every kind of value the scanner looks for."""
    n = n if n is not None else int(os.environ.get("AI_DLP_FUZZ_N", "500"))
    return [Gen(f"{seed}:{i}").case(f"fuzz:{seed}:{i}") for i in range(n)]


# --- personal data ----------------------------------------------------------------------

def pii_cases(seed: int = 8, n: int = 700) -> list[tuple[str, list[str]]]:
    """(id, texts) for n seeded texts that hold personal data of every rule: labelled and
    unlabelled, valid and with a wrong check digit, in the contexts the rules skip (ssh
    logins, urls with a password, dates and times). Every value is generated here."""
    rng = random.Random(f"pii:{seed}")
    digits = string.digits

    def d(k):
        return "".join(rng.choice(digits) for _ in range(k))

    def seps(v, groups):
        sep = rng.choice((" ", "-", ""))
        out, i = [], 0
        for g in groups:
            out.append(v[i:i + g])
            i += g
        return sep.join(out) + v[i:]

    def luhn_fix(body):
        for c in digits:
            if dlp.luhn_ok(body + c):
                return body + c

    def card():
        prefix = rng.choice(("4", "51", "55", "2221", "2500", "34", "37", "6011", "65", "644", "622130", "3530", "36",
                             "300", "3095", "62", "9"))
        n = rng.choice((13, 15, 16, 16, 16, 19, 14, 17))
        body = prefix + d(max(0, n - 1 - len(prefix)))
        v = luhn_fix(body)
        if rng.random() < .15:
            v = v[:-1] + str((int(v[-1]) + 1) % 10)
        return rng.choice((v, seps(v, (4, 4, 4, 4)), seps(v, (4, 6, 5)), seps(v, (4, 4, 4)) + rng.choice(("", " 123"))))

    def iban():
        country = "".join(rng.choice(string.ascii_uppercase) for _ in range(2))
        bban = "".join(rng.choice(string.ascii_uppercase + digits) for _ in range(rng.randint(11, 30)))
        num = "".join(str(int(c, 36)) for c in bban + country) + "00"
        v = country + "%02d" % (98 - int(num) % 97) + bban
        if rng.random() < .15:
            v = v[:5] + rng.choice(string.ascii_uppercase) + v[6:]
        return " ".join(v[i:i + 4] for i in range(0, len(v), 4)) if rng.random() < .6 else v

    def word():
        return rng.choice(string.ascii_uppercase) + "".join(rng.choice(string.ascii_lowercase + "'-")
                                                           for _ in range(rng.randint(1, 8)))

    def ethiopic():
        return "".join(chr(rng.randint(0x1200, 0x135A)) for _ in range(rng.randint(2, 6)))

    def host():
        return "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 8))) + rng.choice(
            (".com", ".et", ".org", ".co.uk", ".example", ".corp.example", ".net", ".test", ".io"))

    def user():
        return rng.choice(("git", "root", "ubuntu", "noreply", "no-reply", "do-not-reply", "bounce", "postmaster",
                           "www-data", "alice", "bob.k", "j_doe+tag", "x", "a.b-c", "Admin")) \
            if rng.random() < .5 else "".join(rng.choice(string.ascii_lowercase + digits + "._") for _ in range(rng.randint(3, 10))) + rng.choice("ab9")

    def gap():
        return rng.choice((": ", "=", " is ", " number ", ' = "', "# ", " no. ", " was ", "\t", "  ", ":\n", " nr ", ""))

    def tin_label():
        return rng.choice(("TIN", "tin", "Tax ID", "tax_payer_id", "TIN number", "tin-no", "TaxPayer Number", "tax identification no",
                           "TAX_REGISTRATION_NUMBER", "tinno", "tin_num", "taxid", "Tax Registration"))

    def bank_label():
        return rng.choice(("bank account", "Bank_Acct no", "account number", "acc no", "a/c no", "account #", "acct#", "bank-acc-num",
                           "Account", "account_id", "a/c #", "Bank Account Number"))

    def phone():
        v = d(8)
        kind = rng.randrange(6)
        if kind == 0:
            return rng.choice(("09", "07")) + v
        if kind == 1:
            return rng.choice(("+251", "251", "00251", "(+251)", "(251)")) + rng.choice(("", " ", "-")) + rng.choice("79") + v
        if kind == 2:
            return rng.choice(("09", "07")) + seps(v, (2, 3, 3))
        if kind == 3:
            return "+251 " + rng.choice("79") + seps(v, (2, 3, 3))
        if kind == 4:
            return rng.choice(("08", "06", "05", "09")) + v + rng.choice(("", "1", ".5"))
        return "+251" + rng.choice("1385") + v

    def date_hour():
        dd = rng.choice(("07", "09"))
        sep = rng.choice((" ", "-"))
        return dd + sep + rng.choice(("0", "1")) + d(1) + sep + rng.choice(("19", "20")) + d(2) + sep + rng.choice(("0", "1", "2")) + d(1)

    def email():
        return user() + "@" + host()

    def snippet():
        k = rng.randrange(24)
        if k == 0:
            return phone()
        if k == 1:
            return f"call {phone()} or {phone()}"
        if k == 2:
            return f"{phone()}{rng.choice((':45', ':5', ':61', ' 09:30', '.', ',', 'x', '-', '_', '.5'))}"
        if k == 3:
            return f"{date_hour()}{rng.choice(('', ':30', 'x'))}"
        if k == 4:
            v = d(10)
            return f"{tin_label()}{gap()}{rng.choice((v, seps(v, (3, 3, 4)), '09' + d(8)))}"
        if k == 5:
            v = d(rng.randint(7, 19))
            if rng.random() < .1:
                v = d(1) * len(v)
            return f"{bank_label()}{gap()}{rng.choice((v, seps(v, (4, 4, 4))))}{rng.choice(('', '.5', '-x', ' '))}"
        if k == 6:
            v = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(1, 2))) + d(rng.randint(5, 10))
            return f"{rng.choice(('passport', 'Passport No', 'PASSPORT_NUMBER', 'passport id', 'passport #'))}{rng.choice(('', '.'))}{gap()}{v}"
        if k == 7:
            return email()
        if k == 8:
            return f"mail {email()} and {email()}{rng.choice(('', '.', ',', '-x', '.com', ':'))}"
        if k == 9:
            return f"{rng.choice(('ssh ', 'ssh -p 22 ', 'sftp ', 'mosh ', 'ssh -i key.pem -o X ', 'cmd; ssh ', 'ssh-copy-id ', 'ssh -v '))}{email()}"
        if k == 10:
            return f"{rng.choice(('ssh://', 'git+ssh://', 'postgres://', 'http://', 'SMTP://', 'x-ssh://', 'ftp://'))}{email()}/db"
        if k == 11:
            quote = rng.choice(('', 'f.txt ', '"', "'"))
            return f"{rng.choice(('scp ', 'rsync -av ', 'git clone ', 'rclone copy ', 'echo '))}{quote}" \
                f"{email()}{rng.choice((':/srv', ':~', ':./x', ':dir/sub', ':x', ':', ''))}"
        if k == 12:
            pw = "".join(rng.choice(string.ascii_letters + digits) for _ in range(rng.randint(3, 9)))
            return f"{rng.choice(('postgres', 'https', 'ftp', 'mongodb+srv', 'amqp'))}://{user()}:{pw}@{host()}/x"
        if k == 13:
            pw = rng.choice(("a" + d(4) + "@z", "$HOME", "changeme", "x" * 5 + "@" + host(), "${PASS}", "pw" + d(3)))
            return f"https://{user()}:{pw}@{host()}:8080/p?q=1"
        if k == 14:
            return card()
        if k == 15:
            return f"card: {card()}{rng.choice(('', '.5', '-1', ' x'))}"
        if k == 16:
            return f"{rng.choice(('IBAN ', 'iban: ', '', 'to '))}{iban()}{rng.choice(('', ' ', '.', 'x', ' 12'))}"
        if k == 17:
            lab = rng.choice(("full_name", "firstName", "Father's name", "mother name", "account holder name", "customer-name", "NAME",
                              "surname", "grand father's name", "holder name", "patient_name"))
            val = " ".join(rng.choice((word(), ethiopic(), word())) for _ in range(rng.randint(1, 6)))
            q, eq, tail = rng.choice(('', '"')), rng.choice((':', ' = ', '=', ': "', ':\t')), rng.choice(('', ' ', '"', ' ወ', 'x'))
            return f"{lab}{q}{eq}{val}{tail}"
        if k == 18:
            return f"firstName: {rng.choice(('String', 'None', 'John Doe', 'Name Value', 'Jane Doe', 'Optional', 'Integer x', 'Any'))}"
        if k == 19:
            v = d(10)
            return f"TIN is {v} phone {phone()} account number {d(10)} {phone()}"
        if k == 20:
            return f"TIN: {'09' + d(8)} passport: EP{d(7)} {email()}"
        if k == 21:
            return " ".join(rng.choice((phone(), card(), iban(), d(rng.randint(8, 16)))) for _ in range(rng.randint(2, 4)))
        if k == 22:
            return "\ud800" + rng.choice((phone(), email(), f"TIN: {d(10)}", f"tin: {d(10)}\udc80"))
        return " ".join(rng.choice(WORDS) for _ in range(rng.randint(2, 7)))

    out = []
    for i in range(n):
        texts = []
        for _ in range(rng.randint(1, 3)):
            parts = [snippet() for _ in range(rng.randint(1, 5))]
            sep = rng.choice(("\n", " ", "\n\n", "; ", " | "))
            text = sep.join(parts)
            if rng.random() < .1:
                text = "x" * rng.randint(280, 330) + rng.choice((" ", "")) + text
            texts.append(text)
        out.append((f"pii:{seed}:{i}", texts))
    return out


# --- multipart bodies -------------------------------------------------------------------

def _png_with_text(text: str) -> bytes:
    """A tiny PNG whose tEXt chunk holds readable text (what _readable_runs finds)."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"Comment\x00" + text.encode())
            + chunk(b"IDAT", idat) + chunk(b"IEND", b""))


def multipart_cases() -> list[Case]:
    """Multipart bodies of every shape the extractor handles (values are made up here)."""
    import base64
    import quopri
    r = random.Random(5150)

    def words(n):
        return " ".join(r.choice(WORDS) for _ in range(n))

    def body(boundary, parts, close=True, eol="\r\n"):
        out = b""
        for headers, payload in parts:
            out += f"--{boundary}{eol}".encode()
            out += (eol.join(headers) + eol if headers else "").encode() + eol.encode() + payload + eol.encode()
        if close:
            out += f"--{boundary}--{eol}".encode()
        return out

    b = "bnd" + "".join(r.choice(string.ascii_letters) for _ in range(12))
    mp = f"multipart/form-data; boundary={b}"
    text = words(8).encode()
    plain = [(["Content-Disposition: form-data; name=\"a\""], text)]
    cases = {
        "text-part": (body(b, plain), mp),
        "two-text-parts": (body(b, plain + [(["Content-Type: text/plain; charset=utf-8"], words(6).encode())]), mp),
        "base64-part": (body(b, [(["Content-Type: text/plain", "Content-Transfer-Encoding: base64"],
                                  base64.encodebytes((words(9) + "\n" + words(5)).encode()).replace(b"\n", b"\r\n").rstrip())]), mp),
        "base64-part-unpadded": (body(b, [(["Content-Transfer-Encoding: BASE64 "], base64.b64encode(words(5).encode()).rstrip(b"="))]), mp),
        "quoted-printable-part": (body(b, [(["Content-Type: text/plain", "Content-Transfer-Encoding: quoted-printable"],
                                            quopri.encodestring(("café " + words(30)).encode()).replace(b"\n", b"\r\n").rstrip())]), mp),
        "nested-multipart": (body(b, [(["Content-Type: multipart/mixed; boundary=inner"],
                                       body("inner", [([], words(4).encode()), (["Content-Type: text/html"], b"<p>" + words(3).encode() + b"</p>")]).rstrip(b"\r\n"))]
                                  + plain), "multipart/mixed; boundary=" + b),
        "png-with-text-chunk": (body(b, [(["Content-Type: image/png", "Content-Disposition: form-data; name=\"f\"; filename=\"x.png\""],
                                          _png_with_text(words(6)))]), mp),
        "audio-part": (body(b, [(["Content-Type: audio/webm"], bytes(range(256)) * 2)] + plain), mp),
        "non-utf8-part": (body(b, [(["Content-Type: application/x-thing"], b"\xc3(" * 20 + b" readable words here")]), mp),
        "non-utf8-part-no-type": (body(b, [([], b"\xff\xfe\xfd binary but readable text follows")]), mp),
        "no-boundary-param": (body(b, plain), "multipart/form-data"),
        "no-boundary-in-body": (words(10).encode(), mp),
        "no-close-boundary": (body(b, plain, close=False), mp),
        "preamble-and-epilogue": (b"preamble text\r\n" + body(b, plain) + b"epilogue text\r\n", mp),
        "bare-lf": (body(b, plain, eol="\n"), mp),
        "bare-cr": (body(b, plain, eol="\r"), mp),
        "trailing-boundary-no-eol": (body(b, plain, close=False) + f"--{b}".encode(), mp),
        "empty-parts": (f"--{b}\r\n\r\n--{b}--\r\n".encode(), mp),
        "no-headers-no-blank": (f"--{b}\r\nplain line one\r\nplain line two\r\n--{b}--\r\n".encode(), mp),
        "folded-header": (body(b, [(["Content-Type: text/plain;", " charset=utf-8", "Content-Transfer-Encoding: base64"], base64.b64encode(words(4).encode()))]), mp),
        "quoted-boundary": (body("a=b:" + b, plain), 'multipart/form-data; boundary="a=b:' + b + '"'),
        "upper-case-type": (body(b, plain), f"MULTIPART/Mixed; BOUNDARY={b}"),
        "json-looking-part": (body(b, [(["Content-Type: application/json"], b'{"k": "' + words(3).encode() + b'"}')]), mp),
        "image-in-base64": (body(b, [(["Content-Type: image/png", "Content-Transfer-Encoding: base64"],
                                      base64.b64encode(_png_with_text(words(4))))]), mp),
        "delivery-status": (body(b, [(["Content-Type: message/delivery-status"], b"Reporting-MTA: dns; x.example\r\n\r\nFinal-Recipient: rfc822; a@example.org")]), mp),
        "message-part": (body(b, [(["Content-Type: message/rfc822"], b"Subject: " + words(2).encode() + b"\r\n\r\n" + words(5).encode())]), mp),
        "digest": (body(b, [([], b"Subject: " + words(2).encode() + b"\r\n\r\n" + words(5).encode())]), f"multipart/digest; boundary={b}"),
        "multipart-json-body": (b'{"a": "' + words(3).encode() + b'"}', mp),
    }
    return [Case(id=f"multipart:{name}", body=body_, content_type=ctype) for name, (body_, ctype) in cases.items()]


def multipart_fuzz_cases(seed: int, n: int) -> list[Case]:
    """n multipart bodies with damaged boundaries, headers and line ends."""
    r = random.Random(seed)
    out = []
    ctypes = ["multipart/mixed; boundary={b}", "multipart/form-data;boundary={b}", 'multipart/related; boundary="{b}"',
              "multipart/mixed; boundary={b};", "multipart/mixed; boundary = {b}", "Multipart/Mixed; Boundary={b}",
              "multipart/mixed; charset=x; boundary={b}", "multipart/digest; boundary={b}", "multipart/mixed (c); boundary={b}",
              "multipart/mixed; boundary*={b}", "multipart/mixed; boundary*0={b}", 'multipart/mixed; boundary="{b}', "multipart/mixed",
              "multipart/mixed; boundary={b} x", "multipart; boundary={b}", "text/plain; boundary={b}", "multipart/mixed; boundary=\"\"",
              "multipart/mixed; boundary='{b}'", "multipart/mixed; boundary={b}é"]
    part_ctypes = ["text/plain", "text/html; charset=utf-8", "application/octet-stream", "image/png", "audio/mp3", "multipart/mixed; boundary=in",
                   "message/rfc822", "message/delivery-status", "multipart/alternative; boundary=in", "TEXT/PLAIN", "x", "text/plain/x", None]
    ctes = ["base64", "Base64", "quoted-printable", "7bit", "8bit", "binary", "x-uuencode", "uue", None, None, " base64 ", '"base64"', "base64; x"]
    eols = ["\r\n", "\n", "\r", "\r\n"]
    for i in range(n):
        b = "".join(r.choice(string.ascii_letters + "0123456789-_.=") for _ in range(r.randint(1, 10)))
        eol = r.choice(eols)
        ctype = r.choice(ctypes).replace("{b}", b)

        def part(depth=0):
            headers = []
            pc = r.choice(part_ctypes)
            if pc:
                headers.append("Content-Type: " + pc)
            cte = r.choice(ctes)
            if cte:
                headers.append("Content-Transfer-Encoding: " + cte)
            if r.random() < .2:
                headers.append(r.choice(["Content-Disposition: form-data; name=x", "X-Foo: bar", " folded", "From x", ":bad", "From: a"]))
            r.shuffle(headers)
            kind = r.random()
            if kind < .3:
                payload = " ".join(r.choice(WORDS) for _ in range(r.randint(0, 6))).encode()
            elif kind < .45:
                import base64
                payload = base64.encodebytes(" ".join(r.choice(WORDS) for _ in range(r.randint(1, 9))).encode()).replace(b"\n", eol.encode())
            elif kind < .55:
                payload = bytes(r.randrange(256) for _ in range(r.randint(0, 40)))
            elif kind < .65:
                payload = b"caf=C3=A9 =\r\nsoft =3D x=\n=zz"
            elif kind < .72 and depth < 2:
                payload = (f"--in{eol}\r\nnested words here{eol}--in--{eol}").encode()
            elif kind < .8:
                payload = b"begin 644 f\r\n#86%B\r\n`\r\nend\r\n"
            else:
                payload = b"line one" + eol.encode() + b"--" + b.encode() + b"x" + eol.encode() + b"line two"
            head = (eol.join(headers) + eol).encode() if headers else b""
            return head + (eol.encode() if r.random() < .9 else b"") + payload

        out_body = b""
        if r.random() < .2:
            out_body += b"preamble" + eol.encode()
        for _ in range(r.randint(0, 4)):
            out_body += (("--" + b) + r.choice(["", " ", "\t", ""]) + eol).encode() + part() + eol.encode()
            if r.random() < .15:
                out_body += (("--" + b) + eol).encode()
        if r.random() < .8:
            out_body += ("--" + b + "--" + r.choice(["", " ", "-"]) + r.choice([eol, ""])).encode()
        if r.random() < .15:
            out_body = out_body[:r.randint(0, len(out_body))]
        out.append(Case(id=f"mpfuzz:{seed}:{i}", body=out_body, content_type=ctype))
    return out


def multipart_header_fuzz_cases(seed: int, n: int) -> list[Case]:
    """n multipart bodies whose Content-Type and part headers are random runs of the characters
    that make Python's header parser do odd things (quotes, comments, RFC 2231 stars, folding)."""
    r = random.Random(seed)
    atoms = ["multipart/mixed", "multipart/", "multipart", "text/plain", ";", ";", " ", "\t", "boundary", "boundary", "=", "=", '"', "'", "\\",
             "(", ")", "(c)", "*", "*0", "*1", "*=", "%41", "%", "bb", "bb", "b b", "/", ",", ":", "<", ">", "@", "[", "]", "?", "utf-8", "''",
             "x", "charset", "\u00e9", "-", "_", "\x0b", "\r\n ", "\r\n\t"]
    out = []
    for i in range(n):
        ct = "".join(r.choice(atoms) for _ in range(r.randint(1, 10)))
        if r.random() < .6:
            ct = "multipart/mixed; boundary=" + r.choice(["bb", '"bb"', "b b", '"b b"', "bb;", '"bb"x']) \
                + "".join(r.choice(atoms) for _ in range(r.randint(0, 3)))
        part_ct = "".join(r.choice(atoms) for _ in range(r.randint(1, 6)))
        cte = r.choice(["base64", '"base64"', "(c)base64", " base64 x", "", "x", "'base64'", "".join(r.choice(atoms) for _ in range(3))])
        sep = r.choice(["bb", "b b", "bbx"])
        parts = b""
        for _ in range(r.randint(0, 3)):
            h = "Content-Type: " + r.choice([part_ct, "text/plain", "image/png", "audio/x"]) + "\r\n"
            if cte or r.random() < .5:
                h += "Content-Transfer-Encoding: " + cte + "\r\n"
            parts += f"--{sep}\r\n".encode() + h.encode("latin-1", "replace") + b"\r\nU2VjcmV0IHdvcmRz\r\n"
        body = b"pre\r\n" + parts + f"--{sep}--\r\n".encode()
        if r.random() < .2:
            body = body.replace(b"\r\n", b"\n")
        out.append(Case(id=f"mphdr:{seed}:{i}", body=body, content_type=ct))
    return out
