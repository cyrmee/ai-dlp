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


@dataclasses.dataclass(frozen=True, eq=False)
class Outcome:
    cleaned: bytes
    counts: dict[str, int]
    notes: list[str]
    found: list[tuple[str, str]]
    loose: list[tuple[str, str, str]]
    labels: tuple[str, ...] = ()     # MARKER_LABELS after the call (sorted)

    def normalised(self):
        """What must be equal: found and loose are compared as sorted lists."""
        return (self.cleaned, dict(self.counts), list(self.notes), sorted(self.found), sorted(self.loose),
                tuple(sorted(self.labels)))

    def diff(self, other: "Outcome") -> list[str]:
        """The fields in which the two differ (empty when they agree)."""
        return [name for name, a, b in zip(("cleaned", "counts", "notes", "found", "loose", "labels"),
                                           self.normalised(), other.normalised()) if a != b]

    def __eq__(self, other):
        return isinstance(other, Outcome) and self.normalised() == other.normalised()

    __hash__ = None


@contextlib.contextmanager
def use_parity_key(ids: bool = False):
    """ai_dlp's marker key and marker-id setting for the duration, restored after."""
    saved = dlp._marker_key, dlp.MARKER_IDS
    dlp._marker_key, dlp.MARKER_IDS = PARITY_KEY, ids
    try:
        yield
    finally:
        dlp._marker_key, dlp.MARKER_IDS = saved


@contextlib.contextmanager
def _marker_setting(key: bytes | None, ids: bool | None):
    """The marker key and marker-id setting for the duration (None: as they are now)."""
    saved = dlp._marker_key, dlp.MARKER_IDS
    if key is not None:
        dlp._marker_key = key
    if ids is not None:
        dlp.MARKER_IDS = ids
    try:
        yield
    finally:
        dlp._marker_key, dlp.MARKER_IDS = saved


def parity_fingerprint(value: str) -> str:
    return hmac.new(PARITY_KEY, dlp._utf8(value), hashlib.sha256).hexdigest()


class FakeOCR:
    """OCR for both engines in the parity tests: the text of each image or PDF, by the
    sha256 digest of its bytes (a Case's media_text). Every image counts as cached, so no
    per-request limit applies."""
    available = True

    def __init__(self, texts: dict[bytes, str]):
        self.texts = dict(texts)

    def cached(self, raw: bytes) -> bool:
        return True

    async def text_of(self, raw: bytes) -> str | None:
        return self.texts.get(hashlib.sha256(raw).digest())


_GITLEAKS: dict[tuple, "dlp.Gitleaks"] = {}


def _gitleaks(cmd=None) -> "dlp.Gitleaks":
    """One Gitleaks per command, so its cache is warm across cases (as the proxy's is)."""
    cmd = tuple(cmd or dlp.GITLEAKS_CMD)
    g = _GITLEAKS.get(cmd)
    if g is None:
        g = _GITLEAKS[cmd] = dlp.Gitleaks(list(cmd))
    return g


def python_outcome(case: Case, gitleaks=None, key: bytes | None = None, ids: bool | None = None) -> Outcome:
    """The Python scanner's result for a case, its images and PDFs read by FakeOCR(case.media_text).
    gitleaks: a Gitleaks, or the command of one (default dlp.GITLEAKS_CMD; one shared Gitleaks
    per command). key, ids: the marker key and marker-id setting (default: as set now)."""
    g = gitleaks if isinstance(gitleaks, dlp.Gitleaks) else _gitleaks(gitleaks)
    g._limit = None     # its semaphore belongs to one event loop, and each asyncio.run() makes a new one
    notes: list = []
    found: list = []
    loose: list = []
    with _marker_setting(key, ids):
        cleaned, counts = asyncio.run(dlp.redact(
            case.body, list(case.known), g, case.content_type, FakeOCR(case.media_text), notes,
            learned=case.learned, allow=case.allow, found=found, loose=loose, pii=case.pii))
    return Outcome(cleaned, dict(counts), list(notes), list(found), list(loose), tuple(sorted(dlp.MARKER_LABELS)))


def python_result(case: Case, gitleaks=None, key: bytes | None = None, ids: bool | None = None) -> "Outcome | Exception":
    """python_outcome, or the exception redact() raised, so a loop over many cases can
    report every failure instead of stopping at the first."""
    try:
        return python_outcome(case, gitleaks, key, ids)
    except Exception as e:      # noqa: BLE001
        return e


def rust_outcome(case: Case, engine, gitleaks=None, labels=None) -> Outcome:
    """The engine's result for a case, the way the proxy gets it: Engine.media_of lists the
    images and PDFs, FakeOCR(case.media_text) reads them (Python's ocr_media), Engine.redact
    does the rest. gitleaks: the command whose config path and stamp are passed (default
    dlp.GITLEAKS_CMD; the engine runs its own command). labels: the marker labels to start
    from (default: dlp.MARKER_LABELS as it is now, which this does not change). Raises
    RuntimeError on an engine error (the proxy then scans with Python)."""
    ctype = wtf8(case.content_type)
    try:
        media = engine.media_of(case.body, ctype)
    except ValueError as e:
        raise RuntimeError(f"media_of: {e}") from e
    ocr_notes: list[str] = []
    media_text = asyncio.run(dlp.ocr_media(FakeOCR(case.media_text), list(media), ocr_notes))
    config, stamp = _gitleaks(gitleaks).current_config()
    enabled, email_allow = case.pii if case.pii is not None else (dlp.PII_DEFAULT, ())
    reply = engine.redact(
        case.body, ctype, [wtf8(k) for k in case.known], [(r, wtf8(v)) for r, v in case.learned],
        set(case.allow), sorted(enabled), list(email_allow), {k: wtf8(t) for k, t in media_text.items()},
        config, stamp, sorted(dlp.MARKER_LABELS if labels is None else labels),
        ocr_notes=[wtf8(n) for n in ocr_notes])
    return Outcome(reply["cleaned"], dict(reply["counts"]), list(reply["notes"]),
                   [(r, from_wtf8(v)) for r, v in reply["found"]],
                   [(r, from_wtf8(v), from_wtf8(h)) for r, v, h in reply["loose"]],
                   tuple(sorted(reply["labels"])))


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
    """Of the files the suite's cases depend on: the tests, ai_dlp.py and its rules files."""
    h = hashlib.sha256()
    rules = sorted((ROOT / "core" / "rules").glob("*.json"))
    for path in (ROOT / "tests" / "test_ai_dlp.py", ROOT / "core" / "ai_dlp.py", *rules):
        h.update(path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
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


# --- loose patterns -------------------------------------------------------------------

def loose_cases(seed: int = 9, n: int = 900) -> list[Case]:
    """n seeded bodies of every kind (JSON, form, plain, multipart, binary) holding what the
    loose patterns look at: settings named like a credential, command-line passwords, bearer
    and cookie headers, XML and YAML settings, "the password is" prose, passphrases and
    random-looking strings, each with the neighbours that make the checks say no (templates,
    versions, paths, code, words, ids, uuids, base64 sentences, SSH keys). Values are generated."""
    import base64
    import json
    rng = random.Random(f"loose:{seed}")
    M = "[" + "REDACTED" + ":"

    def s(k, abc=ALNUM):
        return "".join(rng.choice(abc) for _ in range(k))

    def word():
        return s(rng.randint(3, 9), string.ascii_lowercase)

    def pw():
        return rng.choice((lambda: s(rng.randint(6, 20)),
                           lambda: s(rng.randint(3, 8), string.ascii_lowercase) + s(3, string.digits) + rng.choice("!$#@%^&*"),
                           lambda: s(rng.randint(6, 12), string.ascii_letters + string.digits + "_.-/+~:@"),
                           lambda: word() + rng.choice("-_.") + word() + s(2, string.digits),
                           lambda: s(rng.randint(2, 6)) + "\u1230" + s(3),
                           lambda: "q" + s(5) + "\ud800" + s(2)))()

    def tok(k=None, mix=True):
        k = k or rng.randint(24, 100)
        if mix:
            while True:
                t = s(k, ALNUM + "_-~+")
                if sum(c.isupper() for c in t) >= 2 and sum(c.islower() for c in t) >= 2 and sum(c.isdigit() for c in t) >= 2:
                    return t
        return s(k, ALNUM + "_-~+")

    def plain_value():
        return rng.choice((lambda: pw(), lambda: "${" + s(6, string.ascii_uppercase) + "}", lambda: "$" + s(5, string.ascii_uppercase),
                           lambda: "{self." + word() + "}", lambda: "{{ .Values." + word() + " }}", lambda: "{" + word() + "}",
                           lambda: rng.choice(("sha256", "HS256", "aes-256-gcm", "bcrypt", "argon2id", "base64", "utf-8", "RS256", "pbkdf2-hmac-sha256")),
                           lambda: rng.choice(("1.2.3", "v2.0", "^9.0.2", ">=2.0.0", "1.2.3-rc.1", "2026-01-01", "2026-01-01T10:20:30Z", "2026-01-01_10:20")),
                           lambda: rng.choice(("lambda:", ":" + word(), "@" + word(), "#{" + word() + "}", "@dmin123", "module." + word() + "(")),
                           lambda: "/" + "/".join(word() for _ in range(rng.randint(1, 3))), lambda: "~/." + word() + "/" + tok(30),
                           lambda: word() + "-" + word(), lambda: word() + "." + word(), lambda: word() + "." + word() + "()",
                           lambda: M + rng.choice(("password-like", "token-like", "basic-auth")) + ":" + s(4, "0123456789abcdef") + "]",
                           lambda: rng.choice(("changeme", "null", "none", "undefined", "required", "placeholder", "example")),
                           lambda: pw() + rng.choice((",", ";", ")", "]", "}", ",;", "),")),
                           lambda: pw() + "\\n" + word() + "=" + s(3), lambda: pw() + "\\n", lambda: word() + "(" + s(3) + ")", lambda: word() + "[" + s(3) + "]",
                           lambda: s(5) + rng.choice(("\u00e9", "\u0394", "\U0001F600")) + s(3)))()

    keys = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "api-key", "api.key", "access_key", "private-key", "credentials",
            "credential", "auth_key", "client_secret", "signing_key", "encryption.key", "master_key", "db_password", "MY_SECRET_TOKEN",
            "x-api-key", "PASSPHRASE", "app.api.key", "jwt.signing.key", "Token", "tokens", "max_tokens", "password_url", "secret_file",
            "token_count", "password_hint", "pass", "bypass", "compass", "pa\u017f\u017fword", "api_\u212aey", "se\u212aret", "t\u212aen", "\u0130")

    def key():
        k = rng.choice(keys)
        return rng.choice((k, k.upper(), "x" + k, k + "_" + word(), word() + "_" + k, "." + k))

    def assign():
        k, v = key(), plain_value()
        sep = rng.choice(("=", ": ", ":", " = ", "='", '="', "': '", '": "', "=", "= ", ":\t", "   :   "))
        tail = rng.choice(("", "", "'", '"', ",", " ", "\n", " #c", "\\n"))
        q = rng.choice(("", "", '"', "'"))
        return f"{q}{k}{q}{sep}{v}{tail}"

    def cli():
        v = pw()
        return rng.choice((f"mysql -u root -p{v} db", f"mysql -p {v}", f"psql --password={v}", f"x --password {v}", f"PGPASSWORD={v} psql",
                           f"MYSQL_PWD='{v}' mysql", f"REDISCLI_AUTH={v} redis-cli", f"sshpass -p {v} ssh h", f"sshpass -p'{v}' ssh h",
                           f"curl -u {word()}:{v} https://x.et/", f"curl --user {word()}:{v}", f"curl -u '{word()}:{v}'", "date -u +%Y-%m-%dT%H:%M",
                           f"tool -p {v}", f"tool\u00a0-p\u00a0{v}", f"tool -p ", f"curl -u {s(70)}:{v}", f"curl -u {word()}:{s(3)}"))

    def bearer():
        v = rng.choice((tok(), pw(), s(rng.randint(8, 30)), word(), "${TOKEN}", s(5) + "\ud800" + s(5)))
        return rng.choice((f"Authorization: Bearer {v}", f'"authorization": "Token {v}"', f"authorization='apikey {v}'", f"AUTHORIZATION = api-key {v},",
                           f"Authorization:Bearer\t{v};", f"Authorization: Basic {v}"))

    def flag():
        v = rng.choice((pw(), tok(), s(6), s(4), word()))
        f = rng.choice(("--token", "--api-key", "--apikey", "--api-token", "--access-token", "--auth-token", "--client-secret", "--secret-key",
                        "--token-file", "--token-ttl", "--TOKEN"))
        return f"run {f}{rng.choice((' ', '=', '  ', ' ' + chr(34), '=' + chr(39)))}{v}{rng.choice(('', ',', ';', ')', ' x', chr(34)))}"

    def xml():
        k, v = key(), rng.choice((pw(), tok(), s(7), word(), "x" * 3))
        return rng.choice((f"<{k}>{v}</{k}>", f"<{rng.choice(('db', 'ns:db', 'a.b'))}.{k}>{v}</x>", f'<add key="{k}" value="{v}" />',
                           f"<add name='{k}'   value='{v}'/>", f'<setting key="{word()}" value="{v}"/>', f"<{k}>{v} x</{k}>"))

    def prose():
        v = rng.choice((pw(), tok(20), s(rng.randint(6, 12)), "".join(rng.choice(string.digits) for _ in range(rng.randint(4, 12))),
                        "HASH-signed", "128-bit", "base64-encoded", "my_Locked-" + s(4), s(7) + "-bytes", word()))
        k = rng.choice(("password", "passphrase", "passcode", "pwd", "secret", "token", "api key", "api_key", "API-KEY", "apikey", "PASSWORD"))
        return rng.choice((f"the {k} is {v}.", f"The {k} was '{v}', ok", f"{k} is {v} characters long", f"{k} is {v} {rng.choice(('bytes', 'seconds', 'days', 'long', 'x'))}",
                           f'your {k} is "{v}"!', f"{k} is `{v}`)", f"{k}\tis\t{v}:", f"{k} is {v}"))

    def phrase():
        words = " ".join(rng.choice((word(), word(), rng.choice(("the", "your", "enter", "correct", "horse", "battery", "staple", "token", "example")))) for _ in range(rng.randint(2, 25)))
        k = rng.choice(("password", "passphrase", "seed_phrase", "recovery-phrase", "mnemonic", "secret", "pwd", "my_passwd", "token", "name_password"))
        q = rng.choice(('"', "'"))
        return f"{k}{rng.choice(('=', ': ', ' = '))}{q}{words}{rng.choice((q, q, '"' if q == "'" else "'"))}"

    def yaml_block():
        ind = rng.choice(("", "  ", "\t", "    "))
        k = key()
        v = rng.choice((pw(), tok(20), s(7), word()))
        ind2 = rng.choice((ind + "  ", ind + " ", ind, ind + "\t"))
        return f"{ind}{rng.choice(('', '- ', chr(34), chr(39)))}{k}{rng.choice(('', chr(34), chr(39)))}: {rng.choice(('|', '>', '|-', '>+', '|2', ' |'))}{rng.choice(('', ' '))}{rng.choice(('\n', '\r\n'))}{ind2}{v}{rng.choice(('', ' ', '\r'))}\n{ind}next: 1"

    def next_line():
        v = rng.choice((pw(), s(8), s(6, string.digits), word() + s(2, string.digits), "x" + s(7) + ":", word()))
        lab = rng.choice(("Password", "password", "Passphrase", "passwd", "PASSWORD"))
        return f"{rng.choice(('', '> ', '* ', '- ', '# ', '  '))}{lab}{rng.choice(('', ' '))}:{rng.choice(('', ' '))}{rng.choice(('\n', '\r\n'))}{rng.choice(('', ' ', '\t'))}{v}{rng.choice(('', ' ', '\r'))}"

    def cookie():
        names = ("session", "sessionid", "sid", "JSESSIONID", "csrftoken", "XSRF-TOKEN", "auth", "jwt", "login", "remember_me", "secret", "theme", "lang", "a.b-c", "x" * 65)
        pairs = "; ".join(f"{rng.choice(names)}={rng.choice((tok(rng.randint(16, 60), False), s(rng.randint(10, 30)), pw(), word(), s(16)))}" for _ in range(rng.randint(1, 4)))
        return rng.choice((f"Cookie: {pairs}", f"Set-Cookie: {pairs}; Path=/; HttpOnly", f'"cookie": "{pairs}"', f"curl -b '{pairs}' x", f"curl --cookie {pairs} x",
                           f"cookie : {pairs}", f"Cookie:{pairs}"))

    def token():
        t = tok()
        b64 = base64.b64encode((" ".join(word() for _ in range(rng.randint(3, 8)))).encode()).decode().rstrip("=")
        ssh = rng.choice(("AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh", "AAAAGnNrLXNz", "AAAAInNrLWVj")) + s(rng.randint(14, 60))
        fp = "SHA256:" + s(43, ALNUM + "+/").replace("/", "A").replace("+", "B")
        return rng.choice((lambda: t, lambda: t + rng.choice(("", "=", "==")), lambda: f"{word()}={t}", lambda: f"{word()}: {t}", lambda: f"{s(70, string.ascii_lowercase)}={t}",
                           lambda: f"{t}.", lambda: f"{t}:", lambda: f"{t}.{s(3)}", lambda: f"x.{t}", lambda: f"'{t}'", lambda: f"({t})", lambda: f"/{t}", lambda: f"{t}/{s(3)}",
                           lambda: "toolu_" + t[:30], lambda: "msg_" + t[:30], lambda: "sk-" + t[:30], lambda: "org-" + t[:30], lambda: "-".join(s(8, "0123456789abcdef") for _ in range(3)),
                           lambda: s(8, "0123456789abcdef") + "-" + s(4, "0123456789abcdef") + "-" + t[:20], lambda: "0123456789abcdef" * 2,
                           lambda: b64, lambda: f"auth: {b64}", lambda: tok(rng.choice((23, 24, 100, 101))), lambda: tok(43, True), lambda: fp, lambda: ssh,
                           lambda: "ssh-ed25519 " + ssh + " me@host", lambda: s(30, string.ascii_lowercase), lambda: "getUserSettings" + s(2, string.digits) + "FA" + s(3, string.digits),
                           lambda: t[:10] + "\u1230" + t[10:], lambda: t[:10] + "\ud800" + t[10:], lambda: "@" + t, lambda: "$" + t, lambda: "=" + t, lambda: f"a={b64}=",
                           lambda: f"{t}\ud800", lambda: f"{t}\u00e9", lambda: "%" + t))()

    def prose_line():
        return " ".join(rng.choice(WORDS) for _ in range(rng.randint(2, 12)))

    makers = ([assign] * 9 + [cli] * 2 + [bearer] * 2 + [flag] * 2 + [xml] * 3 + [prose] * 3 + [phrase] * 2 + [yaml_block] * 2 + [next_line] * 2
              + [cookie] * 3 + [token] * 8 + [prose_line] * 3)

    def text():
        parts = [rng.choice(makers)() for _ in range(rng.randint(1, 8))]
        sep = rng.choice(("\n", "\n", " ", "\r\n", "; ", "\n\n"))
        t = sep.join(parts)
        if rng.random() < .05:
            t = "x" * rng.randint(60, 120) + t
        return t

    skip_keys = sorted(dlp.AUDIT_SKIP_KEYS)

    def json_obj(depth=0):
        r = rng.random()
        if depth > 3 or r < .35:
            return text() if rng.random() < .8 else rng.choice((1234567, 12.5, True, None, 99, ""))
        if r < .6:
            return [json_obj(depth + 1) for _ in range(rng.randint(0, 4))]
        return {rng.choice(skip_keys + ["text", "content", "input", "x", "tokens", "prompt"]): json_obj(depth + 1) for _ in range(rng.randint(1, 4))}

    def body(i):
        kind = rng.randrange(10)
        t = text()
        if kind < 4:
            doc = json_obj()
            if rng.random() < .15:       # a repeated key: the last one wins
                raw = json.dumps({"id": text(), "name": text()})[:-1] + ', "id": ' + json.dumps(text()) + "}"
                return raw.encode(), "application/json"
            raw = json.dumps(doc, ensure_ascii=rng.random() < .5)
            return raw.encode("utf-8", "surrogatepass"), "application/json"
        if kind == 4:
            pairs = [f"{rng.choice(('password', 'token', 'q', 'data[key]', 'note', 'a'))}={quote_plus(text().replace(chr(0xd800), ''))}" for _ in range(rng.randint(1, 4))]
            raw = "&".join(pairs).encode()
            if rng.random() < .3:
                raw += b"&x=%ff%fe" + rng.choice((b"", b"%e1%88", b"+y%zz"))
            return raw, rng.choice(("application/x-www-form-urlencoded", "Application/X-WWW-Form-Urlencoded; charset=utf-8"))
        if kind == 5:
            raw = t.replace("\ud800", "").encode()
            if rng.random() < .5:
                raw = raw.replace(b"=", b"%3D").replace(b" ", b"%20") if rng.random() < .5 else raw + b" %41%3d%zz"
            return raw, rng.choice(("text/plain", "", "application/octet-stream", "text/plain; charset=utf-8"))
        if kind == 6:
            b = s(12)
            parts = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{word()}"\r\n\r\n{text().replace(chr(0xd800), "")}\r\n' for _ in range(rng.randint(1, 3)))
            ct = f"multipart/form-data; boundary={b}"
            if rng.random() < .25:     # a header outside what Rust reads, or one that makes Python raise
                ct += rng.choice(("; a*=\"''\"", "; name*=\"utf-8'en'\"", "; (c)", "; x=\\y"))
            return (parts + f"--{b}--\r\n").encode(), ct
        if kind == 7:
            raw = bytes(rng.randrange(256) for _ in range(rng.randint(1, 80))) + t.replace("\ud800", "").encode() + bytes([rng.choice((0x80, 0xff, 0xc3))])
            return raw, rng.choice(("application/octet-stream", "", "text/plain", "audio/wav", "multipart/mixed; boundary=zz"))
        if kind == 8:
            b = s(10)
            ct = f"multipart/mixed; boundary={b}; a*=\"''\""
            raw = f"--{b}\r\n\r\n{t}\r\n--{b}--\r\n".replace("\ud800", "").encode()
            if rng.random() < .4:
                raw += b"\xff"
            return raw, ct
        return t.replace("\ud800", "").encode(), rng.choice(("text/plain", "application/xml", ""))

    out = []
    for i in range(n):
        b, ct = body(i)
        out.append(Case(id=f"loose:{seed}:{i}", body=b, content_type=ct))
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


# --- the value matcher ------------------------------------------------------------------

def matcher_edge_cases(seed: int = 10) -> list[tuple[str, list[str], list[str]]]:
    """(id, texts, values) for the value matcher (_matcher) and the presence checks: the
    edges of its boundaries, of markers and of values inside other values, and 5,000 values
    at once. Every value is generated here."""
    r = random.Random(seed)
    m = "[" + "REDACTED" + ":"      # how a marker starts, written in pieces
    s = lambda n, abc=ALNUM: "".join(r.choice(abc) for _ in range(n))       # noqa: E731
    dg = lambda n: str(r.randint(1, 9)) + s(n - 1, string.digits)           # noqa: E731
    long_v, short_v, word = s(12), s(5, string.ascii_lowercase), s(4, string.ascii_lowercase)
    fin, fan = dg(12), dg(16)
    fan_grouped = " ".join(fan[i:i + 4] for i in range(0, 16, 4))
    fin_in_fan = fan_grouped[:14]                     # the first three groups: a grouped FIN
    cases = [
        ("after a marker", [f"{m}known-secret]{long_v} {m}known-secret]{short_v} {m}password-like:3f9a]{fin}",
                            f"x{m}known-secret]{short_v}x {m}known-secret:3f9a]{long_v}"], [long_v, short_v, fin]),
        ("a value is a marker id", [f"key {m}known-secret:3f9a] then 3f9a and {m}not-a-label:3f9a]"], ["3f9a", "3f9a]", "f9a"]),
        ("a value is a marker", [f"{m}known-secret] and {m}{word}]"], [f"{m}known-secret]", f"{m}{word}]", "known"]),
        ("a value with a quote", [f'say "{short_v}" pa"{long_v} {word}"x', 'a"b c'], [f'pa"{long_v}', f'{word}"x', 'a"b', '"']),
        ("short next to Ethiopic", [f"ሰ{short_v} ሰ {short_v}ሰ", f"ሰ {short_v} x", f"{short_v}፡"],
         [short_v, "ሰ", "ሰ " + short_v]),
        ("short next to a surrogate pair", [f"\U0001F600{short_v} {short_v}\U0001F600", f"\U0001F600 {short_v}"], [short_v]),
        ("short next to a lone surrogate", [f"\ud83d{short_v} {short_v}\udc80 x\ud800y", f"{short_v}"], [short_v, "\ud800", f"x\ud800y"]),
        ("FIN inside a grouped FAN", [f"fan {fan_grouped} fin {fin}", f"only {fin_in_fan}x", f"{fan_grouped}-1"],
         [fan_grouped, fin_in_fan, fin, fan]),
        ("number after a dot, before .5", [f"v.{fin} {fin}.5 {fin}. ({fin}) -{fin} {fin}_ \\n{fin}", f"{fin}.x {fin}.5x a{fin}"], [fin]),
        ("prefixes back off", [f"{word}{word} {word}-{word}x {word}{word}{word}1 {word}"], [word, word + word, word * 3 + "1", word[:3]]),
        ("regex specials", ["a.b*c (x) [y] {z} ^$ |p| \\q a+b?", "tab\there\nnl"],
         ["a.b*c", "(x)", "[y]", "{z}", "^$", "|p|", "\\q", "a+b?", "\t", "tab\there\nnl"]),
        ("non-ASCII long", ["пароль-" + long_v + " é" + long_v], ["пароль-" + long_v, "é" + long_v, long_v]),
        ("numbers with dashes and spaces", [f"{fin[:4]}-{fin[4:8]}-{fin[8:]} and {fin[:4]} {fin[4:8]} {fin[8:]}"],
         [f"{fin[:4]}-{fin[4:8]}-{fin[8:]}", f"{fin[:4]} {fin[4:8]} {fin[8:]}", fin[:4]]),
        ("empty text and no values", ["", " "], []),
    ]
    many = set()
    while len(many) < 5000:
        k = r.random()
        many.add(dg(r.choice((10, 12, 16))) if k < .2 else s(r.randint(4, 7)) if k < .4 else s(r.randint(8, 40)))
    many = sorted(many)
    picks = r.sample(many, 300)
    text = " ".join(f"{s(3)} {v}" if i % 3 else f"{v}{s(2)}" for i, v in enumerate(picks))
    cases.append(("5000 values", [text, text.upper(), "\udc80 " + text[:5000]], many))
    return cases


# --- in-place replacement -----------------------------------------------------------------

def replace_edge_cases(seed: int = 11) -> list[tuple[str, list[bytes], list[tuple[str, str]]]]:
    """(id, bodies, hits) for replace_all: the matcher edge set in raw bodies (a JSON chat
    escaped and not, plain text, a form), and the edges of the replacement itself: schema
    limits, bare numbers, one value found by two rules, values written right after a marker,
    letters next to short values (raw, \\uXXXX escapes, escaped surrogate pairs), values
    holding '"', JSON string escapes, percent-encoded forms and values equal to a marker id.
    The hits are in the order _redact passes them (longest first). Every value is generated
    here."""
    import json
    from urllib.parse import quote
    r = random.Random(seed)
    m = "[" + "REDACTED" + ":"      # how a marker starts, written in pieces
    s = lambda n, abc=ALNUM: "".join(r.choice(abc) for _ in range(n))       # noqa: E731
    dg = lambda n: str(r.randint(1, 9)) + s(n - 1, string.digits)           # noqa: E731
    by_length = dlp._by_length

    def chat(*texts, ascii_=True):
        msgs = [{"role": "user", "content": t} for t in texts]
        return json.dumps({"model": "m", "messages": msgs}, ensure_ascii=ascii_).encode("utf-8", "surrogatepass")

    def raw(*texts):
        """A JSON chat (escaped and not), the texts as plain text, and as a form."""
        return [chat(*texts), chat(*texts, ascii_=False), dlp._utf8("\n".join(texts)),
                "&".join("q=" + quote_plus(dlp._utf8(t)) for t in texts).encode()]

    def ks(*values, rule="known-secret"):
        return [(rule, v) for v in values]

    cases = []
    for cid, texts, values in matcher_edge_cases():
        if cid == "5000 values":
            texts = [t[:20_000] for t in texts]
        cases.append((f"matcher:{cid}", raw(*texts), by_length(set(ks(*values)))))

    long_v, short_v, word = s(12), s(5, string.ascii_lowercase), s(4, string.ascii_lowercase)
    fin = dg(12)
    fin_g = f"{fin[:4]} {fin[4:8]} {fin[8:]}"
    schema = {"type": "object", "properties": {"id": {"type": "integer", "maximum": int(fin), "minimum": 0},
                                               "n": {"type": "integer", "default": int(fin)}}}
    tools = [{"name": "lookup", "description": f"id {fin}", "input_schema": schema}]
    cases.append(("schema maximum holds a FIN", [
        json.dumps({"model": "m", "tools": tools, "messages": [{"role": "user", "content": f"my id {fin}"}], "fin": int(fin)}).encode(),
        json.dumps({"tools": tools, "fin": int(fin)}, indent=2).encode(),
        (f'{{"tools" : [{{"input_schema": {{"maximum" :\n {fin}, "maxLength":{fin},'
         f' "x": [{fin}], "maximum_x": {fin}}}}}], "messages": [{fin}]}}').encode(),
        json.dumps({"a": {"tools": tools}, "fin": int(fin)}).encode(),          # not the top-level "tools"
        json.dumps({"tools": "none", "b": {"maximum": int(fin)}}).encode(),      # "tools" that is no list or object
        json.dumps({"x": "tools", "tools": tools}).encode(),                     # "tools" as a value first
        json.dumps([{"tools": tools}, int(fin)]).encode(),
        (f'{{"tools": [{{"maximum": {fin}}}]').encode(),                         # unterminated
    ], ks(fin, rule="fayda-fin-uin")))
    cases.append(("bare FIN", [
        f'{{"fin": {fin}}}'.encode(), f'{{"fin":{fin},"x":[{fin}, "{fin}", {fin}.5, -{fin}, {fin}e3]}}'.encode(),
        f"[{fin}]".encode(), f'  \n{{"a": "x", "fin" : {fin} }}'.encode(), f'{{"a": "x {fin}'.encode(),
        f'["x\\\\", {fin}, "\\"{fin}"]'.encode(), f'{{"a": "{fin_g}", "b": {fin}}}'.encode(), f"fin {fin} {fin_g}".encode(),
        f"q={quote_plus(fin_g)}&r={quote(fin_g, safe='')}&s={fin}".encode(),
    ], by_length(set(ks(fin, fin_g, rule="fayda-fin-uin")))))
    cases.append(("one value, two rules", raw(f"tok {long_v} and {short_v} and {fin}"),
                  by_length(set(ks(long_v, short_v, fin) + ks(long_v, short_v, rule="password-like")
                                + ks(fin, rule="fayda-fin-uin")))))
    cases.append(("right after a marker", raw(
        f"{m}known-secret]{long_v} {m}known-secret]{short_v} {m}known-secret]{fin}",
        f"{m}known-secret:3f9a]{short_v}x [x]{short_v} {m}nope]{short_v} {m}token-like]{fin}.",
        f"{long_v}{short_v} {short_v}{long_v} {fin}{long_v} {long_v}{fin} {long_v}{long_v}{short_v}",
        f"{long_v}{short_v}{long_v}{short_v}{fin}"), by_length(set(ks(long_v, short_v, fin)))))
    eth = "\u12a0"      # an Ethiopic letter (escaped as \u12a0 in an ASCII body)
    letters = [f"{eth}{short_v}", f"{short_v}{eth}", f"{eth} {short_v} {eth}", f"\u1230{short_v}\u1230",
               f"\u1361{short_v}\u1361", f"x{short_v}", f"\u00e9{short_v} {short_v}\u00b2"]
    hand = [f'["\\u12a0{short_v}", "{short_v}\\u12A0", "\\\\u12a0{short_v}", "\\\\\\u12a0{short_v}", '
            f'"\\u0041{short_v}", "{short_v}\\u0041", "\\u0020{short_v}", "\\u12a{short_v}", "{short_v}\\u12a"]',
            f'"\\u12a0{short_v}"', f'["\\u{short_v}"]']
    cases.append(("Ethiopic around short values", raw(*letters) + [x.encode() for x in hand],
                  by_length(set(ks(short_v, "a" + short_v[1:])))))
    pairs = [f"\U0001F600{short_v}", f"{short_v}\U0001F600", f"\U0001D400{short_v}", f"{short_v}\U0001D400",
             f"\ud83d{short_v}", f"{short_v}\ude00", f"\ude00{short_v}", f"{short_v}\ud835"]
    hand = [f'["\\ud835\\udc00{short_v}", "{short_v}\\ud835\\udc00", "\\udc00{short_v}", "{short_v}\\ud835x", '
            f'"\\ud835\\u0041{short_v}", "\\ud835{short_v}", "{short_v}\\udc00", "\\\\ud835\\udc00{short_v}"]']
    cases.append(("escaped surrogate pairs", raw(*pairs) + [x.encode() for x in hand], ks(short_v)))
    quoted = [f'pa"{long_v}', f'{word}"x', 'a"b']
    cases.append(("a value holding a quote", raw(f'say "{short_v}" pa"{long_v} {word}"x {fin}', 'a"b c', f"{short_v} {long_v}")
                  + [f'{{"a": "pa\\"{long_v}", "b": {fin}, "c": "{short_v}"}}'.encode()],
                  by_length(set(ks(*quoted, short_v, long_v) + ks(fin, rule="fayda-fin-uin")))))
    cases.append(("a value holding a quote, absent", raw(f"{short_v} {long_v} {fin}"),
                  by_length(set(ks(*quoted, short_v, long_v) + ks(fin, rule="fayda-fin-uin")))))
    nl, back = f"line\n{word}{word}", f"C:\\{word}\\{long_v}"
    cases.append(("JSON string escapes", raw(f"x\n{short_v}\n", f'"{short_v}"', f"\\{short_v}\\", f"\t{short_v}/",
                                             f"see {nl} and {back}", f"\\n{short_v} \\\\{short_v}"),
                  by_length(set(ks(short_v, nl, back, "\n" + short_v)))))
    pct = [f"{word} {long_v}\u00e9", f"{short_v[:3]} \u00e9", f"{long_v}/{word}?&=+%"]
    cases.append(("percent-encoded forms", raw(*pct, *(quote(dlp._utf8(v), safe="") for v in pct),
                                              *(quote_plus(dlp._utf8(v), safe="") for v in pct),
                                              f"https://x.et/?q={quote(fin_g, safe='')}&r={quote_plus(fin_g)}"),
                  by_length(set(ks(*pct) + ks(fin_g, rule="fayda-fin-uin")))))
    # A value equal to the id of another value's marker (under PARITY_KEY): a hex word, a
    # number, letters only. The marker written in the first pass must not be rewritten.
    found = {}
    while len(found) < 3:
        v = s(12)
        mid = parity_fingerprint(v)[:4]
        kind = "digits" if mid.isdigit() else "letters" if mid.isalpha() else "hex"
        found.setdefault(kind, (v, mid))
    for kind, (v, mid) in sorted(found.items()):
        cases.append((f"a value is a marker id ({kind})", raw(f"{v} {mid}", f"{mid}{v} {v}{mid}", f"{m}known-secret:{mid}] {mid}"),
                      by_length(set(ks(v, mid)))))
    cases.append(("odd bodies", [f'{{"a": "x {short_v}'.encode(), f'{{"a": "x\\'.encode(), f"[{fin}".encode(),
                                 f'x {fin} "{short_v}'.encode(), f'  \n{{"a": ["{short_v}", {fin}]}}'.encode(), b"",
                                 f'{{"a": "{short_v}\\'.encode(), b'\xff{"a": "' + short_v.encode() + b'\xff"}'],
                  by_length(set(ks(short_v) + ks(fin, rule="fayda-fin-uin")))))
    return cases


# --- images and PDFs ------------------------------------------------------------------------

def media_cases() -> list[Case]:
    """Bodies with images and PDFs, each with the OCR text FakeOCR gives (Case.media_text):
    OCR text holding a listed value, a gitleaks-shaped token, or nothing; a PNG whose own
    readable text holds the value; a bare base64 source with an extra member; a PDF upload
    in a multipart body; a raw PNG body. Every value is generated here."""
    import base64
    import json
    r = random.Random("media")
    s = lambda n, abc=ALNUM: "".join(r.choice(abc) for _ in range(n))       # noqa: E731
    listed = "Zq" + s(10)
    token = "gh" + "p_" + s(36)
    png = _png_with_text("hello world " + s(6, string.ascii_lowercase))
    png_listed = _png_with_text("note " + listed)
    png_other = _png_with_text("another picture " + s(6, string.ascii_lowercase))
    pdf = (b"%PDF-1.4\n%" + bytes(r.randrange(128, 256) for _ in range(6)) + b"\n1 0 obj << /Type /Catalog >> endobj\n"
           + s(24).encode() + b"\n%%EOF\n")

    def digest(raw):
        return hashlib.sha256(raw).digest()

    def b64(raw):
        return base64.b64encode(raw).decode()

    def source(raw, media):
        return {"type": "base64", "media_type": media, "data": b64(raw)}

    def image(raw):
        return {"type": "image", "source": source(raw, "image/png")}

    def document(raw):
        return {"type": "document", "source": source(raw, "application/pdf")}

    def chat(*blocks, text="please have a look"):
        return json.dumps({"model": "m", "messages": [{"role": "user", "content": [
            {"type": "text", "text": text}, *blocks]}]}).encode()

    j = "application/json"
    # A tool result holding a bare base64 source with one more member (written by hand: its
    # duplicate key). When it is removed, Python keeps the other members as they were parsed.
    bare = ('{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1",'
            '"content":[{"type":"base64","media_type":"image/png","data":"%s","meta":{"k":1,"k":[2,{"x":"y"}]}}]}]}]}'
            % b64(png_other)).encode()
    # The same with a repeated key next to "data": not read as media (its keys are not
    # unique), but rebuilt when another image forces a rebuild; the note keeps dict order.
    bare_dups = ('{"model":"m","messages":[{"role":"user","content":[%s,{"type":"tool_result","tool_use_id":"t2",'
                 '"content":[{"type":"base64","k":1,"media_type":"image/png","data":"%s","k":{"z":[1,{"y":2}]}}]}]}]}'
                 % (json.dumps(image(png)), b64(png_listed))).encode()
    boundary = s(16)
    multipart = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nassistants\r\n"
                 f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\n"
                 f"Content-Type: application/pdf\r\n\r\n").encode() + pdf + f"\r\n--{boundary}--\r\n".encode()
    return [
        Case("media:ocr-listed", chat(image(png)), j, known=(listed,), media_text={digest(png): f"the code is {listed} ok"}),
        Case("media:ocr-gitleaks", chat(document(pdf)), j, media_text={digest(pdf): f"token {token} here"}),
        Case("media:ocr-clean", chat(image(png), document(pdf)), j,
             media_text={digest(png): "a cat on a mat", digest(pdf): "quarterly report"}),
        Case("media:readable-runs", chat(image(png_listed)), j, known=(listed,)),
        Case("media:text-and-clean-image", chat(image(png), text=f"my key is {listed}"), j, known=(listed,),
             media_text={digest(png): "nothing to see"}),
        Case("media:bare-source", bare, j, media_text={digest(png_other): f"key {token}"}),
        Case("media:bare-source-dups", bare_dups, j, known=(listed,), media_text={digest(png): f"see {listed}"}),
        Case("media:multipart-pdf", multipart, f"multipart/form-data; boundary={boundary}", known=(listed,),
             media_text={digest(pdf): f"listed {listed} inside"}),
        Case("media:raw-png", png, "image/png", known=(listed,), media_text={digest(png): f"value {listed}"}),
        Case("media:two-same-rule", chat(image(png), image(png_other)), j, known=(listed,),
             media_text={digest(png): f"one {listed}", digest(png_other): f"two {listed}"}),
    ]


# --- rebuilding -------------------------------------------------------------------------------

def rebuild_cases() -> list[Case]:
    """Bodies that in-place replacement cannot clean, so redact() rebuilds them: a value
    percent-encoded in lower case (a form, and plain text), a base64 upload part, a JSON
    value written with \\u escapes (with duplicate keys, ID numbers, schema limits and a
    media block around it), and a base64 string that is no media payload (the last-resort
    scrub). Every value is generated here."""
    import base64
    import json
    from urllib.parse import quote
    r = random.Random("rebuild")
    s = lambda n, abc=ALNUM: "".join(r.choice(abc) for _ in range(n))       # noqa: E731
    v = s(5) + "/" + s(4) + ":" + s(3) + "!"           # a value whose percent-encoding has letters
    short = s(3, string.ascii_lowercase) + "/" + s(2)
    word = s(4, string.ascii_lowercase)
    marker = "[" + "REDACTED" + ":"      # how a marker starts, written in pieces
    fin = Gen("rebuild-fin").fayda(True)
    low = "%".join(p if i == 0 else p[:2].lower() + p[2:] for i, p in enumerate(quote(v, safe="").split("%")))
    esc = "".join(f"\\u{ord(c):04x}" if c.isalpha() else c for c in v)
    b64v = base64.b64encode(f"the key is {v} here".encode()).decode()
    png = _png_with_text("picture " + s(8, string.ascii_lowercase))
    boundary = s(14)
    form = "application/x-www-form-urlencoded"
    j = "application/json"

    def part(name, content, extra=""):
        return f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n{extra}\r\n{content}\r\n"
    multipart = (part("note", "plain words") + part("blob", base64.b64encode(f"inside {v} end".encode()).decode(),
                                                   "Content-Transfer-Encoding: base64\r\n")
                 + part("other", f"a {short} b") + f"--{boundary}--\r\n").encode()
    tools = [{"name": "t", "input_schema": {"type": "object", "properties": {"n": {"type": "integer", "maximum": int(fin)}}}}]
    doc = ('{"model":"m","tools":%s,"messages":[{"role":"user","content":[{"type":"text","text":"key %s and %s"},'
           '{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}]}],'
           '"id":%s,"k":"a","k":"%s","n":[%s,{"x":%s}]}' % (json.dumps(tools), esc, short, base64.b64encode(png).decode(),
                                                          fin, esc, fin, fin)).encode()
    return [
        Case("rebuild:form", f"a=1&q={low}&&b&c=%zz{quote(short, safe='')}&d=x+y".encode(), form, known=(v, short)),
        Case("rebuild:form-pct-name", f"{low}=1&r=%E1%88%B0+{low}".encode(), form, known=(v,)),
        Case("rebuild:form-bytes", f"q={low}&r=".encode() + b"\xff\xed\xa0\x80\xe1\x88+%ff%ED%A0%80&s=\xc3(",
             form, known=(v,)),
        Case("rebuild:plain", f"see {low} there".encode(), "text/plain", known=(v,)),
        Case("rebuild:multipart", multipart, f"multipart/form-data; boundary={boundary}", known=(v, short)),
        Case("rebuild:json", doc, j, known=(v, short, fin)),
        Case("rebuild:json-ids", doc, j, known=(v,), learned=(("fayda-fin-uin", fin),)),
        Case("rebuild:scrub", json.dumps({"messages": [{"role": "user", "content": "see attachment"}],
                                          "blob": b64v, "x": esc}).encode().replace(b"\\\\u", b"\\u"), j, known=(v,)),
        Case("rebuild:scrub-plain", json.dumps({"blob": b64v}).encode(), j, known=(v,)),
        # A short value inside text shaped like a marker whose label is no rule, and an image
        # holding it (so the body is rebuilt): the rebuild leaves markers alone, but the check
        # after it sees the value: the last resort.
        Case("rebuild:scrub-marker", json.dumps({"messages": [{"role": "user", "content": [
            {"type": "text", "text": f"see {marker}zz-{word}] and {word} too"}, {"type": "text", "text": "fine"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(png).decode()}}]}],
            "n": 1}).encode(), j, known=(word,), media_text={hashlib.sha256(png).digest(): f"x {word} y"}),
        # Base64 that decodes to a value, the run itself allowed (so not a finding): the
        # last resort reads the decoded text of each string.
        Case("rebuild:scrub-base64", json.dumps({"messages": [{"role": "user", "content": [
            {"type": "text", "text": "attached"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(png).decode()}}]}],
            "blob": b64v}).encode(), j, known=(v,), allow=frozenset({parity_fingerprint(b64v)}),
            media_text={hashlib.sha256(png).digest(): f"x {v} y"}),
        Case("rebuild:scrub-marker-plain", f"see {marker}zz-{word}] and {word}".encode(), "text/plain", known=(word,)),
    ]
