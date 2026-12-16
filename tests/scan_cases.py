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
