"""The Rust scan engine (aidlp_scan) against the Python scanner.

Run: AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py
(scan/build.py --features parity builds the module). Without the module these tests are
skipped, unless AI_DLP_REQUIRE_SCAN=1, which makes its absence a failure. The slowest
timing tests (about 70 s of Python reference time) run only with AI_DLP_PERF=1, as CI's
scan-engine job runs them; the other timing tests always run."""
import asyncio
import glob
import itertools
import json
import random
import re
import os
import string
import struct
import sys
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from urllib.parse import quote_plus
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "scan"))
from scan_cases import (dlp, require_module, use_parity_key, PARITY_KEY, suite, FakeOCR,  # noqa: E402
                        KNOWN_DIVERGENCES, corpus_cases, fuzz_cases, loose_cases, pii_cases, multipart_cases, multipart_fuzz_cases, multipart_header_fuzz_cases,
                        matcher_edge_cases, media_cases, python_outcome, python_result, python_texts, replace_edge_cases,
                        rebuild_cases, rust_outcome, suite_cases, wtf8, from_wtf8)

# Module-level ALL_CAPS names that are settings read from the environment or the machine at
# import time, not rules of the source (the names scan/build.rs leaves out of ALL_PATTERNS).
RUNTIME = frozenset({"GITLEAKS_CMD", "MARKER_IDS", "SCAN_WORKERS", "KEEP_REQUESTS", "REQUESTS_UID", "_IS_WORKER",
                     "_PY_VERSION"})
RULE_NAME = re.compile(r"_?[A-Z][A-Z0-9_]*")


def iter_patterns(module):
    """(name, compiled pattern) for every pattern the engine holds in ALL_PATTERNS, in the same
    order: the module-level patterns, and those inside module-level constants (nested to depth
    4), each under its Python expression. The module's names come from core/rules
    (ai_dlp.load_rules)."""
    out = []

    def walk(expr, v, depth):
        if isinstance(v, re.Pattern):
            out.append((expr, v))
        elif depth > 3:
            return
        elif type(v) is dict:
            for k, x in v.items():
                walk(f"{expr}[{k!r}]", x, depth + 1)
        elif isinstance(v, (tuple, list)):
            for i, x in enumerate(v):
                walk(f"{expr}[{i}]", x, depth + 1)

    for name, v in vars(module).items():
        if RULE_NAME.fullmatch(name) and name not in RUNTIME:
            walk(name, v, 0)
    return out

M = "[" + "REDACTED" + ":"      # how a marker starts, written in pieces (no marker in this file)
# The slowest timing tests: each costs 10-20 s of Python reference time.
slow_perf = unittest.skipUnless(os.environ.get("AI_DLP_PERF") == "1", "slow timing test (AI_DLP_PERF=1 runs it)")


class SourceDigestParity(unittest.TestCase):
    def test_module_digest_is_of_the_checkouts_ai_dlp(self):
        """The module embeds the rules and VERSION of the ai_dlp.py and core/rules it was
        built from; scan_module() refuses it unless this digest equals the running file's and
        rules': sha256 of ai_dlp.py, then each rules/*.json's name, a 0 byte and its bytes."""
        import hashlib
        h = hashlib.sha256(Path(dlp.__file__).read_bytes())
        for f in sorted(dlp.RULES_DIR.glob("*.json")):
            h.update(f.name.encode() + b"\0" + f.read_bytes())
        want = h.hexdigest()
        self.assertEqual(require_module().SOURCE_DIGEST, want)
        self.assertEqual(want, dlp._source_digest())


class MarkerParity(unittest.TestCase):
    def setUp(self):
        self.mod = require_module()
        self.key = PARITY_KEY
        keeper = use_parity_key()
        keeper.__enter__()
        self.addCleanup(keeper.__exit__, None, None, None)

    def test_version_matches(self):
        """VERSION is ai_dlp.VERSION (generated from core/ai_dlp.py, not Cargo.toml's), and
        PY_VERSION the major.minor of the Python it was built with."""
        self.assertEqual(self.mod.VERSION, dlp.VERSION)
        self.assertEqual(self.mod.PY_VERSION, "%d.%d" % sys.version_info[:2])

    def test_fingerprint_parity(self):
        for v in ["Zebra7731", "ሰላም", "\ud83d", "a\udcffb", "x" * 5000]:
            self.assertEqual(self.mod._parity.fingerprint(self.key, wtf8(v)), dlp.fingerprint(v))

    def test_placeholder_parity(self):
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            for rule, v in [("known-secret", "Zebra7731"), ("aws-access-token", "AKIA" + "Q" * 16), ("x", None)]:
                self.assertEqual(self.mod._parity.placeholder(self.key, ids, rule, None if v is None else wtf8(v)),
                                 dlp.placeholder(rule, v))

    def test_engine_constructor(self):
        self.mod.Engine(self.key, True, ["gitleaks"], 2, 1 << 30)
        self.mod.Engine(self.key, False, ["gitleaks"], 1, 1 << 20, 5.0)
        # A marker key under 32 bytes is a bad argument, as a bad timeout is: ValueError.
        for key in (b"", self.key[:31]):
            with self.assertRaisesRegex(ValueError, "marker key"):
                self.mod.Engine(key, True, ["gitleaks"], 1, 1 << 20)
        with self.assertRaises(ValueError):
            self.mod.Engine(self.key, True, ["gitleaks"], 1, 1 << 20, -1.0)


def byte_offsets(text: str) -> list[int]:
    """offs[i]: where character i of text starts in wtf8(text) (len(text) + 1 entries)."""
    def size(c):
        o = ord(c)
        return 1 if o < 0x80 else 2 if o < 0x800 else 3 if o < 0x10000 else 4
    offs = [0, *itertools.accumulate(map(size, text))]
    assert offs[-1] == len(wtf8(text)), "a surrogate pair held as two characters"
    return offs


def py_groups(m, offs=None):
    """Every group's span of a match (None for a group that did not take part), in bytes."""
    out = []
    for g in range(m.re.groups + 1):
        s, e = m.span(g)
        out.append(None if s < 0 else (s, e) if offs is None else (offs[s], offs[e]))
    return out


POOL = "aZk_09 -\n\t.:/@=\"'ሰ١é😀{}[]()<>,;#%+*\\$|?!&~^`Kſİı\x85\u2028\x00\r"


def _in_class(ch: str, items) -> bool:
    from re import _constants as C
    neg = False
    hit = False
    for op, av in items:
        if op is C.NEGATE:
            neg = True
        elif op is C.LITERAL:
            hit |= ord(ch) == av
        elif op is C.RANGE:
            hit |= av[0] <= ord(ch) <= av[1]
        elif op is C.CATEGORY:
            name = str(av)
            base = ("WORD" in name and (ch.isalnum() or ch == "_")) if "WORD" in name else \
                   ch.isdecimal() if "DIGIT" in name else ch.isspace()
            hit |= base != ("NOT" in name)
    return hit != neg


def sample_text(rx: re.Pattern, rng: random.Random) -> str:
    """A text built from the pattern's own parse tree, which it often matches."""
    from re import _constants as C, _parser
    limit = 0xFF if isinstance(rx.pattern, bytes) else 0x10FFFF
    pool = [c for c in POOL if ord(c) <= limit]
    groups: dict[int, str] = {}

    def gen(items, out):
        for op, av in items:
            if op is C.LITERAL:
                c = chr(av)
                out.append(rng.choice((c, c.upper()[:1] or c, c.lower()[:1] or c)) if rx.flags & re.I else c)
            elif op is C.NOT_LITERAL:
                out.append(rng.choice([c for c in pool if ord(c) != av]))
            elif op is C.ANY:
                out.append(rng.choice([c for c in pool if c != "\n"]))
            elif op is C.IN:
                if any(o is C.NEGATE for o, _ in av) or rng.random() < .3:
                    choices = [c for c in pool if _in_class(c, av)]
                else:
                    choices = []
                    for o, a in av:
                        if o is C.LITERAL:
                            choices.append(chr(a))
                        elif o is C.RANGE:
                            choices.append(chr(rng.randint(a[0], min(a[1], limit))))
                        elif o is C.CATEGORY:
                            choices.extend(c for c in pool if _in_class(c, [(o, a)]))
                if choices:
                    out.append(rng.choice(choices))
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT):
                lo, hi, sub = av
                for _ in range(rng.randint(lo, min(hi, lo + 5))):
                    gen(sub, out)
            elif op is C.SUBPATTERN:
                start = len(out)
                gen(av[3], out)
                if av[0]:
                    groups[av[0]] = "".join(out[start:])
            elif op is C.BRANCH:
                gen(rng.choice(av[1]), out)
            elif op is C.ATOMIC_GROUP:
                gen(av, out)
            elif op is C.GROUPREF:
                out.append(groups.get(av, ""))
            elif op is C.GROUPREF_EXISTS:
                gen(av[1] if av[0] in groups else (av[2] or []), out)
            elif op is C.AT and str(av) in ("AT_BEGINNING_LINE", "AT_END_LINE") and rng.random() < .3:
                out.append("\n")
    source = rx.pattern.decode("latin-1") if isinstance(rx.pattern, bytes) else rx.pattern
    out: list[str] = []
    gen(_parser.parse(source, rx.flags), out)
    return "".join(out)


_TEXTS = None


def parity_texts() -> list[str]:
    """The texts of the corpus cases and of fuzz_cases(61, 300), as the scanner sees them."""
    global _TEXTS
    if _TEXTS is None:
        _TEXTS = [t for c in corpus_cases() + fuzz_cases(61, 300) for t in python_texts(c)]
    return _TEXTS


def iban(rng, good=True) -> str:
    country = rng.choice(("DE", "GB", "FR", "ET", "NL", "CH"))
    bban = "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(rng.randint(11, 30)))
    n = int("".join(str(int(c, 36)) for c in bban + country + "00"))
    check = 98 - n % 97
    if not good:
        check = (check + rng.randint(1, 96)) % 100
    s = f"{country}{check:02d}{bban}"
    return " ".join(s[i:i + 4] for i in range(0, len(s), 4)) if rng.random() < .5 else s


class TextParity(unittest.TestCase):
    def setUp(self):
        self.p = require_module()._parity

    def test_char_tables_match_python(self):
        for name in ("isalnum", "isalpha", "isdecimal", "isdigit", "isprintable", "isspace", "islower", "isupper"):
            table = self.p.char_table(name)
            self.assertEqual(len(table), 0x110000)
            diff = [cp for cp in range(0x110000) if 0xD800 > cp or cp > 0xDFFF
                    if bool(table[cp]) != getattr(chr(cp), name)()]
            self.assertEqual(diff, [], name)

    def test_py_chars_match_python(self):
        rng = random.Random(11)
        texts = ["", "abc", "ሰላም 😀", "a\ud83db", "\udcff\ud800x", "\udced\udcb2\udc80", "\udc80"]
        for _ in range(3000):
            texts.append("".join(rng.choice(("a", "ሰ", "😀", "\ud83d", "\udcff", "\udc80", "\n", "é"))
                                 for _ in range(rng.randint(0, 12))))
        for t in texts:
            self.assertEqual(self.p.py_chars(wtf8(t)), [ord(c) for c in t], ascii(t))
            self.assertEqual(self.p.py_len(wtf8(t)), len(t), ascii(t))

    def raw_samples(self):
        """Raw bodies: every case body, fuzz bodies, and hand-made invalid sequences."""
        hand = [b"\xed\xa0\x80", b"\xed\xb2\x80", b"\xc0\x80", b"\xf5\x80\x80\x80", b"\xe2\x82", b"\x80", b"\xff",
                b"a\xe2\x82a", b"\xf0\x9f\x98", b"\xf4\x90\x80\x80", b"\xe0\x80\x80", b"\xf8\x88\x80\x80\x80",
                b"\xfc\x84\x80\x80\x80\x80", "ሰ".encode() + b"\xed\xb3\xbf" + "😀".encode()]
        rng = random.Random(12)
        rand = [bytes(rng.randrange(256) for _ in range(rng.randint(0, 40))) for _ in range(2000)]
        cases = corpus_cases() + fuzz_cases(61, 300) + fuzz_cases(71, 500) + suite_cases()
        return hand + rand + [c.body for c in cases]

    def test_decode_surrogateescape(self):
        for raw in self.raw_samples():
            text = raw.decode("utf-8", "surrogateescape")
            self.assertEqual(from_wtf8(self.p.decode_surrogateescape(raw)), text, raw[:60])
            self.assertEqual(self.p.py_len(self.p.decode_surrogateescape(raw)), len(text), raw[:60])

    def test_py_utf8(self):
        texts = ["", "abc", "\udcff", "a\udc80b", "\ud83d", "\udcff\ud83d", "\udc7f", "ሰ\udced\udcb2\udc80"]
        texts += [raw.decode("utf-8", "surrogateescape") for raw in self.raw_samples()[:2100]]
        texts += [t for c in fuzz_cases(61, 300) for t in python_texts(c)]
        for t in texts:
            self.assertEqual(self.p.py_utf8(wtf8(t)), dlp._utf8(t), ascii(t[:60]))

    def test_raw_body_view_like_python(self):
        # The reviewer's probe: a body that is UTF-8 apart from a surrogate's 3-byte form.
        # Python views it with surrogateescape: 3 characters, not 1.
        body = b'{"k": "ab\xed\xb2\x80cd"}'
        text = body.decode("utf-8", "surrogateescape")
        view = self.p.decode_surrogateescape(body)
        self.assertEqual(self.p.py_len(view), len(text))
        self.assertEqual(len(text), 16)
        offs = byte_offsets(text)
        for pattern in (r'[^\s"]{7}', "b.c", "b...c", "."):
            want = [py_groups(m, offs) for m in re.finditer(pattern, text)]
            self.assertEqual(self.p.regex_finditer(pattern, 0, view), want, pattern)

    def test_check_digits(self):
        rng = random.Random(7)
        for _ in range(20000):
            n = "".join(rng.choice("0123456789") for _ in range(rng.choice((12, 16))))
            self.assertEqual(self.p.verhoeff_ok(n), dlp.verhoeff_ok(n))
            self.assertEqual(self.p.luhn_ok(n), dlp.luhn_ok(n))
            self.assertEqual(self.p.card_ok(n), dlp.card_ok(n))
        for _ in range(20000):
            n = "".join(rng.choice("0123456789") for _ in range(rng.randint(12, 20)))
            n = rng.choice("3456") + n[1:]
            self.assertEqual(self.p.card_ok(n), dlp.card_ok(n), n)

    def test_iban(self):
        rng = random.Random(5)
        for i in range(5000):
            v = iban(rng, good=i % 3 != 0)
            self.assertEqual(self.p.iban_ok(v), dlp.iban_ok(v), v)
        for v in ("", "DE00", "de89 3704", "ET" + "1" * 40, "XX00 " + "A" * 12, "xx00abcd0123456789012"):
            self.assertEqual(self.p.iban_ok(v), dlp.iban_ok(v), v)

    def test_markers(self):
        labels = sorted(dlp.MARKER_LABELS)
        for t in [M + "known-secret]", M + "known-secret:3f9a]", M + "<pw>]",
                  M + "url-" + M + "password-like:23b3]zz]", M + "email-address:abcd]x" + M + "token-like]",
                  "no marker", M + "known-secret:3F9A]", "ሰ" + M + "basic-auth]\ud83d"]:
            self.assertEqual(self.p.is_own_marker(wtf8(t), labels), dlp.is_own_marker(t), t)
            self.assertEqual(self.p.without_markers(wtf8(t + " x"), labels),
                             wtf8(dlp._without_markers(t + " x", dlp.MARKER_LABELS)), t)
            self.assertEqual(self.p.without_markers(wtf8(t), []), wtf8(t))

    def test_quote_unquote(self):
        from urllib.parse import quote, quote_plus, unquote, unquote_plus
        rng = random.Random(9)
        texts = ["", "a b+c", "%41%2", "%e1%88%b0%", "%ED%A0%80x", "%zz%4", "ሰ%20ላ", "\udcff%41", "\ud83d+%2B",
                 "100%", "%%41", "%C3", "%c3%a9+%E2%82"]
        for _ in range(2000):
            texts.append("".join(rng.choice(("%", "+", " ", "a", "Z", "4", "1", "e", "ሰ", "\udcfe", "\ud800", "%C3",
                                              "%a9", "%ED%A0", "%80", "~", "/", "é"))
                                 for _ in range(rng.randint(0, 12))))
        for t in texts:
            self.assertEqual(self.p.unquote(wtf8(t)), wtf8(unquote(t)), t)
            self.assertEqual(self.p.unquote_plus(wtf8(t)), wtf8(unquote_plus(t)), t)
            b = dlp._utf8(t)     # ai_dlp quotes _utf8(value): the engine quotes py_utf8(text)
            self.assertEqual(self.p.quote(self.p.py_utf8(wtf8(t))), quote(b, safe="").encode(), t)
            self.assertEqual(self.p.quote_plus(self.p.py_utf8(wtf8(t))), quote_plus(b, safe="").encode(), t)

    def test_every_pattern_compiles(self):
        names = [n for n, _ in iter_patterns(dlp)]
        self.assertEqual(self.p.pattern_names(), names)
        bad = {}
        for n in names:
            err = self.p.pattern_error(n)
            if err is not None:
                bad[n] = err
        self.assertEqual(bad, {})

    def test_every_pattern_matches_like_python(self):
        texts = parity_texts()
        bodies = [c.body for c in corpus_cases() + fuzz_cases(61, 300)]
        offsets = {}
        failures = []
        for name, rx in iter_patterns(dlp):
            if isinstance(rx.pattern, bytes):
                for b in bodies:
                    want = [py_groups(m) for m in rx.finditer(b)]
                    got = self.p.pattern_finditer(name, b)
                    if got != want:
                        failures.append((name, b[:80], want[:3], got[:3]))
                continue
            for i, t in enumerate(texts):
                ms = list(rx.finditer(t))
                if ms and i not in offsets:
                    offsets[i] = byte_offsets(t)
                want = [py_groups(m, offsets.get(i)) for m in ms]
                got = self.p.pattern_finditer(name, wtf8(t))
                if got != want:
                    failures.append((name, t[:80], want[:3], got[:3]))
        self.assertEqual(failures[:10], [], f"{len(failures)} mismatches")

    def test_every_pattern_on_generated_samples(self):
        """Texts generated from each pattern's own parse tree, alone and in context, so that
        every pattern is compared on texts it matches."""
        rng = random.Random(23)
        pats = iter_patterns(dlp)
        samples = {name: [sample_text(rx, rng) for _ in range(40)] for name, rx in pats}
        mixed = "\n".join(rng.choice(v) for v in samples.values() for _ in range(3))
        failures, unmatched = [], []
        for name, rx in pats:
            texts = [mixed]
            for t in samples[name]:
                texts += [t, "x " + t + " y", rng.choice(POOL) + t, t + "\n"]
            matched = False
            for t in texts:
                if isinstance(rx.pattern, bytes):
                    b = t.encode("latin-1", "replace")
                    ms = list(rx.finditer(b))
                    want, offs, subject = [py_groups(m) for m in ms], None, b
                    full = rx.fullmatch(b)
                    first = rx.match(b)
                else:
                    subject, offs = wtf8(t), byte_offsets(t)
                    ms = list(rx.finditer(t))
                    want = [py_groups(m, offs) for m in ms]
                    full, first = rx.fullmatch(t), rx.match(t)
                matched |= bool(ms) and t is not mixed
                if self.p.pattern_finditer(name, subject) != want:
                    failures.append((name, "finditer", t[:80]))
                if self.p.pattern_fullmatch(name, subject) != (None if full is None else py_groups(full, offs)):
                    failures.append((name, "fullmatch", t[:80]))
                if self.p.pattern_match(name, subject, 0) != (None if first is None else py_groups(first, offs)):
                    failures.append((name, "match", t[:80]))
            if not matched:
                unmatched.append(name)
        self.assertEqual(failures[:10], [], f"{len(failures)} mismatches")
        self.assertEqual(unmatched, [], "patterns no generated text matched")

    def test_match_and_fullmatch_like_python(self):
        texts = parity_texts()[:150]
        failures = []
        for name, rx in iter_patterns(dlp):
            if isinstance(rx.pattern, bytes):
                continue
            for t in texts:
                offs = byte_offsets(t)
                b = wtf8(t)
                starts = {0, len(t), len(t) // 3} | {m.start() for m in itertools.islice(rx.finditer(t), 5)}
                for pos in sorted(starts):
                    m = rx.match(t, pos)
                    want = None if m is None else py_groups(m, offs)
                    got = self.p.pattern_match(name, b, offs[pos])
                    if got != want:
                        failures.append((name, "match", pos, t[:60], want, got))
                m = rx.fullmatch(t)
                want = None if m is None else py_groups(m, offs)
                if self.p.pattern_fullmatch(name, b) != want:
                    failures.append((name, "fullmatch", t[:60]))
        self.assertEqual(failures[:10], [], f"{len(failures)} mismatches")

    def check_regex(self, pattern, flags, subjects):
        """The engine's finditer gives Python's spans for pattern on every subject (str)."""
        rx = re.compile(pattern, flags)
        for t in subjects:
            if isinstance(pattern, bytes):
                b = t.encode("utf-8", "surrogateescape")
                want = [py_groups(m) for m in rx.finditer(b)]
            else:
                b = wtf8(t)
                offs = byte_offsets(t)
                want = [py_groups(m, offs) for m in rx.finditer(t)]
            self.assertEqual(self.p.regex_finditer(pattern, flags, b), want, (pattern, flags, t))

    def test_ignorecase_like_python(self):
        import _sre
        cased = [chr(c) for c in range(0x110000) if _sre.unicode_iscased(c)]
        partners = {chr(_sre.unicode_tolower(ord(c))) for c in cased} | {c.upper()[0] for c in cased}
        subject = "".join(sorted(set(cased) | partners)) + " _-1١"
        failures = []
        for c in cased:
            rx = re.compile(re.escape(c), re.I)
            want = [m.span() for m in rx.finditer(subject)]
            offs = byte_offsets(subject)
            want = [[(offs[s], offs[e])] for s, e in want]
            if self.p.regex_finditer(re.escape(c), re.I, wtf8(subject)) != want:
                failures.append(f"U+{ord(c):04X}")
        self.assertEqual(failures, [])
        everything = "".join(chr(c) for c in range(0x110000))
        for pattern in (r"[a-z]+", r"[^a-z]+", r"[\u0100-\u017f]+", "[\u0100-\u017f]+", r"[k]", r"[s-t]", r"[İıiI]+",
                        r"ſ+", r"(?i:K)k", r"[\w]+", r"[\W]+", r"[a\d]+", r"ሰ+", r"[é-ë]+", r"[\U00010400-\U0001044f]+",
                        r"[\U00010428]", r"[^\U00010400-\U0001044f]+", r"(?a)[a-z]+", r"(?a)k", r"[ǅ]", r"ß", r"[ΐ]", r"µ"):
            self.check_regex(pattern, re.I, [everything[:0x3000], everything[0x10000:0x10500], subject])

    def test_flags_like_python(self):
        rng = random.Random(4)
        abc = ["a", "B", "_", " ", "\n", "1", "١", "ሰ", "-", "\t", "\x85", "\u2028", "é", "😀", "\ud83d", "x", "\r"]
        subjects = ["", "\n", "a\nb\n", "ab\n\ncd", " a1 b_ c\n"] + [
            "".join(rng.choice(abc) for _ in range(rng.randint(0, 30))) for _ in range(300)]
        bsubjects = [s.replace("\ud83d", "\udcff") for s in subjects]
        cases = [("^.", re.M), ("^", re.M), ("$", re.M), ("$", 0), ("^a", 0), ("a$", 0), (".+", re.S), (".+", 0),
                 ("\\b", 0), ("\\B", 0), ("\\b\\w+\\b", 0), ("\\w+", re.A), ("\\s+", 0), ("\\s+", re.A),
                 ("\\d+", 0), ("\\D+", 0), ("\\S+", 0), ("\\W+", 0), ("(?m)^\\w", 0), ("(?s:.)\\Z", 0),
                 ("(?x) a | \\s+ # comment\n | [ ]", 0), ("a{,2}", 0), ("a{2,}?", 0), ("(a|b)*c", 0),
                 ("(?P<q>[ab])(?P=q)", 0), ("(?:(a)|b)+", 0), ("x*", 0), ("(?<=a)\\w", 0), ("(?<!\\w)\\d", 0),
                 ("[^\\W_]+", 0), ("(?>a+)b", 0), ("a++", 0), ("(a)?(?(1)b|c)", 0), ("\\Aa|\\Z", 0),
                 ("[\\s\\S]{2}", 0), (".", 0), ("[^a]", 0), ("\\w\\W\\w", 0), ("..?", 0), ("\\x41|\\u1230|\\101", 0),
                 ("[\\x00-\\x40]+", 0), ("[\\ud800-\\udfff]+", 0), ("[^\\ud800-\\udfff]+", 0)]
        for pattern, flags in cases:
            self.check_regex(pattern, flags, subjects)
            if "\\u" not in pattern and "١" not in pattern:
                self.check_regex(pattern.encode("latin-1"), flags & ~re.A, bsubjects)

    def test_invalid_utf8_like_python(self):
        # A lone surrogate is one character, like Python's: not \w, \d or \s, but matched
        # by "." and negated classes. Raw bodies are viewed as Python views them
        # (surrogateescape: each byte outside valid UTF-8 is one character).
        bodies = [b"ab\xed\xa0\x80cd", b"\xff\xfeabc", b"x\xed\xb3\xbfy z", b"\xe2\x82 a\xe2\x82\xac",
                  b"\xed\xa0\x80\xff", "ሰ".encode() + b"\xc3" + "ላ".encode()]
        texts = ["ab\ud800cd", "x\udcffy z", "\ud83d", "a\udc80\ud800b"]
        for pattern in (".", "[^a]", "\\w+", "\\W", "\\b", "\\B", ".{2}", "a.c", "b.?c", "\\S+", "[^\\w]+", "(?<=.)x",
                        "[\\ud800-\\udbff]", "[\\udc80-\\udcff]+", "\\w\\b.", "$", "(?s).*"):
            rx = re.compile(pattern)
            subjects = [(b.decode("utf-8", "surrogateescape"), self.p.decode_surrogateescape(b)) for b in bodies]
            subjects += [(t, wtf8(t)) for t in texts]
            for t, b in subjects:
                offs = byte_offsets(t)
                want = [py_groups(m, offs) for m in rx.finditer(t)]
                self.assertEqual(self.p.regex_finditer(pattern, 0, b), want, (pattern, ascii(t)))

class JsonParity(unittest.TestCase):
    BS = b"\\"
    EDGE = [b'{"a":1,"a":2}', b'[NaN,Infinity,-Infinity]', b'"\\ud83d"', b'{"t":"a\\ud83d\\ude00b"}',
            b'"\x01"', b'[1,]', b'\xef\xbb\xbf{"a":1}', '{"a":"é"}'.encode("utf-16"), b'  [1]  ',
            b'123456789012345678901234567890', b'-0', b'1E400', b'[1.0,0.1,1e16,1.5e-5,1e-4,-0.0]',
            b'{"a":"\xff"}', b'',
            b'"\xed\xa0\xbd\xed\xb8\x80"', b'"\x7f\xe2\x80\xa8"', b'["\\ud83d\\u0041","\\ude00\\ud83d"]',
            b'\xef\xbb\xbf\xef\xbb\xbf1', b'\xff\xfe', b'\x00\x00', b'1', b'[1.]', b'[1e]', b'[01]', b'[-]',
            b'[+1]', b'[1.5E+3,2e-2,0e0,-0e0,-0.0e1]', b'{"a":1,}', b'{,}', b'["\\x"]', b'["\\u12"]', b'["\\ud83d\\uzzzz"]',
            b'"a\tb"', b'\x0b[1]', b'\xc2\xa0[1]', b'[1]x', b'[1] [2]', b'nul', b'[true,false,null]', b'[Infinit]',
            b'[-Infinity,-NaN]', b'{"a":NaN,"b":-Infinity}', b'[1e5,1E5,12345678901234567890.5]',
            b'[0.30000000000000004,5e-324,1.7976931348623157e308,1e22,1e23,123456789.123456789]',
            b'"\\u0000\\u001f\\u007f\\u0080"', b'["\\/\\b\\f\\n\\r\\t\\"\\\\"]',
            ("1" * 4300).encode(), ("1" * 4301).encode(), b"-" + ("1" * 4300).encode(), b"-" + ("1" * 4301).encode(),
            b"1" + b"0" * 5000 + b".5", b'{"\\ud83d":1,"\xed\xa0\xbd":2}']

    def setUp(self):
        self.p = require_module()._parity

    @staticmethod
    def ref(body):
        try:
            return dlp._json_text(json.loads(body), separators=(",", ":")).encode()
        except ValueError:
            return None

    @staticmethod
    def nesting(body):
        depth = best = 0
        in_str = esc = False
        for c in body:
            if in_str:
                if esc:
                    esc = False
                elif c == 0x5C:
                    esc = True
                elif c == 0x22:
                    in_str = False
            elif c == 0x22:
                in_str = True
            elif c in b"[{":
                depth += 1
                best = max(best, depth)
            elif c in b"]}":
                depth -= 1
        return best

    def check(self, body, msg=None):
        self.assertEqual(self.p.json_roundtrip(body), self.ref(body), msg or body)

    def test_edge_inputs(self):
        for body in self.EDGE:
            self.check(body)

    def test_recorded_and_fuzz_bodies(self):
        for case in suite_cases() + corpus_cases() + fuzz_cases(11, 300):
            self.check(case.body, case.id)

    def test_deep_nesting_is_an_error_not_a_crash(self):
        with self.assertRaises(RuntimeError):
            self.p.json_roundtrip(b"[" * 1_000_000)

    def test_depth_limit(self):
        for depth in (1, 250, 500):
            self.check(b"[" * depth + b"1" + b"]" * depth)
            self.check(b'{"a":' * depth + b"1" + b"}" * depth)
        with self.assertRaises(RuntimeError):
            self.p.json_roundtrip(b"[" * 501 + b"]" * 501)
        with self.assertRaises(RuntimeError):
            self.p.json_roundtrip(b'{"a":' * 501 + b"1" + b"}" * 501)

    def test_encodings(self):
        rng = random.Random(5)
        texts = ['{"a":"é😀"}', "[1, 2.5, null]", '"x"', "[]", ""]
        for t in texts:
            for enc in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"):
                raw = t.encode(enc)
                self.check(raw)
                self.check(raw[:-1])
                self.check(raw + b"\x00")
                self.check(raw[1:])
        # lone surrogates and arbitrary code units in UTF-16 and UTF-32
        for _ in range(400):
            units = [rng.choice([0xD83D, 0xDE00, 0x22, 0x5B, 0x5D, 0x41, 0x20, 0xFEFF, 0x1F600, 0x110000, 0x30, 0xDC00])
                     for _ in range(rng.randint(0, 6))]
            for wide, order in itertools.product((2, 4), ("little", "big")):
                if wide == 2:
                    units16 = [u for u in units if u < 0x10000]
                    raw = b"".join(u.to_bytes(2, order) for u in units16)
                else:
                    raw = b"".join(u.to_bytes(4, order) for u in units)
                for pre in (b"", b"[\x00" if (wide == 2 and order == "little") else b""):
                    self.check(pre + raw)
        for _ in range(300):
            raw = bytes(rng.choice([0, 0, 0x22, 0x5B, 0x5D, 0x31, 0xFF, 0xFE, 0xEF, 0xBB, 0xBF, 0xED, 0xA0, 0xB0, 0x80]) for _ in range(rng.randint(0, 10)))
            self.check(raw)

    def test_grammar_fuzz(self):
        rng = random.Random(21)
        atoms = [b"0", b"-0", b"1", b"12", b"-3", b".", b"e", b"E", b"+", b"-", b"1.5", b"2e3", b"1e+2", b"1E-2", b"null", b"true",
                 b"false", b"NaN", b"Infinity", b"-Infinity", b"nul", b"[", b"]", b"{", b"}", b",", b":", b" ", b"\t", b"\n", b"\r",
                 b"\x0c", b'"a"', b'"', self.BS, self.BS + b"n", self.BS + b"u00e9", self.BS + b"ud83d", self.BS + b"ude00",
                 self.BS + b"u", b"\xc3\xa9", b"\xed\xa0\xbd", b"\xed\xb8\x80", b"\x01"]
        for _ in range(20000):
            body = b"".join(rng.choice(atoms) for _ in range(rng.randint(1, 9)))
            self.check(body)

    def test_float_repr_matches_python(self):
        rng = random.Random(7)
        for f in (0.0, -0.0, 1.0, 0.1, 1e16, 1.5e-5, 1e-4, 1e15, 1e-5, 123456789012345680.0, 5e-324, 1.7976931348623157e308,
                  float("inf"), float("-inf"), 2.0**53, 2.0**-1074, 1e21, 1e22, 1e23, 9007199254740993.0):
            self.assertEqual(self.p.float_repr(f), repr(f).replace("inf", "Infinity").replace("nan", "NaN"), f)
        for _ in range(300_000):
            f = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0]
            if f != f:
                self.assertEqual(self.p.float_repr(f), "NaN")
                continue
            want = repr(f).replace("inf", "Infinity")
            self.assertEqual(self.p.float_repr(f), want, f.hex())
        for _ in range(100_000):  # numbers of everyday size
            f = rng.choice((1, -1)) * rng.random() * 10.0 ** rng.randint(-8, 20)
            self.assertEqual(self.p.float_repr(f), repr(f), f.hex())


class ExtractParity(unittest.TestCase):
    """texts_of: the same texts in the same order, the same OCR media and the same notes."""

    def setUp(self):
        self.p = require_module()._parity

    def ref(self, body, ctype):
        media, notes = [], []
        tm, tn = dlp._MEDIA.set(media), dlp._NOTES.set(notes)
        try:
            texts = dlp.texts_of(body, ctype)
        finally:
            dlp._MEDIA.reset(tm)
            dlp._NOTES.reset(tn)
        return [wtf8(t) for t in texts], media, notes

    refused = 0

    def check(self, body, ctype, label, divergent=False, may_refuse=False):
        """Rust must equal Python exactly, or refuse (ValueError: the proxy then scans with
        Python), which only the cases made of odd headers may do. Where Python raises, Rust must."""
        try:
            want = self.ref(body, ctype)
        except Exception as e:      # Python raising (RecursionError, IndexError ...): Rust must refuse too
            with self.assertRaises(ValueError, msg=f"{label}: Python raised {e!r}"):
                self.p.texts_of(body, wtf8(ctype))
            return
        try:
            got = self.p.texts_of(body, wtf8(ctype))
        except ValueError:
            self.assertTrue(may_refuse, f"{label}: refused")
            self.refused += 1
            return
        if divergent:
            self.assertLessEqual(set(want[0]), set(got[0]), label)
            return
        self.assertEqual(got, want, label)

    def test_all_cases(self):
        for case in suite_cases() + corpus_cases() + fuzz_cases(21, 500) + multipart_cases():
            self.check(case.body, case.content_type, case.id, case.id in KNOWN_DIVERGENCES)

    def test_multipart_cases_one_by_one(self):
        for case in multipart_cases():
            self.check(case.body, case.content_type, case.id, case.id in KNOWN_DIVERGENCES)

    def test_multipart_damage_fuzz(self):
        for case in multipart_fuzz_cases(31, 4000):
            self.check(case.body, case.content_type, case.id, case.id in KNOWN_DIVERGENCES, may_refuse=True)

    def test_real_clients_content_types_are_read(self):
        """Headers real clients send stay inside what Rust reads (no refusal), and match Python."""
        ct = ["multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
              "multipart/form-data; boundary=---------------------------41184676334",
              "multipart/form-data; boundary=------------------------d74496d66958873e",
              "multipart/form-data; boundary=3b8f1a2c9d7e4f60a1b2c3d4e5f60718",
              'multipart/mixed; boundary="===============1234567890=="',
              'multipart/related; boundary="----=_Part_0_123456789.1700000000000"; type="text/html"',
              'multipart/related; type="application/xop+xml"; boundary="uuid:0b9a1d2e-1111-2222-3333-444455556666"; start="<root>"',
              'multipart/form-data; charset=utf-8; boundary="a1b2C3"', "multipart/mixed;boundary=abc", "Multipart/Mixed; BOUNDARY=abc ",
              "multipart/form-data; boundary=abc; charset=UTF-8"]
        import base64
        for c in ct:
            b = re.search(r'(?i)boundary="?([^";\s]+)', c).group(1)
            part_types = ["text/plain; charset=utf-8", 'image/png; name="a b.png"', "application/octet-stream", "multipart/mixed; boundary=in"]
            parts = b""
            for t in part_types:
                inner = b"--in\r\n\r\nnested part text here\r\n--in--" if "multipart" in t else base64.b64encode(b"some text %d" % len(t))
                parts += (f"--{b}\r\nContent-Type: {t}\r\nContent-Transfer-Encoding: base64\r\n\r\n").encode() + (
                    inner if "multipart" not in t else inner) + b"\r\n"
            body = parts + f"--{b}--\r\n".encode()
            want = self.ref(body, c)
            self.assertGreater(len(want[0]), 3, c)
            self.assertEqual(self.p.texts_of(body, wtf8(c)), want, c)

    def test_multipart_header_fuzz(self):
        for case in multipart_header_fuzz_cases(41, 5000):
            self.check(case.body, case.content_type, case.id, case.id in KNOWN_DIVERGENCES, may_refuse=True)

    RAISING = ["multipart/mixed; boundary=b; a*=\"''\"", "multipart/mixed; a*=\"'\"", "multipart/form-data; boundary=b; name*=\"utf-8''\"",
               "multipart/mixed;a*=\"x'\" ", "multipart/mixed; boundary=\"b\"; q*=\"'v'\"", "multipart/mixed; x=y; z*=\"a'b'\""]

    def test_headers_outside_the_grammar_are_refused_never_raises(self):
        """Python's email parser raises IndexError on the RAISING headers, and some headers that
        look like them read fine (a plain parameter of the same name comes first). Rust reads
        neither: every one is a refusal (ValueError), none is labelled Raises, so the proxy scans
        with Python. No header Rust rejects is ever called a Python exception."""
        body = b"--b\r\n\r\nhi there\r\n--b--\r\n"
        same_name = ["multipart/mixed; boundary=b; a=1; a*=\"''\"", "multipart/mixed; boundary=\"b\"; boundary*=\"''\"",
                     "multipart/mixed; a=1; boundary=b; a*=\"x'\"", "multipart/mixed; boundary=b; a=\"1\"; a*=\"'\"",
                     "multipart/mixed; boundary=b; A=1; a*=\"''\""]
        for ct in self.RAISING + same_name:
            with self.assertRaises(ValueError, msg=ct) as got:
                self.p.texts_of(body, wtf8(ct))
            self.assertNotIsInstance(got.exception, self.p.PythonRaises, ct)
        nested = b"--b\r\nContent-Type: text/plain; a*=\"''\"\r\n\r\nhi\r\n--b--\r\n"
        with self.assertRaises(ValueError) as got:
            self.p.texts_of(nested, wtf8("multipart/mixed; boundary=b"))
        self.assertNotIsInstance(got.exception, self.p.PythonRaises)

    def test_no_rejected_header_is_labelled_raises(self):
        rng = random.Random(5)
        atoms = ["a", "x1", "-", "_", "'", "''", "\"", "*", "=", ";", " ", "\t", "%", "b", "utf-8", "0", ".", "\\", "(", ")", ",", "?"]
        body = b"--b\r\n\r\nhi there\r\n--b--\r\n"
        refused = 0
        for _ in range(20000):
            ct = "multipart/mixed" + rng.choice(["; ", ";", "; boundary=b; ", "; boundary=b; a=1; "]) + "".join(rng.choice(atoms) for _ in range(rng.randint(1, 8)))
            if rng.random() < .5:
                ct = "multipart/mixed; a*=\"" + "".join(rng.choice(["'", "a", "b", "-", "'", "_"]) for _ in range(rng.randint(0, 6))) + rng.choice(["\"", "\" ", "\";"])
            try:
                self.p.texts_of(body, wtf8(ct))
            except self.p.PythonRaises:
                self.fail(f"labelled Raises: {ct!r}")
            except ValueError:
                refused += 1
        self.assertGreater(refused, 1000)

    def test_half_surrogate_and_invalid_utf8_parity(self):
        marker = "[" + "REDACTED" + ":password-like:d28d]"
        for body, ctype in [(b'{"t":"key ' + b'\\ud83d' + b' AKIA"}', "application/json"),
                            (b"password=" + marker.encode() + b" next", "text/plain"),
                            (b"\xc3(" * 50 + b" token=abc", ""),
                            (b"\xed\xa0\x80 and \xed\xb2\x80 and \xff", "text/plain"),
                            (b"%ff%fe+x%e1%88%b0 %zz %", "application/x-www-form-urlencoded")]:
            self.check(body, ctype, repr(body))

    def test_content_type_with_surrogate_escapes(self):
        """A header byte that is not UTF-8 reaches ai_dlp as a surrogate escape: it must not raise."""
        for ctype in ("application/\udce9x", "\udcff", "text/plain; x=\ud800", "audio/\udce9"):
            self.check(b"\xc3( binary but readable text", ctype, ascii(ctype))
            self.check(b"plain words", ctype, ascii(ctype))
        self.check(b"--b\r\n\r\nhi there\r\n--b--\r\n", "multipart/mixed; boundary=b; x=\udce9", "mp", may_refuse=True)
        self.check(b'{"type":"base64","data":"/8z/zA==","media_type":"x"}', "\udce9", "json")

    def test_json_walk(self):
        docs = [
            {"a": "abcd", "bcde": 12345, "n": 999, "f": 12345.5, "b": True, "x": None, "neg": -12345},
            {"tools": [{"name": "toolx", "input_schema": {"maximum": 123456, "minLength": [1000, 2000],
                                                          "properties": {"maxItems": "strvalue", "maximum": [12345, "ab"]}}}],
             "other": {"maximum": 1234567}},
            [{"tools": [{"maximum": 123456}]}, {"x": {"tools": {"maximum": 123456}}}],
            "toplevel string", 12345, 99, "ab", [], {}, [[["deep text here"]]],
        ]
        for d in docs:
            self.check(json.dumps(d).encode(), "application/json", repr(d))
        self.check(b'{"a":"first value","a":"second value","b":"third value"}', "", "duplicate keys")
        self.check(b'{"tools":[{"maximum":123456}],"tools":[{"maximum":123456}]}', "", "duplicate tools")
        self.check(b'{"minLength":12345,"tools":[1]}', "", "top level schema key")

    def b64_doc(self, data, media="image/png", extra=None, key="data"):
        d = {"type": "base64", key: data, "media_type": media}
        d.update(extra or {})
        return json.dumps({"source": d}).encode()

    def test_base64_payloads_in_json(self):
        import base64
        png = [c for c in multipart_cases() if c.id.endswith("png-with-text-chunk")][0].body
        png = png[png.index(b"\x89PNG"):png.rindex(b"IEND") + 8]
        text = b"Some readable text that is sent as a document"
        for raw, media in [(png, "image/png"), (text, "text/plain"), (text, ""), (b"\xc3(" * 30 + b" words words", "application/x-thing"),
                           (b"\xff\xfe" * 30, "audio/mpeg"), (b"\xff\xfe" * 30, "VIDEO/mp4; codecs=x"), (b"\xff\xfe" * 30, "x" * 100),
                           (b"%PDF-1.4 \xff text in the pdf", "application/pdf"), (b"RIFF\x00\x00\x00\x00WEBPVP8 \xff\xff readable text", "image/webp"),
                           (b"\xff\xfe" * 30 + b"abcdefghijkl", " Application/X-Thing ; q=1")]:
            self.check(self.b64_doc(base64.b64encode(raw).decode(), media), "application/json", f"{media!r}")
        # Not base64 after all, wrong shapes, duplicates
        self.check(self.b64_doc("not base64 at all!!", "image/png"), "", "not base64")
        self.check(self.b64_doc("abc", "image/png"), "", "length 3")
        self.check(self.b64_doc("QUJD====", "image/png"), "", "too many pads")
        self.check(self.b64_doc("QUJD", "image/png"), "", "short but valid")
        self.check(self.b64_doc(base64.b64encode(text).decode(), "image/png", key="dat"), "", "no data key")
        self.check(b'{"type":"base64","data":"' + base64.b64encode(text) + b'","data":"x","media_type":"a"}', "", "duplicate keys")
        self.check(b'{"type":"base64","data":12345678,"media_type":"a"}', "", "data not a string")
        self.check(b'{"type":"Base64","data":"' + base64.b64encode(text) + b'"}', "", "other type")
        for media in (5, None, True, 1.5, 1e300, float("inf"), ["a", {"b": "c'd"}], {"k": "v", "j": [1, 2.5, None]}, "A" * 200,
                      "\u00c9\u0130\u03a3x", {"\u00e9": "caf\u00e9\u200b\x00\x7f\U0001f600\ud800"}):
            for raw in (b"\xff\xfe" * 30 + b"abcdefghijkl", text):
                doc = json.dumps({"type": "base64", "data": base64.b64encode(raw).decode(), "media_type": media})
                self.check(doc.encode(), "", f"media_type {media!r}")
        self.check(b'{"type":"base64","data":"' + base64.b64encode(b"\xff\xfe" * 30 + b"abcdefghijkl") + b'","media_type":"\\ud800x\\udc80Y"}',
                   "", "media_type with lone surrogates")
        self.check(b'{"type":"base64","data":"' + base64.b64encode(png) + b'","media_type":"image/png","x":{"type":"base64","data":"'
                   + base64.b64encode(png) + b'","media_type":"image/png"}}', "", "two images")

    def test_binary_and_form_bodies(self):
        rng = random.Random(77)
        for ctype in ("", "application/octet-stream", "audio/ogg", "video/mp4; x=y", "IMAGE/PNG", "x" * 300):
            for _ in range(40):
                body = bytes(rng.randrange(256) for _ in range(rng.randint(0, 60)))
                if rng.random() < .5:
                    body += b" readable text here "
                if rng.random() < .1:
                    body = rng.choice([b"\x89PNG\r\n\x1a\n", b"%PDF-1.7 ", b"GIF89a", b"\xff\xd8\xff"]) + body
                self.check(body, ctype, f"{ctype!r} {body!r}")
        for body in (b"a+b=c%20d", b"a=b", b"%41", b"+", b"%", b"x%e1%88%b0y+z", b"%c0%80 %ed%a0%80 %f5", b"q=%7B%22a%22%3A1%7D", b"\xe1\x88\xb0%41+"):
            self.check(body, "application/x-www-form-urlencoded", repr(body))

    def test_empty_and_odd_bodies(self):
        for body in (b"", b" ", b"null", b"true", b"{}", b"[]", b'""', b"\xef\xbb\xbf{\"a\": \"bbbbb\"}", "{\"a\": \"b\u00e9bbb\"}".encode("utf-16"),
                     b'{"a": 1e999}', b"[" * 400 + b"]" * 400, b'{"a":' * 450 + b"1" + b"}" * 450, b"1" * 5000, b"12345", b"-12345"):
            self.check(body, "", repr(body[:40]))

    def test_json_nested_beyond_the_limit_is_an_error(self):
        for body in (b"[" * 600 + b"]" * 600, b'{"a":' * 700 + b"1" + b"}" * 700, b"[" * 501 + b"]" * 501):
            with self.assertRaises(ValueError):
                self.p.texts_of(body, b"application/json")
        self.p.texts_of(b"[" * 500 + b"]" * 500, b"")

    def test_base64_views(self):
        import base64
        rng = random.Random(33)
        words = ["alpha", "bravo", "charlie", "delta", "user", "pass", "auth", "Basic", "basic ", "auth:", 'auth": "', "auth=", "k=v;"]
        texts = []
        for _ in range(600):
            raw = (" ".join(rng.choice(words) for _ in range(rng.randint(2, 7)))).encode()
            if rng.random() < .3:
                raw = b"user:" + raw.replace(b" ", b"")
            if rng.random() < .1:
                raw += b"\n"
            if rng.random() < .1:
                raw = bytes(rng.randrange(256) for _ in range(rng.randint(8, 30)))
            enc = rng.choice([base64.b64encode, base64.urlsafe_b64encode, lambda x: base64.b64encode(x).rstrip(b"=")])(raw).decode()
            lead = rng.choice(["", "Basic ", "basic\t", "Authorization: Basic ", 'auth": "', "auth=", "key=", "x", "-", "= ", "AUTH : ", "\u1230"])
            tail = rng.choice(["", " ", "\n", "=", "x", "\"", "-", "\u1230"])
            texts.append((lead + enc + tail).replace("\u1230", "\u1230"))
        texts += ["a" * 15, "a" * 16, "A" * 16 + "=" * 2, "A" * 17, "A" * 20 + "==", "AAAAAAAAAAAAAAAA" * 300, "QUJD" * 25001,
                  "QUJD" * 4 + "-_" * 4, "+/+/" * 6, "-_-_" * 6, "\ud83d" + "QUJDREVG" * 3, "\udc80" + "QUJDREVGR0hJ" * 3,
                  " ".join(["dXNlcjpwYXNz" * 2] * 250), ("x " + base64.b64encode(b"\xff\xfe not utf8").decode() + " ") * 5]
        for t in texts:
            want = [(wtf8(a), wtf8(b), c) for a, b, c in dlp.decoded_pairs(t)]
            self.assertEqual(self.p.decoded_pairs(wtf8(t)), want, ascii(t)[:100])
            self.assertEqual(self.p.decoded_pairs(wtf8(t)), want, "cached")
        for run in [t.strip() for t in texts][:300] + ["AAAA" * 3, "QUJDRA", "QUJDRA=", "QUJDRA==", "QUJDR", "AA", "a-b_c" * 5, "\u00e9" * 20]:
            got = self.p.b64_text(wtf8(run))
            want = dlp._b64_text(run)
            self.assertEqual(None if got is None else from_wtf8(got), want, ascii(run))

    def test_media_of_lists_what_texts_of_would_ocr(self):
        mod = require_module()
        engine = mod.Engine(PARITY_KEY, False, ["gitleaks"], 1, 64 << 20)
        cases = suite_cases() + corpus_cases() + fuzz_cases(21, 300) + multipart_cases() + multipart_fuzz_cases(32, 500)
        seen = 0
        for case in cases:
            want = self.ref(case.body, case.content_type)[1]
            try:
                got = engine.media_of(case.body, wtf8(case.content_type))
            except mod.Refused:     # declined by design
                self.assertTrue(case.id.startswith("mpfuzz"), case.id)
                continue
            self.assertEqual(got, want, case.id)
            seen += bool(want)
        self.assertGreater(seen, 3)
        with self.assertRaises(mod.Refused):     # declined by design (a RuntimeError)
            engine.media_of(b"[" * 600 + b"]" * 600, b"")

    def test_small_helpers(self):
        rng = random.Random(4)
        samples = [b"", b"abc", b"ab\x00cd" * 3, b"\x1f hello world \x7f \x80 more text here", b"a" * 7, b"a" * 8, b"a" * 7 + b"\n" + b"b" * 9,
                   bytes(rng.randrange(256) for _ in range(500)), b"\x20" * 8 + b"x" + b"\x7e" * 9]
        for raw in samples:
            self.assertEqual(self.p.readable_runs(raw), dlp._readable_runs(raw).encode(), raw)
            self.assertEqual(self.p.is_image_or_pdf(raw[:16]), dlp._is_image_or_pdf(raw[:16]))
        for head in (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-", b"RIFF\x01\x02\x03\x04WEBPxxxx", b"RIFF\x01\x02\x03\x04WEBP",
                     b"RIFF\x01\x02\x03\x04WEBQxxxx", b"RIFF", b"\x89PNG", b"", b"%PDF"):
            self.assertEqual(self.p.is_image_or_pdf(head), dlp._is_image_or_pdf(head), head)
        for s in ("", "QUJD", "QUJDRA==", "QUJDRA=", "QUJDRA", "QUJD====", "QU=D", "=", "====", "A===", "AAAA\n", "QUJD\u00e9", "\u00e9\u00e9\u00e9\u00e9",
                  "AA==AA==", "+/+/", "-_-_", "A" * 100):
            self.assertEqual(self.p.is_base64(wtf8(s)), dlp._is_base64(s), ascii(s))

    def test_py_lower(self):
        for s in ["ABC", "\u0130X", "\u03a3", "A\u03a3", "A\u03a3 B", "x\ud800\u03a3", "\u03a3\ud800", "A\ud800\u03a3\udc80B", "\u00c9\u1e9e", "Mixed CASE \U0001f600 \U00010400"]:
            self.assertEqual(from_wtf8(self.p.py_lower(wtf8(s))), s.lower(), ascii(s))


class MimeDecodeParity(unittest.TestCase):
    """The decoders Python's email package applies to a part: binascii, quopri, decode_b, uu."""

    def setUp(self):
        self.p = require_module()._parity

    def test_a2b_base64_matches_binascii(self):
        import binascii
        rng = random.Random(8)
        alphabet = b"ABCDabcd0123+/=== \n\r-_\xff"
        for _ in range(60000):
            data = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
            for strict in (False, True):
                try:
                    want = binascii.a2b_base64(data, strict_mode=strict)
                except binascii.Error:
                    want = None
                self.assertEqual(self.p.a2b_base64(data, strict), want, (data, strict))

    def test_quoted_printable_matches_quopri(self):
        import quopri
        rng = random.Random(9)
        alphabet = [b"=", b"=\r\n", b"=\n", b"=\r", b"\r\n", b"\n", b"\r", b"A", b"3", b"D", b"f", b"z", b"=3D", b"=C3=A9", b" ", b"_", b"\xff"]
        for _ in range(60000):
            data = b"".join(rng.choice(alphabet) for _ in range(rng.randint(0, 9)))
            self.assertEqual(self.p.a2b_qp(data), quopri.decodestring(data), data)

    def test_payload_decode_matches_message(self):
        from email.message import EmailMessage
        from email import policy
        rng = random.Random(10)
        pieces = [b"QUJD", b"RA==", b"RA=", b"QUJDRA", b"=", b" ", b"\r\n", b"\n", b"!", b"\xff", b"begin 644 x\n", b"begin 0o7 x\n", b"begin zz x\n",
                  b"#86%B\n", b"`\n", b"end\n", b"M" + b"A" * 60 + b"\n", b"\n", b"!!\n", b"#8", b"=3D", b"=\r\n", b"caf=C3=A9"]
        for cte in ("base64", "quoted-printable", "x-uuencode", "uuencode", "uue", "x-uue", "7bit", "", "identity"):
            for _ in range(15000):
                data = b"".join(rng.choice(pieces) for _ in range(rng.randint(0, 6)))
                msg = EmailMessage(policy=policy.HTTP)
                msg._payload = data.decode("ascii", "surrogateescape")
                if cte:
                    msg["Content-Transfer-Encoding"] = cte
                try:
                    want = msg.get_payload(decode=True)
                except Exception:
                    want = None
                self.assertEqual(self.p.payload_decode(data, cte), want, (cte, data))


def probe_events(log):
    """The events tests/probe_gitleaks.py recorded for `log`: (what, tag, time) tuples."""
    out = []
    for f in glob.glob(glob.escape(log) + ".*"):
        parts = f[len(log) + 1:].split(".")
        if len(parts) != 2 or parts[1] not in ("start", "end"):      # (a .tmp being written)
            continue
        try:
            out.append((parts[1], parts[0], float(Path(f).read_text())))
        except FileNotFoundError:
            pass
    return out


class ProbeEventsTests(unittest.TestCase):
    def test_a_temp_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            log = str(Path(d) / "probe.log")
            Path(f"{log}.1-aa.start").write_text("1.5")
            Path(f"{log}.1-aa.end").write_text("2.5")
            Path(f"{log}.2-bb.start.tmp").write_text("")        # between open and replace
            Path(f"{log}.2-bb.start").write_text("3.5")         # (a name of two parts only)
            os.unlink(f"{log}.2-bb.start")
            self.assertEqual(sorted(probe_events(log)), [("end", "1-aa", 2.5), ("start", "1-aa", 1.5)])


class GitleaksParity(unittest.TestCase):
    """The gitleaks runner: windows, chunks, cache, parallel limit, timeout."""
    CMD = [os.environ.get("AI_DLP_TEST_GITLEAKS") or sys.executable] + (
        [] if os.environ.get("AI_DLP_TEST_GITLEAKS") else [str(HERE / "fake_gitleaks.py")])
    PROBE = [sys.executable, str(HERE / "probe_gitleaks.py")]

    def setUp(self):
        self.p = require_module()._parity

    def probe_env(self, **extra):
        log = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False)
        log.close()
        self.addCleanup(os.unlink, log.name)
        self.addCleanup(lambda: [os.unlink(f) for f in glob.glob(glob.escape(log.name) + ".*")])
        saved = {k: os.environ.get(k) for k in ("AI_DLP_PROBE_LOG", *extra)}

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)
        os.environ["AI_DLP_PROBE_LOG"] = log.name
        for k, v in extra.items():
            os.environ[k] = v
        return log.name

    @staticmethod
    def starts(log):
        return [e for e in probe_events(log) if e[0] == "start"]

    def scan(self, cmd, texts, stamp="s", timeout=120.0):
        return self.p.gitleaks_scan(cmd, [wtf8(t) for t in texts], str(dlp.GITLEAKS_CONFIG), stamp, timeout)

    def test_windows_match_python(self):
        rng = random.Random(3)
        for size in (1_000, 19_999, 20_001, 90_000, 1_000_000):
            for alphabet in ("ab c\n", "ሰላ ም\n", "x"):
                t = "".join(rng.choice(alphabet) for _ in range(size))
                self.assertEqual(from_wtf8(self.p.gitleaks_text(wtf8(t))), dlp.gitleaks_text(t), (size, alphabet))

    def test_windows_with_blank_lines_and_surrogates(self):
        rng = random.Random(4)
        for alphabet in ("ab \n\n\r\t", "ሰ\n \n\ud800\udc80", "q\n\n"):
            for size in (30_000, 70_000):
                t = "".join(rng.choice(alphabet) for _ in range(size))
                self.assertEqual(from_wtf8(self.p.gitleaks_text(wtf8(t))), dlp.gitleaks_text(t), (size, alphabet))

    def test_window_refuses_a_lone_surrogate_next_to_plane_16(self):
        """The refusal of the regex engine is an error, never a text with the blank-line
        split skipped (which would differ from Python's)."""
        def text(mid):
            return "ab \n\n" * 8000 + mid + "\n\n" + "ab \n\n" * 8000
        bad = text("\udcff \U0010f800")
        with self.assertRaises(ValueError):
            self.p.gitleaks_text(wtf8(bad))
        with self.assertRaises(OSError):        # Other: Python scans, no built-in rules
            self.scan(self.CMD, [bad])
        for mid in ("\udcff x", "\U0010f800 x"):
            t = text(mid)
            self.assertEqual(from_wtf8(self.p.gitleaks_text(wtf8(t))), dlp.gitleaks_text(t))

    def test_findings_match_python(self):
        texts = [t for c in corpus_cases() + fuzz_cases(31, 200) for t in python_texts(c)]
        if os.environ.get("AI_DLP_TEST_GITLEAKS"):
            texts = texts[::8]          # a real gitleaks run costs far more than the stand-in's
        want = lambda batch: asyncio.run(dlp.Gitleaks(self.CMD).scan(batch))     # noqa: E731

        def accepted(batch):
            """The texts Python scans without error, found by halving the batch; the engine
            must refuse every batch that Python refuses (the real gitleaks reports secrets
            Python cannot locate in some texts)."""
            try:
                want(batch)
                return batch
            except dlp.ScanError:
                with self.assertRaises(RuntimeError):
                    self.scan(self.CMD, batch, stamp="refused")
                if len(batch) == 1:
                    return []
                mid = len(batch) // 2
                return accepted(batch[:mid]) + accepted(batch[mid:])
        texts = accepted(texts)
        self.assertTrue(texts)
        ref = want(texts)
        got = self.scan(self.CMD, texts)
        self.assertEqual(sorted(got), sorted((r, wtf8(s)) for r, s in ref))
        self.assertEqual([len(from_wtf8(s)) for _, s in got], sorted((len(s) for _, s in ref), reverse=True))

    def test_chunks_match_python(self):
        # 6 texts of 150 000 characters: three chunks, and long stretches that are windowed
        rng = random.Random(5)
        texts = []
        for i in range(6):
            body = "".join(rng.choice("ab cd\nef ") for _ in range(150_000))
            at = rng.randrange(1000, 140_000)
            key = "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
            texts.append(body[:at] + " " + key + " " + body[at:])
        ref = asyncio.run(dlp.Gitleaks(self.CMD).scan(texts))
        self.assertEqual(len(ref), 6)
        got = self.scan(self.CMD, texts)
        self.assertEqual(sorted(got), sorted((r, wtf8(s)) for r, s in ref))

    def test_error_exit_matches_python(self):
        if os.environ.get("AI_DLP_TEST_GITLEAKS"):
            self.skipTest("the real gitleaks does not fail on this text")
        texts = ["FORCE_GITLEAKS_ERROR here"]
        with self.assertRaises(dlp.ScanError) as want:
            asyncio.run(dlp.Gitleaks(self.CMD).scan(texts))
        with self.assertRaises(RuntimeError) as got:
            self.scan(self.CMD, texts)
        self.assertEqual(str(got.exception), str(want.exception))

    def test_unlocatable_finding(self):
        # a command that reports a secret which is not in the text
        script = Path(tempfile.mkdtemp()) / "lie.py"
        script.write_text("import sys, json\nsys.stdin.buffer.read()\n"
                          "a = sys.argv\nopen(a[a.index('--report-path') + 1], 'w').write("
                          "json.dumps([{'RuleID': 'r1', 'Secret': 'not-in-the-text', 'Match': ''}]))\n")
        self.addCleanup(script.unlink)
        with self.assertRaisesRegex(RuntimeError, r"gitleaks finding 'r1' could not be located \(encoded secret\?\)"):
            self.scan([sys.executable, str(script)], ["some text " + uuid.uuid4().hex])

    def stand_in(self, body):
        """A python script run as gitleaks; `a` is its argv, `report` the report path."""
        script = Path(tempfile.mkdtemp()) / "stand_in.py"
        script.write_text("import sys\nsys.stdin.buffer.read()\na = sys.argv\n"
                          "report = a[a.index('--report-path') + 1]\n" + body)
        self.addCleanup(script.unlink)
        return [sys.executable, str(script)]

    def test_missing_binary_is_not_a_scan_error(self):
        with self.assertRaisesRegex(OSError, "gitleaks could not be started") as c:
            self.scan(["/nonexistent/gitleaks-" + uuid.uuid4().hex], ["x " + uuid.uuid4().hex])
        self.assertNotIsInstance(c.exception, RuntimeError)

    def test_empty_command_is_not_a_scan_error(self):
        with self.assertRaises(OSError):
            self.scan([], ["x " + uuid.uuid4().hex])

    def test_malformed_report_is_not_a_scan_error(self):
        for body in ("open(report, 'w').write('{not json')\n",
                     "open(report, 'w').write('{}')\n",
                     "open(report, 'w').write('[{\"Secret\": [1]}]')\n"):
            with self.subTest(body=body), self.assertRaises(OSError):
                self.scan(self.stand_in(body), ["m " + uuid.uuid4().hex])

    def test_unreadable_report_is_not_a_scan_error(self):
        # a directory where the report should be: a read error other than NotFound
        with self.assertRaises(OSError):
            self.scan(self.stand_in("import os\nos.mkdir(report)\n"), ["d " + uuid.uuid4().hex])

    def test_missing_report_means_no_findings(self):
        self.assertEqual(self.scan(self.stand_in("pass\n"), ["n " + uuid.uuid4().hex]), [])

    def test_nonzero_exit_is_a_scan_error(self):
        with self.assertRaisesRegex(RuntimeError, "gitleaks exited 7: boom"):
            self.scan(self.stand_in("print('boom', file=sys.stderr)\nsys.exit(7)\n"), ["e " + uuid.uuid4().hex])

    @unittest.skipIf(os.name == "nt", "POSIX signals and sh")
    def test_python_sigchld_handler_does_not_break_the_wait(self):
        import signal
        old = signal.signal(signal.SIGCHLD, lambda *a: None)
        self.addCleanup(signal.signal, signal.SIGCHLD, old)
        cmd = ["/bin/sh", "-c", "sleep 0.2; cat >/dev/null", "x"]
        t0 = time.monotonic()
        self.assertEqual(self.scan(cmd, ["sig " + uuid.uuid4().hex], timeout=5.0), [])
        self.assertLess(time.monotonic() - t0, 3.0)

    @unittest.skipIf(os.name == "nt", "POSIX sh")
    def test_timeout_does_not_wait_for_a_grandchild_holding_the_pipes(self):
        cmd = ["/bin/sh", "-c", "sleep 6 & wait", "x"]
        t0 = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "gitleaks timed out"):
            self.scan(cmd, ["gc " + uuid.uuid4().hex], timeout=1.0)
        self.assertLess(time.monotonic() - t0, 2.5)
        # the permit is back: another scan runs at once
        t0 = time.monotonic()
        self.scan(self.stand_in("pass\n"), ["after " + uuid.uuid4().hex])
        self.assertLess(time.monotonic() - t0, 2.5)

    def test_timeout(self):
        self.probe_env(AI_DLP_PROBE_SLEEP="5")
        t0 = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "gitleaks timed out"):
            self.scan(self.PROBE, ["sleep-now " + uuid.uuid4().hex], timeout=1.0)
        self.assertLess(time.monotonic() - t0, 3.0)

    def test_config_change_clears_cache(self):
        log = self.probe_env()
        texts = ["cache probe " + uuid.uuid4().hex]
        self.scan(self.PROBE, texts, stamp="a")
        self.scan(self.PROBE, texts, stamp="a")
        self.assertEqual(len(self.starts(log)), 1)
        self.scan(self.PROBE, texts, stamp="b")
        self.assertEqual(len(self.starts(log)), 2)

    def test_at_most_four_at_once(self):
        log = self.probe_env(AI_DLP_PROBE_SLEEP="0.5")
        errors = []

        def one(i):
            try:
                self.scan(self.PROBE, [f"sleep-now {i} {uuid.uuid4().hex}"])
            except Exception as e:      # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=one, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        events = [(at, 1 if what == "start" else -1) for what, _pid, at in probe_events(log)]
        self.assertEqual(sum(1 for _, d in events if d == 1), 8)
        running = most = 0
        for _, d in sorted(events):
            running += d
            most = max(most, running)
        self.assertEqual(most, 4)


class RulesParity(unittest.TestCase):
    """The built-in password rules, base64 credentials, encoded secrets, Fayda plausibility."""

    def setUp(self):
        self.p = require_module()._parity

    @staticmethod
    def cases():
        return suite_cases() + corpus_cases() + fuzz_cases(41, 500)

    @staticmethod
    def norm(pairs):
        return sorted((r, wtf8(v)) for r, v in pairs)

    @staticmethod
    def rust_norm(pairs):
        return sorted((r, bytes(v)) for r, v in pairs)

    def texts_cases(self):
        for c in self.cases():
            yield c.id, python_texts(c)

    def test_fallback_scan(self):
        for cid, texts in self.texts_cases():
            for only in ((), dlp.PASSWORD_RULES):
                got = self.rust_norm(self.p.fallback_scan([wtf8(t) for t in texts], list(only)))
                self.assertEqual(got, self.norm(dlp.fallback_scan(texts, only)), (cid, only))

    def test_fallback_scan_order(self):
        texts = ["password=aaaaaa password=bbbbbbbb password=cccc password=dddddddd"]
        got = self.p.fallback_scan([wtf8(t) for t in texts], [])
        lens = [len(v) for _, v in got]
        self.assertEqual(lens, sorted(lens, reverse=True))

    def test_fallback_scan_handmade(self):
        env = ["export PWD=/home/me\nOLDPWD=/x\nPWD=/y\nsecret: sha256 password=Hunter2xyz\n",
               "x" * 20 + "PWD=/home/me", "a\nPWD=/home/me", "\ud800password=ab\udc80cd1\n",
               "password=\"q\ud800w1\" pwd='abcd' secret:\tabcd\r\n", "https://u:pw12@host/ https://u:$HOME@h/ ",
               "x=" + "7" * 12 + " " + "1234 5678 9012" + " 1234-5678-9012-3456 " + "9" * 29]
        for t in env:
            for only in ((), dlp.PASSWORD_RULES):
                self.assertEqual(self.rust_norm(self.p.fallback_scan([wtf8(t)], list(only))),
                                 self.norm(dlp.fallback_scan([t], only)), t)

    def test_pwd_window_fuzz(self):
        rng = random.Random(16)
        atoms = ["\n", " ", "export ", "declare -x ", "OLD", "x", "\t", "ሰ", "\ud800", "declare -x\t", "export"]
        hits = 0
        for _ in range(3000):
            t = "".join(rng.choice(atoms) for _ in range(rng.randint(0, 9))) + "PWD=/home/me" + rng.choice(["", "\n", " x"])
            want = self.norm(dlp.fallback_scan([t]))
            hits += bool(want)
            self.assertEqual(self.rust_norm(self.p.fallback_scan([wtf8(t)], [])), want, t)
        self.assertTrue(0 < hits < 3000)

    def test_cases_are_not_vacuous(self):
        n = sum(bool(dlp.fallback_scan(texts)) for _, texts in self.texts_cases())
        self.assertGreater(n, 20)

    def test_password_rules(self):
        for cid, texts in self.texts_cases():
            for _ in range(2):      # the second run is answered from the cache
                got = self.rust_norm(self.p.password_rules([wtf8(t) for t in texts]))
                self.assertEqual(got, self.norm(dlp.password_rules_cached(texts)), cid)

    def test_basic_auth(self):
        import base64
        extra = ["Authorization: Basic " + base64.b64encode(b"alice:Hunter2xyz").decode(),
                 'auth": "' + base64.b64encode(b"bob:ab").decode() + '"',
                 'auth = ' + base64.b64encode(b"bob:$HOME").decode(),
                 "basic " + base64.b64encode("us\u00e9r:p\u00e4ssw\u00f6rd".encode()).decode(),
                 "basic " + base64.b64encode(b"user:password").decode()]
        for cid, texts in list(self.texts_cases()) + [("extra", extra)]:
            got = self.rust_norm(self.p.basic_auth_hits([wtf8(t) for t in texts]))
            self.assertEqual(got, self.norm(dlp.basic_auth_hits(texts)), cid)
        self.assertTrue(self.p.basic_auth_hits([wtf8(t) for t in extra]))

    def test_encoded_hits(self):
        import base64
        enc = base64.b64encode(b"token = " + b"password=Hunter2xyz and 1234 and abc").decode()
        extra = [enc, "x " + enc, "AKIA" + "Q" * 16]
        seen = 0
        for cid, texts in list(self.texts_cases()) + [("extra", extra)]:
            secrets = list(dlp.fallback_scan(texts))
            for t in texts:
                for _run, decoded, _ in dlp.decoded_pairs(t):
                    secrets += dlp.fallback_scan([decoded])
                    secrets += [("known-secret", w) for w in decoded.split()[:3]] + [("known-secret", "1234")]
            want = self.norm(dlp.encoded_hits(texts, secrets))
            seen += bool(want)
            got = self.rust_norm(self.p.encoded_hits([wtf8(t) for t in texts], [(r, wtf8(s)) for r, s in secrets]))
            self.assertEqual(got, want, cid)
        self.assertTrue(seen)

    def test_id_plausible(self):
        digits = re.compile(r"[0-9]{12}|[0-9]{16}|[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}(?:[ -][0-9]{4})?")
        n = 0
        for cid, texts in self.texts_cases():
            for secret in {m.group(0) for t in texts for m in digits.finditer(t)}:
                n += 1
                self.assertEqual(self.p.id_plausible(wtf8(secret), [wtf8(t) for t in texts]),
                                 dlp.id_plausible(secret, texts), (cid, secret))
        self.assertGreater(n, 20)
        for t in ["fin: 123456789012", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxuin 123456789012 000000000000", "123456789012"]:
            for secret in ("123456789012", "000000000000"):
                self.assertEqual(self.p.id_plausible(wtf8(secret), [wtf8(t)]), dlp.id_plausible(secret, [t]))

    def test_contains_secret(self):
        """Equal to Python, or an error (ValueError) that only a text with a lone surrogate
        and a character of U+10F800..U+10FFFF (in the text or the secret) may raise."""
        pool = "aZ09 _-.\u0f00ሰ١é😀\ud800\udc80()[]{}*+?|^$\\#&~\t\n\U0010f800\U0010fffd\U0010ffff"
        hi = lambda s: any(ord(c) >= 0x10F800 for c in s)       # noqa: E731
        lone = lambda s: any(0xD800 <= ord(c) <= 0xDFFF for c in s)     # noqa: E731
        rng = random.Random(8)
        errors = exact_hi = 0
        for i in range(6000):
            secret = "".join(rng.choice(pool) for _ in range(rng.randint(1, 12)))
            if rng.random() < .25:
                secret = "".join(rng.choice("0123456789 -") for _ in range(rng.randint(1, 14)))
            text = "".join(rng.choice(pool + secret) for _ in range(rng.randint(0, 25))) + secret + \
                "".join(rng.choice(pool + "0123456789") for _ in range(rng.randint(0, 6)))
            want = dlp.contains_secret(text, secret)
            try:
                got = self.p.contains_secret(wtf8(text), wtf8(secret))
            except ValueError:
                errors += 1
                self.assertTrue(lone(text) and hi(text + secret), (text, secret))
                continue
            self.assertEqual(got, want, (text, secret))
            exact_hi += hi(text + secret) and not lone(text)
        self.assertGreater(errors, 0)
        self.assertGreater(exact_hi, 50)

    def test_contains_secret_plane16_and_surrogates(self):
        for text, secret in [("key \U0010fffd1 and \udcff", "\U0010fffd1"), ("q\ud800 \U0010f800", "\ud800"),
                             ("\udcff \U0010f8ff 1", "1"), ("\U0010f800 \udcff", "x\U0010ffffy")]:
            with self.assertRaises(ValueError, msg=(text, secret)):
                self.p.contains_secret(wtf8(text), wtf8(secret))
        for text, secret in [("key \U0010fffd1 and x", "\U0010fffd1"), ("a \U0010f800 b", "\U0010f800"),
                             ("a \U0010ffff b", "b"), ("1 \U0010f800 2", "2"), ("\U0010f8001", "1"),
                             ("key \udcff and x", "\udcff"), ("k \ud800 12", "12")]:
            self.assertEqual(self.p.contains_secret(wtf8(text), wtf8(secret)), dlp.contains_secret(text, secret), (text, secret))

    def test_escape_like_python(self):
        for i in range(2000):
            rng = random.Random(i)
            s = "".join(rng.choice(POOL + "\ud800\udcff\v\f") for _ in range(rng.randint(0, 20)))
            self.assertEqual(from_wtf8(self.p.escape(wtf8(s))), re.escape(s), s)


class PiiParity(unittest.TestCase):
    """pii_scan: the personal-data rules, with the settings options.conf can give."""

    SETTINGS = (("default", dlp.PII_DEFAULT, ()),
                ("all", dlp.PII_RULES, ()),
                ("none", frozenset(), ()),
                ("allow", dlp.PII_DEFAULT, ("corp.example",)),
                ("allow-et", dlp.PII_DEFAULT, ("et", "MAIL-test.io")))

    def setUp(self):
        self.p = require_module()._parity

    @staticmethod
    def cases():
        return [(c.id, python_texts(c)) for c in suite_cases() + corpus_cases() + fuzz_cases(43, 500)] + pii_cases()

    def run_all(self, cases):
        """Compare every case under every setting; the rule ids that gave results, counted."""
        seen = {name: {} for name, _, _ in self.SETTINGS}
        for cid, texts in cases:
            raw = [wtf8(t) for t in texts]
            for name, enabled, allow in self.SETTINGS:
                for _ in range(2):      # the second run is answered from the cache
                    got = sorted((r, bytes(v)) for r, v in self.p.pii_scan(raw, sorted(enabled), list(allow)))
                    want = sorted((r, wtf8(v)) for r, v in dlp.pii_scan(texts, enabled, allow))
                    self.assertEqual(got, want, (cid, name))
                for r, _ in want:
                    seen[name][r] = seen[name].get(r, 0) + 1
        return seen

    def test_pii_scan(self):
        seen = self.run_all(self.cases())
        print("pii matches per setting and rule:", json.dumps(seen, sort_keys=True))
        for rule in dlp.PII_RULES:
            self.assertGreater(seen["all"].get(rule, 0), 20, rule)
        for rule in dlp.PII_DEFAULT:
            self.assertGreater(seen["default"].get(rule, 0), 20, rule)
        self.assertNotIn("person-name", seen["default"])
        self.assertEqual(seen["none"], {})
        self.assertGreater(seen["default"]["email-address"], seen["allow-et"]["email-address"])
        # a value two rules match is named once, by the rule that comes first in _PII_PRIORITY
        shared = sum(len({r for r, v in dlp._pii_candidates(t) if v == val}) > 1
                     for _, texts in self.cases() for t in texts for val in {v for _, v in dlp._pii_candidates(t)})
        self.assertGreater(shared, 5)

    def test_pii_scan_handmade(self):
        """Edges: a value two rules match, windows around an address, lone surrogates."""
        rng = random.Random(9)
        digits = lambda k: "".join(rng.choice(string.digits) for _ in range(k))      # noqa: E731
        both = "09" + digits(8)
        cases = [f"TIN: {both} and {both}", f"{both}:45", f"passport: EP{digits(7)} tin {digits(10)}",
                 "ssh " + "x" * 400 + " u@mail-a.et", "a" * 299 + " ssh u@mail-b.et", "\nscp u@mail-c.et:/x", 'scp "u@mail-d.et:~',
                 "ssh -p 22 u@mail-e.et", "ssh -p u@mail-f.et", "x\u0130@mail-g.et", "U@MAIL-H.ET NoReply@X.ET BOUNCE.1@x.et",
                 "u@corp.example u@sub.corp.example u@xcorp.example", "\ud800" + both + "\udc80", "TIN \ud800: " + digits(10),
                 "http://u:" + digits(3) + "a@host.et/ http://u:pw1x@host.et:p@mail-i.et",
                 "full_name: \u1230\u120d John Doe\nfirstName: Jane Doe"]
        self.run_all([("handmade", cases)])

    def test_pii_scan_empty_and_unknown_rules(self):
        t = [wtf8("mail u@mail-j.et phone 09" + "1" * 8)]
        self.assertEqual(self.p.pii_scan(t, [], []), [])
        self.assertEqual(self.p.pii_scan(t, ["nonsense"], []), [])
        self.assertEqual(self.p.pii_scan([], ["et-phone"], []), [])


class LooseParity(unittest.TestCase):
    """audit_hits: the loose patterns over a body, in Python's dict order, first hint wins."""

    def setUp(self):
        self.p = require_module()._parity

    @staticmethod
    def cases():
        return (suite_cases() + corpus_cases() + fuzz_cases(51, 500) + multipart_cases() + multipart_fuzz_cases(52, 1500)
                + multipart_header_fuzz_cases(53, 1500) + loose_cases(9, 900))

    @staticmethod
    def python(body, ctype):
        return [(r, wtf8(v), h) for (r, v), h in dlp.audit_hits(body, ctype).items()]

    def rust(self, body, ctype):
        return [(r, bytes(v), h) for r, v, h in self.p.audit_hits(body, wtf8(ctype))]

    def run_all(self, cases):
        """Rust equals Python, run twice (the second from the cache); Rust refuses (ValueError)
        only for multipart headers. Returns {rule: cases with a result}, the refused ids and
        how many results there were per rule."""
        seen, refused = {}, []
        for case in cases:
            try:
                want = self.python(case.body, case.content_type)
            except Exception as e:      # Python raising (RecursionError ...): Rust must refuse too
                with self.assertRaises(ValueError, msg=f"{case.id}: Python raised {e!r}"):
                    self.rust(case.body, case.content_type)
                continue
            for _ in range(2):
                try:
                    got = self.rust(case.body, case.content_type)
                except ValueError as e:
                    self.assertTrue(case.content_type.lower().startswith("multipart/"), f"{case.id}: refused: {e}")
                    refused.append(case.id)
                    break
                self.assertEqual(got, want, case.id)
            for rule in {r for r, _, _ in want}:
                seen[rule] = seen.get(rule, 0) + 1
        return seen, refused

    def test_audit_hits(self):
        seen, refused = self.run_all(self.cases())
        by_source = {}
        for cid in refused:
            by_source[cid.split(":")[0]] = by_source.get(cid.split(":")[0], 0) + 1
        print("audit_hits cases with a result per rule:", json.dumps(seen, sort_keys=True), "refused:", json.dumps(by_source, sort_keys=True))
        for rule in ("password-like", "token-like"):
            self.assertGreater(seen.get(rule, 0), 100, rule)

    def test_every_pattern_gives_hits(self):
        """Each kind of hint (which pattern found it) shows up in the generated cases."""
        kinds = {}
        for case in loose_cases(9, 900):
            for (rule, value), hint in dlp.audit_hits(case.body, case.content_type).items():
                kind = ("cookie" if hint.startswith("cookie ") else "assign" if hint.endswith("= …") else "block" if hint.endswith("(block) …") else "phrase" if hint.endswith("(a phrase)")
                        else "bearer" if hint.startswith("Authorization") else "basic" if hint.startswith("--user") else "next-line" if hint.startswith("the line after")
                        else "random" if hint.startswith("random-looking") else "prose" if hint.startswith("the ")
                        else "xml" if hint.startswith("<") else "cli-or-flag")
                kinds[kind] = kinds.get(kind, 0) + 1
        print("audit_hits hints per pattern:", json.dumps(kinds, sort_keys=True))
        for kind in ("assign", "block", "phrase", "bearer", "basic", "next-line", "random", "cookie", "prose", "xml", "cli-or-flag"):
            self.assertGreater(kinds.get(kind, 0), 5, kind)

    def test_handmade(self):
        pw = "Zq81" + "xy9w" + "Kd"
        K = "\u212a"      # the Kelvin sign: matches k under IGNORECASE
        cases = [(f"password={pw} and -p {pw} and token={pw}".encode(), "text/plain"),        # one value, three patterns: the first hint stays
                 (json.dumps({"id": f"password={pw}", "name": [f"token={pw}"], "x": [f"secret={pw}", {"data": f"secret={pw}"}]}).encode(), "application/json"),
                 (b'{"id": "password=Abcdef12", "id": "pwd=Qwerty987"}', "application/json"),
                 (b'{"a": ["secret=Qwerty987", 12, null, "short"], "model": ["secret=Qwerty988"]}', ""),
                 (f"api_{K}ey = {pw}\nse{K}ret: {pw}x".encode(), "text/plain"),
                 (f"<add key='my_pass\ud800word' value='{pw}'/>".encode("utf-8", "surrogatepass"), "application/xml"),
                 (f"password=%41{pw}%0Apwd={pw}+x&a=b".encode(), "text/plain"),
                 (f"password=%41{pw}%0Apwd={pw}+x&a=b%zz".encode(), "application/x-www-form-urlencoded"),
                 (b"\xff\xfe password=Qwerty987", "application/octet-stream"),
                 (b"\xff\xfe password=Qwerty987", "multipart/mixed; boundary=x"),
                 (b"", ""), (b"{}", "application/json"), (b"[]", ""), (b'"password=Qwerty987"', ""), (b"12345678", ""), (b'{"a": 1e400}', ""),
                 (("x" * 70 + "=" + "Ab1" * 12).encode(), ""), (("A1" + "b2" * 30 + " " + "Cd3" * 10).encode(), "")]
        seen, refused = self.run_all([type("C", (), {"id": f"handmade:{i}", "body": b, "content_type": c}) for i, (b, c) in enumerate(cases)])
        self.assertEqual(refused, [])

    def test_python_raising_multipart_header_is_refused(self):
        """Python's texts_of raises IndexError on these headers and audit_texts would fall back to
        a plain view; Rust does not read them, so audit_hits raises (a refusal) and the proxy scans
        with Python. A same-name plain parameter first makes Python read the header normally
        (reviewer's cases): Rust refuses those too, instead of guessing."""
        body = b"--b\r\n\r\npass" + b"word=x7Kd9wQ2\r\n--b--\r\n"
        cases = ExtractParity.RAISING + ["multipart/mixed; boundary=b; a=1; a*=\"''\"", "multipart/mixed; boundary=\"b\"; boundary*=\"''\"",
                                         "multipart/mixed; a=1; boundary=b; a*=\"x'\"", "multipart/mixed; boundary=b; a=\"1\"; a*=\"'\"",
                                         "multipart/mixed; boundary=b; A=1; a*=\"''\""]
        for ct in cases:
            self.python(body, ct)        # Python itself answers
            for raw in (body, body + b"\xff"):
                with self.assertRaises(ValueError, msg=ct) as got:
                    self.rust(raw, ct)
                self.assertNotIsInstance(got.exception, self.p.PythonRaises, ct)

    def test_no_certain_raise_site_is_reachable_from_a_body(self):
        """The fallback path of audit_texts (Raises caught, plain view) needs a multipart part
        that makes Python raise: its base64 payload that fails to decode, or a decoded payload
        that was never set. Neither can be built from a body (tried: empty and truncated base64
        parts, message/* parts with a transfer encoding), so that path is covered only by the unit
        test in loose.rs on the error kinds."""
        body = b"--b\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b--\r\n"
        self.assertEqual(self.rust(body, "multipart/mixed; boundary=b"), self.python(body, "multipart/mixed; boundary=b"))

    def test_multipart_outside_the_grammar_is_refused(self):
        """A header Rust does not read is not a Python exception: audit_hits raises, never a
        plain view."""
        pw = "Zq81" + "xy9w" + "Kd"
        raw = f"--b\r\n\r\npassword={pw}\r\n--b--\r\n".encode()
        for ct in ("multipart/mixed; boundary=(c)b", "multipart/mixed; boundary=b; x=y\\z", "multipart/mixed; boundary=b; a*0*=utf-8''x",
                   "multipart/mixed; boundary=b; a*=\"'x\"", "multipart/mixed; boundary=b; x==?utf-8?q?x?="):
            self.python(raw, ct)        # Python reads it
            with self.assertRaises(ValueError, msg=ct) as got:
                self.rust(raw, ct)
            self.assertNotIsInstance(got.exception, self.p.PythonRaises, ct)
        deep = b"".join(f"--b{i}\r\nContent-Type: multipart/mixed; boundary=b{i + 1}\r\n\r\n".encode() for i in range(400))
        with self.assertRaises(ValueError) as got:
            self.rust(deep, "multipart/mixed; boundary=b0")
        self.assertNotIsInstance(got.exception, self.p.PythonRaises)

    def test_a_regex_refusal_is_an_error_and_is_not_cached(self):
        """A text with a lone surrogate and a real U+10F800 is outside what the regex engine
        guarantees: audit_hits raises (a refusal, not a Python exception) every time."""
        body = json.dumps({"t": "password=Zq81xy9wKd \udc80 \U0010f800 more"}).encode()
        dlp._AUDIT_CACHE.clear()
        self.assertTrue(self.python(body, ""))
        for _ in range(3):
            with self.assertRaises(ValueError) as got:
                self.rust(body, "")
            self.assertNotIsInstance(got.exception, self.p.PythonRaises)

    def test_entropy_is_python_to_the_last_bit(self):
        rng = random.Random(23)
        alphabets = [string.ascii_letters + string.digits, "ab", "abc012_-", string.printable, "\u1230\u1231\u1232a", "a\ud800\udc80b", string.ascii_lowercase]
        for n in range(4000):
            abc = rng.choice(alphabets)
            t = "".join(rng.choice(abc) for _ in range(rng.randint(1, 160)))
            want = dlp._entropy(t)
            got = self.p.entropy(wtf8(t))
            self.assertEqual(struct.pack("<d", got), struct.pack("<d", want), t)
        for t in ("a", "aa", "ab", "aab", "abcd" * 10, "a" * 100 + "b", "0123456789abcdef" * 4):
            self.assertEqual(struct.pack("<d", self.p.entropy(wtf8(t))), struct.pack("<d", dlp._entropy(t)), t)


def clear_python_presence_caches():
    """Python's matcher, presence and segment caches, and re's own pattern cache."""
    dlp._MATCHER_CACHE.clear()
    dlp._PRESENCE.clear()
    dlp._LAST_SEGMENTS.clear()
    re.purge()


class PresenceParity(unittest.TestCase):
    """The value matcher (_matcher, built from the same pattern text) and the presence
    checks: contains_secret, present_values, present_in_body, present_in_views."""

    _cases = None

    def setUp(self):
        self.p = require_module()._parity

    @staticmethod
    def labels():
        return sorted(dlp.MARKER_LABELS)

    @classmethod
    def cases(cls):
        """(id, body, texts, values): the values are Python's own findings on the case (rules,
        personal data, loose patterns) and the case's listed and learned values; then the
        matcher edge cases, with their texts in a JSON chat body (escaped and not)."""
        if cls._cases is None:
            out = []
            for c in suite_cases() + corpus_cases() + fuzz_cases(61, 300):
                texts = python_texts(c)
                values = set(c.known) | {v for _, v in c.learned}
                values |= {v for _, v in dlp.fallback_scan(texts)} | {v for _, v in dlp.pii_scan(texts, dlp.PII_RULES, ())}
                try:
                    values |= {v for _, v in dlp.audit_hits(c.body, c.content_type)}
                except Exception:       # noqa: BLE001  (a body Python cannot read: no loose values)
                    pass
                out.append((c.id, c.body, texts, values))
            for cid, texts, values in matcher_edge_cases():
                for ascii_ in (True, False):
                    body = json.dumps({"messages": [{"role": "user", "content": t} for t in texts]}, ensure_ascii=ascii_)
                    out.append((f"edge:{cid}:{ascii_}", body.encode("utf-8", "surrogatepass"), texts, set(values)))
            cls._cases = out
        return cls._cases

    @staticmethod
    def py_finditer(rx, text, as_bytes):
        out = []
        for m in rx.finditer(text):
            start = m.start() if as_bytes else len(wtf8(text[:m.start()]))
            out.append((start, *[None if g is None else g if as_bytes else wtf8(g) for g in m.groups()]))
        return out

    def rust_finditer(self, split, as_bytes, find_all, markers_first, text, labels=None):
        enc = dlp._utf8 if as_bytes else wtf8
        numbers, short, long = ([enc(v) for v in vs] for vs in split)
        got = self.p.matcher_finditer(numbers, short, long, as_bytes, find_all, markers_first, labels or self.labels(), text)
        return [(s, *[None if g is None else bytes(g) for g in gs]) for s, *gs in got]

    def check_matcher(self, cid, values, texts, bodies):
        """Pattern text and every match, both modes, with and without find_all and markers_first."""
        split = dlp._split(set(values))
        for as_bytes, subjects in ((False, texts), (True, bodies)):
            enc = dlp._utf8 if as_bytes else wtf8
            for find_all in (False, True):
                for markers_first in (False, True):
                    rx = dlp._matcher(*split, as_bytes=as_bytes, find_all=find_all, markers_first=markers_first)
                    want = rx.pattern if as_bytes else wtf8(rx.pattern)
                    got = self.p.matcher_pattern(*([enc(v) for v in vs] for vs in split), as_bytes, find_all, markers_first, self.labels())
                    self.assertEqual(bytes(got), want, (cid, as_bytes, find_all, markers_first))
                    for s in subjects:
                        self.assertEqual(self.rust_finditer(split, as_bytes, find_all, markers_first, s if as_bytes else wtf8(s)),
                                         self.py_finditer(rx, s, as_bytes), (cid, as_bytes, find_all, markers_first, s[:200]))

    def check_presence(self, cid, body, texts, values):
        raw_texts, raw_values, labels = [wtf8(t) for t in texts], [wtf8(v) for v in values], self.labels()
        want = sorted(wtf8(v) for v in dlp.present_values(texts, values))
        for _ in range(2):      # the second run is answered from the matcher cache
            self.assertEqual(sorted(map(bytes, self.p.present_values(raw_texts, raw_values, labels))), want, cid)
        forms = sorted({f for v in values for f in dlp.encodings(v)})
        want = sorted(dlp.present_in_body(body, forms))
        for _ in range(2):      # the second run is answered from the presence cache
            self.assertEqual(sorted(map(bytes, self.p.present_in_body(body, forms, labels))), want, cid)
        for views in (texts, [dlp._without_markers(t, dlp.MARKER_LABELS) for t in texts]):
            want = sorted(wtf8(v) for v in dlp.present_in_views(views, values))
            for _ in range(2):
                self.assertEqual(sorted(map(bytes, self.p.present_in_views([wtf8(v) for v in views], raw_values, labels))), want, cid)

    def test_contains_secret(self):
        n = 0
        for cid, _body, texts, values in self.cases():
            for v in values:
                for t in texts:
                    want = dlp.contains_secret(t, v)
                    n += want
                    self.assertEqual(self.p.contains_secret(wtf8(t), wtf8(v)), want, (cid, v, t[:200]))
        self.assertGreater(n, 1000)

    def test_present_values(self):
        n = 0
        for cid, _body, texts, values in self.cases():
            want = sorted(wtf8(v) for v in dlp.present_values(texts, values))
            n += len(want)
            for _ in range(2):
                got = sorted(map(bytes, self.p.present_values([wtf8(t) for t in texts], [wtf8(v) for v in values], self.labels())))
                self.assertEqual(got, want, cid)
        self.assertGreater(n, 1000)

    def test_present_in_body(self):
        n = 0
        for cid, body, _texts, values in self.cases():
            forms = sorted({f for v in values for f in dlp.encodings(v)})
            want = sorted(dlp.present_in_body(body, forms))
            n += len(want)
            for _ in range(2):
                self.assertEqual(sorted(map(bytes, self.p.present_in_body(body, forms, self.labels()))), want, cid)
        self.assertGreater(n, 1000)

    def test_present_in_views(self):
        n = 0
        for cid, _body, texts, values in self.cases():
            for views in (texts, [dlp._without_markers(t, dlp.MARKER_LABELS) for t in texts]):
                want = sorted(wtf8(v) for v in dlp.present_in_views(views, values))
                n += len(want)
                for _ in range(2):
                    got = sorted(map(bytes, self.p.present_in_views([wtf8(v) for v in views], [wtf8(v) for v in values], self.labels())))
                    self.assertEqual(got, want, cid)
        self.assertGreater(n, 1000)

    def test_matcher_edges(self):
        for cid, texts, values in matcher_edge_cases():
            bodies = [json.dumps({"messages": [{"content": t} for t in texts]}, ensure_ascii=a).encode("utf-8", "surrogatepass")
                      for a in (True, False)] + [dlp._utf8(t) for t in texts]
            self.check_matcher(cid, values, texts, bodies)
            for body in bodies:
                self.check_presence(cid, body, texts, set(values))

    def test_matcher_fuzz(self):
        """Values from a small alphabet (many prefixes of each other, boundaries, specials,
        lone surrogates, Ethiopic), texts made of them, markers and JSON escapes: every match,
        both modes, every option."""
        r = random.Random(14)
        abc = ["a", "b", "1", "2", " ", "-", ".", "_", "\\", '"', "[", "]", ":", "ሰ", "\ud800", "\udc80", "é", "\n"]
        marks = [f"{M}known-secret]", f"{M}known-secret:3f9a]", f"{M}token-like]", f"{M}nope]"]
        matched = 0
        for i in range(400):
            values = {"".join(r.choice(abc) for _ in range(r.randint(1, 10))) for _ in range(r.randint(1, 12))}
            values |= {"".join(r.choice("1234567890 -") for _ in range(r.randint(2, 14))).strip(" -") or "12" for _ in range(r.randint(0, 4))}
            vs = sorted(values)
            parts = [r.choice(vs) if r.random() < .4 else r.choice(marks) if r.random() < .1 else r.choice(abc) for _ in range(r.randint(0, 30))]
            text = "".join(parts)
            split = dlp._split(values)
            body = json.dumps(text).encode("utf-8", "surrogatepass")
            for as_bytes, subject in ((False, text), (True, dlp._utf8(text)), (True, body)):
                for find_all, markers_first in ((False, False), (False, True), (True, False), (True, True)):
                    rx = dlp._matcher(*split, as_bytes=as_bytes, find_all=find_all, markers_first=markers_first)
                    want = self.py_finditer(rx, subject, as_bytes)
                    matched += len(want)
                    got = self.rust_finditer(split, as_bytes, find_all, markers_first, subject if as_bytes else wtf8(subject))
                    self.assertEqual(got, want, (i, vs, subject, as_bytes, find_all, markers_first))
        self.assertGreater(matched, 5000)

    def test_deep_prefix_chains(self):
        """Values that are prefixes of each other nest one group per level (two when each
        level also branches). 130 levels match like Python; deeper than the engines compile
        is refused (ValueError, never PythonRaises), never a crash or an empty answer."""
        for n in (130, 390):
            for branch in (False, True):
                if branch and n > 200:
                    continue        # two groups per level: Python itself stops near 246 levels
                values = ["a" * k for k in range(1, n + 1)] + (["a" * k + "b" for k in range(n)] if branch else [])
                texts = [" ".join(["a" * 60, "a" * 125 + "b", "a" * n, "x"])]
                want = sorted(wtf8(v) for v in dlp.present_values(texts, values))
                self.assertGreater(len(want), 50)
                got = sorted(map(bytes, self.p.present_values([wtf8(t) for t in texts], [wtf8(v) for v in values], self.labels())))
                self.assertEqual(got, want, (n, branch))
                split = dlp._split(set(values))
                self.assertEqual(self.rust_finditer(split, False, False, False, wtf8(texts[0])),
                                 self.py_finditer(dlp._matcher(*split, as_bytes=False), texts[0], False), (n, branch))
        for n in (420, 5000):
            values = [wtf8("a" * k) for k in range(1, n + 1)]
            with self.assertRaises(ValueError) as got:
                self.p.present_values([wtf8("a" * 50)], values, self.labels())
            self.assertNotIsInstance(got.exception, self.p.PythonRaises)

    def test_matcher_pattern_text_on_every_case(self):
        """The pattern text equals Python's for every case's values (both modes, every option)."""
        for cid, body, texts, values in self.cases():
            split = dlp._split(set(values))
            for as_bytes in (False, True):
                enc = dlp._utf8 if as_bytes else wtf8
                for find_all, markers_first in ((False, False), (False, True), (True, False)):
                    rx = dlp._matcher(*split, as_bytes=as_bytes, find_all=find_all, markers_first=markers_first)
                    got = self.p.matcher_pattern(*([enc(v) for v in vs] for vs in split), as_bytes, find_all, markers_first, self.labels())
                    self.assertEqual(bytes(got), rx.pattern if as_bytes else wtf8(rx.pattern), cid)

    def test_matcher_replace_pass_on_every_body(self):
        """The matches replace_all's passes take (bytes, no find_all, markers first after
        the first pass) on every case's body, for the encodings of its values."""
        for cid, body, texts, values in self.cases():
            if not values:
                continue
            forms = {f.decode("utf-8", "surrogateescape") for v in values for f in dlp.encodings(v)}
            split = dlp._split(forms)
            for markers_first in (False, True):
                rx = dlp._matcher(*split, as_bytes=True, markers_first=markers_first)
                self.assertEqual(self.rust_finditer(split, True, False, markers_first, body), self.py_finditer(rx, body, True), cid)

    def test_segments(self):
        bodies = [b for _, b, _, _ in self.cases()] + [b"", b"  ", b" {", b'["a\\\\', b'["a\\', b'{"a": "b\\"c"', b'[ "x" ] tail', b'x{"a"}', b'\x0b[1]', b'\xa0[1]']
        for body in bodies:
            got = self.p.segments(body)
            self.assertEqual(None if got is None else [tuple(s) for s in got], dlp._segments(body), body[:200])

    def test_substrings_in(self):
        """At or below 24 forms a plain substring loop, above it the matcher; forms inside a
        longer form found at the same position are checked one by one. And _present_anywhere
        (always the matcher)."""
        r = random.Random(12)
        for i in range(300):
            abc = r.choice(["ab", "abc", string.ascii_lowercase, "aሰ\ud800b"])
            text = "".join(r.choice(abc) for _ in range(r.randint(0, 80)))
            forms = {"".join(r.choice(abc) for _ in range(r.randint(1, 6))) for _ in range(r.choice((3, 24, 25, 60)))}
            for as_bytes in (False, True):
                t = dlp._utf8(text) if as_bytes else text
                fs = {dlp._utf8(f) for f in forms} if as_bytes else forms
                want = sorted(f if as_bytes else wtf8(f) for f in dlp._substrings_in(t, fs))
                got = sorted(map(bytes, self.p.substrings_in(t if as_bytes else wtf8(t), [f if as_bytes else wtf8(f) for f in fs], as_bytes, self.labels())))
                self.assertEqual(got, want, (text, sorted(forms), as_bytes))
            want = sorted(wtf8(f) for f in dlp._present_anywhere(text, forms))
            got = sorted(map(bytes, self.p.present_anywhere(wtf8(text), [wtf8(f) for f in forms], self.labels())))
            self.assertEqual(got, want, (text, sorted(forms)))

    def test_presence_cache_with_changing_forms(self):
        """A piece seen before with other forms: only the forms not checked yet are looked for,
        and the result still equals Python's whatever the cache holds."""
        r = random.Random(13)
        vals = [f"{w}{r.randint(10, 99)}" for w in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot")]
        vals += ["".join(r.choice(string.ascii_letters) for _ in range(10)) for _ in range(40)]
        body = json.dumps({"messages": [{"content": " ".join(r.sample(vals, 8))} for _ in range(30)]}).encode()
        views = dlp.texts_of(body, "application/json")
        self.p.clear_presence_caches()
        for k in range(12):
            vs = r.sample(vals, r.randint(0, len(vals)))
            forms = sorted({dlp._utf8(v) for v in vs})
            self.assertEqual(sorted(map(bytes, self.p.present_in_body(body, forms, self.labels()))),
                             sorted(dlp.present_in_body(body, forms)), k)
            self.assertEqual(sorted(map(bytes, self.p.present_in_views([wtf8(v) for v in views], [wtf8(v) for v in vs], self.labels()))),
                             sorted(wtf8(v) for v in dlp.present_in_views(views, vs)), k)

    def test_labels_are_part_of_the_matcher(self):
        """A label added since a matcher was built gives a new matcher (markers of it are skipped)."""
        v = "ab" + "cd" + "ef" + "gh" + "ij"
        text = wtf8(f"{M}brand-new-rule]{v}")
        self.assertEqual(self.rust_finditer(([], [], [v]), False, False, False, text), [(len(text) - len(v), wtf8(v), None, None, None)])
        got = self.rust_finditer(([], [], [v]), False, False, False, text, self.labels() + ["brand-new-rule"])
        self.assertEqual(got, [(0, None, wtf8(f"{M}brand-new-rule]"), None, None), (len(text) - len(v), wtf8(v), None, None, None)])

    def test_five_thousand_values_compile(self):
        """5,000 values in one pattern compile (PCRE2 with LINK_SIZE=4), and match like Python."""
        _cid, texts, values = matcher_edge_cases()[-1]
        self.assertEqual(len(values), 5000)
        split = dlp._split(set(values))
        clear_python_presence_caches()
        t = time.perf_counter()
        rx = dlp._matcher(*split, as_bytes=False, find_all=True)
        py_t = time.perf_counter() - t
        self.p.clear_presence_caches()
        t = time.perf_counter()
        got = self.rust_finditer(split, False, True, False, b"")
        rs_t = time.perf_counter() - t
        print(f"5,000-value matcher compile: python {py_t:.3f}s rust {rs_t:.3f}s (pattern {len(rx.pattern):,} chars)")
        self.assertEqual(got, [])
        for text in texts:
            self.assertEqual(self.rust_finditer(split, False, True, False, wtf8(text)), self.py_finditer(rx, text, False))
        self.assertLessEqual(rs_t, 2 * py_t + 0.5)

    def test_refused_not_raised(self):
        """A text with a lone surrogate and a value naming U+10F800..U+10FFFF: the regex engine
        cannot promise Python's answer, so Rust refuses (ValueError, never PythonRaises)."""
        values = [wtf8("ab\U0010f800cdefgh"), wtf8("x1")]
        for call in (lambda: self.p.present_values([wtf8("q \udc80 ab\U0010f800cdefgh")], values, self.labels()),
                     lambda: self.p.present_in_views([wtf8("q \udc80 x1 ab\U0010f800cdefgh")], values + [wtf8(str(i)) for i in range(30)], self.labels())):
            with self.assertRaises(ValueError) as got:
                call()
            self.assertNotIsInstance(got.exception, self.p.PythonRaises)
        # without a lone surrogate, plane 16 is matched exactly
        self.assertEqual(sorted(map(bytes, self.p.present_values([wtf8("q ab\U0010f800cdefgh x1")], values, self.labels()))),
                         sorted(wtf8(v) for v in dlp.present_values(["q ab\U0010f800cdefgh x1"], [from_wtf8(v) for v in values])))


def clear_python_replace_caches():
    """Python's presence caches and its cache of rewritten pieces."""
    clear_python_presence_caches()
    dlp._SEG_DONE.clear()
    dlp._seg_bytes = 0


class ReplaceParity(unittest.TestCase):
    """replace_all: every encoding of each finding replaced in the raw body, byte for byte as
    Python does it, with the same counts, marker ids off and on. Each call is made twice: the
    second is answered from the caches (pieces, presence, matchers)."""

    _found = None

    def setUp(self):
        self.p = require_module()._parity

    @classmethod
    def found_cases(cls):
        """(id, body, hits): Python's own findings for each case (redact's found list), in
        the order _redact passes them to replace_all."""
        if cls._found is None:
            out = []
            with use_parity_key():
                for c in suite_cases() + corpus_cases() + fuzz_cases(61, 300):
                    if c.media_text:
                        continue
                    r = python_result(c)
                    if isinstance(r, Exception) or not r.found:
                        continue
                    out.append((c.id, c.body, dlp._by_length(set(r.found))))
            cls._found = out
        return cls._found

    def check(self, cid, body, hits):
        """Python and Rust on one body, marker ids off and on; the number of replacements."""
        raw_hits = [(r, wtf8(v)) for r, v in hits]
        n = 0
        for ids in (False, True):
            for k in range(2):
                with use_parity_key(ids):
                    counts = Counter()
                    want = dlp.replace_all(body, hits, counts)
                    labels = sorted(dlp.MARKER_LABELS)
                got, got_counts = self.p.replace_all(PARITY_KEY, ids, body, raw_hits, labels)
                self.assertEqual(bytes(got), want, (cid, ids, k, body[:300]))
                self.assertEqual(got_counts, dict(counts), (cid, ids, k))
                n += sum(counts.values())
        return n

    def test_replace_all_cases(self):
        n = 0
        for cid, body, hits in self.found_cases():
            n += self.check(cid, body, hits)
        self.assertGreater(n, 1000)

    def test_a_short_values_cached_piece_is_not_reused_for_a_long_value(self):
        """A form that is a short value's (a whole word) and then a long value's (anywhere): the
        second call redacts on both engines, with the caches warm from the first."""
        raw = "a" + "+" + "b" + "/" + "c"
        form = dlp.quote(raw, safe="")
        body = f"see x{form}x here".encode()
        self.p.clear_replace_caches()
        dlp._SEG_DONE.clear()
        results = []
        with use_parity_key(False):
            for value in (raw, form):
                counts = Counter()
                want = dlp.replace_all(body, [("password-like", value)], counts)
                got, got_counts = self.p.replace_all(PARITY_KEY, False, body, [("password-like", wtf8(value))],
                                                     sorted(dlp.MARKER_LABELS))
                self.assertEqual(bytes(got), want, value)
                self.assertEqual(got_counts, dict(counts), value)
                results.append((want, dict(counts)))
        self.assertEqual(results[0][1], {})
        self.assertIn("password-like", results[1][1])
        self.assertNotIn(form.encode(), results[1][0])

    def test_replace_all_edges(self):
        n = 0
        for cid, bodies, hits in replace_edge_cases():
            for i, body in enumerate(bodies):
                n += self.check(f"{cid}:{i}", body, hits)
        self.assertGreater(n, 1000)

    def test_replace_all_fuzz(self):
        """Values from a small alphabet (prefixes of each other, quotes, backslashes, Ethiopic,
        surrogates, digits with dashes), written back to back and next to markers, in JSON
        bodies (escaped and not), plain text and forms."""
        r = random.Random(15)
        abc = ["a", "b", "1", "2", " ", "-", ".", "_", "\\", '"', "[", "]", ":", "ሰ", "\ud800", "\udc80",
               "\U0001F600", "é", "\n", "/", "%", "+"]
        marks = [f"{M}known-secret]", f"{M}known-secret:3f9a]", f"{M}token-like]", f"{M}nope]"]
        n = 0
        for i in range(300):
            values = {"".join(r.choice(abc) for _ in range(r.randint(1, 10))) for _ in range(r.randint(1, 8))}
            values |= {"".join(r.choice("0123456789 -") for _ in range(r.randint(2, 14))).strip(" -") or "12"
                       for _ in range(r.randint(0, 3))}
            vs = sorted(values)
            hits = dlp._by_length({(r.choice(("known-secret", "token-like", "fayda-fin-uin")), v) for v in vs})
            texts = ["".join(r.choice(vs) if r.random() < .4 else r.choice(marks) if r.random() < .1 else r.choice(abc)
                             for _ in range(r.randint(0, 30))) for _ in range(r.randint(1, 3))]
            bodies = [json.dumps({"messages": texts, "n": [int(v) for v in vs if v.isdigit()]}, ensure_ascii=a)
                      .encode("utf-8", "surrogatepass") for a in (True, False)]
            bodies += [dlp._utf8(" ".join(texts)), "&".join("q=" + quote_plus(dlp._utf8(t)) for t in texts).encode()]
            for j, body in enumerate(bodies):
                n += self.check(f"fuzz:{i}:{j}", body, hits)
        self.assertGreater(n, 3000)

    def test_encodings(self):
        """encodings(value): the forms of a value in a raw body."""
        values = ["a", 'a"b\\c\n\t\x01\x7f', "éአ\U0001F600", "\ud83d", "\udc80x", "a b+c/d%e", "𐂀"]
        for v in values:
            self.assertEqual(sorted(map(bytes, self.p.encodings(wtf8(v)))), sorted(set(dlp.encodings(v))), v)

    def test_plane16_next_to_a_surrogate_is_exact(self):
        """The replacement matches raw bytes (a lone surrogate is three bytes like any other),
        so a value naming plane 16 next to a lone surrogate is replaced exactly as Python does:
        the text-mode refusal (R19) does not arise here."""
        body = wtf8("q \udc80 ab\U0010f800cdefgh x1")
        hits = [("known-secret", "ab\U0010f800cdefgh"), ("known-secret", "x1")]
        n = self.check("plane 16", body, hits)
        self.assertEqual(n, 8)

    def test_refused_not_raised(self):
        """Values nested deeper than the regex engines compile: refused (ValueError, never
        PythonRaises), never a body."""
        values = ["a" * k for k in range(1, 421)]
        body = json.dumps({"t": " ".join(values[::50])}).encode()
        hits = [(r, wtf8(v)) for r, v in dlp._by_length({("known-secret", v) for v in values})]
        with self.assertRaises(ValueError) as got:
            self.p.replace_all(PARITY_KEY, False, body, hits, sorted(dlp.MARKER_LABELS))
        self.assertNotIsInstance(got.exception, self.p.PythonRaises)


class RedactParity(unittest.TestCase):
    """The whole redaction (Engine.redact, its images read by the same OCR stand-in) against
    Python's redact(): the same cleaned bytes, counts, notes, findings, loose findings and
    marker labels, or an engine error (RuntimeError) where Python raises."""

    def setUp(self):
        self.mod = require_module()
        self.key = PARITY_KEY
        keeper = use_parity_key()
        keeper.__enter__()
        self.addCleanup(keeper.__exit__, None, None, None)

    def engine(self, ids, threads=2, budget=1 << 30, cmd=None, **kw):
        return self.mod.Engine(self.key, ids, cmd or GitleaksParity.CMD, threads, budget, **kw)

    def compare(self, cases, eng, cmd=None):
        """Every case through both engines (Rust first, from the same marker labels); the
        mismatches, as (case id, what differs)."""
        cmd = cmd or GitleaksParity.CMD
        bad = []
        for case in cases:
            if case.id in KNOWN_DIVERGENCES:
                continue
            labels = sorted(dlp.MARKER_LABELS)
            try:
                got = rust_outcome(case, eng, cmd, labels)
            except RuntimeError as e:
                got = e
            want = python_result(case, cmd)
            if isinstance(want, Exception):
                if not isinstance(got, RuntimeError):
                    bad.append((case.id, f"Python raised {want!r}, Rust did not"))
            elif isinstance(got, Exception):
                bad.append((case.id, f"engine error: {got}"))
            elif got != want:
                bad.append((case.id, got.diff(want)))
        return bad

    def test_every_case_both_marker_modes(self):
        cases = (suite_cases() + corpus_cases() + fuzz_cases(51, int(os.environ.get("AI_DLP_FUZZ_N", 500)))
                 + media_cases() + rebuild_cases())
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            bad = self.compare(cases, self.engine(ids))
            self.assertEqual(bad, [], f"marker ids {ids}: {len(bad)} of {len(cases)} differ")

    def test_string_of_many_escapes(self):
        """JSON strings of 300,000 and 600,000 escapes, with a listed value elsewhere in the
        body: finding the string literals takes `_STR_LITERAL` one backtracking frame per
        escape, more than the 8 MiB JIT stack (about 210,000; it used to be an engine error,
        and Python scanned). The match is run again with a deeper stack: the same result as
        Python's, no engine error."""
        rng = random.Random(14)
        number = "4" + "".join(rng.choice(string.digits) for _ in range(9))
        cases = []
        for unit in ("ab\n", 'cd"', "e\u0001"):
            body = json.dumps({"messages": [{"role": "user", "content": unit * 600_000}], "n": int(number)}).encode()
            cases.append(dlp_case(f"escapes:{unit!r}", body, "application/json", known=(number,)))
        value = "Wq" + uuid.uuid4().hex[:10]
        cases.append(dlp_case("escapes:string", b'{"a": "' + b"\\n" * 300_000 + b'", "b": "' + value.encode() + b'"}',
                              "application/json", known=(value,)))
        bad = self.compare(cases, self.engine(False))
        self.assertEqual(bad, [])
        self.assertTrue(all(c.known[0].encode() not in python_outcome(c, GitleaksParity.CMD).cleaned for c in cases))

    def test_media_cases_remove_what_they_should(self):
        """The media cases are not vacuous: images and PDFs are removed, one way or another."""
        notes = []
        for case in media_cases():
            notes += python_outcome(case, GitleaksParity.CMD).notes
        self.assertGreaterEqual(sum("removed an image/PDF" in n for n in notes), 6, notes)

    def test_rebuild_cases_rebuild(self):
        """The rebuild cases are not vacuous: Python rebuilds each of them, by each way."""
        calls = Counter()
        saved = {n: getattr(dlp, n) for n in ("_rebuild_json", "_rebuild_form", "_rebuild_multipart", "_scrub")}

        def counted(name):
            def f(*a, **k):
                calls[name] += 1
                return saved[name](*a, **k)
            return f
        for n in saved:
            setattr(dlp, n, counted(n))
        try:
            for case in rebuild_cases():
                python_outcome(case, GitleaksParity.CMD)
        finally:
            for n, f in saved.items():
                setattr(dlp, n, f)
        self.assertTrue(all(calls[n] for n in saved), calls)

    def test_half_surrogate_and_invalid_utf8_parity(self):
        marker = M + "password-like:d28d]"
        value = "Vq" + uuid.uuid4().hex[:10]
        bodies = [(b'{"t":"key ' + b'\\ud83d' + b' AKIA"}', "application/json"),
                  (b"password=" + marker.encode() + b" next", "text/plain"),
                  (b"\xc3(" * 50 + b" token=abc", ""),
                  (b"\xed\xa0\x80 and \xed\xb2\x80 and \xff", "text/plain"),
                  (b"%ff%fe+x%e1%88%b0 %zz %", "application/x-www-form-urlencoded")]
        cases = []
        for i, (body, ctype) in enumerate(bodies):
            with_value = body[:-2] + b" " + value.encode() + body[-2:] if ctype == "application/json" else \
                body + b" " + value.encode()
            cases += [dlp_case(f"odd:{i}", body, ctype), dlp_case(f"odd:{i}:listed", with_value, ctype, known=(value,))]
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            self.assertEqual(self.compare(cases, self.engine(ids)), [])

    def test_concurrent_equals_serial(self):
        eng = self.engine(True, threads=6)
        dlp.MARKER_IDS = True
        cases = fuzz_cases(52, 200)
        labels = sorted(dlp.MARKER_LABELS)
        serial = [rust_outcome(c, eng, labels=labels) for c in cases]
        with ThreadPoolExecutor(16) as ex:
            parallel = list(ex.map(lambda c: rust_outcome(c, eng, labels=labels), cases * 3))
        self.assertEqual(parallel, serial * 3)

    def test_deep_nesting_raises(self):
        """A body the engine declines by design raises Refused, a RuntimeError, from both calls."""
        self.assertTrue(issubclass(self.mod.Refused, RuntimeError))
        with self.assertRaises(self.mod.Refused):
            self.engine(False).redact(b"[" * 1_000_000, b"application/json", [], [], set(), [], [], {}, None, "s", [])
        with self.assertRaises(self.mod.Refused):
            self.engine(False).media_of(b"[" * 1_000_000, b"application/json")

    def test_panic_becomes_runtime_error(self):
        """An engine failure (a panic) is a plain RuntimeError, never Refused."""
        eng = self.engine(False)
        with self.assertRaisesRegex(RuntimeError, "engine panic") as got:
            self.mod._parity.panic_in_pool(eng)
        self.assertNotIsInstance(got.exception, self.mod.Refused)
        # the pool's threads survive it
        out = eng.redact(b"hello there", b"text/plain", [], [], set(), [], [], {}, None, "s", [])
        self.assertEqual(out["cleaned"], b"hello there")

    def stand_in(self, body):
        """A python script run as gitleaks; `a` is its argv, `data` its input, `report` the report path."""
        folder = Path(tempfile.mkdtemp())
        script = folder / "stand_in.py"
        script.write_text("import sys, json, re\ndata = sys.stdin.buffer.read().decode('utf-8', 'surrogateescape')\n"
                          "a = sys.argv\nreport = a[a.index('--report-path') + 1]\n" + body)
        self.addCleanup(lambda: (script.unlink(), folder.rmdir()))
        return [sys.executable, str(script)]

    def test_gitleaks_failure_uses_the_built_in_rules(self):
        """gitleaks exiting non-zero is Python's ScanError: the built-in rules run instead, with
        Python's note and log line."""
        cmd = self.stand_in("print('boom ' * 40, file=sys.stderr)\nsys.exit(7)\n")
        pw = "Kx" + uuid.uuid4().hex[:10] + "9!"
        case = dlp_case("gitleaks-fails", json.dumps({"messages": [{"role": "user", "content": f"db password={pw} ok"}]}).encode(),
                        "application/json")
        labels = sorted(dlp.MARKER_LABELS)
        with self.assertLogs("ai-dlp", "WARNING") as logs:
            got = rust_outcome(case, self.engine(False, cmd=cmd), cmd, labels)
        self.assertIn("ai-dlp: gitleaks failed (gitleaks exited 7: boom", logs.output[0])
        want = python_outcome(case, cmd)
        self.assertEqual(got, want, got.diff(want))
        note = "scanned with ai-dlp's built-in rules (gitleaks failed: " + ("gitleaks exited 7: " + "boom " * 40)[:80] + ")"
        self.assertIn(note, got.notes)
        self.assertIn(pw, [v for _, v in got.found])      # found by the built-in rules

    def test_missing_gitleaks_is_an_engine_error(self):
        cmd = ["/nonexistent/gitleaks-" + uuid.uuid4().hex]
        case = dlp_case("no-gitleaks", b"some text " + uuid.uuid4().hex.encode(), "text/plain")
        with self.assertRaisesRegex(RuntimeError, "gitleaks could not be started"):
            rust_outcome(case, self.engine(False, cmd=cmd), cmd)
        self.assertIsInstance(python_result(case, cmd), OSError)      # Python raises too: the proxy's fallback

    def test_a_new_rule_label_counts_from_the_update_on(self):
        """MARKER_LABELS grows by the rules found, before the findings are filtered: a marker
        of a rule first seen in this request is "own" (left alone), as in Python."""
        rule = "rule-" + uuid.uuid4().hex[:8]
        self.assertNotIn(rule, dlp.MARKER_LABELS)
        cmd = self.stand_in(
            f"rule = {rule!r}\nfound = []\n"
            "for m in re.finditer(r'tok_[A-Za-z0-9]{20}', data):\n"
            "    found.append({'RuleID': rule, 'Secret': m.group(0), 'Match': m.group(0)})\n"
            "for m in re.finditer(re.escape('[' + 'REDACTED:' + rule + ']'), data):\n"
            "    found.append({'RuleID': rule, 'Secret': m.group(0), 'Match': m.group(0)})\n"
            "open(report, 'w').write(json.dumps(found))\n")
        tok = "tok_" + uuid.uuid4().hex[:20]
        mark = M + rule + "]"
        body = json.dumps({"messages": [{"role": "user", "content": f"use {tok} as before; it was {mark} last time"}]}).encode()
        case = dlp_case("new-label", body, "application/json")
        labels = sorted(dlp.MARKER_LABELS)
        got = rust_outcome(case, self.engine(False, cmd=cmd), cmd, labels)
        want = python_outcome(case, cmd)
        self.assertEqual(got, want, got.diff(want))
        self.assertIn(rule, got.labels)
        self.assertIn(mark.encode(), got.cleaned)        # the marker was "own": not redacted again
        self.assertNotIn(tok.encode(), got.cleaned)

    def test_int_max_str_digits_is_python_s(self):
        """A JSON body with a 5,000-digit number is not JSON under Python's default limit of
        4300 digits, and is JSON under a limit of 6000: the engine follows the limit it is given."""
        big = "9" * 5000
        case = dlp_case("big-int", ('{"n": ' + big + ', "t": "password=Zz' + uuid.uuid4().hex[:8] + '!"}').encode(),
                        "application/json")
        saved = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, saved)
        for limit in (4300, 6000):
            sys.set_int_max_str_digits(limit)
            dlp.MARKER_IDS = False
            self.assertEqual(self.compare([case], self.engine(False, int_max_str_digits=limit)), [], limit)

    def test_huge_matcher_is_an_engine_error(self):
        """A value matcher too heavy for its cache would be compiled again on every call:
        refused, so Python scans."""
        rng = random.Random(12)
        values = ["".join(rng.choice(string.ascii_letters) for _ in range(25_000)) for _ in range(300)]
        body = json.dumps({"messages": [{"role": "user", "content": values[0][:100]}]}).encode()
        with self.assertRaisesRegex(RuntimeError, "matcher"):
            self.engine(False).redact(body, b"application/json", [wtf8(v) for v in values], [], set(), [], [], {},
                                      None, "s", [])

    def test_long_notes_repeat_as_in_python(self):
        """A note longer than 200 characters is stored cut, so Python adds it again each time
        it is written: by texts_of, again by the loose patterns' texts_of, again by remaining()."""
        ctype = "application/x-" + "a" * 220
        value = "Lp" + uuid.uuid4().hex[:10]
        cases = [dlp_case("long-note", b"\xff\xfe binary " + value.encode() + b" tail", ctype, known=(value,)),
                 dlp_case("long-note-clean", b"\xff\xfe binary words only", ctype)]
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            self.assertEqual(self.compare(cases, self.engine(ids)), [])
        notes = python_outcome(cases[0], GitleaksParity.CMD).notes
        self.assertGreaterEqual(len(notes), 2, notes)
        self.assertEqual(len(set(notes)), 1, notes)

    def test_ocr_notes_follow_those_of_the_body(self):
        """ocr_media's notes come after texts_of's, before gitleaks': an image too large to
        read, next to a binary body part."""
        import base64
        big = b"\x89PNG\r\n\x1a\n" + bytes(dlp.OCR_MAX_BYTES + 10)

        class Refusing:
            available = True
            def cached(self, raw):
                return False
            async def text_of(self, raw):
                raise dlp.ScanError(f"image or PDF of {len(raw) // 1_000_000} MB is too large to check for secrets")
        body = json.dumps({"messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(big).decode()}},
            {"type": "document", "source": {"type": "base64", "media_type": "application/x-thing",
                                            "data": base64.b64encode(b"\xff\xfe odd bytes here").decode()}}]}]}).encode()
        notes, found, loose = [], [], []
        cleaned, counts = asyncio.run(dlp.redact(body, [], dlp.Gitleaks(GitleaksParity.CMD), "application/json",
                                                 Refusing(), notes, found=found, loose=loose))
        eng = self.engine(False)
        media = eng.media_of(body, b"application/json")
        ocr_notes = []
        media_text = asyncio.run(dlp.ocr_media(Refusing(), list(media), ocr_notes))
        reply = eng.redact(body, b"application/json", [], [], set(), sorted(dlp.PII_DEFAULT), [], media_text,
                           None, "s", sorted(dlp.MARKER_LABELS), ocr_notes=[wtf8(n) for n in ocr_notes])
        self.assertEqual(reply["notes"], notes)
        self.assertEqual(len(notes), 2, notes)
        self.assertEqual(reply["cleaned"], cleaned)

    POOL_STATS = ("threads", "threads_peak", "busy", "queued", "in_flight_bytes", "budget", "max_threads")

    def test_stats(self):
        eng = self.engine(False, threads=3)
        eng.redact(b"hello there friend", b"text/plain", [], [], set(), [], [], {}, None, "s", [])
        stats = eng.stats()
        self.assertEqual((stats["threads"], stats["max_threads"]), (1, 3))
        for name in ("matchers", "presence", "pieces", "decoded", "audit", "gitleaks"):
            self.assertIn(f"{name}_entries", stats)
            self.assertIn(f"{name}_bytes", stats)
        self.assertTrue(all(isinstance(v, int) for v in stats.values()))

    def test_stats_has_every_pool_field(self):
        eng = self.engine(False, threads=3, budget=64 << 20)
        stats = eng.stats()
        self.assertEqual({k: stats[k] for k in self.POOL_STATS},
                         {"threads": 1, "threads_peak": 1, "busy": 0, "queued": 0, "in_flight_bytes": 0,
                          "budget": 64 << 20, "max_threads": 3})
        eng.configure(5, 128 << 20)
        stats = eng.stats()
        self.assertEqual((stats["max_threads"], stats["budget"]), (5, 128 << 20))

    def test_budget_bounds_the_scans_in_progress(self):
        """12 concurrent 2 MB requests with a 64 MiB budget (each costs about 11 MiB): the
        scans in progress never cost more than the budget, unless only one runs, and the
        threads go back to one when idle."""
        budget = 64 << 20
        eng = self.engine(False, threads=8, budget=budget, idle_exit_secs=0.5)
        words = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor".split()
        bodies = []
        for i in range(12):
            rng = random.Random(i)
            text = " ".join(rng.choice(words) for _ in range(400_000))
            bodies.append(f"request {i}: {text}"[:2_000_000].encode())
        samples, stop = [], threading.Event()

        def sample():
            while not stop.is_set():
                samples.append(eng.stats())
                time.sleep(0.01)
        sampler = threading.Thread(target=sample)
        sampler.start()
        try:
            with ThreadPoolExecutor(12) as ex:
                replies = list(ex.map(lambda b: eng.redact(b, b"text/plain", [], [], set(), [], [], {}, None, "s", []),
                                      bodies))
        finally:
            stop.set()
            sampler.join()
        self.assertEqual(len(replies), 12)
        over = [s for s in samples if s["in_flight_bytes"] > budget and s["busy"] != 1]
        self.assertEqual(over, [])
        peak = eng.stats()["threads_peak"]
        print(f"12 x 2 MB, 64 MiB budget: {len(samples)} samples, max in_flight_bytes "
              f"{max(s['in_flight_bytes'] for s in samples)}, max busy {max(s['busy'] for s in samples)}, "
              f"threads_peak {peak}")
        self.assertGreaterEqual(max(s["busy"] for s in samples), 2)     # not vacuous: scans overlapped
        self.assertLessEqual(peak, budget // (5 * 2_000_000 + (1 << 20)))
        deadline = time.monotonic() + 10
        while eng.stats()["threads"] > 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(eng.stats()["threads"], 1)

    def test_media_of_is_admitted_by_body_size(self):
        """media_of parses the whole body, as redact does: 12 concurrent 2 MB JSON bodies with
        a 64 MiB budget run at most 5 at a time (each costs about 11 MiB), never all at once
        as small jobs costing 1 MiB each."""
        budget = 64 << 20
        eng = self.engine(False, threads=8, budget=budget)
        bodies = []
        for i in range(12):
            rng = random.Random(i)
            msgs = [{"role": "user", "content": " ".join(rng.choice(("alpha", "beta", "gamma")) for _ in range(300))}
                    for _ in range(1100)]
            bodies.append(json.dumps({"messages": msgs}).encode())
        cost = 5 * min(map(len, bodies)) + (1 << 20)
        samples, stop = [], threading.Event()

        def sample():
            while not stop.is_set():
                samples.append(eng.stats())
                time.sleep(0.002)
        sampler = threading.Thread(target=sample)
        sampler.start()
        try:
            with ThreadPoolExecutor(12) as ex:
                for _ in ex.map(lambda b: eng.media_of(b, b"application/json"), bodies):
                    pass
        finally:
            stop.set()
            sampler.join()
        self.assertGreaterEqual(max(s["in_flight_bytes"] for s in samples), cost)
        self.assertLessEqual(max(s["busy"] for s in samples), budget // cost)
        self.assertEqual([s for s in samples if s["in_flight_bytes"] > budget and s["busy"] != 1], [])

    @slow_perf
    def test_redact_2mb_chat_cold_and_warm(self):
        """A 2 MB chat with secrets of every kind and one lone surrogate, through the whole
        redaction: cold (fresh engine and gitleaks cache, caches cleared on both sides) and warm
        (the same body again). Rust takes at most twice Python's time plus half a second."""
        rng = random.Random(78)
        gen = fuzz_gen(78)
        msgs, size = [], 0
        while size < 2_000_000:
            text = gen.text() if rng.random() < .3 else " ".join(gen.filler() for _ in range(rng.randint(5, 40)))
            msgs.append({"role": rng.choice(("user", "assistant")), "content": text.replace("\ue000", "")})
            size += len(text) + 40
        msgs[len(msgs) // 2]["content"] += " \udc80"
        body = json.dumps({"model": "m", "messages": msgs}).encode()
        case = dlp_case("2mb", body, "application/json", known=tuple(gen.vals[:20]))
        dlp.MARKER_IDS = True
        labels = sorted(dlp.MARKER_LABELS)

        def clear():
            clear_python_presence_caches()
            clear_python_replace_caches()
            dlp._DECODED_CACHE.clear()
            dlp._AUDIT_CACHE.clear()
            p = self.mod._parity
            p.clear_replace_caches()
            p.clear_audit_cache()
            p.clear_decoded_cache()
        clear()
        eng = self.engine(True)
        g = dlp.Gitleaks(GitleaksParity.CMD)
        for run in ("cold", "warm"):
            t = time.perf_counter()
            want = python_outcome(case, g)
            py_t = time.perf_counter() - t
            t = time.perf_counter()
            got = rust_outcome(case, eng, labels=labels)
            rs_t = time.perf_counter() - t
            print(f"redact 2 MB chat, {run}: python {py_t:.3f}s rust {rs_t:.3f}s")
            self.assertEqual(got, want, got.diff(want))
            self.assertLessEqual(rs_t, 2 * py_t + 0.5, run)
        self.assertGreater(sum(want.counts.values()), 20)


def dlp_case(id_, body, ctype, **kw):
    from scan_cases import Case
    return Case(id=id_, body=body, content_type=ctype, **kw)


def fuzz_gen(seed):
    from scan_cases import Gen
    return Gen(f"perf:{seed}")


class PerfParity(unittest.TestCase):
    """Big texts: Rust takes at most twice what Python takes, plus half a second. A text with
    one lone surrogate is not valid UTF-8 for the regex engine, which must not cost
    O(rest of the text) per match."""

    def setUp(self):
        self.p = require_module()._parity
        self.rng = random.Random(77)

    def digits(self, k):
        return "".join(self.rng.choice(string.digits) for _ in range(k))

    def word(self):
        return "".join(self.rng.choice(string.ascii_lowercase) for _ in range(self.rng.randint(3, 9)))

    def phones_and_emails(self, size, sep):
        parts, n = [], 0
        while n < size:
            part = self.rng.choice((lambda: "09" + self.digits(8),
                                    lambda: f"{self.word()}.{self.word()}@mail-{self.word()}.et",
                                    lambda: self.word()))()
            parts.append(part)
            n += len(part) + len(sep)
        return sep.join(parts)

    def timed(self, f):
        t = time.perf_counter()
        out = f()
        return out, time.perf_counter() - t

    def check(self, name, texts, rust, python):
        want, py_t = self.timed(python)
        got, rs_t = self.timed(rust)
        print(f"{name}: python {py_t:.3f}s rust {rs_t:.3f}s")
        self.assertEqual(got, want, name)
        self.assertLessEqual(rs_t, 2 * py_t + 0.5, name)

    def pii(self, name, text):
        raw = [wtf8(text)]
        enabled = sorted(dlp.PII_DEFAULT)
        self.check(name, [text],
                   lambda: sorted((r, bytes(v)) for r, v in self.p.pii_scan(raw, enabled, [])),
                   lambda: sorted((r, wtf8(v)) for r, v in dlp.pii_scan([text], dlp.PII_DEFAULT, ())))

    def test_pii_phones_and_emails_with_a_surrogate(self):
        self.pii("pii 300 KB + surrogate", self.phones_and_emails(300_000, "\n") + "\udc80")
        self.pii("pii 300 KB, surrogate first", "\udc80" + self.phones_and_emails(300_000, " "))

    @slow_perf
    def test_pii_one_long_line(self):
        self.pii("pii 1 MB one line", self.phones_and_emails(1_000_000, " "))
        self.pii("pii 1 MB one line + surrogate", self.phones_and_emails(1_000_000, " ") + "\udc80")

    def test_fallback_scan_big_text(self):
        parts = [f"password={self.word()}{self.digits(3)} " if self.rng.random() < .05
                 else f"https://u:{self.word()}{self.digits(2)}@h.et/ " if self.rng.random() < .05 else self.word() + " "
                 for _ in range(100_000)]
        text = "".join(parts)
        for name, t in (("fallback 1 MB", text), ("fallback 1 MB + surrogate", text + "\udc80")):
            raw = [wtf8(t)]
            self.check(name, [t],
                       lambda: sorted((r, bytes(v)) for r, v in self.p.fallback_scan(raw, [])),
                       lambda: sorted((r, wtf8(v)) for r, v in dlp.fallback_scan([t])))

    def test_audit_hits_one_megabyte_of_settings(self):
        lines = []
        size = 0
        while size < 1_000_000:
            k = self.rng.choice(("password", "api_key", "db_token", "secret", "setting", "name", "region"))
            line = f"{k}_{self.word()} = {self.word()}{self.digits(3)}{self.word().upper()}" if self.rng.random() < .5 else \
                f"{k}: {self.word()} {self.word()} {self.digits(2)}"
            lines.append(line)
            size += len(line) + 1
        text = "\n".join(lines)
        for name, body, ctype in (("audit 1 MB json", json.dumps({"messages": [{"content": text}]}).encode(), "application/json"),
                                  ("audit 1 MB json + surrogate", json.dumps({"messages": [{"content": text + "\udc80"}]}).encode(), "application/json"),
                                  ("audit 1 MB text + invalid byte", text.encode() + b"\x80", "text/plain"),
                                  ("audit 1 MB text", text.encode(), "text/plain")):
            def python():
                dlp._AUDIT_CACHE.clear()
                return [(r, wtf8(v), h) for (r, v), h in dlp.audit_hits(body, ctype).items()]

            def rust():
                self.p.clear_audit_cache()
                return [(r, bytes(v), h) for r, v, h in self.p.audit_hits(body, wtf8(ctype))]
            self.check(name, [], rust, python)
            self.assertTrue(python())

    def test_id_plausible_many_unlabelled_numbers(self):
        while True:
            secret = self.digits(12)
            if not dlp.verhoeff_ok(secret):
                break
        for suffix in ("", "\udc80"):
            t = (" ".join("alpha beta " + secret for _ in range(60_000)) + suffix)   # no ID label before any of them
            raw = [wtf8(t)]
            self.check("id_plausible" + (" + surrogate" if suffix else ""), [t],
                       lambda: self.p.id_plausible(wtf8(secret), raw),
                       lambda: dlp.id_plausible(secret, [t]))

    @slow_perf
    def test_presence_2mb_chat_5000_values(self):
        """A 2 MB chat body, 5,000 listed values and one lone surrogate: present_in_body and
        present_values, caches cleared first on both sides (the compile is part of the time)."""
        _cid, _texts, values = matcher_edge_cases()[-1]
        picks = self.rng.sample(values, 200)
        msgs, size = [], 0
        while size < 2_000_000:
            words = [self.rng.choice(picks) if self.rng.random() < .01 else self.word() for _ in range(self.rng.randint(20, 400))]
            msgs.append({"role": self.rng.choice(("user", "assistant")), "content": " ".join(words)})
            size += sum(len(w) + 1 for w in words) + 40
        msgs[len(msgs) // 2]["content"] += " \udc80"
        body = json.dumps({"model": "m", "messages": msgs}).encode()
        texts = dlp.texts_of(body, "application/json")
        self.assertTrue(any("\udc80" in t for t in texts))
        forms = sorted({f for v in values for f in dlp.encodings(v)})
        labels = sorted(dlp.MARKER_LABELS)

        def python_body():
            clear_python_presence_caches()
            return sorted(dlp.present_in_body(body, forms))

        def rust_body():
            self.p.clear_presence_caches()
            return sorted(map(bytes, self.p.present_in_body(body, forms, labels)))
        self.check("present_in_body 2 MB, 5,000 values", [], rust_body, python_body)
        raw_texts, raw_values = [wtf8(t) for t in texts], [wtf8(v) for v in values]

        def python_values():
            clear_python_presence_caches()
            return sorted(wtf8(v) for v in dlp.present_values(texts, values))

        def rust_values():
            self.p.clear_presence_caches()
            return sorted(map(bytes, self.p.present_values(raw_texts, raw_values, labels)))
        self.check("present_values 2 MB, 5,000 values", [], rust_values, python_values)
        self.assertGreater(len(python_values()), 100)

    @slow_perf
    def test_replace_2mb_chat_5000_hits(self):
        """replace_all on a 2 MB chat body with 5,000 findings (thousands of them in the body)
        and one lone surrogate: cold (caches cleared on both sides) and warm (the same body
        again, as an agent resends it each turn)."""
        _cid, _texts, values = matcher_edge_cases()[-1]
        picks = self.rng.sample(values, 500)
        msgs, size = [], 0
        while size < 2_000_000:
            words = [self.rng.choice(picks) if self.rng.random() < .02 else self.word() for _ in range(self.rng.randint(20, 400))]
            msgs.append({"role": self.rng.choice(("user", "assistant")), "content": " ".join(words)})
            size += sum(len(w) + 1 for w in words) + 40
        msgs[len(msgs) // 2]["content"] += " \udc80"
        body = json.dumps({"model": "m", "messages": msgs}, ensure_ascii=False).encode("utf-8", "surrogatepass")
        hits = dlp._by_length({(self.rng.choice(("known-secret", "token-like")), v) for v in values})
        raw_hits, labels = [(r, wtf8(v)) for r, v in hits], sorted(dlp.MARKER_LABELS)

        def python():
            counts = Counter()
            with use_parity_key(True):
                return dlp.replace_all(body, hits, counts), dict(counts)

        def rust():
            got, counts = self.p.replace_all(PARITY_KEY, True, body, raw_hits, labels)
            return bytes(got), counts

        def cold(f, clear):
            def run():
                clear()
                return f()
            return run
        self.check("replace_all 2 MB, 5,000 hits, cold", [], cold(rust, self.p.clear_replace_caches),
                   cold(python, clear_python_replace_caches))
        self.check("replace_all 2 MB, 5,000 hits, warm", [], rust, python)
        self.assertGreater(sum(python()[1].values()), 4000)

    def long_values(self, n=5000):
        r = random.Random(78)
        return sorted({"".join(r.choice(string.ascii_letters + string.digits + "_-") for _ in range(r.randint(200, 400)))
                       for _ in range(n)})

    def test_matcher_repeated_calls_5000_long_values(self):
        """5,000 values of 200-400 characters (JWT-sized learned values), each call made 5
        times with the caches kept: the matcher is compiled once and stays cached (it used to
        be too heavy for a shard of the cache and was compiled on every call)."""
        values = self.long_values()
        picks = self.rng.sample(values, 5)
        text = " ".join(self.word() for _ in range(200)) + " " + " ".join(picks)
        raw_values, labels = [wtf8(v) for v in values], sorted(dlp.MARKER_LABELS)
        forms = [dlp._utf8(v) for v in values]
        for name, rust, python in (
                ("substrings_in text", lambda: sorted(map(bytes, self.p.substrings_in(wtf8(text), raw_values, False, labels))),
                 lambda: sorted(wtf8(v) for v in dlp._substrings_in(text, set(values)))),
                ("substrings_in bytes", lambda: sorted(map(bytes, self.p.substrings_in(dlp._utf8(text), forms, True, labels))),
                 lambda: sorted(dlp._substrings_in(dlp._utf8(text), set(forms)))),
                ("present_values", lambda: sorted(map(bytes, self.p.present_values([wtf8(text)], raw_values, labels))),
                 lambda: sorted(wtf8(v) for v in dlp.present_values([text], values)))):
            clear_python_presence_caches()
            self.p.clear_presence_caches()
            self.check(f"5,000 long values, {name}, 5 calls", [], lambda: [rust() for _ in range(5)], lambda: [python() for _ in range(5)])
            # caches warm on both sides: Python answers in milliseconds, so must Rust
            self.check(f"5,000 long values, {name}, 5 more calls", [], lambda: [rust() for _ in range(5)], lambda: [python() for _ in range(5)])
            self.assertEqual(len(python()), 5, name)

    def test_substring_check_adversarial(self):
        """24 forms of 2 KB on a 2 MB JSON string of one repeated letter: the substring search
        must not cost the text's length times the form's (a naive loop took 0.8 s)."""
        forms = [b"a" * (1998 - i) + b"b" + b"a" * (1 + i) for i in range(24)]     # first and last bytes match everywhere
        body = json.dumps({"t": "a" * 2_000_000}).encode()
        labels = sorted(dlp.MARKER_LABELS)

        def python():
            clear_python_presence_caches()
            return sorted(dlp.present_in_body(body, forms))

        def rust():
            self.p.clear_presence_caches()
            return sorted(map(bytes, self.p.present_in_body(body, forms, labels)))
        self.check("24 forms of 2 KB in 2 MB of one letter", [], rust, python)
        quoted = [b'"' + f for f in forms]       # checked on the whole body
        self.check("24 quoted forms of 2 KB in 2 MB of one letter", [],
                   lambda: sorted(map(bytes, self.p.present_in_body(body, quoted, labels))),
                   lambda: sorted(dlp.present_in_body(body, quoted)))
        text = "a" * 2_000_000
        self.check("contains_secret 2 KB value in 2 MB of one letter", [],
                   lambda: [self.p.contains_secret(wtf8(text), f) for f in forms],
                   lambda: [dlp.contains_secret(text, f.decode()) for f in forms])


class ProxyEngineTests(unittest.TestCase):
    """The proxy's request hook with scan-engine = rust: requests leave exactly as with the
    Python engine, an engine error means the Python engine scans, and a gitleaks run that
    hangs holds up only its own request."""

    def setUp(self):
        require_module()
        suite.SECRETS.write_text("")
        suite.DOMAINS.write_text("anthropic.com\n")
        suite.EVENTS.unlink(missing_ok=True)
        dlp.http = type("http", (), {"Response": suite.AddonHookTests.FakeResponse})
        self.addCleanup(dlp.OPTIONS_FILE.unlink, missing_ok=True)
        labels = set(dlp.MARKER_LABELS)
        self.addCleanup(lambda: (dlp.MARKER_LABELS.clear(), dlp.MARKER_LABELS.update(labels)))
        self.addons = []
        self.addCleanup(lambda: [a.done() for a in self.addons])

    def addon(self, options):
        """A new proxy addon with these options and nothing learned yet."""
        dlp.OPTIONS_FILE.write_text(options)
        addon = dlp.AiDLP()
        addon.learned = dlp.LearnedSecrets(Path(tempfile.mkdtemp(dir=suite.TMP)) / "learned.json")
        self.addons.append(addon)
        return addon

    @staticmethod
    def flow(body, ctype="application/json"):
        return suite.AddonHookTests.Flow(suite.AddonHookTests.Req("api.anthropic.com", body, {"content-type": ctype}))

    def send(self, addon, body, ctype="application/json"):
        f = self.flow(body, ctype)
        asyncio.run(addon.request(f))
        return f.request._body

    @staticmethod
    def events():
        return [json.loads(ln) for ln in suite.EVENTS.read_text().splitlines()] if suite.EVENTS.exists() else []

    def test_engine_memory_is_given_back(self):
        """The module is loaded with mimalloc purging freed memory at once and committing
        its arenas as used, unless the environment says otherwise; the engine keeps no reference
        to a body it was lent (read in place, never copied) once the call returns."""
        self.assertEqual(os.environ.get("MIMALLOC_PURGE_DELAY"), "0")
        self.assertEqual(os.environ.get("MIMALLOC_ARENA_EAGER_COMMIT"), "0")
        eng = dlp.RustEngine(dlp.scan_module(), 2, 64 << 20)
        self.addCleanup(eng.stop)
        body = json.dumps({"messages": [{"role": "user", "content": "hello " * 1000}]}).encode()
        refs = sys.getrefcount(body)
        notes, found, loose = [], [], []
        cleaned, _ = asyncio.run(eng.redact(body, "application/json", [], [], set(), (dlp.PII_DEFAULT, ()), None,
                                            dlp.Scanner(), dlp.Gitleaks(), notes, found, loose))
        self.assertEqual(cleaned, body)
        self.assertEqual(sys.getrefcount(body), refs)

    def test_whole_hook_parity(self):
        """Corpus, fuzz and media bodies through addon.request with each engine: the same
        bodies leave, with the same counts and notes in the event log, and the same marker
        labels after."""
        cases = corpus_cases()[::7][:12] + fuzz_cases(71, 12) + media_cases()[:6]
        cases = [c for c in cases if c.id not in KNOWN_DIVERGENCES]
        self.assertEqual(len(cases), 30)
        ocr = FakeOCR({k: v for c in cases for k, v in c.media_text.items()})
        start = set(dlp.MARKER_LABELS)
        runs = {}
        for engine in ("rust", "python"):
            dlp.MARKER_LABELS.clear()
            dlp.MARKER_LABELS.update(start)
            suite.EVENTS.unlink(missing_ok=True)
            addon = self.addon(f"scan-engine = {engine}\n")
            addon.ocr = ocr
            bodies = [self.send(addon, c.body, c.content_type) for c in cases]
            events = [(e["action"], e.get("rules", {}), e.get("notes", [])) for e in self.events()]
            runs[engine] = bodies, events, sorted(dlp.MARKER_LABELS)
            self.assertEqual(addon._rust is not None, engine == "rust")
        (rust_bodies, rust_events, rust_labels), (py_bodies, py_events, py_labels) = runs["rust"], runs["python"]
        self.assertEqual(len(rust_events), len(cases))
        for i, case in enumerate(cases):
            self.assertEqual(rust_bodies[i], py_bodies[i], case.id)
            self.assertEqual(rust_events[i], py_events[i], case.id)
        self.assertEqual(rust_labels, py_labels)
        self.assertTrue(any(b != c.body for b, c in zip(rust_bodies, cases)))       # not vacuous
        self.assertTrue(any("removed an image/PDF" in n for _, _, ns in rust_events for n in ns))

    def test_deep_nesting_falls_back(self):
        """A body the engine refuses ([ a million deep) is scanned by Python, which fails too:
        the built-in rules redact it, and the proxy and the engine carry on."""
        listed = "lst" + uuid.uuid4().hex
        suite.SECRETS.write_text(listed + "\n")
        body = b"[" * 1_000_000 + b'"' + listed.encode() + b'"'
        addon = self.addon("scan-engine = rust\n")
        out = self.send(addon, body)
        self.assertEqual(out, dlp._fallback_redact(body, [listed])[0])
        self.assertNotIn(listed.encode(), out)
        notes = self.events()[-1]["notes"]
        self.assertIn("Rust scan engine declined (JSON nests too deeply to be scanned here); "
                      "scanned by the Python engine", notes)
        self.assertTrue(any(n.startswith("scanner error (RecursionError)") for n in notes), notes)
        text = "please use " + listed
        out = self.send(addon, suite.body_of(text))
        self.assertNotIn(listed.encode(), out)
        self.assertNotIn("notes", self.events()[-1])       # the engine scanned this one

    def test_hung_gitleaks_does_not_stall_others(self):
        """Request A's gitleaks run sleeps 5 s; request B, started 0.2 s later, is done in
        under 2 s while A is still being scanned."""
        log = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False, dir=suite.TMP)
        log.close()
        saved_env = {k: os.environ.get(k) for k in ("AI_DLP_PROBE_LOG", "AI_DLP_PROBE_SLEEP")}

        def restore_env():
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore_env)
        self.addCleanup(lambda: [os.unlink(f) for f in glob.glob(glob.escape(log.name) + ".*")])
        os.environ.update(AI_DLP_PROBE_LOG=log.name, AI_DLP_PROBE_SLEEP="5")
        saved = dlp.GITLEAKS_CMD, dlp.GITLEAKS_TIMEOUT
        self.addCleanup(lambda: setattr(dlp, "GITLEAKS_CMD", saved[0]) or setattr(dlp, "GITLEAKS_TIMEOUT", saved[1]))
        dlp.GITLEAKS_CMD, dlp.GITLEAKS_TIMEOUT = GitleaksParity.PROBE, 10
        addon = self.addon("scan-engine = rust\nscan-workers = 4\n")
        a = self.flow(suite.body_of("sleep-now " + uuid.uuid4().hex))
        b = self.flow(suite.body_of("a small one " + uuid.uuid4().hex))

        async def both():
            t0 = time.monotonic()
            first = asyncio.ensure_future(addon.request(a))
            await asyncio.sleep(0.2)
            t1 = time.monotonic()
            await addon.request(b)
            b_took, a_running = time.monotonic() - t1, not first.done()
            await first
            return b_took, a_running, time.monotonic() - t0
        b_took, a_running, a_took = asyncio.run(both())
        self.assertLess(b_took, 2.0)
        self.assertTrue(a_running)
        self.assertGreaterEqual(a_took, 5.0)
        self.assertIsNotNone(addon._rust)
        self.assertEqual([e.get("notes") for e in self.events()], [None, None])     # both scanned by the engine
        self.assertTrue(any(e[0] == "start" for e in probe_events(log.name)))

if __name__ == "__main__":
    unittest.main(verbosity=2)
