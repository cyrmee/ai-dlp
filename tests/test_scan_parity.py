"""The Rust scan engine (aidlp_scan) against the Python scanner.

Run: AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py
(scan/build.py --features parity builds the module). Without the module these tests are
skipped, unless AI_DLP_REQUIRE_SCAN=1, which makes its absence a failure."""
import itertools
import random
import re
import string
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "scan"))
from scan_cases import (dlp, require_module, use_parity_key, PARITY_KEY,  # noqa: E402
                        corpus_cases, fuzz_cases, python_texts)
from gen_patterns import iter_patterns  # noqa: E402

M = "[" + "REDACTED" + ":"      # how a marker starts, written in pieces (no marker in this file)


class MarkerParity(unittest.TestCase):
    def setUp(self):
        self.mod = require_module()
        self.key = PARITY_KEY
        keeper = use_parity_key()
        keeper.__enter__()
        self.addCleanup(keeper.__exit__, None, None, None)

    def test_version_matches(self):
        self.assertEqual(self.mod.VERSION, dlp.VERSION)

    def test_fingerprint_parity(self):
        for v in ["Zebra7731", "ሰላም", "\ud83d", "a\udcffb", "x" * 5000]:
            self.assertEqual(self.mod._parity.fingerprint(self.key, dlp._utf8(v)), dlp.fingerprint(v))

    def test_placeholder_parity(self):
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            for rule, v in [("known-secret", "Zebra7731"), ("aws-access-token", "AKIA" + "Q" * 16), ("x", None)]:
                self.assertEqual(self.mod._parity.placeholder(self.key, ids, rule, None if v is None else dlp._utf8(v)),
                                 dlp.placeholder(rule, v))

    def test_engine_constructor(self):
        self.mod.Engine(self.key, True, ["gitleaks"], 2, 1 << 30)
        self.mod.Engine(self.key, False, ["gitleaks"], 1, 1 << 20, 5.0)


def byte_offsets(text: str, b: bytes | None = None) -> list[int]:
    """offs[i]: where character i of text starts in b, default _utf8(text) (len(text) + 1
    entries). text must be _from_utf8(b): lone surrogates are 3 bytes when b decodes with
    surrogatepass, otherwise every surrogate is an escaped byte (1 byte)."""
    b = dlp._utf8(text) if b is None else b
    if len(b) == len(text):
        return list(range(len(text) + 1))
    try:
        b.decode("utf-8", "surrogatepass")
        escaped = False
    except UnicodeDecodeError:
        escaped = True

    def size(c):
        o = ord(c)
        if o < 0x80:
            return 1
        if o < 0x800:
            return 2
        if 0xD800 <= o <= 0xDFFF:
            return 1 if escaped else 3
        return 3 if o < 0x10000 else 4
    offs = [0, *itertools.accumulate(map(size, text))]
    assert offs[-1] == len(b), "text is not in _from_utf8 form"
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
        samples = [b"", b"abc", "ሰላም 😀".encode(), dlp._utf8("a\ud83db"), dlp._utf8("\udcff\ud800x"),
                   b"\xed\xa0\x80", b"\xed\xa0\x80\xff", b"\xe2\x82a", b"\xf0\x9f\x98", b"\xc0\xaf"]
        for _ in range(3000):
            parts = [rng.choice((bytes([rng.randrange(256)]), "ሰ".encode(), b"a", "😀".encode(), b"\xed\xb0\x80",
                                 "é".encode()[:1], b"\n")) for _ in range(rng.randint(0, 12))]
            samples.append(b"".join(parts))
        for b in samples:
            want = [ord(c) for c in dlp._from_utf8(b)]
            self.assertEqual(self.p.py_chars(b), want, b)
            self.assertEqual(self.p.py_len(b), len(want), b)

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
            self.assertEqual(self.p.is_own_marker(dlp._utf8(t), labels), dlp.is_own_marker(t), t)
            self.assertEqual(self.p.without_markers(dlp._utf8(t + " x"), labels),
                             dlp._utf8(dlp._without_markers(t + " x", dlp.MARKER_LABELS)), t)
            self.assertEqual(self.p.without_markers(dlp._utf8(t), []), dlp._utf8(t))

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
            b = dlp._utf8(t)
            self.assertEqual(self.p.unquote(b), dlp._utf8(unquote(t)), t)
            self.assertEqual(self.p.unquote_plus(b), dlp._utf8(unquote_plus(t)), t)
            self.assertEqual(self.p.quote(b), quote(b, safe="").encode(), t)
            self.assertEqual(self.p.quote_plus(b), quote_plus(b, safe="").encode(), t)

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
                got = self.p.pattern_finditer(name, dlp._utf8(t))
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
                    t = dlp._from_utf8(dlp._utf8(t))
                    subject, offs = dlp._utf8(t), byte_offsets(t)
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
                b = dlp._utf8(t)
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
            t = dlp._from_utf8(dlp._utf8(t))
            if isinstance(pattern, bytes):
                b = t.encode("utf-8", "surrogateescape")
                want = [py_groups(m) for m in rx.finditer(b)]
            else:
                b = dlp._utf8(t)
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
            if self.p.regex_finditer(re.escape(c), re.I, dlp._utf8(subject)) != want:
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
        # A lone surrogate (3-byte form) or a byte that is not UTF-8 is one character, like
        # Python's: not \w, \d or \s, but matched by "." and negated classes.
        bodies = [b"ab\xed\xa0\x80cd", b"\xff\xfeabc", b"x\xed\xb3\xbfy z", b"\xe2\x82 a\xe2\x82\xac",
                  b"\xed\xa0\x80\xff", "ሰ".encode() + b"\xc3" + "ላ".encode()]
        for pattern in (".", "[^a]", "\\w+", "\\W", "\\b", "\\B", ".{2}", "a.c", "b.?c", "\\S+", "[^\\w]+", "(?<=.)x",
                        "[\\ud800-\\udbff]", "[\\udc80-\\udcff]+", "\\w\\b.", "$", "(?s).*"):
            rx = re.compile(pattern)
            for b in bodies:
                t = dlp._from_utf8(b)
                offs = byte_offsets(t, b)
                want = [py_groups(m, offs) for m in rx.finditer(t)]
                self.assertEqual(self.p.regex_finditer(pattern, 0, b), want, (pattern, b))


if __name__ == "__main__":
    unittest.main(verbosity=2)
