"""ai-dlp: mitmproxy addon that redacts secrets from requests sent to AI services.

Works the same on Linux, macOS and Windows; only how traffic reaches it differs
(Linux: nftables redirect; macOS/Windows: mitmproxy local capture mode).

Every outgoing HTTPS connection from user programs reaches this addon. The decision is made by domain name, not by
IP address: when a connection's TLS ClientHello names a domain listed in
DOMAINS_FILE (or a subdomain of one), it is decrypted and inspected; every other
connection is passed through as raw bytes, never decrypted or recorded. So an
AI service changing its IP addresses changes nothing, and a new service is
covered by adding its domain to the list. Each inspected request body is checked for:

  1. exact secret values listed in SECRETS_FILE (one per line), and
  2. anything gitleaks finds, using its default rule set plus the extra rules in
     GITLEAKS_CONFIG (gitleaks `[extend] useDefault = true` format).

JSON bodies are parsed and every string in them is scanned on its own (with real
newlines, as gitleaks expects); results are cached per string, so the unchanged
conversation history Claude Code resends every turn is not rescanned.

Every match is replaced with "[REDACTED:<rule-id>]" before the request leaves the
machine. Nothing is ever blocked: a finding that cannot be replaced in place is
removed by rebuilding the body (JSON, form or multipart re-encoded); if gitleaks
fails, built-in rules are used; anything still holding a secret is replaced by a
note. Secret values are never logged.

Images and PDFs are read (text layer and OCR); one holding a secret is replaced by a
note. Each is recorded in the event log ("attachments") the first time it is sent;
agents resend the whole conversation every turn, so seen ones are not recorded again.

A request with the header "x-ai-dlp-echo: 1" is answered locally with the
redacted body and never forwarded (used by `ai-dlp test`).
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import threading
import hashlib
import hmac
import json
import logging
import math
import os
import shutil
import sys
import tempfile
import time
import types
import unicodedata
from collections import Counter, OrderedDict
from pathlib import Path
import socket
from urllib.parse import unquote, quote, quote_plus, unquote_plus, urlsplit

import re

# A scan worker (this file run with --worker) never touches mitmproxy: importing it would
# cost each worker about 30 MB for nothing.
_IS_WORKER = __name__ == "__main__" and sys.argv[1:] == ["--worker"]
try:
    if _IS_WORKER:
        raise ImportError
    from mitmproxy import http
except ImportError:  # workers, and unit tests without mitmproxy installed
    http = None

def _default_dirs() -> tuple[Path, Path]:
    """(config dir, log dir) for this platform; AI_DLP_CONFIG_DIR / AI_DLP_LOG_DIR override."""
    if sys.platform == "darwin":
        conf, logs = Path("/Library/Application Support/ai-dlp"), Path("/Library/Logs/ai-dlp")
    elif os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ai-dlp"
        conf, logs = base, base / "logs"
    else:
        conf, logs = Path("/etc/ai-dlp"), Path("/var/log/ai-dlp")
    return (Path(os.environ.get("AI_DLP_CONFIG_DIR", conf)), Path(os.environ.get("AI_DLP_LOG_DIR", logs)))


CONFIG_DIR, LOG_DIR = _default_dirs()
VERSION = "0.5.1"


def _default_state_dir() -> Path:
    """Private state of the proxy (marker key, learned secrets): readable by it and root only."""
    if sys.platform == "darwin" or os.name == "nt":
        state = CONFIG_DIR / "state"
    else:
        state = Path("/var/lib/ai-dlp")
    return Path(os.environ.get("AI_DLP_STATE_DIR", state))


STATE_DIR = _default_state_dir()
# On Windows the list lives in the state folder, whose ACL admits only SYSTEM and
# Administrators (the config folder is readable by all users).
SECRETS_FILE = Path(os.environ.get(
    "AI_DLP_SECRETS", CONFIG_DIR / "state" / "secrets.txt" if os.name == "nt" else CONFIG_DIR / "secrets.txt"))
# Values collected automatically from your .env files and configs (ai-dlp harvest).
HARVESTED_FILE = Path(os.environ.get("AI_DLP_HARVESTED", SECRETS_FILE.with_name("harvested.txt")))
# Fingerprints of values you marked as not secret (ai-dlp allow): never redacted or reported.
ALLOW_FILE = Path(os.environ.get("AI_DLP_ALLOW", CONFIG_DIR / "allow.txt"))
# key = value settings, e.g. "reveal = on" (see Options).
OPTIONS_FILE = Path(os.environ.get("AI_DLP_OPTIONS", CONFIG_DIR / "options.conf"))
GITLEAKS_CONFIG = Path(os.environ.get("AI_DLP_GITLEAKS_CONFIG", CONFIG_DIR / "gitleaks.toml"))
# A team policy (ai-dlp team, Linux), applied by the team sync after its signature is
# checked: options that override options.conf, values marked not secret, extra gitleaks
# rules. Domains go into a managed block of domains.txt instead (the CA must cover them).
POLICY_DIR = Path(os.environ.get("AI_DLP_POLICY_DIR", CONFIG_DIR / "policy"))
# The gitleaks command (a list, so tests can run a script through the interpreter).
GITLEAKS_CMD = [os.environ.get("AI_DLP_GITLEAKS") or shutil.which("gitleaks") or "gitleaks"]
GITLEAKS_TIMEOUT = 120
GITLEAKS_CHUNK = 400_000      # characters per gitleaks run; big requests are split and run in parallel
GITLEAKS_PARALLEL = 4         # gitleaks processes at once, across all requests
# Shortest secret value that is matched exactly. Values shorter than SHORT_LEN only
# match as whole words, so a 4-character password does not redact every word that
# happens to contain it.
MIN_LEN = 4
SHORT_LEN = 8
CACHE_SIZE = 50_000
# Domains (and their subdomains) whose traffic is decrypted and inspected, one per
# line. Everything else passes through untouched. Reloaded when the file changes.
DOMAINS_FILE = Path(os.environ.get("AI_DLP_DOMAINS", CONFIG_DIR / "domains.txt"))
DEFAULT_DOMAINS = ("anthropic.com", "claude.ai", "claude.com")
# The CA only vouches for the names it was created with (installer: from the same
# list). A listed domain the CA does not cover is NOT intercepted, or the site would
# fail to load; it is passed through and a warning tells you to re-run the installer.
CA_FILE = Path(os.environ.get("AI_DLP_CA", CONFIG_DIR / "ca.pem"))
_DOMAIN_RX = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
ECHO_HEADER = "x-ai-dlp-echo"
# One JSON line per request (action, host, path, rule names/counts; never values),
# read by the Omarchy bar widget. Rotated to events.jsonl.1 past EVENTS_MAX_BYTES.
EVENTS_FILE = Path(os.environ.get("AI_DLP_EVENTS", LOG_DIR / "events.jsonl"))
EVENTS_MAX_BYTES = 20_000_000   # with events.jsonl.1: about a week of history

log = logging.getLogger("ai-dlp")

# The compiled scan engine (aidlp_scan, scan/), installed next to the program. Optional:
# without it, or with one built for another version or another Python's Unicode tables,
# the Python scanner does the work.
def _default_scan_lib_dir() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/ai-dlp/lib")
    if os.name == "nt":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ai-dlp" / "lib"
    return Path("/usr/lib/ai-dlp")


SCAN_LIB_DIR = Path(os.environ.get("AI_DLP_LIB_DIR") or _default_scan_lib_dir())
_PY_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"   # the module is built for one
# The engine's allocator (mimalloc) gives freed memory back to the system at once, not a
# second later (an engine thread that goes idle after a big scan otherwise keeps it: 90 MB
# more after 30 turns of 6 conversations), and commits its arenas as they are used (75 MB
# less at the peak of 20 conversations of 8 MB). Read when the module loads: set here, as
# this file is loaded (on the main thread, before the module can be imported), not from
# the thread that imports it.
os.environ.setdefault("MIMALLOC_PURGE_DELAY", "0")
os.environ.setdefault("MIMALLOC_ARENA_EAGER_COMMIT", "0")
_scan_module: types.ModuleType | None = None
_scan_module_tried = False
_scan_refusal: str | None = None
_scan_module_lock = threading.Lock()


def scan_module_refusal() -> str | None:
    """Why scan_module() returned None when a module was there but not used (another
    version, other Unicode tables, another ai_dlp.py, or a failure while loading it); None
    when it is used, or really absent, or scan_module() has not run."""
    return _scan_refusal


def _read_source_digest() -> tuple[str | None, str | None]:
    """(sha256 hex of this file's bytes, None), or (None, the error) when it cannot be read."""
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), None
    except OSError as e:
        return None, f"{type(e).__name__}: {e}"


# Read once, as this file is loaded: it describes the code that is running, whatever the
# file on disk becomes later. scan/gen_patterns.py hashes the same bytes into the module.
_source_hash, _source_error = _read_source_digest()


def _source_digest() -> str | None:
    """sha256 (hex) of the bytes of this file as it was loaded."""
    return _source_hash


def scan_module() -> types.ModuleType | None:
    """The aidlp_scan module (SCAN_LIB_DIR is searched first), imported once, or None with
    one info line saying why not: missing, failing to load, another version, built for
    another Python version (major.minor) or another Python's Unicode tables, or built from
    another ai_dlp.py (its SOURCE_DIGEST
    differs from this file's: it would scan with other patterns than the Python scanner).
    SCAN_LIB_DIR is on sys.path for the import only, so no file there can stand in for
    another module later."""
    global _scan_module, _scan_module_tried, _scan_refusal
    with _scan_module_lock:
        if _scan_module_tried:
            return _scan_module
        _scan_module_tried = True
        lib = str(SCAN_LIB_DIR)
        sys.path.insert(0, lib)
        try:
            import aidlp_scan
        except Exception as e:   # missing, or broken in any way: the Python scanner does the work
            if not (isinstance(e, ModuleNotFoundError) and e.name == "aidlp_scan"):
                _scan_refusal = f"{type(e).__name__}: {str(e)[:200]}"
            log.info("ai-dlp: scan engine not available (%s: %s); using the Python scanner",
                     type(e).__name__, str(e)[:200])
            return None
        finally:
            try:
                sys.path.remove(lib)   # the entry inserted above (the first one)
            except ValueError:
                pass
        digest = _source_digest()
        if getattr(aidlp_scan, "VERSION", None) != VERSION:
            _scan_refusal = f"engine version {getattr(aidlp_scan, 'VERSION', None)}, this is {VERSION}"
            log.info("ai-dlp: scan engine is version %s, this is %s; using the Python scanner",
                     getattr(aidlp_scan, "VERSION", None), VERSION)
        elif getattr(aidlp_scan, "PY_VERSION", None) != _PY_VERSION:
            _scan_refusal = f"built for Python {getattr(aidlp_scan, 'PY_VERSION', None)}, this is {_PY_VERSION}"
            log.info("ai-dlp: scan engine was %s; using the Python scanner", _scan_refusal)
        elif getattr(aidlp_scan, "UNIDATA_VERSION", None) != unicodedata.unidata_version:
            _scan_refusal = (f"built for Unicode {getattr(aidlp_scan, 'UNIDATA_VERSION', None)}, "
                             f"this Python has {unicodedata.unidata_version}")
            log.info("ai-dlp: scan engine was built for Unicode %s, this Python has %s; using the Python scanner",
                     getattr(aidlp_scan, "UNIDATA_VERSION", None), unicodedata.unidata_version)
        elif digest is None:
            _scan_refusal = f"could not read ai_dlp.py: {_source_error}"
            log.info("ai-dlp: %s; using the Python scanner", _scan_refusal)
        elif getattr(aidlp_scan, "SOURCE_DIGEST", None) != digest:
            _scan_refusal = "built from another ai_dlp.py"
            log.info("ai-dlp: scan engine was built from another ai_dlp.py (its SOURCE_DIGEST is %s, this file's is %s); "
                     "using the Python scanner", getattr(aidlp_scan, "SOURCE_DIGEST", None), digest)
        else:
            _scan_module = aidlp_scan
        return _scan_module


def _utf8(text: str) -> bytes:
    """text as UTF-8 bytes, whatever it holds. Bytes that were not UTF-8 come back as they
    were (surrogateescape). Half of a surrogate pair (the \\ud83d a JSON body carries when
    text was cut in the middle of an emoji) cannot be written as UTF-8: it is encoded as it
    stands instead of raising, which used to turn the whole request into a scanner error."""
    try:
        return text.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", errors="surrogatepass")


def _from_utf8(data: bytes) -> str:
    """The inverse of _utf8: text from the bytes _utf8 wrote (half a surrogate pair as its
    3-byte form, bytes that were not UTF-8 as they were)."""
    try:
        return data.decode("utf-8", errors="surrogatepass")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="surrogateescape")


def _json_text(obj, **kw) -> str:
    """obj as JSON that can always be written as UTF-8: text as it is, unless it holds half
    of a surrogate pair, then with everything outside ASCII as \\uXXXX escapes."""
    text = json.dumps(obj, ensure_ascii=False, **kw)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = json.dumps(obj, ensure_ascii=True, **kw)
    return text


class ScanError(Exception):
    """Content could not be scanned reliably (the caller falls back, never blocks)."""


# Markers carry a short id derived from the value: the same secret always gets the same
# marker ([REDACTED:password-assignment:3f9a]), so the model can tell one password from
# another, and resent conversation history stays byte-for-byte identical (prompt caching).
# The id is an HMAC with a key kept on this machine: it reveals nothing about the value.
MARKER_IDS = os.environ.get("AI_DLP_MARKER_IDS", "1") != "0"
MARKER_ID_LEN = 4
_marker_key: bytes | None = None


def marker_key() -> bytes:
    """The machine's marker key (STATE_DIR/marker.key, created on first use)."""
    global _marker_key
    if _marker_key is not None:
        return _marker_key
    path = STATE_DIR / "marker.key"
    key = b""
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
            key = path.read_bytes()
        except OSError as e:
            log.warning("ai-dlp: could not create %s (%s); marker ids will change on restart", path, e)
    except OSError as e:
        log.warning("ai-dlp: could not read %s (%s); marker ids will change on restart", path, e)
    _marker_key = key if len(key) >= 32 else os.urandom(32)
    return _marker_key


def fingerprint(secret: str) -> str:
    """A keyed fingerprint of a value: identifies it in allow lists and the widget without
    revealing it (useless without this machine's key)."""
    return hmac.new(marker_key(), _utf8(secret), hashlib.sha256).hexdigest()


def marker_id(secret: str) -> str:
    return fingerprint(secret)[:MARKER_ID_LEN]


def placeholder(rule: str, secret: str | None = None) -> bytes:
    tag = rule if secret is None or not MARKER_IDS else f"{rule}:{marker_id(secret)}"
    return b"[REDACTED:" + tag.encode() + b"]"


# Any marker ai-dlp writes, with or without an id.
MARKER_RX = re.compile(r"\[REDACTED:([A-Za-z0-9_.\-]{1,64})(?::([0-9a-f]{%d}))?\]" % MARKER_ID_LEN)
_MARKER_RX_B = re.compile(MARKER_RX.pattern.encode())


def _subn_outside_markers(rx, repl, data):
    """rx.subn on data, leaving existing markers untouched (a short secret such as "3f9a"
    must not rewrite the id inside [REDACTED:rule:3f9a])."""
    marker = _MARKER_RX_B if isinstance(data, bytes) else MARKER_RX
    parts, total, pos = [], 0, 0
    for m in marker.finditer(data):
        seg, n = rx.subn(repl, data[pos:m.start()])
        parts += [seg, m.group(0)]
        total += n
        pos = m.end()
    seg, n = rx.subn(repl, data[pos:])
    parts.append(seg)
    return data[:0].join(parts), total + n


# --- Fayda ID check digits ------------------------------------------------------------
# FIN/UIN and VID numbers end in a Verhoeff check digit. A 12- or 16-digit number is
# redacted when its check digit is right, or when an ID label (uin, fin, vid, fan, ...)
# stands just before it; other numbers of that length (order numbers, timestamps) are not.
_VERHOEFF_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
               [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
               [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
               [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VERHOEFF_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
               [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
               [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
CHECKSUM_RULES = ("fayda-fin-uin", "fayda-fan-vid")
# Matching errs towards redaction: a label found by accident (e.g. "fin" in "define")
# only means the number is redacted, as it was before check digits were used.
_ID_LABEL = re.compile(r"(?i)(uin|fin|vid|fan|individual.?id|national.?id|fayda|regid|\brid)[^0-9\n]{0,25}$")
_NON_DIGITS = re.compile(r"[^0-9]")


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def id_plausible(secret: str, texts: list[str]) -> bool:
    """A FIN/UIN or FAN/VID finding is kept if its check digit is right or it is labelled."""
    if verhoeff_ok(_NON_DIGITS.sub("", secret)):
        return True
    rx = _number_rx(secret)
    return any(_ID_LABEL.search(t[max(0, m.start() - 40):m.start()]) for t in texts for m in rx.finditer(t))


def encodings(value: str) -> list[bytes]:
    """The ways a string can appear in a raw body: as-is, JSON-escaped, percent-encoded."""
    raw = _utf8(value)     # percent-encode the bytes: a value holding invalid UTF-8 has no str form to quote
    forms = {value, json.dumps(value, ensure_ascii=False)[1:-1], json.dumps(value, ensure_ascii=True)[1:-1],
             quote(raw, safe=""), quote_plus(raw, safe="")}
    return [_utf8(f) for f in forms]


def _entries(text: str, relay: bool, warn=None) -> tuple[str, ...]:
    found = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip().lower()
        if not entry:
            continue
        is_relay = entry.startswith("relay ")
        if is_relay:
            entry = entry[len("relay "):].strip()
        entry = entry.rstrip(".")
        if is_relay != relay:
            continue
        if _DOMAIN_RX.match(entry):
            found.append(entry)
        elif warn:
            warn(entry)
    return tuple(dict.fromkeys(found))


def parse_domains(text: str, warn=None) -> tuple[str, ...]:
    """Domains to inspect, from a domains.txt text: one per line, '#' comments, lowercased."""
    return _entries(text, relay=False, warn=warn)


def parse_relay(text: str, warn=None) -> tuple[str, ...]:
    """Domains to relay ("relay <domain>" lines): decrypted with a certificate for the exact
    site only, then passed on without inspection or logging. Used for sites whose real
    certificates also cover an inspected domain (Google's *.google.com covers Gemini), so a
    browser cannot send inspected traffic over a connection opened to one of them."""
    return _entries(text, relay=True, warn=warn)


def ca_domains(text: str) -> tuple[str, ...]:
    """Every domain the CA must cover: inspected and relayed."""
    return tuple(dict.fromkeys(parse_domains(text) + parse_relay(text)))


def _covered(domain: str, names) -> bool:
    return any(domain == n or domain.endswith("." + n) for n in names)


def ca_permitted_names(path: Path) -> tuple[str, ...] | None:
    """DNS names the CA may vouch for (its name constraints); None = unknown/unrestricted."""
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        nc = cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except Exception:
        return None
    return tuple(t.value.lower().lstrip(".") for t in (nc.permitted_subtrees or []) if isinstance(t, x509.DNSName))


class DomainList:
    """Domains to inspect, from DOMAINS_FILE (a missing file means DEFAULT_DOMAINS),
    limited to those the CA in CA_FILE covers."""

    def __init__(self, path: Path, ca_path: Path = CA_FILE):
        self.path, self.ca_path = path, ca_path
        self._stamp: tuple | None = None
        self.domains: tuple[str, ...] = DEFAULT_DOMAINS
        self.relay: tuple[str, ...] = ()
        self.uncovered: tuple[str, ...] = ()

    @staticmethod
    def _mtime(path: Path) -> float | None:
        try:
            return path.stat().st_mtime
        except OSError:
            return None

    def _listed(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        if self._mtime(self.path) is None:
            return DEFAULT_DOMAINS, ()
        text = self.path.read_text(encoding="utf-8", errors="replace")
        warn = lambda e: log.warning("ai-dlp: ignoring invalid domain %r in %s", e[:80], self.path)  # noqa: E731
        return parse_domains(text, warn), parse_relay(text, warn)

    def current(self) -> tuple[str, ...]:
        stamp = (self._mtime(self.path), self._mtime(self.ca_path))
        if stamp != self._stamp:
            self._stamp = stamp
            listed, relay = self._listed()
            permitted = ca_permitted_names(self.ca_path)
            if permitted is None:
                self.domains, self.relay, self.uncovered = listed, relay, ()
            else:
                self.domains = tuple(d for d in listed if _covered(d, permitted))
                self.relay = tuple(d for d in relay if _covered(d, permitted))
                self.uncovered = tuple(d for d in listed + relay if not _covered(d, permitted))
            log.info("ai-dlp: inspecting %d domain(s): %s", len(self.domains), ", ".join(self.domains))
            if self.uncovered:
                log.warning("ai-dlp: NOT inspecting %s: the CA does not cover them yet; "
                            "run the ai-dlp installer again to issue a matching CA",
                            ", ".join(self.uncovered))
        return self.domains

    def matches(self, host: str | None) -> bool:
        if not host:
            return False
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.current())

    def relayed(self, host: str | None) -> bool:
        if not host:
            return False
        self.current()
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.relay)


class SecretList:
    """Exact secret values, reloaded whenever the file changes."""

    def __init__(self, path: Path, *more: Path):
        self.path = path
        self._mtime: float | None = None
        self.values: list[str] = []
        self._more = [SecretList(m) for m in more]

    def current(self) -> list[str]:
        own = self._current()
        if not self._more:
            return own
        extra = [v for m in self._more for v in m._current()]
        if not extra:
            return own
        return sorted(set(own) | set(extra), key=len, reverse=True)

    def _current(self) -> list[str]:
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            self._mtime, self.values = None, []
            return self.values
        if mtime != self._mtime:
            self._mtime = mtime
            text = self.path.read_text(encoding="utf-8", errors="surrogateescape")
            self.values = sorted({l for l in text.splitlines() if len(l) >= MIN_LEN}, key=len, reverse=True)
            log.info("ai-dlp: loaded %d known secret(s) from %s", len(self.values), self.path.name)
        return self.values


class AllowList:
    """Fingerprints (see fingerprint()) of values marked as not secret: one per line, a
    64-character hex fingerprint optionally followed by a comment. Reloaded on change.
    plain: an optional file of values (one per line, a team policy's), fingerprinted here."""

    def __init__(self, path: Path, plain: Path | None = None):
        self.path, self.plain = path, plain
        self._mtime: tuple | None = None
        self.values: frozenset[str] = frozenset()

    @staticmethod
    def _stamp(path: Path | None) -> float | None:
        try:
            return path.stat().st_mtime if path else None
        except OSError:
            return None

    def current(self) -> frozenset[str]:
        mtime = (self._stamp(self.path), self._stamp(self.plain))
        if mtime != self._mtime:
            self._mtime = mtime
            try:
                lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            values = {l.split()[0].lower() for l in lines
                      if l.split() and re.fullmatch(r"[0-9a-fA-F]{64}", l.split()[0])}
            try:
                plain = self.plain.read_text(encoding="utf-8", errors="surrogateescape").splitlines() if self.plain else []
            except OSError:
                plain = []
            values |= {fingerprint(v) for v in plain if v}
            self.values = frozenset(values)
        return self.values


class Options:
    """Settings in OPTIONS_FILE ("key = value" lines; # comments). Reloaded on change.

      reveal = on    put redacted values back into tool calls the model writes (see
                     RevealStream). Off by default."""

    def __init__(self, path: Path, policy: Path | None = None):
        self.path, self.policy = path, policy   # policy: a team policy's options, which win
        self._mtime: tuple | None = None
        self.values: dict[str, str] = {}

    @staticmethod
    def _read(path: Path | None) -> dict[str, str]:
        values = {}
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if path else []:
                line = line.split("#", 1)[0]
                if "=" in line:
                    k, v = line.split("=", 1)
                    values[k.strip().lower()] = v.strip().lower()
        except OSError:
            pass
        return values

    def get(self, key: str, default: str = "") -> str:
        stamps = []
        for path in (self.path, self.policy):
            try:
                stamps.append(path.stat().st_mtime if path else None)
            except OSError:
                stamps.append(None)
        if tuple(stamps) != self._mtime:
            self._mtime = tuple(stamps)
            own = self._read(self.path)
            self.values = {**own, **self._read(self.policy)}
            try:   # a warning only: an odd value never costs the other settings
                for problem in option_problems(own):
                    log.warning("ai-dlp: %s: %s", self.path, problem)
            except Exception as e:
                log.warning("ai-dlp: %s: could not check the settings (%s)", self.path, e)
        return self.values.get(key, default)

    def on(self, key: str) -> bool:
        return self.get(key) in ("on", "true", "yes", "1")

    def problems(self) -> list[str]:
        """Unknown keys and bad values in the local file, so a typo does not silently do nothing."""
        return option_problems(self._read(self.path))


_ON_OFF = ("on", "off", "true", "false", "yes", "no", "1", "0")
_DOMAIN_LIST_RX = re.compile(r"^\s*(?:[a-z0-9.\-]+\s*(?:[,;]\s*[a-z0-9.\-]+\s*)*)?$")


def _small_number(value: str) -> bool:
    """value is 1 or 2 ASCII digits (str.isdigit alone also accepts "²" and "٣", which int()
    refuses or reads, and any length)."""
    return value.isascii() and value.isdigit() and len(value) <= 2


def _known_option(key: str) -> str | None:
    """What a valid value of this option looks like, or None if the key is unknown."""
    if key in ("reveal", "containers") or key.startswith("pii-") and key[4:] in PII_CATEGORIES:
        return "on|off"
    if key == "email-allow":
        return "a comma-separated list of domains"
    if key == "scan-workers":
        return "auto, or a number of worker processes from 0 to 16"
    if key == "scan-engine":
        return "auto, rust or python"
    if key == "scan-memory":
        return "auto, or a size from 64M to 16G"
    return None


SCAN_MEMORY_MIN = 64 << 20
SCAN_MEMORY_MAX = 16 << 30


def parse_size(value: str) -> int | None:
    """A size written as a number of megabytes or gigabytes ("512M", "2G"; the letter in
    either case, no leading zero), in bytes; None for anything else or outside 64M-16G."""
    digits, unit = value[:-1], value[-1:].upper()
    if unit not in ("M", "G") or not (digits.isascii() and digits.isdigit()) or digits[0] == "0" or len(digits) > 9:
        return None
    size = int(digits) << (20 if unit == "M" else 30)
    return size if SCAN_MEMORY_MIN <= size <= SCAN_MEMORY_MAX else None


def option_problems(values: dict[str, str]) -> list[str]:
    out = []
    for key, value in values.items():
        want = _known_option(key)
        if want is None:
            out.append(f"unknown option {key!r} (ignored)")
        elif want == "on|off" and value not in _ON_OFF:
            out.append(f"option {key} = {value!r}: expected on or off")
        elif key == "email-allow" and not _DOMAIN_LIST_RX.match(value):
            out.append(f"option email-allow = {value!r}: expected {want}")
        elif key == "scan-workers" and not (value == "auto" or _small_number(value) and int(value) <= 16):
            out.append(f"option scan-workers = {value!r}: expected {want}")
        elif key == "scan-engine" and value not in ("auto", "rust", "python"):
            out.append(f"option scan-engine = {value!r}: expected {want}")
        elif key == "scan-memory" and value != "auto" and parse_size(value) is None:
            out.append(f"option scan-memory = {value!r}: expected {want}")
    return out


LEARN_TTL = 7 * 86400      # a value found once is redacted everywhere for this long
LEARN_MAX = 5_000          # per account
LEARN_SAVE_EVERY = 30      # seconds


def learnable(value: str) -> bool:
    """Distinctive enough to redact everywhere: ID numbers, 8+ characters, or 6+ with three
    kinds of character. A short or plain value a rule matched by mistake (pwd=test) is
    redacted where it was found, but not remembered."""
    if not_a_secret_value(value):
        return False   # an algorithm name, a version, a date, code: redacted where found only
    if _is_number(value):
        return True
    if _AUDIT_WORDS.match(value) and len(value) < 12:
        return False
    kinds = sum(any(f(c) for c in value) for f in (str.islower, str.isupper, str.isdigit,
                                                     lambda c: not c.isalnum()))
    return len(value) >= 8 or (len(value) >= 6 and kinds >= 3)


class LearnedSecrets:
    """Values the rules found once, remembered per local account, so a secret caught in one
    form (PGPASSWORD='...') is redacted wherever it appears later (db_password=...), with
    the same marker. Kept per account: one user cannot probe another's secrets. Persisted
    in STATE_DIR so a restart does not forget them."""

    def __init__(self, path: Path):
        self.path = path
        self.by_uid: dict[int, OrderedDict] = {}
        self._dirty = False
        self._saved = 0.0
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8", errors="surrogateescape"))
        except (OSError, ValueError):
            return
        now = time.time()
        for uid, items in (data.items() if isinstance(data, dict) else []):
            od = OrderedDict()
            for item in items if isinstance(items, list) else []:
                if (isinstance(item, list) and len(item) == 3 and isinstance(item[0], str)
                        and isinstance(item[1], str) and isinstance(item[2], (int, float))
                        and now - item[2] < LEARN_TTL
                        and learnable(item[1])):   # (drops what an earlier version learned by mistake)
                    od[(item[0], item[1])] = float(item[2])
            if od:
                self.by_uid[int(uid)] = od

    def add(self, uid: int | None, pairs) -> None:
        od = self.by_uid.setdefault(-1 if uid is None else uid, OrderedDict())
        now = time.time()
        for pair in pairs:
            od[pair] = now
            od.move_to_end(pair)
            self._dirty = True
        while len(od) > LEARN_MAX:
            od.popitem(last=False)
        self.save()

    def current(self, uid: int | None) -> list[tuple[str, str]]:
        od = self.by_uid.get(-1 if uid is None else uid)
        if not od:
            return []
        cutoff = time.time() - LEARN_TTL
        for pair in [p for p, t in od.items() if t < cutoff]:
            del od[pair]
            self._dirty = True
        return list(od)

    def forget(self, fingerprints) -> None:
        for od in self.by_uid.values():
            for pair in [p for p in od if fingerprint(p[1]) in fingerprints]:
                del od[pair]
                self._dirty = True

    def save(self, force: bool = False) -> None:
        if not self._dirty or (not force and time.time() - self._saved < LEARN_SAVE_EVERY):
            return
        self._saved, self._dirty = time.time(), False
        data = {str(uid): [[r, v, t] for (r, v), t in od.items()] for uid, od in self.by_uid.items()}
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        try:
            tmp.unlink(missing_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("ai-dlp: could not save learned secrets: %s", e)


# gitleaks reads its input in pieces: up to 10 KB, then on to the next blank line, but at
# most 25 KB further. In a stretch without a blank line longer than that (a log, a CSV, a
# minified file, one long line) it cuts wherever it is, and a secret across the cut is
# not found: 24 of 40,000 test keys in 900 KB. Such stretches are sent as overlapping
# windows with blank lines between them instead, so gitleaks cuts only there, and every
# piece of text up to GITLEAKS_OVERLAP bytes long is whole in one of the windows.
GITLEAKS_STRETCH = 20_000    # bytes without a blank line that gitleaks handles whole
GITLEAKS_WINDOW = 16_000     # the most bytes in one window
GITLEAKS_OVERLAP = 4_096     # bytes two neighbouring windows share: the longest secret kept whole
_GITLEAKS_SLACK = 2_000      # a window runs on to the end of its line, at most this far
_BLANK_LINE = re.compile(r"\n[ \t\r]*\n")


def gitleaks_text(text: str) -> str:
    """text as it is sent to gitleaks: as it is, except that stretches without a blank
    line too long for gitleaks become overlapping windows (each a part of text)."""
    if len(text) * 4 <= GITLEAKS_STRETCH:        # (a character is at most 4 bytes)
        return text
    out, pos, changed = [], 0, False
    for a, b in [m.span() for m in _BLANK_LINE.finditer(text)] + [(len(text), len(text))]:
        seg = text[pos:a]
        width = 1 if seg.isascii() else 4
        if len(seg) * width > GITLEAKS_STRETCH:
            win = (GITLEAKS_WINDOW - _GITLEAKS_SLACK) // width
            step, slack = win - GITLEAKS_OVERLAP // width, _GITLEAKS_SLACK // width
            windows, i = [], 0
            while True:
                end = i + win
                if end >= len(seg):
                    windows.append(seg[i:])
                    break
                nl = seg.find("\n", end, end + slack)   # on to the end of the line, if it is near
                windows.append(seg[i:nl + 1 if nl >= 0 else end])
                i += step
            seg, changed = "\n\n".join(windows), True
        out += [seg, text[a:b]]
        pos = b
    return "".join(out) if changed else text


def _kill(proc) -> None:
    """Kill a tool that ran out of time. It may have just exited (a late timeout on a busy
    machine): that is not an error, and must not turn a scan into a scanner error."""
    try:
        proc.kill()
    except ProcessLookupError:
        pass


class Gitleaks:
    """Runs `gitleaks stdin` on batches of strings, caching findings per string."""

    def __init__(self, cmd: list[str] | None = None, config: Path | None = None):
        self.cmd = list(cmd or GITLEAKS_CMD)
        self.config = config or GITLEAKS_CONFIG
        self.cache: OrderedDict[bytes, list[tuple[str, str]]] = OrderedDict()
        self._limit: asyncio.Semaphore | None = None
        self._config_mtime: tuple | None = None
        self._effective: Path | None = None   # rules + a team policy's rules
        # The Rust engine's waiter threads ask for current_config() while the scanner
        # thread scans: one check (and one write of the combined rules) at a time.
        self._config_lock = threading.Lock()

    def _check_config(self) -> None:
        with self._config_lock:
            extra = POLICY_DIR / "rules.toml"
            mtime = (self.config.stat().st_mtime if self.config.exists() else None,
                     extra.stat().st_mtime if extra.exists() else None)
            if mtime != self._config_mtime:  # rules changed: old results are stale
                self._config_mtime = mtime
                self.cache.clear()
                self._effective = self._combine(extra) if mtime[1] is not None else None

    def current_config(self) -> tuple[str | None, str]:
        """(the config path to pass to gitleaks, a stamp that changes when the rules do).
        Safe on any thread: it only stats the two files (and writes the combined rules when
        they changed)."""
        self._check_config()
        with self._config_lock:
            effective, mtime = self._effective, self._config_mtime
        if effective is not None:
            path: str | None = str(effective)
        else:
            path = str(self.config) if self.config.exists() else None
        return path, repr(mtime)

    def _combine(self, extra: Path) -> Path | None:
        """The rules plus a team policy's extra rules, as one file in the proxy's private
        state folder (gitleaks reads a single config). None: use the rules alone."""
        try:
            text = self.config.read_text(encoding="utf-8") + "\n\n# --- team policy ---\n" + extra.read_text(encoding="utf-8")
            out = STATE_DIR / "gitleaks-effective.toml"
            tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
            tmp.unlink(missing_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, out)
            log.info("ai-dlp: added the team policy's gitleaks rules")
            return out
        except OSError as e:
            log.warning("ai-dlp: could not add the team policy's rules: %s", e)
            return None

    async def run(self, data: str) -> list[tuple[str, str, str]]:
        """Return (rule id, secret, match) for every finding in data."""
        with tempfile.TemporaryDirectory(prefix="ai-dlp-") as tmp:
            report = Path(tmp) / "report.json"
            cmd = [*self.cmd, "stdin", "--no-banner", "--log-level", "error", "--exit-code", "0",
                   "--report-format", "json", "--report-path", str(report)]
            config = self._effective or self.config
            if config.exists():
                cmd += ["--config", str(config)]
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE)
            try:
                _, err = await asyncio.wait_for(
                    proc.communicate(_utf8(data)), GITLEAKS_TIMEOUT)
            except asyncio.TimeoutError:
                _kill(proc)
                raise ScanError("gitleaks timed out")
            if proc.returncode != 0:
                raise ScanError(f"gitleaks exited {proc.returncode}: {err.decode(errors='replace')[:300]}")
            raw = report.read_text(encoding="utf-8", errors="replace") if report.exists() else ""
        findings = json.loads(raw) if raw.strip() else []
        return [(f.get("RuleID", "secret"), f.get("Secret") or "", f.get("Match") or "") for f in findings]

    async def scan(self, texts: list[str]) -> list[tuple[str, str]]:
        """Return the unique (rule id, literal secret text) found across texts."""
        self._check_config()
        keyed = {hashlib.sha256(_utf8(t)).digest(): t for t in texts}
        # Results already cached are taken now: the cache can change while this scan waits
        # (other requests evict entries; a rules change clears it, from any thread: see
        # current_config). Hence one lookup per key, and no KeyError below.
        known = {k: hits for k in keyed if (hits := self.cache.get(k)) is not None}
        pending = {k: t for k, t in keyed.items() if k not in known}
        if pending:
            found = await self._run_chunked(list(pending.values()))
            per_text: dict[bytes, list[tuple[str, str]]] = {k: [] for k in pending}
            for rule, secret, match in found:
                located = False
                for candidate in (secret, match):  # the secret group, else the whole match
                    if not candidate:
                        continue
                    for k, t in pending.items():
                        if candidate in t:
                            per_text[k].append((rule, candidate))
                            located = True
                    if located:
                        break
                if not located:
                    raise ScanError(f"gitleaks finding '{rule}' could not be located (encoded secret?)")
            for k, hits in per_text.items():
                self.cache[k] = hits
                known[k] = hits
            try:
                while len(self.cache) > CACHE_SIZE:
                    self.cache.popitem(last=False)
            except KeyError:   # cleared meanwhile
                pass
        results = set()
        for k in keyed:
            try:
                self.cache.move_to_end(k)
            except KeyError:   # evicted, or cleared meanwhile
                pass
            results.update(known[k])
        return sorted(results, key=lambda rs: len(rs[1]), reverse=True)

    async def _run_chunked(self, texts: list[str]) -> list[tuple[str, str, str]]:
        """Run gitleaks over texts in chunks of about GITLEAKS_CHUNK characters, several at
        once (at most GITLEAKS_PARALLEL processes across all requests)."""
        if self._limit is None:
            self._limit = asyncio.Semaphore(GITLEAKS_PARALLEL)
        chunks, cur, size = [], [], 0
        for t in texts:
            if cur and size + len(t) > GITLEAKS_CHUNK:
                chunks.append(cur)
                cur, size = [], 0
            cur.append(t)
            size += len(t) + 2
        if cur:
            chunks.append(cur)

        async def one(chunk):
            async with self._limit:
                return await self.run("\n\n".join(gitleaks_text(t) for t in chunk))
        found = []
        for part in await asyncio.gather(*(one(c) for c in chunks)):
            found += part
        return found


# JSON-schema limit keywords. Inside the request's top-level "tools" (tool definitions)
# their numbers are bounds, not data: not scanned or rewritten, so redaction cannot turn a
# schema's "maximum" into a string. Everywhere else, and for data keywords such as
# default/const/enum/examples, numbers are scanned as usual.
_SCHEMA_NUMBER_KEYS = frozenset({
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength",
    "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "minContains",
    "maxContains",
})


class _Pairs(list):
    """A JSON object as the full list of its (key, value) pairs, duplicates included."""


_B64_RX = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def _is_base64(data: str) -> bool:
    return len(data) % 4 == 0 and _B64_RX.fullmatch(data) is not None


_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-")


def _is_image_or_pdf(head: bytes) -> bool:
    """True if the bytes really start like a PNG, JPEG, GIF, WebP or PDF file."""
    return head.startswith(_MAGIC) or (head[:4] == b"RIFF" and head[8:12] == b"WEBP")


_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{8,}")


def _readable_runs(raw: bytes) -> str:
    """The readable ASCII runs in binary data (like `strings`): text hidden inside or
    appended to an image or PDF is scanned this way."""
    return "\n".join(m.group().decode("ascii") for m in _PRINTABLE_RUN.finditer(raw))


# Images and PDFs found while parsing a body, for OCR (set by redact()).
_MEDIA: contextvars.ContextVar[list[bytes] | None] = contextvars.ContextVar("ai_dlp_media", default=None)
# Notes about the request for the event log (content sent unscanned, files removed, ...).
_NOTES: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("ai_dlp_notes", default=None)


def _note(text: str) -> None:
    notes = _NOTES.get()
    if notes is not None and text not in notes and len(notes) < 20:
        notes.append(text[:200])

OCR_MAX_BYTES = 25_000_000
OCR_MAX_PAGES = 20          # PDF pages OCR'd per document (text-less pages and pages with images)
OCR_MAX_PIXELS = 40_000_000 # larger images are refused rather than OCR'd
OCR_DPI = 200               # PDF pages are rendered at this resolution, never shrunk to fit
OCR_MAX_PDF_IMAGES = 50     # embedded images OCR'd (at native resolution) per PDF
OCR_TIMEOUT = 60            # seconds per tool run
OCR_REQUEST_DEADLINE = 180  # seconds of OCR per request, in total
OCR_MAX_ITEMS = 20          # new (not cached) images/PDFs OCR'd per request
OCR_MEMORY = 2 << 30        # address-space limit for OCR tools (POSIX)
OCR_FILE_SIZE = 512 << 20   # largest file an OCR tool may write (POSIX)
OCR_CACHE = 2_000


def image_size(raw: bytes) -> tuple[int, int] | None:
    """(width, height) from a PNG, GIF, JPEG or WebP header, or None if not recognised."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n") and raw[12:16] == b"IHDR":
        return int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return int.from_bytes(raw[6:8], "little"), int.from_bytes(raw[8:10], "little")
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunk = raw[12:16]
        if chunk == b"VP8X":
            return 1 + int.from_bytes(raw[24:27], "little"), 1 + int.from_bytes(raw[27:30], "little")
        if chunk == b"VP8L":
            b = int.from_bytes(raw[21:25], "little")
            return 1 + (b & 0x3FFF), 1 + ((b >> 14) & 0x3FFF)
        if chunk == b"VP8 ":
            return int.from_bytes(raw[26:28], "little") & 0x3FFF, int.from_bytes(raw[28:30], "little") & 0x3FFF
    if raw[:2] == b"\xff\xd8":  # JPEG: walk segments to a start-of-frame marker
        i = 2
        while i + 9 < len(raw):
            if raw[i] != 0xFF:
                i += 1
                continue
            marker = raw[i + 1]
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            length = int.from_bytes(raw[i + 2:i + 4], "big")
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                return int.from_bytes(raw[i + 7:i + 9], "big"), int.from_bytes(raw[i + 5:i + 7], "big")
            i += 2 + length
    return None


def image_listing(listing: str) -> list[tuple[int, int, int]]:
    """(page, width, height) of every embedded image, from `pdfimages -list` output."""
    images = []
    for line in listing.splitlines()[2:]:  # two header lines
        cols = line.split()
        if len(cols) >= 5 and cols[0].isdigit() and cols[3].isdigit() and cols[4].isdigit():
            images.append((int(cols[0]), int(cols[3]), int(cols[4])))
    return images


def pages_with_images(listing: str) -> set[int]:
    """Page numbers that embed images, from `pdfimages -list` output."""
    return {page for page, _, _ in image_listing(listing)}


def page_sizes(pdfinfo_output: str) -> dict[int, tuple[float, float]]:
    """{page: (width, height) in points as rendered} from `pdfinfo -box -f 1 -l N` output.

    Takes the larger of the MediaBox and CropBox in each direction (whichever box a
    renderer uses, the page fits) and swaps the sides for pages rotated 90 or 270 degrees.
    """
    boxes: dict[int, list[tuple[float, float]]] = {}
    rot: dict[int, int] = {}
    for m in re.finditer(r"^Page\s+(\d+)\s+(MediaBox|CropBox):\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)",
                         pdfinfo_output, re.M):
        x1, y1, x2, y2 = (float(m.group(i)) for i in range(3, 7))
        boxes.setdefault(int(m.group(1)), []).append((abs(x2 - x1), abs(y2 - y1)))
    for m in re.finditer(r"^Page\s+(\d+)\s+rot:\s+(-?\d+)", pdfinfo_output, re.M):
        rot[int(m.group(1))] = int(m.group(2)) % 360
    sizes = {}
    for page, dims in boxes.items():
        w, h = max(d[0] for d in dims), max(d[1] for d in dims)
        sizes[page] = (h, w) if rot.get(page) in (90, 270) else (w, h)
    return sizes


def _limit_resources() -> None:  # runs in the OCR tool's process before exec (POSIX)
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (OCR_MEMORY, OCR_MEMORY))
    resource.setrlimit(resource.RLIMIT_FSIZE, (OCR_FILE_SIZE, OCR_FILE_SIZE))


class OCR:
    """Text inside images and PDFs: pdftotext for a PDF's text layer, tesseract for images
    and for PDF pages that have no text layer (scans). Results are cached per file, so
    the history an agent resends every turn is not OCR'd again. If the tools are not
    installed, OCR is skipped and only the readable-text scan applies.
    """

    def __init__(self) -> None:
        self.tesseract = shutil.which("tesseract")
        self.pdftotext = shutil.which("pdftotext")
        self.pdftoppm = shutil.which("pdftoppm")
        self.pdfimages = shutil.which("pdfimages")
        self.pdfinfo = shutil.which("pdfinfo")
        self.cache: OrderedDict[bytes, str] = OrderedDict()
        if not self.tesseract:
            log.info("ai-dlp: tesseract not found; images and PDFs get the readable-text scan only")

    @property
    def available(self) -> bool:
        return bool(self.tesseract)

    async def _run(self, cmd: list[str], data: bytes | None) -> bytes:
        extra = {"preexec_fn": _limit_resources} if os.name == "posix" else {}
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE if data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **extra)
        try:
            out, err = await asyncio.wait_for(proc.communicate(data), OCR_TIMEOUT)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            _kill(proc)
            await proc.wait()
            raise ScanError(f"{Path(cmd[0]).name} timed out reading an image or PDF")
        if proc.returncode != 0:
            raise ScanError(f"{Path(cmd[0]).name} could not read an image or PDF: "
                            f"{err.decode(errors='replace').strip()[:160]}")
        return out

    async def _image(self, raw: bytes) -> str:
        size = image_size(raw)
        if size and size[0] * size[1] > OCR_MAX_PIXELS:
            raise ScanError(f"image of {size[0]}x{size[1]} pixels is too large to check for secrets")
        return (await self._run([self.tesseract, "stdin", "stdout", "-l", "eng"], raw)).decode("utf-8", "replace")

    async def _pdf(self, raw: bytes) -> str:
        if not (self.pdftotext and self.pdftoppm and self.pdfimages and self.pdfinfo):
            raise ScanError("PDF text cannot be checked: poppler (pdftotext, pdftoppm, pdfimages, pdfinfo) "
                            "is not installed")
        with tempfile.TemporaryDirectory(prefix="ai-dlp-ocr-") as tmp:
            src = Path(tmp) / "in.pdf"
            src.write_bytes(raw)
            text = (await self._run([self.pdftotext, "-layout", str(src), "-"], None)).decode("utf-8", "replace")
            pages = text.split("\f")
            if pages and not pages[-1].strip():
                pages = pages[:-1]
            # OCR every page without a text layer (scans) AND every page that embeds an
            # image (a screenshot inside a text document), whatever its text layer says.
            listing = (await self._run([self.pdfimages, "-list", str(src)], None)).decode("utf-8", "replace")
            embedded = image_listing(listing)
            # Refuse before extracting anything: too many images, or any image too large.
            if len(embedded) > OCR_MAX_PDF_IMAGES:
                raise ScanError(f"PDF embeds {len(embedded)} images; at most {OCR_MAX_PDF_IMAGES} are checked")
            for page, w, h in embedded:
                if w * h > OCR_MAX_PIXELS:
                    raise ScanError(f"PDF page {page} embeds a {w}x{h} image, too large to check for secrets")
            need = {n for n, page in enumerate(pages, 1) if len(page.strip()) < 20} | pages_with_images(listing)
            if len(need) > OCR_MAX_PAGES:
                raise ScanError(f"PDF has {len(need)} pages with images or without text; OCR is limited "
                                f"to {OCR_MAX_PAGES}")
            parts = [text]
            if need:
                info = (await self._run([self.pdfinfo, "-box", "-f", "1", "-l", str(max(need)), str(src)], None))
                sizes = page_sizes(info.decode("utf-8", "replace"))
            for n in sorted(need):
                # Rendered at a fixed resolution (never shrunk, which could make small text
                # unreadable); a page too large at that resolution is refused instead.
                w, h = sizes.get(n, (0, 0))
                wpx, hpx = math.ceil(w / 72 * OCR_DPI), math.ceil(h / 72 * OCR_DPI)
                if not wpx or not hpx or wpx * hpx > OCR_MAX_PIXELS:
                    raise ScanError(f"PDF page {n} is too large to check for secrets at {OCR_DPI} dpi")
                out = Path(tmp) / f"p{n}"
                # The full page (MediaBox), so content outside the CropBox is read too; -W/-H
                # cap the output at the size just checked (the larger box), whatever the file claims.
                await self._run([self.pdftoppm, "-f", str(n), "-l", str(n), "-r", str(OCR_DPI),
                                 "-x", "0", "-y", "0", "-W", str(wpx), "-H", str(hpx),
                                 "-png", "-singlefile", str(src), str(out)], None)
                parts.append(await self._image(out.with_suffix(".png").read_bytes()))
            # Embedded images at their native resolution too, so a high-resolution
            # screenshot is read in full detail rather than as it appears on the page.
            images = Path(tmp) / "images"
            images.mkdir()
            await self._run([self.pdfimages, "-png", str(src), str(images / "img")], None)
            extracted = sorted(images.iterdir())
            if len(extracted) > OCR_MAX_PDF_IMAGES:
                raise ScanError(f"PDF embeds {len(extracted)} images; at most {OCR_MAX_PDF_IMAGES} are checked")
            for f in extracted:
                if f.suffix == ".png":
                    parts.append(await self._image(f.read_bytes()))
                else:  # formats pdfimages could not convert (e.g. JBIG2/CCITT as .pbm): unreadable here
                    raise ScanError(f"PDF embeds an image ({f.suffix}) that cannot be checked for secrets")
        return "\n".join(parts)

    def cached(self, raw: bytes) -> bool:
        return hashlib.sha256(raw).digest() in self.cache

    async def text_of(self, raw: bytes) -> str | None:
        if not self.available:
            return None
        key = hashlib.sha256(raw).digest()
        if key in self.cache:
            self.cache.move_to_end(key)
            return self.cache[key]
        if len(raw) > OCR_MAX_BYTES:
            raise ScanError(f"image or PDF of {len(raw) // 1_000_000} MB is too large to check for secrets")
        text = await (self._pdf(raw) if raw.startswith(b"%PDF-") else self._image(raw))
        self.cache[key] = text
        while len(self.cache) > OCR_CACHE:
            self.cache.popitem(last=False)
        return text


def _bytes_views(raw: bytes, media: str) -> list[str]:
    """Scannable text for decoded content, or ScanError if it cannot be scanned.

    Images and PDFs (recognised by their bytes, not the declared type): their readable
    text runs. Text: the text. Audio and video: nothing (flagged as attachments; voice
    features keep working). Any other binary content: its readable text runs, with a note.
    """
    media = (media or "").lower().split(";")[0].strip()
    if _is_image_or_pdf(raw[:16]):
        collected = _MEDIA.get()
        if collected is not None:  # redact() OCRs these after parsing
            collected.append(raw)
        return [_readable_runs(raw)]
    try:
        return [raw.decode("utf-8")]
    except UnicodeDecodeError:
        pass
    if media.startswith(("audio/", "video/")):
        return []
    _note(f"binary content ({media or 'unknown type'}) sent; only its readable text was scanned")
    return [_readable_runs(raw)]


def _multipart_views(body: bytes, content_type: str) -> list[str]:
    from email import policy
    from email.parser import BytesParser
    msg = BytesParser(policy=policy.HTTP).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\n\r\n" + body)
    if not msg.is_multipart():
        _note("malformed multipart body: scanned as plain text")
        return [body.decode("utf-8", errors="surrogateescape")]
    views = [body.decode("utf-8", errors="surrogateescape")]  # raw view, for rewriting
    for part in msg.walk():
        if part.is_multipart():
            continue
        views += _bytes_views(part.get_payload(decode=True) or b"", part.get_content_type())
    return views


def _numbers_only(value) -> bool:
    if isinstance(value, list):
        return all(_numbers_only(v) for v in value)
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def json_strings(obj, out: list[str], in_tools: bool = False, top: bool = True) -> None:
    """Collect every string in a parsed JSON document (objects as _Pairs).

    Every value of a duplicated key is collected: a server may read a different copy
    than Python's json would keep. Base64 payloads are decoded and scanned through
    _bytes_views (a finding inside one is removed by rebuilding the body); images and
    PDFs are also flagged as attachments.
    """
    if isinstance(obj, str):
        if len(obj) >= MIN_LEN:
            out.append(obj)
    elif isinstance(obj, int) and not isinstance(obj, bool):
        if obj >= 10 ** (MIN_LEN - 1):  # ID numbers sent as JSON numbers
            out.append(str(obj))
    elif isinstance(obj, _Pairs):
        keys = [k for k, _ in obj]
        unique = dict(obj) if len(set(keys)) == len(keys) else None
        payload = None
        if unique is not None and unique.get("type") == "base64" and isinstance(unique.get("data"), str):
            payload = unique["data"]
            media = str(unique.get("media_type", "")).lower()[:60]
            if _is_base64(payload):
                out.extend(_bytes_views(base64.b64decode(payload), media))
            else:
                payload = None  # not really base64: scan it like any other string
        for key, value in obj:
            if len(key) >= MIN_LEN:
                out.append(key)
            if payload is not None and key == "data":
                continue
            if in_tools and key in _SCHEMA_NUMBER_KEYS and _numbers_only(value):
                continue
            json_strings(value, out, in_tools or (top and key == "tools"), False)
    elif isinstance(obj, list):
        for item in obj:
            json_strings(item, out, in_tools, False)


def texts_of(body: bytes, content_type: str = "") -> list[str]:
    """Every text view of a request body that must be scanned (may raise ScanError),
    including the decoded text of readable base64 inside it."""
    views = _plain_texts_of(body, content_type)
    return views + [dec for t in views for _, dec, _ in decoded_pairs(t)]


# --- Encoded secrets -------------------------------------------------------------------
# Base64 that decodes to readable text (an "Authorization: Basic ..." header in a curl
# command, a docker config "auth", a Kubernetes Secret's data, a JWT's claims) is decoded
# and scanned too; when the decoded text holds a secret, the encoded original is redacted.
# A run may follow '=' (KEY=<base64>, auth=<base64>); not the middle of a longer run.
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_\-])([A-Za-z0-9+/_\-]{16,}={0,2})(?![A-Za-z0-9+/=_\-])")
# What makes a run a credential by position: "Basic <run>", or an "auth" setting.
_B64_CRED_BEFORE = re.compile(r"(?i)(?:\bbasic[ \t]+|\bauth[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?)$")
_B64_CRED = re.compile(r"^([^:\s]{1,256}):(\S{1,256})$")
B64_RUN_MAX = 100_000        # longer runs are files (images, archives), handled elsewhere
B64_RUNS_PER_TEXT = 200
_DECODED_CACHE: OrderedDict[bytes, tuple] = OrderedDict()


def _b64_text(run: str) -> str | None:
    """The text a base64 (or base64url) run decodes to, if it is readable text."""
    s = run.rstrip("=")
    if len(s) % 4 == 1 or len(s) > B64_RUN_MAX:
        return None
    alt = b"-_" if ("-" in s or "_" in s) else b"+/"
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), altchars=alt, validate=True)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if len(text) < 6 or sum(c.isprintable() or c in "\n\r\t" for c in text) < len(text) * 0.95:
        return None
    return text


def decoded_pairs(text: str) -> tuple[tuple[str, str, bool], ...]:
    """(encoded run, decoded text, is a credential) for the readable base64 in text."""
    if len(text) < 16:
        return ()
    h = hashlib.sha256(_utf8(text)).digest()
    hit = _DECODED_CACHE.get(h)
    if hit is not None:
        _DECODED_CACHE.move_to_end(h)
        return hit
    out = []
    for m in _B64_RUN.finditer(text):
        if len(out) >= B64_RUNS_PER_TEXT:
            break
        decoded = _b64_text(m.group(1))
        if decoded is None:
            continue
        cred = (_B64_CRED.match(decoded) is not None
                and _B64_CRED_BEFORE.search(text[max(0, m.start() - 40):m.start()]) is not None)
        out.append((m.group(1), decoded, cred))
    hit = _DECODED_CACHE[h] = tuple(out)
    while len(_DECODED_CACHE) > CACHE_SIZE:
        _DECODED_CACHE.popitem(last=False)
    return hit


def basic_auth_hits(texts: list[str]) -> list[tuple[str, str]]:
    """Credentials sent as base64 user:password ("Basic ...", docker "auth"): the encoded
    run and the password itself, so it is also redacted wherever it appears in clear."""
    out = set()
    for t in texts:
        for run, decoded, cred in decoded_pairs(t):
            if not cred:
                continue
            pw = _B64_CRED.match(decoded).group(2)
            if _FALLBACK_PW_PLACEHOLDERS.match(pw) or _FALLBACK_VARREF.match(pw):
                continue
            out.add(("basic-auth", run))
            if len(pw) >= MIN_LEN:
                out.add(("basic-auth", pw))
    return sorted(out)


def encoded_hits(texts: list[str], secrets) -> list[tuple[str, str]]:
    """(rule, encoded run) for each readable base64 run whose decoded text holds a secret."""
    out = set()
    for t in texts:
        for run, decoded, _ in decoded_pairs(t):
            rules = sorted({r for r, s in secrets if s != run and contains_secret(decoded, s)},
                           key=lambda r: (r != "known-secret", r))  # a listed value names it first
            if rules:
                out.add((rules[0], run))
    return sorted(out)


def _plain_texts_of(body: bytes, content_type: str = "") -> list[str]:
    try:
        doc = json.loads(body, object_pairs_hook=_Pairs)
    except ValueError:
        if content_type.lower().startswith("multipart/"):
            return _multipart_views(body, content_type)
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:  # binary body
            return [body.decode("utf-8", errors="surrogateescape")] + _bytes_views(body, content_type)
        views = [text]
        if "%" in text or "+" in text:  # form bodies: scan the decoded view too
            decoded = unquote_plus(text)
            if decoded != text:
                views.append(decoded)
        return views
    out: list[str] = []
    json_strings(doc, out)
    return out


# In a raw JSON body the text "line\n1234" is stored as "line\\n1234": the escape ends in a
# letter. When rewriting raw bytes, a JSON escape right before a value counts as a boundary,
# exactly as the newline it stands for does in the decoded text that detection sees.
_ESCAPE_BEFORE = rb'(?<=\\[ntrbf/"\\])|(?<=\\u[0-9A-Fa-f]{4})'


def _word_rx(value: str | bytes):
    """Match value only where it is not part of a longer word (for short secrets)."""
    if isinstance(value, bytes):
        return re.compile(rb"(?:" + _ESCAPE_BEFORE + rb"|(?<![A-Za-z0-9]))" + re.escape(value) + rb"(?![A-Za-z0-9])")
    # Letters and digits of any script: a short value glued to Ethiopic or accented letters
    # is part of a longer word, not the value.
    return re.compile(_WORD_BEFORE_U + re.escape(value) + _WORD_AFTER_U)


# Labels ai-dlp writes into markers: "known-secret" plus every rule id gitleaks has
# reported (ids come from the rules, never from request content).
MARKER_LABELS: set[str] = {"known-secret", "url-password", "password-assignment", "password-like", "token-like",
                            "possible-password", "possible-token"}  # the last two: 0.3.1 names


def is_own_marker(value: str) -> bool:
    """True if value is exactly a marker ai-dlp writes, e.g. [REDACTED:aws-access-token]
    echoed back in a conversation. Text merely shaped like one ([REDACTED:hunter2]) is not."""
    m = MARKER_RX.fullmatch(value)
    return m is not None and m.group(1) in MARKER_LABELS


def _without_markers(text: str, labels) -> str:
    """Text with the markers ai-dlp itself inserted ([REDACTED:<label>] for these exact
    labels) blanked out, so a secret that happens to be part of a marker (a URL password
    "password" and the marker [REDACTED:url-password]) is not mistaken for one that is
    still there. Only real labels are matched: text merely shaped like a marker, such as
    [REDACTED:<the secret>], is still checked."""
    if not labels:
        return text
    marker = re.compile(r"\[REDACTED:(?:" + "|".join(map(re.escape, sorted(labels))) + r")(?::[0-9a-f]{%d})?\]"
                        % MARKER_ID_LEN)
    return marker.sub(" ", text)


_DIGITS = re.compile(r"[0-9][0-9 \-]*[0-9]")


def _is_number(secret: str) -> bool:
    """ID numbers and the like: matched only where they stand alone, never as part of a
    longer number or word (so a FIN's digits inside a timestamp are left alone)."""
    return _DIGITS.fullmatch(secret) is not None


def _number_rx(value):
    """The same boundaries as the ID-number rules: not next to letters, digits, '_' or '-',
    not after '.', and not before '.' + digit. So the digits inside a decimal (0.123...),
    a negative number, a UUID or a version are never touched."""
    if isinstance(value, bytes):
        return re.compile(rb"(?:" + _ESCAPE_BEFORE + rb"|(?<![0-9A-Za-z_.\-]))" + re.escape(value)
                          + rb"(?![0-9A-Za-z_\-]|\.[0-9])")
    return re.compile(r"(?<![0-9A-Za-z_.\-])" + re.escape(value) + r"(?![0-9A-Za-z_\-]|\.[0-9])")


def contains_secret(text: str, secret: str) -> bool:
    if _is_number(secret):
        return _number_rx(secret).search(text) is not None
    if len(secret) >= SHORT_LEN:
        return secret in text
    return _word_rx(secret).search(text) is not None


def _valid_json(body: bytes) -> bool:
    try:
        json.loads(body)
        return True
    except ValueError:
        return False


def _json_string_spans(body: bytes) -> list[tuple[int, int]] | None:
    """(start, end) of every string literal in a JSON body, or None if it is not JSON."""
    if body.lstrip()[:1] not in (b"{", b"["):
        return None
    spans, i, n = [], 0, len(body)
    while i < n:
        if body[i] == 0x22:  # "
            start, i = i, i + 1
            while i < n and body[i] != 0x22:
                i += 2 if body[i] == 0x5C else 1  # skip escaped characters
            spans.append((start, i))
        i += 1
    return spans


def _inside(spans: list[tuple[int, int]], pos: int) -> bool:
    import bisect
    k = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    return k >= 0 and spans[k][0] < pos < spans[k][1]


_SCHEMA_KEY_BEFORE = re.compile(rb'"(' + b"|".join(k.encode() for k in sorted(_SCHEMA_NUMBER_KEYS))
                                + rb')"\s*:\s*$')


def _tools_span(body: bytes) -> tuple[int, int] | None:
    """Byte range of the value of the top-level "tools" key in a JSON object body."""
    i, n, depth = 0, len(body), 0
    while i < n:
        c = body[i]
        if c == 0x22:  # string
            start, i = i, i + 1
            while i < n and body[i] != 0x22:
                i += 2 if body[i] == 0x5C else 1
            if depth == 1 and body[start + 1:i] == b"tools":
                j = i + 1
                while j < n and body[j] in b" \t\r\n":
                    j += 1
                if j < n and body[j] == 0x3A:  # ':' : this string is the key
                    j += 1
                    while j < n and body[j] in b" \t\r\n":
                        j += 1
                    if j >= n or body[j] not in b"[{":
                        return None  # only a list or object can hold tool definitions
                    k, d = j, 0
                    while k < n:  # find the end of the value
                        b = body[k]
                        if b == 0x22:
                            k += 1
                            while k < n and body[k] != 0x22:
                                k += 2 if body[k] == 0x5C else 1
                        elif b in b"[{":
                            d += 1
                        elif b in b"]}":
                            d -= 1
                            if d == 0:
                                return j, k + 1
                        k += 1
                    return None
        elif c in b"[{":
            depth += 1
        elif c in b"]}":
            depth -= 1
        i += 1
    return None


def _schema_limit(body: bytes, pos: int, tools: tuple[int, int] | None) -> bool:
    """True if the bare number at pos is a schema limit inside the top-level "tools"."""
    if tools is None or not tools[0] <= pos < tools[1]:
        return False
    return _SCHEMA_KEY_BEFORE.search(body[max(tools[0], pos - 80):pos]) is not None


def _replace_number(body: bytes, secret: str, mark: bytes) -> tuple[bytes, int]:
    """Replace a stand-alone number. Where it is a bare JSON number ("fin": 123456789012,
    outside any string) the marker is quoted, so the request stays valid JSON; inside a
    string it is replaced as text."""
    forms = {secret.encode(), quote(secret, safe="").encode(), quote_plus(secret, safe="").encode()}
    spans = tools = None

    def sub(m: re.Match[bytes]) -> bytes:
        bare = spans is not None and not _inside(spans, m.start())
        if bare and _schema_limit(m.string, m.start(), tools):
            return m.group(0)  # a JSON-schema limit, not data: leave the number as it is
        return b'"' + mark + b'"' if bare else mark
    total = 0
    for form in forms:
        spans = _json_string_spans(body)
        tools = _tools_span(body) if spans is not None else None
        changed = 0

        def counted(m: re.Match[bytes]) -> bytes:
            nonlocal changed
            new = sub(m)
            changed += new != m.group(0)
            return new
        body = _number_rx(form).sub(counted, body)
        total += changed
    return body, total


# --- Many values, one pass ----------------------------------------------------------
# A request is checked for every listed, harvested and learned value, and rewritten for
# every finding: thousands of values in a body of a megabyte or more. One pass per value
# made that values x size (tens of seconds for a long conversation, resent every turn).
# The values are built into one regex instead, shaped as a prefix tree so each position
# costs little whatever the number of values, and the body is scanned once. Each kind
# of value keeps its own boundaries: ID numbers stand alone, short values are whole
# words, longer ones match anywhere. ai-dlp's own markers are matched first and left as
# they are, and at each position the longest value wins.
_MATCHER_CACHE: OrderedDict[tuple, "re.Pattern"] = OrderedDict()
MATCHER_CACHE_SIZE = 64


def _trie_rx(words) -> str:
    """A regex (str) matching any of words, longest first, as a prefix tree."""
    root: dict = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node) -> str:
        # Collapse a single-child chain into one literal: keeps the nesting shallow.
        lit = []
        while len(node) == 1 and "" not in node:
            ch, node = next(iter(node.items()))
            lit.append(re.escape(ch))
        end = "" in node
        alts = [re.escape(ch) + build(child) for ch, child in sorted((k, v) for k, v in node.items() if k)]
        if not alts:
            return "".join(lit)
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return "".join(lit) + ("(?:" + body + ")?" if end else body)
    return build(root) if root else "(?!)"


# Boundaries, as in _number_rx and _word_rx (the bytes forms also accept a JSON escape
# such as \n right before a value, as a boundary).
_NUM_BEFORE = r"(?<![0-9A-Za-z_.\-])"
_NUM_AFTER = r"(?![0-9A-Za-z_\-]|\.[0-9])"
_WORD_BEFORE_U = r"(?<![^\W_])"    # str patterns: letters and digits of any script
_WORD_AFTER_U = r"(?![^\W_])"
_WORD_BEFORE = r"(?<![A-Za-z0-9])"
_WORD_AFTER = r"(?![A-Za-z0-9])"
_ESC_BEFORE = r'(?<=\\[ntrbf/"\\])|(?<=\\u[0-9A-Fa-f]{4})'


def _matcher(numbers, short, long, as_bytes: bool, find_all: bool = False, markers_first: bool = False):
    """One compiled regex for three sets of str values. Groups: 1 a long value, 2 a
    marker (skipped: tried after long values, as before, so a fake marker such as
    "[REDACTED:<password>]" that is itself a listed value is still replaced), 3 a short
    value, 4 a number. find_all: a zero-width lookahead, so
    every value is found even where matches overlap (for presence checks). markers_first:
    markers are tried before long values too (the passes after the first, so nothing is
    replaced inside a marker the first pass inserted)."""
    labels = frozenset(MARKER_LABELS)
    key = (frozenset(numbers), frozenset(short), frozenset(long), as_bytes, find_all, markers_first, labels)
    hit = _MATCHER_CACHE.get(key)
    if hit is not None:
        _MATCHER_CACHE.move_to_end(key)
        return hit
    if as_bytes:
        enc = lambda v: _utf8(v).decode("latin-1")  # noqa: E731
        numbers, short, long = map(lambda vs: [enc(v) for v in vs], (numbers, short, long))
        num_b = f"(?:{_ESC_BEFORE}|{_NUM_BEFORE})"
        word_b = f"(?:{_ESC_BEFORE}|{_WORD_BEFORE})"
    else:
        num_b, word_b = _NUM_BEFORE, _WORD_BEFORE_U
    parts = [f"({_trie_rx(long)})" if long else "((?!))",
             # Only markers ai-dlp writes (its real labels), as in _without_markers: text merely
             # shaped like one ("[REDACTED:<an ID>]") shields nothing.
             r"(\[REDACTED:(?:%s)(?::[0-9a-f]{%d})?\])" % ("|".join(map(re.escape, sorted(labels))), MARKER_ID_LEN),
             f"{word_b}({_trie_rx(short)}){_WORD_AFTER if as_bytes else _WORD_AFTER_U}" if short else "((?!))",
             f"{num_b}({_trie_rx(numbers)}){_NUM_AFTER}" if numbers else "((?!))"]
    if markers_first and long:   # long values never start where a marker does
        parts[0] = f"(?!{parts[1][1:-1]})" + parts[0]
    rx = "|".join(parts)
    if find_all:
        rx = f"(?=(?:{rx}))"
    flags = re.DOTALL
    compiled = re.compile(rx.encode("latin-1") if as_bytes else rx, flags)
    _MATCHER_CACHE[key] = compiled
    while len(_MATCHER_CACHE) > MATCHER_CACHE_SIZE:
        _MATCHER_CACHE.popitem(last=False)
    return compiled


def _split(values):
    """(numbers, short, long) by how each value is matched (see contains_secret)."""
    numbers, short, long = [], [], []
    for v in values:
        (numbers if _is_number(v) else long if len(v) >= SHORT_LEN else short).append(v)
    return numbers, short, long


def _present_anywhere(text: str, forms) -> set[str]:
    """The forms that occur in text as plain substrings (no boundaries), in one pass."""
    if not forms:
        return set()
    rx = _matcher((), (), sorted(forms), as_bytes=False, find_all=True)
    found = {m.group(1) for m in rx.finditer(text) if m.group(1) is not None}
    # Forms inside a longer form found at the same position are checked one by one.
    if found:
        found |= {f for f in forms if f not in found and any(f in g for g in found) and f in text}
    return found


def present_values(texts, values) -> set[str]:
    """The values contains_secret would find in any of texts: one pass per text."""
    values = set(values)
    numbers, short, long = _split(values)
    if not values or not texts:
        return set()
    rx = _matcher(numbers, short, long, as_bytes=False, find_all=True)
    found: set[str] = set()
    for text in texts:
        hits = {g for m in rx.finditer(text) for g in (m.group(1), m.group(3), m.group(4)) if g is not None}
        # A value may also sit inside a longer one found at the same position (a FIN
        # inside a grouped FAN, a short value inside a long one): checked one by one.
        if hits:
            hits |= {v for v in values - hits if any(v in h for h in hits) and contains_secret(text, v)}
        found |= hits
    return found


# --- Per piece, cached --------------------------------------------------------------
# An agent resends the whole conversation every turn: only the newest message is new.
# So the body is handled in pieces (each JSON string literal, and the bytes between
# them), and what is found in a piece is cached by its content. A resent turn then only
# looks at the new pieces, and no single regex call runs over the whole body (Python
# keeps one thread running at a time, and a long regex call holds it: the proxy's other
# connections would wait for it).

# A JSON string literal (an unterminated one runs to the end, as _json_string_spans reads it).
_STR_LITERAL = re.compile(rb'"[^"\\]*(?:\\(?:.|\Z)[^"\\]*)*(?:"|\Z)', re.DOTALL)
_LAST_SEGMENTS: list = []   # [(digest of the body, its segments)]: the same body is split once


def _segments(body: bytes) -> list[tuple[int, int, bool]] | None:
    """(start, end, is_string_literal) covering a JSON-shaped body: every string literal,
    quotes included, and the bytes between them. None if the body is not JSON-shaped.
    A value that does not contain '"' never spans two pieces."""
    if body.lstrip()[:1] not in (b"{", b"["):
        return None
    key = _digest(body)
    if _LAST_SEGMENTS and _LAST_SEGMENTS[0][0] == key:
        return _LAST_SEGMENTS[0][1]
    out, pos = [], 0
    for m in _STR_LITERAL.finditer(body):
        if m.start() > pos:
            out.append((pos, m.start(), False))
        out.append((m.start(), m.end(), True))
        pos = m.end()
    if pos < len(body):
        out.append((pos, len(body), False))
    _LAST_SEGMENTS[:] = [(key, out)]
    return out


_PRESENCE: OrderedDict = OrderedDict()   # (kind, digest of a text) -> (forms checked, forms present)
PRESENCE_CACHE_SIZE = 60_000            # about 15 MB a process when full
_NONE_PRESENT: frozenset = frozenset()  # shared: most pieces hold none of the values
_FORM_SETS: dict = {}                    # one object per distinct set of forms (cheap identity checks)


def _canonical(forms: frozenset) -> frozenset:
    hit = _FORM_SETS.get(forms)
    if hit is None:
        if len(_FORM_SETS) >= 64:
            _FORM_SETS.clear()
        _FORM_SETS[forms] = hit = forms
    return hit


def _digest(text) -> bytes:
    data = text if isinstance(text, bytes) else _utf8(text)
    return hashlib.blake2b(data, digest_size=16).digest()


def _substrings_in(text, forms) -> set:
    """The forms (all str, or all bytes, as text) that occur in text as plain substrings."""
    if not forms:
        return set()
    if len(forms) <= 24:
        return {f for f in forms if f in text}
    as_bytes = isinstance(text, bytes)
    values = [f.decode("utf-8", errors="surrogateescape") for f in forms] if as_bytes else list(forms)
    rx = _matcher((), (), sorted(values), as_bytes=as_bytes, find_all=True)
    found = {m.group(1) for m in rx.finditer(text) if m.group(1) is not None}
    if found:  # forms inside a longer form found at the same position: checked one by one
        found |= {f for f in forms if f not in found and any(f in g for g in found) and f in text}
    return found


def _present_each(texts, forms, kind: str) -> list[frozenset]:
    """For each text, the forms that occur in it as substrings. Cached per text: a text
    seen before is only checked for the forms it was not checked for yet."""
    forms = _canonical(frozenset(forms))
    out: list[frozenset] = []
    need_from: dict[int, tuple] = {}   # id(forms checked before) -> (that set, forms still to check)
    for text in texts:
        key = (kind, _digest(text))
        hit = _PRESENCE.get(key)
        if hit is not None and hit[0] is forms:
            _PRESENCE.move_to_end(key)
            out.append(hit[1])
            continue
        checked, present = hit if hit is not None else (frozenset(), frozenset())
        entry = need_from.get(id(checked))
        if entry is None:
            entry = need_from[id(checked)] = (checked, forms - checked)
        found = frozenset((present & forms) | _substrings_in(text, entry[1])) or _NONE_PRESENT
        _PRESENCE[key] = (forms, found)
        _PRESENCE.move_to_end(key)
        out.append(found)
    while len(_PRESENCE) > PRESENCE_CACHE_SIZE:
        _PRESENCE.popitem(last=False)
    return out


def present_in_body(body: bytes, forms) -> set[bytes]:
    """The forms (bytes) that occur anywhere in a raw body, piece by piece, cached."""
    forms = set(forms)
    quoted = {f for f in forms if b'"' in f}   # may span two pieces: checked on the whole body
    segs = _segments(body)
    pieces = [body[a:b] for a, b, _ in segs] if segs is not None else [body]
    found = set().union(*_present_each(pieces, forms - quoted, "listed")) if pieces else set()
    return found | {f for f in quoted if f in body}


def present_in_views(views: list[str], values) -> set[str]:
    """The values contains_secret finds in any of views (with ai-dlp's markers blanked
    out): a cached substring check per view, then the exact check where one occurs."""
    values = set(values)
    found: set[str] = set()
    if not values:
        return found
    for view, there in zip(views, _present_each(views, values, "view")):
        if there - found:
            blank = _without_markers(view, MARKER_LABELS)
            found |= {v for v in there - found if contains_secret(blank, v)}
    return found


_SEG_DONE: OrderedDict = OrderedDict()   # key -> (rewritten piece, counts per rule)
SEG_CACHE_SIZE = 50_000
SEG_CACHE_BYTES = 32_000_000   # of rewritten pieces kept (a piece can be tens of kilobytes)
_seg_bytes = 0


def replace_all(body: bytes, hits: list[tuple[str, str]], counts: Counter) -> bytes:
    """Replace every encoding of each secret in the raw body (short ones as whole words,
    numbers where they stand alone). A bare JSON number becomes a quoted marker so the
    request stays valid JSON; a JSON-schema limit inside the top-level "tools" is left
    alone. Done piece by piece (see _segments), and only in the pieces that hold one of
    the values; a piece seen before with the same values is not done again."""
    if not hits:
        return body
    marks: dict[bytes, tuple[str, bytes]] = {}   # encoded form -> (rule, marker)
    kind: dict[bytes, str] = {}                  # encoded form -> numbers / short / long
    for rule, secret in hits:  # longest first: a form two values share goes to the longer
        mark = placeholder(rule, secret)
        if _is_number(secret):
            forms, k = {secret, quote(secret, safe=""), quote_plus(secret, safe="")}, "numbers"
        else:
            forms = {f.decode("utf-8", errors="surrogateescape") for f in encodings(secret)}
            k = "long" if len(secret) >= SHORT_LEN else "short"
        for form in forms:
            key = _utf8(form)
            if key not in marks:
                marks[key], kind[key] = (rule, mark), k
    quoted = {f for f in marks if b'"' in f}
    if quoted and any(f in body for f in quoted):
        # Rare: a value holding '"' can span two pieces, and its neighbours' boundaries
        # depend on it: everything is done on the whole body at once, as one piece.
        return _replace_whole(body, marks, kind, counts)
    segs = _segments(body)
    pieces = [(a, b, lit) for a, b, lit in segs] if segs is not None else [(0, len(body), None)]
    present = _present_each([body[a:b] for a, b, _ in pieces], set(marks) - quoted, "raw")
    labels = frozenset(MARKER_LABELS)
    tools: list = []   # the top-level "tools" range, found only if a bare number needs it

    def limit_at(pos: int) -> bool:
        if not tools:
            tools.append(_tools_span(body))
        return _schema_limit(body, pos, tools[0])
    out = []
    for (a, b, lit), there in zip(pieces, present):
        piece = body[a:b]
        if there:
            piece = _replace_piece(piece, {f: marks[f] for f in there}, kind, counts, labels,
                                   bare=lit is False, limit_at=lambda pos, a=a: limit_at(a + pos))
        out.append(piece)
    return b"".join(out)


def _replace_piece(piece, marks, kind, counts, labels, bare, limit_at) -> bytes:
    key = (_digest(piece), tuple(sorted((f, kind[f], m) for f, (_, m) in marks.items())), labels, bare)
    hit = _SEG_DONE.get(key)
    if hit is None or bare:   # (a bare number's result depends on where it sits: not cached)
        done: Counter = Counter()
        numbers, short, long = [], [], []
        for f in marks:
            {"numbers": numbers, "short": short, "long": long}[kind[f]].append(
                f.decode("utf-8", errors="surrogateescape"))
        out = piece
        for n_pass in range(MAX_REPLACE_PASSES):
            before = out
            rx = _matcher(numbers, short, long, as_bytes=True, markers_first=n_pass > 0)
            out = _sub_pass(rx, out, marks, done, lambda pos: bare, limit_at)
            if out == before:
                break
        hit = (out, tuple(done.items()))
        if not bare and len(out) <= SEG_CACHE_BYTES // 8:
            global _seg_bytes
            _SEG_DONE[key] = hit
            _seg_bytes += len(out)
            while _SEG_DONE and (len(_SEG_DONE) > SEG_CACHE_SIZE or _seg_bytes > SEG_CACHE_BYTES):
                _seg_bytes -= len(_SEG_DONE.popitem(last=False)[1][0])
    else:
        _SEG_DONE.move_to_end(key)
    for rule, n in hit[1]:
        counts[rule] += n
    return hit[0]


def _replace_whole(body, marks, kind, counts) -> bytes:
    """The same replacement on a whole body, string literals located by _json_string_spans."""
    numbers, short, long = [], [], []
    for f in marks:
        {"numbers": numbers, "short": short, "long": long}[kind[f]].append(f.decode("utf-8", errors="surrogateescape"))
    for n_pass in range(MAX_REPLACE_PASSES):
        before = body
        spans = _json_string_spans(body) if numbers else None
        tools = _tools_span(body) if spans is not None else None
        rx = _matcher(numbers, short, long, as_bytes=True, markers_first=n_pass > 0)
        body = _sub_pass(rx, body, marks, counts,
                         lambda pos, spans=spans: spans is not None and not _inside(spans, pos),
                         lambda pos, body=body, tools=tools: _schema_limit(body, pos, tools))
        if body == before:
            break
    return body


# Values written back to back (a marker followed directly by another value) only get their boundaries once a
# neighbour has been replaced, as when values were replaced one at a time: the pass is
# repeated while it still changes something (rarely more than twice).
MAX_REPLACE_PASSES = 4


_U_ESCAPE = re.compile(rb"\\u([0-9A-Fa-f]{4})")


def _escape_at(data: bytes, i: int):
    """The code unit of a JSON \\uXXXX escape starting at i, or None (also when the
    backslash is itself escaped: an odd number of backslashes before it)."""
    m = _U_ESCAPE.match(data, i) if i >= 0 else None
    if not m:
        return None
    n = 0
    while i - n - 1 >= 0 and data[i - n - 1] == 0x5C:
        n += 1
    return int(m.group(1), 16) if n % 2 == 0 else None


def _letter_at(data: bytes, pos: int, before: bool) -> bool:
    """Is the character just before (or at) pos a letter or digit that is not ASCII: raw
    UTF-8, or a JSON \\uXXXX escape (a surrogate pair is put together; half a pair is no
    letter)? ASCII neighbours are the pattern's own business."""
    cp = _escape_at(data, pos - 6) if before else _escape_at(data, pos)
    if cp is not None:
        if before and 0xDC00 <= cp <= 0xDFFF:
            high = _escape_at(data, pos - 12)
            if high is None or not 0xD800 <= high <= 0xDBFF:
                return False
            cp = 0x10000 + ((high - 0xD800) << 10) + (cp - 0xDC00)
        elif not before and 0xD800 <= cp <= 0xDBFF:
            low = _escape_at(data, pos + 6)
            if low is None or not 0xDC00 <= low <= 0xDFFF:
                return False
            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
        elif 0xD800 <= cp <= 0xDFFF:
            return False
        return chr(cp).isalnum()
    for k in range(1, 5):
        chunk = data[max(0, pos - k):pos] if before else data[pos:pos + k]
        if len(chunk) < k:
            break
        try:
            ch = chunk.decode("utf-8")
        except UnicodeDecodeError:
            continue
        return len(ch) == 1 and not ch.isascii() and ch.isalnum()
    return False


def _sub_pass(rx, data: bytes, marks, counts, bare_at, limit_at) -> bytes:
    def repl(m: re.Match[bytes]) -> bytes:
        if m.group(2) is not None:
            return m.group(2)  # one of ai-dlp's markers: never rewritten
        if m.group(3) is not None and (_letter_at(data, m.start(3), True) or _letter_at(data, m.end(3), False)):
            return m.group(0)  # a short value inside a longer word (see _word_rx)
        value = m.group(1) or m.group(3) or m.group(4)
        rule, mark = marks[value]
        if m.group(4) is not None and bare_at(m.start()):
            if limit_at(m.start()):
                return value  # a JSON-schema limit, not data
            mark = b'"' + mark + b'"'   # a bare JSON number: keep the JSON valid
        counts[rule] += 1
        return mark
    return rx.sub(repl, data)


# Built-in patterns, used only if gitleaks itself fails, so a request is still redacted
# rather than blocked or sent unscanned. (rule id, pattern, group holding the secret)
_FALLBACK_RULES = [(rule, re.compile(rx), group) for rule, rx, group in [
    ("private-key", r"-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,20000}?-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----", 0),
    ("anthropic-api-key", r"sk-ant-[A-Za-z0-9]{2,12}-[A-Za-z0-9_\-]{30,}", 0),
    ("openai-api-key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{30,}", 0),
    ("aws-access-token", r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b", 0),
    ("github-pat", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", 0),
    ("github-fine-grained-pat", r"\bgithub_pat_[A-Za-z0-9_]{50,255}\b", 0),
    ("gitlab-pat", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", 0),
    ("slack-token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0),
    ("gcp-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
    ("stripe-access-token", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b", 0),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", 0),
    ("url-password", r"(?i)[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\"'\\]{1,64}:([^\s@/\"'\\<>{}]{3,128})@", 1),
    ("password-assignment", r"(?i)(?:password|passwd|pwd|secret)[\"']?[ \t]{0,3}[:=][ \t]{0,3}"
                            r"(?:\"([^\"\s]{4,200})\"|'([^'\s]{4,200})'|([^\s\"'`]{4,200})(?=[\r\n]|$))", None),
    ("fayda-regid", r"(?<![0-9A-Za-z_.\-])([0-9]{29})(?![0-9A-Za-z_\-]|\.[0-9])", 1),
    ("fayda-fan-vid", r"(?<![0-9A-Za-z_.\-])([0-9]{16}|[0-9]{4}[ \-][0-9]{4}[ \-][0-9]{4}[ \-][0-9]{4})(?![0-9A-Za-z_\-]|\.[0-9])", 1),
    ("fayda-fin-uin", r"(?<![0-9A-Za-z_.\-])([0-9]{12}|[0-9]{4}[ \-][0-9]{4}[ \-][0-9]{4})(?![0-9A-Za-z_\-]|\.[0-9])", 1),
]]
_FALLBACK_PLACEHOLDERS = re.compile(r"(?i)^(null|none|true|false|password|secret|changeme|example|x+|\*+|<[^>]*>|\[REDACTED:[^\]]*\]"
                                    r"|9007199254740991|9007199254740992|4503599627370496)$")
# As in gitleaks.toml: variable references and templates (any password value), code
# (only an unquoted password-assignment value, checked on the whole match) and, for
# URL passwords, only an environment variable.
# Placeholders: the same patterns as the rules' allowlists in gitleaks.toml (tested).
_FALLBACK_PW_PLACEHOLDERS = re.compile(r"""(?i)^(null|none|nil|true|false|undefined|empty|string|required|optional|changeme|change_me|password|passwd|secret|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\*+|\.+|<[^>]*>)$""")
_FALLBACK_URL_PLACEHOLDERS = re.compile(r"""(?i)^(password|passwd|pass|pwd|secret|changeme|change_me|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\*+|\.+)$""")
_FALLBACK_VARREF = re.compile(r"^(\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|\$\([^)]*\)|\{\{.*\}\}|%\([^)]*\)s)$")
_FALLBACK_CODE = re.compile(r"""(?i)[:=][ \t]{0,3}([a-z_][a-z_.]*(\([^()"']*\)[);,]*|[);,]+)|\$[0-9]+)[\r\n]?$""")
_FALLBACK_URLVAR = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")


# As in gitleaks.toml: the shell's working folder in `env` output is not a password.
_FALLBACK_PWD = re.compile(r"^PWD=(?:~|/)[A-Za-z0-9_.\-/~]*$")
_PWD_LINE_START = re.compile(r"(?:^|\n)(?:export[ \t]+|declare -x[ \t]+)?(?:OLD)?$")
PASSWORD_RULES = ("password-assignment", "url-password")


def fallback_scan(texts: list[str], only: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    found = set()
    rules = [r for r in _FALLBACK_RULES if not only or r[0] in only]
    for text in texts:
        for rule, rx, group in rules:
            for m in rx.finditer(text):
                # group None: the first alternative that matched (quoted or not)
                secret = m.group(group) if group is not None else next((g for g in m.groups() if g), None)
                if not secret or _FALLBACK_PLACEHOLDERS.match(secret):
                    continue
                if rule == "url-password" and (_FALLBACK_URLVAR.match(secret)
                                               or _FALLBACK_URL_PLACEHOLDERS.match(secret)):
                    continue
                if (rule == "password-assignment" and _FALLBACK_PWD.match(m.group(0))
                        and _PWD_LINE_START.search(text, max(0, m.start() - 16), m.start())):
                    continue  # PWD=/home/me/project in `env` output: the shell's working folder
                if rule == "password-assignment" and (_FALLBACK_VARREF.match(secret)
                                                      or _FALLBACK_PW_PLACEHOLDERS.match(secret)
                                                      or _FALLBACK_CODE.search(m.group(0))
                                                      or _FALLBACK_NOT_SECRET.search(m.group(0))):
                    continue
                found.add((rule, secret))
    return sorted(found, key=lambda rs: len(rs[1]), reverse=True)


# Words of the AI services' APIs (content block types, encodings, roles, media types).
# A finding equal to one of these is not a secret, and redacting it everywhere would break
# the request (an image block's source type is the name of its encoding). A fixed list:
# nothing a request contains can add to it.
API_WORDS = frozenset({
    "ba" + "se64", "url", "file", "text", "image", "document", "tool_use", "tool_result",
    "server_tool_use", "web_search_tool_result", "thinking", "redacted_thinking", "ephemeral",
    "user", "assistant", "system", "developer", "tool", "function", "auto", "any", "none",
    "input_text", "input_image", "input_file", "output_text", "image_url", "function_call",
    "function_call_output", "message", "json_object", "json_schema",
    "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "text/plain",
})


_PASSWORD_CACHE: OrderedDict[bytes, tuple] = OrderedDict()


def password_rules_cached(texts: list[str]) -> list[tuple[str, str]]:
    """fallback_scan(texts, PASSWORD_RULES), cached per text (resent history is not
    scanned again)."""
    found = set()
    for text in texts:
        key = _digest(text)
        hit = _PASSWORD_CACHE.get(key)
        if hit is None:
            hit = _PASSWORD_CACHE[key] = tuple(fallback_scan([text], PASSWORD_RULES))
            while len(_PASSWORD_CACHE) > AUDIT_CACHE_MAX:
                _PASSWORD_CACHE.popitem(last=False)
        else:
            _PASSWORD_CACHE.move_to_end(key)
        found.update(hit)
    return sorted(found, key=lambda rs: len(rs[1]), reverse=True)


# --- Personal data ------------------------------------------------------------------
# Built-in rules (not gitleaks rules: they need check digits and per-category settings),
# run on every request. Each category can be turned off in options.conf
# ("pii-email = off"); names are off unless turned on ("pii-names = on").
PII_CATEGORIES = {  # category -> (rule id, on by default)
    "phone": ("et-phone", True),
    "email": ("email-address", True),
    "card": ("credit-card", True),
    "iban": ("iban", True),
    "tin": ("et-tin", True),
    "bank-account": ("bank-account", True),
    "passport": ("passport-number", True),
    "names": ("person-name", False),
}
PII_RULES = frozenset(rule for rule, _ in PII_CATEGORIES.values())
PII_DEFAULT = frozenset(rule for rule, on in PII_CATEGORIES.values() if on)
MARKER_LABELS.update(PII_RULES | {"basic-auth"})

# Numbers stand alone: not next to letters, digits, '_', '-', '+' or '.', and not followed
# by '.' + digit (so a decimal, a version or a longer number is never matched).
_PII_BEFORE = r"(?<![0-9A-Za-z_.+\-])"
_PII_AFTER = r"(?![0-9A-Za-z_\-]|\.[0-9])"
# Between a label and its value: quotes, ':', '=', '#', spaces, and a filler word
# ("TIN is 0012345678", "account number: ...").
_PII_GAP = r"[\"']?[^0-9A-Za-z\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\n]{1,5})?"
_PII_RX = {
    # Ethiopian mobile numbers (Ethio telecom 09, Safaricom 07): 0911 234 567,
    # +251 911 234 567, 00251911234567, (+251) 911-23-45-67.
    "et-phone": re.compile(_PII_BEFORE + r"((?:(?:\+|00)251|\(\+?251\)|251)[ \-]?[79](?:[ \-]?[0-9]){8}"
                           r"|0[79](?:[ \-]?[0-9]){8})" + _PII_AFTER),
    # Tax identification number (10 digits), only after a TIN label.
    "et-tin": re.compile(r"(?i:\b(?:tin(?:[ _\-]?(?:no|num|number))?|tax[ _\-]?(?:payer[ _\-]?)?(?:id|number|no"
                         r"|identification(?:[ _\-]?(?:no|number))?|registration(?:[ _\-]?(?:no|number))?))\b)"
                         + _PII_GAP + r"((?:[0-9][ \-]?){9}[0-9])" + _PII_AFTER),
    # Bank account numbers (8-18 digits), only after an account-number label: plain
    # "account_id" or "account: 42" are not one.
    "bank-account": re.compile(r"(?i:\b(?:bank[ _\-]?(?:account|acct|acc)(?:[ _\-]?(?:no|num|number))?"
                               r"|(?:account|acct|acc|a/c)[ _\-]?(?:no|num|number)|(?:account|acct|a/c)[ _]?#))"
                               r"\.?" + _PII_GAP + r"([0-9](?:[ \-]?[0-9]){7,17})" + _PII_AFTER),
    # Passport numbers (EP1234567), only after a passport label.
    "passport-number": re.compile(r"(?i:\bpassport(?:[ _\-]?(?:no|num|number|id|#))?)\.?" + _PII_GAP
                                  + r"([A-Za-z]{1,2}[0-9]{6,9})(?![0-9A-Za-z_\-])"),
    "email-address": re.compile(r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9_%+\-])?@"
                                r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
                                r"(?![A-Za-z0-9\-]|\.[A-Za-z0-9])"),
    # Card numbers, kept only with a valid Luhn check digit and a card network's prefix.
    "credit-card": re.compile(_PII_BEFORE + r"([0-9]{13,19}|[0-9]{4}(?:[ \-][0-9]{4}){2,3}(?:[ \-][0-9]{1,3})?"
                              r"|[0-9]{4}[ \-][0-9]{6}[ \-][0-9]{4,5})" + _PII_AFTER),
    # IBANs, kept only when the mod-97 check passes.
    "iban": re.compile(r"(?<![0-9A-Za-z_])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![0-9A-Za-z_])"),
    # Names after a person-name label (full_name, firstName, father's name: ...): one to
    # five capitalised words, Latin or Ethiopic. Off by default.
    "person-name": re.compile(r"(?i:\b(?:full|first|last|middle|given|family|sur|maiden|father'?s?"
                              r"|grand[ _\-]?father'?s?|mother'?s?|person|customer|applicant|citizen|holder"
                              r"|account[ _\-]?holder|resident|beneficiary|patient|employee|student)[ _\-]?name)"
                              r"[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?"
                              r"((?:[A-Z][a-z'\-]{1,30}|[\u1200-\u137F]{2,30})(?: (?:[A-Z][a-z'\-]{1,30}|[\u1200-\u137F]{2,30})){0,4})"
                              r"(?![A-Za-z\u1200-\u137F])"),
}
# Type names and code that follow a name label in source code (firstName: String).
_NAME_NOT = frozenset({"String", "Str", "Optional", "Text", "Varchar", "Char", "Number", "Integer", "None",
                       "Null", "True", "False", "Required", "Field", "Column", "Unknown", "Any", "Object",
                       "Name", "Value", "Undefined", "Nullable", "Mapped", "Type", "Example", "John Doe",
                       "Jane Doe"})
# Addresses that are not a person's: system accounts (git@github.com:org/repo), no-reply
# senders, and the reserved example and test domains.
_EMAIL_SYSTEM_USERS = frozenset({"git", "root", "ubuntu", "ec2-user", "centos", "debian", "fedora", "postgres",
                                 "www-data", "nobody", "mailer-daemon", "postmaster"})
_EMAIL_NOREPLY = re.compile(r"(?i)^(?:no-?reply|do-?not-?reply|bounces?)(?:[+._\-].*)?$")
_EMAIL_DOMAINS_EXEMPT = ("example.com", "example.org", "example.net", "example", "test", "invalid", "localhost",
                         "local", "users.noreply.github.com", "gserviceaccount.com", "yourdomain.com", "yourcompany.com", "domain.com")


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def card_ok(digits: str) -> bool:
    """A card number: a known network's prefix and length, and a valid Luhn check digit."""
    n = len(digits)
    if not 13 <= n <= 19 or not luhn_ok(digits):
        return False
    p2, p3, p4, p6 = int(digits[:2]), int(digits[:3]), int(digits[:4]), int(digits[:6])
    if digits[0] == "4":
        return n in (13, 16, 19)                                    # Visa
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16                                              # Mastercard
    if p2 in (34, 37):
        return n == 15                                              # American Express
    if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649 or 622126 <= p6 <= 622925 or p2 == 62:
        return 16 <= n <= 19                                        # Discover, UnionPay
    if 3528 <= p4 <= 3589:
        return 16 <= n <= 19                                        # JCB
    if p2 in (36, 38, 39) or 300 <= p3 <= 305 or p4 == 3095:
        return 14 <= n <= 19                                        # Diners Club
    return False


def iban_ok(value: str) -> bool:
    s = value.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def email_exempt(address: str, allow_domains=()) -> bool:
    local, _, domain = address.rpartition("@")
    domain = domain.lower()
    if local.lower() in _EMAIL_SYSTEM_USERS or _EMAIL_NOREPLY.match(local):
        return True
    return any(domain == d or domain.endswith("." + d) for d in (*_EMAIL_DOMAINS_EXEMPT, *allow_domains))


def _pii_candidates(text: str) -> tuple[tuple[str, str], ...]:
    """(rule, value) for every personal-data match in text that passes its checks (email
    exemptions and category settings are applied later: they depend on options)."""
    out = []
    url_passwords = None
    for rule, rx in _PII_RX.items():
        for m in rx.finditer(text):
            value = m.group(1)
            if rule == "email-address" and _login_not_email(text, m.start(1), m.end(1)):
                continue  # ssh://user@host, ssh user@host, user@host:/path
            if rule == "email-address" and "://" in text:
                # scheme://user:password@host: skipped only where the url-password rule
                # itself redacts exactly this "local part" (the password), never otherwise.
                if url_passwords is None:
                    url_passwords = _url_password_spans(text)
                if (m.start(1), m.start(1) + value.rindex("@")) in url_passwords:
                    continue
            digits = _NON_DIGITS.sub("", value)
            if rule == "et-phone" and (_TIME_AFTER.match(text, m.end(1)) or _DATE_AND_HOUR.match(value)):
                continue  # 07-15-2026 09:45: a date and a time
            if rule == "credit-card" and not card_ok(digits):
                continue
            if rule == "iban" and not iban_ok(value):
                continue
            if rule == "person-name" and (value in _NAME_NOT or value.split()[0] in _NAME_NOT):
                continue
            if rule == "bank-account" and len(set(digits)) == 1:
                continue  # 00000000: a placeholder
            out.append((rule, value))
    return tuple(out)


# user@host is a login, not an email address: right after "scheme://", as the target of
# ssh/sftp/mosh/ssh-copy-id (options may come first), or followed by ":" and a path.
_URL_USER_BEFORE = re.compile(r"(?i)(?<![A-Za-z0-9+.\-])(?:ssh|sftp|scp|git|git\+ssh|rsync|rediss?|amqps?|mongodb(?:\+srv)?"
                              r"|postgres(?:ql)?|mysql|mariadb|ftps?|smb|ldaps?|smtps?|imaps?|nats|mqtts?|kafka)://$")
_SSH_BEFORE = re.compile(r"(?:^|[\s;&|(`$])(?:ssh|sftp|mosh|ssh-copy-id)[ \t]+(?:-[A-Za-z0-9]+(?:[ \t]+[^\s\-]\S*)?[ \t]+)*$")
_REMOTE_PATH_AFTER = re.compile(r":(?:~|/|\./|[A-Za-z0-9._\-]+/)")


_COPY_COMMAND = re.compile(r"(?:^|[\s;&|(`$])(?:scp|rsync|sftp|git|rclone|borg|restic)(?=\s)")


def _login_not_email(text: str, start: int, end: int) -> bool:
    before = text[max(text.rfind("\n", 0, start) + 1, start - 300):start]   # this line only
    if _URL_USER_BEFORE.search(before) or _SSH_BEFORE.search(before):
        return True
    # user@host:path, as an argument (after a space or a quote) of scp, rsync, git, ...
    return bool(_REMOTE_PATH_AFTER.match(text, end) and before[-1:] in (" ", "\t", '"', "'")
                and _COPY_COMMAND.search(before))


def _url_password_spans(text: str) -> set[tuple[int, int]]:
    """(start, end) of every password the url-password rule redacts in text (the same
    pattern and placeholder checks as fallback_scan and gitleaks.toml)."""
    rx = next(r for name, r, _ in _FALLBACK_RULES if name == "url-password")
    spans = set()
    for m in rx.finditer(text):
        pw = m.group(1)
        if not (_FALLBACK_PLACEHOLDERS.match(pw) or _FALLBACK_URLVAR.match(pw) or _FALLBACK_URL_PLACEHOLDERS.match(pw)):
            spans.add((m.start(1), m.end(1)))
    return spans
# A date followed by a time has a phone number's digits: "09-07-2026 14:30" is 09 and eight
# more. Left alone when a time's ":" follows, or when it is DD-MM-YYYY and an hour.
_TIME_AFTER = re.compile(r":[0-5][0-9]")
_DATE_AND_HOUR = re.compile(r"^[0-3][0-9][ \-][0-3][0-9][ \-](?:19|20)[0-9]{2}[ \-][0-2][0-9]$")
_PII_CACHE: OrderedDict[bytes, tuple] = OrderedDict()


def pii_scan(texts: list[str], enabled=PII_DEFAULT, email_allow=()) -> list[tuple[str, str]]:
    """(rule, value) for the personal data in texts, for the enabled rule ids."""
    if not enabled:
        return []
    found = set()
    for text in texts:
        h = hashlib.sha256(_utf8(text)).digest()
        hit = _PII_CACHE.get(h)
        if hit is None:
            hit = _PII_CACHE[h] = _pii_candidates(text)
            while len(_PII_CACHE) > AUDIT_CACHE_MAX:
                _PII_CACHE.popitem(last=False)
        else:
            _PII_CACHE.move_to_end(h)
        for rule, value in hit:
            if rule in enabled and not (rule == "email-address" and email_exempt(value, email_allow)):
                found.add((rule, value))
    # A value two rules match is named by the more specific one: a labelled TIN that is
    # shaped like a phone number is a TIN.
    best: dict[str, str] = {}
    for rule, value in found:
        if value not in best or _PII_PRIORITY.index(rule) < _PII_PRIORITY.index(best[value]):
            best[value] = rule
    return sorted(((r, v) for v, r in best.items()), key=lambda rs: len(rs[1]), reverse=True)


_PII_PRIORITY = ("person-name", "passport-number", "et-tin", "bank-account", "iban", "credit-card",
                 "email-address", "et-phone")


def pii_settings(options) -> tuple[frozenset, tuple[str, ...]]:
    """(enabled rule ids, email domains not redacted) from options.conf:
    "pii-<category> = on|off" and "email-allow = example.org, other.org"."""
    enabled = set()
    for category, (rule, default) in PII_CATEGORIES.items():
        value = options.get(f"pii-{category}", "")
        if (value in ("on", "true", "yes", "1")) or (default and value not in ("off", "false", "no", "0")):
            enabled.add(rule)
    allow = tuple(d.strip().lstrip("@.") for d in options.get("email-allow", "").replace(";", ",").split(",")
                  if d.strip())
    return frozenset(enabled), allow


# --- Loose patterns -------------------------------------------------------------------
# Looser than the redaction rules: key=value settings named like a credential, passwords
# on command lines, curl -u user:password and long random-looking strings. They run before
# a request leaves, and what they find is redacted like any other finding (password-like,
# token-like) and learned; a false positive is let through by marking it as not a secret.
# Nothing is checked after a request has left: what these patterns can see never leaves.
# (Also with a dot between the words: Spring's app.api.key, jwt.signing.key.)
_AUDIT_KEY_WORDS = (r"pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\-]?key|access[_.\-]?key|private[_.\-]?key"
                    r"|credentials?|auth[_.\-]?key|client[_.\-]?secret|signing[_.\-]?key|encryption[_.\-]?key"
                    r"|master[_.\-]?key")
# (The value also ends at a written-out line break, \n in source code or in JSON inside JSON, when a
# new setting or the end of the value follows it. Elsewhere a backslash is part of the value.)
_AUDIT_ASSIGN = re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\-]*(?:" + _AUDIT_KEY_WORDS + r")[A-Za-z0-9_.\-]*)"
                           r"[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?((?:(?!(?:\\[nrt])+(?:[A-Za-z_][\w.\-]*[ \t]{0,3}[:=]|[\s\"'`]|$))[^\s\"'`]){6,200})")
# Key names that hold counts, limits, names or locations, not credentials.
_AUDIT_KEY_SKIP = re.compile(r"(?i)(tokens|count|max|min|limit|budget|usage|type|method|policy|length|url|uri"
                             r"|endpoint|file|path|dir|name|header|expir|ttl|timeout|enabled|required|field|label"
                             r"|hint|reset|rule|strength|regex|pattern|mode|kind|format)")
_AUDIT_CLI = re.compile(r"(?:(?<=\s)-p|--password[= ]|\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH)=|\bsshpass\s+-p\s*)"
                        r"['\"]?([^\s'\"]{4,200})")
# A "name" that starts with "+" is a format, not a login: `date -u +%Y-%m-%dT%H:%M`.
_AUDIT_BASIC = re.compile(r"(?<=\s)(?:-u|--user)\s+['\"]?(?!\+)[^\s:'\"@]{1,64}:([^\s'\"@]{4,200})")
# 24-100 characters: longer runs are data (base64 blobs, hashes), and real credentials
# that long have known formats gitleaks already finds (JWTs, keys).
# "=" may come before a token (NAME=token): _stands_alone decides whether what precedes it
# is a name or more data.
_AUDIT_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_\-.~])([A-Za-z0-9+_\-~]{24,100}={0,2})(?![A-Za-z0-9+/=_\-.~])")
_WORDISH = re.compile(r"[a-z]{4,}|[A-Z][a-z]{3,}")
# A token stands on its own: the run of text around it, up to whitespace, quotes or
# brackets, is the token itself (or name=token / name: token). A random-looking piece of
# a longer run is part of encoded data (a Cloudflare challenge, a signed blob), not a key:
# cutting it out breaks the request and protects nothing.
_AUDIT_RUN_END = " \t\r\n\"'`<>()[]{},;|"
_AUDIT_NAME_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}[=:]")
_AUDIT_TOKEN_SKIP = re.compile(r"(?i)^(toolu_|srvtoolu_|msg_|req_|call_|chatcmpl-|file_|sha\d+-|run_|resp_|thread_"
                               r"|asst_|org-|user_|sess_|evt_|[0-9a-f-]+$)")
_AUDIT_UUIDISH = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-")
_AUDIT_CODEISH = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*[();,]*$|.*\(|^[A-Za-z_]+[;,]$"
                            r"|^[A-Za-z_][A-Za-z0-9_.]*\[")
AUDIT_SKIP_KEYS = frozenset({"signature", "data", "encrypted_content", "id", "tool_use_id", "request_id", "uuid",
                             "session_id", "file_id", "media_type", "type", "model", "role", "name", "stop_reason",
                             "cache_control", "url", "source", "citations", "metadata", "user_id",
                             "additional_metadata", "device_id", "anonymous_id", "event_id", "trace_id",
                             "span_id", "parent_id", "message_id", "conversation_id", "organization_uuid"})
AUDIT_CACHE_MAX = 50_000
# Words and identifiers (channels, fake-key, settings.token): code or prose, not passwords.
_AUDIT_WORDS = re.compile(r"^[A-Za-z]+(?:[_.\-][A-Za-z]+)*$")
# Template placeholders: f-strings and format strings ({token}, {self.api_key}, {0}).
_AUDIT_TEMPLATE = re.compile(r"^\{[^{}\s]*\}$")
# File paths (/usr/lib/ai-dlp/merge-secrets, ~/.config/x, ./run.sh): segments of plain names.
_AUDIT_PATH = re.compile(r"^(?:~|\.{1,2})?(?:/[A-Za-z0-9_.\-]+)+/?$")


# Values that are not secrets, whatever the setting is called: algorithm and encoding names
# (password_hash = sha256), versions and dates (secret_version = 1.2.3, password_changed_at:
# 2026-01-01), code (lambda:) and SQL placeholders (:api_key, @token, #{token}).
_NOT_SECRET_ALTS = (
    r"sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?"
    r"|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\d+)?|hmac[-_]?sha\d+|[hrep]s(?:256|384|512)"
    r"|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519"
    r"|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2"
    # versions (1.2.3, v2.0, 1.2.3-rc.1) and dates; a longer suffix could be a password
    # (also as a dependency range: ^9.0.2, ~1.2.3, >=2.0.0 after "jsonwebtoken":)
    r"|(?:[\^~]|[<>]=?)?v?\d+(?:\.\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\.?\d{0,4})?"
    r"|\d{4}-\d{2}-\d{2}(?:[t_]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?)?"
    # code and SQL placeholders: names made of letters only ("@dmin123" is a password)
    r"|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\{[a-z_]+(?:\.[a-z_]+)*\}?"
    # the start of a call that goes on over the next lines: SECRET_RX = module.function(
    r"|[a-z_][a-z0-9_.]*\(")
_AUDIT_NOT_SECRET = re.compile(r"(?i)^(?:" + _NOT_SECRET_ALTS + r")$")
# The same for the password rule, in gitleaks.toml too (tested equal): only an UNQUOTED
# value at the end of the match, right after the first ":" or "=". A quoted value is a
# real string and is always redacted.
_FALLBACK_NOT_SECRET = re.compile(r"(?i)^[^:=]*[:=][ \t]{0,3}(?:" + _NOT_SECRET_ALTS + r")[\r\n]?$")


def not_a_secret_value(value: str) -> bool:
    """True for values that are not secrets whatever the setting is called: algorithm and
    encoding names, versions, dates, code and SQL placeholders (_NOT_SECRET_ALTS). Used by
    the loose patterns, and to decide what is remembered (learnable); a value a rule finds
    in quotes is still redacted where it stands."""
    return bool(_AUDIT_NOT_SECRET.match(value))


# SSH public keys ("ssh-ed25519 AAAAC3Nza...") and key fingerprints ("SHA256:...") are public.
_SSH_PUBLIC_BLOB = ("AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh", "AAAAGnNrLXNz", "AAAAInNrLWVj")
_FINGERPRINT_BEFORE = "SHA256:"   # followed by exactly 43 characters (an unpadded SHA-256)

# A quoted phrase of 3 to 24 lower-case words (a diceware passphrase, a wallet seed phrase)
# after a password-like name. Sentences ("enter your password") are left alone: they
# hold one of the everyday words below.
_AUDIT_PHRASE = re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\-]*(?:pass(?:word|wd|phrase)|pwd|secret|mnemonic"
                           r"|(?:seed|recovery)[_-]?phrase)[A-Za-z0-9_.\-]*)[\"']?[ \t]{0,3}[:=][ \t]{0,3}"
                           r"([\"'])((?-i:[a-z]+(?: [a-z]+){2,23}))\2")
_PHRASE_EVERYDAY = frozenset(
    "the a an is are was be been your you my our their this that these those it its to of for in on at by with "
    "from and or not no must should can will please enter type choose set new old current confirm repeat "
    "invalid required wrong incorrect password passphrase secret token key here there example sample test "
    "changeme value text string none null".split())
# YAML block values:  password: >-  /  password: |   with the value alone on the next line.
_AUDIT_YAML_BLOCK = re.compile(r"(?im)^([ \t]*)(?:- )?[\"']?([A-Za-z0-9_.\-]*(?:" + _AUDIT_KEY_WORDS
                               + r")[A-Za-z0-9_.\-]*)[\"']?:[ \t]*[>|][+\-]?[0-9]?[ \t]*\r?\n\1[ \t]+(\S{6,200})[ \t]*\r?$")
# A password alone on the line after its label ("Password:" then the value).
_AUDIT_NEXT_LINE = re.compile(r"(?im)^[ \t>*\-#]*(?:pass(?:word|phrase)|passwd)[ \t]*:[ \t]*\r?\n[ \t]*(\S{6,200})[ \t]*\r?$")
# Cookies: the value of a session-like cookie in a Cookie / Set-Cookie header or curl -b.
_AUDIT_COOKIE = re.compile(r"(?i)(?:\b(?:set-cookie|cookie)[\"']?[ \t]*:|(?<=\s)(?:-b|--cookie)[ \t])[ \t]*[\"']?([^\r\n\"']{8,4000})")
_COOKIE_PAIR = re.compile(r"(?:^|;)[ \t]*([A-Za-z0-9_.\-]{1,64})=([^;\s\"']{16,2000})")
_COOKIE_NAME = re.compile(r"(?i)sess|sid$|auth|token|jwt|csrf|xsrf|login|remember|secret")


# A value named as a credential by what stands around it, however plain it looks:
#   Authorization: Bearer <value>   /   "Authorization": "Token <value>"
_AUDIT_BEARER = re.compile(r"(?i)\bauthorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:bearer|token|apikey|api-key)[ \t]+([^\s\"'`,;]{8,400})")
#   --token <value>, --api-key=<value>     (--token-file, --token-ttl are other flags)
_AUDIT_FLAG = re.compile(r"(?<=\s)--(?:token|api-?key|api-token|access-token|auth-token|client-secret|secret-key)"
                         r"(?:=|[ \t]+)['\"]?([^\s'\"]{6,200})")
#   <password>value</password>     (Maven settings.xml, Spring and .NET XML configuration)
_AUDIT_XML = re.compile(r"(?i)<([A-Za-z0-9_.\-:]{0,60}(?:" + _AUDIT_KEY_WORDS + r")[A-Za-z0-9_.\-]{0,60})>([^<>\s]{6,200})</")
#   <add key="DbPassword" value="value" />
_AUDIT_XML_ATTR = re.compile(r"(?i)\b(?:key|name)=[\"']([^\"'<>]{0,60}(?:" + _AUDIT_KEY_WORDS + r")[^\"'<>]{0,60})[\"']"
                             r"[ \t]+value=[\"']([^\"'<>]{6,200})[\"']")
#   "the password is value"     (a plain word after it is prose: "the password is required")
_AUDIT_PROSE = re.compile(r"(?i)\b(pass(?:word|phrase|code)|pwd|secret|token|api[ _\-]?key)[ \t]+(?:is|was)[ \t]+[\"'`]?([^\s\"'`]{6,200})")


# In a sentence, what follows "is" is often a description, not the value ("the token is
# HASH-signed", "is 128-bit", "is 200000 characters"). Left alone: a compound with a
# describing word in it, a number under 8 digits, and a number followed by a unit.
# Everything else that passes the usual checks is a credential ("is Summer-2024!").
_PROSE_DESCRIBES = frozenset(
    "encoded encrypted signed hashed salted based backed bound scoped safe sensitive lived dated tested "
    "defined generated derived issued prefixed suffixed formatted compatible compliant "
    "bit bits byte bytes chars character characters digit digits minimum maximum".split())
_PROSE_UNIT_AFTER = re.compile(r"[ \t]+(?:characters?|chars|bytes?|bits?|digits?|seconds?|minutes?|hours?|days?|tokens|long)\b")
_PROSE_PART = re.compile(r"[-_/.]")


def _prose_value_ok(value: str, after: str = "") -> bool:
    if len(value) < 6 or not _named_value_ok(value):
        return False
    if value.isdigit():
        return len(value) >= 8 and not _PROSE_UNIT_AFTER.match(after)
    parts = _PROSE_PART.split(value)
    return not (len(parts) > 1 and any(p.strip("0123456789").lower() in _PROSE_DESCRIBES for p in parts))


def _named_value_ok(value: str) -> bool:
    return not _AUDIT_TEMPLATE.match(value) and _audit_value_ok(value)


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _token_like(value: str) -> bool:
    """A long random-looking string: mixed case and digits, high entropy, no structure."""
    if _AUDIT_TOKEN_SKIP.match(value) or _AUDIT_UUIDISH.search(value):
        return False
    upper = sum(c.isupper() for c in value)
    lower = sum(c.islower() for c in value)
    digits = sum(c.isdigit() for c in value)
    if not (upper >= 2 and lower >= 2 and digits >= 2 and _entropy(value) >= 4.2):
        return False
    # Identifiers and prose (test_short_listed_secret..., getUserSettings2FA) are mostly
    # runs of letters; random tokens rarely have four lowercase letters in a row.
    return sum(len(w) for w in _WORDISH.findall(value)) <= len(value) * 0.3


def _stands_alone(text: str, start: int, end: int) -> bool:
    a, b = start, end
    while a > 0 and text[a - 1] not in _AUDIT_RUN_END:
        a -= 1
    while b < len(text) and text[b] not in _AUDIT_RUN_END:
        b += 1
    before, after = text[a:start], text[end:b]
    return (before == "" or bool(_AUDIT_NAME_PREFIX.fullmatch(before))) and after in ("", ".", ":")


def _audit_value_ok(value: str) -> bool:
    """Is this assignment value worth reporting (not a placeholder, reference or code)?"""
    if "[REDACTED" in value or MARKER_RX.search(value):
        return False
    if _AUDIT_PATH.match(value) and not any(_token_like(seg) for seg in value.split("/") if seg):
        return False
    return not (_FALLBACK_PW_PLACEHOLDERS.match(value) or _FALLBACK_VARREF.match(value)
                or _AUDIT_CODEISH.match(value) or _AUDIT_WORDS.match(value) or not_a_secret_value(value))


def audit_text(text: str) -> list[tuple[str, str, str]]:
    """(rule, value, hint) for everything in text that still looks like a secret. The hint
    names where it was found, never the value."""
    out = []
    for m in _AUDIT_ASSIGN.finditer(text):
        raw = m.group(2)
        if text.endswith("[REDACTED:", 0, m.start(1)):
            continue  # the rule name inside one of ai-dlp's own markers
        key, value = m.group(1), raw.rstrip(",;)]}")
        if _FALLBACK_VARREF.match(raw.rstrip(",;")) or _AUDIT_TEMPLATE.match(raw.rstrip(",;")):
            continue  # ${DB_SECRET}, {self.token}, {{ .Values.key }}: the brace is part of it
        if len(value) >= 6 and not _AUDIT_KEY_SKIP.search(key) and _audit_value_ok(value):
            out.append(("password-like", value, f"{key[-40:]}= …"))
    for m in _AUDIT_CLI.finditer(text):
        if _audit_value_ok(m.group(1)):
            out.append(("password-like", m.group(1), m.group(0)[:m.start(1) - m.start(0)].strip()[-30:] + " …"))
    for m in _AUDIT_BASIC.finditer(text):
        if _audit_value_ok(m.group(1)):
            out.append(("password-like", m.group(1), "--user name: …"))
    for m in _AUDIT_BEARER.finditer(text):
        if _named_value_ok(m.group(1)):
            out.append(("token-like", m.group(1), "Authorization: Bearer …"))
    for m in _AUDIT_FLAG.finditer(text):
        value = m.group(1).rstrip(",;)")
        if len(value) >= 6 and _named_value_ok(value):
            out.append(("password-like", value, m.group(0).split("=")[0].split()[0][:30] + " …"))
    for rx in (_AUDIT_XML, _AUDIT_XML_ATTR):
        for m in rx.finditer(text):
            if not _AUDIT_KEY_SKIP.search(m.group(1)) and _named_value_ok(m.group(2)):
                out.append(("password-like", m.group(2), f"<{m.group(1)[-40:]}> …"))
    for m in _AUDIT_PROSE.finditer(text):
        value = m.group(2).rstrip(".,;:!?)")
        if _prose_value_ok(value, text[m.start(2) + len(value):m.start(2) + len(value) + 24]):
            out.append(("password-like", value, f"the {m.group(1).lower()} is …"))
    for m in _AUDIT_PHRASE.finditer(text):
        key, phrase = m.group(1), m.group(3)
        if not _AUDIT_KEY_SKIP.search(key) and not _PHRASE_EVERYDAY.intersection(phrase.split()):
            out.append(("password-like", phrase, f"{key[-40:]}= … (a phrase)"))
    for m in _AUDIT_YAML_BLOCK.finditer(text):
        if not _AUDIT_KEY_SKIP.search(m.group(2)) and _audit_value_ok(m.group(3)):
            out.append(("password-like", m.group(3), f"{m.group(2)[-40:]}: (block) …"))
    for m in _AUDIT_NEXT_LINE.finditer(text):
        value = m.group(1)
        if (_audit_value_ok(value) and not value.endswith(":") and any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value)):
            out.append(("password-like", value, "the line after Password: …"))
    for m in _AUDIT_COOKIE.finditer(text):
        for pair in _COOKIE_PAIR.finditer(m.group(1)):
            if _COOKIE_NAME.search(pair.group(1)) and _audit_value_ok(pair.group(2)):
                out.append(("token-like", pair.group(2), f"cookie {pair.group(1)[:40]}= …"))
    for m in _AUDIT_TOKEN.finditer(text):
        token = m.group(1)
        if token.startswith(_SSH_PUBLIC_BLOB) or (len(token) == 43 and text.endswith(_FINGERPRINT_BEFORE, 0, m.start(1))):
            continue   # an SSH public key or a key fingerprint: public
        if _token_like(token) and _stands_alone(text, m.start(1), m.end(1)):
            decoded = _b64_text(token)   # readable text that was encoded (a sentence), not a random key
            if decoded is not None and " " in decoded.strip() and not _B64_CRED.match(decoded):
                continue
            out.append(("token-like", token, f"random-looking string of {len(token)} characters"))
    return out


def audit_strings(obj, out: list[str], key: str | None = None) -> None:
    """The strings of a parsed request worth auditing: not ids, signatures or media data."""
    if isinstance(obj, str):
        if key not in AUDIT_SKIP_KEYS and len(obj) >= 6:
            out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            audit_strings(v, out, k if isinstance(k, str) else None)
    elif isinstance(obj, list):
        for v in obj:
            audit_strings(v, out, key)


def audit_texts(body: bytes, content_type: str = "") -> list[str]:
    """The texts of a request body the loose patterns look at."""
    try:
        doc = json.loads(body)
        texts: list[str] = []
        audit_strings(doc, texts)
        return texts
    except ValueError:
        pass
    ctype = (content_type or "").lower()
    if "x-www-form-urlencoded" in ctype:
        # Each field decoded with its name (password=...) for the key=value patterns, and
        # each value on its own, so a token does not depend on its field name's shape
        # (data[key]=...). "+" is a space only here.
        fields = body.decode("utf-8", errors="replace").split("&")
        return ([unquote_plus(f) for f in fields]
                + [unquote_plus(v) for f in fields for v in f.split("=", 1)[1:]])
    if ctype.startswith("multipart/"):
        token = _MEDIA.set(None)
        try:
            return texts_of(body, content_type)
        except Exception:
            pass
        finally:
            _MEDIA.reset(token)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:  # binary: the readable views the rules scan as well
        token = _MEDIA.set(None)
        try:
            return texts_of(body, content_type)
        except Exception:
            return [body.decode("utf-8", errors="replace")]
        finally:
            _MEDIA.reset(token)
    # Anything else as it is, plus its %XX-decoded view. "+" stays: decoding it as a space
    # would split encoded data (a Cloudflare challenge) into stand-alone "tokens".
    views = [text]
    if "%" in text:
        decoded = unquote(text)
        if decoded != text:
            views.append(decoded)
    return views


# audit_text results by text hash: a conversation's history is resent with every turn.
_AUDIT_CACHE: OrderedDict[bytes, tuple] = OrderedDict()


def _audit_cached(text: str) -> tuple:
    h = hashlib.sha256(_utf8(text)).digest()
    hit = _AUDIT_CACHE.get(h)
    if hit is None:
        hit = _AUDIT_CACHE[h] = tuple(audit_text(text))
        while len(_AUDIT_CACHE) > AUDIT_CACHE_MAX:
            _AUDIT_CACHE.popitem(last=False)
    else:
        _AUDIT_CACHE.move_to_end(h)
    return hit


def audit_hits(body: bytes, content_type: str = "") -> dict[tuple[str, str], str]:
    """{(rule, value): hint} for everything in a request that looks like a secret to the
    loose patterns: redacted before the request leaves."""
    out: dict[tuple[str, str], str] = {}
    for text in audit_texts(body, content_type):
        for rule, value, hint in _audit_cached(text):
            out.setdefault((rule, value), hint)
    return out


# --- Reveal (opt-in) ------------------------------------------------------------------
# With "reveal = on", a marker the model writes into a tool call ([REDACTED:rule:3f9a]
# inside a Bash command, say) is replaced by the real value on its way back to the agent,
# so `psql` can be run with a password the model never saw. Only markers from the same
# account's own requests are filled in, and only inside tool-call input (never text).
# Off by default: a model tricked by injected instructions could also write the marker
# into a command that sends it somewhere else.
REVEAL_HOLD = 96              # longest marker that may still be cut off at a fragment's end


class RevealStream:
    """Rewrites an Anthropic Messages server-sent-event stream, filling markers inside
    tool_use input (input_json_delta fragments, which may split a marker) with values."""

    def __init__(self, vault: dict[str, str], on_done=None):
        self.vault = vault
        self.on_done = on_done
        self.buf = b""
        self.tool_blocks: set[int] = set()
        self.pending: dict[int, str] = {}
        self.revealed = 0

    def _fill(self, text: str) -> str:
        def sub(m: re.Match) -> str:
            value = self.vault.get(m.group(0))
            if value is None:
                return m.group(0)
            self.revealed += 1
            return json.dumps(value, ensure_ascii=False)[1:-1]  # partial_json is JSON text
        return MARKER_RX.sub(sub, text)

    def _split(self, text: str) -> tuple[str, str]:
        """(ready, held): hold back a possible marker cut off at the end."""
        cut = text.rfind("[")
        if cut >= 0 and "]" not in text[cut:] and len(text) - cut <= REVEAL_HOLD \
                and "[REDACTED:".startswith(text[cut:cut + 10]):
            return text[:cut], text[cut:]
        return text, ""

    @staticmethod
    def _event(name: str, data: dict) -> bytes:
        return f"event: {name}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n".encode()

    def _process(self, raw: bytes) -> bytes:
        lines = raw.split(b"\n")
        data_at = next((i for i, l in enumerate(lines) if l.startswith(b"data:")), None)
        if data_at is None:
            return raw + b"\n\n"
        try:
            data = json.loads(lines[data_at][5:])
        except ValueError:
            return raw + b"\n\n"
        if not isinstance(data, dict):
            return raw + b"\n\n"
        kind, index = data.get("type"), data.get("index")
        prefix = b""
        if kind == "content_block_start" and isinstance(data.get("content_block"), dict) \
                and data["content_block"].get("type") in ("tool_use", "server_tool_use"):
            self.tool_blocks.add(index)
        elif kind == "content_block_delta" and index in self.tool_blocks \
                and isinstance(data.get("delta"), dict) and data["delta"].get("type") == "input_json_delta":
            text = self.pending.pop(index, "") + str(data["delta"].get("partial_json", ""))
            ready, held = self._split(text)
            if held:
                self.pending[index] = held
            data["delta"]["partial_json"] = self._fill(ready)
            lines[data_at] = b"data: " + _json_text(data, separators=(",", ":")).encode()
        elif kind == "content_block_stop" and index in self.pending:
            prefix = self._event("content_block_delta", {"type": "content_block_delta", "index": index, "delta": {
                "type": "input_json_delta", "partial_json": self._fill(self.pending.pop(index))}})
        return prefix + b"\n".join(lines) + b"\n\n"

    def __call__(self, chunk: bytes) -> bytes:
        if not chunk:  # end of the response
            out = b""
            if self.buf.strip():
                out = self._process(self.buf.rstrip(b"\n"))
            self.buf = b""
            for index, text in list(self.pending.items()):
                out += self._event("content_block_delta", {"type": "content_block_delta", "index": index, "delta": {
                    "type": "input_json_delta", "partial_json": self._fill(text)}})
            self.pending.clear()
            if self.on_done:
                self.on_done(self.revealed)
            return out
        self.buf += chunk.replace(b"\r\n", b"\n")
        out = []
        while b"\n\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n\n", 1)
            if raw.strip():
                out.append(self._process(raw))
        return b"".join(out)


def _redact_str(text: str, secrets: list[tuple[str, str]], counts: Counter) -> str:
    for rule, secret in secrets:
        mark = placeholder(rule, secret).decode()
        if _is_number(secret):
            text, n = _number_rx(secret).subn(mark, text)
        elif len(secret) >= SHORT_LEN:
            n = text.count(secret)
            text = text.replace(secret, mark)
        else:
            text, n = _subn_outside_markers(_word_rx(secret), mark, text)
        if n:
            counts[rule] += n
    return text


def _media_payload(node) -> bytes | None:
    """The decoded bytes of a {"type": "base64", "data": ...} node, if it is one."""
    if not isinstance(node, _Pairs):
        return None
    d = dict(node)
    if d.get("type") == "base64" and isinstance(d.get("data"), str) and _is_base64(d["data"]):
        return base64.b64decode(d["data"])
    return None


def _rebuild_json(obj, secrets, removals: dict, counts: Counter, in_tools=False, top=True, key=None):
    """A copy of the parsed request with every secret replaced in every string (and ID-shaped
    JSON number), and every image/document holding a secret replaced by a short note."""
    if isinstance(obj, str):
        return _redact_str(obj, secrets, counts)
    if isinstance(obj, int) and not isinstance(obj, bool):
        if not (in_tools and key in _SCHEMA_NUMBER_KEYS):
            for rule, secret in secrets:
                if _is_number(secret) and secret.replace(" ", "").replace("-", "") == str(obj):
                    counts[rule] += 1
                    return placeholder(rule, secret).decode()
        return obj
    if isinstance(obj, list) and not isinstance(obj, _Pairs):  # (_Pairs, a JSON object, is a list too)
        return [_rebuild_json(v, secrets, removals, counts, in_tools, False, key) for v in obj]
    if isinstance(obj, _Pairs):
        d = dict(obj) if len({k for k, _ in obj}) == len(obj) else {}
        source = d.get("source")
        raw = _media_payload(source) if d.get("type") in ("image", "document") else _media_payload(obj)
        if raw is not None:
            rules = removals.get(hashlib.sha256(raw).digest())
            if not rules:
                text = raw.decode("utf-8", errors="ignore")
                rules = {r for r, sec in secrets if contains_secret(text, sec)}
            if rules:
                kind = "image" if raw[:16] and not raw.startswith(b"%PDF-") and d.get("type") != "document" else "document"
                note = f"[REDACTED: {kind} removed by ai-dlp, it contained {', '.join(sorted(rules))}]"
                for r in rules:
                    counts[r] += 1
                if d.get("type") in ("image", "document"):  # an API content block: becomes a text block
                    return {"type": "text", "text": note}
                return {k: (base64.b64encode(note.encode()).decode() if k == "data" else
                            ("text/plain" if k == "media_type" else v)) for k, v in obj}
        out = {}
        for k, v in obj:
            out[_redact_str(k, secrets, counts)] = _rebuild_json(v, secrets, removals, counts,
                                                                in_tools or (top and k == "tools"), False, k)
        return out
    return obj


def _rebuild_form(body: bytes, secrets, counts: Counter) -> bytes:
    from urllib.parse import parse_qsl, urlencode
    pairs = parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return urlencode([(_redact_str(k, secrets, counts), _redact_str(v, secrets, counts)) for k, v in pairs],
                     quote_via=quote).encode()


_BOUNDARY = re.compile(r'boundary="?([^";]+)"?', re.I)
_BASE64_TRANSFER = re.compile(rb"(?im)^content-transfer-encoding:\s*base64")


def _rebuild_multipart(body: bytes, content_type: str, secrets, removals: dict, counts: Counter) -> bytes:
    """Replace the content of every part that still holds a secret (an encoded text part, or a
    file holding one) by a short note; everything else is kept byte for byte."""
    m = _BOUNDARY.search(content_type)
    if not m:
        return body
    sep = b"--" + m.group(1).encode()
    pieces = body.split(sep)
    for i, piece in enumerate(pieces):
        head, gap, content = piece.partition(b"\r\n\r\n")
        if not gap:
            continue
        tail = b"\r\n" if content.endswith(b"\r\n") else b""
        payload = content[:-2] if tail else content
        b64 = _BASE64_TRANSFER.search(head) is not None
        try:
            data = base64.b64decode(payload) if b64 else payload
        except ValueError:
            continue
        rules = set(removals.get(hashlib.sha256(data).digest(), ()))
        text = data.decode("utf-8", errors="ignore")
        rules |= {r for r, sec in secrets if contains_secret(text, sec)}
        if rules:
            note = f"[REDACTED: content removed by ai-dlp, it contained {', '.join(sorted(rules))}]".encode()
            for r in rules:
                counts[r] += 1
            pieces[i] = head + gap + (base64.b64encode(note) if b64 else note) + tail
    return sep.join(pieces)


_FOUND: contextvars.ContextVar = contextvars.ContextVar("ai_dlp_found", default=None)
_LOOSE: contextvars.ContextVar = contextvars.ContextVar("ai_dlp_loose", default=None)


def _by_length(pairs) -> list[tuple[str, str]]:
    """(rule, value) pairs, longest value first; equal lengths in a fixed order."""
    return sorted(pairs, key=lambda rv: (-len(rv[1]), rv[0], rv[1]))


async def redact(body: bytes, known: list[str], gitleaks: Gitleaks, content_type: str = "",
                 ocr: OCR | None = None, notes: list[str] | None = None,
                 learned=(), allow=frozenset(), found: list | None = None,
                 loose: list | None = None, pii=None) -> tuple[bytes, Counter]:
    """Redact every secret and ID in a request. Nothing is refused: what cannot be replaced
    in place is rebuilt (JSON, forms, upload parts), images/PDFs holding a secret are
    replaced by a short note, and content that cannot be read is sent and noted.

    learned: (rule, value) pairs found in earlier requests, redacted with their rule.
    allow:   fingerprints of values marked as not secret (rule findings only).
    found:   if given, receives every (rule, value) the request was checked for.
    loose:   if given, receives (rule, value, hint) for what only the loose patterns found.
    pii:     (enabled personal-data rule ids, email domains exempt); None = the defaults."""
    notes = notes if notes is not None else []
    token_notes = _NOTES.set(notes)
    token_found = _FOUND.set(found)
    token_loose = _LOOSE.set(loose)
    try:
        return await _redact(body, known, gitleaks, content_type, ocr, notes, learned, allow, pii)
    finally:
        _NOTES.reset(token_notes)
        _FOUND.reset(token_found)
        _LOOSE.reset(token_loose)


async def ocr_media(ocr: OCR | None, media: list[bytes], notes: list[str]) -> dict[bytes, str]:
    """Text inside images and PDFs (OCR), by sha256 of each. Limits and tool failures are
    noted (into notes), never refused."""
    media_text: dict[bytes, str] = {}
    token = _NOTES.set(notes) if _NOTES.get() is not notes else None
    try:
        if ocr is not None and ocr.available and media:
            todo = [raw for raw in media if ocr.cached(raw)]
            new = [raw for raw in media if not ocr.cached(raw)]
            if len(new) > OCR_MAX_ITEMS:
                _note(f"{len(new) - OCR_MAX_ITEMS} images/PDFs sent without OCR (limit {OCR_MAX_ITEMS} per request)")
                new = new[:OCR_MAX_ITEMS]

            async def read_all():
                for raw in todo + new:
                    try:
                        text = await ocr.text_of(raw)
                    except ScanError as e:
                        _note(f"image/PDF sent without OCR: {e}")
                        continue
                    if text:
                        media_text[hashlib.sha256(raw).digest()] = text
            try:
                await asyncio.wait_for(read_all(), OCR_REQUEST_DEADLINE)
            except asyncio.TimeoutError:
                _note(f"OCR stopped after {OCR_REQUEST_DEADLINE} s; remaining images/PDFs sent without OCR")
    finally:
        if token is not None:
            _NOTES.reset(token)
    return media_text


async def _redact(body, known, gitleaks, content_type, ocr, notes, learned=(), allow=frozenset(), pii=None):
    original = body
    counts: Counter = Counter()
    known_set = set(known)
    # A learned value that is a word of the API (API_WORDS) is not a secret.
    known_hits = [("known-secret", s) for s in known] + [
        (r, s) for r, s in learned if s not in known_set and s not in API_WORDS and fingerprint(s) not in allow]
    # Which listed or learned values are in the body at all (cached per piece of the body).
    forms_of = {h: encodings(h[1]) for h in known_hits}
    there = present_in_body(body, {f for fs in forms_of.values() for f in fs})
    present_known = [h for h in known_hits if any(f in there for f in forms_of[h])]
    body = replace_all(body, present_known, counts)
    media: list[bytes] = []
    token = _MEDIA.set(media)
    try:
        texts = texts_of(original, content_type)
    finally:
        _MEDIA.reset(token)

    # Text inside images and PDFs (OCR). Limits and tool failures are noted, never refused.
    media_text = await ocr_media(ocr, media, notes)
    readable = {hashlib.sha256(raw).digest(): _readable_runs(raw) for raw in media}

    scanned = texts + list(media_text.values())
    try:
        hits = await gitleaks.scan(scanned) if scanned else []
    except ScanError as e:
        log.warning("ai-dlp: gitleaks failed (%s); using the built-in rules", e)
        _note(f"scanned with ai-dlp's built-in rules (gitleaks failed: {str(e)[:80]})")
        hits = fallback_scan(scanned)
    # gitleaks' built-in global allowlist skips values shaped like $name (e.g. "$uperman1"),
    # and no config can turn that off: ai-dlp's own password rules always run as well.
    hits = list(set(hits) | set(password_rules_cached(scanned)))
    # Personal data (phone numbers, emails, cards, ...): ai-dlp's own rules, per settings.
    enabled, email_allow = pii if pii is not None else (PII_DEFAULT, ())
    hits = list(set(hits) | set(pii_scan(scanned, enabled, email_allow)))
    # Credentials sent base64-encoded ("Basic ...", docker "auth").
    hits = list(set(hits) | set(basic_auth_hits(texts)))
    # What the loose patterns find is redacted too, before it leaves.
    # A value a rule (or a list) already names keeps that rule's name.
    loose_hints: dict[tuple[str, str], str] = {}
    try:
        named = {s for _, s in hits} | {s for _, s in known_hits}
        loose_hints = {k: h for k, h in audit_hits(original, content_type).items() if k[1] not in named}
        hits = list(set(hits) | set(loose_hints))
    except Exception as e:  # never lose the rule findings over it
        log.warning("ai-dlp: loose patterns failed (%s)", e)
        _note(f"loose patterns failed: {str(e)[:80]}")
    # A finding that is a word of the API (an image's source type names its encoding) is
    # not a secret: redacting it everywhere would break the request. Listed values still are.
    hits = [(r, s) for r, s in hits if s not in API_WORDS]
    MARKER_LABELS.update(rule for rule, _ in hits)
    # Longest first, so a secret that contains a shorter one (a grouped FAN holds a FIN-shaped
    # prefix) is replaced whole.
    hits = {(rule, secret) for rule, secret in hits if not is_own_marker(secret)}
    # Fayda numbers: the check digit (or an ID label) must confirm them.
    hits = {(r, s) for r, s in hits if r not in CHECKSUM_RULES or id_plausible(s, scanned)}
    # A confirmed Fayda number is a Fayda number, even when it is also shaped like a phone
    # number (a FIN starting 2519... is "251 9XX..." without the "+").
    fayda = {s for r, s in hits if r in CHECKSUM_RULES or r == "fayda-regid"}
    hits = {(r, s) for r, s in hits if not (r in PII_RULES and s in fayda)}
    if allow:
        hits = {(r, s) for r, s in hits if fingerprint(s) not in allow}
    loose_out = _LOOSE.get()
    if loose_out is not None:
        loose_out.extend((r, s, loose_hints[(r, s)]) for r, s in sorted(hits) if (r, s) in loose_hints)
    hits = sorted(hits, key=lambda rs: (-len(rs[1]), rs))
    secrets = _by_length(set(known_hits) | set(hits))
    # Base64 whose decoded text holds any of these: the encoded run itself is redacted.
    # (Not in a multipart body's raw view: a part sent as base64 is replaced whole, by a
    # base64 note, when it is rebuilt below; a bare marker there would not decode.)
    multipart = (content_type or "").lower().startswith("multipart/")
    encoded = [h for h in encoded_hits(texts[1:] if multipart else texts, secrets)
               if fingerprint(h[1]) not in allow]
    if encoded:
        hits = sorted(set(hits) | set(encoded), key=lambda rs: (-len(rs[1]), rs))
        secrets = _by_length(set(secrets) | set(encoded))
    found = _FOUND.get()
    if found is not None:  # what this request held: rule findings and listed values present
        found.extend(_by_length(set(hits) | set(present_known)))

    # Images/PDFs holding a secret are removed (replaced by a note), not sent.
    removals: dict[bytes, set[str]] = {}
    for key in set(media_text) | set(readable):
        views = [media_text.get(key, ""), readable.get(key, "")]
        rules = {rule for rule, sec in secrets if any(contains_secret(v, sec) for v in views)}
        if rules:
            removals[key] = rules
            _note(f"removed an image/PDF holding {', '.join(sorted(rules))}")

    def remaining(b: bytes) -> list[str]:
        token = _MEDIA.set(None)
        try:
            views = [_without_markers(t, MARKER_LABELS) for t in texts_of(b, content_type)]
        finally:
            _MEDIA.reset(token)
        there = present_in_views(views, [sec for _, sec in secrets])
        return [rule for rule, sec in secrets if sec in there]

    # Fast path: replace in place (keeps the request byte-for-byte otherwise).
    if not removals:
        fast = replace_all(body, hits, counts)
        if (not _valid_json(original) or _valid_json(fast)) and not remaining(fast):
            return fast, counts

    # Otherwise rebuild the request from its decoded form, so nothing is left behind.
    counts = Counter()
    ctype = (content_type or "").lower()
    if _valid_json(original):
        doc = json.loads(original, object_pairs_hook=_Pairs)
        rebuilt = _json_text(_rebuild_json(doc, secrets, removals, counts), separators=(",", ":")).encode()
    elif "x-www-form-urlencoded" in ctype:
        rebuilt = _rebuild_form(original, secrets, counts)
    elif ctype.startswith("multipart/"):
        rebuilt = replace_all(_rebuild_multipart(original, content_type, secrets, removals, counts), secrets, counts)
    elif removals and _is_image_or_pdf(original[:16]):
        rules = sorted(set().union(*removals.values()))
        for r in rules:
            counts[r] += 1
        rebuilt = f"[REDACTED: file removed by ai-dlp, it contained {', '.join(rules)}]".encode()
    else:
        rebuilt = replace_all(original, secrets, counts)
    left = remaining(rebuilt)
    if left:
        # Last resort, never forwarding a secret that was found: every value still holding
        # one is replaced by a removal note (for a non-JSON body, the whole body).
        rules = sorted(set(left))
        note = f"[REDACTED: content removed by ai-dlp, it contained {', '.join(rules)}]"
        left_secrets = [(r, sec) for r, sec in secrets if r in rules]
        log.warning("ai-dlp: could not redact %s in place; removed the content holding it", ", ".join(rules))
        _note(f"removed content holding {', '.join(rules)} (it could not be redacted in place)")
        if _valid_json(rebuilt):
            rebuilt = _json_text(_scrub(json.loads(rebuilt), left_secrets, note), separators=(",", ":")).encode()
        if not _valid_json(rebuilt) or remaining(rebuilt):
            rebuilt = note.encode()
        for r in rules:
            counts[r] += 1
    return rebuilt, counts


def _scrub(obj, secrets, note: str):
    """Replace every string that still holds one of these secrets (as text, or as decoded
    base64 content) by the note."""
    if isinstance(obj, dict):
        return {k: _scrub(v, secrets, note) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(v, secrets, note) for v in obj]
    if isinstance(obj, str):
        views = [obj]
        if len(obj) >= 8 and _is_base64(obj):
            raw = base64.b64decode(obj)
            views += [raw.decode("utf-8", errors="ignore"), _readable_runs(raw)]
        if any(contains_secret(v, sec) for v in views for _, sec in secrets):
            return note
    return obj


def _fallback_redact(body: bytes, known: list[str]) -> tuple[bytes, Counter]:
    """Last resort after an unexpected scanner error: built-in rules on the raw text."""
    counts: Counter = Counter()
    try:
        text = body.decode("utf-8", errors="surrogateescape")
        secrets = [("known-secret", s) for s in known] + fallback_scan([text]) + pii_scan([text])
        return replace_all(body, secrets, counts), counts
    except Exception:
        log.exception("ai-dlp: built-in rules failed too; request body replaced by a note")
        counts["unscannable"] += 1
        return b"[REDACTED: request content removed by ai-dlp, it could not be scanned]", counts


def _summary(counts: Counter) -> str:
    return ", ".join(f"{rule} x{n}" for rule, n in sorted(counts.items()))


ATTACHMENTS_SEEN_MAX = 20_000
_MULTIPART_PART = re.compile(
    rb'Content-Disposition:([^\r\n]*)\r?\n(?:[^\r\n]+\r?\n)*?Content-Type:\s*([\w.+\-]+/[\w.+\-]+)', re.I)
_FILENAME = re.compile(rb'filename="([^"\r\n]{0,200})"', re.I)


def _kind(media: str) -> str:
    media = media.lower()
    if media.startswith("image/"):
        return "image"
    if media == "application/pdf":
        return "pdf"
    return "file"


class AttachmentTracker:
    """Finds images/PDFs/files in a request and reports only ones not seen before."""

    def __init__(self) -> None:
        self.seen: OrderedDict[bytes, None] = OrderedDict()

    def _new(self, fingerprint: bytes) -> bool:
        key = hashlib.sha256(fingerprint).digest()
        if key in self.seen:
            self.seen.move_to_end(key)
            return False
        self.seen[key] = None
        while len(self.seen) > ATTACHMENTS_SEEN_MAX:
            self.seen.popitem(last=False)
        return True

    def find(self, body: bytes, content_type: str) -> list[dict]:
        found: list[tuple[bytes, dict]] = []
        ctype = (content_type or "").split(";")[0].strip().lower()
        if ctype.startswith("image/") or ctype == "application/pdf":
            found.append((body, {"kind": _kind(ctype), "media": ctype, "bytes": len(body), "source": "upload"}))
        elif ctype.startswith("multipart/"):
            for disposition, media in _MULTIPART_PART.findall(body):
                m = _FILENAME.search(disposition)
                name = m.group(1) if m else b""
                media_s = media.decode(errors="replace").lower()
                if media_s.startswith(("text/", "application/json")):
                    continue
                info = {"kind": _kind(media_s), "media": media_s, "bytes": len(body), "source": "upload"}
                if name:
                    info["name"] = name.decode(errors="replace")[:120]
                found.append((body + media + name, info))
        else:
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            self._walk(doc, found)
        return [info for fingerprint, info in found if self._new(fingerprint)]

    def _walk(self, obj, found: list) -> None:
        if isinstance(obj, list):
            for item in obj:
                self._walk(item, found)
            return
        if not isinstance(obj, dict):
            return
        source = obj.get("source")
        if obj.get("type") in ("image", "document") and isinstance(source, dict):
            stype = source.get("type")
            media = str(source.get("media_type") or ("image/*" if obj["type"] == "image" else "application/pdf"))
            info = {"kind": _kind(media) if obj["type"] == "document" or media.startswith("image/") else "image",
                    "media": media[:80], "source": str(stype)[:20]}
            if stype == "base64" and isinstance(source.get("data"), str):
                info["bytes"] = len(source["data"]) * 3 // 4
                fingerprint = source["data"].encode()
            elif stype == "text" and isinstance(source.get("data"), str):
                info["kind"], info["bytes"] = "document", len(source["data"].encode())
                fingerprint = source["data"].encode()
            else:  # url, file (Files API), content
                ref = source.get("url") or source.get("file_id") or json.dumps(source, sort_keys=True)[:2000]
                if source.get("url"):
                    # Scheme and host only: signed URLs carry access tokens in the path/query.
                    parts = urlsplit(str(source["url"]))
                    info["url"] = f"{parts.scheme}://{parts.hostname or ''}"[:120]
                fingerprint = str(ref).encode()
            if isinstance(obj.get("title"), str):
                info["name"] = obj["title"][:120]
            found.append((fingerprint, info))
            return  # do not descend into the payload
        if obj.get("type") == "base64" and isinstance(obj.get("data"), str):
            media = str(obj.get("media_type") or "application/octet-stream")[:80]
            found.append((obj["data"].encode(), {"kind": _kind(media), "media": media,
                                                 "bytes": len(obj["data"]) * 3 // 4, "source": "base64"}))
            return
        for value in obj.values():
            self._walk(value, found)


ECH_EXTENSION = 0xFE0D       # TLS Encrypted Client Hello
AI_ADDRESSES_MAX = 20_000
RESOLVE_EVERY = 600          # seconds between DNS refreshes of the listed domains


def _address_ip(conn) -> str | None:
    address = getattr(conn, "address", None)
    return address[0] if isinstance(address, tuple) and address else None


# Stored copies of inspected requests, for the widget's detail view. Off unless
# AI_DLP_KEEP_REQUESTS is set (the Linux service keeps the last 50). Only what actually
# left the machine is stored (redacted); login headers are masked.
REQUESTS_DIR = Path(os.environ.get("AI_DLP_REQUESTS_DIR", LOG_DIR / "requests"))
KEEP_REQUESTS = int(os.environ.get("AI_DLP_KEEP_REQUESTS", "0") or 0)
REQUEST_MAX_BYTES = 1_000_000
# Only these headers keep their values in stored copies; every other header is shown as
# [hidden] (login headers, cookies, and anything whose purpose is not known to be harmless).
_SAFE_HEADERS = frozenset({
    "host", "content-type", "content-length", "content-encoding", "accept", "accept-encoding",
    "accept-language", "user-agent", "origin", "connection", "te", "priority", "cache-control",
    "pragma", "dnt", "anthropic-version", "anthropic-beta", "openai-beta", "x-app",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
})
# Stored copies are kept only for this account (set by the installer): the proxy sees every
# user's traffic, and no one should be able to read another user's requests.
REQUESTS_UID = int(os.environ.get("AI_DLP_REQUESTS_UID", "-1") or -1)
_REQUEST_ID = re.compile(r"^\d{13}-[0-9a-f]{8}$")
_last_request_ms = 0


def _proc_ip(hexaddr: str) -> str:
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return socket.inet_ntoa(raw[::-1])
    import ipaddress
    addr = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    return str(addr.ipv4_mapped or addr)


def uid_from_proc(table: str, ip: str, port: int, rip: str, rport: int) -> int | None:
    """The uid owning the TCP socket ip:port -> rip:rport, from /proc/net/tcp(6) text.

    Both ends must match. If entries for that exact connection disagree about the owner,
    None is returned: a request is never attributed to an account by guesswork.
    """
    uids = set()
    for line in table.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 8 or ":" not in cols[1] or ":" not in cols[2] or cols[3] == "0A":  # 0A = listening
            continue
        laddr, lport = cols[1].rsplit(":", 1)
        raddr, rport_hex = cols[2].rsplit(":", 1)
        try:
            if (int(lport, 16) == port and int(rport_hex, 16) == rport
                    and _proc_ip(laddr) == ip and _proc_ip(raddr) == rip):
                uids.add(int(cols[7]))
        except ValueError:
            continue
    return uids.pop() if len(uids) == 1 else None


def client_uid(flow) -> int | None:
    """Which local account opened this connection (Linux; None if unknown)."""
    peer = getattr(getattr(flow, "client_conn", None), "peername", None)
    # The original destination: the app's own socket still points there (NAT is invisible to it).
    dest = getattr(getattr(flow, "server_conn", None), "address", None)
    if not (isinstance(peer, tuple) and len(peer) >= 2 and isinstance(dest, tuple) and len(dest) >= 2):
        return None
    ip, rip = str(peer[0]).removeprefix("::ffff:"), str(dest[0]).removeprefix("::ffff:")
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in rip else socket.AF_INET, rip)
    except OSError:
        return None  # not an address (a hostname): cannot match the socket table exactly
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            uid = uid_from_proc(Path(table).read_text(), ip, int(peer[1]), rip, int(dest[1]))
        except OSError:
            continue
        if uid is not None:
            return uid
    return None


def safe_headers(fields, known: list[str]) -> list[list[str]]:
    """Request headers fit to store: values only for known-harmless headers (with listed
    secrets redacted); every other header is [hidden]."""
    out = []
    for name, value in fields:
        name = name.decode("latin-1") if isinstance(name, bytes) else str(name)
        value = value.decode("latin-1") if isinstance(value, bytes) else str(value)
        if name.lower() not in _SAFE_HEADERS and not name.lower().startswith("x-stainless-"):
            value = "[hidden]"
        else:
            for secret in known:
                if contains_secret(value, secret):
                    value = value.replace(secret, "[REDACTED:known-secret]")
        out.append([name[:100], value[:2000]])
    return out


def _compact(obj):
    """Replace long base64 payloads (images, PDFs) with a short description."""
    if isinstance(obj, dict):
        return {k: _compact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_compact(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 1000 and _is_base64(obj):
        return f"[base64 data, {len(obj) * 3 // 4 // 1024} KB]"
    return obj


def displayable_body(body: bytes, content_type: str = "") -> tuple[str, bool]:
    """(text, truncated): the body as readable text, JSON pretty-printed."""
    try:
        text = _json_text(_compact(json.loads(body)), indent=2)
    except ValueError:
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return f"[binary body, {len(body)} bytes, {content_type or 'unknown type'}]", False
    data = text.encode("utf-8")
    if len(data) > REQUEST_MAX_BYTES:
        return data[:REQUEST_MAX_BYTES].decode("utf-8", "ignore"), True
    return text, False


def store_request(method: str, host: str, path: str, headers: list[list[str]],
                  body: str | None, truncated: bool = False, redactions: list[dict] | None = None) -> str | None:
    """Save one request for the detail view; returns its id (None when off or on error)."""
    global _last_request_ms
    if KEEP_REQUESTS <= 0:
        return None
    # Ids start with a strictly increasing millisecond time, so sorting them by name
    # orders them oldest first even when several arrive in the same millisecond.
    _last_request_ms = max(int(time.time() * 1000), _last_request_ms + 1)
    rid = f"{_last_request_ms}-{os.urandom(4).hex()}"
    record = {"id": rid, "method": method[:10], "host": host[:253],
              "path": path.split("?")[0][:2000],  # query dropped: some APIs put keys there
              "headers": headers, "body": body, "truncated": truncated,
              # {rule, id, fp} per marker: lets the widget mark a redaction as not secret
              "redactions": redactions or []}
    try:
        REQUESTS_DIR.mkdir(mode=0o750, exist_ok=True)
        tmp = REQUESTS_DIR / f".{rid}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(_json_text(record))
        os.replace(tmp, REQUESTS_DIR / f"{rid}.json")
        stored = sorted(REQUESTS_DIR.glob("*.json"))  # ids start with the time: oldest first
        for old in stored[:-KEEP_REQUESTS]:
            old.unlink(missing_ok=True)
    except OSError as e:
        log.warning("ai-dlp: could not store request details: %s", e)
        return None
    return rid


# What the loose patterns redacted, for tuning them later (false positives, misses): one
# line per value, first time it is caught. Never the value: its rule, the key or flag it
# followed, its shape, its keyed fingerprint (matches allow.txt) and the text around it as
# it was sent (already redacted). Kept beside the stored requests, so readable by their
# owner only; the bar widget copies new lines to ~/ai-dlp-logs/loose-hits.jsonl.
LOOSE_LOG_MAX_BYTES = 5_000_000
LOOSE_CONTEXT = 80


def _shape(value: str) -> dict:
    return {"length": len(value), "upper": sum(c.isupper() for c in value),
            "lower": sum(c.islower() for c in value), "digits": sum(c.isdigit() for c in value),
            "other": sum(not c.isalnum() for c in value), "entropy": round(_entropy(value), 2)}


def loose_log_lines(loose, sent: bytes, content_type: str, host: str, path: str,
                    request_id: str | None) -> list[dict]:
    texts = audit_texts(sent, content_type)
    lines = []
    for rule, value, hint in loose:
        mark = placeholder(rule, value).decode()
        before = after = ""
        for t in texts:
            i = t.find(mark)
            if i >= 0:
                before = re.sub(r"\s+", " ", t[max(0, i - LOOSE_CONTEXT):i])
                after = re.sub(r"\s+", " ", t[i + len(mark):i + len(mark) + LOOSE_CONTEXT])
                break
        lines.append({"time": int(time.time() * 1000), "host": host[:253], "path": path.split("?")[0][:200],
                      "request_id": request_id, "rule": rule, "hint": hint[:80], "marker": mark,
                      "fp": fingerprint(value), "shape": _shape(value), "before": before, "after": after})
    return lines


def write_loose_log(lines: list[dict]) -> None:
    if not lines:
        return
    path = REQUESTS_DIR / "loose.jsonl"
    try:
        REQUESTS_DIR.mkdir(mode=0o750, exist_ok=True)
        if path.exists() and path.stat().st_size > LOOSE_LOG_MAX_BYTES:
            path.replace(path.with_name(path.name + ".1"))
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.writelines(_json_text(line) + "\n" for line in lines)
    except OSError as e:
        log.warning("ai-dlp: could not write the loose-pattern log: %s", e)


# The note of a request whose body could not be decoded: it was not scanned by either engine.
UNDECODABLE_NOTE = "undecodable content-encoding: "


def record_event(action: str, host: str, path: str, method: str = "", size: int = 0,
                 counts: Counter | None = None, reason: str = "", test: bool = False,
                 attachments: list[dict] | None = None, request_id: str | None = None,
                 notes: list[str] | None = None, client_port: int | None = None) -> None:
    event = {"time": int(time.time() * 1000), "action": action, "host": host[:253],
             "method": method[:10], "path": path.split("?")[0][:200], "bytes": size}
    if request_id:
        event["id"] = request_id
    if notes:
        event["notes"] = [n[:200] for n in notes[:20]]
    if counts:
        event["rules"] = dict(counts)
    if reason:
        event["reason"] = reason[:200]
    if test:
        event["test"] = True
    if attachments:
        event["attachments"] = attachments[:50]
    if client_port:
        event["port"] = int(client_port)  # lets the widget name the app (its own processes only)
    try:
        if EVENTS_FILE.exists() and EVENTS_FILE.stat().st_size > EVENTS_MAX_BYTES:
            EVENTS_FILE.replace(EVENTS_FILE.with_name(EVENTS_FILE.name + ".1"))
        with EVENTS_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except OSError as e:
        log.warning("ai-dlp: could not write event log: %s", e)


SWITCH_INTERVAL = 0.001


class Scanner:
    """Runs the scans on a thread of their own, with its own event loop.

    mitmproxy relays every HTTPS connection on the machine through one event loop, the
    sites it never decrypts included. Scanning a big request (a long conversation an agent
    resends every turn) is seconds of Python work; done on that loop, it froze every
    other connection on the machine for as long. Here the relay loop only waits for the
    result, and keeps moving everyone else's traffic in the meantime (Python switches
    threads every few milliseconds).

    One thread runs every scan, so the scan caches (gitleaks, OCR, loose patterns,
    personal data) are only ever used from it."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.Lock()

    def _start(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None or self._loop.is_closed():
                # Python hands the running thread over every SWITCH_INTERVAL seconds at most;
                # at the default 5 ms, a scan doing many short steps kept taking it back
                # before the relay thread woke, and other connections waited 150-300 ms.
                # At 1 ms they wait under 10 ms, and a scan takes no longer.
                sys.setswitchinterval(SWITCH_INTERVAL)
                loop = asyncio.new_event_loop()
                ready = threading.Event()

                def serve():
                    asyncio.set_event_loop(loop)
                    loop.call_soon(ready.set)
                    loop.run_forever()
                threading.Thread(target=serve, name="ai-dlp-scanner", daemon=True).start()
                ready.wait()
                self._loop = loop
        return self._loop

    async def run(self, coro):
        """Await coro on the scanner thread."""
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coro, self._start()))

    async def call(self, fn, *args):
        """Run the plain function fn(*args) on the scanner thread."""
        async def wrapped():
            return fn(*args)
        return await self.run(wrapped())


# --- Worker processes ---------------------------------------------------------------
# One Python process runs one thread at a time, so on the scanner thread several
# sessions' big requests were scanned one after another. With scan workers, each request
# is scanned in one of several worker processes, in parallel. A conversation always goes
# to the same worker (chosen from the start of its message list), so its caches stay warm
# from turn to turn. A worker that fails to start, crashes or hangs is replaced, and the
# request is scanned on the scanner thread instead: nothing is ever sent unscanned.
#
# Workers are this file run with --worker, talking over their stdin and stdout (pickled
# frames; both ends are this proxy). They log to stderr, so to the proxy's own log.
SCAN_WORKERS = os.environ.get("AI_DLP_SCAN_WORKERS", "")   # overrides the option (tests)
WORKER_TIMEOUT = OCR_REQUEST_DEADLINE + GITLEAKS_TIMEOUT + 60   # a scan longer than this is a hung worker
WORKER_MAX_AUTO = 6
PLACED_MAX = 10_000          # conversations whose worker is remembered
SMALL_BODY = 16_384          # smaller requests go to any free worker and are not counted as load
LOAD_HALF_LIFE = 600         # seconds after which bytes a worker scanned count half
_AFFINITY_KEY = re.compile(rb'"messages"\s*:\s*\[')


def scan_worker_count(setting: str) -> int:
    """How many workers the scan-workers option asks for ("auto": half the cores, 1-6)."""
    if _small_number(setting):
        return min(int(setting), 16)
    return max(1, min(WORKER_MAX_AUTO, (os.cpu_count() or 2) // 2))


_JSON_TOKEN = re.compile(_STR_LITERAL.pattern + rb"|[{}\[\]]", re.DOTALL)
AFFINITY_SCAN_MAX = 1_000_000   # bytes of the message list looked at for the key


def affinity(host: str, body: bytes) -> int:
    """A stable number for a conversation: from the text of its messages up to and
    including the first one from the user. Agents resend those unchanged every turn, and
    they hold the user's own first prompt. (The first long string alone is not enough:
    Claude Code starts every session with the same reminder text, and other APIs with the
    same system message, so every session got the same key, and the same worker.)
    Only "text" and "content" values count: cache marks and the like move between turns."""
    h = hashlib.blake2b(host.encode() + b"|", digest_size=16)
    m = _AFFINITY_KEY.search(body, 0, 65_536)
    if not m:
        h.update(body[:256])
        return int.from_bytes(h.digest()[:8], "big")
    depth, last_key, from_user, got, n = 0, b"", False, False, len(body)
    for t in _JSON_TOKEN.finditer(body, m.end(), m.end() + AFFINITY_SCAN_MAX):
        tok = t.group()
        if tok[:1] == b'"':
            j = t.end()
            while j < n and body[j] in b" \t\r\n":
                j += 1
            if j < n and body[j] == 0x3A:   # followed by ':': a key
                last_key = tok
            elif last_key in (b'"text"', b'"content"'):
                h.update(tok)
                got = True
            elif last_key == b'"role"' and depth == 1 and tok == b'"user"':
                from_user = True
        elif tok in (b"{", b"["):
            depth += 1
        else:
            depth -= 1
            if depth < 0 or (depth == 0 and from_user):
                break   # the end of the list, or of the first message from the user
    if not got:
        h.update(body[m.end():m.end() + 256])
    return int.from_bytes(h.digest()[:8], "big")


def _send_frame(stream, obj) -> None:
    import pickle
    data = pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL)
    stream.write(len(data).to_bytes(8, "big") + data)
    stream.flush()


def _recv_frame(stream):
    import pickle
    head = stream.read(8)
    if len(head) < 8:
        raise EOFError("worker pipe closed")
    n = int.from_bytes(head, "big")
    data = stream.read(n)
    if len(data) < n:
        raise EOFError("worker pipe closed")
    return pickle.loads(data)


class ScanWorker:
    """One worker process, used from one dispatcher thread at a time."""

    def __init__(self, index: int):
        self.index = index
        self.proc = None

    def _start(self) -> None:
        import subprocess
        self.proc = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--worker"],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
                                     env=os.environ.copy(), close_fds=True)
        _send_frame(self.proc.stdin, {"gitleaks_cmd": GITLEAKS_CMD, "gitleaks_config": str(GITLEAKS_CONFIG),
                                      "policy_dir": str(POLICY_DIR), "marker_ids": MARKER_IDS})
        log.info("ai-dlp: scan worker %d started (pid %d)", self.index, self.proc.pid)

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        if proc is not None and proc.poll() is None:
            try:
                proc.stdin.close()   # a worker exits when its stdin closes
                proc.wait(timeout=2)
            except Exception:
                proc.kill()

    def ensure_started(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            self._start()

    def scan(self, job: dict):
        """Run one job; raises if the worker cannot (it is then stopped and restarted next time)."""
        timer = None
        try:
            self.ensure_started()
            # A hung worker is killed, which ends the read below (on every platform).
            timer = threading.Timer(WORKER_TIMEOUT, self.proc.kill)
            timer.daemon = True
            timer.start()
            _send_frame(self.proc.stdin, job)
            reply = _recv_frame(self.proc.stdout)
        except BaseException:
            if self.proc is not None:
                self.proc.kill()
            self.proc = None
            raise
        finally:
            if timer is not None:
                timer.cancel()
        if reply.get("error"):
            raise RuntimeError(reply["error"])
        return reply


class WorkerPool:
    """Scan workers, each fed by its own dispatcher thread (one job at a time per worker)."""

    def __init__(self) -> None:
        self.workers: list[ScanWorker] = []
        self.dispatchers: list = []
        self.busy: list[int] = []                      # scans in progress or queued, per worker
        self.placed: OrderedDict[int, int] = OrderedDict()   # conversation -> its worker
        self.load: list[float] = []                    # bytes scanned lately, per worker (decays)
        self.load_at: list[float] = []
        self._next = 0

    def resize(self, n: int) -> None:
        if n == len(self.workers):
            return
        import concurrent.futures as cf
        self.stop()
        self.workers = [ScanWorker(i) for i in range(n)]
        self.busy, self.placed = [0] * n, OrderedDict()
        self.load, self.load_at = [0.0] * n, [0.0] * n
        self.dispatchers = [cf.ThreadPoolExecutor(1, thread_name_prefix=f"ai-dlp-worker-{i}") for i in range(n)]
        if n:
            marker_key()   # created once here, before the workers read it
            log.info("ai-dlp: scanning with %d worker process(es)", n)
            for w, d in zip(self.workers, self.dispatchers):   # started now, in the background
                d.submit(self._start_quietly, w)

    @staticmethod
    def _start_quietly(worker) -> None:
        try:
            worker.ensure_started()
        except Exception as e:   # retried at its first scan, which falls back if it fails again
            log.warning("ai-dlp: scan worker %d did not start: %s", worker.index, e)

    def stop(self) -> None:
        for w, d in zip(self.workers, self.dispatchers):
            d.submit(w.stop)
            d.shutdown(wait=False)
        self.workers, self.dispatchers = [], []

    def _load_now(self, w: int, now: float) -> float:
        return self.load[w] * 0.5 ** ((now - self.load_at[w]) / LOAD_HALF_LIFE)

    def place(self, key: int, size: int = SMALL_BODY) -> int:
        """The worker for a request of size bytes. A conversation keeps the worker it used
        before (its caches are there); a new one goes to the worker with the fewest scans
        in progress and, among those, the fewest bytes scanned lately. (Sessions usually
        start one at a time with nothing in progress: by scans in progress alone they
        all went to worker 0.) Small requests (heartbeats, telemetry: most of what an
        agent sends) are cheap anywhere: they go to any worker with the fewest scans in
        progress, and neither get a place nor count as load, or they would decide where
        the sessions go."""
        n = len(self.workers)
        if size < SMALL_BODY:
            self._next = (self._next + 1) % n
            return min(range(n), key=lambda w: (self.busy[w], (w - self._next) % n))
        now = time.monotonic()
        i = self.placed.get(key)
        if i is None or i >= n:
            i = min(range(n), key=lambda w: (self.busy[w], self._load_now(w, now), w))
            self.placed[key] = i
            while len(self.placed) > PLACED_MAX:
                self.placed.popitem(last=False)
        self.placed.move_to_end(key)
        self.load[i], self.load_at[i] = self._load_now(i, now) + size, now
        return i

    async def scan(self, key: int, job: dict) -> dict:
        i = self.place(key, len(job["body"]))
        # (Kept in local names: resize() replaces these lists while this scan is running.)
        busy, dispatcher, worker = self.busy, self.dispatchers[i], self.workers[i]
        loop = asyncio.get_running_loop()
        busy[i] += 1
        try:
            return await loop.run_in_executor(dispatcher, worker.scan, job)
        finally:
            busy[i] -= 1


# --- The Rust scan engine (aidlp_scan) --------------------------------------------------
# With scan-engine = rust (or auto, when the module is installed and accepted), requests
# are scanned by the compiled engine (scan/), on its own threads, as many at once as its
# limits allow: it gives the same result as redact() for every request it accepts.
# Whatever it cannot do exactly as redact() does is declined (aidlp_scan.Refused), and any
# other error (a panic included) is an engine failure: the request is then scanned by the
# Python engine instead, in a worker process (see AiDLP._scan): nothing is sent unscanned,
# and nothing blocked.
MAX_THREADS_CAP = 16          # the most engine threads (scan-workers = auto: one per core, up to this)
SCAN_MEMORY_AUTO_MIN = 256 << 20
SCAN_MEMORY_AUTO_MAX = 1 << 30
RUST_WAITERS = 64             # Python threads that wait for engine calls (not a limit on scans)
RUST_RETRY = 60               # seconds before making the engine again after it could not be made
# The note of a request the engine did not answer in time while no other request's engine
# call ended either, and of every request after it: a hung engine is turned off until the proxy
# restarts (`ai-dlp doctor` looks for it).
RUST_HUNG_NOTE = "Rust scan engine failed (TimeoutError); scanned by the Python engine"
# The note of a request the engine did not answer in time while other requests' engine calls
# ended:
# the engine is busy (the request waited behind others), not hung, and stays on.
RUST_BUSY_NOTE = "Rust scan engine too busy (TimeoutError); scanned by the Python engine"


def rust_fallback_kind(note: str) -> str | None:
    """Why the Rust engine did not scan a request, from one of its notes: "hung" (turned
    off until the proxy restarts), "busy" (did not answer in time while others' calls
    ended), "declined" (by design: a body it cannot scan exactly as Python would) or
    "failed" (an engine error, a bug); None for any other note."""
    if note == RUST_HUNG_NOTE:
        return "hung"
    if note == RUST_BUSY_NOTE:
        return "busy"
    if note.startswith("Rust scan engine declined ("):
        return "declined"
    if note.startswith("Rust scan engine failed ("):
        return "failed"
    return None


# A worker process started for a request the engine declined or failed stops again once
# the engine has scanned requests for this long without needing it.
FALLBACK_WORKER_IDLE = 300
_rust_missing_warned = False


def scan_engine_choice(setting: str, module) -> str:
    """The engine that scans: "rust" or "python", from the scan-engine option and the
    aidlp_scan module (None: not available). auto is the Rust engine when the module is
    installed and accepted, else the Python engine."""
    global _rust_missing_warned
    if setting == "auto" and module is not None:
        return "rust"
    if setting == "rust":
        if module is not None:
            return "rust"
        if not _rust_missing_warned:
            _rust_missing_warned = True
            log.warning("ai-dlp: scan-engine = rust but the Rust engine is not available; scanning with Python")
    return "python"


def total_ram() -> int:
    """The machine's memory in bytes (8 GiB where it cannot be read)."""
    try:
        n = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        if n > 0:
            return n
    except (AttributeError, ValueError, OSError):
        pass
    return 8 << 30


def rust_scan_limits(options, cpu_count: int, total_ram: int) -> tuple[int, int]:
    """(the most engine threads, the memory budget in bytes for scans in progress), from the
    scan-workers and scan-memory options. scan-workers auto is one thread per core, up to
    MAX_THREADS_CAP; N is N (at least 1). scan-memory auto is an eighth of the memory,
    256 MiB to 1 GiB. A value that is not valid counts as auto."""
    workers = options.get("scan-workers", "auto")
    if _small_number(workers) and int(workers) <= MAX_THREADS_CAP:
        threads = max(1, int(workers))
    else:
        threads = max(1, min(cpu_count, MAX_THREADS_CAP))
    budget = parse_size(options.get("scan-memory", "auto"))
    if budget is None:
        budget = min(max(total_ram // 8, SCAN_MEMORY_AUTO_MIN), SCAN_MEMORY_AUTO_MAX)
    return threads, budget


def _wtf8(text: str) -> bytes:
    """A text as it crosses to the engine: surrogatepass UTF-8, an exact round trip for every str."""
    return text.encode("utf-8", "surrogatepass")


def _from_wtf8(data: bytes) -> str:
    return data.decode("utf-8", "surrogatepass")


class RustEngineDown(Exception):
    """The engine could not be made a short while ago; not tried again before RUST_RETRY.
    kind: the type name of what made it fail."""

    def __init__(self, kind: str):
        super().__init__(f"the Rust engine could not be made ({kind}); tried again later")
        self.kind = kind


def _checked_reply(reply) -> tuple[bytes, Counter, list[str], list, list, list[str]]:
    """Engine.redact's reply as (cleaned, counts, notes, found, loose, labels), the found and
    loose values back as str (surrogatepass). Raises TypeError on anything not of the shape
    the engine documents, so a bad reply never reaches the request or MARKER_LABELS."""
    def bad(what):
        raise TypeError(f"engine reply: {what}")
    if not isinstance(reply, dict):
        bad(f"a {type(reply).__name__}, not a dict")
    cleaned, counts, notes = reply["cleaned"], reply["counts"], reply["notes"]
    found, loose, labels = reply["found"], reply["loose"], reply["labels"]
    if not isinstance(cleaned, bytes):
        bad("cleaned is not bytes")
    if not isinstance(counts, dict) or not all(
            isinstance(k, str) and type(v) is int and v >= 0 for k, v in counts.items()):
        bad("counts is not {str: int}")
    for name, items in (("notes", notes), ("labels", labels)):
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            bad(f"{name} is not a list of str")
    if not isinstance(found, list) or not all(
            isinstance(f, tuple) and len(f) == 2 and isinstance(f[0], str) and isinstance(f[1], bytes)
            for f in found):
        bad("found is not a list of (str, bytes)")
    if not isinstance(loose, list) or not all(
            isinstance(f, tuple) and len(f) == 3 and isinstance(f[0], str) and isinstance(f[1], bytes)
            and isinstance(f[2], bytes) for f in loose):
        bad("loose is not a list of (str, bytes, bytes)")
    return (cleaned, Counter(counts), list(notes), [(r, _from_wtf8(v)) for r, v in found],
            [(r, _from_wtf8(v), _from_wtf8(h)) for r, v, h in loose], list(labels))


class RustEngine:
    """The aidlp_scan Engine, and the Python threads that wait for its calls. The engine's
    calls block their caller until done (the GIL released): they are made from these
    threads (pool), never from the relay loop or the scanner thread. Make it, and configure
    it, on one of them too. The engine's own pool decides how many scans run at once."""

    def __init__(self, module, max_threads: int, budget: int, pool=None):
        import concurrent.futures as cf
        _fixed_mmap_threshold()
        self.engine = module.Engine(marker_key(), MARKER_IDS, GITLEAKS_CMD, max_threads, budget,
                                    gitleaks_timeout=float(GITLEAKS_TIMEOUT),
                                    int_max_str_digits=sys.get_int_max_str_digits())
        self.limits = (max_threads, budget)
        # What the engine raises when it declines a request by design (a body it cannot
        # scan exactly as Python would): told apart from a failure in notes and stats.
        self.refused = getattr(module, "Refused", None)
        self.calls_done = 0       # engine calls (media_of, redact) ended so far, however they ended
        self._done_lock = threading.Lock()
        self._own_pool = pool is None
        self.pool = cf.ThreadPoolExecutor(RUST_WAITERS, thread_name_prefix="ai-dlp-rust") if pool is None else pool
        log.info("ai-dlp: scanning with the Rust engine (up to %d threads, %d MB for scans in progress)",
                 max_threads, budget >> 20)

    def configure(self, max_threads: int, budget: int) -> None:
        """New limits, from the next scan on (only when they changed)."""
        if (max_threads, budget) != self.limits:
            self.engine.configure(max_threads, budget)
            self.limits = (max_threads, budget)
            log.info("ai-dlp: Rust engine limits: up to %d threads, %d MB for scans in progress",
                     max_threads, budget >> 20)

    def stop(self) -> None:
        if self._own_pool:
            self.pool.shutdown(wait=False)

    def _call(self, mark, fn, *args):
        """fn(*args), an engine call, on a waiter thread. When it ends, however it ends, it
        counts in calls_done, and in mark["own"] (this request's own calls), for the proxy's
        hung-engine rule."""
        try:
            return fn(*args)
        finally:
            with self._done_lock:
                self.calls_done += 1
                if mark is not None:
                    mark["own"] += 1

    def others_done(self, mark) -> int:
        """Engine calls of other requests that ended since this request started: calls_done
        and the request's own count read together, under the lock _call counts under (read
        apart, the request's own call could end between the two reads and leave this one low)."""
        with self._done_lock:
            return self.calls_done - mark["start"] - mark["own"]

    def _redact(self, content, content_type, known, learned, allow, pii, media_text, ocr_notes, config, stamp):
        """Engine.redact with its arguments made and its reply checked: on a waiter thread."""
        enabled, email_allow = pii
        reply = self.engine.redact(
            content, _wtf8(content_type), [_wtf8(k) for k in known], [(r, _wtf8(v)) for r, v in learned], set(allow),
            sorted(enabled), list(email_allow), {k: _wtf8(t) for k, t in media_text.items()}, config, stamp,
            sorted(MARKER_LABELS), ocr_notes=[_wtf8(n) for n in ocr_notes])   # this request's labels snapshot
        return _checked_reply(reply)

    async def redact(self, content: bytes, content_type: str, known, learned, allow, pii, ocr, scanner,
                     gitleaks, notes: list, found: list, loose: list | None,
                     mark: dict | None = None) -> tuple[bytes, Counter]:
        """redact() by the engine: the same cleaned body, counts, notes, findings and marker
        labels. Raises on any engine error; notes, found, loose and MARKER_LABELS are only
        changed once the whole reply is checked. On this loop, only awaiting and that merge.
        mark["own"] counts this request's engine calls that ended (see _call)."""
        loop = asyncio.get_running_loop()
        media = await loop.run_in_executor(self.pool, self._call, mark, self.engine.media_of, content,
                                           _wtf8(content_type))
        # Images and PDFs are read by the proxy's OCR, on the scanner thread (its cache lives there).
        ocr_notes: list[str] = []
        media_text: dict[bytes, str] = {}
        if media and ocr is not None and ocr.available:
            media_text = await scanner.run(ocr_media(ocr, list(media), ocr_notes))
        # (On a waiter thread too: the scanner thread may be busy with a long Python scan.)
        config, stamp = await loop.run_in_executor(self.pool, gitleaks.current_config)
        cleaned, counts, new_notes, new_found, new_loose, new_labels = await loop.run_in_executor(
            self.pool, self._call, mark, self._redact, content, content_type, known, learned, allow, pii, media_text,
            ocr_notes, config, stamp)
        MARKER_LABELS.update(new_labels)
        notes.extend(n for n in new_notes if n not in notes)
        found.extend(new_found)
        if loose is not None:
            loose.extend(new_loose)
        return cleaned, counts


MMAP_THRESHOLD = 1 << 20     # allocations from this size up are mapped, and unmapped when freed


def _fixed_mmap_threshold() -> None:
    """Python objects of MMAP_THRESHOLD bytes or more get memory of their own, given back
    when they are freed (Linux with glibc; elsewhere nothing happens). glibc otherwise raises
    that threshold to the largest block freed, so the request bodies and cleaned bodies of
    many megabytes that the Rust engine's waiter threads handle stay in glibc's per-thread
    arenas after use: with 20 conversations of 8 MB at once, about 115 MB more, kept after
    the last request. (The scan workers trim their memory after each request; the engine
    runs in the proxy itself.)"""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").mallopt(-3, MMAP_THRESHOLD)   # M_MMAP_THRESHOLD
    except (OSError, AttributeError):
        pass


def _release_memory() -> None:
    """Give the memory a big request needed back to the system after it is done (glibc
    keeps freed memory for reuse otherwise, so a worker stays at its largest request's
    size). Linux with glibc only; elsewhere nothing happens."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except (OSError, AttributeError):
        pass


def _worker_main() -> int:
    """The scan worker loop (ai_dlp.py --worker)."""
    global GITLEAKS_CMD, GITLEAKS_CONFIG, POLICY_DIR, MARKER_IDS
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, format="%(message)s")
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr   # nothing else may write to the frame pipe
    try:
        init = _recv_frame(stdin)
    except EOFError:   # the proxy stopped before this worker was used
        return 0
    GITLEAKS_CMD = list(init["gitleaks_cmd"])
    GITLEAKS_CONFIG, POLICY_DIR, MARKER_IDS = Path(init["gitleaks_config"]), Path(init["policy_dir"]), init["marker_ids"]
    gitleaks, ocr = Gitleaks(), OCR()
    loop = asyncio.new_event_loop()
    while True:
        try:
            job = _recv_frame(stdin)
        except EOFError:
            return 0
        try:
            MARKER_LABELS.update(job["labels"])
            notes, found, loose = [], [], []
            cleaned, counts = loop.run_until_complete(redact(
                job["body"], job["known"], gitleaks, job["content_type"], ocr, notes,
                learned=job["learned"], allow=job["allow"], found=found, loose=loose, pii=job["pii"]))
            reply = {"cleaned": cleaned, "counts": counts, "notes": notes, "found": found, "loose": loose,
                     "labels": sorted(MARKER_LABELS)}
        except Exception as e:
            log.exception("ai-dlp: scan worker error")
            reply = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        del job
        _send_frame(stdout, reply)
        del reply
        _release_memory()


VAULT_MAX = 2_000            # markers remembered per account for reveal
REJECTED_EVERY = 600         # seconds between "certificate refused" events for one host
HANGUPS_TO_REPORT = 3        # hang-ups in a row during the handshake that count as a refusal
HANGUP_WINDOW = 120          # seconds within which they must happen


def refusal_kind(error: str) -> str | None:
    """What a failed client handshake says about ai-dlp's certificate (mitmproxy's error
    text): "refused" when the app said it does not trust it, "hangup" when it closed the
    connection during the handshake, None when it left before seeing the certificate or
    the failure has nothing to do with it (a TLS version mismatch, a malformed hello)."""
    e = error.lower()
    if not e or e == "connection closed early" or "cannot parse clienthello" in e or "agree on a tls version" in e:
        return None
    # (Checked first: mitmproxy's hang-up message also mentions "does not trust".)
    if "disconnected during the handshake" in e or e == "connection closed":
        return "hangup"
    if any(k in e for k in ("unknown ca", "bad certificate", "certificate unknown", "does not trust")):
        return "refused"
    return "refused" if "may not trust" in e else None


class AiDLP:
    def __init__(self) -> None:
        self.secrets = SecretList(SECRETS_FILE, HARVESTED_FILE)
        self.allow = AllowList(ALLOW_FILE, POLICY_DIR / "allow-values.txt")
        self.options = Options(OPTIONS_FILE, POLICY_DIR / "options.conf")
        self.learned = LearnedSecrets(STATE_DIR / "learned.json")
        # marker -> value, per account, for reveal (memory only)
        self.vault: dict[int, OrderedDict] = {}
        self.gitleaks = Gitleaks()
        self.scanner = Scanner()
        self.workers = WorkerPool()
        self._rust: RustEngine | None = None   # made at the first request it scans
        self._rust_lock = threading.Lock()
        self._rust_failed: tuple[float, str] | None = None   # (when, why) the engine could not be made
        self._rust_pool = None                  # the threads that wait for engine calls
        self._rust_hung = False                 # an engine call missed the deadline: off until restart
        self._fallback_at = float("-inf")       # when a request the engine did not scan last used a worker
        self.attachments = AttachmentTracker()
        self.ocr = OCR()
        self.domains = DomainList(DOMAINS_FILE)
        # Addresses known to serve a listed domain: from the proxy's own DNS lookups and
        # from connections it intercepted. Used to catch connections that hide the name.
        self.ai_addresses: set[str] = set()
        self._resolver = None
        self._rejected: dict[str, float] = {}  # host -> when a refused certificate was last recorded
        self._hangups: dict[str, list[float]] = {}  # host -> recent hang-ups during the handshake

    def _learn(self, ip: str | None) -> None:
        if ip and len(self.ai_addresses) < AI_ADDRESSES_MAX:
            self.ai_addresses.add(ip)

    async def _resolve_once(self) -> None:
        loop = asyncio.get_running_loop()
        for domain in self.domains.current():
            for name in (domain, "api." + domain, "www." + domain):
                try:
                    infos = await asyncio.wait_for(loop.getaddrinfo(name, 443, type=socket.SOCK_STREAM), 5)
                except Exception:
                    continue
                for info in infos:
                    self._learn(info[4][0])

    async def _resolve_loop(self) -> None:
        while True:
            await self._resolve_once()
            await asyncio.sleep(RESOLVE_EVERY)

    def running(self) -> None:
        if self._resolver is None:
            self._resolver = asyncio.ensure_future(self._resolve_loop())
        log.info("ai-dlp %s running", VERSION)
        setting = self.options.get("scan-engine", "auto")
        if setting in ("rust", "auto"):
            future = self._waiters().submit(scan_module)   # imported now, off this loop
            if setting == "auto":
                # auto is Rust when the module is accepted; else the worker processes start.
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = None
                if loop is not None:
                    future.add_done_callback(lambda f: loop.call_soon_threadsafe(self._auto_workers, f))
                else:
                    future.exception()   # (no loop to keep free: wait for the import)
                    self._auto_workers(future)
        else:
            self.workers.resize(scan_worker_count(SCAN_WORKERS or self.options.get("scan-workers", "auto")))

    def _auto_workers(self, future) -> None:
        """scan-engine = auto and no usable engine module: the Python workers start."""
        try:
            module = future.result()
        except Exception:
            module = None
        if module is None and self.options.get("scan-engine", "auto") == "auto":
            self.workers.resize(scan_worker_count(SCAN_WORKERS or self.options.get("scan-workers", "auto")))

    def done(self) -> None:
        self.learned.save(force=True)
        self.workers.stop()
        if self._rust_pool is not None:
            self._rust_pool.shutdown(wait=False)

    def _waiters(self):
        """The threads that make every call into the engine (and the module's import)."""
        if self._rust_pool is None:
            import concurrent.futures as cf
            self._rust_pool = cf.ThreadPoolExecutor(RUST_WAITERS, thread_name_prefix="ai-dlp-rust")
        return self._rust_pool

    def _rust_engine(self, module, limits: tuple[int, int]) -> RustEngine:
        """The Rust engine with these limits: made on first use, configured after (on a waiter
        thread). An engine that could not be made is tried again only after RUST_RETRY."""
        with self._rust_lock:
            if self._rust is None:
                if self._rust_failed is not None and time.monotonic() - self._rust_failed[0] < RUST_RETRY:
                    raise RustEngineDown(self._rust_failed[1])
                try:
                    self._rust = RustEngine(module, *limits, pool=self._waiters())
                except Exception as e:
                    self._rust_failed = (time.monotonic(), type(e).__name__)
                    raise
                self._rust_failed = None
            else:
                self._rust.configure(*limits)
            return self._rust

    async def _rust_scan(self, content, content_type, known, learned, allow, pii, notes, found, loose, mark=None,
                         setting="rust"):
        """The request scanned by the Rust engine, or None when the module is not available
        (the Python engine scans, as configured)."""
        loop = asyncio.get_running_loop()
        module = await loop.run_in_executor(self._waiters(), scan_module)
        if scan_engine_choice(setting, module) != "rust":
            return None
        limits = rust_scan_limits(self.options, os.cpu_count() or 2, total_ram())
        rust = await loop.run_in_executor(self._waiters(), self._rust_engine, module, limits)
        result = await rust.redact(content, content_type, known, learned, allow, pii, self.ocr, self.scanner,
                                   self.gitleaks, notes, found, loose, mark)
        self._stop_idle_workers()   # the engine scans: worker processes are not needed
        return result

    def _stop_idle_workers(self) -> None:
        """Stop the worker processes once the engine scans again: at once when they were
        started while it could not (another engine setting, an engine that could not be
        made), after FALLBACK_WORKER_IDLE when one was started for a request it declined
        or failed (more such requests may follow), and never while one is scanning."""
        if (self.workers.workers and not any(self.workers.busy)
                and time.monotonic() - self._fallback_at >= FALLBACK_WORKER_IDLE):
            self.workers.resize(0)

    def _python_workers(self, one_off: bool) -> None:
        """The worker processes the Python engine scans in when the Rust engine does not.
        While it cannot (hung, or it could not be made: it stays so for a while), as many as
        scan-workers asks for, as the Python engine has. For one request it declined or
        failed (or did not answer in time while busy), at least one, started on demand and
        stopped again later (_stop_idle_workers): the scanner thread is the proxy's one
        Python thread for scans, and a long scan there holds up the next ones.
        AI_DLP_SCAN_WORKERS=0 (tests) means no worker processes at all."""
        if not one_off:
            self.workers.resize(scan_worker_count(SCAN_WORKERS or self.options.get("scan-workers", "auto")))
            return
        self._fallback_at = time.monotonic()
        if SCAN_WORKERS and scan_worker_count(SCAN_WORKERS) == 0:
            self.workers.resize(0)
        else:
            self.workers.resize(max(len(self.workers.workers), 1))

    async def _scan(self, host: str, content: bytes, content_type: str, notes: list, found: list,
                    loose: list | None, uid) -> tuple[bytes, Counter]:
        """redact() by the Rust engine (scan-engine = rust, or auto with the module installed),
        else in a worker process when there are workers, else on the scanner thread.

        A request the Rust engine does not scan goes to the Python engine's worker processes
        (see _python_workers); a worker that fails is replaced, and the request is scanned
        on the scanner thread instead (and if that fails too, request() redacts it with the
        built-in rules)."""
        known, learned, allow = self.secrets.current(), self.learned.current(uid), self.allow.current()
        pii = pii_settings(self.options)
        setting = self.options.get("scan-engine", "auto")
        if setting in ("rust", "auto"):
            if self._rust_hung:
                notes.append(RUST_HUNG_NOTE)    # (the engine is not asked again)
                self._python_workers(one_off=False)
                return await self._python_scan(host, content, content_type, notes, found, loose, known, learned,
                                               allow, pii)
            deadline = asyncio.timeout(WORKER_TIMEOUT)
            # Engine calls ended before this request's, and this request's own that ended.
            mark = {"start": self._rust.calls_done if self._rust is not None else 0, "own": 0}
            try:
                # The same deadline as a worker's. The request is then scanned by Python.
                async with deadline:
                    result = await self._rust_scan(content, content_type, known, learned, allow, pii, notes, found,
                                                   loose, mark, setting)
            except Exception as e:
                rust = self._rust
                others = rust.others_done(mark) if rust is not None else 0
                one_off = True
                if deadline.expired() and others > 0:
                    # Other requests' engine calls ended while this request waited: the engine
                    # is busy (this request queued behind others), not hung. It stays on.
                    log.info("ai-dlp: the Rust scan engine did not answer in %s s while busy; this request is "
                             "scanned with the Python engine", WORKER_TIMEOUT)
                    notes.append(RUST_BUSY_NOTE)
                elif deadline.expired():
                    # No other engine call ended while this request waited: a hung engine. A call that hangs
                    # keeps its waiter thread, so asking again would use them all up. Not
                    # transient: the engine stays off until the proxy restarts.
                    if not self._rust_hung:
                        self._rust_hung = True
                        log.warning("ai-dlp: the Rust scan engine did not answer in %s s: turned off until the "
                                    "proxy restarts; scanning with the Python engine", WORKER_TIMEOUT)
                    notes.append(RUST_HUNG_NOTE)
                    one_off = False
                elif rust is not None and rust.refused is not None and isinstance(e, rust.refused):
                    # By design: a body the engine cannot scan exactly as Python would.
                    reason = " ".join(str(e).split())[:80] or "no reason given"
                    log.info("ai-dlp: the Rust scan engine declined a request (%s); scanning with the Python engine",
                             reason)
                    notes.append(f"Rust scan engine declined ({reason}); scanned by the Python engine")
                else:
                    kind = e.kind if isinstance(e, RustEngineDown) else type(e).__name__
                    if not isinstance(e, RustEngineDown):   # (logged when it happened)
                        log.warning("ai-dlp: Rust scan engine failed (%s: %s); scanning with the Python engine",
                                    kind, str(e)[:200])
                    notes.append(f"Rust scan engine failed ({kind}); scanned by the Python engine")
                    # An engine that could not be made stays so for RUST_RETRY at least.
                    one_off = not (isinstance(e, RustEngineDown) or (self._rust is None and self._rust_failed))
                self._python_workers(one_off)
                return await self._python_scan(host, content, content_type, notes, found, loose, known, learned,
                                               allow, pii)
            if result is not None:
                return result
        self.workers.resize(scan_worker_count(SCAN_WORKERS or self.options.get("scan-workers", "auto")))
        return await self._python_scan(host, content, content_type, notes, found, loose, known, learned, allow, pii)

    async def _python_scan(self, host, content, content_type, notes, found, loose, known, learned, allow,
                           pii) -> tuple[bytes, Counter]:
        """redact() in a worker process when there are workers, else (or when the worker
        fails) on the scanner thread."""
        if self.workers.workers:
            job = {"body": content, "known": known, "content_type": content_type, "learned": learned,
                   "allow": allow, "pii": pii, "labels": sorted(MARKER_LABELS)}
            try:
                reply = await self.workers.scan(affinity(host, content), job)
            except Exception as e:
                log.warning("ai-dlp: scan worker failed (%s); scanning in the proxy itself", e)
                notes.append(f"scan worker failed ({type(e).__name__}); scanned in the proxy itself")
            else:
                MARKER_LABELS.update(reply["labels"])
                notes.extend(n for n in reply["notes"] if n not in notes)
                found.extend(reply["found"])
                if loose is not None:
                    loose.extend(reply["loose"])
                return reply["cleaned"], reply["counts"]
        return await self.scanner.run(redact(content, known, self.gitleaks, content_type, self.ocr, notes,
                                             learned=learned, allow=allow, found=found, loose=loose, pii=pii))

    def tls_clienthello(self, data) -> None:
        """Decide per connection, from the TLS ClientHello.

        - A listed name (SNI): intercept, decrypt and inspect.
        - A relay name (SNI): intercept with a certificate for that exact name, then pass the
          traffic on without inspecting or logging it. The browser then cannot send an
          inspected site's requests over this connection (as it could over one carrying the
          site's real, many-name certificate); those requests are inspected by Host.
        - No name, or Encrypted Client Hello (which hides the real name), to an address
          known to serve a listed domain: intercept too. The request is then inspected,
          or the client refuses the proxy's certificate; it never passes unscanned.
        - Anything else: passed through untouched, never decrypted.
        """
        hello = data.client_hello
        ip = _address_ip(getattr(getattr(data, "context", None), "server", None))
        if self.domains.matches(hello.sni):
            self._learn(ip)
            return
        if self.domains.relayed(hello.sni):
            return
        ech = any(ext[0] == ECH_EXTENSION for ext in (getattr(hello, "extensions", None) or []))
        if ip and ip in self.ai_addresses and (not hello.sni or ech):
            why = "Encrypted Client Hello" if ech else "no server name"
            # Journal only: its requests are inspected and logged like any other.
            log.warning("ai-dlp: forcing inspection of a connection to AI address %s (%s)", ip, why)
            return
        data.ignore_connection = True

    def tls_established_client(self, data) -> None:
        """A handshake for this host worked: earlier hang-ups were not a refused certificate."""
        client = getattr(getattr(data, "context", None), "client", None)
        host = (getattr(client, "sni", None) or "").lower().rstrip(".")
        self._hangups.pop(host, None)

    def tls_failed_client(self, data) -> None:
        """An app refused the proxy's certificate for a listed domain: it pins certificates,
        or does not trust ai-dlp's CA. Its requests did not leave (nothing was sent
        unscanned), but the app is broken until it trusts the CA or the domain is unlisted:
        recorded so `ai-dlp doctor`, `ai-dlp stats` and the widget can name it.

        Only real refusals are recorded. An app that gives up before the handshake (it
        timed out, or no longer needed the connection: "connection closed early") never saw
        the certificate. An app that hangs up during the handshake might have refused it,
        or just gone away: only when it keeps doing so for a host, with no handshake for
        that host working in between, is it recorded."""
        client = getattr(getattr(data, "context", None), "client", None)
        host = (getattr(client, "sni", None) or "").lower().rstrip(".")
        if not host or not self.domains.matches(host):
            return
        error = str(getattr(getattr(data, "conn", None), "error", "") or "")
        kind = refusal_kind(error)
        now = time.monotonic()
        if kind is None:
            return
        if kind == "hangup":
            recent = [t for t in self._hangups.get(host, []) if now - t < HANGUP_WINDOW] + [now]
            self._hangups[host] = recent
            while len(self._hangups) > 1_000:
                self._hangups.pop(next(iter(self._hangups)))
            if len(recent) < HANGUPS_TO_REPORT:
                return
            self._hangups.pop(host, None)
            error = f"the app hung up during the handshake {len(recent)} times in a row"
        if now - self._rejected.get(host, -REJECTED_EVERY) < REJECTED_EVERY:
            return  # apps retry in a loop: one event per host per REJECTED_EVERY
        self._rejected[host] = now
        while len(self._rejected) > 1_000:
            self._rejected.pop(next(iter(self._rejected)))
        error = error[:160]
        log.warning("ai-dlp: an app refused the certificate for %s (%s): it pins certificates or does "
                    "not trust the ai-dlp CA", host, error or "no reason given")
        peer = getattr(client, "peername", None)
        port = peer[1] if isinstance(peer, tuple) and len(peer) >= 2 else None
        # The port lets the widget name the app, for the installer's own account only.
        conn = types.SimpleNamespace(client_conn=client, server_conn=getattr(data.context, "server", None))
        own = port is not None and REQUESTS_UID >= 0 and client_uid(conn) == REQUESTS_UID
        record_event("rejected", host, "", "TLS", reason=error,
                     notes=["the app refused ai-dlp's certificate (it pins certificates or does not trust the "
                            "CA); nothing was sent"],
                     client_port=port if own else None)

    def _may_store(self, flow, uid: int | None = None) -> bool:
        """Keep a copy only of requests from the account the installer gave access to."""
        if uid is None:
            uid = client_uid(flow)
        return KEEP_REQUESTS > 0 and REQUESTS_UID >= 0 and uid == REQUESTS_UID

    def _remember(self, uid: int | None, found: list[tuple[str, str]]) -> None:
        """Learn the rule findings (redacted wherever they appear from now on) and keep
        marker -> value for reveal. Listed values (known-secret) are already known."""
        rules = [(r, v) for r, v in found if r != "known-secret" and learnable(v)]
        if rules:
            self.learned.add(uid, rules)
        vault = self.vault.setdefault(-1 if uid is None else uid, OrderedDict())
        for r, v in found:
            vault[placeholder(r, v).decode()] = v
            vault.move_to_end(placeholder(r, v).decode())
        while len(vault) > VAULT_MAX:
            vault.popitem(last=False)

    def _inspected(self, flow) -> bool:
        """Scan when the connection was opened to a listed name (TLS SNI) OR the request
        names a listed host, so a mismatched Host header cannot skip the scan."""
        sni = getattr(getattr(flow, "client_conn", None), "sni", None)
        if self.domains.matches(sni) or self.domains.matches(flow.request.pretty_host):
            return True
        ip = _address_ip(getattr(flow, "server_conn", None))
        return not sni and ip is not None and ip in self.ai_addresses

    async def request(self, flow) -> None:
        req = flow.request
        if not self._inspected(flow):
            return
        where = f"{req.pretty_host} {req.path.split('?')[0]}"
        notes: list[str] = []
        try:
            content = req.get_content(strict=True) or b""
        except ValueError:
            # Unknown compression: check whatever is readable in the raw bytes; if anything is
            # found, replace the body (it cannot be rewritten while compressed).
            raw = req.raw_content or b""
            found = fallback_scan([_readable_runs(raw)]) + [
                ("known-secret", k) for k in self.secrets.current() if contains_secret(_readable_runs(raw), k)]
            if found:
                req.raw_content = b"[REDACTED: request content removed by ai-dlp, it contained a secret]"
                req.headers.pop("content-encoding", None)
            log.warning("ai-dlp: %s: undecodable content-encoding; %s", where,
                        "content removed" if found else "sent after a raw scan")
            record_event("redacted" if found else "allowed", req.pretty_host, req.path, req.method,
                         counts=Counter(r for r, _ in found) or None,
                         notes=[UNDECODABLE_NOTE + ("content removed" if found else "only readable bytes scanned")])
            return
        uid = client_uid(flow)
        found: list[tuple[str, str]] = []
        loose: list[tuple[str, str, str]] = []
        try:
            cleaned, counts = await self._scan(req.pretty_host, content, req.headers.get("content-type", ""),
                                               notes, found, loose, uid)
        except Exception as e:
            # Never refuse a request: on an unexpected error, redact with the built-in rules.
            log.exception("ai-dlp: %s: scanner error (%s); redacted with the built-in rules", where, type(e).__name__)
            notes.append(f"scanner error ({type(e).__name__}): redacted with ai-dlp's built-in rules only")
            cleaned, counts = await self.scanner.call(_fallback_redact, content, self.secrets.current())
        if cleaned != content:
            req.set_content(cleaned)
        self._remember(uid, found)
        if counts:
            log.warning("ai-dlp: redacted %s in %s", _summary(counts), where)
        for n in notes:
            log.warning("ai-dlp: %s: %s", where, n)
        echo = req.headers.get(ECHO_HEADER) == "1"
        may_store = self._may_store(flow, uid)
        ctype, method, host, path = req.headers.get("content-type", ""), req.method, req.pretty_host, req.path
        fields = list(req.headers.fields) if may_store else []

        def after_scan() -> tuple[list, str | None]:
            # Whole-body work after the scan (attachment check, the stored copy for the
            # widget, the loose-pattern log): on the scanner thread too, so the relay
            # loop never parses or re-encodes a big body itself.
            try:
                attachments = self.attachments.find(content, ctype)
            except Exception as e:  # flagging is best effort; never break the request over it
                log.warning("ai-dlp: attachment check failed for %s: %s", where, e)
                attachments = []
            if attachments:
                kinds = Counter(a["kind"] for a in attachments)
                log.warning("ai-dlp: flagged %s sent to %s", _summary(kinds), where)
            rid = None
            if may_store:
                try:  # what actually left the machine: the redacted body
                    text, truncated = displayable_body(cleaned, ctype)
                    redactions = [{"rule": r, "marker": placeholder(r, v).decode(), "fp": fingerprint(v)}
                                  for r, v in found if r != "known-secret"][:200]
                    rid = store_request(method, host, path, safe_headers(fields, self.secrets.current()),
                                        text, truncated, redactions)
                except Exception as e:
                    log.warning("ai-dlp: could not store request details: %s", e)
                try:
                    write_loose_log(loose_log_lines(loose, cleaned, ctype, host, path, rid))
                except Exception as e:  # a log only; never break the request over it
                    log.warning("ai-dlp: loose-pattern log failed: %s", e)
            return attachments, rid
        attachments, rid = await self.scanner.call(after_scan)
        peer = getattr(getattr(flow, "client_conn", None), "peername", None)
        record_event("redacted" if counts else "allowed", req.pretty_host, req.path, req.method,
                     len(content), counts, test=echo, attachments=attachments, request_id=rid,
                     notes=notes, client_port=peer[1] if may_store and isinstance(peer, tuple) else None)
        if echo:
            flow.response = http.Response.make(200, cleaned, {"content-type": "application/octet-stream"})

    def _reveal_vault(self, flow) -> dict | None:
        """The vault for this response's account, if reveal is on and the response is the
        model's answer to an inspected request from the account the installer set up."""
        if not self.options.on("reveal") or not self._inspected(flow):
            return None
        uid = client_uid(flow)
        if uid is None or uid != REQUESTS_UID:
            return None
        vault = self.vault.get(uid)
        return dict(vault) if vault else None

    def _revealed(self, flow, n: int) -> None:
        if n:
            log.warning("ai-dlp: revealed %d value(s) in tool calls from %s", n, flow.request.pretty_host)
            record_event("allowed", flow.request.pretty_host, flow.request.path, "REVEAL",
                         notes=[f"reveal: filled {n} redacted value(s) into tool calls the model wrote"])

    def requestheaders(self, flow) -> None:
        # Relayed (not inspected) uploads stream straight through instead of being buffered.
        if not self._inspected(flow):
            flow.request.stream = True

    def responseheaders(self, flow) -> None:
        # Responses are never inspected: stream them all (SSE output, video, downloads).
        # With reveal on, a streamed model answer is rewritten on the fly (tool calls only);
        # a JSON one is buffered and rewritten in response().
        ctype = flow.response.headers.get("content-type", "")
        vault = self._reveal_vault(flow) if ctype.startswith(("text/event-stream", "application/json")) else None
        if vault and ctype.startswith("text/event-stream"):
            flow.response.stream = RevealStream(vault, lambda n: self._revealed(flow, n))
            return
        flow.response.stream = not vault

    def response(self, flow) -> None:
        if flow.response.stream:
            return
        vault = self._reveal_vault(flow)
        if not vault:
            return
        try:
            doc = json.loads(flow.response.get_content() or b"")
        except ValueError:
            return
        filled = [0]

        def fill(obj):
            if isinstance(obj, str):
                def sub(m):
                    value = vault.get(m.group(0))
                    if value is None:
                        return m.group(0)
                    filled[0] += 1
                    return value
                return MARKER_RX.sub(sub, obj)
            if isinstance(obj, dict):
                return {k: fill(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [fill(v) for v in obj]
            return obj
        content = doc.get("content") if isinstance(doc, dict) else None
        if not isinstance(content, list):
            return
        for block in content:
            if isinstance(block, dict) and block.get("type") in ("tool_use", "server_tool_use") and "input" in block:
                block["input"] = fill(block["input"])
        if filled[0]:
            flow.response.set_content(_json_text(doc).encode())
            self._revealed(flow, filled[0])

    async def websocket_message(self, flow) -> None:
        if not self._inspected(flow):
            return
        msg = flow.websocket.messages[-1]
        if not msg.from_client:
            return
        notes: list[str] = []
        try:
            # Binary frames (e.g. voice audio) are treated like audio: flagged, not blocked.
            kind = "text/plain" if getattr(msg, "is_text", True) else "audio/x-websocket-binary"
            uid = client_uid(flow)
            found: list[tuple[str, str]] = []
            cleaned, counts = await self._scan(flow.request.pretty_host, msg.content, kind, notes, found, None, uid)
            self._remember(uid, found)
        except Exception:
            # Never drop a message: on an unexpected error, redact with the built-in rules.
            log.exception("ai-dlp: websocket scanner error; redacted with the built-in rules")
            cleaned, counts = await self.scanner.call(_fallback_redact, msg.content, self.secrets.current())
        if counts:
            msg.content = cleaned
            log.warning("ai-dlp: redacted %s in websocket %s", _summary(counts), flow.request.pretty_host)
            # (With the scan's notes: the doctor reads the Rust engine's state from them.)
            record_event("redacted", flow.request.pretty_host, flow.request.path, "WS", len(msg.content), counts,
                         notes=notes)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    sys.exit(_worker_main())
addons = [AiDLP()]
