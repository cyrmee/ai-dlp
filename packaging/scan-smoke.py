"""Smoke test of an installed Rust scan engine (aidlp_scan), run with the packaged Python:
    python -I - CORE_DIR LIB_DIR [GITLEAKS [GITLEAKS_CONFIG]] < scan-smoke.py
(packaging/linux/test-package.sh, in its container), or with the script's path in place of
`-` (the macOS and Windows package tests in .github/workflows/packages.yml).

CORE_DIR holds ai_dlp.py; LIB_DIR holds the module (aidlp_scan.abi3.so, or aidlp_scan.pyd on
Windows); GITLEAKS is the gitleaks the proxy runs (default: the one on the PATH), and
GITLEAKS_CONFIG its rules (default: CORE_DIR/gitleaks.toml). Installed, these are
  Linux    /etc/ai-dlp                          /usr/lib/ai-dlp
  macOS    /Library/Application Support/ai-dlp  /Library/ai-dlp/lib
  Windows  C:\\Program Files\\ai-dlp\\core         C:\\Program Files\\ai-dlp\\lib
           (and the rules in C:\\ProgramData\\ai-dlp\\gitleaks.toml)
Checks that the module imports from LIB_DIR and passes ai_dlp's version, Python version, Unicode and
source-digest gates
(scan_module()), that an Engine redacts a small body exactly as Python's redact() does, and
that a matcher of 5,000 listed values compiles (it needs PCRE2 built with LINK_SIZE=4,
scan/.cargo/config.toml). Every state, config and log path points into a temporary folder:
nothing installed is changed. The values are made here at run time; no secret-shaped text is
written in this file."""
import asyncio
import atexit
import logging
import os
import random
import shutil
import string
import sys
import tempfile
from pathlib import Path

core, lib = Path(sys.argv[1]), Path(sys.argv[2])
tmp = Path(tempfile.mkdtemp(prefix="ai-dlp-smoke-"))
atexit.register(shutil.rmtree, tmp, True)
for name in ("STATE_DIR", "CONFIG_DIR", "LOG_DIR", "POLICY_DIR", "REQUESTS_DIR"):
    (tmp / name.lower()).mkdir()
    os.environ["AI_DLP_" + name] = str(tmp / name.lower())
for name, file in (("SECRETS", "secrets.txt"), ("HARVESTED", "harvested.txt"), ("ALLOW", "allow.txt"),
                   ("OPTIONS", "options.conf"), ("EVENTS", "events.jsonl"), ("DOMAINS", "domains.txt"),
                   ("CA", "no-ca.pem")):
    os.environ["AI_DLP_" + name] = str(tmp / file)
os.environ["AI_DLP_GITLEAKS_CONFIG"] = sys.argv[4] if len(sys.argv) > 4 else str(core / "gitleaks.toml")
os.environ["AI_DLP_LIB_DIR"] = str(lib)
if len(sys.argv) > 3:
    os.environ["AI_DLP_GITLEAKS"] = sys.argv[3]
logging.basicConfig(level=logging.INFO, format="%(message)s")   # scan_module() says why it refuses
sys.path.insert(0, str(core))
import ai_dlp as dlp  # noqa: E402

mod = dlp.scan_module()
assert mod is not None, f"aidlp_scan did not load from {lib} (the line above says why)"
module_file = "aidlp_scan.pyd" if os.name == "nt" else "aidlp_scan.abi3.so"
assert Path(mod.__file__).resolve() == (lib / module_file).resolve(), mod.__file__
assert not hasattr(mod, "_parity"), "a test build (--features parity) was packaged"
assert mod.VERSION == dlp.VERSION and mod.PY_VERSION == "%d.%d" % sys.version_info[:2], (mod.VERSION, mod.PY_VERSION)
assert issubclass(mod.Refused, RuntimeError), mod.Refused
print(f"aidlp_scan {mod.VERSION} (Python {mod.PY_VERSION}, Unicode {mod.UNIDATA_VERSION}) from {mod.__file__}")


def wtf8(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def from_wtf8(data: bytes) -> str:
    return data.decode("utf-8", "surrogatepass")


gitleaks = dlp.Gitleaks(list(dlp.GITLEAKS_CMD))
engine = mod.Engine(dlp.marker_key(), dlp.MARKER_IDS, dlp.GITLEAKS_CMD, 2, 256 << 20,
                    gitleaks_timeout=float(dlp.GITLEAKS_TIMEOUT), int_max_str_digits=sys.get_int_max_str_digits())


def both(what: str, body: bytes, known: list[str], ctype: str = "application/json") -> bytes:
    """The body redacted by the engine and by Python's redact(); fails unless they agree."""
    assert not engine.media_of(body, wtf8(ctype)), "no image or PDF in this body"
    config, stamp = gitleaks.current_config()
    reply = engine.redact(body, wtf8(ctype), [wtf8(k) for k in known], [], set(), sorted(dlp.PII_DEFAULT), [], {},
                          config, stamp, sorted(dlp.MARKER_LABELS), ocr_notes=[])
    rust = (reply["cleaned"], dict(reply["counts"]), list(reply["notes"]),
            sorted((r, from_wtf8(v)) for r, v in reply["found"]),
            sorted((r, from_wtf8(v), from_wtf8(h)) for r, v, h in reply["loose"]), sorted(reply["labels"]))
    notes, found, loose = [], [], []
    cleaned, counts = asyncio.run(dlp.redact(body, known, gitleaks, ctype, None, notes, found=found, loose=loose))
    python = (cleaned, dict(counts), notes, sorted(found), sorted(loose), sorted(dlp.MARKER_LABELS))
    for field, r, p in zip(("cleaned", "counts", "notes", "found", "loose", "labels"), rust, python):
        assert r == p, f"{what}: the engine's {field} differs from Python's:\n  rust:   {r!r}\n  python: {p!r}"
    print(f"{what}: the engine and Python agree ({dict(counts)})")
    return cleaned


rng = random.Random(15)
listed = "Zq" + "".join(rng.choices(string.ascii_letters + string.digits, k=14))
key_id = "AKIA" + "".join(rng.choices(string.ascii_uppercase + "234567", k=16))
text = f"deploy with {listed} and the key {key_id}; mail ops@example.org"
body = ('{"messages": [{"role": "user", "content": "%s"}]}' % text).encode()
cleaned = both("small body", body, [listed])
assert listed.encode() not in cleaned and key_id.encode() not in cleaned, cleaned

words = ["".join(rng.choices(string.ascii_lowercase, k=20)) for _ in range(5000)]
body = ('{"messages": [{"role": "user", "content": "look at %s and %s"}]}' % (words[4321], words[17])).encode()
cleaned = both("5,000 listed values", body, words)
assert words[4321].encode() not in cleaned and words[17].encode() not in cleaned, cleaned
print("OK: the Rust scan engine works")
