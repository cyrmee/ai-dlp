"""What 0.6.0's Python engine redacts in the bodies the Rust engine declines.

Recorded once, before Python is removed (phase 9 removes this file too): the Rust proxy's
test `declined_redacts_at_least_what_python_did` (proxy/tests/never_unscanned/declined.rs)
then checks that the proxy redacts every value recorded here.

    /opt/py/bin/python -I scan/tests/declined_cases.py INPUTS OUT.json

Run by scan/tests/declined_cases.sh, in scan/container/parity.sh's image (Python 3.12, the
Python 0.6.0 ships), with the checkout at /src. INPUTS is the folder the Rust test
`declined::write_inputs` writes: per case `<name>.body`, `<name>.ctype` (its Content-Type)
and `<name>.known` (secrets.txt), and `marker.key`. Each case goes through 0.6.0's request
path for a body the Rust engine declines: `redact()` (the Python engine, with gitleaks and
0.6.0's default settings), and `_fallback_redact` when that raises (`request()`'s except).

OUT.json never holds a value or an input. Per case: its name, a keyed digest of its input
(HMAC-SHA256 under the marker key of the Content-Type, "\\n", secrets.txt, "\\n", the body),
0.6.0's notes and counts, and for each value Python found and redacted (no longer readable
in its output): the rule, the value's fingerprint under the marker key (0.6.0's
`fingerprint()`), and where its UTF-8 bytes are in the body (`at`, `len`), or `at` -1 when
the body does not hold them as they are (inside base64, say).
"""

import asyncio
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    inputs, out = Path(sys.argv[1]), Path(sys.argv[2])
    state = Path(tempfile.mkdtemp(prefix="declined-"))
    shutil.copy(inputs / "marker.key", state / "marker.key")
    # 0.6.0's settings all come from this empty folder: no gitleaks rules file (gitleaks's
    # own rules), no options (the default personal-data rules), no policy.
    for name in ("AI_DLP_STATE_DIR", "AI_DLP_CONFIG_DIR", "AI_DLP_LOG_DIR"):
        os.environ[name] = str(state)
    sys.path.insert(0, "/src/core")
    import ai_dlp

    key = ai_dlp.marker_key()
    assert key == (inputs / "marker.key").read_bytes()
    gitleaks_cmd = shutil.which("gitleaks")
    assert gitleaks_cmd, "gitleaks is mounted into the image"
    gitleaks = ai_dlp.Gitleaks(cmd=[gitleaks_cmd], config=state / "gitleaks.toml")
    version = subprocess.run([gitleaks_cmd, "version"], capture_output=True, text=True).stdout.strip()

    cases = []
    for body_file in sorted(inputs.glob("*.body"), key=lambda p: order(p.stem)):
        name = body_file.stem
        body = body_file.read_bytes()
        ctype_raw = (inputs / f"{name}.ctype").read_bytes()
        known_raw = (inputs / f"{name}.known").read_bytes()
        ctype = ctype_raw.decode("utf-8", "surrogateescape")
        known = [v for v in known_raw.decode("utf-8", "surrogateescape").splitlines()
                 if len(v) >= ai_dlp.MIN_LEN]
        digest = hmac.new(key, ctype_raw + b"\n" + known_raw + b"\n" + body, hashlib.sha256).hexdigest()
        notes: list[str] = []
        found: list[tuple[str, str]] = []
        try:
            cleaned, counts = asyncio.run(ai_dlp.redact(body, known, gitleaks, ctype, notes=notes,
                                                        found=found))
            path = "redact"
        except Exception as e:
            # request(): a scanner error is redacted with the built-in rules.
            notes.append(f"scanner error ({type(e).__name__}): redacted with ai-dlp's built-in rules only")
            cleaned, counts = ai_dlp._fallback_redact(body, known)
            text = body.decode("utf-8", errors="surrogateescape")
            found = ([("known-secret", s) for s in known] + ai_dlp.fallback_scan([text])
                     + ai_dlp.pii_scan([text]))
            path = f"fallback ({type(e).__name__})"
        views = [cleaned.decode("utf-8", errors="surrogateescape")]
        try:
            views += ai_dlp.texts_of(cleaned, ctype)
        except Exception:
            pass
        redacted, seen = [], set()
        for rule, value in found:
            if value in seen or not ai_dlp.contains_secret(body.decode("utf-8", "surrogateescape"), value) \
                    and not found_in_views(ai_dlp, body, ctype, value):
                continue
            if any(ai_dlp.contains_secret(v, value) for v in views):
                continue  # still readable in Python's output: not redacted
            seen.add(value)
            raw = ai_dlp._utf8(value)
            redacted.append({"rule": rule, "fp": ai_dlp.fingerprint(value), "at": body.find(raw),
                             "len": len(raw)})
        print(f"{name}: {path}, {len(redacted)} value(s) redacted, counts {dict(counts)}", file=sys.stderr)
        cases.append({"name": name, "input_digest": digest, "path": path, "notes": notes,
                      "counts": dict(sorted(counts.items())), "redacted": redacted})
    out.write_text(json.dumps({
        "about": "0.6.0's Python engine on the declined cases of proxy/tests/never_unscanned/declined.rs "
                 "(CASES there: class, seed, parameter); written by scan/tests/declined_cases.py",
        "python": sys.version.split()[0],
        "gitleaks": version,
        "cases": cases,
    }, indent=1) + "\n")
    return 0


def found_in_views(ai_dlp, body: bytes, ctype: str, value: str) -> bool:
    """Whether a found value is readable in the input at all (a guard: `found` lists values
    checked for, which are not always in the body)."""
    try:
        views = ai_dlp.texts_of(body, ctype)
    except Exception:
        return False
    return any(ai_dlp.contains_secret(v, value) for v in views)


def order(stem: str):
    """The order of CASES in the Rust test: by class as listed there, then by seed."""
    classes = ["deep-json", "deep-multipart", "content-type", "surrogate", "matcher-cap"]
    cls, _, seed = stem.rpartition("-")
    return classes.index(cls), int(seed)


if __name__ == "__main__":
    sys.exit(main())
