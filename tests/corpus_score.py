#!/usr/bin/env python3
"""Score ai-dlp's detection on the labelled corpus in tests/corpus/cases.toml.

Run:  python3 -I tests/corpus_score.py [--gitleaks PATH] [--baseline tests/corpus/baseline.json]
                                       [--engine python|rust] [--write-baseline] [--json OUT] [--verbose]

Each case is sent through ai-dlp's redact() as a chat message (the way agents send text), or
with --engine rust through the Rust scan engine the proxy uses with scan-engine = rust (the
aidlp_scan module, from AI_DLP_LIB_DIR; exit code 2 when it is not available):
  secret cases: recall, every placeholder value listed in `expect` must be gone;
  clean cases:  precision, the text must come back unchanged.

The fake values are generated with a fixed seed per case, so a run is repeatable. With
--baseline, the run fails (exit 1) when recall or the clean pass rate falls below the
baseline, or when a case that passed there fails now; --write-baseline records the
current results. Without gitleaks (no --gitleaks, none on PATH) the stand-in from
tests/fake_gitleaks.py is used and only ai-dlp's own rules are scored meaningfully.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import random
import shutil
import string
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "core"
TMP = Path(tempfile.mkdtemp(prefix="ai-dlp-corpus-"))
for name, value in {"AI_DLP_STATE_DIR": TMP, "AI_DLP_SECRETS": TMP / "secrets.txt",
                    "AI_DLP_HARVESTED": TMP / "harvested.txt", "AI_DLP_ALLOW": TMP / "allow.txt",
                    "AI_DLP_OPTIONS": TMP / "options.conf", "AI_DLP_EVENTS": TMP / "events.jsonl",
                    "AI_DLP_DOMAINS": TMP / "domains.txt", "AI_DLP_CA": TMP / "no-ca.pem",
                    "AI_DLP_POLICY_DIR": TMP / "policy",
                    "AI_DLP_GITLEAKS_CONFIG": CORE / "gitleaks.toml", "AI_DLP_MARKER_IDS": "0"}.items():
    os.environ[name] = str(value)
sys.path.insert(0, str(CORE))
import ai_dlp as dlp  # noqa: E402

UPPER, LOWER, DIGITS = string.ascii_uppercase, string.ascii_lowercase, string.digits
ALNUM = string.ascii_letters + string.digits


class Fakes:
    """Fake values in real formats, generated per case from a fixed seed. Never real."""

    def __init__(self, seed: str):
        self.r = random.Random(seed)
        self.cache: dict[str, str] = {}

    def s(self, n, abc=ALNUM):
        return "".join(self.r.choice(abc) for _ in range(n))

    def verhoeff(self, n):
        while True:
            body = str(self.r.randint(1, 9)) + self.s(n - 2, DIGITS)
            for c in DIGITS:
                if dlp.verhoeff_ok(body + c):
                    return body + c

    def luhn(self, prefix, n):
        body = prefix + self.s(n - len(prefix) - 1, DIGITS)
        return next(body + c for c in DIGITS if dlp.luhn_ok(body + c))

    def failing(self, make, check):
        """A value from make() for which check() is false."""
        while True:
            v = make()
            if not check(v):
                return v

    def aws_key(self):
        while True:   # gitleaks drops keys with an entropy under 3.0 (rare among random ones)
            key = "AK" + "IA" + self.s(16, UPPER + "234567")
            if dlp._entropy(key) >= 3.3:
                return key

    def iban(self):
        bban = "37040044" + self.s(10, DIGITS)
        n = int("".join(str(int(c, 36)) for c in bban + "DE00"))
        return f"DE{98 - n % 97:02d}{bban}"

    def value(self, name):
        if name in self.cache:
            return self.cache[name]
        kind = name.rstrip(DIGITS)
        gen = {
            "aws_key": self.aws_key,
            "github_pat": lambda: "gh" + "p_" + self.s(36),
            "gitlab_pat": lambda: "gl" + "pat-" + self.s(20),
            "slack_token": lambda: "xo" + "xb-" + self.s(11, DIGITS) + "-" + self.s(12, DIGITS) + "-" + self.s(24),
            "anthropic_key": lambda: "sk-" + "ant-api03-" + self.s(93, ALNUM + "_-") + "AA",
            "openai_key": lambda: "sk-" + "proj-" + self.s(48, ALNUM + "_-"),
            "stripe_key": lambda: "sk" + "_live_" + self.s(24),
            "jwt": lambda: ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJ"
                            + base64.urlsafe_b64encode(json.dumps({"sub": self.s(8), "n": self.s(6)}).encode())
                            .decode().rstrip("=")[3:] + "." + self.s(43, ALNUM + "_-")),
            "private_key": lambda: ("-----BEGIN " + "RSA PRIVATE KEY-----\n"
                                    + "\n".join(self.s(64, ALNUM + "+/") for _ in range(6)) + "\n-----END RSA PRIVATE KEY-----"),
            "password": lambda: self.s(6, LOWER) + self.s(4, DIGITS) + self.s(4, UPPER),
            "symbol_password": lambda: self.s(5) + "$)" + self.s(4) + ";,",
            "basic_auth": lambda: base64.b64encode(f"deploy:{self.s(18)}".encode()).decode(),
            "b64_aws_file": lambda: base64.b64encode(
                f"[default]\naws_access_key_id = {'AK' + 'IA' + self.s(16, UPPER + '234567')}\n".encode()).decode(),
            "fin": lambda: self.verhoeff(12),
            "fan_grouped": lambda: " ".join(self.verhoeff(16)[i:i + 4] for i in range(0, 16, 4)),
            "rid": lambda: self.s(29, DIGITS),
            "phone_local": lambda: "09" + self.s(8, DIGITS),
            "phone_intl": lambda: f"+251 9{self.s(2, DIGITS)} {self.s(3, DIGITS)} {self.s(3, DIGITS)}",
            "email": lambda: f"{self.s(6, LOWER)}.{self.s(5, LOWER)}@mail-{self.s(4, LOWER)}.et",
            "card_visa": lambda: (lambda c: " ".join(c[i:i + 4] for i in range(0, 16, 4)))(self.luhn("4", 16)),
            "card_amex": lambda: self.luhn("37", 15),
            "iban": self.iban,
            "tin": lambda: "0" + self.s(9, DIGITS),
            "bank_account": lambda: "1000" + self.s(9, DIGITS),
            "passport": lambda: "EP" + self.s(7, DIGITS),
            "passphrase": lambda: " ".join(self.r.sample(
                ["correct", "horse", "battery", "staple", "lantern", "orbit", "velvet", "canyon", "maple",
                 "thunder", "pebble", "quartz", "harbor", "saddle", "ember", "walnut"], 5)),
            # Named as a credential, but not random-looking: only its context gives it away.
            "weak_secret": lambda: "".join(self.r.sample("abcdefghjkmnpqrstuvwxyz", 8)) + self.s(4, DIGITS),
            # A word, a separator and a number: what people really pick (never a real one).
            "word_year": lambda: self.r.choice(["Summer", "Winter", "Welcome", "Monday", "Orange", "Falcon"]) + "-"
                                 + str(self.r.randint(2019, 2031)) + "!",
            "word_number": lambda: self.r.choice(["Welcome", "Coffee", "Dragon", "Guitar", "Planet"]) + "_" + self.s(3, DIGITS),
            "long_pin": lambda: str(self.r.randint(1, 9)) + self.s(7, DIGITS),
            "session_hex": lambda: self.s(32, "0123456789abcdef"),
            # Public, so never redacted: an SSH public key and a key fingerprint.
            "ssh_pubkey": lambda: "AAAAC3NzaC1lZDI1NTE5AAAAI" + self.s(43, ALNUM + "+/"),
            "ssh_fingerprint": lambda: self.s(43, ALNUM + "+/"),
            # Look-alikes that must NOT be redacted: a 12-digit build number with a wrong
            # Fayda check digit, and a card-shaped number failing both Luhn and Verhoeff.
            "build_number": lambda: self.failing(lambda: "2026" + self.s(8, DIGITS),
                                                 lambda d: dlp.verhoeff_ok(d)),
            "not_a_card": lambda: (lambda d: " ".join(d[i:i + 4] for i in range(0, 16, 4)))(
                self.failing(lambda: "4" + self.s(15, DIGITS), lambda d: dlp.verhoeff_ok(d) or dlp.luhn_ok(d))),
        }.get(kind)
        if gen is None:
            raise KeyError(f"unknown placeholder <fake:{name}>")
        self.cache[name] = gen()
        return self.cache[name]

    def fill(self, text):
        import re
        return re.sub(r"<fake:([a-z][a-z0-9_]*)>", lambda m: self.value(m.group(1)), text)


class RustScan:
    """Each body through the proxy's RustEngine, on an event loop of its own, with a Scanner
    thread for what the engine leaves to the proxy (the gitleaks config, OCR)."""

    def __init__(self, module, gitleaks):
        self.gitleaks = gitleaks
        self.engine = dlp.RustEngine(module, *dlp.rust_scan_limits(dlp.Options(dlp.OPTIONS_FILE), os.cpu_count() or 2,
                                                                   dlp.total_ram()))
        self.scanner = dlp.Scanner()
        self.loop = asyncio.new_event_loop()

    def __call__(self, body: bytes):
        return self.loop.run_until_complete(self.engine.redact(
            body, "", [], (), frozenset(), (dlp.PII_DEFAULT, ()), None, self.scanner, self.gitleaks, [], [], []))

    def close(self) -> None:
        self.loop.close()
        self.engine.stop()


def score(cases, gitleaks, rust: RustScan | None = None) -> dict:
    """Each case's result. rust: scan with it instead of redact(); an engine error is the
    case's result ("error"), never a scan by Python in its place."""
    results = {}
    for case in cases:
        fakes = Fakes(case["id"])
        text = fakes.fill(case["text"])
        # A case that cannot fail is a broken case: every placeholder filled, every
        # expected value really in the text.
        if "<fake:" in text or "<<" in text:
            raise ValueError(f"{case['id']}: a placeholder was not filled")
        missing = [n for n in case.get("expect", []) if fakes.value(n) not in text]
        if missing:
            raise ValueError(f"{case['id']}: expected {', '.join(missing)} but the text does not contain it")
        body = json.dumps({"model": "x", "messages": [{"role": "user", "content": text}]}).encode()
        if rust is None:
            out, counts = asyncio.run(dlp.redact(body, [], gitleaks))
        else:
            try:
                out, counts = rust(body)
            except Exception as e:
                results[case["id"]] = {"kind": case["kind"], "ok": False, "rules": [],
                                       "error": f"{type(e).__name__}: {str(e)[:200]}"}
                continue
        sent = json.loads(out)["messages"][0]["content"]
        if case["kind"] == "secret":
            leaked = [n for n in case["expect"] if fakes.value(n) in sent]
            results[case["id"]] = {"kind": "secret", "ok": not leaked, "leaked": leaked,
                                   "rules": sorted(counts)}
        else:
            results[case["id"]] = {"kind": "clean", "ok": sent == text, "rules": sorted(counts)}
    return results


def summary(results: dict) -> dict:
    secret = [r for r in results.values() if r["kind"] == "secret"]
    clean = [r for r in results.values() if r["kind"] == "clean"]
    return {"recall": round(sum(r["ok"] for r in secret) / max(1, len(secret)), 4),
            "clean_pass": round(sum(r["ok"] for r in clean) / max(1, len(clean)), 4),
            "secret_cases": len(secret), "clean_cases": len(clean)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default=str(HERE / "corpus" / "cases.toml"))
    ap.add_argument("--gitleaks", default=os.environ.get("AI_DLP_TEST_GITLEAKS") or shutil.which("gitleaks"))
    ap.add_argument("--baseline")
    ap.add_argument("--engine", choices=("python", "rust"), default="python")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)

    dlp.GITLEAKS_CMD = [args.gitleaks] if args.gitleaks else [sys.executable, str(HERE / "fake_gitleaks.py")]
    import logging
    logging.getLogger("ai-dlp").setLevel(logging.ERROR)
    cases = tomllib.loads(Path(args.cases).read_text(encoding="utf-8"))["case"]
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        print("duplicate case ids", file=sys.stderr)
        return 2
    gitleaks, rust = dlp.Gitleaks(), None
    if args.engine == "rust":
        module = dlp.scan_module()
        if module is None:
            print(f"--engine rust: the aidlp_scan module is not available (AI_DLP_LIB_DIR={dlp.SCAN_LIB_DIR})",
                  file=sys.stderr)
            return 2
        rust = RustScan(module, gitleaks)
    try:
        results = score(cases, gitleaks, rust)
    finally:
        if rust is not None:
            rust.close()
    s = summary(results)
    engine = "gitleaks " + args.gitleaks if args.gitleaks else "stand-in gitleaks (ai-dlp's own rules only)"
    print(f"ai-dlp {dlp.VERSION} detection corpus, {args.engine} engine, {engine}")
    print(f"  recall (secret cases redacted)   {s['recall']:.1%}  of {s['secret_cases']}")
    print(f"  clean cases sent unchanged       {s['clean_pass']:.1%}  of {s['clean_cases']}")
    errors = [cid for cid, r in results.items() if "error" in r]
    for cid in errors:
        print(f"  ENGINE ERROR  {cid}: {results[cid]['error']}")
    for cid, r in results.items():
        if "error" in r:
            continue
        if not r["ok"]:
            what = f"leaked {', '.join(r['leaked'])}" if r["kind"] == "secret" else f"changed by {', '.join(r['rules'])}"
            print(f"  MISS  {cid}: {what}" if r["kind"] == "secret" else f"  FP    {cid}: {what}")
        elif args.verbose:
            print(f"  ok    {cid}  {', '.join(r['rules'])}")
    if args.json:
        Path(args.json).write_text(json.dumps({"summary": s, "results": results}, indent=2) + "\n")
    if errors:
        return 1
    if args.write_baseline and args.baseline:
        Path(args.baseline).write_text(json.dumps({"summary": s, "passing": sorted(c for c, r in results.items()
                                                                                   if r["ok"])}, indent=2) + "\n")
        print(f"baseline written to {args.baseline}")
        return 0
    if args.baseline:
        base = json.loads(Path(args.baseline).read_text())
        regressed = [c for c in base["passing"] if c in results and not results[c]["ok"]]
        worse = [k for k in ("recall", "clean_pass") if s[k] < base["summary"][k]]
        for c in regressed:
            print(f"  REGRESSION  {c} passed in the baseline")
        for k in worse:
            print(f"  REGRESSION  {k} {s[k]:.1%} < baseline {base['summary'][k]:.1%}")
        if regressed or worse:
            return 1
        better = [c for c, r in results.items() if r["ok"] and c not in base["passing"]]
        if better:
            print(f"  improved: {', '.join(better)} (update the baseline with --write-baseline)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
