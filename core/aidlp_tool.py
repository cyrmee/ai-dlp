#!/usr/bin/env python3
"""Cross-platform helpers behind the ai-dlp command on Linux, macOS and Windows.

  aidlp_tool.py selftest CA_PEM [--claude]
      1. sends random fake secrets to https://api.anthropic.com through the proxy with
         the echo header (answered locally by the proxy, never forwarded) and checks
         they come back redacted;
      2. checks an unlisted site (example.com) keeps its real certificate;
      3. with --claude, checks a new Claude Code session can connect.
  aidlp_tool.py domains DOMAINS_FILE CA_PEM
      lists each domain and whether the CA covers it (only covered ones are inspected).
  aidlp_tool.py add-secrets DEST [--pgpass FILE] [ENV_FILE ...]   (values also read from stdin)
      merges secret values (4+ characters) into the exact-match list DEST. Run with
      the rights needed to write DEST (root / Administrator). Prints counts only.
  aidlp_tool.py harvest-values CONFIG
      prints, one per line, the secret values found in the folders CONFIG lists (.env
      files, configs, .pgpass/.netrc): values of password/secret/token/key settings and
      passwords in connection URLs. Run as the folders' owner; the output goes to
      write-list, never to a terminal (`ai-dlp harvest` prints counts only).
  aidlp_tool.py write-list DEST
      replaces the list DEST with the values on stdin (root; used for harvested.txt).
  aidlp_tool.py allow DEST KEYFILE [--fp HEX ...]
      adds the fingerprints of values on stdin (and/or --fp fingerprints) to the
      not-secret list DEST. KEYFILE is the proxy's marker key. Prints counts only.
  aidlp_tool.py stats EVENTS_FILE [--days N]
      what was inspected and redacted over the last N days (default 7), from the event
      log: per rule, per service and per day. Never values.
  aidlp_tool.py check-config CONFIG_DIR [--harvest FILE]
      checks options.conf, domains.txt, allow.txt, gitleaks.toml (and the harvest list):
      unknown settings, typos and domains the CA does not cover. Exit 1 on a problem.
  aidlp_tool.py doctor CONFIG_DIR EVENTS_FILE [--harvest FILE]
      checks everything ai-dlp needs (service, routing, CA trust, gitleaks, OCR, settings,
      recent errors and refused certificates) and runs a live redaction test. Prints one
      PASS/WARN/FAIL line per check, fit to paste into a bug report. Exit 1 on a FAIL.
  aidlp_tool.py pii OPTIONS_FILE
      the personal-data categories and whether each is redacted.
  aidlp_tool.py team-sync CONFIG_DIR EVENTS_FILE      (root; ai-dlp-team.service)
      fetches, checks and applies the signed team policy, and sends the anonymous report
      (see aidlp_team.py).
  aidlp_tool.py team-status CONFIG_DIR
  aidlp_tool.py check-policy POLICY_FILE [CONFIG_DIR]
      for admins: checks a policy file before it is signed and published.
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import socket
import ssl
import string
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ai_dlp import (ECHO_HEADER, PII_CATEGORIES, VERSION, DomainList, MIN_LEN, Options,  # noqa: E402
                    ca_permitted_names, option_problems, parse_domains, parse_relay, pii_settings,
                    RUST_HUNG_NOTE, UNDECODABLE_NOTE, rust_fallback_kind, rust_scan_limits, scan_module,
                    scan_module_refusal, scan_worker_count, total_ram)

TEST_URL = "https://api.anthropic.com/v1/messages"


def _rnd(n: int, abc: str = string.ascii_letters + string.digits) -> str:
    return "".join(random.choice(abc) for _ in range(n))


def _fake_aws() -> str:
    """A random AWS-shaped key id. gitleaks ignores keys with too little variety (entropy
    under 3.0), about one random key in a few thousand: the self-test must not fail on it."""
    import math
    from collections import Counter
    while True:
        key = "AK" + "IA" + _rnd(16, string.ascii_uppercase + "234567")
        if -sum(n / 20 * math.log2(n / 20) for n in Counter(key).values()) >= 3.3:
            return key


def fake_secrets() -> dict[str, str]:
    """Random values in formats gitleaks recognises; never real credentials."""
    return {
        "AWS access key": _fake_aws(),
        "GitHub token": "gh" + "p_" + _rnd(36),
        "Anthropic key": "sk-" + "ant-api03-" + _rnd(93, string.ascii_letters + string.digits + "_-") + "AA",
        "GitLab token": "gl" + "pat-" + _rnd(20),
        "DB URL password": _rnd(14) + "9x",
        "password assignment": _rnd(14) + "7!",
    }


def check_redaction(ca_pem: str) -> bool:
    fakes = fake_secrets()
    text = "\n".join([
        "aws " + fakes["AWS access key"], "gh " + fakes["GitHub token"], "key " + fakes["Anthropic key"],
        "gitlab " + fakes["GitLab token"],
        "url postgres://app:" + fakes["DB URL password"] + "@db.internal:5432/app",
        "DB_PASSWORD=" + fakes["password assignment"],
    ])
    body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(TEST_URL, data=body, method="POST",
                                 headers={ECHO_HEADER: "1", "content-type": "application/json"})
    ctx = ssl.create_default_context(cafile=ca_pem)  # trust ONLY the ai-dlp CA
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            out = resp.read().decode("utf-8", "replace")
    except Exception as e:
        print(f"  FAIL  could not reach the proxy: {e}")
        print("        (is it on? a real Anthropic certificate is not trusted by this test)")
        return False
    if '"role"' not in out:
        print("  FAIL  the proxy did not answer the test request:", out[:200])
        return False
    ok = True
    for what, value in fakes.items():
        leaked = value in out
        print(f"  {'FAIL (leaked)' if leaked else 'PASS'}  {what} redacted")
        ok &= not leaked
    print("        rules that fired:", ", ".join(sorted(set(re.findall(r"\[REDACTED:[^\]]+\]", out)))))
    return ok


def check_passthrough(host: str = "example.com") -> bool:
    """An unlisted site must keep its real certificate (never decrypted)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only read who issued the certificate
    try:
        with socket.create_connection((host, 443), timeout=15) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except OSError as e:
        print(f"  SKIP  passthrough check ({host} unreachable: {e})")
        return True
    from cryptography import x509
    issuer = x509.load_der_x509_certificate(der).issuer.rfc4514_string()
    if "ai-dlp" in issuer:
        print(f"  FAIL  {host} was intercepted: {issuer}")
        return False
    print(f"  PASS  unlisted sites pass through untouched ({host} issuer: {issuer})")
    return True


def check_claude() -> bool:
    claude = shutil.which("claude")
    if not claude:
        print("  SKIP  claude not found in PATH")
        return True
    try:
        out = subprocess.run([claude, "-p", "Reply with exactly: OK"], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        print("  FAIL  Claude Code timed out")
        return False
    if out.returncode == 0 and "OK" in out.stdout:
        print("  PASS  a new Claude Code session reached Anthropic through the proxy")
        return True
    print("  FAIL  Claude Code could not connect:")
    for line in (out.stdout + out.stderr).strip().splitlines()[-3:]:
        print("        " + line)
    return False


def cmd_selftest(args: list[str]) -> int:
    if not args:
        print(__doc__)
        return 2
    ok = check_redaction(args[0]) and check_passthrough()
    if ok and "--claude" in args[1:]:
        ok = check_claude()
    print("All checks passed." if ok else "Self-test FAILED.")
    return 0 if ok else 1


def cmd_domains(args: list[str]) -> int:
    if len(args) != 2:
        print(__doc__)
        return 2
    import logging
    logging.getLogger("ai-dlp").setLevel(logging.ERROR)  # this command prints its own report
    d = DomainList(Path(args[0]), Path(args[1]))
    for name in d.current():
        print(f"  inspected      {name}")
    for name in d.relay:
        print(f"  relayed        {name}  (decrypted, not inspected or logged)")
    for name in d.uncovered:
        print(f"  NOT inspected  {name}  (the CA does not cover it: run the installer again)")
    return 0


def _env_values(path: Path):
    for raw in path.read_text(errors="surrogateescape").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        value = line.split("=", 1)[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        yield value


def _pgpass_values(path: Path):
    for raw in path.read_text(errors="surrogateescape").splitlines():
        if not raw or raw.startswith("#"):
            continue
        fields, cur, esc = [], "", False
        for ch in raw:
            if esc:
                cur, esc = cur + ch, False
            elif ch == "\\":
                esc = True
            elif ch == ":" and len(fields) < 4:
                fields.append(cur)
                cur = ""
            else:
                cur += ch
        if len(fields) == 4:
            yield cur


def cmd_add_secrets(args: list[str]) -> int:
    if not args:
        print(__doc__)
        return 2
    dest, rest, values = Path(args[0]), args[1:], []
    i = 0
    while i < len(rest):
        if rest[i] == "--pgpass" and i + 1 < len(rest):
            values += _pgpass_values(Path(rest[i + 1]).expanduser())
            i += 2
            continue
        values += _env_values(Path(rest[i]).expanduser())
        i += 1
    if not sys.stdin.isatty():
        values += sys.stdin.read().splitlines()
    new = {v for v in values if len(v) >= MIN_LEN}
    existing = set(dest.read_text(errors="surrogateescape").splitlines()) if dest.exists() else set()
    merged = sorted(existing | new)
    tmp = dest.with_name(dest.name + ".tmp")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", errors="surrogateescape") as f:
        f.write("\n".join(merged) + ("\n" if merged else ""))
    if os.name == "nt":
        # POSIX modes mean nothing on Windows: restrict the ACL explicitly before the
        # file takes the list's place (SYSTEM and Administrators only).
        subprocess.run(["icacls", str(tmp), "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
                       check=True, capture_output=True)
    os.replace(tmp, dest)
    print(f"Added {len(new - existing)} new value(s); the list now holds {len(merged)}.")
    return 0


# --- harvesting -------------------------------------------------------------------------
HARVEST_KEY = re.compile(r"(?i)(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
                         r"|credentials?|auth[_-]?(key|token|secret|pass)|client[_-]?secret|signing[_-]?key"
                         r"|encryption[_-]?key|master[_-]?key|salt|dsn)")
# Settings whose values are not secret even though the key matches (public keys, ids, names).
HARVEST_KEY_SKIP = re.compile(r"(?i)(public|publishable|_id$|_ids$|username|user_name|_user$|_url$|_uri$|_host$"
                              r"|_port$|_path$|_file$|_dir$|_name$|_type$|_method$|_mode$|expir|ttl|timeout|length"
                              r"|enabled|_header|issuer|audience|algorithm|realm|scope|_limit|_max|_min|_count"
                              r"|endpoint|url$|uri$|logger|level|class|content|policy|format|prefix|suffix|version"
                              r"|strength|regex|pattern|hint|label|reset|provider|store[_-]?type|validity)")
HARVEST_URL_PW = re.compile(r"(?i)[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\"']{1,64}:([^\s@/\"']{3,128})@")
HARVEST_PLACEHOLDER = re.compile(
    r"(?i)^(null|none|nil|true|false|undefined|empty|string|required|optional|changeme|change_me|password|passwd"
    r"|secret|example|placeholder|redacted|todo|xxx+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|\$\([^)]*\)|\{\{.*\}\}|%\([^)]*\)s|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|\[REDACTED:[^\]]*\]|[0-9]{1,5})$")
HARVEST_FILES = re.compile(
    r"^(\.env(\.[A-Za-z0-9_-]+)?|.*\.env|.*\.properties|application[A-Za-z0-9_.-]*\.ya?ml|bootstrap[A-Za-z0-9_.-]*\.ya?ml"
    r"|docker-compose[A-Za-z0-9_.-]*\.ya?ml|compose[A-Za-z0-9_.-]*\.ya?ml|values[A-Za-z0-9_.-]*\.ya?ml"
    r"|secrets?[A-Za-z0-9_.-]*\.(ya?ml|json|toml|ini|conf)|.*\.tfvars|\.pgpass|\.netrc|\.my\.cnf|credentials"
    r"|config\.(json|toml|ya?ml|ini))$")
HARVEST_SKIP_FILES = re.compile(r"(?i)(example|sample|template|dist|defaults?)(\.|$)")
HARVEST_SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "out", "vendor", ".venv", "venv",
                     "__pycache__", ".gradle", ".idea", ".next", ".cache", ".terraform", "site-packages", "bower_components"}
HARVEST_MAX_FILE = 256 * 1024
HARVEST_MAX_FILES = 20_000
HARVEST_MAX_DEPTH = 8
HARVEST_MAX_VALUES = 20_000
# Plain words up to 11 letters (postgres, admin, changeit): defaults, not secrets worth
# redacting in every conversation. Anything with a digit or symbol is kept.
HARVEST_PLAIN = re.compile(
    r"^([A-Za-z_\-./:]{1,40}"                  # words, identifiers, class/header names, mime types
    r"|[0-9]{1,7}"                             # ports, timeouts, small numbers
    r"|v?[0-9]+(\.[0-9]+)+([\-+][A-Za-z0-9.]+)?"  # versions
    r"|[a-z][a-z0-9+.\-]*://[^@\s]*"            # URLs without credentials
    r"|[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$")       # package names, hosts (com.example.auth, db.local)
_ASSIGN = re.compile(r"""^\s*(?:export\s+)?(?:-\s+)?["']?([A-Za-z0-9_.\-\[\]]{1,120})["']?\s*[:=]\s*(.*?)\s*$""")


_AFTER_QUOTED = re.compile(r"^\s*[,;]?\s*(?:(?:#|//).*)?$")   # what may follow a quoted value


def _clean_value(raw: str) -> str:
    """The value of a setting as written: without its quotes, and without a trailing
    comma, semicolon or comment (KEY='value',  # note)."""
    value = raw.strip()
    if value[:1] in ("'", '"'):
        q, i = value[0], 1
        while i < len(value):                     # the closing quote (\" does not close "...")
            if value[i] == "\\" and q == '"':
                i += 2
                continue
            if value[i] == q:
                break
            i += 1
        if i < len(value) and _AFTER_QUOTED.match(value[i + 1:]):
            return value[1:i]
    for sep in (" #", "\t#"):  # trailing comment of an unquoted value
        if sep in value:
            value = value.split(sep, 1)[0].rstrip()
    return value.rstrip(",")


# A key that says nothing alone takes its meaning from the one above it:
#   api:            [api]           {"api": {"key": "..."}}
#     key: ...      key = "..."
_GENERIC_KEYS = frozenset({"key", "value"})
_SECTION = re.compile(r"^\s*\[+\s*([A-Za-z0-9_.\-]+)\s*\]+\s*(?:#.*)?$")


def _names_a_secret(key: str, parent: str = "") -> bool:
    key = key.replace(".", "_")   # Spring's dotted keys: app.api.key, token.url
    if HARVEST_KEY_SKIP.search(key):
        return False
    if HARVEST_KEY.search(key):
        return True
    joined = f"{parent}_{key}"
    return bool(parent and key.lower() in _GENERIC_KEYS and HARVEST_KEY.search(joined)
                and not HARVEST_KEY_SKIP.search(joined))


def _harvest_json(obj, found: set, parent: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                found.update(m.group(1) for m in HARVEST_URL_PW.finditer(v))
                if _names_a_secret(str(k), parent) and v and " " not in v:
                    found.add(v)
            else:
                _harvest_json(v, found, str(k))
    elif isinstance(obj, list):
        for v in obj:
            _harvest_json(v, found, parent)


def harvest_text(name: str, text: str):
    """Secret values in one file's text: (setting values whose key names a secret, URL
    passwords, .pgpass / .netrc passwords). Placeholders and references are skipped."""
    found = set()
    parsed = False
    if name == ".pgpass":
        found.update(_pgpass_values_text(text))
    elif name == ".netrc":
        found.update(re.findall(r"(?:^|\s)password\s+(\S+)", text))
    elif name.lower().endswith(".json"):   # whatever its layout (one line, or a key per line)
        try:
            _harvest_json(json.loads(text), found)
            parsed = True
        except ValueError:
            pass                           # not valid JSON (comments, a fragment): line by line
    parents: list[tuple[int, str]] = []    # (indent, key) of the YAML mappings a line is inside
    section = ""                           # the [section] of a TOML or INI file
    for line in () if parsed else text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "//")):
            continue
        for m in HARVEST_URL_PW.finditer(line):
            found.add(m.group(1))
        sec = _SECTION.match(line)
        if sec:
            section, parents = sec.group(1).split(".")[-1], []
            continue
        m = _ASSIGN.match(line)
        if not m:
            continue
        indent = len(line) - len(line.lstrip())
        while parents and parents[-1][0] >= indent:
            parents.pop()
        key, value = m.group(1), _clean_value(m.group(2))
        parent = parents[-1][1] if parents else section
        if not value:                      # "key:" opens a mapping
            parents.append((indent, key))
            continue
        if _names_a_secret(key, parent) and not value.startswith(("{", "[", "|", ">", "&", "*")) and " " not in value:
            found.add(value)
    # Plain words and short values (DB_PASSWORD=postgres in a dev .env) are skipped: redacting
    # them everywhere would garble conversations about code. Add such values by hand if needed.
    return {v for v in found if len(v) >= MIN_LEN and not HARVEST_PLACEHOLDER.match(v) and not HARVEST_PLAIN.match(v)}


def _pgpass_values_text(text: str):
    for raw in text.splitlines():
        if not raw or raw.startswith("#"):
            continue
        fields, cur, esc = [], "", False
        for ch in raw:
            if esc:
                cur, esc = cur + ch, False
            elif ch == "\\":
                esc = True
            elif ch == ":" and len(fields) < 4:
                fields.append(cur)
                cur = ""
            else:
                cur += ch
        if len(fields) == 4:
            yield cur


def harvest_folders(config: Path) -> list[Path]:
    """The folders listed in the harvest config: one path per line (~ allowed), # comments."""
    try:
        lines = config.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(Path(line).expanduser())
    return out


def harvest(folders: list[Path]) -> tuple[set[str], int]:
    """(values, files read) from every matching file under the folders (and ~/.pgpass,
    ~/.netrc). Symbolic links are not followed."""
    values, files = set(), 0
    home = Path.home()
    extra = [home / ".pgpass", home / ".netrc"]
    candidates = [p for p in extra if p.is_file() and not p.is_symlink()]
    for top in folders:
        if not top.is_dir():
            continue
        base = len(top.parts)
        for root, dirs, names in os.walk(top):
            depth = len(Path(root).parts) - base
            dirs[:] = [d for d in dirs if d not in HARVEST_SKIP_DIRS and not d.startswith(".")
                       and depth < HARVEST_MAX_DEPTH]
            for n in names:
                if HARVEST_FILES.match(n) and not HARVEST_SKIP_FILES.search(n):
                    candidates.append(Path(root) / n)
            if len(candidates) > HARVEST_MAX_FILES:
                break
    for path in candidates[:HARVEST_MAX_FILES]:
        try:
            if path.is_symlink() or path.stat().st_size > HARVEST_MAX_FILE:
                continue
            text = path.read_text(encoding="utf-8", errors="surrogateescape")
        except OSError:
            continue
        files += 1
        values |= harvest_text(path.name, text)
    return values, files


def cmd_harvest_values(args: list[str]) -> int:
    if len(args) != 1:
        print(__doc__)
        return 2
    if sys.stdout.isatty():
        print("Refusing to print secret values to a terminal; pipe into write-list.", file=sys.stderr)
        return 2
    values, files = harvest(harvest_folders(Path(args[0]).expanduser()))
    sys.stdout.write("".join(v + "\n" for v in sorted(values) if "\n" not in v))
    print(f"harvest: {len(values)} value(s) from {files} file(s)", file=sys.stderr)
    return 0


def _write_private(dest: Path, lines: list[str], mode: int = 0o640) -> None:
    tmp = dest.with_name(f".{dest.name}.tmp")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write("".join(l + "\n" for l in lines))
    if dest.exists() and hasattr(os, "chown"):
        st = dest.stat()
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o777)
    os.replace(tmp, dest)


def cmd_write_list(args: list[str]) -> int:
    if len(args) != 1:
        print(__doc__)
        return 2
    values = sorted({v for v in sys.stdin.read().splitlines() if len(v) >= MIN_LEN})[:HARVEST_MAX_VALUES]
    _write_private(Path(args[0]), values)
    print(f"harvested list now holds {len(values)} value(s)")
    return 0


def cmd_allow(args: list[str]) -> int:
    import hashlib
    import hmac
    if len(args) < 2:
        print(__doc__)
        return 2
    dest, key = Path(args[0]), Path(args[1]).read_bytes()
    fps, rest = [], args[2:]
    while rest:
        if rest[0] == "--fp" and len(rest) > 1 and re.fullmatch(r"[0-9a-fA-F]{64}", rest[1]):
            fps.append(rest[1].lower())
            rest = rest[2:]
        else:
            print(f"bad argument: {rest[0][:20]}", file=sys.stderr)
            return 2
    if not sys.stdin.isatty():
        for v in sys.stdin.read().splitlines():
            if v:
                fps.append(hmac.new(key, v.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest())
    existing = dest.read_text(encoding="utf-8").splitlines() if dest.exists() else []
    have = {l.split()[0] for l in existing if l.split()}
    new = [fp for fp in dict.fromkeys(fps) if fp not in have]
    _write_private(dest, existing + [f"{fp}  # {time.strftime('%Y-%m-%d')}" for fp in new], 0o644)
    print(f"Marked {len(new)} value(s) as not secret.")
    return 0


# --- stats -------------------------------------------------------------------------

def read_events(path: Path, since_ms: int) -> list[dict]:
    """Events since since_ms from the event log and its rotated copy (test events skipped)."""
    out = []
    for p in (path.with_name(path.name + ".1"), path):
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and not e.get("test") and isinstance(e.get("time"), int) and e["time"] >= since_ms:
                out.append(e)
    return out


def summarize(events: list[dict]) -> dict:
    from collections import Counter
    actions, rules, hosts, redacted_hosts, rejected = Counter(), Counter(), Counter(), Counter(), Counter()
    days: dict[str, Counter] = {}
    degraded = Counter()
    rust = Counter()    # requests the Rust engine did not scan, by why: failed, busy, declined, hung
    rust_hung = False   # the latest request found the Rust engine turned off (it stopped answering)
    for e in events:
        action = e.get("action")
        if action not in ("allowed", "redacted", "rejected"):
            continue
        host = str(e.get("host", ""))[:253]
        day = time.strftime("%Y-%m-%d", time.localtime(e["time"] / 1000))
        days.setdefault(day, Counter())[action] += 1
        if action == "rejected":
            rejected[host] += 1
            continue
        if e.get("method") == "REVEAL":
            continue
        actions[action] += 1
        hosts[host] += 1
        notes = [str(n) for n in e.get("notes") or []]
        # The engine's state, from the latest request that went to a scan: not a websocket
        # message (recorded only when something was redacted, and not always with its
        # notes) nor a body that could not be decoded (never scanned by an engine).
        if e.get("method") != "WS" and not any(n.startswith(UNDECODABLE_NOTE) for n in notes):
            rust_hung = RUST_HUNG_NOTE in notes
        for kind in {rust_fallback_kind(n) for n in notes} - {None}:
            rust[kind] += 1
        if action == "redacted":
            redacted_hosts[host] += 1
        for rule, n in (e.get("rules") or {}).items():
            if isinstance(n, int):
                rules[str(rule)[:64]] += n
        for note in notes:
            if "scanner error" in note or "gitleaks failed" in note:
                degraded["scanned with the built-in rules only (scanner error)"] += 1
            elif "only its readable text" in note:
                degraded["binary content: only its readable text could be scanned"] += 1
            elif "without OCR" in note or "unscanned" in note:
                degraded["content sent without a full scan (OCR limit, unreadable file)"] += 1
    return {"actions": actions, "rules": rules, "hosts": hosts, "redacted_hosts": redacted_hosts,
            "rejected": rejected, "days": days, "degraded": degraded, "rust": rust, "rust_hung": rust_hung}


RUST_KINDS = (("failed", "an engine error"), ("busy", "no answer in time, engine busy"),
              ("declined", "by design: a body it cannot scan exactly as Python would"),
              ("hung", "the engine was turned off until the proxy restarted"))


def rust_counts_line(rust) -> str:
    return ", ".join(f"{kind} {rust[kind]}" for kind, _ in RUST_KINDS)


def cmd_stats(args: list[str]) -> int:
    if not args:
        print(__doc__)
        return 2
    days = 7
    if "--days" in args:
        try:
            days = max(1, min(365, int(args[args.index("--days") + 1])))
        except (IndexError, ValueError):
            print("--days needs a number", file=sys.stderr)
            return 2
    since = int(time.time() * 1000) - days * 86400_000
    s = summarize(read_events(Path(args[0]), since))
    total = s["actions"]["allowed"] + s["actions"]["redacted"]
    print(f"ai-dlp, last {days} day(s) (since {time.strftime('%Y-%m-%d %H:%M', time.localtime(since / 1000))})")
    print(f"  requests inspected      {total}")
    share = f"  ({100 * s['actions']['redacted'] / total:.1f}%)" if total else ""
    print(f"  with redactions         {s['actions']['redacted']}{share}")
    # Agents resend the whole conversation every turn: the same value is counted each time.
    print(f"  redactions made         {sum(s['rules'].values())}  (a value is counted every time it is sent)")
    print(f"  certificates refused    {sum(s['rejected'].values())}")
    if s["rules"]:
        print("\nRedactions by rule:")
        for rule, n in s["rules"].most_common(20):
            print(f"  {rule:<32} {n}")
    if s["hosts"]:
        print("\nBy service (requests, with redactions):")
        for host, n in s["hosts"].most_common(15):
            print(f"  {host:<40} {n:>6}  {s['redacted_hosts'][host]:>5}")
    if s["rejected"]:
        print("\nApps refused the certificate for (pinning, or the CA is not trusted):")
        for host, n in s["rejected"].most_common(10):
            print(f"  {host:<40} {n}")
    if s["rust"]:
        print("\nScanned by the Python engine instead of the Rust engine:")
        for kind, what in RUST_KINDS:
            print(f"  {s['rust'][kind]:>6}  {kind:<9} {what}")
    if s["degraded"]:
        print("\nRequests not fully scanned:")
        for what, n in s["degraded"].most_common():
            print(f"  {n:>6}  {what}")
    if s["days"]:
        print("\nPer day (inspected, with redactions, certificates refused):")
        for day in sorted(s["days"]):
            c = s["days"][day]
            print(f"  {day}  {c['allowed'] + c['redacted']:>6}  {c['redacted']:>5}  {c['rejected']:>4}")
    return 0


# --- check-config ------------------------------------------------------------------

def config_problems(conf: Path, harvest: Path | None = None) -> list[tuple[str, str]]:
    """(level, message) for every problem in the settings files; level is FAIL or WARN."""
    out: list[tuple[str, str]] = []
    options = conf / "options.conf"
    if options.exists():
        out += [("WARN", f"{options}: {p}") for p in Options(options).problems()]
    domains = conf / "domains.txt"
    if domains.exists():
        text = domains.read_text(encoding="utf-8", errors="replace")
        bad: list[str] = []
        listed = parse_domains(text, bad.append) + parse_relay(text, bad.append)
        out += [("WARN", f"{domains}: not a domain name, ignored: {b[:80]!r}") for b in dict.fromkeys(bad)]
        if not listed:
            out.append(("FAIL", f"{domains}: no domains listed: nothing is inspected"))
        permitted = ca_permitted_names(conf / "ca.pem") if (conf / "ca.pem").exists() else None
        if permitted is not None:
            missing = [d for d in listed if not any(d == p or d.endswith("." + p) for p in permitted)]
            if missing:
                out.append(("WARN", f"the CA does not cover {', '.join(missing[:8])}: not inspected until the "
                                    "installer is run again"))
    else:
        out.append(("WARN", f"{domains} is missing: only the built-in Anthropic domains are inspected"))
    allow = conf / "allow.txt"
    if allow.exists():
        for n, line in enumerate(allow.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            first = line.split("#", 1)[0].split()
            if first and not re.fullmatch(r"[0-9a-fA-F]{64}", first[0]):
                out.append(("WARN", f"{allow}:{n}: not a fingerprint (add values with ai-dlp allow), ignored"))
    rules = conf / "gitleaks.toml"
    if rules.exists():
        try:
            import tomllib
            doc = tomllib.loads(rules.read_text(encoding="utf-8"))
            ids = [r.get("id") for r in doc.get("rules", [])]
            for r in doc.get("rules", []):
                if not r.get("id") or not (r.get("regex") or r.get("path")):
                    out.append(("FAIL", f"{rules}: a rule without an id or a regex: gitleaks will refuse the file"))
            for dup in {i for i in ids if ids.count(i) > 1}:
                out.append(("WARN", f"{rules}: rule id {dup!r} is defined twice"))
        except ImportError:
            pass
        except Exception as e:
            out.append(("FAIL", f"{rules}: not valid TOML ({str(e)[:120]}): gitleaks fails and only "
                                "ai-dlp's built-in rules run"))
    if harvest and harvest.exists():
        for line in harvest.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and not Path(line).expanduser().is_dir():
                out.append(("WARN", f"{harvest}: {line} is not a folder (skipped when harvesting)"))
    return out


def cmd_check_config(args: list[str]) -> int:
    if not args:
        print(__doc__)
        return 2
    harvest = Path(args[args.index("--harvest") + 1]) if "--harvest" in args[1:-1] else None
    problems = config_problems(Path(args[0]), harvest)
    for level, msg in problems:
        print(f"  {level}  {msg}")
    if not problems:
        print("  PASS  settings are valid")
    return 1 if problems else 0


# --- doctor --------------------------------------------------------------------------

def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def _unit_active(unit: str) -> bool:
    return _run(["systemctl", "is-active", "--quiet", unit])[0] == 0


def _linux_gitleaks() -> str | None:
    dropin = Path("/etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf")
    try:
        m = re.search(r"AI_DLP_GITLEAKS=(\S+)", dropin.read_text())
        if m:
            return m.group(1)
    except OSError:
        pass
    return shutil.which("gitleaks")


def _ca_in_bundles(ca: Path) -> bool | None:
    try:
        body = "".join(ca.read_text().split("\n")[1:-2])
    except OSError:
        return None
    for bundle in ("/etc/ca-certificates/extracted/tls-ca-bundle.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                   "/etc/ssl/certs/ca-certificates.crt"):
        try:
            if body and body in Path(bundle).read_text(errors="replace").replace("\n", ""):
                return True
        except OSError:
            continue
    return False


def gitleaks_version(reported: str) -> str:
    """The version `gitleaks version` printed, or, when the build does not carry one (Arch's
    prints "version is set by build process"), the package manager's."""
    first = reported.splitlines()[0].strip() if reported.strip() else ""
    if re.search(r"\d+\.\d+", first):
        return first
    if shutil.which("pacman"):
        code, out = _run(["pacman", "-Q", "gitleaks"])
        if code == 0 and out.split()[1:]:
            return out.split()[1] + " (from pacman)"
    return "(this build does not report its version)"


def scan_engine_line(options, platform: str = sys.platform) -> tuple[str, str]:
    """The doctor's line on which engine scans requests, and with what limits. The Rust
    engine is opt-in (scan-engine = rust); under auto, the line says whether it is
    installed (and how to turn it on) or why it was refused."""
    engine = options.get("scan-engine", "auto")
    workers = options.get("scan-workers", "auto")
    if engine == "rust":
        if scan_module() is None:
            why = scan_module_refusal()
            if why:
                return "WARN", f"scan-engine = rust but the Rust engine was refused ({why}): scans run in Python"
            return "WARN", "scan-engine = rust but the Rust engine is not installed: scans run in Python"
        threads, budget = rust_scan_limits(options, os.cpu_count() or 2, total_ram())
        return "PASS", (f"scans run in the Rust engine: up to {threads} threads, {budget >> 20} MB for scans in "
                        f"progress (scan-engine = {engine}, scan-workers = {workers}, "
                        f"scan-memory = {options.get('scan-memory', 'auto')})")
    n = scan_worker_count(workers)
    line = (f"scans run in {n} Python worker process(es) (scan-engine = {engine})" if n
            else f"scans run in Python in the proxy itself (scan-engine = {engine}, scan-workers = 0)")
    if engine != "auto":
        return "PASS", line
    if scan_module() is not None:
        turn_on = "ai-dlp engine rust" if platform.startswith("linux") else "scan-engine = rust in options.conf"
        return "PASS", f"{line}; the Rust engine is installed: turn it on with {turn_on}"
    why = scan_module_refusal()
    if why:
        return "WARN", f"{line}; the Rust engine is installed but was refused ({why})"
    return "PASS", line


def doctor_checks(conf: Path, events: Path, harvest: Path | None = None, live: bool = True):
    """Yield (level, message): PASS, WARN, FAIL or SKIP."""
    linux = sys.platform.startswith("linux")
    ca = conf / "ca.pem"
    yield "PASS", f"ai-dlp {VERSION} on {sys.platform}, Python {sys.version.split()[0]}"
    routing = True
    if linux and shutil.which("systemctl"):
        proxy = _unit_active("ai-dlp-proxy")
        routing = _unit_active("ai-dlp-firewall")
        yield ("PASS" if proxy else "FAIL"), "proxy service " + ("running" if proxy else
                                                                 "NOT running (sudo systemctl start ai-dlp-proxy)")
        yield ("PASS" if routing else "FAIL"), "routing " + ("on" if routing else "OFF: AI traffic is not scanned (ai-dlp on)")
        harvest_timer = _unit_active("ai-dlp-harvest.timer")
        yield ("PASS" if harvest_timer else "WARN"), "harvest timer " + ("active" if harvest_timer else "inactive")
        code, out = _run(["systemctl", "show", "ai-dlp-harvest.service", "-p", "Result", "--value"])
        if code == 0 and out and out != "success":
            yield "WARN", f"the last harvest run failed ({out}): journalctl -u ai-dlp-harvest"
    # The CA: present, valid for long enough, trusted.
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(ca.read_bytes())
        left = (cert.not_valid_after_utc.timestamp() - time.time()) / 86400
        level = "PASS" if left > 30 else ("WARN" if left > 0 else "FAIL")
        yield level, f"CA {ca} valid for {int(left)} more day(s)" + ("" if left > 30 else ": run the installer again")
    except FileNotFoundError:
        yield "FAIL", f"no CA at {ca}: run the installer"
    except Exception as e:
        yield "FAIL", f"CA {ca} unreadable: {str(e)[:100]}"
    if linux:
        trusted = _ca_in_bundles(ca)
        if trusted is not None:
            yield ("PASS" if trusted else "FAIL"), "CA " + ("trusted system-wide" if trusted
                                                           else "NOT trusted system-wide: run the installer again")
        try:
            env = Path("/etc/environment").read_text(errors="replace")
            ok = f"NODE_EXTRA_CA_CERTS={ca}" in env
            yield ("PASS" if ok else "WARN"), "NODE_EXTRA_CA_CERTS " + ("set in /etc/environment" if ok else
                                                                         "not set in /etc/environment (Node apps)")
        except OSError:
            pass
    current = os.environ.get("NODE_EXTRA_CA_CERTS")
    if current and Path(current) != ca:
        yield "WARN", f"NODE_EXTRA_CA_CERTS in this shell points to {current}, not {ca}"
    # gitleaks and OCR.
    gitleaks = _linux_gitleaks() if linux else shutil.which("gitleaks")
    if gitleaks:
        code, out = _run([gitleaks, "version"])
        yield ("PASS" if code == 0 else "FAIL"), f"gitleaks {gitleaks_version(out)} ({gitleaks})"
    elif linux:
        yield "FAIL", "gitleaks not found: only ai-dlp's built-in rules run"
    else:
        yield "SKIP", "gitleaks: bundled with the proxy (not checked from here)"
    if linux:
        missing = [t for t in ("tesseract", "pdftotext", "pdftoppm") if not shutil.which(t)]
        yield ("WARN" if missing else "PASS"), ("OCR tools present" if not missing else
                                                 f"OCR tools missing ({', '.join(missing)}): images and PDFs get "
                                                 "the readable-text scan only")
    # Settings.
    problems = config_problems(conf, harvest)
    yield from problems or [("PASS", "settings are valid")]
    try:
        enabled, allow = pii_settings(Options(conf / "options.conf"))
        names = [c for c, (rule, _) in PII_CATEGORIES.items() if rule in enabled]
        yield "PASS", "personal data redacted: " + (", ".join(names) or "none")
        yield scan_engine_line(Options(conf / "options.conf"))
    except Exception:
        pass
    if linux:
        engine = shutil.which("docker") or shutil.which("podman")
        if Options(conf / "options.conf").on("containers"):
            yield "PASS", "container networks inspected (Docker/Podman; containers must trust the CA)"
        elif engine:
            yield "SKIP", f"container networks not inspected ({Path(engine).name} is installed; optional: "\
                          "ai-dlp containers on)"
    # The last day of events.
    s = summarize(read_events(events, int(time.time() * 1000) - 86400_000))
    if s["rejected"]:
        hosts = ", ".join(h for h, _ in s["rejected"].most_common(5))
        yield "WARN", (f"apps refused the certificate for {hosts} in the last day: they pin certificates or do "
                       "not trust the CA (restart them; NODE_EXTRA_CA_CERTS for Node apps)")
    for what, n in s["degraded"].items():
        yield "WARN", f"{n} request(s) in the last day: {what}"
    if s["rust"]["failed"] or s["rust"]["busy"] or s["rust"]["hung"]:
        yield "WARN", (f"the Rust engine left requests to Python in the last day ({rust_counts_line(s['rust'])}): "
                       "see the proxy's log")
    elif s["rust"]["declined"]:
        yield "PASS", (f"the Rust engine declined {s['rust']['declined']} request(s) in the last day, by design; "
                       "Python scanned them")
    if s["rust_hung"]:   # the latest request: after a restart, the next one clears it
        yield "WARN", ("the Rust engine stopped answering and was turned off until the proxy restarts; "
                       "scans run in Python")
    if events.exists() and not s["actions"] and routing:
        yield "WARN", "no AI requests inspected in the last day (is anything using the listed services?)"
    if linux:
        try:
            from aidlp_team import status_lines
            yield from status_lines(conf)
        except Exception as e:
            yield "WARN", f"team settings unreadable: {str(e)[:100]}"
    # Live: a request with fake secrets, answered by the proxy itself.
    if live:
        if not routing:
            yield "SKIP", "live redaction test (routing is off)"
        else:
            import contextlib
            import io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = check_redaction(str(ca))
            yield ("PASS" if ok else "FAIL"), ("live test: fake secrets sent to api.anthropic.com came back redacted"
                                               if ok else "live test failed: " + " / ".join(
                                                   l.strip() for l in buf.getvalue().splitlines() if "FAIL" in l)[:300])


def cmd_doctor(args: list[str]) -> int:
    if len(args) < 2:
        print(__doc__)
        return 2
    harvest = Path(args[args.index("--harvest") + 1]) if "--harvest" in args[2:-1] else None
    failed = False
    for level, msg in doctor_checks(Path(args[0]), Path(args[1]), harvest, live="--no-live" not in args):
        print(f"  {level:<4}  {msg}")
        failed |= level == "FAIL"
    print("Problems found (FAIL lines above)." if failed else "No problems found.")
    return 1 if failed else 0


def cmd_pii(args: list[str]) -> int:
    if len(args) != 1:
        print(__doc__)
        return 2
    enabled, allow = pii_settings(Options(Path(args[0])))
    what = {"phone": "Ethiopian mobile numbers (09.., 07.., +251)", "email": "email addresses",
            "card": "card numbers (Luhn-checked)", "iban": "IBANs (check digits)",
            "tin": "TIN after a TIN label", "bank-account": "account numbers after an account label",
            "passport": "passport numbers after a passport label",
            "names": "names after a person-name label (full_name: ...)"}
    for category, (rule, default) in PII_CATEGORIES.items():
        state = "on " if rule in enabled else "off"
        print(f"  {category:<13} {state}  {what.get(category, '')}{'' if default else '  (off by default)'}")
    print(f"  email addresses never redacted at: {', '.join(allow) or '(none; ai-dlp pii email-allow DOMAIN,...)'}")
    return 0


def cmd_team_sync(args: list[str]) -> int:
    if len(args) != 2:
        print(__doc__)
        return 2
    from aidlp_team import cmd_sync
    return cmd_sync(Path(args[0]), Path(args[1]))


def cmd_team_status(args: list[str]) -> int:
    if len(args) != 1:
        print(__doc__)
        return 2
    from aidlp_team import status_lines
    for level, msg in status_lines(Path(args[0])):
        print(f"  {level:<4}  {msg}")
    return 0


def cmd_check_policy(args: list[str]) -> int:
    if not args:
        print(__doc__)
        return 2
    from aidlp_team import cmd_check_policy
    return cmd_check_policy(Path(args[0]), Path(args[1]) if len(args) > 1 else None)


def main(argv: list[str]) -> int:
    commands = {"selftest": cmd_selftest, "domains": cmd_domains, "add-secrets": cmd_add_secrets,
                "harvest-values": cmd_harvest_values, "write-list": cmd_write_list, "allow": cmd_allow,
                "stats": cmd_stats, "check-config": cmd_check_config, "doctor": cmd_doctor, "pii": cmd_pii,
                "team-sync": cmd_team_sync, "team-status": cmd_team_status, "check-policy": cmd_check_policy}
    if not argv or argv[0] not in commands:
        print(__doc__)
        return 2
    return commands[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
