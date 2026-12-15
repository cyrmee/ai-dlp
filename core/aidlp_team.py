"""Team policy and anonymous reports for ai-dlp (Linux; run as root by ai-dlp-team.service).

Settings, in CONFIG_DIR/team.conf (written by `ai-dlp team`, root only):

  policy-url    = https://intranet.example/ai-dlp/policy.json   (or file:///srv/ai-dlp/policy.json)
  policy-signer = ssh-ed25519 AAAA...                            (the admin's public key)
  report-url    = https://intranet.example/ai-dlp/report

A policy is a JSON file signed with an SSH key:

  ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n ai-dlp-policy policy.json   ->  policy.json.sig

published next to it (URL + ".sig"). Every machine fetches both every hour, checks the
signature against policy-signer and refuses anything unsigned, signed by another key or
malformed (the previous policy stays in force). It also refuses a policy whose serial is
lower than the highest it has applied, or the same serial with different content (an
older signed policy served again), and an expired one. A policy may hold:

  {"version": 1,
   "serial": 7,                                      # raise it with every change
   "expires": "2027-06-30",                          # optional: refused after this date
   "domains": ["ai.example.org"],                    # inspected too (the CA is renewed)
   "options": {"pii-email": "on", "email-allow": "corp.example", "reveal": "off"},
   "allow":   ["TEST-ID-0001"],                      # values that are never redacted
   "rules":   "[[rules]]\\nid = \\"corp-token\\"\\nregex = '''corp_[a-z0-9]{32}'''\\n"}

Options: the pii-* categories and email-allow; reveal only "off" (a policy may forbid
reveal, never turn it on). Policy options win over the machine's own.

Reports (report-url set): once a day, counts only, POSTed as JSON: requests inspected and
with redactions, redactions per rule, per AI service and per day, refused certificates,
requests not fully scanned, the ai-dlp version, and a random id made for this purpose.
Never values, paths, users, machine names or the text around a redaction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ai_dlp import _DOMAIN_RX, PII_CATEGORIES, VERSION, option_problems  # noqa: E402

NAMESPACE = "ai-dlp-policy"
MAX_POLICY_BYTES = 1 << 20
MAX_RULES_BYTES = 200_000
MAX_ALLOW = 5_000
REPORT_EVERY = 86_400
BLOCK_START = "# --- team policy: managed by `ai-dlp team`, changes here are replaced ---"
BLOCK_END = "# --- end of team policy ---"
_URL = re.compile(r"^(https://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/+\-]*)?|file:///[A-Za-z0-9._~%/+\-]+)$")
_SIGNER = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\.com"
                     r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}$")
RENEW_CA = "/usr/local/lib/ai-dlp/renew-ca"


def log(msg: str) -> None:
    print(f"ai-dlp team: {msg}", flush=True)


def read_conf(path: Path) -> dict[str, str]:
    out = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0]
            if "=" in line:
                k, v = line.split("=", 1)
                out[k.strip().lower()] = v.strip()
    except OSError:
        pass
    return out


def conf_problems(conf: dict[str, str]) -> list[str]:
    out = []
    for key in ("policy-url", "report-url"):
        if conf.get(key) and not _URL.match(conf[key]):
            out.append(f"{key}: not an https:// or file:/// URL")
    if conf.get("policy-url") and not _SIGNER.match(conf.get("policy-signer", "")):
        out.append("policy-signer: missing, or not an SSH public key (type and base64, no comment)")
    for key in conf:
        if key not in ("policy-url", "policy-signer", "report-url"):
            out.append(f"unknown setting {key!r}")
    return out


def fetch(url: str, limit: int = MAX_POLICY_BYTES) -> bytes:
    if url.startswith("file://"):
        with open(url[len("file://"):], "rb") as f:
            data = f.read(limit + 1)
    else:
        req = urllib.request.Request(url, headers={"User-Agent": f"ai-dlp/{VERSION}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than {limit} bytes")
    return data


def signature_ok(data: bytes, sig: bytes, signer: str) -> bool:
    """True if sig is an SSH signature of data, in the ai-dlp-policy namespace, by signer."""
    with tempfile.TemporaryDirectory(prefix="ai-dlp-team-") as tmp:
        allowed, sigfile = Path(tmp) / "allowed_signers", Path(tmp) / "policy.sig"
        allowed.write_text(f'{NAMESPACE} namespaces="{NAMESPACE}" {signer}\n')
        sigfile.write_bytes(sig)
        try:
            p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", NAMESPACE,
                                "-n", NAMESPACE, "-s", str(sigfile)], input=data, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"cannot check signatures (ssh-keygen: {e}); policy refused")
            return False
        return p.returncode == 0


def validate_policy(doc, base_rule_ids=frozenset()) -> tuple[dict, list[str]]:
    """(normalised policy, problems). Any problem refuses the whole policy."""
    problems: list[str] = []
    if not isinstance(doc, dict) or doc.get("version") != 1:
        return {}, ["not an ai-dlp policy (needs \"version\": 1)"]
    unknown = set(doc) - {"version", "serial", "expires", "domains", "options", "allow", "rules", "comment"}
    serial = doc.get("serial")
    if not isinstance(serial, int) or isinstance(serial, bool) or not 0 < serial < 2 ** 53:
        problems.append("serial: a positive whole number, raised with every change")
        serial = 0
    expires = doc.get("expires")
    if expires is not None:
        try:
            import datetime as dt
            until = dt.date.fromisoformat(expires) if isinstance(expires, str) else None
        except ValueError:
            until = None
        if until is None:
            problems.append("expires: a date, YYYY-MM-DD")
        elif until < dt.date.today():
            problems.append(f"expired on {until.isoformat()}")
    if unknown:
        problems.append(f"unknown fields: {', '.join(sorted(unknown))}")
    domains = doc.get("domains", [])
    if not isinstance(domains, list) or len(domains) > 200:
        problems.append("domains: a list of at most 200 domain names")
        domains = []
    clean_domains = []
    for d in domains:
        d = d.lower().rstrip(".") if isinstance(d, str) else ""
        if not _DOMAIN_RX.match(d):
            problems.append("domains: not a domain name: " + repr(d)[:80])
        else:
            clean_domains.append(d)
    options = doc.get("options", {})
    if not isinstance(options, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in options.items()):
        problems.append("options: an object of strings")
        options = {}
    options = {k.lower(): v.lower() for k, v in options.items()}
    for key, value in options.items():
        if key == "reveal" and value != "off":
            problems.append("options: a policy may only set reveal to off")
        elif key != "reveal" and not (key == "email-allow" or key.startswith("pii-") and key[4:] in PII_CATEGORIES):
            problems.append(f"options: {key!r} cannot be set by a policy")
    problems += [f"options: {p}" for p in option_problems(options)]
    allow = doc.get("allow", [])
    if (not isinstance(allow, list) or len(allow) > MAX_ALLOW
            or not all(isinstance(v, str) and 0 < len(v) <= 512 and "\n" not in v and "\r" not in v for v in allow)):
        problems.append(f"allow: a list of at most {MAX_ALLOW} one-line values (512 characters at most)")
        allow = []
    rules = doc.get("rules", "")
    if not isinstance(rules, str) or len(rules.encode()) > MAX_RULES_BYTES:
        problems.append(f"rules: a TOML string of at most {MAX_RULES_BYTES} bytes")
        rules = ""
    if rules:
        try:
            import tomllib
            parsed = tomllib.loads(rules)
            if set(parsed) - {"rules"}:
                problems.append("rules: only [[rules]] tables (no [extend], title or allowlist)")
            for r in parsed.get("rules", []):
                if not r.get("id") or not (r.get("regex") or r.get("path")):
                    problems.append("rules: every rule needs an id and a regex")
                elif r["id"] in base_rule_ids:
                    problems.append(f"rules: id {r['id']!r} is already one of ai-dlp's rules")
        except Exception as e:
            problems.append(f"rules: not valid TOML ({str(e)[:120]})")
    return {"serial": serial, "expires": expires, "domains": sorted(set(clean_domains)), "options": options,
            "allow": list(dict.fromkeys(allow)), "rules": rules}, problems


def base_rule_ids(conf_dir: Path) -> frozenset:
    try:
        import tomllib
        return frozenset(r.get("id") for r in tomllib.loads((conf_dir / "gitleaks.toml").read_text())
                         .get("rules", []))
    except Exception:
        return frozenset()


def _write(path: Path, text: str, mode: int = 0o644, group: str | None = None) -> bool:
    """Replace path atomically; True if its content changed."""
    try:
        if path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    if group:
        import grp
        try:
            os.chown(tmp, 0, grp.getgrnam(group).gr_gid)
        except (KeyError, OSError):
            pass  # no such group, or not root (tests)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def with_block(domains_text: str, domains: list[str]) -> str:
    """domains.txt with the managed block holding exactly these domains (none: no block)."""
    lines, inside, kept = domains_text.splitlines(), False, []
    for line in lines:
        if line.strip() == BLOCK_START:
            inside = True
        elif line.strip() == BLOCK_END and inside:
            inside = False
        elif not inside:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    if domains:
        kept += ["", BLOCK_START, *domains, BLOCK_END]
    return "\n".join(kept) + "\n"


def apply_policy(conf_dir: Path, policy: dict) -> bool:
    """Write the policy's files; True if the inspected domains changed (renew the CA)."""
    pdir = conf_dir / "policy"
    pdir.mkdir(mode=0o755, exist_ok=True)
    opts = "# From the team policy (ai-dlp team); these win over options.conf.\n" + "".join(
        f"{k} = {v}\n" for k, v in sorted(policy["options"].items()))
    _write(pdir / "options.conf", opts)
    _write(pdir / "allow-values.txt", "".join(v + "\n" for v in policy["allow"]), 0o640, group="ai-dlp")
    if policy["rules"]:
        _write(pdir / "rules.toml", policy["rules"])
    else:
        (pdir / "rules.toml").unlink(missing_ok=True)
    domains_file = conf_dir / "domains.txt"
    current = domains_file.read_text(encoding="utf-8") if domains_file.exists() else ""
    return _write(domains_file, with_block(current, policy["domains"]))


def remove_policy(conf_dir: Path) -> bool:
    for name in ("options.conf", "allow-values.txt", "rules.toml", "policy.json"):
        (conf_dir / "policy" / name).unlink(missing_ok=True)
    domains_file = conf_dir / "domains.txt"
    if not domains_file.exists():
        return False
    current = domains_file.read_text(encoding="utf-8")
    return _write(domains_file, with_block(current, []))


def renew_ca() -> None:
    p = subprocess.run([RENEW_CA], capture_output=True, text=True, timeout=600)
    for line in p.stdout.splitlines():
        if line.startswith(("domains:", "ca:")):
            log(line)
    if p.returncode != 0:
        log(f"could not renew the CA: {p.stderr.strip()[-300:]}")
        return
    if "ca: new" in p.stdout:
        subprocess.run(["systemctl", "try-restart", "ai-dlp-proxy.service"], timeout=60)
        log("a new CA was issued for the policy's domains: restart browsers and AI apps")


def sync_policy(conf_dir: Path, conf: dict, state: dict) -> None:
    url, signer = conf.get("policy-url"), conf.get("policy-signer", "")
    if not url:
        if state.pop("policy_sha256", None) is not None or (conf_dir / "policy" / "options.conf").exists():
            if remove_policy(conf_dir):
                renew_ca()
            log("no team policy configured: removed the previous one")
        return
    try:
        data, sig = fetch(url), fetch(url + ".sig", 64_000)
    except Exception as e:
        state["policy_error"] = f"could not fetch: {str(e)[:200]}"
        log(f"policy not updated: {state['policy_error']} (the previous one stays)")
        return
    if not signature_ok(data, sig, signer):
        state["policy_error"] = "signature missing, wrong or by another key"
        log(f"policy REFUSED: {state['policy_error']} (the previous one stays)")
        return
    digest = hashlib.sha256(data).hexdigest()
    try:
        doc = json.loads(data)
    except ValueError as e:
        doc = None
        state["policy_error"] = f"not JSON: {e}"
    policy, problems = validate_policy(doc, base_rule_ids(conf_dir)) if doc is not None else ({}, [state["policy_error"]])
    highest = int(state.get("policy_serial") or 0)
    if not problems and policy["serial"] < highest:
        problems.append(f"serial {policy['serial']} is older than the applied {highest} (an old policy served again?)")
    elif not problems and policy["serial"] == highest and state.get("policy_sha256") not in (None, digest):
        problems.append(f"serial {highest} was already applied with different content (raise the serial)")
    if problems:
        state["policy_error"] = "; ".join(problems)[:500]
        log(f"policy REFUSED: {state['policy_error']} (the previous one stays)")
        return
    state.pop("policy_error", None)
    state["policy_serial"] = policy["serial"]
    # Applied every time (nothing is rewritten when nothing changed), so a hand-edited
    # managed block or a removed policy file is put back.
    domains_changed = apply_policy(conf_dir, policy)
    _write(conf_dir / "policy" / "policy.json", json.dumps(policy, indent=2) + "\n")
    state["policy_checked"] = int(time.time())
    if state.get("policy_sha256") != digest:
        state.update(policy_sha256=digest, policy_applied=int(time.time()))
        log(f"applied the team policy {digest[:12]}: {len(policy['domains'])} domain(s), "
            f"{len(policy['options'])} option(s), {len(policy['allow'])} allowed value(s), "
            f"{'extra rules' if policy['rules'] else 'no extra rules'}")
    if domains_changed:
        renew_ca()


MAX_EVENTS_BYTES = 64_000_000   # per file; the proxy rotates at about 20 MB
MAX_EVENT_LINE = 100_000         # the proxy writes far shorter lines


def _open_log(p: Path):
    """The log file open for reading, or None. Root reads a folder the proxy user owns, so
    it never follows a link, never blocks on a FIFO or device, and refuses hard links
    (which could point at a file only root may read)."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        log(f"{p}: not a plain file; not read")
        return None
    os.set_blocking(fd, True)
    return os.fdopen(fd, "r", encoding="utf-8", errors="replace")


def read_events_nofollow(path: Path, since_ms: int, until_ms: int) -> list[dict]:
    """Events in [since, until) from the event log and its rotated copy (see _open_log)."""
    out = []
    for p in (path.with_name(path.name + ".1"), path):
        f = _open_log(p)
        if f is None:
            continue
        with f:
            read = 0
            while True:
                line = f.readline(MAX_EVENT_LINE + 1)   # each read is bounded
                if not line:
                    break
                read += len(line)
                if read > MAX_EVENTS_BYTES:
                    log(f"{p}: larger than {MAX_EVENTS_BYTES} bytes; the rest is not read")
                    break
                if len(line) > MAX_EVENT_LINE:          # skip the rest of an oversized line
                    while line and not line.endswith("\n"):
                        line = f.readline(MAX_EVENT_LINE + 1)
                        read += len(line)
                        if read > MAX_EVENTS_BYTES:
                            break
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if (isinstance(e, dict) and not e.get("test") and isinstance(e.get("time"), int)
                        and since_ms <= e["time"] < until_ms):
                    out.append(e)
    return out


def build_report(events: list[dict], install_id: str, since_ms: int, until_ms: int) -> dict:
    from aidlp_tool import summarize
    s = summarize(events)
    return {
        "schema": 1, "install_id": install_id, "version": VERSION, "platform": sys.platform,
        "from": since_ms, "to": until_ms,
        "requests": s["actions"]["allowed"] + s["actions"]["redacted"],
        "redacted_requests": s["actions"]["redacted"],
        "rules": dict(s["rules"]),
        "services": {h: {"requests": n, "redacted": s["redacted_hosts"][h]} for h, n in s["hosts"].items()},
        "refused_certificates": dict(s["rejected"]),
        "not_fully_scanned": sum(s["degraded"].values()),
        "days": {d: {"requests": c["allowed"] + c["redacted"], "redacted": c["redacted"], "refused": c["rejected"]}
                 for d, c in s["days"].items()},
    }


def send_report(conf: dict, state: dict, events_file: Path, now_ms: int | None = None) -> None:
    url = conf.get("report-url")
    if not url:
        return
    now_ms = now_ms or int(time.time() * 1000)
    since = int(state.get("report_until") or now_ms - REPORT_EVERY * 1000)
    if now_ms - since < REPORT_EVERY * 1000:
        return
    state.setdefault("install_id", str(uuid.uuid4()))
    report = build_report(read_events_nofollow(events_file, since, now_ms), state["install_id"], since, now_ms)
    body = json.dumps(report).encode()
    try:
        if url.startswith("file://"):
            with open(url[len("file://"):], "ab") as f:
                f.write(body + b"\n")
        else:
            req = urllib.request.Request(url, data=body, method="POST", headers={
                "content-type": "application/json", "User-Agent": f"ai-dlp/{VERSION}"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp.read(1024)
    except Exception as e:
        state["report_error"] = str(e)[:200]
        log(f"report not sent ({state['report_error']}); retried next hour")
        return
    state.pop("report_error", None)
    state["report_until"] = now_ms
    log(f"sent the report: {report['requests']} request(s), {report['redacted_requests']} with redactions")


def state_path() -> Path:
    return Path(os.environ.get("STATE_DIRECTORY", "/var/lib/ai-dlp-team")) / "state.json"


def load_state() -> dict:
    try:
        data = json.loads(state_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    path = state_path()
    path.parent.mkdir(mode=0o700, exist_ok=True)
    _write(path, json.dumps(state, indent=2) + "\n", 0o600)


def cmd_sync(conf_dir: Path, events_file: Path) -> int:
    conf = read_conf(conf_dir / "team.conf")
    problems = conf_problems(conf)
    if problems:
        log("team.conf: " + "; ".join(problems))
        return 1
    state = load_state()
    try:
        sync_policy(conf_dir, conf, state)
        send_report(conf, state, events_file)
    finally:
        save_state(state)
    return 0


def _ago(ts) -> str:
    if not ts:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts / 1000 if ts > 1e11 else ts))


def status_lines(conf_dir: Path) -> list[tuple[str, str]]:
    """(level, message) about the team settings, for `ai-dlp team` and doctor."""
    conf = read_conf(conf_dir / "team.conf")
    if not conf:
        return [("SKIP", "no team policy or reports configured (optional: ai-dlp team)")]
    out = [("FAIL", f"team.conf: {p}") for p in conf_problems(conf)]
    state = load_state()
    if conf.get("policy-url"):
        signer = conf.get("policy-signer", "")
        fp = hashlib.sha256(signer.encode()).hexdigest()[:16] if signer else "none"
        if state.get("policy_error"):
            out.append(("WARN", f"team policy from {conf['policy-url']}: last attempt failed: {state['policy_error']}"))
        out.append(("PASS" if state.get("policy_sha256") else "WARN",
                    f"team policy serial {state.get('policy_serial', '-')} "
                    f"({str(state.get('policy_sha256', 'not applied yet'))[:12]}) from {conf['policy-url']} "
                    f"(signer {fp}), applied {_ago(state.get('policy_applied'))}, "
                    f"last checked {_ago(state.get('policy_checked'))}"))
    if conf.get("report-url"):
        level = "WARN" if state.get("report_error") else "PASS"
        out.append((level, f"anonymous reports to {conf['report-url']}, last sent {_ago(state.get('report_until'))}"
                    + (f" (last attempt failed: {state['report_error']})" if state.get("report_error") else "")))
    return out


def cmd_check_policy(path: Path, conf_dir: Path | None = None) -> int:
    """For admins: is this policy file valid (before signing and publishing it)?"""
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError) as e:
        print(f"  FAIL  {path}: {e}")
        return 1
    policy, problems = validate_policy(doc, base_rule_ids(conf_dir) if conf_dir else frozenset())
    for p in problems:
        print(f"  FAIL  {p}")
    if not problems:
        print(f"  PASS  serial {policy['serial']}: {len(policy['domains'])} domain(s), {len(policy['options'])} option(s), "
              f"{len(policy['allow'])} allowed value(s), {'extra rules' if policy['rules'] else 'no extra rules'}")
        print(f"        sign it with: ssh-keygen -Y sign -f KEY -n {NAMESPACE} {path}")
    return 1 if problems else 0
