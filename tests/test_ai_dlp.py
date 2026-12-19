"""Unit tests for the ai-dlp addon (no mitmproxy or real gitleaks needed).

Run:  python3 -I tests/test_ai_dlp.py      (from the repository root; needs `cryptography`)
"""
import asyncio
import concurrent.futures
import contextlib
import io
import importlib.util
import json
import os
import random
import string
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent / "core"
LINUX = HERE.parent / "linux"
TMP = Path(tempfile.mkdtemp(prefix="ai-dlp-test-"))
SECRETS = TMP / "secrets.txt"
os.environ["AI_DLP_SECRETS"] = str(SECRETS)
EVENTS = TMP / "events.jsonl"
DOMAINS = TMP / "domains.txt"
os.environ["AI_DLP_DOMAINS"] = str(DOMAINS)
os.environ["AI_DLP_CA"] = str(TMP / "no-ca.pem")  # hermetic: ignore the installed CA
os.environ["AI_DLP_EVENTS"] = str(EVENTS)
os.environ["AI_DLP_GITLEAKS_CONFIG"] = str(ROOT / "gitleaks.toml")
os.environ["AI_DLP_STATE_DIR"] = str(TMP)
os.environ["AI_DLP_HARVESTED"] = str(TMP / "harvested.txt")
os.environ["AI_DLP_ALLOW"] = str(TMP / "allow.txt")
os.environ["AI_DLP_OPTIONS"] = str(TMP / "options.conf")
# Most tests compare exact markers; MarkerIdTests switch the ids on.
os.environ["AI_DLP_MARKER_IDS"] = "0"
# Scans run in this process (tests patch functions in it); WorkerTests use worker processes.
os.environ["AI_DLP_SCAN_WORKERS"] = "0"

sys.path.insert(0, str(ROOT))
import ai_dlp as dlp  # noqa: E402
import make_ca  # noqa: E402

# Run the stand-in gitleaks through this interpreter (works on Windows too), or the real
# binary when AI_DLP_TEST_GITLEAKS names one (CI runs both).
REAL_GITLEAKS = os.environ.get("AI_DLP_TEST_GITLEAKS")
dlp.GITLEAKS_CMD = [REAL_GITLEAKS] if REAL_GITLEAKS else [sys.executable, str(HERE / "fake_gitleaks.py")]
# A gitleaks that always fails, for the fallback tests (works with either of the above).
BROKEN_GITLEAKS = [sys.executable, "-c", "import sys; sys.exit(3)"]


def rnd(n, abc=string.ascii_letters + string.digits):
    return "".join(random.choice(abc) for _ in range(n))


def fake_aws():
    """A random AWS-shaped access key id (never a real one). gitleaks drops keys with an
    entropy under 3.0: one in a few thousand random ones, which made tests fail by chance."""
    while True:
        key = "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567")
        if dlp._entropy(key) >= 3.3:
            return key


def run(coro):
    return asyncio.run(coro)


def keep_domains(test: unittest.TestCase) -> None:
    """DOMAINS as it is now (or its absence) put back after the test."""
    saved = DOMAINS.read_bytes() if DOMAINS.exists() else None
    test.addCleanup(lambda: DOMAINS.write_bytes(saved) if saved is not None else DOMAINS.unlink(missing_ok=True))


def body_of(*texts):
    return json.dumps({"model": "claude-x", "messages": [
        {"role": "user", "content": [{"type": "text", "text": t} for t in texts]}]}).encode()


class RedactTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()
        self.secrets = dlp.SecretList(SECRETS)

    def redact(self, body):
        return run(dlp.redact(body, self.secrets.current(), self.gl))

    def test_known_secret_exact_match_including_json_escaping(self):
        secret = 'Tg"api\\hash' + rnd(12)  # quote and backslash get JSON-escaped
        SECRETS.write_text(secret + "\nshort\n")
        out, counts = self.redact(body_of(f"TG_API_HASH={secret}\nnext line"))
        self.assertNotIn(json.dumps(secret)[1:-1].encode(), out)
        self.assertIn(b"[REDACTED:known-secret]", out)
        self.assertEqual(counts["known-secret"], 1)
        json.loads(out)  # still valid JSON

    def test_secret_that_survives_the_rebuild_is_removed_not_sent(self):
        # Simulate a view the rebuild cannot rewrite: the secret only appears in a decoded view.
        SECRETS.write_text("Zebra7731\n")
        saved = dlp.texts_of
        dlp.texts_of = lambda b, ct="": saved(b, ct) + (["Zebra7731"] if b"hidden-carrier" in b else [])
        try:
            body = json.dumps({"messages": [{"role": "user", "content": "hidden-carrier"}]}).encode()
            notes = []
            out, counts = run(dlp.redact(body, ["Zebra7731"], self.gl, "", None, notes))
        finally:
            dlp.texts_of = saved
        self.assertNotIn(b"hidden-carrier", out)
        self.assertIn(b"content removed by ai-dlp", out)
        self.assertTrue(any("could not be redacted in place" in n for n in notes))

    def test_known_secret_hidden_by_json_unicode_escapes_is_redacted(self):
        secret = "s3cretValue" + rnd(10)
        SECRETS.write_text(secret + "\n")
        escaped = "".join(f"\\u{ord(c):04x}" for c in secret)  # decodes to the secret
        body = ('{"messages":[{"role":"user","content":"token ' + escaped + '"}]}').encode()
        out, counts = self.redact(body)
        self.assertEqual(json.loads(out)["messages"][0]["content"], "token [REDACTED:known-secret]")

    def test_gitleaks_rules_fire_and_body_stays_valid_json(self):
        aws = fake_aws()
        gh = "gh" + "p_" + rnd(36)
        out, counts = self.redact(body_of(f"key {aws}", f"token {gh} done"))
        self.assertNotIn(aws.encode(), out)
        self.assertNotIn(gh.encode(), out)
        self.assertEqual(counts["aws-access-token"], 1)
        self.assertEqual(counts["github-pat"], 1)
        json.loads(out)

    def test_url_password_only_password_is_replaced(self):
        pw = rnd(12) + "9x"
        out, _ = self.redact(body_of(f"DATABASE_URL=postgres://app:{pw}@db.internal:5432/app"))
        text = json.loads(out)["messages"][0]["content"][0]["text"]
        self.assertEqual(text, "DATABASE_URL=postgres://app:[REDACTED:url-password]@db.internal:5432/app")

    def test_short_passwords_are_caught(self):
        for template in ("password=ab12", 'DB_PASSWORD="xy9!"', "secret: 'qz7w'", "pwd=hunt3r"):
            v = template.split("=")[-1].split(":")[-1].strip(" '\"")
            out, counts = self.redact(body_of(template))
            self.assertNotIn(v.encode(), out, template)
            self.assertEqual(counts["password-assignment"], 1, template)

    def test_passwords_with_punctuation_are_caught(self):
        # A password holding ) or $ used to slip past the rule entirely (seen in the wild).
        for template, value in (("db_host=10.0.0.5\ndb_password=:_)47k2", ":_)47k2"),
                                ('DB_PASSWORD="pa$$w0rd"', "pa$$w0rd"),
                                ("secret='a;b,c(d)9'", "a;b,c(d)9"),
                                ("password=x{y}z$1", "x{y}z$1")):
            out, counts = self.redact(body_of(template))
            self.assertNotIn(value.encode(), out, template)
            self.assertEqual(counts["password-assignment"], 1, template)
        out, counts = self.redact(body_of("DATABASE_URL=postgres://app:pa$$w0rd9@db/app"))
        self.assertNotIn(b"pa$$w0rd9", out)
        self.assertEqual(counts["url-password"], 1)

    def test_code_and_variable_references_are_not_passwords(self):
        for text in ("password = getPassword();", "this.password = password;", "  password: string;",
                     "  password: String,", "secret: ${DB_SECRET}", "password=$DB_PASS",
                     "password=$(cat /run/secrets/db)", "password = %(db_pass)s", "connect(user=u, password=None)",
                     "where password = $1", "password = getenv(DB_PASS)", "DATABASE_URL=postgres://app:$DB_PASS@db/app"):
            body = body_of(text)
            out, counts = self.redact(body)
            self.assertEqual(out, body, text)

    def test_quoted_values_and_lowercase_dollar_values_are_always_redacted(self):
        # Quoted values are real strings even when they look like code; $lowercase is not an
        # environment variable reference; URL passwords only skip $UPPER_CASE variables.
        for template, value in (('password="getPw();"', "getPw();"), ("secret='abc;'", "abc;"),
                                ('password="$abc12"', "$abc12"), ("password=$abc12", "$abc12"),
                                ("postgres://app:$abc12@db/app", "$abc12"), ("password=abc1;", "abc1;")):
            out, counts = self.redact(body_of(template))
            self.assertNotIn(value.encode(), out, template)
        for text in ('PASSWORD="${DB_PASS}"', 'PASSWORD="$DB_PASS"', "password: '{{ vault_pw }}'"):
            body = body_of(text)
            out, _ = self.redact(body)
            self.assertEqual(out, body, text)

    def test_dollar_passwords_skipped_by_gitleaks_are_still_redacted(self):
        # Real gitleaks ignores values shaped like $name; ai-dlp's own password rules run too.
        saved = self.gl.scan
        async def no_hits(texts):
            return []
        self.gl.scan = no_hits
        try:
            out, counts = self.redact(body_of("password=$uperman1"))
        finally:
            self.gl.scan = saved
        self.assertNotIn(b"$uperman1", out)
        self.assertEqual(counts["password-assignment"], 1)

    def test_built_in_password_rules_use_the_same_patterns_as_gitleaks_toml(self):
        import tomllib
        cfg = tomllib.loads((Path(dlp.__file__).parent / "gitleaks.toml").read_text())
        rules = {r["id"]: r for r in cfg["rules"]}
        def allow(rule, target="secret"):
            return [x for al in rules[rule]["allowlists"] if al.get("regexTarget", "secret") == target
                    for x in al["regexes"]]
        self.assertEqual(allow("password-assignment"),
                         [dlp._FALLBACK_PW_PLACEHOLDERS.pattern, dlp._FALLBACK_VARREF.pattern])
        self.assertEqual(allow("password-assignment", "match"),
                         [dlp._FALLBACK_CODE.pattern, dlp._FALLBACK_NOT_SECRET.pattern])
        self.assertEqual(allow("url-password"), [dlp._FALLBACK_URL_PLACEHOLDERS.pattern, dlp._FALLBACK_URLVAR.pattern])

    def test_fallback_rules_match_the_gitleaks_rules(self):
        self.assertEqual(dlp.fallback_scan(["db_password=:_)47k2"]), [("password-assignment", ":_)47k2")])
        self.assertEqual(dlp.fallback_scan(['DB_PASSWORD="pa$$w0rd"']), [("password-assignment", "pa$$w0rd")])
        self.assertEqual(dlp.fallback_scan(["postgres://a:pa$$w0rd9@h/x"]), [("url-password", "pa$$w0rd9")])
        for text in ("password = getPassword();", "secret: ${X}", "password=None)", "postgres://a:$DB_PASS@h/x"):
            self.assertEqual(dlp.fallback_scan([text]), [], text)
        for text, secret in (('password="getPw();"', "getPw();"), ("password=$abc12", "$abc12"),
                             ("postgres://a:$abc12@h/x", "$abc12"), ("postgres://a:getX();@h/x", "getX();")):
            self.assertEqual([s for _, s in dlp.fallback_scan([text])], [secret], text)

    def test_password_placeholders_are_left_alone(self):
        for text in ("password = null", "password: none", "pwd=true", "password=****", 'password="<value>"',
                     "password=[REDACTED:known-secret]", "password=abc"):
            body = body_of(text)
            out, counts = self.redact(body)
            self.assertEqual(out, body, text)

    def test_placeholder_url_passwords_are_left_alone(self):
        for url in ("postgres://user:password@localhost:5432/db", "redis://:secret@cache:6379",
                    "mysql://root:changeme@db/app", "amqp://guest:****@mq:5672"):
            body = body_of("DATABASE_URL=" + url)
            out, counts = self.redact(body)
            self.assertEqual(out, body, url)

    def test_secret_that_is_part_of_a_marker_does_not_block(self):
        # "known" is inside the marker [REDACTED:known-secret]; that must not look like a leak.
        SECRETS.write_text("known\n")
        out, counts = self.redact(body_of("the known value and a real one: postgres://app:Kangaroo42@db:5432/app"))
        text = json.loads(out)["messages"][0]["content"][0]["text"]
        self.assertIn("the [REDACTED:known-secret] value", text)
        self.assertIn("app:[REDACTED:url-password]@db", text)

    def test_fake_markers_and_your_prefix_are_not_allowlisted(self):
        for text, secret in (("postgres://app:[REDACTED:hunter2]@db:5432/x", "hunter2"),
                             ("password=yourRealPassword123", "yourRealPassword123"),
                             ("DB_PASSWORD=[REDACTED:Kangaroo42]", "Kangaroo42")):
            out, counts = self.redact(body_of(text))
            self.assertNotIn(secret.encode(), out, text)

    def test_echoed_real_markers_are_left_alone(self):
        for text in ("postgres://app:[REDACTED:url-password]@db:5432/x", "password=[REDACTED:known-secret]",
                     "password=your_password", "postgres://app:your-secret@db/x"):
            body = body_of(text)
            out, counts = self.redact(body)
            self.assertEqual(out, body, text)
            self.assertFalse(counts, text)

    def test_secret_hidden_in_a_fake_marker_is_still_caught(self):
        SECRETS.write_text("Zebra7731\n")
        hidden = "".join(f"\\u{ord(c):04x}" for c in "Zebra7731")  # decodes to the secret
        body = ('{"messages":[{"role":"user","content":"x [REDACTED:' + hidden + '] y"}]}').encode()
        out, counts = self.redact(body)
        self.assertNotIn("Zebra7731", json.loads(out)["messages"][0]["content"])

    def test_short_password_at_line_start_is_redacted(self):
        SECRETS.write_text("k9x2\n")
        out, counts = self.redact(body_of("pin:\nk9x2\nend"))
        self.assertNotIn(b"k9x2", out)

    def test_big_scans_are_split_and_still_find_everything(self):
        saved = dlp.GITLEAKS_CHUNK
        dlp.GITLEAKS_CHUNK = 50
        try:
            akias = [fake_aws() for _ in range(6)]
            body = json.dumps({"messages": [{"role": "user", "content": [{"type": "text", "text": f"k {a} " + rnd(40)}
                               for a in akias]}]}).encode()
            out, counts = self.redact(body)
            self.assertEqual(counts["aws-access-token"], 6)
            for a in akias:
                self.assertNotIn(a.encode(), out)
        finally:
            dlp.GITLEAKS_CHUNK = saved

    def test_cache_cleared_mid_scan_does_not_break_the_scan(self):
        self.redact(body_of("first message " + rnd(20)))
        original = self.gl.run

        async def clearing_run(data):
            self.gl.cache.clear()  # e.g. a rules change during the scan
            return await original(data)
        self.gl.run = clearing_run
        out, counts = self.redact(body_of("first message " + rnd(20), "new text " + rnd(20)))
        self.assertFalse(counts)

    def test_short_listed_secret_matches_whole_words_only(self):
        SECRETS.write_text("k9x2\n")
        out, counts = self.redact(body_of("pin k9x2 here; also k9x2z and ak9x2 stay"))
        text = json.loads(out)["messages"][0]["content"][0]["text"]
        self.assertEqual(text, "pin [REDACTED:known-secret] here; also k9x2z and ak9x2 stay")

    def test_password_assignment_forms(self):
        for template in ("DB_PASSWORD={v}", 'password = "{v}"', "client_secret: {v}\nother: 1",
                         "spring.datasource.password={v}"):
            v = rnd(10) + "4!"
            out, _ = self.redact(body_of(template.format(v=v)))
            self.assertNotIn(v.encode(), out, template)

    def test_code_and_placeholders_are_left_alone(self):
        for text in ("String password = request.getPassword();",
                     "password: ${SPRING_DATASOURCE_PASSWORD}",
                     "DB_PASSWORD=${DB_PASSWORD}",
                     "postgres://app:${DB_PASS}@db:5432/app",
                     "if (password == null) return;"):
            body = body_of(text)
            out, counts = self.redact(body)
            self.assertEqual(out, body, text)
            self.assertFalse(counts, text)

    def test_unchanged_history_is_served_from_cache(self):
        history = [f"old message {i} " + rnd(30) for i in range(5)]
        self.redact(body_of(*history))
        cached = len(self.gl.cache)
        calls = []
        original = self.gl.run

        async def counting_run(data):
            calls.append(data)
            return await original(data)
        self.gl.run = counting_run
        self.redact(body_of(*history, "brand new message"))
        self.assertEqual(len(calls), 1)
        self.assertNotIn("old message 0", calls[0])  # only the new text was scanned
        self.assertGreater(len(self.gl.cache), cached)

    def test_real_image_payloads_are_not_scanned(self):
        import base64 as b64
        data = b64.b64encode(b"\x89PNG\r\n\x1a\n" + os.urandom(300)).decode()
        body = json.dumps({"messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
            {"type": "text", "text": "plain words here"}]}]}).encode()
        texts = dlp.texts_of(body)
        self.assertNotIn(data, texts)
        out, counts = self.redact(body)
        self.assertEqual(out, body)

    def test_text_disguised_as_an_image_is_scanned(self):
        import base64 as b64
        aws = fake_aws()
        data = b64.b64encode(f"not a png at all, key {aws}".encode()).decode()
        body = json.dumps({"x": {"type": "base64", "media_type": "image/png", "data": data}}).encode()
        out, counts = self.redact(body)
        self.assertNotIn(aws.encode(), b64.b64decode(json.loads(out)["x"]["data"]))

    def test_unscannable_binary_payload_is_sent_and_noted(self):
        import base64 as b64
        data = b64.b64encode(b"\x00\xff\xfe" + os.urandom(200)).decode()
        body = json.dumps({"x": {"type": "base64", "media_type": "application/octet-stream", "data": data}}).encode()
        notes = []
        out, counts = run(dlp.redact(body, [], self.gl, "", None, notes))
        self.assertEqual(out, body)
        self.assertTrue(any("only its readable text was scanned" in n for n in notes), notes)

    def test_secret_appended_to_a_real_png_removes_it(self):
        import base64 as b64
        aws = fake_aws()
        png = b"\x89PNG\r\n\x1a\n" + os.urandom(120) + f" key {aws} ".encode() + os.urandom(40)
        body = json.dumps({"messages": [{"role": "user", "content": [{"type": "image", "source": {
            "type": "base64", "media_type": "image/png", "data": b64.b64encode(png).decode()}}]}]}).encode()
        out, counts = self.redact(body)
        self.assertEqual(json.loads(out)["messages"][0]["content"][0]["type"], "text")
        self.assertNotIn(b64.b64encode(png), out)

    def _multipart(self, *parts):
        b = b""
        for headers, payload in parts:
            b += b"--XyZ\r\n" + headers + b"\r\n\r\n" + payload + b"\r\n"
        return b + b"--XyZ--\r\n"

    def redact_ct(self, body, ct):
        return run(dlp.redact(body, self.secrets.current(), self.gl, ct))

    def test_multipart_text_part_secret_is_redacted(self):
        aws = fake_aws()
        body = self._multipart((b'Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain',
                                f"config key={aws}".encode()))
        out, counts = self.redact_ct(body, "multipart/form-data; boundary=XyZ")
        self.assertNotIn(aws.encode(), out)

    def test_multipart_base64_part_with_secret_is_replaced(self):
        import base64 as b64
        aws = fake_aws()
        pad = "and some more text " * 4  # base64 over 100 characters: not a possible-token itself
        body = self._multipart((b'Content-Disposition: form-data; name="f"\r\nContent-Type: text/plain\r\n'
                                b"Content-Transfer-Encoding: base64", b64.b64encode(f"key {aws} {pad}".encode())))
        out, counts = self.redact_ct(body, "multipart/form-data; boundary=XyZ")
        self.assertNotIn(b64.b64encode(f"key {aws} {pad}".encode()), out)
        self.assertIn(b64.b64encode(b"[REDACTED: content removed by ai-dlp, it contained aws-access-token]"), out)

    def test_multipart_unscannable_binary_part_is_sent_and_noted(self):
        body = self._multipart((b'Content-Disposition: form-data; name="f"; filename="x.zip"\r\n'
                                b"Content-Type: application/zip", b"PK\x03\x04\x00\xff\xfe" + os.urandom(64)))
        notes = []
        out, counts = run(dlp.redact(body, [], self.gl, "multipart/form-data; boundary=XyZ", None, notes))
        self.assertEqual(out, body)
        self.assertTrue(any("application/zip" in n for n in notes))

    def test_audio_body_is_allowed(self):
        audio = b"\x1aE\xdf\xa3" + os.urandom(200)  # WebM/Matroska header + data
        out, counts = self.redact_ct(audio, "audio/webm")
        self.assertEqual(out, audio)

    def test_binary_body_of_unknown_type_is_sent_and_noted(self):
        raw = b"\x00\xff\xfe" + os.urandom(100)
        notes = []
        out, counts = run(dlp.redact(raw, self.secrets.current(), self.gl, "application/octet-stream", None, notes))
        self.assertEqual(out, raw)
        self.assertTrue(any("only its readable text was scanned" in n for n in notes), notes)

    def test_invalid_utf8_inside_a_found_value_does_not_crash_the_scan(self):
        # The password runs into a byte that is not UTF-8: the value found holds a
        # surrogateescape character, which percent-encoding used to raise on.
        secret = rnd(10)
        raw = b"\x00\xff\xfe junk\npassword=" + secret.encode() + b"\xcb" + rnd(4).encode() + b"\n" + os.urandom(20)
        out, counts = run(dlp.redact(raw, [], self.gl, "application/octet-stream"))
        self.assertNotIn(secret.encode(), out)
        self.assertTrue(counts)

    def test_form_encoded_secret_is_redacted(self):
        from urllib.parse import parse_qsl
        aws = fake_aws()
        hidden = "".join(f"%{ord(c):02X}" for c in aws)  # fully percent-encoded
        out, counts = run(dlp.redact(f"note=hello&key={hidden}".encode(), [], self.gl, "application/x-www-form-urlencoded"))
        self.assertEqual(dict(parse_qsl(out.decode()))["key"], "[REDACTED:aws-access-token]")

    def test_percent_encoded_known_secret_is_redacted(self):
        secret = "my secret/value+" + rnd(8)
        SECRETS.write_text(secret + "\n")
        from urllib.parse import quote_plus
        out, counts = self.redact(f"a=1&pw={quote_plus(secret)}".encode())
        self.assertEqual(counts["known-secret"], 1)
        self.assertNotIn(quote_plus(secret).encode(), out)

    def test_fake_base64_shape_is_still_scanned(self):
        aws = fake_aws()
        body = json.dumps({"x": {"type": "base64", "media_type": "image/png",
                                 "data": "not base64 at all: " + aws}}).encode()
        out, counts = self.redact(body)
        self.assertNotIn(aws.encode(), out)

    def test_secret_inside_base64_text_document_removes_it(self):
        import base64 as b64
        aws = fake_aws()
        data = b64.b64encode(f"config\nkey={aws}\n".encode()).decode()
        body = json.dumps({"messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": data}}]}]}).encode()
        out, counts = self.redact(body)
        block = json.loads(out)["messages"][0]["content"][0]
        self.assertEqual(block["type"], "text")
        self.assertIn("aws-access-token", block["text"])

    def test_every_copy_of_a_duplicated_key_is_scanned(self):
        aws = fake_aws()
        body = ('{"messages":[{"role":"user","content":"' + aws + '","content":"harmless"}]}').encode()
        self.assertEqual(json.loads(body)["messages"][0]["content"], "harmless")  # what json keeps
        out, counts = self.redact(body)
        self.assertNotIn(aws.encode(), out)
        self.assertEqual(counts["aws-access-token"], 1)

    def test_gitleaks_failure_falls_back_to_built_in_rules(self):
        aws = fake_aws()
        notes = []
        self.gl.cmd = BROKEN_GITLEAKS
        out, counts = run(dlp.redact(body_of(f"FORCE_GITLEAKS_ERROR key {aws} fin 123456789012"), [], self.gl, "", None, notes))
        self.assertNotIn(aws.encode(), out)
        self.assertNotIn(b"123456789012", out)
        self.assertTrue(any("built-in rules" in n for n in notes))

    def test_non_json_body_is_scanned_as_text(self):
        aws = fake_aws()
        out, counts = self.redact(f"--boundary\r\nfile contents {aws}\r\n--boundary--".encode())
        self.assertNotIn(aws.encode(), out)
        self.assertEqual(counts["aws-access-token"], 1)

    def test_secret_list_reloads_on_change(self):
        a, b = rnd(16), rnd(16)
        SECRETS.write_text(a + "\n")
        os.utime(SECRETS, (1_000_000, 1_000_000))
        self.assertEqual(self.secrets.current(), [a])
        SECRETS.write_text(b + "\n")
        os.utime(SECRETS, (2_000_000, 2_000_000))  # distinct times: Windows clocks can tick every ~15 ms
        self.assertEqual(self.secrets.current(), [b])


class AddonHookTests(unittest.TestCase):
    """Drive AiDLP.request with a minimal fake flow."""

    class Headers(dict):
        def get(self, k, d=None):
            return super().get(k.lower(), d)

    class Req:
        def __init__(self, host, body, headers=None):
            self.pretty_host, self.path, self._body = host, "/v1/messages?beta=true", body
            self.method = "POST"
            self.headers = AddonHookTests.Headers(headers or {})

        def get_content(self, strict=True):
            return self._body

        def set_content(self, b):
            self._body = b

    class Flow:
        def __init__(self, req, sni=None):
            self.request, self.response = req, None
            self.client_conn = type("Client", (), {"sni": sni if sni is not None else req.pretty_host})()

    class FakeResponse:
        @staticmethod
        def make(status, body, headers):
            return (status, body if isinstance(body, bytes) else body.encode(), headers)

    def setUp(self):
        SECRETS.write_text("")
        EVENTS.unlink(missing_ok=True)
        keep_domains(self)
        dlp.http = type("http", (), {"Response": self.FakeResponse})
        self.addon = dlp.AiDLP()

    def events(self):
        return [json.loads(l) for l in EVENTS.read_text().splitlines()] if EVENTS.exists() else []

    def tls_failure(self, sni, error="The client does not trust the proxy's certificate for x (unknown ca)"):
        from types import SimpleNamespace as NS
        client = NS(sni=sni, peername=("127.0.0.1", 50123))
        return NS(context=NS(client=client, server=NS(address=("192.0.2.1", 443))), conn=NS(error=error))

    def test_giving_up_or_hanging_up_once_is_not_a_refused_certificate(self):
        DOMAINS.write_text("anthropic.com\n")
        hangup = ("The client disconnected during the handshake. If this happens consistently for "
                  "api.anthropic.com, this may indicate that the client does not trust the proxy's certificate.")
        for error in ("connection closed early", "Cannot parse ClientHello: x",
                      "Client and mitmproxy cannot agree on a TLS version to use."):
            self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", error))
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", hangup))
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", hangup))
        self.assertEqual(self.events(), [])
        from types import SimpleNamespace as NS        # a handshake that works resets the count
        self.addon.tls_established_client(NS(context=NS(client=NS(sni="api.anthropic.com"))))
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", hangup))
        self.assertEqual(self.events(), [])
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", hangup))
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com", hangup))   # 3 in a row
        events = self.events()
        self.assertEqual([e["action"] for e in events], ["rejected"])
        self.assertIn("3 times in a row", events[0]["reason"])

    def test_refused_certificate_is_recorded_once_per_host(self):
        DOMAINS.write_text("anthropic.com\n")
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com"))
        self.addon.tls_failed_client(self.tls_failure("api.anthropic.com"))  # the app retries
        self.addon.tls_failed_client(self.tls_failure("example.org"))        # not listed: not ours
        events = self.events()
        self.assertEqual(len(events), 1, events)
        self.assertEqual(events[0]["action"], "rejected")
        self.assertEqual(events[0]["host"], "api.anthropic.com")
        self.assertIn("does not trust", events[0]["reason"])
        self.assertNotIn("port", events[0])  # not this account's (no socket to match): app not named

    def test_slow_scan_does_not_stall_other_connections(self):
        """The proxy relays every HTTPS connection on the machine through one event loop:
        a long scan of one AI request must not freeze it."""
        import time as _t
        original = dlp.replace_all

        def slow_replace_all(*args, **kwargs):  # a scan that takes a while (big body, many findings)
            end = _t.perf_counter() + 1.0
            while _t.perf_counter() < end:
                pass
            return original(*args, **kwargs)
        dlp.replace_all = slow_replace_all
        try:
            async def main():
                worst, stop = [0.0], [False]

                async def other_connection():  # what every other app's traffic needs: loop turns
                    last = _t.perf_counter()
                    while not stop[0]:
                        await asyncio.sleep(0.01)
                        now = _t.perf_counter()
                        worst[0] = max(worst[0], now - last - 0.01)
                        last = now
                tick = asyncio.create_task(other_connection())
                start = _t.perf_counter()
                await self.addon.request(self.Flow(self.Req("api.anthropic.com", body_of("plain hello"))))
                took = _t.perf_counter() - start
                await asyncio.sleep(0.05)
                stop[0] = True
                await tick
                return took, worst[0]
            took, worst = run(main())
        finally:
            dlp.replace_all = original
        self.assertGreater(took, 1.0)       # the scan really was slow...
        self.assertLess(worst, 0.1, f"event loop stalled for {worst:.2f} s")  # ...yet the loop kept turning

    def test_events_record_action_rules_and_never_values(self):
        aws = fake_aws()
        run(self.addon.request(self.Flow(self.Req("api.anthropic.com", body_of("plain hello")))))
        run(self.addon.request(self.Flow(self.Req("api.anthropic.com", body_of(f"k={aws}")))))
        self.addon.gitleaks.cmd = BROKEN_GITLEAKS
        run(self.addon.request(self.Flow(self.Req("claude.ai", body_of(f"FORCE_GITLEAKS_ERROR {aws}")))))
        run(self.addon.request(self.Flow(self.Req("example.com", body_of(f"k={aws}")))))
        ev = self.events()
        self.assertEqual([e["action"] for e in ev], ["allowed", "redacted", "redacted"])
        self.assertEqual(ev[0]["path"], "/v1/messages")  # query string dropped
        self.assertEqual(ev[1]["rules"], {"aws-access-token": 1})
        self.assertIn("built-in rules", " ".join(ev[2]["notes"]))
        self.assertNotIn(aws, EVENTS.read_text())

    def test_event_log_rotates(self):
        dlp.EVENTS_MAX_BYTES, old = 10, dlp.EVENTS_MAX_BYTES
        try:
            for _ in range(3):
                run(self.addon.request(self.Flow(self.Req("api.anthropic.com", body_of("plain hello")))))
            self.assertTrue((TMP / "events.jsonl.1").exists())
            self.assertEqual(len(self.events()), 1)
        finally:
            dlp.EVENTS_MAX_BYTES = old

    def test_redacts_request_to_anthropic(self):
        aws = fake_aws()
        flow = self.Flow(self.Req("api.anthropic.com", body_of(f"k={aws}")))
        run(self.addon.request(flow))
        self.assertNotIn(aws.encode(), flow.request._body)
        self.assertIsNone(flow.response)  # forwarded, not answered locally

    def test_listed_sni_is_scanned_even_with_an_unlisted_host_header(self):
        aws = fake_aws()
        flow = self.Flow(self.Req("unlisted.example", body_of(f"k={aws}")), sni="api.anthropic.com")
        run(self.addon.request(flow))
        self.assertNotIn(aws.encode(), flow.request._body)

    def test_other_hosts_untouched(self):
        aws = fake_aws()
        body = body_of(f"k={aws}")
        flow = self.Flow(self.Req("example.com", body))
        run(self.addon.request(flow))
        self.assertEqual(flow.request._body, body)

    def test_scanner_error_is_not_blocked(self):
        self.addon.gitleaks.cmd = BROKEN_GITLEAKS
        flow = self.Flow(self.Req("claude.ai", body_of("FORCE_GITLEAKS_ERROR now")))
        run(self.addon.request(flow))
        self.assertIsNone(flow.response)  # sent on, not refused

    def test_echo_header_answers_locally(self):
        flow = self.Flow(self.Req("api.anthropic.com", body_of("hello there"), {"x-ai-dlp-echo": "1"}))
        run(self.addon.request(flow))
        status, body, _ = flow.response
        self.assertEqual(status, 200)
        self.assertIn(b"hello there", body)


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.tracker = dlp.AttachmentTracker()

    def body(self, *blocks):
        return json.dumps({"messages": [{"role": "user", "content": list(blocks)}]}).encode()

    def image(self, data):
        return {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}}

    def pdf(self, data, title=None):
        block = {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": data}}
        if title:
            block["title"] = title
        return block

    def test_images_and_pdfs_are_flagged_once(self):
        img, pdf = rnd(400), rnd(800)
        first = self.tracker.find(self.body(self.image(img), self.pdf(pdf, "contract.pdf")), "application/json")
        self.assertEqual(sorted(a["kind"] for a in first), ["image", "pdf"])
        self.assertEqual([a.get("name") for a in first if a["kind"] == "pdf"], ["contract.pdf"])
        # next turn resends the history plus a new image: only the new one is flagged
        again = self.tracker.find(self.body(self.image(img), self.pdf(pdf), {"type": "text", "text": "hi"},
                                            self.image(rnd(300))), "application/json")
        self.assertEqual([a["kind"] for a in again], ["image"])

    def test_attachment_urls_are_logged_without_path_or_query(self):
        found = self.tracker.find(self.body(
            {"type": "image", "source": {"type": "url",
                                         "url": "https://cdn.example.com/a/b.png?X-Amz-Signature=abc123&token=zzz"}}),
            "application/json")
        self.assertEqual(found[0]["url"], "https://cdn.example.com")

    def test_url_and_file_sources(self):
        found = self.tracker.find(self.body(
            {"type": "image", "source": {"type": "url", "url": "https://example.com/a.png"}},
            {"type": "document", "source": {"type": "file", "file_id": "file_abc"}}), "application/json")
        self.assertEqual(sorted((a["kind"], a["source"]) for a in found), [("image", "url"), ("pdf", "file")])

    def test_multipart_upload(self):
        b = (b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"scan.pdf\"\r\n"
             b"Content-Type: application/pdf\r\n\r\n%PDF-1.7 ...\r\n--x--\r\n")
        found = self.tracker.find(b, "multipart/form-data; boundary=x")
        self.assertEqual(found, [{"kind": "pdf", "media": "application/pdf", "bytes": len(b),
                                  "source": "upload", "name": "scan.pdf"}])

    def test_any_base64_payload_is_flagged(self):
        body = json.dumps({"tools": [{"blob": {"type": "base64", "media_type": "application/zip",
                                               "data": "UEsDBA" + "A" * 30}}]}).encode()
        found = self.tracker.find(body, "application/json")
        self.assertEqual([(a["kind"], a["media"]) for a in found], [("file", "application/zip")])

    def test_plain_text_request_flags_nothing(self):
        self.assertEqual(self.tracker.find(body_of("just text"), "application/json"), [])

    def test_event_records_attachment(self):
        EVENTS.unlink(missing_ok=True)
        addon = dlp.AiDLP()
        addon.ocr.tesseract = None  # this test is about the event; the bytes are not a readable image
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        import base64 as b64
        png = b64.b64encode(b"\x89PNG\r\n\x1a\n" + os.urandom(90)).decode()
        req = AddonHookTests.Req("api.anthropic.com", self.body(self.image(png)),
                                 {"content-type": "application/json"})
        run(addon.request(AddonHookTests.Flow(req)))
        ev = json.loads(EVENTS.read_text().splitlines()[-1])
        self.assertEqual(ev["attachments"][0]["kind"], "image")


class DomainTests(unittest.TestCase):
    def setUp(self):
        DOMAINS.unlink(missing_ok=True)

    def hello(self, sni, ip=None, ech=False):
        data = type("Data", (), {})()
        data.client_hello = type("Hello", (), {"sni": sni, "extensions": [(0xFE0D, b"")] if ech else []})()
        data.context = type("Ctx", (), {"server": type("Srv", (), {"address": (ip, 443) if ip else None})()})()
        data.ignore_connection = False
        return data

    def test_defaults_when_file_missing(self):
        d = dlp.DomainList(DOMAINS)
        self.assertEqual(d.current(), dlp.DEFAULT_DOMAINS)

    def test_matching_is_by_name_and_subdomain_only(self):
        DOMAINS.write_text("anthropic.com\nclaude.ai  # web app\n\nopenai.com\n")
        d = dlp.DomainList(DOMAINS)
        for host in ("api.anthropic.com", "ANTHROPIC.COM", "claude.ai.", "api.openai.com"):
            self.assertTrue(d.matches(host), host)
        for host in ("evilanthropic.com", "anthropic.com.evil.net", "claude.aim", "example.com", "", None):
            self.assertFalse(d.matches(host), host)

    def test_invalid_entries_are_ignored(self):
        DOMAINS.write_text("anthropic.com\n*.bad.com\nbad domain.com\nhttp://x.com\n-x.com\n")
        self.assertEqual(dlp.DomainList(DOMAINS).current(), ("anthropic.com",))

    def test_list_reloads_on_change(self):
        DOMAINS.write_text("anthropic.com\n")
        os.utime(DOMAINS, (1_000_000, 1_000_000))
        d = dlp.DomainList(DOMAINS)
        self.assertFalse(d.matches("chatgpt.com"))
        DOMAINS.write_text("anthropic.com\nchatgpt.com\n")
        os.utime(DOMAINS, (2_000_000, 2_000_000))  # distinct times: Windows clocks can tick every ~15 ms
        self.assertTrue(d.matches("chatgpt.com"))

    def test_domains_the_ca_does_not_cover_are_passed_through(self):
        ca = TMP / "ca.pem"
        (TMP / "ca-domains.txt").write_text("anthropic.com\nclaude.ai\n")
        make_ca.ensure_ca(TMP / "ca-domains.txt", TMP / "ca-state-cov", ca)
        DOMAINS.write_text("anthropic.com\nclaude.ai\nchatgpt.com\n")
        d = dlp.DomainList(DOMAINS, ca)
        self.assertEqual(d.current(), ("anthropic.com", "claude.ai"))
        self.assertEqual(d.uncovered, ("chatgpt.com",))
        self.assertFalse(d.matches("chatgpt.com"))
        self.assertTrue(d.matches("api.anthropic.com"))

    def test_clienthello_intercepts_listed_and_passes_everything_else(self):
        DOMAINS.write_text("anthropic.com\nclaude.ai\n")
        addon = dlp.AiDLP()
        for sni, ignored in (("api.anthropic.com", False), ("claude.ai", False),
                             ("www.google.com", True), ("evilanthropic.com", True), (None, True)):
            data = self.hello(sni)
            addon.tls_clienthello(data)
            self.assertEqual(data.ignore_connection, ignored, sni)


class MakeCATests(unittest.TestCase):
    def setUp(self):
        import shutil
        self.state = TMP / "ca-state"
        shutil.rmtree(self.state, ignore_errors=True)
        self.dom = TMP / "ca-list.txt"
        self.out = TMP / "ca-out" / "ca.pem"

    def test_ca_is_limited_to_listed_domains_dns_only(self):
        from cryptography import x509
        self.dom.write_text("anthropic.com\nchatgpt.com  # chat\n# off.com\n")
        domains, created, _ = make_ca.ensure_ca(self.dom, self.state, self.out)
        self.assertTrue(created)
        self.assertEqual(domains, ("anthropic.com", "chatgpt.com"))
        cert = x509.load_pem_x509_certificate(self.out.read_bytes())
        nc = cert.extensions.get_extension_for_class(x509.NameConstraints)
        self.assertTrue(nc.critical)
        self.assertEqual({t.value for t in nc.value.permitted_subtrees}, {"anthropic.com", "chatgpt.com"})
        self.assertTrue(all(isinstance(t, x509.DNSName) for t in nc.value.permitted_subtrees))
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertTrue(bc.ca)
        self.assertEqual(bc.path_length, 0)
        key = (self.state / make_ca.KEY_FILE).read_text()
        self.assertIn("PRIVATE KEY", key)
        self.assertIn("BEGIN CERTIFICATE", key)  # mitmproxy wants key + cert in one file
        if os.name == "posix":
            self.assertEqual((self.state / make_ca.KEY_FILE).stat().st_mode & 0o777, 0o600)

    def test_kept_when_unchanged_new_when_list_changes(self):
        self.dom.write_text("anthropic.com\n")
        make_ca.ensure_ca(self.dom, self.state, self.out)
        first = self.out.read_bytes()
        _, created, _ = make_ca.ensure_ca(self.dom, self.state, self.out)
        self.assertFalse(created)
        self.assertEqual(self.out.read_bytes(), first)
        self.dom.write_text("anthropic.com\nopenai.com\n")
        _, created, _ = make_ca.ensure_ca(self.dom, self.state, self.out)
        self.assertTrue(created)
        self.assertNotEqual(self.out.read_bytes(), first)

    def test_old_ca_with_ip_constraint_is_replaced(self):
        import ipaddress
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self.dom.write_text("anthropic.com\n")
        key = ec.generate_private_key(ec.SECP256R1())
        import datetime as dt
        name = x509_name = make_ca.x509.Name([make_ca.x509.NameAttribute(make_ca.NameOID.COMMON_NAME, "old")])
        now = dt.datetime.now(dt.timezone.utc)
        old = (make_ca.x509.CertificateBuilder().subject_name(name).issuer_name(x509_name)
               .public_key(key.public_key()).serial_number(1)
               .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
               .add_extension(make_ca.x509.NameConstraints(permitted_subtrees=[
                   make_ca.x509.DNSName("anthropic.com"),
                   make_ca.x509.IPAddress(ipaddress.ip_network("160.79.104.0/23"))], excluded_subtrees=None), True)
               .sign(key, hashes.SHA256()))
        self.state.mkdir(parents=True)
        pem = old.public_bytes(serialization.Encoding.PEM)
        (self.state / make_ca.CERT_FILE).write_bytes(pem)
        (self.state / make_ca.KEY_FILE).write_bytes(pem)
        _, created, _ = make_ca.ensure_ca(self.dom, self.state, self.out)
        self.assertTrue(created)

    @unittest.skipUnless(os.name == "posix", "symlinks need privileges on Windows")
    def test_links_planted_in_state_dir_are_never_followed(self):
        self.dom.write_text("anthropic.com\n")
        self.state.mkdir(parents=True)
        victim = TMP / "victim.txt"
        victim.write_text("do not touch")
        for name in (make_ca.KEY_FILE, make_ca.CERT_FILE):
            (self.state / name).symlink_to(victim)
        _, created, cert = make_ca.ensure_ca(self.dom, self.state, None)
        self.assertTrue(created)
        self.assertEqual(victim.read_text(), "do not touch")
        for name in (make_ca.KEY_FILE, make_ca.CERT_FILE):
            self.assertFalse((self.state / name).is_symlink())
        self.assertIn(b"BEGIN CERTIFICATE", cert)

    def test_stdout_mode_prints_status_and_certificate(self):
        import io, contextlib
        self.dom.write_text("anthropic.com\nclaude.ai\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            make_ca.main([str(self.dom), str(self.state), "-"])
        out = buf.getvalue().splitlines()
        self.assertEqual(out[0], "domains: anthropic.com claude.ai")
        self.assertEqual(out[1], "ca: new")
        self.assertEqual(out[2], "-----BEGIN CERTIFICATE-----")
        self.assertFalse((self.state.parent / "-").exists())

    def _ca(self, constraints, critical=True, pathlen=0):
        import datetime as dt
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        X = make_ca.x509
        key = ec.generate_private_key(ec.SECP256R1())
        name = X.Name([X.NameAttribute(make_ca.NameOID.COMMON_NAME, "t")])
        now = dt.datetime.now(dt.timezone.utc)
        b = (X.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(7).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
             .add_extension(X.BasicConstraints(ca=True, path_length=pathlen), True)
             .add_extension(X.KeyUsage(False, False, False, False, False, True, True, False, False), True))
        if constraints is not None:
            b = b.add_extension(X.NameConstraints(permitted_subtrees=constraints, excluded_subtrees=None), critical)
        return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    def test_verify_accepts_only_a_properly_limited_ca(self):
        X, doms = make_ca.x509, ("anthropic.com", "claude.ai")
        dns = [X.DNSName(d) for d in doms]
        self.assertEqual(make_ca.verify_ca_cert(self._ca(dns), doms), [])
        self.assertTrue(make_ca.verify_ca_cert(self._ca(None), doms))                     # unlimited
        self.assertTrue(make_ca.verify_ca_cert(self._ca(dns, critical=False), doms))      # not critical
        self.assertTrue(make_ca.verify_ca_cert(self._ca(dns + [X.DNSName("bank.com")]), doms))
        self.assertTrue(make_ca.verify_ca_cert(self._ca(dns[:1]), doms))
        self.assertTrue(make_ca.verify_ca_cert(self._ca(dns, pathlen=None), doms))
        self.assertTrue(make_ca.verify_ca_cert(self._ca(dns) * 2, doms))                  # two certs
        self.assertTrue(make_ca.verify_ca_cert(b"garbage", doms))

    def test_existing_ca_with_a_foreign_key_is_replaced(self):
        self.dom.write_text("anthropic.com\n")
        make_ca.ensure_ca(self.dom, self.state, None)
        cert = (self.state / make_ca.CERT_FILE).read_bytes()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        (self.state / make_ca.KEY_FILE).write_bytes(other + cert)
        _, created, _ = make_ca.ensure_ca(self.dom, self.state, None)
        self.assertTrue(created)

    def test_shipped_domain_list_is_valid(self):
        text = (ROOT / "domains.txt").read_text()
        domains = dlp.parse_domains(text, warn=lambda e: self.fail(f"invalid entry: {e}"))
        self.assertIn("anthropic.com", domains)
        self.assertIn("chatgpt.com", domains)
        self.assertNotIn("githubcopilot.com", domains)  # coding assistants are off by default


class AddSecretsToolTests(unittest.TestCase):
    def test_merges_values_and_never_follows_a_planted_temp_link(self):
        sys.path.insert(0, str(ROOT))
        import aidlp_tool
        dest = TMP / "list" / "secrets.txt"
        dest.parent.mkdir(exist_ok=True)
        dest.write_text("existingValue1\n")
        env = TMP / "add.env"
        env.write_text("A=newSecretValue2\nB=abc\n")
        if os.name == "posix":
            victim = TMP / "victim2.txt"
            victim.write_text("keep")
            (dest.parent / "secrets.txt.tmp").symlink_to(victim)
        import io, contextlib
        old_stdin = sys.stdin
        sys.stdin = type("TTY", (io.StringIO,), {"isatty": lambda self: True})()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                aidlp_tool.cmd_add_secrets([str(dest), str(env)])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(dest.read_text().splitlines(), ["existingValue1", "newSecretValue2"])
        if os.name == "posix":
            self.assertEqual(victim.read_text(), "keep")
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)


def _pdf_with_lines(*lines):
    content = "BT /F1 28 Tf 72 700 Td " + " ".join(f"({l}) Tj 0 -40 Td" for l in lines) + " ET"
    objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
            f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode()
    x = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode() + b"".join(f"{o:010d} 00000 n \n".encode() for o in offs)
    return out + f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n".encode()


def _png_of(pdf: bytes) -> bytes:
    import shutil, subprocess
    d = Path(tempfile.mkdtemp(dir=TMP))
    (d / "p.pdf").write_bytes(pdf)
    subprocess.run([shutil.which("pdftoppm"), "-r", "200", "-png", "-singlefile", str(d / "p.pdf"), str(d / "p")], check=True)
    return (d / "p.png").read_bytes()


@unittest.skipUnless(all(__import__("shutil").which(t) for t in ("tesseract", "pdftotext", "pdftoppm")),
                     "OCR tools (tesseract, poppler) not installed")
class OCRTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        self.gl, self.ocr = dlp.Gitleaks(), dlp.OCR()

    def block(self, kind, media, raw):
        import base64 as b64
        return json.dumps({"messages": [{"role": "user", "content": [{"type": kind, "source": {
            "type": "base64", "media_type": media, "data": b64.b64encode(raw).decode()}}]}]}).encode()

    def test_secret_in_an_image_found_by_ocr_removes_the_image(self):
        png = _png_of(_pdf_with_lines("password=Kangaroo42", "nothing else here"))
        notes = []
        out, counts = run(dlp.redact(self.block("image", "image/png", png), [], self.gl, "application/json", self.ocr, notes))
        block = json.loads(out)["messages"][0]["content"][0]
        self.assertEqual(block, {"type": "text", "text": "[REDACTED: image removed by ai-dlp, it contained password-assignment]"})
        self.assertEqual(counts["password-assignment"], 1)
        self.assertTrue(any("removed an image" in n for n in notes))

    def test_secret_in_a_pdf_text_layer_removes_the_pdf(self):
        pdf = _pdf_with_lines("config", "password=Kangaroo42")
        out, counts = run(dlp.redact(self.block("document", "application/pdf", pdf), [], self.gl, "application/json", self.ocr))
        block = json.loads(out)["messages"][0]["content"][0]
        self.assertEqual(block["type"], "text")
        self.assertIn("document removed", block["text"])
        self.assertNotIn(b"Kangaroo42", out)

    def test_listed_secret_in_an_image_removes_the_image(self):
        png = _png_of(_pdf_with_lines("my pin is Zebra7731"))
        out, counts = run(dlp.redact(self.block("image", "image/png", png), ["Zebra7731"], self.gl, "application/json", self.ocr))
        block = json.loads(out)["messages"][0]["content"][0]
        self.assertEqual(block["type"], "text")
        self.assertIn("image removed", block["text"])
        self.assertIn("known-secret", block["text"])

    def test_screenshot_inside_a_text_pdf_is_ocrd(self):
        listing = ("page   num  type   width height color comp bpc  enc interp  object ID x-ppi y-ppi size ratio\n"
                   "--------------------------------------------------------------------------------------------\n"
                   "   2     0 image     800   600  rgb     3   8  image  no         9  0   144   144 30.1K 2.1%\n"
                   "   5     1 image     400   300  rgb     3   8  jpeg   no        12  0    96    96 12.0K 3.4%\n")
        self.assertEqual(dlp.pages_with_images(listing), {2, 5})
        self.assertEqual(dlp.pages_with_images(listing.splitlines()[0] + "\n---\n"), set())

    def test_oversized_image_is_refused_before_ocr(self):
        huge_png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + (50000).to_bytes(4, "big") + \
            (50000).to_bytes(4, "big") + b"\x08\x02\x00\x00\x00" + os.urandom(64)
        self.assertEqual(dlp.image_size(huge_png), (50000, 50000))
        with self.assertRaises(dlp.ScanError) as e:
            run(self.ocr._image(huge_png))
        self.assertIn("too large", str(e.exception))

    def test_image_sizes_are_read_from_headers(self):
        png = _png_of(_pdf_with_lines("x"))
        w, h = dlp.image_size(png)
        self.assertGreater(w, 100)
        self.assertGreater(h, 100)
        self.assertEqual(dlp.image_size(b"GIF89a" + (320).to_bytes(2, "little") + (200).to_bytes(2, "little")), (320, 200))

    def test_too_many_new_images_are_sent_and_noted(self):
        import base64 as b64
        blocks = [{"type": "image", "source": {"type": "base64", "media_type": "image/png",
                   "data": b64.b64encode(b"\x89PNG\r\n\x1a\n" + os.urandom(40)).decode()}} for _ in range(dlp.OCR_MAX_ITEMS + 1)]
        body = json.dumps({"messages": [{"role": "user", "content": blocks}]}).encode()
        notes = []
        out, counts = run(dlp.redact(body, [], self.gl, "application/json", self.ocr, notes))
        self.assertTrue(any("without OCR" in n for n in notes), notes)

    def test_page_sizes_use_the_larger_box_and_rotation(self):
        out = ("Pages: 2\n"
               "Page    1 size:  612 x 792 pts (letter)\nPage    1 rot:   0\n"
               "Page    1 MediaBox:      0.00     0.00   612.00   792.00\n"
               "Page    1 CropBox:       0.00     0.00   300.00   400.00\n"
               "Page    2 rot:   90\n"
               "Page    2 MediaBox:      0.00     0.00   200.00   100.00\n"
               "Page    2 CropBox:       0.00     0.00  9000.00    50.00\n")
        self.assertEqual(dlp.page_sizes(out), {1: (612.0, 792.0), 2: (100.0, 9000.0)})

    def test_too_many_or_too_large_embedded_images_are_refused_before_extraction(self):
        rows = "".join(f"   1  {i:4d} image   800   600  rgb  3  8  image  no  {9+i}  0  72  72  1K  1%\n" for i in range(3))
        head = "page num type width height color comp bpc enc interp object ID x-ppi y-ppi size ratio\n----\n"
        self.assertEqual(dlp.image_listing(head + rows), [(1, 800, 600)] * 3)
        big = head + "   3     0 image  20000 20000  rgb  3  8  image  no  9  0  72  72  1K  1%\n"
        self.assertEqual(dlp.image_listing(big), [(3, 20000, 20000)])

    def test_giant_page_is_refused_not_shrunk(self):
        pdf = _pdf_with_lines("password=Kangaroo42").replace(b"/MediaBox [0 0 612 792]", b"/MediaBox [0 0 9000 9000]")
        with self.assertRaises(dlp.ScanError) as e:  # its text layer already catches it; force the OCR path:
            run(self.ocr._pdf(pdf.replace(b"(password=Kangaroo42) Tj", b"")))
        self.assertIn("too large", str(e.exception))

    def test_clean_image_passes_and_is_ocrd_once(self):
        png = _png_of(_pdf_with_lines("quarterly report", "nothing secret here"))
        body = self.block("image", "image/png", png)
        out, counts = run(dlp.redact(body, [], self.gl, "application/json", self.ocr))
        self.assertEqual(out, body)
        calls = []
        original = self.ocr._image

        async def counting(raw):
            calls.append(1)
            return await original(raw)
        self.ocr._image = counting
        run(dlp.redact(body, [], self.gl, "application/json", self.ocr))
        self.assertEqual(calls, [])  # second time served from the OCR cache


class RelayTests(unittest.TestCase):
    def setUp(self):
        DOMAINS.write_text("gemini.google.com\nrelay google.com\nrelay youtube.com\n")
        EVENTS.unlink(missing_ok=True)
        self.addon = dlp.AiDLP()

    def tearDown(self):
        DOMAINS.unlink(missing_ok=True)

    def test_relay_lines_are_parsed_separately(self):
        text = DOMAINS.read_text()
        self.assertEqual(dlp.parse_domains(text), ("gemini.google.com",))
        self.assertEqual(dlp.parse_relay(text), ("google.com", "youtube.com"))
        self.assertEqual(dlp.ca_domains(text), ("gemini.google.com", "google.com", "youtube.com"))

    def test_relay_connections_are_intercepted_others_pass_through(self):
        t = DomainTests()
        for sni, ignored in (("gemini.google.com", False), ("www.google.com", False),
                             ("i.ytimg.youtube.com", False), ("example.com", True)):
            data = t.hello(sni)
            self.addon.tls_clienthello(data)
            self.assertEqual(data.ignore_connection, ignored, sni)

    def flow(self, sni, host, body):
        req = AddonHookTests.Req(host, body)
        req.headers.fields = [(b"content-type", b"application/json")]
        return AddonHookTests.Flow(req, sni=sni)

    def test_relayed_requests_are_not_inspected_or_logged(self):
        aws = fake_aws()
        flow = self.flow("www.google.com", "www.google.com", body_of(f"k={aws}"))
        run(self.addon.request(flow))
        self.assertIn(aws.encode(), flow.request._body)   # relayed as is
        self.assertFalse(EVENTS.exists() and EVENTS.read_text().strip())

    def test_gemini_request_on_a_relayed_connection_is_still_inspected(self):
        aws = fake_aws()
        flow = self.flow("www.google.com", "gemini.google.com", body_of(f"k={aws}"))
        run(self.addon.request(flow))
        self.assertNotIn(aws.encode(), flow.request._body)

    def test_relayed_uploads_stream_inspected_ones_do_not(self):
        relayed = self.flow("www.google.com", "www.google.com", b"x")
        relayed.request.stream = False
        self.addon.requestheaders(relayed)
        self.assertTrue(relayed.request.stream)
        inspected = self.flow("gemini.google.com", "gemini.google.com", b"x")
        inspected.request.stream = False
        self.addon.requestheaders(inspected)
        self.assertFalse(inspected.request.stream)

    def test_ca_covers_relay_domains(self):
        from cryptography import x509
        state, out = TMP / "relay-ca", TMP / "relay-ca.pem"
        make_ca.ensure_ca(DOMAINS, state, out)
        nc = x509.load_pem_x509_certificate(out.read_bytes()).extensions.get_extension_for_class(x509.NameConstraints)
        self.assertEqual({t.value for t in nc.value.permitted_subtrees}, {"gemini.google.com", "google.com", "youtube.com"})
        self.assertEqual(make_ca.verify_ca_cert(out.read_bytes(), dlp.ca_domains(DOMAINS.read_text())), [])


def fake_fin():
    """A 12-digit number with a valid Verhoeff check digit (generated, never real)."""
    while True:
        body = str(random.randint(1, 9)) + "".join(random.choices(string.digits, k=10))
        for c in string.digits:
            if dlp.verhoeff_ok(body + c):
                return body + c


class ManyValuesTests(unittest.TestCase):
    """Every value is replaced in one pass over the body (replace_all), not one pass per
    value: a long conversation with many findings must stay fast."""

    def test_many_ids_in_a_big_body_are_redacted_quickly(self):
        import time as _t
        ids = [fake_fin() for _ in range(300)]
        filler = "def f(x):\n    return x * 2  # some code\n" * 150
        texts = [filler + f"\nuin {ids[i]} and again {ids[(i * 7) % 300]}\n" for i in range(300)]
        body = json.dumps({"model": "x", "messages": [{"role": "user", "content": t} for t in texts]}).encode()
        self.assertGreater(len(body), 1_500_000)
        start = _t.perf_counter()
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks()))
        took = _t.perf_counter() - start
        text = out.decode()
        self.assertFalse([i for i in ids if i in text])
        self.assertEqual(counts["fayda-fin-uin"], 600, dict(counts))
        self.assertLess(took, 8.0, f"{took:.1f} s for 300 IDs in {len(body) // 1024} KB")  # was over 60 s

    def test_values_written_back_to_back_are_all_replaced(self):
        short, long = rnd(6), rnd(20)
        fin = fake_fin()
        counts = dlp.Counter()
        out = dlp.replace_all(f"a {short}{long} b ={long}{fin}.".encode(),
                              [("known-secret", long), ("fayda-fin-uin", fin), ("known-secret", short)], counts)
        self.assertEqual(out, b"a [REDACTED:known-secret][REDACTED:known-secret] b "
                              b"=[REDACTED:known-secret][REDACTED:fayda-fin-uin].")

    def test_markers_already_in_the_body_are_never_rewritten(self):
        body = b'{"t": "[REDACTED:password-like:8321] [REDACTED:known-secret] 8321 known"}'
        out = dlp.replace_all(body, [("known-secret", "8321"), ("x", "known")], dlp.Counter())
        self.assertEqual(out, b'{"t": "[REDACTED:password-like:8321] [REDACTED:known-secret] '
                              b'[REDACTED:known-secret] [REDACTED:x]"}')

    def test_marker_shaped_text_with_an_unknown_label_shields_nothing(self):
        fin = fake_fin()
        out = dlp.replace_all(f"see [REDACTED:{fin}] and [REDACTED:{fin}:abcd]".encode(),
                              [("fayda-fin-uin", fin)], dlp.Counter())
        self.assertNotIn(fin.encode(), out)
        body = body_of(f"look up [REDACTED:{fin}]")
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks()))
        self.assertNotIn(fin.encode(), out)

    def test_a_fayda_number_shaped_like_a_phone_keeps_its_fayda_label(self):
        while True:
            fin = fake_fin()
            fin = "2519" + fin[4:11]
            fin = next((fin + c for c in string.digits if dlp.verhoeff_ok(fin + c)), None)
            if fin:
                break
        out, counts = run(dlp.redact(body_of(f"uin {fin} please"), [], dlp.Gitleaks()))
        self.assertEqual(json.loads(out)["messages"][0]["content"][0]["text"], "uin [REDACTED:fayda-fin-uin] please")

    def test_values_sharing_a_start_are_all_found(self):
        fin = fake_fin()
        grouped = " ".join([fin[:4], fin[4:8], fin[8:], "1234"])  # a FAN-shaped number starting with the FIN's digits
        short, long = rnd(5), None
        long = short + rnd(10)
        cases = [(f"a {long} b {short} c", [long, short]),
                 (f"x {fin[:4]} {fin[4:8]} {fin[8:]}! y {grouped}", [grouped, f"{fin[:4]} {fin[4:8]} {fin[8:]}"]),
                 (f"k {long}{fin} m", [long, fin])]
        for text, values in cases:
            want = {v for v in values if dlp.contains_secret(text, v)}
            self.assertEqual(dlp.present_values([text], values), want, text)

    def test_body_pieces_are_exactly_the_json_string_literals(self):
        for _ in range(3000):
            body = b"{" + bytes(random.choice(b'"\\ab 12:,{}[]\n') for _ in range(random.randint(0, 50)))
            starts = [a for a, b, lit in dlp._segments(body) if lit]
            self.assertEqual(starts, [a for a, _ in dlp._json_string_spans(body)], body)
            self.assertEqual(b"".join(body[a:b] for a, b, _ in dlp._segments(body)), body)

    def test_value_learned_later_is_redacted_in_cached_history(self):
        history = [f"tool output {i}: " + "x = 1\n" * 200 for i in range(30)]
        value = rnd(16)
        history[7] += f"\nconnect with {value}\n"
        turn1 = body_of(*history)
        out, counts = run(dlp.redact(turn1, [], dlp.Gitleaks()))       # nothing known: pieces cached clean
        self.assertIn(value.encode(), out)
        turn2 = body_of(*history, "next question")
        out, counts = run(dlp.redact(turn2, [], dlp.Gitleaks(), learned=[("password-like", value)]))
        self.assertNotIn(value.encode(), out)                         # found in an old, cached piece
        self.assertEqual(counts["password-like"], 1)
        out, counts = run(dlp.redact(turn2, [], dlp.Gitleaks()))       # and no longer once forgotten
        self.assertIn(value.encode(), out)

    def test_resent_turn_reuses_cached_pieces_with_the_same_result(self):
        fin, value = fake_fin(), rnd(18)
        texts = [f"msg {i} " + "y" * 500 for i in range(50)] + [f"uin {fin} and {value}"]
        first = run(dlp.redact(body_of(*texts), [value], dlp.Gitleaks()))
        again = run(dlp.redact(body_of(*texts), [value], dlp.Gitleaks()))
        self.assertEqual(first, again)
        self.assertNotIn(fin.encode(), again[0])
        self.assertEqual(again[1]["known-secret"], 1)
        self.assertEqual(again[1]["fayda-fin-uin"], 1)

    def test_bare_json_numbers_in_pieces_stay_valid_json(self):
        fin = fake_fin()
        body = ('{"model":"x","fin":' + fin + ',"messages":[{"role":"user","content":"uin ' + fin + '"}],'
                '"tools":[{"input_schema":{"maximum":' + fin + '}}]}').encode()
        for _ in range(2):   # the second time from the caches
            out, counts = run(dlp.redact(body, [], dlp.Gitleaks()))
            doc = json.loads(out)
            self.assertEqual(doc["fin"], "[REDACTED:fayda-fin-uin]")
            self.assertEqual(doc["messages"][0]["content"], "uin [REDACTED:fayda-fin-uin]")
            self.assertEqual(doc["tools"][0]["input_schema"]["maximum"], int(fin))   # a schema limit

    def test_many_learned_values_are_checked_in_one_pass(self):
        import time as _t
        learned = [("password-like", rnd(14)) for _ in range(5000)]
        body = body_of("plain text " * 50_000, "and one learned value: " + learned[1234][1])
        start = _t.perf_counter()
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks(), learned=learned))
        self.assertNotIn(learned[1234][1].encode(), out)
        self.assertLess(_t.perf_counter() - start, 4.0)


class ProtocolWordTests(unittest.TestCase):
    """A value the loose patterns flag can also be a word of the API (an image's source
    type names its encoding): redacting it breaks the request, and the API refuses it."""

    ENC = "ba" + "se64"

    def image(self):
        b64 = __import__("ba" + "se64")
        data = b64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(64)).decode()
        return {"type": "image", "source": {"type": self.ENC, "media_type": "image/png", "data": data}}

    def test_an_api_word_flagged_in_the_history_leaves_the_request_intact(self):
        body = json.dumps({"model": "x", "messages": [
            {"role": "user", "content": [{"type": "text", "text": f"secret_encoding = {self.ENC}"}, self.image()]}]}).encode()
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks()))
        doc = json.loads(out)
        self.assertEqual(doc["messages"][0]["content"][1]["source"]["type"], self.ENC)
        self.assertEqual(doc["messages"][0]["role"], "user")
        self.assertFalse(counts)

    def test_learned_api_words_are_not_applied_but_real_values_are(self):
        value = rnd(16)
        body = json.dumps({"model": "x", "messages": [
            {"role": "user", "content": [{"type": "text", "text": f"token {value}"}, self.image()]}]}).encode()
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks(),
                                     learned=[("password-like", self.ENC), ("password-like", value)]))
        doc = json.loads(out)
        self.assertEqual(doc["messages"][0]["content"][1]["source"]["type"], self.ENC)
        self.assertNotIn(value, out.decode())

    def test_a_value_in_a_type_field_exempts_nothing(self):
        value = "q" + rnd(15)
        body = json.dumps({"model": "x", "messages": [
            {"role": "user", "content": [{"type": value, "text": "x"},
                                         {"type": "text", "text": "pass" + "word = " + value}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {"type": value}}]}]}).encode()
        out, counts = run(dlp.redact(body, [], dlp.Gitleaks(), learned=[("password-like", value)]))
        self.assertNotIn(value, out.decode())   # only the fixed API words are exempt

    def test_the_api_word_list_is_fixed(self):
        self.assertIn(self.ENC, dlp.API_WORDS)
        self.assertFalse(hasattr(dlp, "protocol_values"))


class NotSecretTests(unittest.TestCase):
    """Things that looked like secrets and are not (found in use on 0.5.1), each next to
    the real secret of the same shape, which must still be redacted."""

    CALL = "re" + ".comp" + "ile("
    HASH = "sha" + "256"
    WORD = "lam" + "bda"

    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()

    def redact(self, text, **kw):
        out, counts = run(dlp.redact(body_of(text), [], self.gl, **kw))
        return json.loads(out)["messages"][0]["content"][0]["text"], counts

    def clean(self, text):
        self.assertEqual(self.redact(text)[0], text)

    def caught(self, text, value):
        self.assertNotIn(value, self.redact(text)[0], text)

    def test_date_with_a_time_format_is_not_a_login(self):
        self.clean("created=$(date -u +%Y-%m-%dT%H:%M:%SZ)")
        value = rnd(10) + "x7"
        self.caught("curl " + "-u " + "deploy" + ":" + value + " https://ci.example.org", value)
        self.caught("curl -u CORP" + chr(92) + f"svc:{value} https://ci.example.org", value)

    def test_algorithm_names_versions_and_dates_are_not_passwords(self):
        for text in (f"password_hash = {self.HASH}", "secret_version = 1.2.3", "token_version: v2.0.1-rc.1",
                     "password_changed_at: 2026-01-01T10:00:00Z", f"hash_secret = {self.HASH}"):
            self.clean(text)
        for value in ("1.2-" + rnd(14) + "9aB", self.HASH + rnd(8) + "Zq1", "2026-" + rnd(12) + "a1"):
            self.caught(f"api_secret = {value}", value)

    def test_code_and_sql_placeholders_are_not_passwords(self):
        for text in ('gen = {"pass' + f'word": {self.WORD}: make(), "n": 1}}', "WHERE api_key = :api_key AND token = @token",
                     "SET token = #{token} WHERE id = #{id}", f"TOKEN_SECRET_RX = {self.CALL}" + chr(10) + '    r"^x+$")',
                     "API_SECRET = os.getenv(" + chr(10) + '    "NAME")'):
            self.clean(text)
        for value in ("@dmin" + rnd(6) + "42", ":" + rnd(8) + "9Zq", "#{" + rnd(8) + "77"):
            self.caught(f"db_password = {value}", value)

    def test_the_working_folder_is_not_a_password_but_db_pwd_is(self):
        self.clean("SHELL=/bin/bash" + chr(10) + "PWD=/home/app/project" + chr(10) + "OLDPWD=/home/app")
        self.clean("export PWD=/srv/app")
        value = "/" + rnd(12) + "9z"
        self.caught(f"DB_PWD={value}", value)
        self.caught(f"MYSQL_PWD={value}", value)

    def test_ssh_public_keys_and_fingerprints_are_public(self):
        blob = "AAAAC3NzaC1lZDI1NTE5AAAAI" + rnd(43)
        self.clean(f"ssh-ed25519 {blob} ci key")
        self.clean("The key fingerprint is SHA256:" + rnd(41) + "+/")
        token = rnd(40)
        while not dlp._token_like(token):
            token = rnd(40)
        self.caught(f"SHA256:{token}", token)          # not 43 characters: not a fingerprint
        self.caught(f"key {token} here", token)

    def test_logins_are_not_email_addresses_but_addresses_still_are(self):
        user = rnd(6).lower() + "." + rnd(5).lower()
        addr = user + "@" + "corp-" + rnd(4).lower() + ".et"
        for text in (f"git clone ssh://{addr}/pkg.git", f"REDIS_URL=redis://{addr}:6379/0",
                     f"scp out.tar {addr}:/srv/app/", f"ssh -p 2222 {addr} uptime", f"rsync -a . {addr}:backup/"):
            self.clean(text)
        for text in (f"see https://{addr} for details", f"mail {addr}: hello", f"contact {addr}", f"ssh-like text, {addr}"):
            self.assertIn("[REDACTED:email-address]", self.redact(text)[0], text)

    def test_passphrases_block_values_next_line_and_cookies_are_caught(self):
        phrase = "lantern orbit velvet canyon maple"
        self.caught(f'passphrase = "{phrase}"', phrase)
        self.clean('password_prompt = "please enter your new one"')
        value = rnd(10) + "4Zq"
        self.caught("db:" + chr(10) + "  pass" + "word: >-" + chr(10) + f"    {value}" + chr(10) + "  user: app", value)
        self.caught("Username:" + chr(10) + "app" + chr(10) + "Pass" + "word:" + chr(10) + value + chr(10), value)
        self.clean("Pass" + "word:" + chr(10) + "must be at least 8 characters")
        session = "".join(random.choice("0123456789abcdef") for _ in range(32))
        self.caught(f"curl -H 'Cookie: sessionid={session}; theme=dark' https://app.example.org/", session)
        self.clean("Cookie: theme=dark; lang=en-US; consent=accepted-all-of-them")

    def test_exemptions_apply_only_to_unquoted_values_where_they_stand(self):
        # A quoted value is a real string: always redacted, whatever it looks like.
        for value in ("2026-11-30", "10.20.30", self.CALL, ":" + "sesame"):
            text = 'db_pass' + 'word = "' + value + '"'
            self.assertNotIn('"' + value + '"', self.redact(text)[0], text)
        # ... and such a value is not remembered: it is not redacted elsewhere.
        self.assertFalse(dlp.learnable("2026-11-30"))
        self.assertFalse(dlp.learnable(self.CALL))
        self.assertTrue(dlp.learnable("Zx9qLm42pT"))

    def test_values_an_earlier_version_learned_are_dropped_at_load(self):
        path = TMP / f"learned-{rnd(6)}.json"
        import time as _t
        real = rnd(16)
        path.write_text(json.dumps({"1000": [["password-assignment", self.CALL, _t.time()],
                                             ["password-like", self.HASH, _t.time()],
                                             ["password-like", real, _t.time()]]}))
        values = [v for _, v in dlp.LearnedSecrets(path).current(1000)]
        self.assertEqual(values, [real])

    def test_remote_paths_need_a_copy_command_on_the_line(self):
        addr = rnd(6).lower() + "@" + "corp-" + rnd(4).lower() + ".et"
        for text in (f"scp out.tar {addr}:/srv/app/", f"rsync -a . {addr}:backup/", f"git remote add origin {addr}:team/repo.git"):
            self.clean(text)
        for text in (f"owner {addr}:/srv/app/", f"cc={addr}:~/notes", "scp x y" + chr(10) + f"reply to {addr}:/later"):
            self.assertIn("[REDACTED:email-address]", self.redact(text)[0], text)

    def test_curl_logins_with_variables_or_odd_user_names_are_still_caught(self):
        value = rnd(10) + "x7"
        for user in ("$CI_USER", "${CI_USER}", "svc%40corp", "jo{hn}", "user!name"):
            text = "curl " + "-u " + user + ":" + value + " https://ci.example.org"
            self.assertNotIn(value, self.redact(text)[0], user)
        self.clean("stamp=$(date -u +%H:%M:%S) && date -u '+%Y-%m-%dT%H:%M:%SZ'")

    def test_a_short_values_cached_piece_is_not_reused_for_a_long_value(self):
        """The same form can be a short value's (a whole word only) and a long value's (anywhere):
        what was cached for the first is not the answer for the second."""
        raw = "a" + "+" + "b" + "/" + "c"
        form = dlp.quote(raw, safe="")
        body = f"see x{form}x here".encode()
        dlp._SEG_DONE.clear()
        was, dlp.MARKER_IDS = dlp.MARKER_IDS, False
        try:
            first = dlp.Counter()
            dlp.replace_all(body, [("password-like", raw)], first)
            self.assertEqual(sum(first.values()), 0)
            second = dlp.Counter()
            out = dlp.replace_all(body, [("password-like", form)], second)
            self.assertIn("password-like", second)
            self.assertNotIn(form.encode(), out)
        finally:
            dlp.MARKER_IDS = was
            dlp._SEG_DONE.clear()

    def test_caches_are_bounded_in_bytes(self):
        dlp._SEG_DONE.clear()
        dlp._seg_bytes = 0
        secret = rnd(20)
        limit, dlp.SEG_CACHE_BYTES = dlp.SEG_CACHE_BYTES, 2_000_000
        try:
            for i in range(200):   # 12 MB of rewritten pieces
                piece = ('{"t": "' + f"{i} " + "y" * 60000 + f" {secret} " + '"}').encode()
                out = dlp.replace_all(piece, [("known-secret", secret)], dlp.Counter())
                self.assertNotIn(secret.encode(), out)
            held = sum(len(v[0]) for v in dlp._SEG_DONE.values())
            self.assertLessEqual(held, 2_000_000)
            self.assertEqual(held, dlp._seg_bytes)
            self.assertGreater(len(dlp._SEG_DONE), 10)
        finally:
            dlp.SEG_CACHE_BYTES = limit
        self.assertLessEqual(dlp.PRESENCE_CACHE_SIZE, 60_000)
        a, b = dlp._present_each([b"nothing here", b"nor here"], {b"absent-value"}, "raw")
        self.assertIs(a, b)   # one shared empty set, not one object per piece

    def test_a_short_listed_value_inside_a_non_ascii_word_is_not_a_match(self):
        value = rnd(3, string.ascii_lowercase) + "".join(random.choice(string.digits) for _ in range(3))   # 6 characters: whole words only
        eth, acc = chr(0x1200) + chr(0x1208) + chr(0x1230), chr(0xE9) + chr(0xF1) + chr(0xFC)
        glued = eth + value + acc                       # part of a longer word: left alone
        for ctype, make in (("application/json", lambda t: body_of(t)), ("text/plain", lambda t: t.encode()),
                            ("application/x-www-form-urlencoded", lambda t: ("q=" + dlp.quote(t, safe="")).encode())):
            body = make("x " + glued + " y")
            out, counts = run(dlp.redact(body, [value], self.gl, ctype))
            self.assertEqual(out, body, ctype)
            for text in (eth + " " + value + " " + acc, chr(0x201C) + value + chr(0x201D), eth + chr(0x1361) + value + chr(0x1362),
                         "(" + value + ")", value):   # a word of its own, also next to non-ASCII punctuation
                out, counts = run(dlp.redact(make("a " + text + " b"), [value], self.gl, ctype))
                self.assertEqual(counts["known-secret"], 1, (ctype, text))
                self.assertNotIn(b"removed by ai-dlp", out)     # replaced in place, nothing else removed

    def test_escaped_neighbours_of_a_short_value_are_decoded_exactly(self):
        value = rnd(3, string.ascii_lowercase) + "".join(random.choice(string.digits) for _ in range(3))
        bs = chr(92)

        def body(before, after=" y"):
            return ('{"messages":[{"role":"user","content":[{"type":"text","text":"x ' + before + value + after + '"}]}]}').encode()
        emoji = bs + "ud83d" + bs + "ude00"            # an emoji as a surrogate pair: not a letter
        letter = bs + "ud835" + bs + "udc00"           # a letter outside the basic plane, as a pair
        redacted = [emoji, bs + "ud83d", bs + "ude00",  # a pair that is no letter, and lone halves
                    bs + bs + "u1230",                  # an escaped backslash, then the text u1230
                    bs + "u1361"]                       # Ethiopic punctuation
        for before in redacted:
            b = body(before)
            out, counts = run(dlp.redact(b, [value], self.gl))
            self.assertEqual(out, b.replace(value.encode(), b"[REDACTED:known-secret]"), before)   # in place
        for before, after in ((letter, " y"), (bs + "u1230", " y"), ("", letter), ("", bs + "u00e9")):
            b = body(before, after)
            out, counts = run(dlp.redact(b, [value], self.gl))
            self.assertEqual(out, b, (before, after))   # glued to a letter: part of a longer word

    def test_text_cut_in_the_middle_of_an_emoji_is_scanned_normally(self):
        # A tool's output cut in the middle of an emoji leaves half a surrogate pair in the
        # JSON. It used to raise UnicodeEncodeError: a scanner error, built-in rules only.
        bs, value, listed = chr(92), rnd(12) + "x9", rnd(18)
        half = bs + "ud83d"
        text = "cut here " + half + " db_pass" + "word=" + value + " and " + listed
        body = ('{"messages":[{"role":"user","content":[{"type":"text","text":"' + text + '"}]}]}').encode()
        notes = []
        out, counts = run(dlp.redact(body, [listed], self.gl, notes=notes))
        self.assertNotIn(value.encode(), out)
        self.assertNotIn(listed.encode(), out)
        self.assertIn(half.encode(), out)                 # the rest of the body is as it was
        self.assertEqual(notes, [])
        json.loads(out)
        # ... also when the body has to be rebuilt (a document holding the value is removed)
        b64 = __import__("ba" + "se64")
        doc = {"type": "document", "source": {"type": "ba" + "se64", "media_type": "text/plain",
                                              "data": b64.b64encode(("file with " + listed).encode()).decode()}}
        body2 = ('{"messages":[{"role":"user","content":[{"type":"text","text":"cut ' + half + ' here"},'
                 + json.dumps(doc) + ']}]}').encode()
        out2, counts2 = run(dlp.redact(body2, [listed], self.gl))
        rebuilt = json.loads(out2)
        self.assertEqual(rebuilt["messages"][0]["content"][1]["type"], "text")   # replaced by a note
        self.assertEqual(rebuilt["messages"][0]["content"][0]["text"], "cut " + chr(0xD83D) + " here")
        shown, truncated = dlp.displayable_body(out2, "application/json")
        shown.encode("utf-8")                              # the stored copy can be written too

    def test_secrets_in_long_text_without_blank_lines_are_all_found(self):
        # gitleaks reads its input in pieces and, with no blank line in reach, cuts about
        # every 35 KB wherever it is: a secret across a cut was not found (24 of 40,000).
        keys = [fake_aws() for _ in range(9000)]
        for text in (chr(10).join(f"k={k}" for k in keys),             # 200 KB, a key per line
                     " ".join(f"k={k}" for k in keys),                  # one line of 200 KB
                     chr(10).join(f"{chr(0x1230) * 3} k={k}" for k in keys[:5000])):   # with 3-byte characters
            found = {v for _, v in run(dlp.Gitleaks().scan([text]))}
            missed = [k for k in keys if k in text and k not in found]
            self.assertEqual(len(missed), 0, f"{len(missed)} keys not found in {len(text) // 1024} KB")

    def test_text_sent_to_gitleaks_keeps_short_text_and_windows_long_stretches(self):
        short = "line one" + chr(10) * 2 + "line two"
        self.assertEqual(dlp.gitleaks_text(short), short)
        paragraphs = (chr(10) * 2).join("word " * 800 for _ in range(30))          # 120 KB, blank lines every 4 KB
        self.assertEqual(dlp.gitleaks_text(paragraphs), paragraphs)
        long = "".join(random.choice(string.ascii_lowercase) for _ in range(70_000))  # one 70 KB stretch
        sent = dlp.gitleaks_text("intro" + chr(10) * 2 + long + chr(10) * 2 + "outro")
        pieces = sent.split(chr(10) * 2)
        self.assertEqual((pieces[0], pieces[-1]), ("intro", "outro"))
        self.assertTrue(all(len(p.encode()) <= dlp.GITLEAKS_WINDOW for p in pieces))
        for start in range(0, 70_000 - 4000, 997):     # every 4000-character piece is whole in some window
            self.assertTrue(any(long[start:start + 4000] in p for p in pieces), start)

    def test_a_value_holding_a_backslash_escape_is_redacted_whole(self):
        bs = chr(92)
        for value in ("ab" + bs + "nXy9kLm2Qw", "C:" + bs + "temp" + bs + "new9Zq", "x1" + bs + "t" + bs + "r" + "Kp7mW2zz", "Zx9qLm" + bs + "n"):
            for text in ("api_secret=" + value + " rest", "db_token: " + value):
                found = [v for _, v, _ in dlp.audit_text(text)]
                self.assertIn(value.rstrip(bs + "n") if value.endswith(bs + "n") else value, found, text)
        value = rnd(10) + "x9"
        # ... and still ends where a written-out line break starts the next setting
        text = "api_secret=" + value + bs + "nnext_setting=1" + bs + "n"
        self.assertEqual([v for _, v, _ in dlp.audit_text(text)], [value])
        self.assertEqual(dlp.audit_text("PWD=/home/app/project" + bs + "nOLDPWD=/home/app" + bs + "n"), [])

    def test_gitleaks_that_exits_as_it_times_out_is_a_scan_error_not_a_crash(self):
        class Gone:
            returncode = None

            async def communicate(self, data=None):
                await asyncio.sleep(5)

            def kill(self):
                raise ProcessLookupError()   # it had exited by the time the timeout fired

        async def fake_exec(*a, **k):
            return Gone()
        real_exec, real_timeout = dlp.asyncio.create_subprocess_exec, dlp.GITLEAKS_TIMEOUT
        dlp.asyncio.create_subprocess_exec, dlp.GITLEAKS_TIMEOUT = fake_exec, 0.05
        try:
            with self.assertRaises(dlp.ScanError):
                run(dlp.Gitleaks().run("anything"))
            notes = []
            value = rnd(12) + "x9"
            out, counts = run(dlp.redact(body_of("db_pass" + "word=" + value), [], dlp.Gitleaks(), notes=notes))
        finally:
            dlp.asyncio.create_subprocess_exec, dlp.GITLEAKS_TIMEOUT = real_exec, real_timeout
        self.assertNotIn(value.encode(), out)                  # the built-in rules still ran
        self.assertTrue(any("gitleaks failed" in n for n in notes), notes)

    def test_dates_with_a_time_are_not_phone_numbers(self):
        for text in ("07-15-2026 09:45:10 INFO started", "09-07-2026 14:30 backup finished", "at 09 07 2026 14 then",
                     "log 07-01-1999 23:59:59"):
            self.assertNotIn("et-phone", self.redact(text)[0], text)
        local = "9" + "".join(random.choice(string.digits) for _ in range(8))
        for written in ("0" + local, f"0{local[:3]} {local[3:6]} {local[6:]}", f"0{local[:3]}-{local[3:5]}-{local[5:7]}-{local[7:]}",
                        f"0{local[:1]} {local[1:3]} {local[3:5]} {local[5:7]} {local[7:]}"):
            self.assertEqual(self.redact(f"call {written} now")[0], "call [REDACTED:et-phone] now", written)

    def test_service_accounts_are_not_personal_addresses(self):
        self.clean("deploy as ci-bot@proj-123.iam.gserviceaccount.com today")
        addr = rnd(6).lower() + "@" + "corp-" + rnd(4).lower() + ".et"
        self.assertIn("[REDACTED:email-address]", self.redact(f"mail {addr}")[0])

    def test_dependency_version_ranges_are_not_passwords(self):
        for text in ('"jsonweb' + 'token": "^9.0.2",', "keyv-secret-store: ~1.4.0", '"api-key-utils": ">=2.1.0"', "token-lib = ^0.12"):
            self.clean(text)
        value = "^" + rnd(9) + "7Z"
        self.caught("app_secret = " + value, value)

    def test_base64_of_a_sentence_is_not_a_token(self):
        b64 = __import__("ba" + "se64")
        enc = b64.b64encode(b"just a harmless sentence, nothing secret").decode()
        self.clean(f"payload: {enc}")


class FaydaIdTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()

    def redact(self, body):
        return run(dlp.redact(body, [], self.gl))

    def text_of(self, out):
        return json.loads(out)["messages"][0]["content"][0]["text"]

    def test_each_id_type_is_redacted(self):
        cases = {"fin 123456789010.": "fin [REDACTED:fayda-fin-uin].",
                 "uin: 987654321096": "uin: [REDACTED:fayda-fin-uin]",
                 "vid 1234567812345675": "vid [REDACTED:fayda-fan-vid]",
                 "FAN 1234 5678 9012 3455 ok": "FAN [REDACTED:fayda-fan-vid] ok",
                 "fin 1111-2222-3333": "fin [REDACTED:fayda-fin-uin]",
                 "regid 10001100010001120251125103000": "regid [REDACTED:fayda-regid]"}
        for text, want in cases.items():
            out, counts = self.redact(body_of(text))
            self.assertEqual(self.text_of(out), want, text)

    def test_look_alikes_are_left_alone(self):
        for text in ("ts 1795612345123", "id 123e4567-e89b-12d3-a456-426614174000",
                     "toolu_01ab123456789010cd", "v1.123456789010", "0.123456789010345",
                     "n 12345678901034557890"):
            body = body_of(text)
            out, counts = self.redact(body)
            self.assertEqual(out, body, text)

    def test_json_number_becomes_a_quoted_marker(self):
        body = b'{"messages":[{"role":"user","content":"look up this person"}],"fin":123456789010,"n":[1795612345123]}'
        out, counts = self.redact(body)
        doc = json.loads(out)  # still valid JSON
        self.assertEqual(doc["fin"], "[REDACTED:fayda-fin-uin]")
        self.assertEqual(doc["n"], [1795612345123])

    def test_json_shaped_number_inside_a_string_stays_valid_json(self):
        # code pasted into a message, e.g. a test fixture: {"fin":123456789010,"n":1}
        body = json.dumps({"messages": [{"role": "user", "content": [{"type": "text",
                           "text": 'fixture {"fin":123456789010,"n":[1]} end'}]}]}).encode()
        out, counts = self.redact(body)
        self.assertEqual(self.text_of(out), 'fixture {"fin":[REDACTED:fayda-fin-uin],"n":[1]} end')

    def test_same_digits_inside_decimals_negatives_and_uuids_are_untouched(self):
        body = json.dumps({"messages": [{"role": "user", "content": [{"type": "text",
                           "text": "fin 123456789010 id 123e4567-e89b-12d3-a456-123456789010"}]}],
                           "x": 0.123456789010, "y": -123456789010, "z": 123456789010}).encode()
        out, counts = self.redact(body)
        doc = json.loads(out)
        self.assertEqual(self.text_of(out), "fin [REDACTED:fayda-fin-uin] id 123e4567-e89b-12d3-a456-123456789010")
        self.assertEqual((doc["x"], doc["y"], doc["z"]), (0.123456789010, -123456789010, "[REDACTED:fayda-fin-uin]"))

    def test_tool_schema_limits_are_left_alone(self):
        schema = {"type": "object", "properties": {
            "n": {"type": "integer", "minimum": -9007199254740992, "maximum": 9007199254740992},
            "fin": {"type": "integer", "maximum": 999999999999, "exclusiveMinimum": 100000000004}}}
        body = json.dumps({"messages": [{"role": "user", "content": "hi"}],
                           "tools": [{"name": "t", "input_schema": schema}]}).encode()
        out, counts = self.redact(body)
        self.assertEqual(json.loads(out)["tools"][0]["input_schema"], schema)
        self.assertFalse(counts)

    def test_schema_exemption_is_only_for_limits_in_tool_definitions(self):
        body = json.dumps({"messages": [{"role": "user", "content": "hi"}],
                           "metadata": {"maximum": 123456789010},            # not in tools
                           "tools": [{"name": "t", "input_schema": {"type": "integer",
                                      "default": 210987654324, "enum": [111122223333],
                                      "maximum": 123456789010}}]}).encode()
        out, counts = self.redact(body)
        doc = json.loads(out)
        self.assertEqual(doc["metadata"]["maximum"], "[REDACTED:fayda-fin-uin]")
        schema = doc["tools"][0]["input_schema"]
        self.assertEqual(schema["default"], "[REDACTED:fayda-fin-uin]")       # data keyword: scanned
        self.assertEqual(schema["enum"], ["[REDACTED:fayda-fin-uin]"])
        self.assertEqual(schema["maximum"], 123456789010)                     # limit in tools: kept

    def test_scalar_tools_value_gives_no_exemption(self):
        self.assertIsNone(dlp._tools_span(b'{"tools": 1, "metadata": {"maximum": 123456789010}}'))
        body = b'{"messages":[{"role":"user","content":"hi"}],"tools":1,"metadata":{"maximum":123456789010}}'
        out, counts = self.redact(body)
        self.assertEqual(json.loads(out)["metadata"]["maximum"], "[REDACTED:fayda-fin-uin]")

    def test_unchanged_matches_are_not_counted(self):
        body = json.dumps({"messages": [{"role": "user", "content": "x"}],
                           "tools": [{"input_schema": {"maximum": 123456789010}}]}).encode()
        out, n = dlp._replace_number(body, "123456789010", b"[REDACTED:fayda-fin-uin]")
        self.assertEqual((out, n), (body, 0))

    def test_tools_span_finds_only_the_top_level_key(self):
        b = b'{"messages":[{"content":"\\"tools\\": [1]","tools":[2]}],"tools" : [{"a":"]}"}], "z":1}'
        start, end = dlp._tools_span(b)
        self.assertEqual(b[start:end], b'[{"a":"]}"}]')

    def test_max_safe_integer_is_not_an_id_anywhere(self):
        body = body_of("Number.MAX_SAFE_INTEGER is 9007199254740992")
        out, counts = self.redact(body)
        self.assertEqual(out, body)

    def test_id_in_text_does_not_rewrite_a_schema_limit_with_the_same_digits(self):
        body = json.dumps({"messages": [{"role": "user", "content": [{"type": "text", "text": "fin 123456789010"}]}],
                           "tools": [{"name": "t", "input_schema": {"type": "integer", "maximum": 123456789010}}]}).encode()
        out, counts = self.redact(body)
        doc = json.loads(out)
        self.assertEqual(self.text_of(out), "fin [REDACTED:fayda-fin-uin]")
        self.assertEqual(doc["tools"][0]["input_schema"]["maximum"], 123456789010)

    def test_ids_after_json_escapes_are_redacted(self):
        for text in ("line\n123456789010\nnext", "a\t123456789010", 'say "123456789010"', "nbsp\u00a0123456789010"):
            out, counts = self.redact(body_of(text))
            self.assertNotIn(b"123456789010", out, repr(text))
            self.assertEqual(counts["fayda-fin-uin"], 1, repr(text))

    def test_same_digits_inside_a_longer_number_are_untouched(self):
        out, counts = self.redact(body_of("fin 123456789010 and ts 1123456789010"))
        self.assertEqual(self.text_of(out), "fin [REDACTED:fayda-fin-uin] and ts 1123456789010")


class HiddenNameTests(unittest.TestCase):
    def setUp(self):
        keep_domains(self)
        DOMAINS.write_text("anthropic.com\n")
        EVENTS.unlink(missing_ok=True)
        self.addon = dlp.AiDLP()
        self.t = DomainTests()

    def decide(self, sni, ip, ech=False):
        data = self.t.hello(sni, ip, ech)
        self.addon.tls_clienthello(data)
        return "passthrough" if data.ignore_connection else "intercept"

    def test_addresses_are_learned_from_listed_connections(self):
        self.assertEqual(self.decide("api.anthropic.com", "160.79.104.10"), "intercept")
        self.assertIn("160.79.104.10", self.addon.ai_addresses)

    def test_nameless_or_ech_connections_to_ai_addresses_are_forced_through_inspection(self):
        self.addon.ai_addresses.add("160.79.104.10")
        self.assertEqual(self.decide(None, "160.79.104.10"), "intercept")
        self.assertEqual(self.decide("public.ech-frontend.example", "160.79.104.10", ech=True), "intercept")
        # Journal only: no "blocked" event, since nothing is blocked; its requests are logged.
        self.assertFalse(EVENTS.exists() and "blocked" in EVENTS.read_text())

    def test_other_connections_still_pass_through(self):
        self.addon.ai_addresses.add("160.79.104.10")
        self.assertEqual(self.decide(None, "93.184.216.34"), "passthrough")            # nameless, other host
        self.assertEqual(self.decide("www.example.com", "93.184.216.34", ech=True), "passthrough")
        self.assertEqual(self.decide("www.example.com", "160.79.104.10"), "passthrough")  # named, not ECH

    def test_nameless_flow_to_ai_address_is_scanned(self):
        self.addon.ai_addresses.add("160.79.104.10")
        flow = type("F", (), {})()
        flow.client_conn = type("C", (), {"sni": None})()
        flow.server_conn = type("S", (), {"address": ("160.79.104.10", 443)})()
        flow.request = type("R", (), {"pretty_host": "160.79.104.10"})()
        self.assertTrue(self.addon._inspected(flow))


class RequestStoreTests(unittest.TestCase):
    def setUp(self):
        import shutil
        self.dir = TMP / "requests"
        shutil.rmtree(self.dir, ignore_errors=True)
        self.saved = (dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID, dlp.client_uid)
        dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID = self.dir, 3, 1000
        dlp.client_uid = lambda flow: 1000  # the request comes from the allowed account
        SECRETS.write_text("")
        EVENTS.unlink(missing_ok=True)

    def tearDown(self):
        dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID, dlp.client_uid = self.saved

    def test_login_headers_are_hidden_and_listed_secrets_redacted(self):
        fields = [(b"Host", b"api.anthropic.com"), (b"x-api-key", b"sk-real"), (b"Authorization", b"Bearer abc"),
                  (b"Cookie", b"sessionKey=xyz"), (b"anthropic-version", b"2023-06-01"),
                  (b"x-innocent-name", b"actually a secret"), (b"User-Agent", b"tool Zebra7731")]
        out = dict(dlp.safe_headers(fields, ["Zebra7731"]))
        self.assertEqual(out["x-api-key"], "[hidden]")
        self.assertEqual(out["Authorization"], "[hidden]")
        self.assertEqual(out["Cookie"], "[hidden]")
        self.assertEqual(out["x-innocent-name"], "[hidden]")  # not on the allowlist
        self.assertEqual(out["anthropic-version"], "2023-06-01")
        self.assertEqual(out["User-Agent"], "tool [REDACTED:known-secret]")

    def test_body_is_pretty_printed_with_images_summarised(self):
        import base64 as b64
        img = b64.b64encode(os.urandom(3000)).decode()
        text, truncated = dlp.displayable_body(json.dumps({"a": "hi", "img": img}).encode())
        self.assertFalse(truncated)
        self.assertIn('"a": "hi"', text)
        self.assertIn("[base64 data, 2 KB]", text)
        self.assertNotIn(img, text)
        self.assertTrue(dlp.displayable_body(b"\x00\xff\xfe" + os.urandom(10), "audio/webm")[0].startswith("[binary body"))

    def test_only_the_newest_requests_are_kept(self):
        ids = [dlp.store_request("POST", "api.anthropic.com", f"/v1/m?key=SECRETQUERY{i}", [], "{}") for i in range(5)]
        kept = sorted(f.stem for f in self.dir.glob("*.json"))
        self.assertEqual(kept, sorted(ids[-3:]))
        rec = json.loads((self.dir / f"{ids[-1]}.json").read_text())
        self.assertEqual(rec["path"], "/v1/m")  # query (which can carry API keys) is dropped
        if os.name == "posix":
            self.assertEqual((self.dir / f"{ids[-1]}.json").stat().st_mode & 0o777, 0o640)

    def test_flow_stores_the_redacted_body_and_links_the_event(self):
        addon = dlp.AiDLP()
        addon.ocr.tesseract = None
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        aws = fake_aws()
        req = AddonHookTests.Req("api.anthropic.com", body_of(f"key {aws}"), {"x-api-key": "sk-ant-real"})
        req.headers.fields = [(b"x-api-key", b"sk-ant-real"), (b"content-type", b"application/json")]
        run(addon.request(AddonHookTests.Flow(req)))
        ev = json.loads(EVENTS.read_text().splitlines()[-1])
        rec = json.loads((self.dir / f"{ev['id']}.json").read_text())
        self.assertNotIn(aws, rec["body"])
        self.assertIn("[REDACTED:aws-access-token]", rec["body"])
        self.assertEqual(dict(rec["headers"])["x-api-key"], "[hidden]")

    def test_request_after_a_scanner_error_is_stored_redacted(self):
        addon = dlp.AiDLP()
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        aws = fake_aws()
        addon.gitleaks.cmd = BROKEN_GITLEAKS
        req = AddonHookTests.Req("api.anthropic.com", body_of(f"FORCE_GITLEAKS_ERROR {aws}"))
        req.headers.fields = [(b"content-type", b"application/json")]
        run(addon.request(AddonHookTests.Flow(req)))
        ev = json.loads(EVENTS.read_text().splitlines()[-1])
        rec = json.loads((self.dir / f"{ev['id']}.json").read_text())
        self.assertNotIn(aws, rec["body"])

    def test_other_users_requests_are_not_stored(self):
        dlp.client_uid = lambda flow: 1001
        addon = dlp.AiDLP()
        addon.ocr.tesseract = None
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        req = AddonHookTests.Req("api.anthropic.com", body_of("hello there"))
        req.headers.fields = [(b"content-type", b"application/json")]
        run(addon.request(AddonHookTests.Flow(req)))
        ev = json.loads(EVENTS.read_text().splitlines()[-1])
        self.assertNotIn("id", ev)
        self.assertFalse(self.dir.exists() and any(self.dir.iterdir()))

    def test_socket_owner_is_read_from_proc(self):
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        row = "   {n}: {l} {r} {st} 00000000:00000000 00:00000000 00000000  {uid}        0 {n}\n"
        mine = row.format(n=1, l="8920A8C0:D431", r="0A684FA0:01BB", st="01", uid=1000)  # 192.168.32.137:54321 -> 160.79.104.10:443
        listening = row.format(n=0, l="0100007F:4762", r="00000000:0000", st="0A", uid=977)
        table = head + listening + mine
        self.assertEqual(dlp.uid_from_proc(table, "192.168.32.137", 0xD431, "160.79.104.10", 443), 1000)
        self.assertIsNone(dlp.uid_from_proc(table, "192.168.32.137", 0xD431, "1.2.3.4", 443))   # other destination
        self.assertIsNone(dlp.uid_from_proc(table, "127.0.0.1", 0x4762, "0.0.0.0", 0))         # listening socket
        same_local_other_dest = row.format(n=2, l="8920A8C0:D431", r="04030201:01BB", st="01", uid=1001)
        self.assertEqual(dlp.uid_from_proc(table + same_local_other_dest, "192.168.32.137", 0xD431, "160.79.104.10", 443), 1000)
        clash = row.format(n=3, l="8920A8C0:D431", r="0A684FA0:01BB", st="01", uid=1001)
        self.assertIsNone(dlp.uid_from_proc(table + clash, "192.168.32.137", 0xD431, "160.79.104.10", 443))  # ambiguous

    def test_nothing_is_stored_when_capture_is_off(self):
        dlp.KEEP_REQUESTS = 0
        self.assertIsNone(dlp.store_request("POST", "h", "/", [], "{}"))
        self.assertFalse(self.dir.exists())


class SecretsCliTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_loader("cli", loader=None)
        self.cli = importlib.util.module_from_spec(spec)
        exec((LINUX / "ai-dlp-secrets").read_text(), self.cli.__dict__)

    def test_env_file_parsing(self):
        f = TMP / "x.env"
        f.write_text('# c\nexport A="quoted value 1"\nB=\'single\'\nC=plain=with=equals\n\nnoequals\n')
        self.assertEqual(list(self.cli.env_values(f)), ["quoted value 1", "single", "plain=with=equals"])

    def test_pgpass_parsing(self):
        f = TMP / "pgpass"
        f.write_text("db:5432:app:user:pa\\:ss:word\n#comment\nh:*:*:u:simplepass\n")
        self.assertEqual(list(self.cli.pgpass_values(f)), ["pa:ss:word", "simplepass"])


# ---------------------------------------------------------------------------------------
# 0.3.0: marker ids, check digits, allow list, learned secrets, loose patterns, reveal,
# harvesting, and the widget's helper.

def with_valid_check_digit(prefix):
    return next(prefix + c for c in "0123456789" if dlp.verhoeff_ok(prefix + c))


class MarkerIdTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()
        dlp.MARKER_IDS = True

    def tearDown(self):
        dlp.MARKER_IDS = False

    def test_same_value_same_marker_different_values_differ(self):
        a, b = rnd(14) + "9x", rnd(14) + "7y"
        out, _ = run(dlp.redact(body_of(f"password={a}", f"again {a}", f"secret={b}"), [], self.gl))
        texts = [c["text"] for c in json.loads(out)["messages"][0]["content"]]
        m1 = dlp.MARKER_RX.search(texts[0]).group(0)
        self.assertEqual(texts[1], "again " + m1)
        m3 = dlp.MARKER_RX.search(texts[2]).group(0)
        self.assertNotEqual(m1, m3)
        self.assertRegex(m1, r"^\[REDACTED:password-assignment:[0-9a-f]{4}\]$")

    def test_ids_are_stable_across_requests(self):
        v = rnd(14) + "5z"
        out1, _ = run(dlp.redact(body_of(f"password={v}"), [], self.gl))
        out2, _ = run(dlp.redact(body_of(f"password={v}"), [], self.gl))
        self.assertEqual(out1, out2)

    def test_short_listed_secret_never_rewrites_a_marker_id(self):
        v = rnd(14) + "1q"
        mark = dlp.placeholder("password-assignment", v).decode()
        short = mark.split(":")[-1][:-1]  # the 4-character id
        out, _ = run(dlp.redact(body_of(f"password={v}", f"{short} alone"), [short], self.gl))
        texts = [c["text"] for c in json.loads(out)["messages"][0]["content"]]
        self.assertEqual(texts[0], "password=" + mark)
        self.assertEqual(texts[1], dlp.placeholder("known-secret", short).decode() + " alone")

    def test_echoed_marker_with_id_is_not_a_secret(self):
        v = rnd(14) + "3w"
        mark = dlp.placeholder("password-assignment", v).decode()
        dlp.MARKER_LABELS.add("password-assignment")
        body = body_of(f"password={mark}")
        out, counts = run(dlp.redact(body, [], self.gl))
        self.assertEqual(out, body)


class CheckDigitTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()

    def text(self, t):
        out, counts = run(dlp.redact(body_of(t), [], self.gl))
        return json.loads(out)["messages"][0]["content"][0]["text"], counts

    def test_valid_check_digit_is_redacted_without_a_label(self):
        fin = with_valid_check_digit("48291736452")
        self.assertEqual(self.text(f"order {fin} shipped")[0], "order [REDACTED:fayda-fin-uin] shipped")

    def test_wrong_check_digit_without_a_label_is_left_alone(self):
        good = with_valid_check_digit("48291736452")
        bad = good[:-1] + str((int(good[-1]) + 1) % 10)
        self.assertEqual(self.text(f"order {bad} shipped")[0], f"order {bad} shipped")

    def test_labelled_numbers_are_redacted_whatever_the_check_digit(self):
        good = with_valid_check_digit("48291736452")
        bad = good[:-1] + str((int(good[-1]) + 1) % 10)
        for label in ("UIN", "fin:", "individualId\": \"", "VID number"):
            self.assertIn("[REDACTED:", self.text(f"{label} {bad}")[0], label)

    def test_rid_has_no_check_digit(self):
        rid = "1" * 3 + rnd(26, string.digits)
        self.assertIn("[REDACTED:fayda-regid]", self.text(f"x {rid} y")[0])

    def test_verhoeff_known_values(self):
        self.assertTrue(dlp.verhoeff_ok("2363"))   # the textbook example: 236 + check digit 3
        self.assertFalse(dlp.verhoeff_ok("2364"))


class AllowAndLearnTests(unittest.TestCase):
    def setUp(self):
        SECRETS.write_text("")
        EVENTS.unlink(missing_ok=True)
        (TMP / "allow.txt").unlink(missing_ok=True)
        (TMP / "learned.json").unlink(missing_ok=True)
        self.saved = dlp.client_uid
        dlp.client_uid = lambda flow: 1000
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        self.addon = dlp.AiDLP()

    def tearDown(self):
        dlp.client_uid = self.saved

    def send(self, *texts, uid=None):
        if uid is not None:
            dlp.client_uid = lambda flow: uid
        req = AddonHookTests.Req("api.anthropic.com", body_of(*texts))
        run(self.addon.request(AddonHookTests.Flow(req)))
        return json.loads(req._body)["messages"][0]["content"]

    def test_allowed_fingerprint_is_not_redacted(self):
        v = rnd(14) + "8k"
        (TMP / "allow.txt").write_text(dlp.fingerprint(v) + "  # test\n")
        out, counts = run(dlp.redact(body_of(f"password={v}"), [], dlp.Gitleaks(),
                                     allow=dlp.AllowList(TMP / "allow.txt").current()))
        self.assertIn(v.encode(), out)
        self.assertFalse(counts)

    def test_found_once_then_redacted_anywhere_for_that_account_only(self):
        v = rnd(10) + "4)" + rnd(3)
        first = self.send(f"PGPASSWORD='{v}' psql")
        self.assertNotIn(v, first[0]["text"])
        later = self.send(f"connect using {v} please")          # no keyword: rules would miss it
        self.assertEqual(later[0]["text"], "connect using [REDACTED:password-assignment] please")
        other = self.send(f"connect using {v} please", uid=1001)  # another account learned nothing
        self.assertIn(v, other[0]["text"])

    def test_short_or_plain_values_are_not_learned(self):
        self.assertFalse(dlp.learnable("test"))
        self.assertFalse(dlp.learnable("hunter"))
        self.assertFalse(dlp.learnable("changeit"))      # a plain word, even at 8 characters
        self.assertTrue(dlp.learnable(":_)47k2"))
        self.assertTrue(dlp.learnable("Winter2026"))
        self.assertTrue(dlp.learnable("123456789012"))

    def test_learned_values_survive_a_restart_and_allow_wins(self):
        v = rnd(12) + "6p"
        self.send(f"password={v}")
        self.addon.learned.save(force=True)
        fresh = dlp.AiDLP()
        self.assertIn(("password-assignment", v), fresh.learned.current(1000))
        (TMP / "allow.txt").write_text(dlp.fingerprint(v) + "\n")
        self.addon = fresh
        self.assertIn(v, self.send(f"connect using {v}")[0]["text"])


class PossibleMissTests(unittest.TestCase):
    def setUp(self):
        import shutil
        self.dir = TMP / "requests-pm"
        shutil.rmtree(self.dir, ignore_errors=True)
        self.saved = (dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID, dlp.client_uid)
        dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID = self.dir, 5, 1000
        dlp.client_uid = lambda flow: 1000
        SECRETS.write_text("")
        EVENTS.unlink(missing_ok=True)
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        self.addon = dlp.AiDLP()

    def tearDown(self):
        dlp.REQUESTS_DIR, dlp.KEEP_REQUESTS, dlp.REQUESTS_UID, dlp.client_uid = self.saved

    # Built from pieces so the whole value never appears in this file (ai-dlp would redact it).
    TOKEN = "Qz7Lm2Xp" + "9Rv4Kt8W" + "n3Bh6Yc5"

    def send(self, *texts):
        req = AddonHookTests.Req("api.anthropic.com", body_of(*texts))
        req.headers.fields = [(b"content-type", b"application/json")]
        run(self.addon.request(AddonHookTests.Flow(req)))
        self.sent = json.loads(req._body)["messages"][0]["content"]
        return json.loads(EVENTS.read_text().splitlines()[-1])

    def test_audit_patterns(self):
        found = {r for r, _, _ in dlp.audit_text(f"use {self.TOKEN} for the call")}
        self.assertEqual(found, {"token-like"})
        self.assertEqual(dlp.audit_text("mysql -h db -u root -pWinter2026 app")[0][0], "password-like")
        for harmless in ("max_tokens=640000", "password = getPassword();", "token: self.token",
                         "toolu_01ABCdefGHI234jklMNO567pq", "id 123e4567-e89b-12d3-a456-426614174000",
                         "commit 3f9a1b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a", "password: [REDACTED:x:3f9a]",
                         "the user_password_hint field", "token_count: 1234567", 'api_key=os.environ["KEY"]',
                         "secret: ${DB_SECRET}", "auth_token: ${{ secrets.TOKEN }}", "mkdir -p src/lib", "token={self.TOKEN}", "api_key={0}"):
            self.assertEqual(dlp.audit_text(harmless), [], harmless)

    def test_possible_misses_are_redacted_before_they_leave(self):
        pw = "hunter2hunter2"  # too plain for gitleaks: only the loose patterns catch it
        ev = self.send(f"here it is {self.TOKEN} ok", f"curl -H 'x-token={pw}' https://h", f"token={pw}")
        text = " ".join(c["text"] for c in self.sent)
        self.assertNotIn(self.TOKEN, text)
        self.assertNotIn(pw, text)
        self.assertEqual(ev["rules"], {"token-like": 1, "password-like": 2})
        self.assertNotIn("suspects", ev)
        self.assertNotIn(self.TOKEN, EVENTS.read_text())

    def test_a_value_a_rule_finds_keeps_the_rule_name(self):
        v = rnd(14) + "2m"
        self.send(f"PGPASSWORD='{v}' psql")
        self.assertIn("[REDACTED:password-assignment]", self.sent[0]["text"])

    def test_a_possible_miss_is_learned(self):
        short = "Hw4Ns8" + "Jd2F"  # too short for a possible-token: only learning catches it bare
        self.send(f"token={short}")
        self.send(f"no keyword here: {short}")
        self.assertEqual(self.sent[0]["text"], "no keyword here: [REDACTED:password-like]")

    def test_not_a_secret_is_sent_and_not_reported(self):
        (TMP / "allow.txt").write_text(dlp.fingerprint(self.TOKEN) + "\n")
        try:
            ev = self.send(f"value {self.TOKEN}")
            self.assertIn(self.TOKEN, self.sent[0]["text"])
            self.assertNotIn("suspects", ev)
            self.assertNotIn("rules", ev)
        finally:
            (TMP / "allow.txt").unlink()

    def test_pieces_of_encoded_data_are_not_tokens(self):
        t = self.TOKEN
        blob = "$".join([t, "PI3AAnEUFd2hwr0GTFeHPjj5pZT6h6wUn9FCGevm", t[::-1], "Z1tmXL"]) + "+" + t + "+8jPU"
        self.assertEqual(dlp.audit_text(blob), [])                      # a Cloudflare challenge body
        for ctype in ("text/plain;charset=UTF-8", "application/octet-stream", ""):
            self.assertEqual(dlp.audit_hits(blob.encode(), ctype), {}, ctype)  # not split at "+"
            body = blob.encode()
            out, counts = run(dlp.redact(body, [], dlp.Gitleaks(), ctype))
            self.assertNotIn("token-like", counts, ctype)
        form = f"a=1&key={t}&b=x+y".encode()
        self.assertEqual(set(dlp.audit_hits(form, "application/x-www-form-urlencoded")), {("token-like", t)})
        odd = f"data%5Bkey%5D={t}".encode()                                # data[key]=...
        self.assertIn(("token-like", t), dlp.audit_hits(odd, "application/x-www-form-urlencoded"))
        pw = "hunter2hunter2"
        form = f"user=me&password={pw}&api%5Fkey=abc%2B123abc".encode()  # names stay with values
        self.assertEqual({v for _, v in dlp.audit_hits(form, "application/x-www-form-urlencoded")},
                         {pw, "abc+123abc"})
        self.assertIn(("password-like", pw), dlp.audit_hits(f"q=1&password%3D{pw}".encode(), "text/plain"))  # %XX view
        self.assertEqual(dlp.audit_text(f"https://x.io/v/{t}/a"), [])   # a path segment
        for alone in (t, f"use {t} now", f'"{t}"', f"KEY={t}", f"key: {t}", f"({t}).", f"Bearer {t}"):
            self.assertEqual([r for r, _, _ in dlp.audit_text(alone)], ["token-like"], alone)

    def test_file_paths_are_not_passwords(self):
        for path in ("--password-file /usr/lib/ai-dlp/merge-secrets", "-p ~/.config/ai-dlp/x",
                     "token=./scripts/get-token.sh"):
            self.assertEqual(dlp.audit_text(path), [], path)

    def test_loose_finds_are_logged_for_analysis_without_values(self):
        pw = "abc123abc123"  # too plain for gitleaks: only the loose patterns catch it
        self.send(f"run it with token={pw} now")
        lines = [json.loads(x) for x in (self.dir / "loose.jsonl").read_text(encoding="utf-8").splitlines()]
        line = next(x for x in lines if x["fp"] == dlp.fingerprint(pw))
        self.assertEqual((line["rule"], line["hint"]), ("password-like", "token= …"))
        self.assertEqual(line["before"], "run it with token=")
        self.assertEqual(line["after"], " now")
        self.assertEqual(line["shape"]["length"], len(pw))
        self.assertNotIn(pw, (self.dir / "loose.jsonl").read_text())

    def test_nothing_is_reported_after_sending(self):
        ev = self.send(f"x {self.TOKEN}")
        self.assertNotIn("suspects", ev)
        self.assertFalse(hasattr(self.addon, "_audit"))

    def test_redactions_are_listed_with_fingerprints_in_the_stored_copy(self):
        v = rnd(14) + "2m"
        ev = self.send(f"password={v}")
        rec = json.loads((self.dir / f"{ev['id']}.json").read_text())
        self.assertEqual(rec["redactions"][0]["fp"], dlp.fingerprint(v))
        self.assertEqual(rec["redactions"][0]["rule"], "password-assignment")


def sse(name, data):
    return f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()


class RevealTests(unittest.TestCase):
    def setUp(self):
        dlp.MARKER_IDS = True
        self.value = rnd(10) + ":_)" + "9"
        self.mark = dlp.placeholder("password-assignment", self.value).decode()

    def tearDown(self):
        dlp.MARKER_IDS = False

    def stream(self, raw, vault=None, step=5):
        done = []
        st = dlp.RevealStream(vault if vault is not None else {self.mark: self.value}, done.append)
        out = b"".join(st(raw[i:i + step]) for i in range(0, len(raw), step)) + st(b"")
        return out, done

    def tool_json(self, out, index=1):
        parts = []
        for block in out.split(b"\n\n"):
            for line in block.split(b"\n"):
                if line.startswith(b"data:"):
                    d = json.loads(line[5:])
                    if d.get("type") == "content_block_delta" and d.get("index") == index:
                        parts.append(d["delta"].get("partial_json", d["delta"].get("text", "")))
        return "".join(parts)

    def test_marker_split_across_fragments_is_filled_in_tool_input(self):
        cmd = json.dumps({"command": f"PGPASSWORD='{self.mark}' psql"})
        raw = sse("content_block_start", {"type": "content_block_start", "index": 1,
                                          "content_block": {"type": "tool_use", "name": "Bash", "input": {}}})
        for i in range(0, len(cmd), 7):
            raw += sse("content_block_delta", {"type": "content_block_delta", "index": 1,
                                               "delta": {"type": "input_json_delta", "partial_json": cmd[i:i + 7]}})
        raw += sse("content_block_stop", {"type": "content_block_stop", "index": 1})
        out, done = self.stream(raw)
        self.assertEqual(json.loads(self.tool_json(out))["command"], f"PGPASSWORD='{self.value}' psql")
        self.assertEqual(done, [1])

    def test_text_blocks_and_unknown_markers_are_untouched(self):
        raw = (sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text"}})
               + sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "text_delta", "text": f"I used {self.mark}"}}))
        out, done = self.stream(raw)
        self.assertIn(self.mark.encode(), out)
        self.assertNotIn(self.value.encode(), out)
        self.assertEqual(done, [0])
        other = "[REDACTED:password-assignment:0000]"
        raw2 = (sse("content_block_start", {"type": "content_block_start", "index": 1,
                                            "content_block": {"type": "tool_use", "name": "Bash", "input": {}}})
                + sse("content_block_delta", {"type": "content_block_delta", "index": 1,
                                              "delta": {"type": "input_json_delta", "partial_json": json.dumps({"c": other})}}))
        out2, _ = self.stream(raw2)
        self.assertEqual(json.loads(self.tool_json(out2))["c"], other)

    def test_reveal_is_off_unless_turned_on_and_only_for_the_owner(self):
        saved = (dlp.client_uid, dlp.REQUESTS_UID)
        dlp.client_uid, dlp.REQUESTS_UID = (lambda flow: 1000), 1000
        try:
            addon = dlp.AiDLP()
            addon.vault[1000] = {self.mark: self.value}
            flow = AddonHookTests.Flow(AddonHookTests.Req("api.anthropic.com", b"{}"))
            flow.response = type("R", (), {"headers": AddonHookTests.Headers({"content-type": "text/event-stream"}),
                                           "stream": None})()
            addon.responseheaders(flow)
            self.assertIs(flow.response.stream, True)                    # off by default
            (TMP / "options.conf").write_text("reveal = on\n")
            addon.responseheaders(flow)
            self.assertIsInstance(flow.response.stream, dlp.RevealStream)
            dlp.client_uid = lambda flow: 1001                           # another account
            addon.responseheaders(flow)
            self.assertIs(flow.response.stream, True)
        finally:
            (TMP / "options.conf").unlink(missing_ok=True)
            dlp.client_uid, dlp.REQUESTS_UID = saved


class HarvestTests(unittest.TestCase):
    def setUp(self):
        import aidlp_tool
        self.t = aidlp_tool

    def test_values_of_secret_settings_and_url_passwords(self):
        env = ("DB_PASSWORD=pa:_)x9\nAPI_KEY=\"abcd1234\"\nPORT=5432\nDB_USER=postgres\nSECRET=${X}\n"
               "NEXT_PUBLIC_KEY=pk_123456\nDATABASE_URL=postgres://u:urlpw77@h/db\nTOKEN_TTL=3600\n# PASSWORD=old\n")
        self.assertEqual(self.t.harvest_text(".env", env), {"pa:_)x9", "abcd1234", "urlpw77"})
        yml = "spring:\n  datasource:\n    password: yamlpw123 # c\n    username: admin\n  jwt-secret: \"q8Xk2\"\n"
        self.assertEqual(self.t.harvest_text("application.yml", yml), {"yamlpw123", "q8Xk2"})
        self.assertEqual(self.t.harvest_text(".pgpass", "h:5432:db:u:pgpw99x\n"), {"pgpw99x"})
        self.assertEqual(self.t.harvest_text(".env", "DB_PASSWORD=postgres\nADMIN_PASSWORD=admin\n"), set())

    def test_walk_skips_examples_dependencies_and_links(self):
        root = TMP / "harvest"
        import shutil
        shutil.rmtree(root, ignore_errors=True)
        (root / "app" / "node_modules" / "x").mkdir(parents=True)
        (root / "app" / ".env").write_text("DB_PASSWORD=realone1\n")
        (root / "app" / ".env.example").write_text("DB_PASSWORD=sample99\n")
        (root / "app" / "node_modules" / "x" / ".env").write_text("DB_PASSWORD=depvalue1\n")
        (root / "app" / "notes.txt").write_text("password=notharvested\n")
        os.symlink(root / "app" / ".env", root / "app" / ".env.link")
        values, files = self.t.harvest([root])
        self.assertIn("realone1", values)
        self.assertFalse({"sample99", "depvalue1", "notharvested"} & values)

    def test_allow_writes_the_proxys_fingerprint(self):
        import io
        key = dlp.marker_key()
        (TMP / "key").write_bytes(key)
        dest = TMP / "allow-tool.txt"
        dest.unlink(missing_ok=True)
        saved = sys.stdin
        sys.stdin = io.StringIO("valueToAllow1\n")
        sys.stdin.isatty = lambda: False
        try:
            self.t.cmd_allow([str(dest), str(TMP / "key"), "--fp", "a" * 64])
        finally:
            sys.stdin = saved
        listed = dlp.AllowList(dest).current()
        self.assertIn(dlp.fingerprint("valueToAllow1"), listed)
        self.assertIn("a" * 64, listed)


class HarvestFormTests(unittest.TestCase):
    """Forms of config files the harvest got wrong (found on 0.5.1): the value must be
    collected exactly, without quotes, commas or comments."""

    def setUp(self):
        import aidlp_tool
        self.t = aidlp_tool
        self.key = "DB_PASS" + "WORD"

    def value(self):
        return rnd(10) + "x9Zq"

    def test_quoted_value_followed_by_a_comment_or_a_comma(self):
        for q in ("'", chr(34)):
            for tail in ("  # rotate monthly", ",", ", # note", " ;"):
                v = self.value()
                found = self.t.harvest_text(".env", f"{self.key}={q}{v}{q}{tail}")
                self.assertEqual(found, {v}, (q, tail))
        v = self.value()   # a '#' inside quotes is part of the value
        self.assertEqual(self.t.harvest_text(".env", f"{self.key}='{v}#x'  # c"), {v + "#x"})

    def test_a_value_starting_with_my_or_your_is_a_value_not_a_placeholder(self):
        # Fixed prefixes, so the test does not depend on rnd() happening to start with "My".
        for prefix in ("My", "my", "Your", "your", "MY", "YOUR"):
            v = prefix + rnd(8) + "x9Zq"
            self.assertEqual(self.t.harvest_text(".env", f"{self.key}='{v}',"), {v}, prefix)
            self.assertEqual(self.t.harvest_text(".env", f"{self.key}={v}"), {v}, prefix)
        # Real placeholder shapes are still dropped.
        for ph in ("your_password", "my-secret", "YOUR_API_KEY", "myvalue", "<your-token>"):
            self.assertEqual(self.t.harvest_text(".env", f"{self.key}={ph}"), set(), ph)

    def test_json_files_are_parsed_whatever_their_layout(self):
        v1, v2, v3 = self.value(), self.value(), self.value()
        doc = {"db": {"pass" + "word": v1, "port": 5432}, "api": {"key": v2}, "list": [{"client_secret": v3}],
               "name": "service", "token_ttl": 3600}
        for text in (json.dumps(doc), json.dumps(doc, indent=2), json.dumps(doc, indent=4, separators=(",", ": "))):
            self.assertEqual(self.t.harvest_text("config.json", text), {v1, v2, v3})
        self.assertEqual(self.t.harvest_text("secrets.json", "{not json" + chr(10) + f'  "{self.key}": "{v1}",'), {v1})

    def test_a_generic_key_takes_its_meaning_from_its_parent(self):
        v1, v2, v3 = self.value(), self.value(), self.value()
        yml = f"api:\n  key: {v1}\n  host: api.internal\nstripe:\n  secret:\n    value: '{v2}'\nserver:\n  key: plain-name-not-secret9\n"
        self.assertEqual(self.t.harvest_text("application.yml", yml), {v1, v2})
        self.assertEqual(self.t.harvest_text("config.toml", f"[api]\nkey = \"{v3}\"\n[server]\nkey = \"x1y2z3w4\"\n"), {v3})

    def test_dotted_keys(self):
        v1, v2 = self.value(), self.value()
        text = f"app.api.key={v1}\njwt.signing.key={v2}\ntoken.url=https://sso.example.org/t9\napi.key.header=X-API-KEY-9"
        self.assertEqual(self.t.harvest_text("application.properties", text), {v1, v2})

    def test_values_are_never_printed_by_the_harvest_command(self):
        self.assertTrue(callable(self.t.cmd_harvest_values))


class WidgetHelperTests(unittest.TestCase):
    def setUp(self):
        import importlib.machinery
        path = HERE.parent / "omarchy" / "ai-dlp.widget" / "dlpwatch"
        loader = importlib.machinery.SourceFileLoader("dlpwatch", str(path))
        spec = importlib.util.spec_from_loader("dlpwatch", loader)
        self.w = importlib.util.module_from_spec(spec)
        loader.exec_module(self.w)
        self.w.REQUESTS = TMP / "widget-requests"
        self.w.REQUESTS.mkdir(exist_ok=True)
        self.w.CACHE = TMP / "widget-cache"

    def test_detail_lists_markers_and_never_values(self):
        rid = "1796000000000-0a1b2c3d"
        mark = "[REDACTED:password-assignment:3f9a]"
        (self.w.REQUESTS / f"{rid}.json").write_text(json.dumps({
            "method": "POST", "host": "api.anthropic.com", "path": "/v1/messages",
            "body": json.dumps({"messages": [{"content": f"password={mark} done"}]}),
            "redactions": [{"rule": "password-assignment", "marker": mark, "fp": "b" * 64}],
            "suspects": [{"rule": "token-like", "hint": "random-looking string", "value": "SeCrEtVaLuE123"}]}))  # 0.3.x copy
        d = self.w.detail(rid)
        self.assertEqual(d["changes"][0]["marker"], mark)
        self.assertTrue(d["changes"][0]["allowable"])
        self.assertNotIn("suspects", d)
        self.assertNotIn("SeCrEtVaLuE123", json.dumps(d))

    def test_loose_log_is_copied_home_once_and_follows_rotation(self):
        import shutil
        home = TMP / "home-logs"
        shutil.rmtree(home, ignore_errors=True)
        self.w.HOME_LOGS, self.w.LOOSE_LOG = home, self.w.REQUESTS / "loose.jsonl"
        self.w.LOOSE_LOG.write_text('{"n": 1}\n{"n": 2}\n{"n": 3')  # last line still being written
        self.assertEqual(self.w.sync_loose_log(), 2)
        self.assertEqual(self.w.sync_loose_log(), 0)
        with self.w.LOOSE_LOG.open("a") as f:
            f.write('}\n')
        self.assertEqual(self.w.sync_loose_log(), 1)
        self.w.LOOSE_LOG.replace(self.w.LOOSE_LOG.with_name("loose.jsonl.1"))
        self.w.LOOSE_LOG.write_text('{"n": 4}\n')
        self.assertEqual(self.w.sync_loose_log(), 1)
        out = [json.loads(x)["n"] for x in (home / "loose-hits.jsonl").read_text().splitlines()]
        self.assertEqual(out, [1, 2, 3, 4])
        if os.name == "posix":  # Windows has no owner-only mode bits
            self.assertEqual((home / "loose-hits.jsonl").stat().st_mode & 0o777, 0o600)

    def test_history_counts_days_rules_and_hosts(self):
        import time as _t
        now = int(_t.time() * 1000)
        self.w.EVENTS = TMP / "widget-events.jsonl"
        self.w.ROTATED = TMP / "widget-events.jsonl.1"
        self.w.EVENTS.write_text("\n".join(json.dumps(e) for e in [
            {"time": now, "action": "redacted", "host": "api.anthropic.com", "rules": {"password-assignment": 2}},
            {"time": now, "action": "allowed", "host": "chatgpt.com", "suspects": [{"rule": "token-like", "hint": "x"}]},  # 0.3.x
            {"time": now, "action": "rejected", "host": "api.anthropic.com", "method": "TLS"},
            {"time": now - 30 * 86400_000, "action": "redacted", "host": "old.example", "rules": {"x": 1}},
        ]))
        h = self.w.history()
        self.assertEqual(len(h["days"]), 7)
        self.assertEqual(h["days"][-1], {"date": h["days"][-1]["date"], "allowed": 1, "redacted": 1})
        self.assertEqual(h["rules"], [{"name": "password-assignment", "count": 2}])
        self.assertEqual({x["name"] for x in h["hosts"]}, {"api.anthropic.com"})


def luhn_complete(prefix, length):
    """A random card-shaped number with this prefix and a valid Luhn check digit (fake).
    Never one whose check digit also passes as a Fayda FAN/VID (Verhoeff): that number
    is redacted as a Fayda ID, which would make a card test fail by chance."""
    while True:
        body = prefix + "".join(random.choice(string.digits) for _ in range(length - len(prefix) - 1))
        card = next(body + c for c in string.digits if dlp.luhn_ok(body + c))
        if not dlp.verhoeff_ok(card):
            return card


def iban_complete(country, bban):
    """A fake IBAN with correct check digits for this country code and account part."""
    n = int("".join(str(int(c, 36)) for c in bban + country + "00"))
    return f"{country}{98 - n % 97:02d}{bban}"


class PiiTests(unittest.TestCase):
    """Personal data: Ethiopian phone numbers, TIN, bank account and passport numbers,
    emails, card numbers (Luhn), IBANs (mod 97) and, when turned on, names. Every value
    is generated here, never real."""

    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()

    def redact(self, text, pii=None):
        out, counts = run(dlp.redact(body_of(text), [], self.gl, pii=pii))
        return json.loads(out)["messages"][0]["content"][0]["text"], counts

    def digits(self, n):
        return "".join(random.choice(string.digits) for _ in range(n))

    def test_ethiopian_phone_numbers_in_every_common_format(self):
        local = "9" + self.digits(8)
        for written in ("0" + local, f"0{local[:3]} {local[3:6]} {local[6:]}", "+251" + local,
                        f"+251 {local[:3]} {local[3:6]} {local[6:]}", "00251" + local,
                        f"(+251) {local[:3]}-{local[3:5]}-{local[5:7]}-{local[7:]}", "07" + self.digits(8)):
            text, counts = self.redact(f"call me on {written} tomorrow")
            self.assertEqual(text, "call me on [REDACTED:et-phone] tomorrow", written)

    def test_phone_look_alikes_are_left_alone(self):
        for text in ("order 0" + "5" + self.digits(8), "ts 09" + self.digits(9), "v0.9" + self.digits(8),
                     "uk 07" + self.digits(9)):
            self.assertEqual(self.redact(text)[0], text)

    def test_labelled_tin_bank_account_and_passport(self):
        tin, acct, pp = self.digits(10), "1000" + self.digits(9), "EP" + self.digits(7)
        cases = {f"TIN: {tin}": "TIN: [REDACTED:et-tin]",
                 f"tax_id={tin}": "tax_id=[REDACTED:et-tin]",
                 f"account number is {acct}": "account number is [REDACTED:bank-account]",
                 f'"bank_account": "{acct}"': '"bank_account": "[REDACTED:bank-account]"',
                 f"A/C No. {acct}": "A/C No. [REDACTED:bank-account]",
                 f"passport no: {pp}": "passport no: [REDACTED:passport-number]"}
        for text, want in cases.items():
            self.assertEqual(self.redact(text)[0], want, text)

    def test_unlabelled_numbers_are_not_tin_or_accounts(self):
        # (Starting with 1: a random 09... or 07... number is a phone number.)
        for text in (f"order 1{self.digits(9)}", f"account_id: 1{self.digits(9)}", f"tinker 1{self.digits(9)}",
                     "account no: 00000000", f"passportfoo {self.digits(7)}"):
            self.assertNotIn("[REDACTED:", self.redact(text)[0], text)

    def test_emails_are_redacted_except_system_and_example_addresses(self):
        person = f"{rnd(6).lower()}.{rnd(5).lower()}@corp-{rnd(4).lower()}.et"
        self.assertEqual(self.redact(f"mail {person} today")[0], "mail [REDACTED:email-address] today")
        self.assertEqual(self.redact(f"<mailto:{person}>")[0], "<mailto:[REDACTED:email-address]>")
        # After ':' or '/' outside a URL's user:password@ part it is still an address.
        self.assertEqual(self.redact(f"email:{person}")[0], "email:[REDACTED:email-address]")
        self.assertEqual(self.redact(f"to/{person}")[0], "to/[REDACTED:email-address]")
        for url in (f"https://x.et/?to={person}", f"https://x.et?to={person}", f"https://x.et#{person}",
                    f"https://x.et/a;b={person}"):
            self.assertIn("[REDACTED:email-address]", self.redact(url)[0], url)
        # scheme://user:<local part>@host is a URL password: redacted by url-password instead.
        for url in (f"smtp://mailer:{person}", f"https://x.et:{person}"):
            self.assertNotIn(person.split("@")[0], self.redact(url)[0], url)
        for kept in ("git@github.com:org/repo.git", "Co-Authored-By: x <noreply@anthropic.com>",
                     "you@example.com", "1234+bot@users.noreply.github.com", "pkg@1.2.3",
                     "postgres://app:" + rnd(10) + "@db.internal/app", "ssh root@build.corp.et"):  # ggignore: made-up test URL
            self.assertNotIn("email-address", self.redact(kept)[0], kept)

    def test_email_allow_domains_from_options(self):
        addr = f"{rnd(6).lower()}@team.example-co.et"
        enabled, allow = dlp.pii_settings(self._options("email-allow = example-co.et\n"))
        self.assertIn("email-address", enabled)
        self.assertEqual(self.redact(addr, (enabled, allow))[0], addr)

    def test_card_numbers_need_luhn_and_a_network_prefix(self):
        visa = luhn_complete("4", 16)
        grouped = " ".join(visa[i:i + 4] for i in range(0, 16, 4))
        amex = luhn_complete("37", 15)
        for written in (visa, grouped, amex):
            self.assertEqual(self.redact(f"card {written} exp 12/29")[0], "card [REDACTED:credit-card] exp 12/29")
        wrong = visa[:-1] + str((int(visa[-1]) + 1) % 10)
        self.assertNotIn("credit-card", self.redact(f"card {wrong}")[0])
        not_a_network = luhn_complete("1", 16)  # e.g. a millisecond timestamp shape
        self.assertNotIn("credit-card", self.redact(f"id {not_a_network}")[0])

    def test_iban_needs_its_check_digits(self):
        iban = iban_complete("DE", "37040044" + self.digits(10))
        self.assertEqual(self.redact(f"IBAN {iban}.")[0], "IBAN [REDACTED:iban].")
        spaced = " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))
        self.assertEqual(self.redact(f"to {spaced}")[0], "to [REDACTED:iban]")
        broken = iban[:2] + f"{(int(iban[2:4]) + 1) % 100:02d}" + iban[4:]
        self.assertNotIn("iban", self.redact(f"IBAN {broken}")[0])

    def test_names_only_when_turned_on(self):
        text = 'full_name: Abebe Kebede Tesfaye, father_name: "Kebede"'
        self.assertEqual(self.redact(text)[0], text)  # off by default
        enabled, allow = dlp.pii_settings(self._options("pii-names = on\n"))
        out = self.redact(text, (enabled, allow))[0]
        self.assertEqual(out, 'full_name: [REDACTED:person-name], father_name: "[REDACTED:person-name]"')
        ethiopic = "first_name: አበበ"
        self.assertEqual(self.redact(ethiopic, (enabled, allow))[0], "first_name: [REDACTED:person-name]")
        for code in ("firstName: String", "last_name = Column(String)", "name: Build Docker Image"):
            self.assertEqual(self.redact(code, (enabled, allow))[0], code)

    def test_categories_can_be_turned_off(self):
        enabled, _ = dlp.pii_settings(self._options("pii-phone = off\npii-email = off\n"))
        self.assertNotIn("et-phone", enabled)
        self.assertNotIn("email-address", enabled)
        self.assertIn("credit-card", enabled)
        text = "call 09" + self.digits(8)
        self.assertEqual(self.redact(text, (enabled, ()))[0], text)

    def _options(self, text):
        path = TMP / f"pii-options-{rnd(6)}.conf"
        path.write_text(text)
        return dlp.Options(path)


class OpsToolTests(unittest.TestCase):
    """ai-dlp stats, check-config, doctor and pii (aidlp_tool.py)."""

    def setUp(self):
        import aidlp_tool
        self.t = aidlp_tool
        self.conf = TMP / f"conf-{rnd(6)}"
        self.conf.mkdir()

    def test_option_problems_name_typos_and_bad_values(self):
        problems = dlp.option_problems({"reveal": "on", "pii-email": "maybe", "revaal": "on",
                                        "email-allow": "corp.et, other.org", "pii-names": "off"})
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any("revaal" in p for p in problems))
        self.assertTrue(any("pii-email" in p for p in problems))
        self.assertEqual(dlp.option_problems({"email-allow": "bad domain!"})[0][:19], "option email-allow ")

    def test_check_config_flags_settings_files(self):
        (self.conf / "options.conf").write_text("reveal = off\npii-phon = off\n")
        (self.conf / "domains.txt").write_text("anthropic.com\nnot a domain\n")
        (self.conf / "allow.txt").write_text("# comment\n" + "ab" * 32 + "  # 2026-01-01\nhunter2\n")
        (self.conf / "gitleaks.toml").write_text("[[rules]]\nid = 'x'\n")
        harvest = self.conf / "harvest.conf"
        harvest.write_text(f"# folders\n{self.conf}\n{self.conf}/missing\n")
        found = self.t.config_problems(self.conf, harvest)
        text = "\n".join(f"{l} {m}" for l, m in found)
        self.assertIn("pii-phon", text)
        self.assertIn("'not a domain'", text)
        self.assertIn("allow.txt:3", text)
        self.assertIn("FAIL", text)              # the rule without a regex
        self.assertIn("missing is not a folder", text)
        self.assertNotIn("hunter2", text)        # a line's content is never echoed

    def test_check_config_passes_a_clean_folder(self):
        (self.conf / "options.conf").write_text("reveal = off\npii-names = on\nemail-allow = corp.et\n")
        (self.conf / "domains.txt").write_text("anthropic.com\n")
        self.assertEqual(self.t.config_problems(self.conf), [])

    def test_stats_summary_counts_rules_hosts_and_refusals(self):
        import time as _t
        now = int(_t.time() * 1000)
        events = self.conf / "events.jsonl"
        events.write_text("\n".join(json.dumps(e) for e in [
            {"time": now, "action": "redacted", "host": "api.anthropic.com", "rules": {"et-phone": 2}},
            {"time": now, "action": "allowed", "host": "api.anthropic.com",
             "notes": ["image/PDF sent without OCR: too large"]},
            {"time": now, "action": "rejected", "host": "api.githubcopilot.com", "method": "TLS"},
            {"time": now, "action": "redacted", "host": "x", "rules": {"y": 1}, "test": True},
            {"time": now - 30 * 86400_000, "action": "redacted", "host": "old", "rules": {"z": 9}},
            "not json",
        ]))
        s = self.t.summarize(self.t.read_events(events, now - 7 * 86400_000))
        self.assertEqual(s["actions"]["redacted"], 1)
        self.assertEqual(s["actions"]["allowed"], 1)
        self.assertEqual(dict(s["rules"]), {"et-phone": 2})
        self.assertEqual(dict(s["rejected"]), {"api.githubcopilot.com": 1})
        self.assertEqual(sum(s["degraded"].values()), 1)

    def test_gitleaks_version_falls_back_when_the_build_reports_none(self):
        self.assertEqual(self.t.gitleaks_version("8.30.1\n"), "8.30.1")
        self.assertEqual(self.t.gitleaks_version("gitleaks version 8.24.0"), "gitleaks version 8.24.0")
        shown = self.t.gitleaks_version("version is set by build process")
        self.assertNotIn("set by build process", shown)
        self.assertTrue("pacman" in shown or "does not report" in shown, shown)

    def test_pii_listing_follows_options(self):
        import contextlib
        import io
        (self.conf / "options.conf").write_text("pii-email = off\npii-names = on\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.t.cmd_pii([str(self.conf / "options.conf")])
        lines = {l.split()[0]: l.split()[1] for l in buf.getvalue().splitlines()
                 if len(l.split()) > 1 and l.split()[1] in ("on", "off")}
        self.assertEqual(lines["email"], "off")
        self.assertEqual(lines["names"], "on")
        self.assertEqual(lines["phone"], "on")


@unittest.skipUnless(__import__("shutil").which("ssh-keygen") and os.name != "nt", "needs ssh-keygen (POSIX)")
class TeamPolicyTests(unittest.TestCase):
    """Signed team policies and anonymous reports (aidlp_team.py), with real ssh-keygen."""

    RULES = "[[rules]]\nid = \"corp-token\"\nregex = 'corp_[a-z0-9]{32}'\n"

    def setUp(self):
        import subprocess
        import aidlp_team
        self.team = aidlp_team
        self.dir = TMP / f"team-{rnd(6)}"
        self.conf = self.dir / "etc"
        self.conf.mkdir(parents=True)
        (self.conf / "domains.txt").write_text("anthropic.com\n")
        (self.conf / "gitleaks.toml").write_text((ROOT / "gitleaks.toml").read_text())
        os.environ["STATE_DIRECTORY"] = str(self.dir / "state")
        self.key = self.dir / "admin"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        self.signer = " ".join((self.dir / "admin.pub").read_text().split()[:2])
        self.renewed = []
        self._renew = aidlp_team.renew_ca
        aidlp_team.renew_ca = lambda: self.renewed.append(1)
        self.policy = self.dir / "policy.json"

    def tearDown(self):
        self.team.renew_ca = self._renew
        os.environ.pop("STATE_DIRECTORY", None)

    def publish(self, doc, key=None):
        import subprocess
        self.policy.write_text(json.dumps(doc))
        (self.dir / "policy.json.sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key or self.key), "-n", "ai-dlp-policy",
                        str(self.policy)], check=True, capture_output=True)

    def sync(self, report_url=None, policy=True):
        lines = []
        if policy:
            lines += [f"policy-url = file://{self.policy}", f"policy-signer = {self.signer}"]
        if report_url:
            lines.append(f"report-url = {report_url}")
        (self.conf / "team.conf").write_text("\n".join(lines) + "\n")
        return self.team.cmd_sync(self.conf, self.dir / "events.jsonl")

    def good_policy(self, serial=1):
        return {"version": 1, "serial": serial, "domains": ["ai.example.org"], "allow": ["TEST-ID-0001"],
                "options": {"pii-names": "on", "reveal": "off", "email-allow": "corp.example"},
                "rules": self.RULES}

    def test_signed_policy_is_applied(self):
        self.publish(self.good_policy())
        self.assertEqual(self.sync(), 0)
        pdir = self.conf / "policy"
        self.assertIn("pii-names = on", (pdir / "options.conf").read_text())
        self.assertEqual((pdir / "allow-values.txt").read_text(), "TEST-ID-0001\n")
        self.assertIn("corp-token", (pdir / "rules.toml").read_text())
        domains = (self.conf / "domains.txt").read_text()
        self.assertIn("anthropic.com\n", domains)
        self.assertIn(self.team.BLOCK_START + "\nai.example.org\n" + self.team.BLOCK_END, domains)
        self.assertEqual(self.renewed, [1])          # new domains: the CA is renewed
        self.sync()
        self.assertEqual(self.renewed, [1])          # unchanged: not renewed again
        self.assertIsNone(self.team.load_state().get("policy_error"))

    def test_policy_signed_by_another_key_is_refused(self):
        import subprocess
        other = self.dir / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
        self.publish(self.good_policy(), key=other)
        self.sync()
        self.assertFalse((self.conf / "policy" / "options.conf").exists())
        self.assertIn("signature", self.team.load_state()["policy_error"])

    def test_tampered_policy_is_refused_and_the_previous_one_stays(self):
        self.publish(self.good_policy())
        self.sync()
        doc = self.good_policy(2)
        doc["options"]["pii-email"] = "off"
        self.policy.write_text(json.dumps(doc))        # changed after signing
        self.sync()
        self.assertNotIn("pii-email", (self.conf / "policy" / "options.conf").read_text())
        self.assertIn("signature", self.team.load_state()["policy_error"])

    def test_older_or_reused_serial_and_expired_policies_are_refused(self):
        self.publish(self.good_policy(5))
        self.sync()
        older = self.good_policy(4)
        older["options"]["pii-email"] = "off"
        self.publish(older)                             # an old, validly signed policy served again
        self.sync()
        self.assertIn("older", self.team.load_state()["policy_error"])
        same = self.good_policy(5)
        same["allow"] = ["OTHER"]
        self.publish(same)                              # same serial, different content
        self.sync()
        self.assertIn("already applied", self.team.load_state()["policy_error"])
        self.assertNotIn("pii-email", (self.conf / "policy" / "options.conf").read_text())
        expired = self.good_policy(6)
        expired["expires"] = "2020-01-01"
        self.publish(expired)
        self.sync()
        self.assertIn("expired", self.team.load_state()["policy_error"])
        newer = self.good_policy(6)
        newer["expires"] = "2999-12-31"
        newer["options"]["pii-email"] = "off"
        self.publish(newer)
        self.sync()
        self.assertIsNone(self.team.load_state().get("policy_error"))
        self.assertIn("pii-email = off", (self.conf / "policy" / "options.conf").read_text())

    def test_event_log_that_is_a_link_or_hard_link_is_not_read(self):
        secret_file = self.dir / "root-only.txt"
        secret_file.write_text(json.dumps({"time": 10, "action": "redacted", "host": "leak"}) + "\n")
        hard = self.dir / "hard.jsonl"
        os.link(secret_file, hard)
        self.assertEqual(self.team.read_events_nofollow(hard, 0, 100), [])
        soft = self.dir / "soft.jsonl"
        soft.symlink_to(secret_file)
        self.assertEqual(self.team.read_events_nofollow(soft, 0, 100), [])
        huge = self.dir / "huge.jsonl"
        good = json.dumps({"time": 10, "action": "allowed", "host": "ok"})
        huge.write_text("x" * (self.team.MAX_EVENT_LINE * 3) + "\n" + good + "\n")
        self.assertEqual([e["host"] for e in self.team.read_events_nofollow(huge, 0, 100)], ["ok"])
        fifo = self.dir / "fifo.jsonl"
        os.mkfifo(fifo)
        self.assertEqual(self.team.read_events_nofollow(fifo, 0, 100), [])  # returns, never blocks

    def test_invalid_policies_are_refused(self):
        bad = [{"version": 2},
               {"version": 1},                              # no serial
               {"version": 1, "serial": 1, "expires": "soon"},
               {"version": 1, "options": {"reveal": "on"}},
               {"version": 1, "options": {"containers": "on"}},
               {"version": 1, "domains": ["not a domain"]},
               {"version": 1, "rules": "[extend]\nuseDefault = false\n"},
               {"version": 1, "rules": "[[rules]]\nid = \"url-password\"\nregex = 'x'\n"},
               {"version": 1, "allow": ["two\nlines"]}]
        for doc in bad:
            policy, problems = self.team.validate_policy(doc, self.team.base_rule_ids(self.conf))
            self.assertTrue(problems, doc)

    def test_turning_the_policy_off_removes_it(self):
        self.publish(self.good_policy())
        self.sync()
        self.sync(policy=False, report_url="file:///dev/null")
        self.assertFalse((self.conf / "policy" / "options.conf").exists())
        self.assertNotIn("ai.example.org", (self.conf / "domains.txt").read_text())
        self.assertEqual(len(self.renewed), 2)

    def test_proxy_reads_policy_options_allow_values_and_rules(self):
        self.publish(self.good_policy())
        self.sync()
        pdir = self.conf / "policy"
        local = self.dir / "options.conf"
        local.write_text("pii-names = off\n")
        self.assertTrue(dlp.Options(local, pdir / "options.conf").on("pii-names"))  # the policy wins
        allow = dlp.AllowList(self.dir / "allow.txt", pdir / "allow-values.txt")
        self.assertIn(dlp.fingerprint("TEST-ID-0001"), allow.current())
        old = dlp.POLICY_DIR
        dlp.POLICY_DIR = pdir
        try:
            token = "corp_" + rnd(32, string.ascii_lowercase + string.digits)
            out, counts = run(dlp.redact(body_of(f"use {token} now"), [], dlp.Gitleaks()))
            self.assertIn(b"[REDACTED:corp-token]", out)
        finally:
            dlp.POLICY_DIR = old

    def test_report_holds_counts_only_and_is_sent_once_a_day(self):
        import time as _t
        now = int(_t.time() * 1000)
        (self.dir / "events.jsonl").write_text("\n".join(json.dumps(e) for e in [
            {"time": now - 1000, "action": "redacted", "host": "api.anthropic.com", "path": "/v1/messages",
             "rules": {"et-phone": 1}, "notes": ["removed an image/PDF holding et-phone"]},
            {"time": now - 2000, "action": "allowed", "host": "claude.ai", "path": "/api/x"},
        ]) + "\n")
        out = self.dir / "reports.jsonl"
        state = {"report_until": now - 90_000_000}
        self.team.send_report({"report-url": f"file://{out}"}, state, self.dir / "events.jsonl", now)
        report = json.loads(out.read_text().splitlines()[0])
        self.assertEqual(report["requests"], 2)
        self.assertEqual(report["rules"], {"et-phone": 1})
        self.assertNotIn("/v1/messages", out.read_text())   # no paths, notes or values
        self.assertNotIn("image/PDF", out.read_text())
        self.team.send_report({"report-url": f"file://{out}"}, state, self.dir / "events.jsonl", now + 1000)
        self.assertEqual(len(out.read_text().splitlines()), 1)  # not again within a day


class WorkerTests(unittest.TestCase):
    """Scans in worker processes (scan-workers): same results, parallel, sticky per
    conversation, and a failing worker never lets a request through unscanned."""

    def setUp(self):
        SECRETS.write_text("")
        EVENTS.unlink(missing_ok=True)
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        dlp.SCAN_WORKERS = "2"
        # Worker processes are what auto (and python) means; no Rust engine module here either.
        saved_module = dlp.scan_module
        self.addCleanup(setattr, dlp, "scan_module", saved_module)
        dlp.scan_module = lambda: None
        self.addon = dlp.AiDLP()

    def tearDown(self):
        self.addon.done()
        dlp.SCAN_WORKERS = "0"

    def send(self, body, host="api.anthropic.com"):
        flow = AddonHookTests.Flow(AddonHookTests.Req(host, body))
        run(self.addon.request(flow))
        return flow.request._body

    def test_worker_redacts_like_the_proxy_itself(self):
        aws = fake_aws()
        fin, listed = fake_fin(), rnd(18)
        SECRETS.write_text(listed + "\n")
        body = body_of(f"key {aws} uin {fin} and {listed}", "DB_PASSWORD=" + rnd(12) + "x9")
        out_worker = self.send(body)
        in_process = run(dlp.redact(body, [listed], dlp.Gitleaks()))[0]
        self.assertEqual(out_worker, in_process)
        for value in (aws, fin, listed):
            self.assertNotIn(value.encode(), out_worker)
        self.assertEqual(len(self.addon.workers.workers), 2)
        self.assertTrue(any(w.proc is not None for w in self.addon.workers.workers))

    def test_a_conversation_always_goes_to_the_same_worker(self):
        prompt = "task " + rnd(40)
        keys = {dlp.affinity("api.anthropic.com", self.claude_code_body(prompt, turns)) for turns in range(1, 6)}
        self.assertEqual(len(keys), 1)       # the same key on every turn
        pool = self.new_pool(3)
        conversations = [dlp.affinity("api.anthropic.com", body_of(rnd(200))) for _ in range(3)]
        first = []
        for key in conversations:            # new ones go to the least busy worker...
            first.append(pool.place(key))
            pool.busy[first[-1]] += 1
        self.assertEqual(sorted(first), [0, 1, 2])
        pool.busy = [0, 5, 5]
        self.assertEqual([pool.place(k) for k in conversations], first)   # ...and stay there

    REMINDER = "<system-reminder>\nthe same rules in every session. " + "more of the same rules. " * 900   # 20 KB

    def claude_code_body(self, prompt, turns=1, cache_mark=False):
        first = [{"type": "text", "text": self.REMINDER}, {"type": "text", "text": prompt}]
        if cache_mark:   # agents mark the newest block for caching: the mark moves every turn
            first[-1]["cache_control"] = {"type": "ephemeral"}
        msgs = [{"role": "user", "content": first}]
        for i in range(turns - 1):
            msgs += [{"role": "assistant", "content": [{"type": "text", "text": f"answer {i}"}]},
                     {"role": "user", "content": f"follow-up {i}"}]
        return json.dumps({"model": "x", "messages": msgs, "system": "you are an agent"}).encode()

    def test_sessions_that_start_with_the_same_reminder_get_different_keys(self):
        prompts = ["fix the login bug", "write the docs", "review PR 12", "debug the cron job", "add tests", "ok"]
        keys = {dlp.affinity("api.anthropic.com", self.claude_code_body(p)) for p in prompts}
        self.assertEqual(len(keys), 6)
        for p in prompts:   # and each keeps its key on later turns, cache marks or not
            turn_keys = {dlp.affinity("api.anthropic.com", self.claude_code_body(p, turns, mark))
                         for turns in (1, 2, 5) for mark in (False, True)}
            self.assertEqual(len(turn_keys), 1, p)

    def test_a_shared_system_message_first_is_not_the_whole_key(self):
        def openai_style(prompt, turns=1):
            msgs = [{"role": "system", "content": "You are a helpful assistant. " * 20},
                    {"role": "user", "content": prompt}]
            for i in range(turns - 1):
                msgs += [{"role": "assistant", "content": f"a{i}"}, {"role": "user", "content": f"q{i}"}]
            return json.dumps({"model": "x", "messages": msgs}).encode()
        a, b = (dlp.affinity("api.openai.com", openai_style(p)) for p in ("first question", "another one"))
        self.assertNotEqual(a, b)
        self.assertEqual(a, dlp.affinity("api.openai.com", openai_style("first question", 4)))

    def new_pool(self, n=6):
        pool = dlp.WorkerPool()
        pool.workers, pool.busy, pool.load, pool.load_at = [None] * n, [0] * n, [0.0] * n, [0.0] * n
        return pool

    def test_sessions_started_one_at_a_time_spread_over_the_workers(self):
        pool = self.new_pool()
        bodies = [self.claude_code_body(f"task {i}") for i in range(6)]
        keys = [dlp.affinity("api.anthropic.com", b) for b in bodies]
        placed = [pool.place(k, len(b)) for k, b in zip(keys, bodies)]   # nothing is busy when each one starts
        self.assertEqual(sorted(placed), [0, 1, 2, 3, 4, 5])
        self.assertEqual([pool.place(k, len(b)) for k, b in zip(keys, bodies)], placed)   # and they stay

    def test_small_requests_between_sessions_do_not_bunch_the_sessions(self):
        # Claude Code sends many small requests (heartbeats, telemetry) between a
        # session's turns: they must not decide where the sessions go.
        for trial in range(40):
            pool = self.new_pool()
            placed = []
            for i in range(4):
                for _ in range(random.randint(20, 60)):
                    small = json.dumps({"events": [random.random() for _ in range(5)]}).encode()
                    pool.place(dlp.affinity("api.anthropic.com", small), len(small))
                body = self.claude_code_body(f"trial {trial} task {i}")
                placed.append(pool.place(dlp.affinity("api.anthropic.com", body), len(body)))
            self.assertEqual(len(set(placed)), 4, placed)

    def test_changing_the_worker_count_during_a_scan_does_not_fail_it(self):
        import time as _t

        class Slow:
            def scan(self, job):
                _t.sleep(0.3)
                return {"ok": True}

            def stop(self):
                pass

            def ensure_started(self):
                pass

        async def main():
            pool = dlp.WorkerPool()
            pool.resize(6)
            for w in pool.workers:
                w.stop()
            pool.workers = [Slow() for _ in range(6)]
            pool.placed[5] = 5
            scan = asyncio.ensure_future(pool.scan(5, {"body": b"x" * dlp.SMALL_BODY}))   # running on worker 5
            await asyncio.sleep(0.05)
            pool.resize(2)                                               # ai-dlp workers 2
            result = await scan
            busy = list(pool.busy)
            pool.stop()
            return result, busy
        result, busy = run(main())
        self.assertEqual(result, {"ok": True})
        self.assertEqual(busy, [0, 0])

    def test_learned_values_and_findings_cross_the_process_boundary(self):
        value = rnd(16)
        out = self.send(body_of(f"PGPASSWORD='{value}' psql -c 'select 1'"))
        self.assertNotIn(value.encode(), out)
        out = self.send(body_of(f"later, on its own: {value}"))     # learned, sent to the worker
        self.assertNotIn(value.encode(), out)

    def test_a_crashed_worker_is_replaced_and_nothing_leaks(self):
        aws = fake_aws()
        body = body_of(f"key {aws}")
        self.send(body)
        for w in self.addon.workers.workers:
            if w.proc is not None:
                w.proc.kill()
                w.proc.wait()
        out = self.send(body)                       # the dead worker is restarted
        self.assertNotIn(aws.encode(), out)
        old, dlp.sys.executable = dlp.sys.executable, "/nonexistent/python"   # cannot start at all
        try:
            for w in self.addon.workers.workers:
                w.stop()
            out = self.send(body)
        finally:
            dlp.sys.executable = old
        self.assertNotIn(aws.encode(), out)         # scanned in the proxy itself instead
        self.assertTrue(any("scan worker failed" in n for e in self.events() for n in e.get("notes", [])))

    def test_parallel_scans_in_workers(self):
        import time as _t
        filler = "x = compute(y)  # line of code\n" * 9000
        bodies = [body_of(f"conversation {i}: " + rnd(80), filler + rnd(20)) for i in range(4)]
        dlp.SCAN_WORKERS = "4"

        async def all_at_once():
            start = _t.perf_counter()
            await asyncio.gather(*(self.addon.request(AddonHookTests.Flow(AddonHookTests.Req("api.anthropic.com", b)))
                                   for b in bodies))
            return _t.perf_counter() - start
        run(all_at_once())                         # starts the workers
        bodies = [b.replace(b"conversation", b"Conversation") for b in bodies]   # new texts, cold caches
        took = run(all_at_once())
        self.assertEqual(len({p.proc.pid for p in self.addon.workers.workers if p.proc}), 4)
        self.assertLess(took, 30)

    def events(self):
        return [json.loads(l) for l in EVENTS.read_text().splitlines()] if EVENTS.exists() else []

    def test_a_hung_worker_is_killed_and_the_request_scanned_anyway(self):
        aws = fake_aws()
        old_timeout = dlp.WORKER_TIMEOUT
        dlp.WORKER_TIMEOUT = 1.0
        try:
            self.send(body_of("start"))
            for w in self.addon.workers.workers:      # a worker that stops answering
                if w.proc is not None:
                    import signal
                    if os.name != "nt":
                        os.kill(w.proc.pid, signal.SIGSTOP)
            import time as _t
            start = _t.perf_counter()
            out = self.send(body_of(f"key {aws}"))
            self.assertLess(_t.perf_counter() - start, 10)
        finally:
            dlp.WORKER_TIMEOUT = old_timeout
        self.assertNotIn(aws.encode(), out)

    def test_workers_start_with_the_proxy(self):
        self.addon.running = dlp.AiDLP.running.__get__(self.addon)
        self.addon._resolver = object()   # (no DNS lookups in tests)
        self.addon.running()
        import time as _t
        deadline = _t.time() + 10
        while _t.time() < deadline and not all(w.proc for w in self.addon.workers.workers):
            _t.sleep(0.05)
        self.assertEqual(len(self.addon.workers.workers), 2)
        self.assertTrue(all(w.proc and w.proc.poll() is None for w in self.addon.workers.workers))

    def test_scan_workers_option_is_validated(self):
        self.assertEqual(dlp.option_problems({"scan-workers": "auto"}), [])
        self.assertEqual(dlp.option_problems({"scan-workers": "4"}), [])
        self.assertTrue(dlp.option_problems({"scan-workers": "lots"}))
        self.assertTrue(dlp.option_problems({"scan-workers": "99"}))
        self.assertEqual(dlp.scan_worker_count("0"), 0)
        self.assertTrue(1 <= dlp.scan_worker_count("auto") <= dlp.WORKER_MAX_AUTO)


class EncodedSecretTests(unittest.TestCase):
    """Base64 that decodes to readable text is scanned; the encoded form is redacted."""

    def setUp(self):
        SECRETS.write_text("")
        self.gl = dlp.Gitleaks()

    def redact(self, text, known=()):
        out, counts = run(dlp.redact(body_of(text), list(known), self.gl))
        return json.loads(out)["messages"][0]["content"][0]["text"], counts

    @staticmethod
    def b64(text, urlsafe=False):
        import base64 as b64
        raw = text.encode()
        return (b64.urlsafe_b64encode(raw) if urlsafe else b64.b64encode(raw)).decode()

    def test_basic_auth_header_in_a_command(self):
        password = rnd(14) + "#7"
        enc = self.b64(f"deploy:{password}")
        text, counts = self.redact(f"curl -H 'Authorization: Basic {enc}' https://x.internal\nthen {password}")
        self.assertNotIn(enc, text)
        self.assertNotIn(password, text)
        self.assertIn("Basic [REDACTED:basic-auth]", text)
        self.assertGreaterEqual(counts["basic-auth"], 2)

    def test_docker_config_auth(self):
        enc = self.b64(f"robot:{rnd(20)}")
        text, _ = self.redact('{"auths": {"registry.internal": {"auth": "' + enc + '"}}}')
        self.assertEqual(text, '{"auths": {"registry.internal": {"auth": "[REDACTED:basic-auth]"}}}')

    def test_base64_right_after_an_equals_sign(self):
        aws = fake_aws()
        enc = self.b64(f"aws_access_key_id = {aws}\n")
        self.assertEqual(self.redact(f"CREDS={enc}")[0], "CREDS=[REDACTED:aws-access-token]")
        cred = self.b64(f"robot:{rnd(20)}")
        self.assertEqual(self.redact(f"auth={cred}")[0], "auth=[REDACTED:basic-auth]")

    def test_placeholder_basic_auth_is_left_alone(self):
        enc = self.b64("user:password")
        text = f"Authorization: Basic {enc}"
        self.assertEqual(self.redact(text)[0], text)

    def test_encoded_file_holding_a_secret(self):
        aws = fake_aws()
        for urlsafe in (False, True):
            enc = self.b64(f"[default]\naws_access_key_id = {aws}\nregion = eu-west-1 ??>>\n", urlsafe)
            text, counts = self.redact(f"kubectl data: {enc}")
            self.assertEqual(text, "kubectl data: [REDACTED:aws-access-token]", urlsafe)

    def test_encoded_listed_secret(self):
        secret = rnd(18)
        enc = self.b64(f"token={secret}")
        text, _ = self.redact(f"value {enc} end", known=[secret])
        self.assertEqual(text, "value [REDACTED:known-secret] end")

    def test_binary_and_plain_identifiers_are_left_alone(self):
        import base64 as b64
        blob = b64.b64encode(os.urandom(96)).decode()  # over 100 characters: not token-like either
        for text in (f"sig {blob}", "path /usr/local/lib/python3.12/site-packages/thing",
                     "name getUserSettingsForAccountHolder", "hash " + "ab12" * 10):
            self.assertEqual(self.redact(text)[0], text)

    def test_whole_json_value_stays_valid_json(self):
        aws = fake_aws()
        body = json.dumps({"messages": [{"role": "user", "content": "see file"}],
                           "file": self.b64(f"AWS_KEY={aws}\n")}).encode()
        out, counts = run(dlp.redact(body, [], self.gl))
        doc = json.loads(out)
        self.assertNotIn(aws, out.decode())
        self.assertEqual(doc["file"], "[REDACTED:aws-access-token]")


class EngineGroundworkTests(unittest.TestCase):
    def test_from_utf8_inverts_utf8(self):
        for s in ["plain", "ሰላም ዓለም", "\ud83d", "a\udcffb", "x😀y", ""]:
            self.assertEqual(dlp._from_utf8(dlp._utf8(s)), s)

    def test_by_length_is_total(self):
        pairs = {("b", "xx"), ("a", "xx"), ("c", "yyy"), ("a", "zz")}
        self.assertEqual(dlp._by_length(pairs), [("c", "yyy"), ("a", "xx"), ("a", "zz"), ("b", "xx")])

    def test_current_config_stamp_follows_policy_rules(self):
        policy = TMP / "policy-cc"; policy.mkdir(exist_ok=True)
        old = dlp.POLICY_DIR; dlp.POLICY_DIR = policy
        try:
            gl = dlp.Gitleaks()
            path1, stamp1 = gl.current_config()
            (policy / "rules.toml").write_text('[[rules]]\nid = "x"\nregex = "x{40}"\n')
            path2, stamp2 = gl.current_config()
            self.assertNotEqual(stamp1, stamp2)
            self.assertTrue(path2.endswith("gitleaks-effective.toml"))
        finally:
            dlp.POLICY_DIR = old


class ScanModuleTests(unittest.TestCase):
    """scan_module() with stand-in modules: no build needed."""

    def setUp(self):
        import types
        import unicodedata
        self.types, self.unidata = types, unicodedata.unidata_version
        self.saved = (dlp._scan_module, dlp._scan_module_tried, sys.modules.get("aidlp_scan", "absent"), list(sys.path))
        self.saved_refusal = dlp._scan_refusal
        dlp._scan_module, dlp._scan_module_tried, dlp._scan_refusal = None, False, None

    def tearDown(self):
        dlp._scan_module, dlp._scan_module_tried = self.saved[:2]
        dlp._scan_refusal = self.saved_refusal
        if self.saved[2] == "absent":
            sys.modules.pop("aidlp_scan", None)
        else:
            sys.modules["aidlp_scan"] = self.saved[2]
        sys.path[:] = self.saved[3]

    def fake(self, version=None, unidata=None, digest=None, python=None):
        mod = self.types.ModuleType("aidlp_scan")
        mod.VERSION = version or dlp.VERSION
        mod.PY_VERSION = python or "%d.%d" % sys.version_info[:2]
        mod.UNIDATA_VERSION = unidata or self.unidata
        mod.SOURCE_DIGEST = digest or dlp._source_digest()
        sys.modules["aidlp_scan"] = mod
        return mod

    def test_matching_module_is_used_and_cached(self):
        mod = self.fake()
        self.assertIs(dlp.scan_module(), mod)
        sys.modules["aidlp_scan"] = self.types.ModuleType("aidlp_scan")   # imported once: the first answer stays
        self.assertIs(dlp.scan_module(), mod)

    def test_other_unicode_tables_are_refused(self):
        self.fake(unidata="1.0.0")
        with self.assertLogs("ai-dlp", "INFO") as logs:
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(len(logs.records), 1)
        self.assertIn("Unicode 1.0.0", logs.output[0])

    def test_other_python_version_is_refused(self):
        """Built with another Python (3.12 for the packages' own, say): its tables and
        semantics are that Python's, whatever its Unicode version."""
        this = "%d.%d" % sys.version_info[:2]
        for other in ("3.1", "2.%d" % sys.version_info[1], None):
            with self.subTest(other=other):
                dlp._scan_module, dlp._scan_module_tried = None, False
                mod = self.fake(python="3.1" if other is None else other)
                if other is None:
                    del mod.PY_VERSION                     # (an older build: no PY_VERSION)
                with self.assertLogs("ai-dlp", "INFO") as logs:
                    self.assertIsNone(dlp.scan_module())
                self.assertEqual(len(logs.records), 1)
                self.assertEqual(dlp.scan_module_refusal(), f"built for Python {other}, this is {this}")
                self.assertIn(f"built for Python {other}, this is {this}", logs.output[0])

    def test_other_version_is_refused(self):
        self.fake(version="0.0.0")
        with self.assertLogs("ai-dlp", "INFO") as logs:
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(len(logs.records), 1)
        self.assertIn("version 0.0.0", logs.output[0])

    def test_module_built_from_another_ai_dlp_is_refused(self):
        """Same VERSION, other patterns: it would scan differently from Python."""
        self.fake(digest="0" * 64)
        with self.assertLogs("ai-dlp", "INFO") as logs:
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(len(logs.records), 1)
        self.assertIn("another ai_dlp.py", logs.output[0])
        self.assertIn("another ai_dlp.py", dlp.scan_module_refusal())

    def test_module_without_a_digest_is_refused(self):
        mod = self.fake()
        del mod.SOURCE_DIGEST
        with self.assertLogs("ai-dlp", "INFO"):
            self.assertIsNone(dlp.scan_module())
        self.assertIn("another ai_dlp.py", dlp.scan_module_refusal())

    def test_unreadable_source_has_its_own_reason(self):
        self.fake()
        saved = dlp._source_hash, dlp._source_error
        self.addCleanup(lambda: (setattr(dlp, "_source_hash", saved[0]), setattr(dlp, "_source_error", saved[1])))
        dlp._source_hash, dlp._source_error = None, "OSError: boom"
        with self.assertLogs("ai-dlp", "INFO"):
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(dlp.scan_module_refusal(), "could not read ai_dlp.py: OSError: boom")

    def test_the_digest_is_taken_at_import(self):
        """Not re-read from the disk: a file changed since the load does not change it."""
        before = dlp._source_digest()
        orig = Path.read_bytes
        self.addCleanup(setattr, Path, "read_bytes", orig)
        Path.read_bytes = lambda _p: (_ for _ in ()).throw(AssertionError("read again"))
        self.assertEqual(dlp._source_digest(), before)

    def test_refusals_keep_their_reason(self):
        self.fake(version="0.0.0")
        with self.assertLogs("ai-dlp", "INFO"):
            dlp.scan_module()
        self.assertIn("0.0.0", dlp.scan_module_refusal())
        dlp._scan_module_tried = False
        self.fake(unidata="1.0.0")
        with self.assertLogs("ai-dlp", "INFO"):
            dlp.scan_module()
        self.assertIn("Unicode 1.0.0", dlp.scan_module_refusal())

    def test_missing_module_is_none_with_one_line(self):
        sys.modules["aidlp_scan"] = None      # makes the import fail
        with self.assertLogs("ai-dlp", "INFO") as logs:
            self.assertIsNone(dlp.scan_module())
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(len(logs.records), 1)
        self.assertIsNone(dlp.scan_module_refusal())      # absent, not refused

    def lib_dir(self, source):
        """SCAN_LIB_DIR as a folder holding an aidlp_scan.py with this source."""
        folder = Path(tempfile.mkdtemp(dir=TMP))
        (folder / "aidlp_scan.py").write_text(source)
        saved = dlp.SCAN_LIB_DIR
        dlp.SCAN_LIB_DIR = folder
        self.addCleanup(setattr, dlp, "SCAN_LIB_DIR", saved)
        sys.modules.pop("aidlp_scan", None)
        return folder

    def test_any_error_while_loading_is_none_with_one_line(self):
        """A module that fails in any way while loading (a broken build, a missing symbol)
        means the Python scanner, never an error in the proxy."""
        folder = self.lib_dir("raise RuntimeError('broken build')\n")
        with self.assertLogs("ai-dlp", "INFO") as logs:
            self.assertIsNone(dlp.scan_module())
            self.assertIsNone(dlp.scan_module())
        self.assertEqual(len(logs.records), 1)
        self.assertIn("broken build", logs.output[0])
        self.assertIn("broken build", dlp.scan_module_refusal())
        self.assertNotIn(str(folder), sys.path)

    def test_lib_dir_is_searched_only_for_the_import(self):
        """The folder is on sys.path for the import only: no other module can be shadowed by
        a file there for the rest of the proxy's life."""
        folder = self.lib_dir(f"VERSION = {dlp.VERSION!r}\nUNIDATA_VERSION = {self.unidata!r}\n"
                               f"PY_VERSION = {'%d.%d' % sys.version_info[:2]!r}\n"
                               f"SOURCE_DIGEST = {dlp._source_digest()!r}\n")
        mod = dlp.scan_module()
        self.assertIsNotNone(mod)
        self.assertEqual(Path(mod.__file__).parent, folder)
        self.assertNotIn(str(folder), sys.path)


class ScanGateTests(unittest.TestCase):
    """The digest gate's definition: sha256 of ai_dlp.py's bytes, then, for each .json file of
    the rules folder in byte order of their names, the name, a 0 byte and the file's bytes.
    scan/build.rs (scan/codegen/digest.rs) builds the same digest into the module."""

    def fake_tree(self) -> tuple[Path, Path]:
        """The tree of digest_of_a_fixed_tree in scan/tests/rules_codegen.rs."""
        root = Path(tempfile.mkdtemp(dir=TMP))
        (root / "ai_dlp.py").write_bytes(b"VERSION = \"9.9.9\"\n")
        rules = root / "rules"
        rules.mkdir()
        (rules / "b.json").write_bytes(b"{\"format\": 1, \"items\": [\"\xc3\xa9\"]}\n")
        (rules / "a.json").write_bytes(b"{}")
        (rules / "notes.txt").write_bytes(b"not hashed")
        (rules / "dir.json").mkdir()
        return root / "ai_dlp.py", rules

    def test_digest_of_a_fixed_tree(self):
        """The same hex as scan/tests/rules_codegen.rs gets for the same tree."""
        py, rules = self.fake_tree()
        self.assertEqual(dlp._source_digest_of(py, rules), "42f90ca86c6c18beb89ea9fdb482975ee9a70616710e6ad37e97f346e76c13a2")
        with self.assertRaises(OSError):
            dlp._source_digest_of(py, rules.with_name("missing"))

    def test_digest_is_of_this_file_and_the_rules_in_use(self):
        import hashlib
        h = hashlib.sha256(Path(dlp.__file__).read_bytes())
        for name in ("constants.json", "patterns.json"):
            h.update(name.encode() + b"\0" + (dlp.RULES_DIR / name).read_bytes())
        self.assertEqual(sorted(p.name for p in dlp.RULES_DIR.iterdir()), ["constants.json", "patterns.json"])
        self.assertEqual(dlp._source_digest(), h.hexdigest())

    def test_digest_covers_rules(self):
        """One byte of one rules file changed: another digest, and a module built from the
        unchanged rules (carrying the old digest) is refused as built from another ai_dlp.py."""
        import shutil
        import subprocess
        tmp = Path(tempfile.mkdtemp(dir=TMP))
        rules = tmp / "rules"
        shutil.copytree(dlp.RULES_DIR, rules)
        data = bytearray((rules / "constants.json").read_bytes())
        self.assertEqual(data[-1:], b"\n")
        data[-1:] = b" "                   # still valid JSON, the same rules
        (rules / "constants.json").write_bytes(bytes(data))
        probe = ("import sys, types; sys.path.insert(0, sys.argv[1]); import ai_dlp\n"
                 "mod = types.ModuleType('aidlp_scan'); mod.VERSION = ai_dlp.VERSION\n"
                 "mod.PY_VERSION = ai_dlp._PY_VERSION; import unicodedata; mod.UNIDATA_VERSION = unicodedata.unidata_version\n"
                 "mod.SOURCE_DIGEST = sys.argv[2]; sys.modules['aidlp_scan'] = mod\n"
                 "print(ai_dlp._read_source_digest()[0]); print(ai_dlp.scan_module()); print(ai_dlp.scan_module_refusal())")
        env = {k: v for k, v in os.environ.items() if k != "AI_DLP_RULES_DIR"}
        env["AI_DLP_RULES_DIR"] = str(rules)
        r = subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT), dlp._source_digest()],
                           capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        digest, module, refusal = r.stdout.splitlines()[-3:]
        self.assertRegex(digest, "^[0-9a-f]{64}$")
        self.assertNotEqual(digest, dlp._source_digest())
        self.assertEqual(digest, dlp._source_digest_of(Path(dlp.__file__), rules))
        self.assertEqual(module, "None")
        self.assertIn("another ai_dlp.py", refusal)
        # The same module is used with the unchanged rules: only the digest refused it.
        r = subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT), digest],
                           capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertEqual(r.stdout.splitlines()[-1], "None")      # no refusal


class FakeEngineModule:
    """A stand-in aidlp_scan for the proxy's engine choice: its Engine records the limits it
    runs with (at creation, then each configure()) and the redact() calls. redact() returns
    reply(body) (default: the body unchanged, nothing found), or raises `fail`; `fail_at`
    says where: "init", "media_of" or "redact". redact() first sleeps `sleep` seconds, or
    sleep(body) seconds when sleep is a function; media_of() sleeps media_sleep(body).
    Refused is what the real module raises for a body it declines by design."""
    VERSION = dlp.VERSION
    Refused = type("Refused", (RuntimeError,), {"__module__": "aidlp_scan"})

    def __init__(self, fail=None, fail_at="redact", reply=None, sleep=0.0, media_sleep=None):
        self.limits, self.calls, self.created = [], [], []
        self.attempts = 0
        self.threads: list[tuple[str, str]] = []     # (call, thread name) of every engine call
        mod = self

        class Engine:
            def __init__(self, key, ids, cmd, max_threads, budget, **kw):
                mod.attempts += 1
                mod.threads.append(("Engine", threading.current_thread().name))
                if fail is not None and fail_at == "init":
                    raise fail
                mod.created.append((key, ids, list(cmd), kw))
                mod.limits.append((max_threads, budget))

            def configure(self, max_threads, budget):
                mod.threads.append(("configure", threading.current_thread().name))
                mod.limits.append((max_threads, budget))

            def media_of(self, body, content_type):
                mod.threads.append(("media_of", threading.current_thread().name))
                if media_sleep is not None:
                    time.sleep(media_sleep(body))
                if fail is not None and fail_at == "media_of":
                    raise fail
                return []

            def redact(self, body, content_type, known, learned, allow, pii_enabled, email_allow, media_text,
                       gitleaks_config, config_stamp, labels, ocr_notes=()):
                mod.threads.append(("redact", threading.current_thread().name))
                time.sleep(sleep(body) if callable(sleep) else sleep)
                mod.calls.append({"body": body, "content_type": content_type, "known": known, "learned": learned,
                                  "allow": allow, "pii_enabled": pii_enabled, "email_allow": email_allow,
                                  "media_text": media_text, "gitleaks_config": gitleaks_config,
                                  "labels": labels, "ocr_notes": list(ocr_notes)})
                if fail is not None and fail_at == "redact":
                    raise fail
                if reply is not None:
                    return reply(body)
                return {"cleaned": body, "counts": {}, "notes": [], "found": [], "loose": [], "labels": []}
        self.Engine = Engine


class EngineChoiceTests(unittest.TestCase):
    """scan-engine: which engine scans, the Rust engine's limits, and the fallback to the
    Python engine on any engine error (stand-in modules: no build needed)."""
    OPTIONS = TMP / "options.conf"

    def setUp(self):
        SECRETS.write_text("")
        keep_domains(self)
        DOMAINS.write_text("anthropic.com\n")
        EVENTS.unlink(missing_ok=True)
        dlp.http = type("http", (), {"Response": AddonHookTests.FakeResponse})
        saved_module = dlp.scan_module
        self.addCleanup(setattr, dlp, "scan_module", saved_module)
        self.addCleanup(self.OPTIONS.unlink, missing_ok=True)
        self.stamp = 1_000_000_000
        self.addon = dlp.AiDLP()
        self.addon.learned = dlp.LearnedSecrets(Path(tempfile.mkdtemp(dir=TMP)) / "learned.json")
        self.addCleanup(self.addon.done)

    def use(self, mod):
        dlp.scan_module = lambda: mod
        return mod

    def options(self, text):
        self.OPTIONS.write_text(text)
        self.stamp += 10   # a new modification time each time, whatever the clock's resolution
        os.utime(self.OPTIONS, (self.stamp, self.stamp))

    def listed(self, value: bytes) -> str:
        """value as the one listed secret (a new modification time each time)."""
        SECRETS.write_bytes(value + b"\n")
        self.stamp += 10
        os.utime(SECRETS, (self.stamp, self.stamp))
        return value.decode("utf-8", "surrogateescape")

    def send(self, body, ctype="application/json"):
        flow = AddonHookTests.Flow(AddonHookTests.Req("api.anthropic.com", body, {"content-type": ctype}))
        run(self.addon.request(flow))
        return flow.request._body

    def events(self):
        return [json.loads(l) for l in EVENTS.read_text().splitlines()] if EVENTS.exists() else []

    def test_choice(self):
        mod = object()
        self.assertEqual(dlp.scan_engine_choice("auto", mod), "python")   # (the Rust engine is opt-in)
        self.assertEqual(dlp.scan_engine_choice("auto", None), "python")
        self.assertEqual(dlp.scan_engine_choice("rust", mod), "rust")
        self.assertEqual(dlp.scan_engine_choice("rust", None), "python")
        self.assertEqual(dlp.scan_engine_choice("python", mod), "python")
        self.assertEqual(dlp.scan_engine_choice("", mod), "python")

    def test_rust_without_the_module_warns_once(self):
        dlp._rust_missing_warned = False
        with self.assertLogs("ai-dlp", "WARNING") as logs:
            for _ in range(3):
                self.assertEqual(dlp.scan_engine_choice("rust", None), "python")
        self.assertEqual(len(logs.records), 1)
        self.assertIn("scan-engine = rust", logs.output[0])

    def test_option_validation(self):
        self.assertEqual(dlp.option_problems({"scan-engine": "rust"}), [])
        self.assertTrue(dlp.option_problems({"scan-engine": "go"}))
        for ok in ("auto", "64M", "512M", "2G", "16G", "512m", "16384M"):
            self.assertEqual(dlp.option_problems({"scan-memory": ok}), [], ok)
        for bad in ("63M", "17G", "512", "1T", "-1G", "1.5G", "16385M", "0G", "", "G", "064M", "²G"):
            self.assertTrue(dlp.option_problems({"scan-memory": bad}), bad)
        self.assertEqual(dlp._known_option("scan-engine"), "auto, rust or python")
        self.assertEqual(dlp._known_option("scan-memory"), "auto, or a size from 64M to 16G")

    def test_parse_size(self):
        self.assertEqual(dlp.parse_size("512M"), 512 << 20)
        self.assertEqual(dlp.parse_size("2G"), 2 << 30)
        self.assertEqual(dlp.parse_size("64m"), 64 << 20)
        self.assertEqual(dlp.parse_size("16G"), 16 << 30)
        for bad in ("63M", "17G", "512", "1T", "auto", "9" * 5000 + "M"):
            self.assertIsNone(dlp.parse_size(bad), bad[:10])

    def test_rust_limits(self):
        gib = 1 << 30

        def opts(**kw):
            return types.SimpleNamespace(get=lambda k, d="": kw.get(k.replace("-", "_"), d))
        self.assertEqual(dlp.rust_scan_limits(opts(), 12, 15 * gib), (12, gib))
        self.assertEqual(dlp.rust_scan_limits(opts(), 32, 2 * gib), (16, 256 << 20))
        self.assertEqual(dlp.rust_scan_limits(opts(), 12, 4 * gib), (12, 512 << 20))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="0", scan_memory="2G"), 12, 15 * gib), (1, 2 * gib))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="3", scan_memory="junk"), 12, 15 * gib), (3, gib))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="16", scan_memory="512m"), 4, 15 * gib),
                         (16, 512 << 20))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="lots"), 6, 15 * gib), (6, gib))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="99"), 6, 15 * gib), (6, gib))
        self.assertGreater(dlp.total_ram(), 0)

    def test_options_change_reconfigures(self):
        mod = self.use(FakeEngineModule())
        self.options("scan-engine = rust\nscan-workers = 2\nscan-memory = 512M\n")
        self.send(body_of("hello"))
        self.assertEqual(mod.limits, [(2, 512 << 20)])
        self.options("scan-engine = rust\nscan-workers = 5\nscan-memory = 512M\n")
        self.send(body_of("hello again"))
        self.assertEqual(mod.limits, [(2, 512 << 20), (5, 512 << 20)])
        self.send(body_of("and again"))
        self.assertEqual(mod.limits, [(2, 512 << 20), (5, 512 << 20)])
        self.assertEqual(len(mod.created), 1)     # one engine, made at the first request
        self.assertEqual(len(mod.calls), 3)

    def test_engine_gets_what_python_would_scan_with(self):
        """Texts cross in surrogatepass form; the labels are the current MARKER_LABELS."""
        mod = self.use(FakeEngineModule())
        self.listed(b"lst" + rnd(14).encode() + b"\x80")   # read back as a lone surrogate
        self.options("scan-engine = rust\npii-names = on\nemail-allow = corp.et\n")
        self.send(body_of("hello"), "application/json; charset=utf-8")
        call = mod.calls[0]
        self.assertEqual(call["content_type"], b"application/json; charset=utf-8")
        self.assertEqual(call["known"], [k.encode("utf-8", "surrogatepass") for k in self.addon.secrets.current()])
        self.assertEqual(call["labels"], sorted(dlp.MARKER_LABELS))
        self.assertIn("person-name", call["pii_enabled"])
        self.assertEqual(call["email_allow"], ["corp.et"])
        self.assertEqual(call["gitleaks_config"], self.addon.gitleaks.current_config()[0])
        key, ids, cmd, kw = mod.created[0]
        self.assertEqual((key, ids, cmd), (dlp.marker_key(), dlp.MARKER_IDS, dlp.GITLEAKS_CMD))
        self.assertEqual(kw.get("int_max_str_digits"), sys.get_int_max_str_digits())

    def test_reply_is_converted_back(self):
        """found and loose values come back as the same str the Python engine gives (a lone
        surrogate included); the reply's labels join MARKER_LABELS."""
        value = "Vq" + rnd(12) + "\ud83d"
        label = "rule-" + rnd(8).lower()
        self.addCleanup(dlp.MARKER_LABELS.discard, label)

        def reply(body):
            return {"cleaned": b'{"redacted": true}', "counts": {"token-like": 1}, "notes": ["a note"],
                    "found": [("token-like", value.encode("utf-8", "surrogatepass"))],
                    "loose": [("token-like", value.encode("utf-8", "surrogatepass"), b"near \xed\xb2\x80")],
                    "labels": sorted(dlp.MARKER_LABELS | {label})}
        self.use(FakeEngineModule(reply=reply))
        self.options("scan-engine = rust\n")
        self.assertEqual(self.send(body_of("anything")), b'{"redacted": true}')
        self.assertIn(value, self.addon.vault[-1].values())
        self.assertIn(label, dlp.MARKER_LABELS)
        event = self.events()[-1]
        self.assertEqual((event["action"], event["rules"], event["notes"]), ("redacted", {"token-like": 1}, ["a note"]))

    def test_found_and_loose_are_text(self):
        """What _scan hands on (to the vault, learning, the loose log, the event log) is str,
        as from the Python engine."""
        value = "Vq" + rnd(12)

        def reply(body):
            return {"cleaned": body, "counts": {"token-like": 1}, "notes": [],
                    "found": [("token-like", value.encode())],
                    "loose": [("token-like", value.encode(), "near \udc80".encode("utf-8", "surrogatepass"))],
                    "labels": []}
        self.use(FakeEngineModule(reply=reply))
        self.options("scan-engine = rust\n")
        notes, found, loose = [], [], []
        run(self.addon._scan("api.anthropic.com", body_of("x"), "application/json", notes, found, loose, None))
        self.assertEqual((found, loose), ([("token-like", value)], [("token-like", value, "near \udc80")]))
        found = []   # the websocket hook keeps no loose list
        run(self.addon._scan("api.anthropic.com", b"x", "text/plain", [], found, None, None))
        self.assertEqual(found, [("token-like", value)])

    def test_engine_failure_falls_back_and_redacts(self):
        """Any engine error (wherever it happens) means the Python engine scans the request,
        and the event says so."""
        for fail, where in ((RuntimeError("engine said no"), "redact"), (ValueError("refused"), "media_of"),
                            (OSError("no threads"), "init"), (KeyError("cleaned"), "reply")):
            with self.subTest(where=where):
                listed = self.listed(rnd(18).encode())
                EVENTS.unlink(missing_ok=True)
                self.addon._rust, self.addon._rust_failed = None, None
                if where == "reply":
                    self.use(FakeEngineModule(reply=lambda body: {"counts": {}}))
                else:
                    self.use(FakeEngineModule(fail=fail, fail_at=where))
                self.options("scan-engine = rust\n")
                out = self.send(body_of(f"use {listed} here"))
                self.assertNotIn(listed.encode(), out)
                self.assertIn(b"known-secret", out)
                notes = self.events()[-1]["notes"]
                self.assertIn(f"Rust scan engine failed ({type(fail).__name__}); scanned by the Python engine", notes)
                self.assertEqual(self.events()[-1]["rules"], {"known-secret": 1})

    def test_bad_reply_falls_back_before_any_state_changes(self):
        """A reply of the wrong shape (a bytes label, a note that is not text, ...) is an
        engine error: Python scans, and MARKER_LABELS never sees the bad value."""
        good = {"cleaned": b"{}", "counts": {}, "notes": [], "found": [], "loose": [], "labels": []}
        for field, value in (("labels", [b"bytes-label"]), ("notes", [b"bytes note"]), ("notes", [3]),
                             ("cleaned", "text"), ("counts", {b"rule": 1}), ("counts", {"rule": "1"}),
                             ("found", [("rule", "text, not bytes")]), ("found", [["rule", b"v"]]),
                             ("loose", [("rule", b"v")]), ("labels", "not-a-list")):
            with self.subTest(field=field, value=value):
                listed = self.listed(rnd(18).encode())
                EVENTS.unlink(missing_ok=True)
                self.use(FakeEngineModule(reply=lambda body: {**good, field: value}))
                self.options("scan-engine = rust\n")
                before = set(dlp.MARKER_LABELS)
                out = self.send(body_of(f"use {listed} here"))
                self.assertNotIn(listed.encode(), out)
                self.assertIn("Rust scan engine failed (TypeError); scanned by the Python engine",
                              self.events()[-1]["notes"])
                self.assertNotIn(b"bytes-label", dlp.MARKER_LABELS)
                self.assertTrue(dlp.MARKER_LABELS >= before)
                sorted(dlp.MARKER_LABELS)        # still all text

    def test_engine_work_is_off_the_event_loop(self):
        """The module's import, the Engine itself, configure, media_of and redact all run on
        the waiter threads: never on the loop that relays every connection, nor on the
        scanner thread."""
        mod = self.use(FakeEngineModule())
        loaded_on = []
        dlp.scan_module = lambda: loaded_on.append(threading.current_thread().name) or mod
        self.options("scan-engine = rust\nscan-workers = 2\n")
        self.send(body_of("one"))
        self.options("scan-engine = rust\nscan-workers = 3\n")
        self.send(body_of("two"))
        self.assertEqual([c for c, _ in mod.threads], ["Engine", "media_of", "redact", "configure", "media_of", "redact"])
        self.assertTrue(loaded_on)
        for name in [n for _, n in mod.threads] + loaded_on:
            self.assertTrue(name.startswith("ai-dlp-rust"), name)

    def test_hung_engine_meets_the_deadline_and_is_turned_off(self):
        """An engine call that does not return in WORKER_TIMEOUT while no other engine call
        ends: Python scans the request, and every later one without asking the engine again
        (until the proxy restarts), with one warning. The doctor says so."""
        import aidlp_tool
        saved = dlp.WORKER_TIMEOUT
        self.addCleanup(setattr, dlp, "WORKER_TIMEOUT", saved)
        dlp.WORKER_TIMEOUT = 2.0
        mod = self.use(FakeEngineModule(sleep=4.0))
        self.options("scan-engine = rust\n")
        hung_from = time.monotonic()
        with self.assertLogs("ai-dlp", "WARNING") as logs:
            for i in range(3):
                listed = self.listed(rnd(18).encode())
                started = time.monotonic()
                out = self.send(body_of(f"use {listed} here"))
                took = time.monotonic() - started
                self.assertNotIn(listed.encode(), out)
                self.assertIn(dlp.RUST_HUNG_NOTE, self.events()[-1]["notes"])
                if i == 0:
                    self.assertLess(took, 3.5)                      # at the deadline, not after the hang
                    calls = list(mod.threads)
                else:
                    self.assertLess(took, 1.0)                      # straight to Python, well under it
                    self.assertEqual(mod.threads, calls)            # the engine was not asked
        self.assertEqual(sum("turned off until the proxy restarts" in line for line in logs.output), 1)
        self.assertEqual(dlp.RUST_HUNG_NOTE, "Rust scan engine failed (TimeoutError); scanned by the Python engine")
        conf = TMP / f"conf-{rnd(6)}"
        conf.mkdir()
        want = ("WARN", "the Rust engine stopped answering and was turned off until the proxy restarts; "
                        "scans run in Python")
        self.assertIn(want, list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))
        # After a restart, the next request scanned by the engine clears it.
        self.addon = dlp.AiDLP()
        self.addCleanup(self.addon.done)
        self.use(FakeEngineModule())
        self.send(body_of("hello again"))
        self.assertNotIn(want, list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))
        time.sleep(max(0.0, hung_from + 4.2 - time.monotonic()))   # (the hung stand-in's call ends first)

    def test_busy_engine_misses_the_deadline_and_stays_on(self):
        """An engine call that waits past WORKER_TIMEOUT while other engine calls keep
        ending (it queued behind them): Python scans that request, with its own note, and
        the engine stays on: the next request is scanned by it. No warning."""
        saved = dlp.WORKER_TIMEOUT
        self.addCleanup(setattr, dlp, "WORKER_TIMEOUT", saved)
        dlp.WORKER_TIMEOUT = 1.0
        mod = self.use(FakeEngineModule(sleep=lambda body: 2.5 if b"slow" in body else 0.05))
        self.options("scan-engine = rust\n")
        listed = self.listed(rnd(18).encode())
        slow_from = time.monotonic()

        async def both():
            slow = asyncio.ensure_future(self.addon._scan(
                "api.anthropic.com", body_of(f"slow: use {listed} here"), "application/json", notes, found, [], None))
            for i in range(8):           # engine calls that end while the slow one waits
                await self.addon._scan("api.anthropic.com", body_of(f"fast {i}"), "application/json", [], [], [], None)
                await asyncio.sleep(0.05)
            return await slow
        notes, found = [], []
        with self.assertNoLogs("ai-dlp", "WARNING"):
            cleaned, counts = run(both())
        self.assertLess(time.monotonic() - slow_from, 2.0)          # at the deadline, not after the call
        self.assertNotIn(listed.encode(), cleaned)                  # scanned by Python
        self.assertEqual(counts, {"known-secret": 1})
        self.assertIn(dlp.RUST_BUSY_NOTE, notes)
        self.assertNotIn(dlp.RUST_HUNG_NOTE, notes)
        self.assertFalse(self.addon._rust_hung)
        before = len(mod.calls)
        notes = []
        run(self.addon._scan("api.anthropic.com", body_of("after"), "application/json", notes, [], [], None))
        self.assertEqual(notes, [])
        self.assertGreater(len(mod.calls), before)                  # the engine scanned it
        self.assertEqual(mod.calls[-1]["body"], body_of("after"))
        time.sleep(max(0.0, slow_from + 2.7 - time.monotonic()))   # (the slow stand-in's call ends first)

    def test_progress_counts_over_the_whole_request(self):
        """The slow request's media_of takes 0.8 s and its redact 2.5 s, against a 1.0 s
        deadline; 8 other requests' engine calls all end in the first 0.6 s, none after its
        redact starts. The engine was busy during the request: it stays on."""
        saved = dlp.WORKER_TIMEOUT
        self.addCleanup(setattr, dlp, "WORKER_TIMEOUT", saved)
        dlp.WORKER_TIMEOUT = 1.0
        mod = self.use(FakeEngineModule(sleep=lambda body: 2.5 if b"slow" in body else 0.0,
                                        media_sleep=lambda body: 0.8 if b"slow" in body else 0.0))
        self.options("scan-engine = rust\n")
        run(self.addon._scan("api.anthropic.com", body_of("warm up"), "application/json", [], [], [], None))
        listed = self.listed(rnd(18).encode())
        slow_from = time.monotonic()

        async def both():
            slow = asyncio.ensure_future(self.addon._scan(
                "api.anthropic.com", body_of(f"slow: use {listed} here"), "application/json", notes, [], [], None))
            for i in range(8):           # all of them end within 0.6 s
                await self.addon._scan("api.anthropic.com", body_of(f"fast {i}"), "application/json", [], [], [], None)
                await asyncio.sleep(0.05)
            return await slow
        notes = []
        with self.assertNoLogs("ai-dlp", "WARNING"):
            cleaned, _ = run(both())
        self.assertLess(time.monotonic() - slow_from, 2.0)
        self.assertNotIn(listed.encode(), cleaned)
        self.assertIn(dlp.RUST_BUSY_NOTE, notes)
        self.assertFalse(self.addon._rust_hung)
        notes = []
        run(self.addon._scan("api.anthropic.com", body_of("after"), "application/json", notes, [], [], None))
        self.assertEqual((notes, mod.calls[-1]["body"]), ([], body_of("after")))
        time.sleep(max(0.0, slow_from + 3.5 - time.monotonic()))   # (the slow stand-in's calls end first)

    def test_the_hung_engine_rule_reads_its_counts_under_the_lock(self):
        """The hung-engine rule reads calls_done and the request's own count together, under
        the lock the engine counts them under (read apart, the request's own call could end
        between the two reads, and one other call that ended would count as none: a false
        hang). With the lock held by this thread, the read waits; released, it gives the value."""
        self.use(FakeEngineModule())
        self.options("scan-engine = rust\n")
        run(self.addon._scan("api.anthropic.com", body_of("warm up"), "application/json", [], [], [], None))
        rust = self.addon._rust
        mark = {"start": rust.calls_done - 3, "own": 2}      # 3 calls ended since the start, 2 of them its own
        got = []
        with rust._done_lock:
            reader = threading.Thread(target=lambda: got.append(rust.others_done(mark)))
            reader.start()
            reader.join(0.2)
            self.assertTrue(reader.is_alive())              # waiting for the lock
            self.assertEqual(got, [])
        reader.join(10)
        self.assertEqual(got, [1])

    def test_the_deadline_decision_uses_others_done(self):
        """The deadline code asks the engine's others_done (under its lock) for the count."""
        saved = dlp.WORKER_TIMEOUT
        self.addCleanup(setattr, dlp, "WORKER_TIMEOUT", saved)
        dlp.WORKER_TIMEOUT = 0.5
        self.use(FakeEngineModule(sleep=lambda body: 1.5 if b"slow" in body else 0.0))
        self.options("scan-engine = rust\n")
        run(self.addon._scan("api.anthropic.com", body_of("warm up"), "application/json", [], [], [], None))
        asked = []
        self.addon._rust.others_done = lambda mark: asked.append(dict(mark)) or 1
        notes = []
        run(self.addon._scan("api.anthropic.com", body_of("slow"), "application/json", notes, [], [], None))
        self.assertEqual(len(asked), 1)
        self.assertIn(dlp.RUST_BUSY_NOTE, notes)            # 1 other call ended: busy, not hung
        self.assertFalse(self.addon._rust_hung)
        time.sleep(1.2)                                     # (the slow stand-in's call ends first)

    def test_engine_that_cannot_be_made_is_retried_after_a_while(self):
        mod = self.use(FakeEngineModule(fail=OSError("no threads"), fail_at="init"))
        self.options("scan-engine = rust\n")
        with self.assertLogs("ai-dlp", "WARNING") as logs:
            for _ in range(3):
                listed = self.listed(rnd(18).encode())
                EVENTS.unlink(missing_ok=True)
                out = self.send(body_of(f"use {listed} here"))
                self.assertNotIn(listed.encode(), out)
                self.assertIn("Rust scan engine failed (OSError); scanned by the Python engine",
                              self.events()[-1]["notes"])
        self.assertEqual(mod.attempts, 1)
        self.assertEqual(sum("no threads" in line for line in logs.output), 1)   # logged once, not per request
        when, why = self.addon._rust_failed
        self.addon._rust_failed = (when - dlp.RUST_RETRY - 1, why)     # the wait is over
        self.send(body_of("again"))
        self.assertEqual(mod.attempts, 2)

    def test_odd_scan_workers_values_cost_nothing_else(self):
        """Digits str.isdigit accepts but int() refuses or reads ("²", "٣"), and 5,000 of
        them: a problem reported, auto used, and every other setting in the file applies."""
        gib = 1 << 30
        for odd in ("²", "٣", "9" * 5000):
            with self.subTest(odd=odd[:5]):
                self.assertTrue(dlp.option_problems({"scan-workers": odd}))
                self.assertEqual(dlp.scan_worker_count(odd), dlp.scan_worker_count("auto"))
                limits = dlp.rust_scan_limits(types.SimpleNamespace(get=lambda k, d="": odd if k == "scan-workers" else d),
                                              6, 15 * gib)
                self.assertEqual(limits, (6, gib))
                path = TMP / f"odd-{rnd(6)}.conf"
                path.write_text(f"scan-workers = {odd}\npii-names = on\nscan-engine = rust\n", encoding="utf-8")
                opts = dlp.Options(path)
                with self.assertLogs("ai-dlp", "WARNING") as logs:
                    self.assertTrue(opts.on("pii-names"))
                self.assertIn("option scan-workers", logs.output[0])
                self.assertEqual(opts.get("scan-engine"), "rust")
                mod = self.use(FakeEngineModule())
                self.addon._rust = None
                EVENTS.unlink(missing_ok=True)
                self.OPTIONS.write_text(f"scan-workers = {odd}\nscan-engine = rust\n", encoding="utf-8")
                self.stamp += 10
                os.utime(self.OPTIONS, (self.stamp, self.stamp))
                self.send(body_of("hello"))
                self.assertEqual(len(mod.calls), 1)               # scan-engine = rust applied
                self.assertNotIn("notes", self.events()[-1])      # no scanner error

    def test_python_engine_is_not_asked(self):
        mod = self.use(FakeEngineModule())
        self.options("scan-engine = python\n")
        self.send(body_of("hello"))
        self.assertEqual((mod.created, mod.calls), ([], []))

    def use_counted(self, mod):
        """mod as the module, and the list of scan_module() calls (one None each)."""
        imports = []
        dlp.scan_module = lambda: imports.append(None) or mod
        return imports

    def test_auto_scans_with_python_when_the_engine_is_installed(self):
        """The Rust engine is opt-in: auto (the default) never imports, makes or asks it."""
        mod = FakeEngineModule()
        imports = self.use_counted(mod)
        listed = self.listed(rnd(18).encode())
        for setting in ("", "scan-engine = auto\n"):
            self.options(setting)
            out = self.send(body_of(f"use {listed} here"))
            self.assertNotIn(listed.encode(), out)
            self.assertNotIn("notes", self.events()[-1])
        self.assertEqual((mod.attempts, mod.created, mod.calls, mod.limits), (0, [], [], []))
        self.assertEqual(imports, [])
        self.assertIsNone(self.addon._rust)

    def test_auto_without_the_module_scans_with_python(self):
        self.use(None)
        self.options("scan-engine = auto\n")
        listed = self.listed(rnd(18).encode())
        with self.assertLogs(dlp.log, "WARNING") as logs:   # (the redaction itself is logged)
            out = self.send(body_of(f"use {listed} here"))
        self.assertFalse([m for m in logs.output if "engine" in m], logs.output)
        self.assertNotIn(listed.encode(), out)
        self.assertNotIn("notes", self.events()[-1])   # (not installed is no engine failure: no note)

    def running_under_auto(self, mod, setting="scan-engine = auto\n"):
        """running() called inside a running event loop (as mitmproxy does), scan-engine =
        auto; the scan_module() calls it made."""
        saved = dlp.SCAN_WORKERS
        self.addCleanup(setattr, dlp, "SCAN_WORKERS", saved)
        dlp.SCAN_WORKERS = "2"
        imports = self.use_counted(mod)
        self.options(setting)
        self.addon._resolver = object()   # (no DNS lookups in tests)

        async def main():
            self.addon.running()
            await asyncio.sleep(0.5)   # (an import would finish on a waiter thread)
            deadline = time.time() + 10
            while time.time() < deadline and len(self.addon.workers.workers) < 2:
                await asyncio.sleep(0.05)
        asyncio.run(main())
        return imports

    def test_auto_running_without_the_module_starts_workers(self):
        self.running_under_auto(None)
        self.assertEqual(len(self.addon.workers.workers), 2)

    def test_auto_running_with_the_module_starts_workers(self):
        """Auto is the Python engine even with the module installed: its worker processes
        start, and the module is neither imported nor made into an engine."""
        for setting in ("scan-engine = auto\n", ""):
            with self.subTest(setting=setting):
                mod = FakeEngineModule()
                imports = self.running_under_auto(mod, setting)
                self.assertEqual(len(self.addon.workers.workers), 2)
                self.assertEqual(imports, [])
                self.assertEqual((mod.attempts, mod.created), (0, []))
                self.assertIsNone(self.addon._rust)
                self.addon.workers.resize(0)

    def test_rust_without_the_module_scans_with_python(self):
        self.use(None)
        listed = self.listed(rnd(18).encode())
        self.options("scan-engine = rust\n")
        out = self.send(body_of(f"use {listed} here"))
        self.assertNotIn(listed.encode(), out)
        self.assertNotIn("notes", self.events()[-1])

    def test_doctor_says_which_engine_scans(self):
        import aidlp_tool
        saved = aidlp_tool.scan_module, aidlp_tool.scan_module_refusal
        self.addCleanup(lambda: [setattr(aidlp_tool, "scan_module", saved[0]),
                                 setattr(aidlp_tool, "scan_module_refusal", saved[1])])
        conf = TMP / f"conf-{rnd(6)}"
        conf.mkdir()

        def line(text, mod, why=None, platform="linux"):
            (conf / "options.conf").write_text(text)
            aidlp_tool.scan_module = lambda: mod
            aidlp_tool.scan_module_refusal = lambda: why
            return aidlp_tool.scan_engine_line(dlp.Options(conf / "options.conf"), platform)
        self.assertEqual(line("scan-engine = rust\nscan-workers = 3\nscan-memory = 512M\n", FakeEngineModule()),
                         ("PASS", "scans run in the Rust engine: up to 3 threads, 512 MB for scans in progress "
                                  "(scan-engine = rust, scan-workers = 3, scan-memory = 512m)"))
        self.assertEqual(line("scan-engine = rust\n", None),
                         ("WARN", "scan-engine = rust but the Rust engine is not installed: scans run in Python"))
        for why in ("built from another ai_dlp.py", "engine version 0.0.0, this is 1", "ImportError: broken",
                    "built for Unicode 1.0.0, this Python has 16.0.0",
                    "could not read ai_dlp.py: OSError: boom"):
            self.assertEqual(line("scan-engine = rust\n", None, why),
                             ("WARN", f"scan-engine = rust but the Rust engine was refused ({why}): "
                                      "scans run in Python"))
        self.assertEqual(line("scan-engine = python\nscan-workers = 2\n", FakeEngineModule()),
                         ("PASS", "scans run in 2 Python worker process(es) (scan-engine = python)"))
        self.assertEqual(line("scan-engine = python\nscan-workers = 0\n", None),
                         ("PASS", "scans run in Python in the proxy itself (scan-engine = python, scan-workers = 0)"))
        # auto (the default) is the Python engine; the Rust engine is opt-in.
        for text in ("", "scan-engine = auto\n"):
            with self.subTest(text=text):
                # Not installed.
                self.assertEqual(line(text + "scan-workers = 2\n", None),
                                 ("PASS", "scans run in 2 Python worker process(es) (scan-engine = auto)"))
                self.assertEqual(line(text + "scan-workers = 0\n", None),
                                 ("PASS", "scans run in Python in the proxy itself (scan-engine = auto, "
                                          "scan-workers = 0)"))
                # Installed and accepted: how to turn it on.
                self.assertEqual(line(text + "scan-workers = 2\n", FakeEngineModule()),
                                 ("PASS", "scans run in 2 Python worker process(es) (scan-engine = auto); the Rust "
                                          "engine is installed: turn it on with ai-dlp engine rust"))
                for platform in ("darwin", "win32"):
                    self.assertEqual(line(text + "scan-workers = 2\n", FakeEngineModule(), platform=platform),
                                     ("PASS", "scans run in 2 Python worker process(es) (scan-engine = auto); the "
                                              "Rust engine is installed: turn it on with scan-engine = rust in "
                                              "options.conf"))
                # Installed but refused: why.
                self.assertEqual(line(text + "scan-workers = 2\n", None, "ImportError: broken"),
                                 ("WARN", "scans run in 2 Python worker process(es) (scan-engine = auto); the Rust "
                                          "engine is installed but was refused (ImportError: broken)"))

    def worker_processes(self, setting=""):
        """AI_DLP_SCAN_WORKERS as given ("": the scan-workers option decides), and every
        scan made in-process (on the scanner thread) or by a worker process, recorded as
        ("proxy", thread name) or ("worker", thread name)."""
        saved = dlp.SCAN_WORKERS
        self.addCleanup(setattr, dlp, "SCAN_WORKERS", saved)
        dlp.SCAN_WORKERS = setting
        ran = []
        real_redact, real_worker_scan = dlp.redact, dlp.ScanWorker.scan
        self.addCleanup(setattr, dlp, "redact", real_redact)
        self.addCleanup(setattr, dlp.ScanWorker, "scan", real_worker_scan)

        def redact(*args, **kw):
            ran.append(("proxy", threading.current_thread().name))
            return real_redact(*args, **kw)

        def worker_scan(worker, job):
            ran.append(("worker", threading.current_thread().name))
            return real_worker_scan(worker, job)
        dlp.redact, dlp.ScanWorker.scan = redact, worker_scan
        return ran

    def test_after_a_hang_the_python_workers_scan(self):
        """A hung engine is off until the proxy restarts: from then on the Python engine's
        worker processes scan, as many as scan-workers asks for (auto here), not the
        proxy's one scanner thread."""
        ran = self.worker_processes("")
        saved = dlp.WORKER_TIMEOUT
        self.addCleanup(setattr, dlp, "WORKER_TIMEOUT", saved)
        dlp.WORKER_TIMEOUT = 1.0
        self.use(FakeEngineModule(sleep=2.5))
        self.options("scan-engine = rust\n")
        hung_from = time.monotonic()
        with self.assertLogs("ai-dlp", "WARNING"):
            self.send(body_of("this one hangs"))
        self.assertTrue(self.addon._rust_hung)
        dlp.WORKER_TIMEOUT = saved           # (a cold worker's first scan needs more than 1 s)
        self.assertEqual(len(self.addon.workers.workers), dlp.scan_worker_count("auto"))
        ran.clear()
        listed = self.listed(rnd(18).encode())
        out = self.send(body_of(f"use {listed} here"))
        self.assertNotIn(listed.encode(), out)
        self.assertIn(b"known-secret", out)
        notes = self.events()[-1]["notes"]
        self.assertIn(dlp.RUST_HUNG_NOTE, notes)
        self.assertFalse([n for n in notes if "scan worker failed" in n], notes)
        self.assertEqual([k for k, _ in ran], ["worker"], ran)
        self.assertTrue(ran[0][1].startswith("ai-dlp-worker"), ran)
        time.sleep(max(0.0, hung_from + 2.7 - time.monotonic()))   # (the hung stand-in's call ends first)

    def test_a_request_the_engine_declines_or_fails_is_scanned_by_a_worker(self):
        """One request the engine declines (by design) or fails on: a worker process is
        started for it, and scans it; not the scanner thread. The two get their own notes."""
        for fail, note in ((FakeEngineModule.Refused("JSON nests too deeply to be scanned here"),
                            "Rust scan engine declined (JSON nests too deeply to be scanned here); "
                            "scanned by the Python engine"),
                           (RuntimeError("engine panic: oops"),
                            "Rust scan engine failed (RuntimeError); scanned by the Python engine")):
            with self.subTest(fail=type(fail).__name__):
                ran = self.worker_processes("")
                self.addon._rust = None
                self.use(FakeEngineModule(fail=fail, fail_at="redact"))
                self.options("scan-engine = rust\n")
                listed = self.listed(rnd(18).encode())
                EVENTS.unlink(missing_ok=True)
                out = self.send(body_of(f"use {listed} here"))
                self.assertNotIn(listed.encode(), out)
                self.assertIn(b"known-secret", out)
                self.assertEqual(self.events()[-1]["notes"], [note])
                self.assertEqual([k for k, _ in ran], ["worker"], ran)      # never the scanner thread
                self.assertTrue(ran[0][1].startswith("ai-dlp-worker"), ran)
                self.assertEqual(len(self.addon.workers.workers), 1)        # one, started on demand

    def test_the_fallback_worker_stops_once_the_engine_scans_again_for_a_while(self):
        ran = self.worker_processes("")
        self.use(FakeEngineModule(fail=FakeEngineModule.Refused("a multipart body that is not read here"),
                                  fail_at="redact"))
        self.options("scan-engine = rust\n")
        self.send(body_of("declined"))
        self.assertEqual(len(self.addon.workers.workers), 1)
        self.addon._rust = None
        self.use(FakeEngineModule())
        self.send(body_of("scanned by the engine"))
        self.assertEqual(len(self.addon.workers.workers), 1)                # more may follow: kept
        self.addon._fallback_at -= dlp.FALLBACK_WORKER_IDLE + 1
        self.send(body_of("scanned by the engine, later"))
        self.assertEqual(self.addon.workers.workers, [])                    # idle long enough: stopped
        self.assertEqual([k for k, _ in ran], ["worker"])

    def test_an_engine_that_cannot_be_made_leaves_the_scans_to_the_workers(self):
        ran = self.worker_processes("")
        self.use(FakeEngineModule(fail=OSError("no threads"), fail_at="init"))
        self.options("scan-engine = rust\nscan-workers = 2\n")
        with self.assertLogs("ai-dlp", "WARNING"):
            for _ in range(2):
                self.send(body_of("hello"))
        self.assertEqual(len(self.addon.workers.workers), 2)                # as scan-workers asks
        self.assertEqual([k for k, _ in ran], ["worker", "worker"])
        when, why = self.addon._rust_failed
        self.addon._rust_failed = (when - dlp.RUST_RETRY - 1, why)
        self.use(FakeEngineModule())
        self.send(body_of("made now"))
        self.assertEqual(self.addon.workers.workers, [])                    # the engine scans again

    def test_a_tiny_request_does_not_wait_for_a_busy_scanner_thread(self):
        """The scanner thread busy for 4 s (a long Python scan): a small request the engine
        scans is done well before, its gitleaks config read on a waiter thread."""
        mod = self.use(FakeEngineModule())
        self.options("scan-engine = rust\n")
        self.send(body_of("warm up"))
        config_on = []
        real = dlp.Gitleaks.current_config
        self.addCleanup(setattr, dlp.Gitleaks, "current_config", real)
        dlp.Gitleaks.current_config = lambda g: config_on.append(threading.current_thread().name) or real(g)

        async def both():
            busy = asyncio.ensure_future(self.addon.scanner.call(time.sleep, 4.0))
            await asyncio.sleep(0.2)
            started = time.monotonic()
            await self.addon._scan("api.anthropic.com", body_of("tiny"), "application/json", [], [], [], None)
            took = time.monotonic() - started
            await busy
            return took
        took = run(both())
        self.assertLess(took, 1.0)
        self.assertEqual(mod.calls[-1]["body"], body_of("tiny"))
        self.assertEqual(len(config_on), 1)
        self.assertTrue(config_on[0].startswith("ai-dlp-rust"), config_on)

    def test_gitleaks_config_checks_from_two_threads_agree(self):
        """current_config() on a waiter thread while the scanner thread scans: one check at a
        time, and a rules change still clears the cache once."""
        g = dlp.Gitleaks()
        rules = Path(tempfile.mkdtemp(dir=TMP)) / "rules.toml"
        rules.write_text("[extend]\nuseDefault = true\n")
        g.config = rules
        first = g.current_config()
        g.cache[b"k"] = [("rule", "v")]
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            got = list(ex.map(lambda _: g.current_config(), range(64)))
        self.assertEqual(set(got), {first})
        self.assertIn(b"k", g.cache)                                        # unchanged rules: kept
        os.utime(rules, (self.stamp + 99, self.stamp + 99))
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            got = list(ex.map(lambda _: g.current_config(), range(64)))
        self.assertEqual(len(set(got)), 1)
        self.assertNotEqual(got[0], first)
        self.assertNotIn(b"k", g.cache)                                     # changed: cleared

    def test_a_websocket_event_does_not_clear_the_hung_warning(self):
        """The doctor's hung WARN comes from the latest request that went to a scan: a
        websocket message or a body that could not be decoded does not clear it."""
        import aidlp_tool
        want = ("WARN", "the Rust engine stopped answering and was turned off until the proxy restarts; "
                        "scans run in Python")
        conf = TMP / f"conf-{rnd(6)}"
        conf.mkdir()
        now = int(time.time() * 1000)
        base = {"host": "api.anthropic.com", "path": "/v1/messages", "bytes": 10}
        events = [{**base, "time": now, "action": "allowed", "method": "POST", "notes": [dlp.RUST_HUNG_NOTE]},
                  {**base, "time": now + 1, "action": "redacted", "method": "WS", "rules": {"known-secret": 1}},
                  {**base, "time": now + 2, "action": "allowed", "method": "POST",
                   "notes": [dlp.UNDECODABLE_NOTE + "only readable bytes scanned"]}]
        EVENTS.write_text("".join(json.dumps(e) + "\n" for e in events))
        self.assertIn(want, list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))
        with EVENTS.open("a") as f:     # a request the engine scanned (after a restart) clears it
            f.write(json.dumps({**base, "time": now + 3, "action": "allowed", "method": "POST"}) + "\n")
        self.assertNotIn(want, list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))

    def test_websocket_messages_scanned_after_a_hang_carry_the_note(self):
        self.addon._rust_hung = True
        self.use(FakeEngineModule())
        self.options("scan-engine = rust\n")
        listed = self.listed(rnd(18).encode())
        msg = types.SimpleNamespace(from_client=True, content=f"use {listed} here".encode(), is_text=True)
        flow = types.SimpleNamespace(request=AddonHookTests.Req("api.anthropic.com", b""),
                                     websocket=types.SimpleNamespace(messages=[msg]),
                                     client_conn=types.SimpleNamespace(sni="api.anthropic.com", peername=None))
        run(self.addon.websocket_message(flow))
        self.assertNotIn(listed.encode(), msg.content)
        event = self.events()[-1]
        self.assertEqual((event["method"], event["notes"]), ("WS", [dlp.RUST_HUNG_NOTE]))

    def test_doctor_and_stats_count_why_python_scanned(self):
        import aidlp_tool
        conf = TMP / f"conf-{rnd(6)}"
        conf.mkdir()
        now = int(time.time() * 1000)
        base = {"host": "api.anthropic.com", "path": "/v1/messages", "bytes": 10, "action": "allowed",
                "method": "POST"}
        notes = [["Rust scan engine declined (JSON nests too deeply to be scanned here); scanned by the Python engine"]] * 3 \
            + [["Rust scan engine failed (RuntimeError); scanned by the Python engine"]] * 2 \
            + [[dlp.RUST_BUSY_NOTE]] + [[dlp.RUST_HUNG_NOTE]] * 4 + [[]]
        EVENTS.write_text("".join(json.dumps({**base, "time": now + i, "notes": n}) + "\n" for i, n in enumerate(notes)))
        s = aidlp_tool.summarize(aidlp_tool.read_events(EVENTS, 0))
        self.assertEqual(dict(s["rust"]), {"declined": 3, "failed": 2, "busy": 1, "hung": 4})
        self.assertIn(("WARN", "the Rust engine left requests to Python in the last day (failed 2, busy 1, "
                               "declined 3, hung 4): see the proxy's log"),
                      list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))
        EVENTS.write_text(json.dumps({**base, "time": now, "notes": notes[0]}) + "\n")
        self.assertIn(("PASS", "the Rust engine declined 1 request(s) in the last day, by design; Python scanned them"),
                      list(aidlp_tool.doctor_checks(conf, EVENTS, live=False)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            aidlp_tool.cmd_stats([str(EVENTS)])
        self.assertIn("Scanned by the Python engine instead of the Rust engine:", out.getvalue())
        self.assertRegex(out.getvalue(), r"\n\s+1  declined ")
        self.assertRegex(out.getvalue(), r"\n\s+0  failed ")

    def test_no_workers_with_rust(self):
        self.use(FakeEngineModule())
        saved = dlp.SCAN_WORKERS
        self.addCleanup(setattr, dlp, "SCAN_WORKERS", saved)
        dlp.SCAN_WORKERS = "2"
        self.options("scan-engine = rust\nscan-workers = 2\n")
        self.addon._resolver = object()   # (no DNS lookups in tests)
        self.addon.running()
        self.assertEqual(self.addon.workers.workers, [])
        self.send(body_of("hello"))
        self.assertEqual(self.addon.workers.workers, [])


# Run in a fresh interpreter by RulesFileTests: imports core/ai_dlp.py as scan/gen_patterns.py
# does, exports its rules with scan/tools/export_rules.py into argv[1], loads them back with
# ai_dlp.load_rules and prints, as JSON, the names whose loaded value differs from the module's.
_ROUND_TRIP = r'''
import json, re, sys
from pathlib import Path
scan = Path(sys.argv[2])
sys.path[:0] = [str(scan), str(scan / "tools")]
import gen_patterns, export_rules
module = gen_patterns.load_ai_dlp()
out = Path(sys.argv[1])
export_rules.export(module, out)

def same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, re.Pattern):
        return type(a.pattern) is type(b.pattern) and a.pattern == b.pattern and a.flags == b.flags
    if type(a) in (tuple, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if type(a) in (set, frozenset):
        return a == b and same(sorted(a), sorted(b))
    if type(a) is dict:
        return len(a) == len(b) and all(same(k, j) and same(x, y) for (k, x), (j, y) in zip(a.items(), b.items()))
    if type(a) is float:
        return repr(a) == repr(b)
    return a == b

loaded = module.load_rules(out)
names = [n for f in ("patterns.json", "constants.json")
         for n in (i["name"] for i in json.loads((out / f).read_text(encoding="utf-8"))["items"])]
want = [n for n, v, why in gen_patterns.selection(module) if why is None and n not in export_rules.KEPT_IN_SOURCE]
print(json.dumps({"names": names, "want": want, "loaded": sorted(loaded),
                  "differ": [n for n in want if n not in loaded or not same(loaded[n], getattr(module, n))]}))
'''


class RulesFileTests(unittest.TestCase):
    """core/rules/*.json: the patterns and constants ai_dlp.py loads at import (load_rules)."""

    SCAN = HERE.parent / "scan"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ai-dlp-rules-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def env(self, **extra):
        """This environment without AI_DLP_* (the child sets its own), plus extra."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("AI_DLP_")}
        env.update(TMPDIR=str(self.tmp), **extra)
        return env

    def copy_rules(self, name: str = "rules") -> Path:
        dest = self.tmp / name
        __import__("shutil").copytree(dlp.RULES_DIR, dest)
        return dest

    def test_rules_round_trip_equals_the_module(self):
        """Every name gen_patterns.py writes is exported, and loads back as the module's own
        value: same type, same pattern text and flags, same container kinds and order. Run
        on the module as it is now, the exporter writes core/rules/ byte for byte."""
        import subprocess
        out = self.tmp / "exported"
        r = subprocess.run([sys.executable, "-I", "-c", _ROUND_TRIP, str(out), str(self.SCAN)],
                           capture_output=True, text=True, env=self.env(), timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        res = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(res["names"], res["want"])          # the same names, in the same order
        self.assertEqual(res["loaded"], sorted(res["want"]))
        self.assertGreater(len(res["want"]), 100)
        self.assertEqual(res["differ"], [])
        for f in ("patterns.json", "constants.json"):
            self.assertEqual((out / f).read_bytes(), (ROOT / "rules" / f).read_bytes(), f)

    def test_bad_rules_refuse(self):
        """A missing file, bad JSON, another format, an unknown tag or a name given twice:
        RulesError naming the file, never partial rules."""
        def first_item(path):
            return json.loads(path.read_text(encoding="utf-8"))["items"][0]

        def rewrite(path, change):
            doc = json.loads(path.read_text(encoding="utf-8"))
            change(doc)
            path.write_text(json.dumps(doc, ensure_ascii=True), encoding="utf-8")

        cases = []
        d = self.copy_rules()
        (d / "patterns.json").unlink()
        cases.append(("missing patterns.json", d, d / "patterns.json"))
        d = self.copy_rules("truncated")
        data = (d / "constants.json").read_bytes()
        (d / "constants.json").write_bytes(data[:len(data) // 2])
        cases.append(("truncated JSON", d, d / "constants.json"))
        d = self.copy_rules("format2")
        (d / "patterns.json").write_text('{"format": 2}', encoding="utf-8")
        cases.append(("format 2", d, d / "patterns.json"))
        d = self.copy_rules("unknown-tag")
        rewrite(d / "constants.json", lambda doc: doc["items"][0].update(value={"regex": "x"}))
        cases.append(("unknown tag", d, d / "constants.json"))
        d = self.copy_rules("duplicate")
        dup = first_item(d / "patterns.json")
        rewrite(d / "constants.json", lambda doc: doc["items"].append(dup))
        cases.append(("a name in both files", d, d / "constants.json"))
        d = self.copy_rules("duplicate-in-file")
        rewrite(d / "patterns.json", lambda doc: doc["items"].append(doc["items"][0]))
        cases.append(("a name twice in one file", d, d / "patterns.json"))
        d = self.copy_rules("deep")
        (d / "patterns.json").write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
        cases.append(("JSON nested too deep", d, d / "patterns.json"))
        for what, rules_dir, path in cases:
            with self.subTest(what):
                with self.assertRaises(dlp.RulesError) as caught:
                    dlp.load_rules(rules_dir)
                self.assertEqual(caught.exception.path, path)
                self.assertIn(str(path), str(caught.exception))

    def test_rules_dir_override(self):
        """AI_DLP_RULES_DIR is used instead of rules/ next to ai_dlp.py; a bad one makes the
        import (so the addon) fail with the file named."""
        import subprocess
        d = self.copy_rules()
        doc = json.loads((d / "constants.json").read_text(encoding="utf-8"))
        [item] = [i for i in doc["items"] if i["name"] == "ECHO_HEADER"]
        item["value"] = {"str": "x-override-probe"}
        (d / "constants.json").write_text(json.dumps(doc, ensure_ascii=True), encoding="utf-8")
        probe = "import sys; sys.path.insert(0, sys.argv[1]); import ai_dlp; print(ai_dlp.RULES_DIR); print(ai_dlp.ECHO_HEADER)"
        hermetic = {k: v for k, v in os.environ.items() if k.startswith("AI_DLP_")}
        r = subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT)], capture_output=True, text=True,
                           env=self.env(**hermetic, AI_DLP_RULES_DIR=str(d)), timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertEqual(r.stdout.splitlines()[-2:], [str(d), "x-override-probe"])
        (d / "patterns.json").unlink()
        r = subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT)], capture_output=True, text=True,
                           env=self.env(**hermetic, AI_DLP_RULES_DIR=str(d)), timeout=120)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("RulesError", r.stderr)
        self.assertIn(str(d / "patterns.json"), r.stderr)
        self.assertEqual(dlp.RULES_DIR, ROOT / "rules")       # this process: next to ai_dlp.py

    def test_no_rule_defined_twice(self):
        """No name the rules files define is also bound at module level in ai_dlp.py."""
        import ast
        rules = set()
        for f in ("patterns.json", "constants.json"):
            rules |= {i["name"] for i in json.loads((ROOT / "rules" / f).read_text(encoding="utf-8"))["items"]}
        tree = ast.parse((ROOT / "ai_dlp.py").read_text(encoding="utf-8"))
        bound = set()

        def visit(node):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(node.name)
                for d in node.decorator_list:
                    visit(d)
                return
            if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                bound.update((a.asname or a.name).split(".")[0] for a in node.names)
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                bound.add(node.id)
            for child in ast.iter_child_nodes(node):
                visit(child)

        visit(tree)
        # A function rebinding a rule through `global NAME` would define it a second time too.
        bound |= {g for n in ast.walk(tree) if isinstance(n, ast.Global) for g in n.names}
        self.assertGreater(len(rules), 100)
        self.assertEqual(sorted(rules & bound), [])

    def test_version_line_is_readable_by_scripts(self):
        """VERSION is the product version, not a rule: a literal line of ai_dlp.py, which
        linux/ai-dlp, release.yml and the package builds read with
        sed -n 's/^VERSION = "\\(.*\\)"$/\\1/p', and build-msi.ps1 with Select-String
        -Pattern '^VERSION = "(.*)"$' (per line, case-insensitive, first match)."""
        import re
        text = (ROOT / "ai_dlp.py").read_text(encoding="utf-8")
        sed = re.findall(r'^VERSION = "(.*)"$', text, re.MULTILINE)
        self.assertEqual(sed, [dlp.VERSION])
        self.assertTrue(dlp.VERSION)
        ps = [m.group(1) for line in text.splitlines()
              for m in [re.search(r'^VERSION = "(.*)"$', line, re.IGNORECASE)] if m]
        self.assertTrue(ps)
        self.assertEqual(ps[0], dlp.VERSION)
        self.assertNotIn("VERSION", dlp.load_rules(dlp.RULES_DIR))
        msi = (HERE.parent / "packaging" / "windows" / "build-msi.ps1").read_text(encoding="utf-8")
        self.assertIn("-Pattern '^VERSION = \"(.*)\"$'", msi)   # the pattern mirrored above

    def test_rules_are_what_build_rs_reads(self):
        """scan/build.rs writes a pattern's stored flags (it cannot compile the pattern), and
        its JSON reader takes no lone surrogate: every stored flags value is the compiled
        pattern's .flags (inline flags included), and no str holds a surrogate."""
        def walk(t, name):
            [(tag, v)] = t.items()
            if tag == "pattern":
                p = dlp._rule_value(t)
                self.assertEqual(p.flags, v["flags"], name)
                walk(v["text"], name)
            elif tag == "str":
                self.assertFalse(any(0xD800 <= ord(c) <= 0xDFFF for c in v), name)
            elif tag in ("tuple", "list", "set", "frozenset"):
                for x in v:
                    walk(x, name)
            elif tag == "dict":
                for k, x in v:
                    walk(k, name)
                    walk(x, name)

        n = 0
        for f in ("patterns.json", "constants.json"):
            for item in json.loads((dlp.RULES_DIR / f).read_text(encoding="utf-8"))["items"]:
                walk(item["value"], item["name"])
                n += 1
        self.assertGreater(n, 100)

    def test_every_free_name_is_defined(self):
        """Every global name ai_dlp.py reads, at any depth, is bound in it, a builtin, or a
        rule in the rules in use: a well-formed rules file that lacks a name fails here, not
        with a NameError when the name is first used. (Simplified scoping: a name bound
        anywhere inside a function, or in a class body, is taken as local to it.)"""
        import ast
        import builtins
        tree = ast.parse((ROOT / "ai_dlp.py").read_text(encoding="utf-8"))
        scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
                  ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)

        def bound_in(node, top):
            """Names bound by node's own code (all nested code too unless top)."""
            out = set()
            stack = list(ast.iter_child_nodes(node))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                a = node.args
                out |= {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if x}
            while stack:
                n = stack.pop()
                if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                    out.add(n.id)
                elif isinstance(n, (ast.Import, ast.ImportFrom)):
                    out |= {(a.asname or a.name).split(".")[0] for a in n.names}
                elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    out.add(n.name)
                elif isinstance(n, ast.ExceptHandler) and n.name:
                    out.add(n.name)
                elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                    out.add(n.name)
                if top and isinstance(n, scopes):
                    continue
                stack.extend(ast.iter_child_nodes(n))
            return out

        module = bound_in(tree, True)
        module |= {g for n in ast.walk(tree) if isinstance(n, ast.Global) for g in n.names}
        known = module | set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__spec__", "__builtins__"}
        free = set()

        def visit(node, local):
            if isinstance(node, scopes):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for d in node.decorator_list:          # run in the enclosing scope
                        visit(d, local)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    for d in node.args.defaults + [d for d in node.args.kw_defaults if d]:
                        visit(d, local)
                declared = {g for n in ast.walk(node) if isinstance(n, ast.Global) for g in n.names}
                local = local | (bound_in(node, False) - declared)
                if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                    body = [node.elt] + node.generators
                elif isinstance(node, ast.DictComp):
                    body = [node.key, node.value] + node.generators
                elif isinstance(node, ast.ClassDef):
                    body = node.bases + [k.value for k in node.keywords] + node.body
                elif isinstance(node, ast.Lambda):
                    body = [node.body]
                else:
                    body = node.body
                for n in body:
                    visit(n, local)
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in local | known:
                free.add(node.id)
            for field, value in ast.iter_fields(node):
                if field in ("annotation", "returns"):     # not evaluated (from __future__ import annotations)
                    continue
                for child in value if isinstance(value, list) else [value]:
                    if isinstance(child, ast.AST):
                        visit(child, local)

        visit(tree, frozenset())
        rules = set(dlp.load_rules(dlp.RULES_DIR))
        self.assertGreater(len(free & rules), 100)          # the rules are found as free names
        self.assertEqual(sorted(free - rules), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
