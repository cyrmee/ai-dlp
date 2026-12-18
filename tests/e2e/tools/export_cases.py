"""Writes the scan cases of tests/scan_cases.py as tests/e2e/fixtures/engine-cases.bin
inputs, with `expect` left empty for the recorder (cargo run --bin record_engine_cases).
One-time tool: deleted in phase 9.

    /usr/bin/python3 -I tests/e2e/tools/export_cases.py OUT

The format is the one src/fixtures.rs reads: records of a u32 length (little-endian) and
a JSON object {id, content_type, body_b64, secrets, expect: {sha256, events_action}}, the
whole file XORed with SHA-256("ai-dlp e2e fixture" || block number as u64 little-endian).

Sources, in this order: corpus_cases(), fuzz_cases(51, 500), multipart_cases(),
media_cases() and suite_cases(). Only the body, the content type and the listed values
(Case.known, which become the case's secrets) are carried over: an end-to-end world
cannot be handed a case's learned values, allow list or personal-data settings (it
learns from the cases before it instead, and runs with the default options). Media cases
are kept without their OCR text: the proxy runs its own OCR, and their images (1x1 PNGs,
a PDF that is not a real one) give it no text, so their results do not depend on OCR.
Cases whose result needs tesseract (NEEDS_OCR) are left out, so the fixture gives the
same answers on a machine without it.

Side effect: importing tests/scan_cases.py imports tests/test_ai_dlp.py, and
suite_cases() runs that suite once and writes its cache, scan/target/suite_cases.pickle
(reused while tests/test_ai_dlp.py and core/ai_dlp.py are unchanged). It writes nothing
else in the checkout (no __pycache__: bytecode writing is off below).
"""
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True     # -I ignores PYTHONDONTWRITEBYTECODE: no __pycache__ in the checkout
# -I leaves the script's folder and the current one off sys.path: add the folder of
# tests/scan_cases.py, found from this file's own path (tests/e2e/tools/ -> the checkout).
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests"))

import scan_cases  # noqa: E402

LABEL = b"ai-dlp e2e fixture"
# secrets.txt is read line by line (str.splitlines): a value holding one of these cannot be listed.
LINE_BREAKS = set("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
# Cases whose 0.6.0 result depends on OCR: their images and PDF hold text that only
# tesseract (and pdftotext, used only with it) reads. Found by replaying the fixture with
# and without the OCR tools on PATH: these, and two later cases that depend on what they
# taught the proxy, gave other answers. Left out, every remaining case answers the same.
NEEDS_OCR = {
    "suite:OCRTests.test_listed_secret_in_an_image_removes_the_image:0",
    "suite:OCRTests.test_secret_in_a_pdf_text_layer_removes_the_pdf:0",
    "suite:OCRTests.test_secret_in_an_image_found_by_ocr_removes_the_image:0",
}


def keystream_xor(data: bytes) -> bytes:
    out = bytearray(data)
    for n in range(0, len(out), 32):
        block = hashlib.sha256(LABEL + struct.pack("<Q", n // 32)).digest()
        for i, k in enumerate(block[:len(out) - n]):
            out[n + i] ^= k
    return bytes(out)


def unusable(case) -> str | None:
    """Why the case cannot be sent end to end as it is, or None."""
    if case.id in NEEDS_OCR:
        return "its result depends on OCR (tesseract)"
    for k in case.known:
        if set(k) & LINE_BREAKS:
            return "a listed value holds a line break"
        if any(0xD800 <= ord(c) <= 0xDFFF for c in k):
            return "a listed value is not valid UTF-8"
    if not all(c == "\t" or 0x20 <= ord(c) < 0x7F for c in case.content_type):
        return "the content type is not a valid header value"
    return None


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: /usr/bin/python3 -I tests/e2e/tools/export_cases.py OUT", file=sys.stderr)
        return 2
    sources = [
        ("corpus", scan_cases.corpus_cases()),
        ("fuzz", scan_cases.fuzz_cases(51, 500)),
        ("multipart", scan_cases.multipart_cases()),
        ("media", scan_cases.media_cases()),
        ("suite", scan_cases.suite_cases()),
    ]
    out, seen = bytearray(), set()
    for name, cases in sources:
        kept = 0
        for case in cases:
            why = unusable(case)
            if why is not None:
                print(f"left out {case.id}: {why}", file=sys.stderr)
                continue
            if case.id in seen:
                raise SystemExit(f"duplicate case id {case.id}")
            seen.add(case.id)
            record = json.dumps({
                "id": case.id,
                "content_type": case.content_type,
                "body_b64": base64.b64encode(case.body).decode(),
                "secrets": list(case.known),
                "expect": {"sha256": "", "events_action": ""},
            }).encode()
            out += struct.pack("<I", len(record)) + record
            kept += 1
        print(f"{name}: {kept} of {len(cases)} cases", file=sys.stderr)
    Path(sys.argv[1]).write_bytes(keystream_xor(bytes(out)))
    print(f"{len(seen)} cases written to {sys.argv[1]}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
