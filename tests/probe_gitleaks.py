#!/usr/bin/env python3
"""A gitleaks stand-in that records when it runs, for the runner's tests.

Writes one file per event, "$AI_DLP_PROBE_LOG.<pid>.start" and "...<pid>.end", each holding the
time (appends to one shared file are not atomic on Windows), sleeps
$AI_DLP_PROBE_SLEEP seconds when stdin contains "sleep-now", and otherwise behaves as
fake_gitleaks.py (same arguments, run through runpy)."""
import io
import os
import runpy
import sys
import time
import uuid
from pathlib import Path

log = os.environ.get("AI_DLP_PROBE_LOG")
# Unique per process: Windows reuses a freed PID, and a later probe must not overwrite the
# files of an earlier one.
tag = f"{os.getpid()}-{uuid.uuid4().hex}"


def note(what: str) -> None:
    if log:
        tmp = f"{log}.{tag}.{what}.tmp"
        with open(tmp, "w") as f:
            f.write(repr(time.time()))
        os.replace(tmp, f"{log}.{tag}.{what}")      # a reader never sees an empty file


note("start")
try:
    data = sys.stdin.buffer.read()
    if b"sleep-now" in data:
        time.sleep(float(os.environ.get("AI_DLP_PROBE_SLEEP", "1")))
    sys.stdin = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="surrogateescape")
    fake = Path(__file__).resolve().with_name("fake_gitleaks.py")
    sys.argv = [str(fake), *sys.argv[1:]]
    runpy.run_path(str(fake), run_name="__main__")
finally:
    note("end")
