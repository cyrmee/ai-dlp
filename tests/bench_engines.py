"""Benchmark and memory gate: the Rust scan engine against the Python worker processes.

    AI_DLP_LIB_DIR=scan/dist python3 -I tests/bench_engines.py [--sessions 6] [--crowd 20]
        [--turns 30] [--budget 256M] [--gitleaks PATH] [--json OUT] [--check]

Linux only (it reads /proc). Each scenario runs in a child process of its own, so their
memory does not mix:

- python: WorkerPool with 6 worker processes (as the proxy scans today);
- rust: RustEngine with scan-workers = auto and scan-memory = --budget.

Workloads:

- sessions: S conversations in parallel. Each turn resends the whole conversation, as agents
  do: a system prompt and tools shared by every session, an earlier history of its own, and
  about 20 KB of new text with generated secrets per turn, up to about 2 MB per body (the
  oldest messages are dropped beyond that, as an agent compacts).
- huge-body: one 50 MB JSON body holding 10,000 strings.
- crowd (rust only): --crowd conversations at once, built as in sessions but up to about
  8 MB per body, plus one small request (a fuzz case under SMALL_BODY) every 100 ms. After
  the last turn the process stays idle for 90 s.

Text: prose and code from a fixed pool, with a snippet of the parity fuzzer (a secret, a
personal number or plain words) about every 2 KB (every 50 KB in the huge body). Each
conversation draws from its own seed, so both engines scan exactly the same bodies whatever
order their turns end in. The known and learned lists hold 200 and 50 of the generated
values. A conversation's first request is made before the RSS at start is read: a client
holds its request before the proxy scans it, and each turn's body then replaces the last.
The RSS before those requests are built is recorded too (start_rss_before_bodies); --check
uses the first.

Measured: the sum of VmRSS over the scenario's process and its worker children (gitleaks
not included) at the end and its peak, sampled every 100 ms (the same sum of PSS beside it,
which counts the workers' shared pages once; the scenario process's RSS in mimalloc arenas,
peak, read once a second); p50 and p95 latency per turn;
for rust, Engine.stats() sampled every 100 ms; the most gitleaks processes (descendants of
the scenario's process, zombies not counted) alive at once. Every request's cleaned body is
hashed, and the two engines' hashes are compared for sessions and huge-body. The JSON also
holds a timeline (one point a second: RSS by kind of memory, gitleaks processes, pool
figures) and, for crowd, each small request's start and latency.

--check exits 1 unless the thresholds of the plan's Task 14 hold (see check()).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import signal
import string
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MB = 1 << 20
SAMPLE_EVERY = 0.1
PY_WORKERS = 6
CACHE_CAP_TOTAL = 160 * MB          # the caches' byte caps, all together
SESSION_MAX = 2_000_000             # bytes per body, sessions
CROWD_MAX = 8_000_000               # bytes per body, crowd
TURN_NEW = 20_000                   # new text per turn
SECRET_EVERY = 2_000                # bytes of text per generated snippet, about
HUGE_SECRET_EVERY = 50_000          # the same in the huge body (a pasted file or log, mostly)
SHARED_PREFIX = 100_000             # system prompt and tools, the same in every session
HUGE_SIZE = 50_000_000
HUGE_STRINGS = 10_000
SMALL_EVERY = 0.1
IDLE_SECS = 90
SETTLE = 2.0                        # seconds after the last request before the end RSS is read


# --- /proc ------------------------------------------------------------------------------

def _proc_table() -> dict[int, tuple[int, str, str]]:
    """pid -> (ppid, comm, state) for every process."""
    out = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                data = f.read()
        except OSError:
            continue
        l, r = data.find(b"("), data.rfind(b")")
        rest = data[r + 2:].split()
        out[int(name)] = (int(rest[1]), data[l + 1:r].decode(errors="replace"), rest[0].decode())
    return out


def descendants(root: int, table) -> list[int]:
    kids: dict[int, list[int]] = {}
    for pid, (ppid, _comm, _state) in table.items():
        kids.setdefault(ppid, []).append(pid)
    out, todo = [], [root]
    while todo:
        for c in kids.get(todo.pop(), ()):
            out.append(c)
            todo.append(c)
    return out


def pss(pid: int) -> int:
    """Pss of a process in bytes (its own pages, plus its share of pages it shares with
    others, such as the Python workers' common code; 0 when it is gone)."""
    try:
        with open(f"/proc/{pid}/smaps_rollup", "rb") as f:
            for line in f:
                if line.startswith(b"Pss:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def rss(pid: int) -> int:
    """VmRSS of a process in bytes (0 when it is gone)."""
    try:
        with open(f"/proc/{pid}/status", "rb") as f:
            for line in f:
                if line.startswith(b"VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


class Sampler(threading.Thread):
    """Every SAMPLE_EVERY seconds: the RSS of this process alone, the sum over it and its
    worker children (gitleaks not included), the same sum of PSS, the gitleaks processes
    alive among its descendants, and the engine's stats (rust). Every tenth sample (once a
    second) also reads smaps: this process's RSS in mimalloc's arenas (the engine's heap),
    for its peak and the timeline."""

    def __init__(self, stats=None):
        super().__init__(daemon=True, name="bench-sampler")
        self.stats_fn = stats
        self.stop_ev = threading.Event()
        self.me = os.getpid()
        self.peak_sum = self.peak_self = self.peak_pss = self.peak_mimalloc = 0
        self.gitleaks_max = 0
        self.stats_max: dict[str, int] = {}
        self.cache_sum_max = 0
        self.samples = 0
        self.last: dict = {}
        self.timeline: list = []
        self.t0 = time.monotonic()

    def sample(self) -> dict:
        table = _proc_table()
        own = rss(self.me)
        total, leaks, total_pss = own, 0, pss(self.me)
        for pid in descendants(self.me, table):
            _ppid, comm, state = table[pid]
            if comm == "gitleaks":
                if state != "Z":
                    leaks += 1
            else:
                total += rss(pid)
                total_pss += pss(pid)
        s = {"self": own, "sum": total, "pss": total_pss, "gitleaks": leaks}
        if self.stats_fn is not None:
            st = dict(self.stats_fn())
            s["stats"] = st
            for k, v in st.items():
                self.stats_max[k] = max(self.stats_max.get(k, 0), v)
            self.cache_sum_max = max(self.cache_sum_max, cache_bytes(st))
        if self.samples % 10 == 0:          # a timeline, one point a second (smaps is slow to read)
            kinds = rss_by_kind(self.me)
            self.peak_mimalloc = max(self.peak_mimalloc, kinds["mimalloc"])
            self.timeline.append([round(time.monotonic() - self.t0, 1), own >> 20, total >> 20, leaks]
                                 + [kinds[k] >> 20 for k in ("mimalloc", "heap", "anon")]
                                 + ([s["stats"][k] for k in TIMELINE_STATS] if "stats" in s else []))
        self.peak_sum = max(self.peak_sum, total)
        self.peak_pss = max(self.peak_pss, total_pss)
        self.peak_self = max(self.peak_self, own)
        self.gitleaks_max = max(self.gitleaks_max, leaks)
        self.samples += 1
        self.last = s
        return s

    def run(self):
        while not self.stop_ev.wait(SAMPLE_EVERY):
            self.sample()

    def stop(self):
        self.stop_ev.set()
        self.join()


# A timeline point: seconds, own RSS (MB), RSS with the worker children (MB), gitleaks
# processes, own RSS in mimalloc arenas, glibc's main heap and other anonymous memory (MB),
# then these Engine.stats() fields (rust).
TIMELINE_STATS = ("threads", "busy", "queued", "in_flight_bytes")


def cache_bytes(stats: dict) -> int:
    """The caches' byte totals in Engine.stats() (each <name>_bytes but in_flight_bytes)."""
    return sum(v for k, v in stats.items() if k.endswith("_bytes") and k != "in_flight_bytes")


def rss_by_kind(pid: int | str = "self") -> dict[str, int]:
    """This process's resident memory (bytes) by kind of mapping: mimalloc's arenas (the
    engine's heap), glibc's main heap, other anonymous memory (glibc's thread arenas, big
    allocations, thread stacks) and files (code)."""
    out = {"mimalloc": 0, "heap": 0, "anon": 0, "file": 0}
    kind = "anon"
    try:
        with open(f"/proc/{pid}/smaps", "rb") as f:
            for line in f:
                if b"-" in line.split(b" ", 1)[0] and not line[:1].isupper():
                    parts = line.split()
                    name = parts[5].decode(errors="replace") if len(parts) > 5 else ""
                    kind = ("mimalloc" if "mimalloc" in name else "heap" if name == "[heap]"
                            else "file" if name.startswith("/") else "anon")
                elif line.startswith(b"Rss:"):
                    out[kind] += int(line.split()[1]) * 1024
    except OSError:
        pass
    return out


def pct(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, round(p / 100 * len(xs) + 0.5) - 1))]


# --- workload ---------------------------------------------------------------------------

class Text:
    """Prose and code-like lines, with secrets from the parity fuzzer's generator (fuzz_cases'
    Gen) mixed in: about one snippet per SECRET_EVERY bytes (a snippet is a secret, a
    personal number or plain words, as the fuzzer picks). Paragraphs come from a pool made
    once; each message is unique (it starts with its own tag)."""

    def __init__(self, seed: str, secret_every: int = SECRET_EVERY):
        self.every = secret_every
        from scan_cases import Gen
        self.gen = Gen(seed)
        self.r = random.Random(seed)
        self.n = 0
        letters = string.ascii_lowercase
        vocab = ["".join(self.r.choice(letters) for _ in range(self.r.randint(2, 10))) for _ in range(3000)]
        self.pool = []
        for _ in range(3000):
            if self.r.random() < .3:      # code
                lines = [f"{' ' * 4 * self.r.randint(0, 3)}{self.r.choice(vocab)} = {self.r.choice(vocab)}"
                         f"({self.r.choice(vocab)}, {self.r.randint(0, 999)})" for _ in range(self.r.randint(2, 12))]
                self.pool.append("\n".join(lines))
            else:                         # prose
                self.pool.append(" ".join(self.r.choice(vocab) for _ in range(self.r.randint(20, 120))) + ".")

    def fork(self, seed: str) -> "Text":
        """The same paragraphs, its own random choices and secrets: a conversation's text does
        not depend on when the others ask for theirs (the engines finish turns in different
        orders, and both must scan the same bodies)."""
        from scan_cases import Gen
        t = object.__new__(Text)
        t.every, t.pool, t.n = self.every, self.pool, 0
        t.gen, t.r = Gen(seed), random.Random(seed)
        return t

    def snippet(self) -> str:
        while True:
            s = self.gen.snippet().replace("\ue000", "")
            if "REDACTED" not in s:       # no marker-like text: its outcome depends on the labels seen
                return s

    def message(self, size: int, tag: str) -> str:
        parts, n, next_secret = [f"[{tag}:{self.n}]"], 0, self.r.randint(0, self.every)
        self.n += 1
        while n < size:
            p = self.r.choice(self.pool)
            if n >= next_secret:
                p += "\n" + self.snippet()
                next_secret += self.r.randint(self.every // 2, self.every * 3 // 2)
            parts.append(p)
            n += len(p) + 2
        return "\n\n".join(parts)

    def known(self, n: int) -> list[str]:
        return self.r.sample(self.gen.vals, min(n, len(self.gen.vals)))


def _json(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8", "surrogatepass")


class Conversation:
    """A chat an agent resends whole each turn. Messages are kept as encoded JSON."""

    def __init__(self, text: Text, ident: str, prefix: bytes, start: int, limit: int):
        self.text, self.ident, self.prefix, self.limit = text.fork(ident), ident, prefix, limit
        self.msgs: list[bytes] = []
        self.size = len(prefix)
        while self.size < start:
            self._add(self.text.r.choice((4_000, 20_000, 60_000)))

    def _add(self, size: int) -> None:
        role = "user" if len(self.msgs) % 2 == 0 else "assistant"
        body = self.text.message(size, self.ident)
        content = body if self.text.r.random() < .5 else [{"type": "text", "text": body}]
        m = _json({"role": role, "content": content})
        self.msgs.append(m)
        self.size += len(m) + 1
        while self.size > self.limit and len(self.msgs) > 2:
            self.size -= len(self.msgs.pop(0)) + 1

    def turn(self) -> bytes:
        """The next request: about TURN_NEW bytes of new text added."""
        self._add(TURN_NEW // 2)
        self._add(TURN_NEW // 2)
        return self.prefix + b",".join(self.msgs) + b"]}"

    def first(self) -> None:
        """Makes the first request now: a client holds its request before the proxy scans
        it, so the RSS at start has one request per conversation in hand, as it has all
        along (each turn's body replaces the last one's)."""
        self.ready = self.turn()

    def take(self) -> bytes:
        body = getattr(self, "ready", None)
        self.ready = None
        return body if body is not None else self.turn()


def shared_prefix(text: Text) -> bytes:
    system = text.message(SHARED_PREFIX // 2, "system")
    tools = [{"name": f"tool_{i}", "description": text.message(1_500, "tool"),
              "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "maximum": 1000}}}}
             for i in range(SHARED_PREFIX // 2 // 1_600)]
    head = _json({"model": "claude-x", "max_tokens": 32000, "system": system, "tools": tools})
    return head[:-1] + b', "messages": ['


def huge_body(text: Text) -> bytes:
    per = HUGE_SIZE // HUGE_STRINGS
    msgs = [{"role": "user" if i % 2 == 0 else "assistant", "content": text.message(per - 60, "huge")}
            for i in range(HUGE_STRINGS)]
    return _json({"model": "claude-x", "messages": msgs})


# --- engines (in the scenario's process) --------------------------------------------------

class Request:
    """What the proxy passes along with a body."""

    def __init__(self, body: bytes, ctype="application/json", known=(), learned=(), allow=frozenset(), pii=None):
        self.body, self.ctype = body, ctype
        self.known, self.learned, self.allow = list(known), list(learned), set(allow)
        self.pii = pii


class PythonEngine:
    def __init__(self, dlp):
        self.dlp = dlp
        dlp.WORKER_TIMEOUT = 3600          # a 50 MB body takes long: never a "hung" worker here
        self.pool = dlp.WorkerPool()
        self.pool.resize(PY_WORKERS)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not all(
                w.proc is not None and w.proc.poll() is None for w in self.pool.workers):
            time.sleep(0.05)
        time.sleep(1.0)                    # their import done

    async def scan(self, host: str, req: Request) -> bytes:
        dlp = self.dlp
        pii = req.pii if req.pii is not None else (dlp.PII_DEFAULT, ())
        job = {"body": req.body, "known": req.known, "content_type": req.ctype, "learned": req.learned,
               "allow": req.allow, "pii": pii, "labels": sorted(dlp.MARKER_LABELS)}
        reply = await self.pool.scan(dlp.affinity(host, req.body), job)
        dlp.MARKER_LABELS.update(reply["labels"])
        return reply["cleaned"]

    def stats(self):
        return None

    def stop(self):
        workers = list(self.pool.workers)
        self.pool.stop()
        for w in workers:
            if w.proc is not None:
                try:
                    w.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    w.proc.kill()


class RustBench:
    def __init__(self, dlp, budget: str):
        self.dlp = dlp
        module = dlp.scan_module()
        if module is None:
            raise SystemExit("aidlp_scan is not available (set AI_DLP_LIB_DIR)")
        self.limits = dlp.rust_scan_limits({"scan-workers": "auto", "scan-memory": budget},
                                           os.cpu_count() or 2, dlp.total_ram())
        self.engine = dlp.RustEngine(module, *self.limits)
        self.scanner = dlp.Scanner()
        self.gitleaks = dlp.Gitleaks()
        self.fallbacks: list[str] = []

    async def scan(self, host: str, req: Request) -> bytes:
        dlp = self.dlp
        pii = req.pii if req.pii is not None else (dlp.PII_DEFAULT, ())
        notes, found, loose = [], [], []
        try:
            cleaned, _counts = await self.engine.redact(req.body, req.ctype, req.known, req.learned, req.allow, pii,
                                                        None, self.scanner, self.gitleaks, notes, found, loose)
        except Exception as e:     # as the proxy does: the Python engine scans instead
            self.fallbacks.append(f"{type(e).__name__}: {str(e)[:200]}")
            notes = []
            cleaned, _counts = await self.scanner.run(dlp.redact(
                req.body, req.known, self.gitleaks, req.ctype, None, notes, learned=req.learned, allow=req.allow,
                found=[], loose=[], pii=pii))
        return cleaned

    def stats(self):
        return self.engine.engine.stats()

    def stop(self):
        self.engine.stop()


# --- scenarios ----------------------------------------------------------------------------

def _known_learned(text: Text):
    known = text.known(200)
    rules = ("password-like", "generic-api-key", "token-like")
    learned = [(text.r.choice(rules), v) for v in text.known(50)]
    return known, learned


async def run_conversations(eng, convs, known, learned, small_cases=None, small_stop=None):
    """Every conversation's turns, the conversations in parallel. Returns (latencies,
    digests, small-request latencies)."""
    lat: list[float] = []
    small_lat: list[float] = []
    small_log: list[tuple] = []
    t_start = time.perf_counter()
    digests: dict[str, str] = {}

    async def one(i, conv, turns):
        for t in range(turns):
            body = conv.take()
            t0 = time.perf_counter()
            cleaned = await eng.scan(f"host{i}.example", Request(body, known=known, learned=learned))
            lat.append(time.perf_counter() - t0)
            digests[f"{i}:{t}"] = hashlib.sha256(cleaned).hexdigest()
            del body, cleaned

    async def small_one(case):
        t0 = time.perf_counter()
        await eng.scan("small.example", Request(case.body, case.content_type, case.known, case.learned, case.allow,
                                                case.pii))
        small_lat.append(time.perf_counter() - t0)
        small_log.append((round(t0 - t_start, 2), round(small_lat[-1], 3)))

    async def smalls():
        tasks, k = [], 0
        while not small_stop.is_set():
            tasks.append(asyncio.ensure_future(small_one(small_cases[k % len(small_cases)])))
            k += 1
            try:
                await asyncio.wait_for(small_stop.wait(), SMALL_EVERY)
            except asyncio.TimeoutError:
                pass
        await asyncio.gather(*tasks)

    side = asyncio.ensure_future(smalls()) if small_cases else None
    await asyncio.gather(*(one(i, c, n) for i, (c, n) in enumerate(convs)))
    if side is not None:
        small_stop.set()
        await side
    run_conversations.small_log = small_log
    return lat, digests, small_lat


def child(args) -> dict:
    """One scenario with one engine, in this process."""
    import scan_cases                       # the hermetic environment of the test suite, and ai_dlp
    dlp = scan_cases.dlp
    dlp.GITLEAKS_CMD = [args.gitleaks]
    dlp.MARKER_IDS = True                   # as the proxy runs by default
    (dlp.STATE_DIR / "marker.key").write_bytes(scan_cases.PARITY_KEY)   # the same key in both engines
    dlp._marker_key = None
    text = Text(f"bench:{args.scenario}", HUGE_SECRET_EVERY if args.scenario == "huge-body" else SECRET_EVERY)
    known, learned = _known_learned(text)
    out: dict = {"scenario": args.scenario, "engine": args.engine}

    if args.scenario == "sessions":
        prefix = shared_prefix(text)
        convs = [(Conversation(text, f"s{i}", prefix, SESSION_MAX - args.turns * TURN_NEW, SESSION_MAX), args.turns)
                 for i in range(args.sessions)]
    elif args.scenario == "crowd":
        prefix = shared_prefix(text)
        convs = [(Conversation(text, f"c{i}", prefix, CROWD_MAX - args.turns * TURN_NEW, CROWD_MAX), args.turns)
                 for i in range(args.crowd)]
        small = [c for c in scan_cases.fuzz_cases(14, 400) if len(c.body) < dlp.SMALL_BODY]
    else:
        body = huge_body(text)
        out["body_bytes"] = len(body)

    eng = PythonEngine(dlp) if args.engine == "python" else RustBench(dlp, args.budget)
    if args.scenario in ("sessions", "crowd"):      # (in memory as the engine will have it)
        # Also recorded: the RSS before the first requests are built (not what --check uses).
        before = Sampler().sample()
        out["start_rss_before_bodies"], out["start_self_rss_before_bodies"] = before["sum"], before["self"]
        for conv, _turns in convs:
            conv.first()
    if args.engine == "rust":
        out["max_threads"], out["budget"] = eng.limits
    sampler = Sampler(eng.stats if args.engine == "rust" else None)
    start = sampler.sample()
    out["start_rss"], out["start_self_rss"], out["start_pss"] = start["sum"], start["self"], start["pss"]
    out["start_rss_by_kind"] = rss_by_kind()
    sampler.start()
    t_all = time.perf_counter()
    loop = asyncio.new_event_loop()
    try:
        if args.scenario in ("sessions", "crowd"):
            stop = asyncio.Event() if args.scenario == "crowd" else None
            lat, digests, small_lat = loop.run_until_complete(
                run_conversations(eng, convs, known, learned, small if args.scenario == "crowd" else None, stop))
        else:
            async def huge():
                t0 = time.perf_counter()
                cleaned = await eng.scan("huge.example", Request(body, known=known, learned=learned))
                return [time.perf_counter() - t0], {"0:0": hashlib.sha256(cleaned).hexdigest()}, []
            lat, digests, small_lat = loop.run_until_complete(huge())
        out["wall"] = time.perf_counter() - t_all
        time.sleep(SETTLE)
        end = sampler.sample()
        out["end_rss"], out["end_self_rss"], out["end_pss"] = end["sum"], end["self"], end["pss"]
        out["end_rss_by_kind"] = rss_by_kind()
        if args.scenario == "crowd":
            out["stats_after_load"] = end.get("stats")
            time.sleep(args.idle)
            out["idle_stats"] = sampler.sample().get("stats")
            out["idle_threads"] = out["idle_stats"]["threads"]
    finally:
        sampler.stop()
        eng.stop()
        loop.close()
    out.update({
        "requests": len(lat), "p50": pct(lat, 50), "p95": pct(lat, 95), "max": max(lat, default=0),
        "latencies": [round(x, 3) for x in lat],
        "peak_rss": sampler.peak_sum, "peak_self_rss": sampler.peak_self, "gitleaks_max": sampler.gitleaks_max,
        "peak_pss": sampler.peak_pss, "peak_mimalloc_rss": sampler.peak_mimalloc,
        "samples": sampler.samples, "digests": digests, "timeline": sampler.timeline,
    })
    if args.engine == "rust":
        st = sampler.last.get("stats") or eng.stats()
        out["stats_end"] = dict(st)
        out["stats_max"] = sampler.stats_max
        out["cache_bytes_end"] = cache_bytes(st)
        out["cache_bytes_max"] = sampler.cache_sum_max
        out["threads_peak"] = sampler.stats_max.get("threads_peak", 0)
        out["in_flight_max"] = sampler.stats_max.get("in_flight_bytes", 0)
        out["fallbacks"] = eng.fallbacks
    if small_lat:
        out["small_log"] = run_conversations.small_log
        out.update({"small_requests": len(small_lat), "small_p50": pct(small_lat, 50),
                    "small_p95": pct(small_lat, 95), "small_max": max(small_lat)})
    return out


# --- parent -------------------------------------------------------------------------------

def run_child(args, scenario: str, engine: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="ai-dlp-bench-") as tmp:
        res = Path(tmp) / "result.json"
        cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "--child", scenario, engine,
               "--result", str(res), "--sessions", str(args.sessions), "--crowd", str(args.crowd),
               "--turns", str(args.turns), "--budget", args.budget, "--gitleaks", args.gitleaks,
               "--idle", str(args.idle)]
        t = time.perf_counter()
        print(f"== {scenario} / {engine} ...", file=sys.stderr, flush=True)
        # Its own session: whatever it leaves behind is killed with the group.
        p = subprocess.Popen(cmd, env=os.environ.copy(), start_new_session=True)
        try:
            code = p.wait()
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)   # anything left in its group (normally nothing)
            except ProcessLookupError:
                pass
        if code != 0 or not res.exists():
            raise SystemExit(f"{scenario}/{engine} failed (exit {code})")
        out = json.loads(res.read_text())
        print(f"   done in {time.perf_counter() - t:.0f} s", file=sys.stderr, flush=True)
        return out


def check(results: dict) -> list[str]:
    """The failed thresholds (empty: all hold). Besides the plan's thresholds, both engines
    must send the same cleaned bodies."""
    fails = []
    py, rs = results.get("sessions/python"), results.get("sessions/rust")
    if py and rs:
        if rs["end_rss"] > 0.5 * py["end_rss"]:
            fails.append(f"sessions: rust end RSS {rs['end_rss'] / MB:.0f} MB > 0.5 x python {py['end_rss'] / MB:.0f} MB")
        if rs["p95"] > py["p95"]:
            fails.append(f"sessions: rust p95 {rs['p95']:.2f} s > python p95 {py['p95']:.2f} s")
    for scen in ("sessions", "huge-body"):
        py, rs = results.get(f"{scen}/python"), results.get(f"{scen}/rust")
        if py and rs and py["digests"] != rs["digests"]:
            fails.append(f"{scen}: the engines' cleaned bodies differ")
    py, rs = results.get("huge-body/python"), results.get("huge-body/rust")
    if py and rs and rs["peak_rss"] > py["peak_rss"]:
        fails.append(f"huge-body: rust peak {rs['peak_rss'] / MB:.0f} MB > python peak {py['peak_rss'] / MB:.0f} MB")
    for name, r in results.items():
        if r["engine"] == "rust" and r["cache_bytes_max"] >= CACHE_CAP_TOTAL:
            fails.append(f"{name}: cache bytes reached {r['cache_bytes_max'] / MB:.0f} MB (limit 160 MB)")
    c = results.get("crowd/rust")
    if c:
        budget = c["budget"]
        if c["in_flight_max"] > budget:
            fails.append(f"crowd: in_flight_bytes {c['in_flight_max'] / MB:.0f} MB > budget {budget / MB:.0f} MB")
        grow = c["peak_self_rss"] - c["start_self_rss"]
        if grow > budget + CACHE_CAP_TOTAL:
            fails.append(f"crowd: peak RSS - start {grow / MB:.0f} MB > budget + 160 MB ({(budget + CACHE_CAP_TOTAL) / MB:.0f} MB)")
        if c["gitleaks_max"] > GITLEAKS_PARALLEL:
            fails.append(f"crowd: {c['gitleaks_max']} gitleaks at once > {GITLEAKS_PARALLEL}")
        if c["threads_peak"] > (os.cpu_count() or 1):
            fails.append(f"crowd: threads_peak {c['threads_peak']} > {os.cpu_count()} cores")
        if c.get("small_p95", 0) >= 1.0:
            fails.append(f"crowd: small requests p95 {c['small_p95']:.2f} s >= 1 s")
        if c["idle_threads"] != MIN_THREADS:
            fails.append(f"crowd: {c['idle_threads']} threads after the idle period, not {MIN_THREADS}")
    return fails


GITLEAKS_PARALLEL = 4
MIN_THREADS = 1


def summary(results: dict) -> str:
    lines = []
    for name, r in results.items():
        line = (f"{name:18} end {r['end_rss'] / MB:6.0f} MB  peak {r['peak_rss'] / MB:6.0f} MB  "
                f"(PSS end {r['end_pss'] / MB:.0f} peak {r['peak_pss'] / MB:.0f})  "
                f"p50 {r['p50']:6.2f} s  p95 {r['p95']:6.2f} s  gitleaks max {r['gitleaks_max']}")
        if r["engine"] == "rust":
            line += (f"  cache {r['cache_bytes_end'] / MB:.0f} MB (max {r['cache_bytes_max'] / MB:.0f})"
                     f"  threads_peak {r['threads_peak']}  in_flight max {r['in_flight_max'] / MB:.0f} MB"
                     f"  fallbacks {len(r['fallbacks'])}  mimalloc peak {r['peak_mimalloc_rss'] / MB:.0f} MB")
        if "small_p95" in r:
            line += (f"  small p50 {r['small_p50']:.3f} s p95 {r['small_p95']:.3f} s"
                     f"  start {r['start_self_rss'] / MB:.0f} MB  peak self {r['peak_self_rss'] / MB:.0f} MB"
                     f"  idle threads {r['idle_threads']}"
                     f"  (start before the first requests {r['start_self_rss_before_bodies'] / MB:.0f} MB:"
                     f" peak - that {(r['peak_self_rss'] - r['start_self_rss_before_bodies']) / MB:.0f} MB)")
        lines.append(line)
    for scen in ("sessions", "huge-body"):
        a, b = results.get(f"{scen}/python"), results.get(f"{scen}/rust")
        if a and b:
            diff = sorted(k for k in a["digests"] if a["digests"][k] != b["digests"].get(k))
            lines.append(f"{scen}: cleaned bodies differ between the engines in {len(diff)} of {len(a['digests'])}"
                         + (f" ({', '.join(diff[:5])})" if diff else ""))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sessions", type=int, default=6)
    ap.add_argument("--crowd", type=int, default=20)
    ap.add_argument("--turns", type=int, default=30)
    ap.add_argument("--budget", default="256M")
    ap.add_argument("--gitleaks", default="gitleaks")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", nargs="*", help="scenario/engine pairs to run (default: all)")
    ap.add_argument("--idle", type=float, default=IDLE_SECS, help=argparse.SUPPRESS)
    ap.add_argument("--child", nargs=2, metavar=("SCENARIO", "ENGINE"), help=argparse.SUPPRESS)
    ap.add_argument("--result", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if not sys.platform.startswith("linux"):
        print("bench_engines.py reads /proc: Linux only", file=sys.stderr)
        return 2

    if args.child:
        sys.path.insert(0, str(HERE))
        args.scenario, args.engine = args.child
        out = child(args)
        Path(args.result).write_text(json.dumps(out))
        return 0

    plan = ["sessions/python", "sessions/rust", "huge-body/python", "huge-body/rust", "crowd/rust"]
    if args.only:
        plan = [p for p in plan if p in args.only]
    # SIGTERM (timeout) unwinds, so the running scenario's process group is killed too.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    results = {}
    for name in plan:
        scenario, engine = name.split("/")
        results[name] = run_child(args, scenario, engine)
        if args.json_out:                 # what is done so far, in case a later one fails
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps({"results": results, "partial": True}, indent=1))
    report = summary(results)
    print(report)
    fails = check(results) if args.check else []
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps({"results": results, "failed": fails}, indent=1))
    for f in fails:
        print("FAIL:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
