#!/usr/bin/env python3
"""Write the Rust file of ai-dlp's regex patterns and constants: python3 gen_patterns.py OUT_PATH.

Patterns and word lists are never copied into Rust by hand: they are read from
core/ai_dlp.py itself, as the Python that builds the module imports it. (On a machine that
runs ai-dlp, text shown by tools can be redacted, so a hand copy can be silently altered.)
Importing ai_dlp touches nothing real: every AI_DLP_* path points into a temporary folder.

The Rust file holds (no build uses it any more: scan/build.rs writes the same items from
core/rules, and tests/rules_codegen.rs compares the two; scan/tests/make_reference.sh runs this):

- every module-level compiled pattern as a `Pat` (pattern text, flags, and whether it is a
  bytes pattern; a bytes pattern's text is its latin-1 decoding);
- every module-level constant whose name is ALL_CAPS or _ALL_CAPS and whose value is a str,
  bytes, int, float, bool or compiled pattern, or a tuple, list, set, frozenset or dict of
  those (nested); sets are sorted, dicts become slices of (key, value) pairs in their order,
  a tuple or list whose items share a type becomes a slice, other tuples a Rust tuple, and
  None next to values of a type T makes them Option<T>;
- ALL_PATTERNS: every pattern above, also those inside containers, under its Python
  expression (`_DOMAIN_RX`, `_FALLBACK_RULES[3]`, `_PII_RX['iban']`); iter_patterns() below
  gives the same list to the parity tests.

Naming rule: a Rust item has its Python name unchanged. ai_dlp's constant names are already
upper case, and Rust accepts a leading underscore. Types: int -> i64, float -> f64,
bool -> bool, str -> &str, bytes -> &[u8], pattern -> Pat.

Skipped (listed as comments in the file): values of another type (paths, caches, context
variables), empty containers (no element type), str values holding surrogates, and the
settings in RUNTIME, which come from the environment rather than from the source."""
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "core"

# Module-level ALL_CAPS names that are settings read from the environment or the machine at
# import time, not constants of the source. _PY_VERSION is the running Python's major.minor.
RUNTIME = frozenset({"GITLEAKS_CMD", "MARKER_IDS", "SCAN_WORKERS", "KEEP_REQUESTS", "REQUESTS_UID", "_IS_WORKER",
                     "_PY_VERSION"})

NAME = re.compile(r"_?[A-Z][A-Z0-9_]*")


def load_ai_dlp():
    """core/ai_dlp.py, imported with every state, config and log path in a temporary folder."""
    if "ai_dlp" in sys.modules:
        return sys.modules["ai_dlp"]
    tmp = Path(tempfile.mkdtemp(prefix="ai-dlp-gen-"))
    for name in ("STATE_DIR", "CONFIG_DIR", "LOG_DIR", "POLICY_DIR", "REQUESTS_DIR"):
        os.environ["AI_DLP_" + name] = str(tmp / name.lower())
    for name, file in (("SECRETS", "secrets.txt"), ("HARVESTED", "harvested.txt"), ("ALLOW", "allow.txt"),
                       ("OPTIONS", "options.conf"), ("EVENTS", "events.jsonl"), ("DOMAINS", "domains.txt"),
                       ("CA", "no-ca.pem")):
        os.environ["AI_DLP_" + name] = str(tmp / file)
    os.environ["AI_DLP_GITLEAKS_CONFIG"] = str(CORE / "gitleaks.toml")
    os.environ["AI_DLP_MARKER_IDS"] = "0"
    sys.path.insert(0, str(CORE))
    import ai_dlp
    return ai_dlp


def iter_patterns(module):
    """(name, compiled pattern) for every pattern gen_patterns.py writes into ALL_PATTERNS,
    in the same order: module-level patterns and those inside module-level constants."""
    out = []

    def walk(expr, v, depth):
        if isinstance(v, re.Pattern):
            out.append((expr, v))
        elif depth > 3:
            return
        elif type(v) is dict:
            for k, x in v.items():
                walk(f"{expr}[{k!r}]", x, depth + 1)
        elif isinstance(v, (tuple, list)):
            for i, x in enumerate(v):
                walk(f"{expr}[{i}]", x, depth + 1)

    for name, v in vars(module).items():
        if NAME.fullmatch(name) and name not in RUNTIME:
            walk(name, v, 0)
    return out


class Skip(Exception):
    pass


def str_lit(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise Skip("holds a surrogate")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= cp < 0x7F:
            out.append(ch)
        else:
            out.append(f"\\u{{{cp:x}}}")
    out.append('"')
    return "".join(out)


def bytes_lit(b: bytes) -> str:
    out = ['b"']
    for c in b:
        if c == 0x22:
            out.append('\\"')
        elif c == 0x5C:
            out.append("\\\\")
        elif 0x20 <= c < 0x7F:
            out.append(chr(c))
        else:
            out.append(f"\\x{c:02x}")
    out.append('"')
    return "".join(out)


def pat_lit(p: re.Pattern) -> str:
    if isinstance(p.pattern, bytes):
        text, is_bytes = p.pattern.decode("latin-1"), "true"
    else:
        text, is_bytes = p.pattern, "false"
    return f"Pat {{ pattern: {str_lit(text)}, flags: {p.flags}, bytes: {is_bytes} }}"


# A value is first turned into a node: ("v", type, expr) for a scalar, ("none",) for None,
# ("seq", [nodes], is_tuple) for a tuple, list or set (sets sorted), and ("dict", [(k, v)]).
# Types are "i64", "&str", ... for scalars, ("opt", t), ("slice", t) and ("tuple", [t, ...]).
NONE = ("none",)


def node(v):
    if v is None:
        return NONE
    if isinstance(v, bool):
        return ("v", "bool", "true" if v else "false")
    if isinstance(v, int):
        if not -(1 << 63) <= v < (1 << 63):
            raise Skip("int out of i64 range")
        return ("v", "i64", str(v))
    if isinstance(v, float):
        r = repr(v)
        if r in ("inf", "-inf", "nan"):
            raise Skip("not a finite float")
        return ("v", "f64", r if ("." in r or "e" in r) else r + ".0")
    if isinstance(v, str):
        return ("v", "&str", str_lit(v))
    if isinstance(v, bytes):
        return ("v", "&[u8]", bytes_lit(v))
    if isinstance(v, re.Pattern):
        return ("v", "Pat", pat_lit(v))
    if type(v) is dict:
        return ("dict", [(node(k), node(x)) for k, x in v.items()])
    if type(v) in (set, frozenset):
        return ("seq", [node(x) for x in sorted(v)], False)
    if type(v) in (tuple, list):
        return ("seq", [node(x) for x in v], type(v) is tuple)
    raise Skip(f"a {type(v).__name__}")


def unify(a, b):
    if a == b:
        return a
    if a == NONE:
        return b if isinstance(b, tuple) and b[0] == "opt" else ("opt", b)
    if b == NONE:
        return unify(b, a)
    if isinstance(a, tuple) and a[0] == "opt":
        return ("opt", unify(a[1], b[1] if isinstance(b, tuple) and b[0] == "opt" else b))
    if isinstance(b, tuple) and b[0] == "opt":
        return unify(b, a)
    if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0] == "slice":
        return ("slice", unify(a[1], b[1]))
    if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0] == "tuple" and len(a[1]) == len(b[1]):
        return ("tuple", [unify(x, y) for x, y in zip(a[1], b[1])])
    raise Skip("items of mixed types")


def unify_all(types):
    if not types:
        raise Skip("empty container")
    t = types[0]
    for u in types[1:]:
        t = unify(t, u)
    return t


def type_of(n):
    if n == NONE:
        return NONE
    if n[0] == "v":
        return n[1]
    if n[0] == "dict":
        return ("slice", unify_all([("tuple", [type_of(k), type_of(v)]) for k, v in n[1]]))
    items = [type_of(x) for x in n[1]]
    try:
        return ("slice", unify_all(items))
    except Skip:
        if n[2] and items:            # a tuple of mixed items: a Rust tuple
            return ("tuple", items)
        raise


def type_str(t) -> str:
    if t == NONE:
        raise Skip("only None")
    if isinstance(t, str):
        return t
    if t[0] == "opt":
        return f"Option<{type_str(t[1])}>"
    if t[0] == "slice":
        return f"&[{type_str(t[1])}]"
    return "(" + ", ".join(type_str(x) for x in t[1]) + ")"


def render(n, t) -> str:
    if isinstance(t, tuple) and t[0] == "opt":
        return "None" if n == NONE else f"Some({render(n, t[1])})"
    if n[0] == "v":
        return n[2]
    if n[0] == "dict":
        return "&[" + ", ".join(f"({render(k, t[1][1][0])}, {render(v, t[1][1][1])})" for k, v in n[1]) + "]"
    if t[0] == "slice":
        return "&[" + ", ".join(render(x, t[1]) for x in n[1]) + "]"
    return "(" + ", ".join(render(x, u) for x, u in zip(n[1], t[1])) + ")"


def rust(v) -> tuple[str, str]:
    """(Rust type, Rust expression) for a value, or Skip."""
    n = node(v)
    t = type_of(n)
    return type_str(t), render(n, t)


def selection(module) -> list[tuple[str, object, str | None]]:
    """(name, value, why) for every module-level ALL_CAPS or _ALL_CAPS name, in the module's
    order: why is None for a name written to the Rust file, else the reason it is skipped.
    scan/tools/export_rules.py exports the same names."""
    out = []
    for name, v in vars(module).items():
        if not NAME.fullmatch(name):
            continue
        if name in RUNTIME:
            out.append((name, v, "a setting read at run time"))
            continue
        try:
            rust(v)
        except Skip as why:
            out.append((name, v, str(why)))
            continue
        out.append((name, v, None))
    return out


def generate(module) -> str:
    lines = ["// Generated by scan/gen_patterns.py from core/ai_dlp.py. Do not edit.",
             "// Each item has its Python name; see gen_patterns.py for the types and what is skipped.",
             "#![allow(dead_code)]",
             "#![allow(clippy::all)]",
             "use crate::pyre::Pat;",
             ""]
    for name, v, why in selection(module):
        if why is not None:
            lines.append(f"// skipped {name}: {why}")
            continue
        t, e = rust(v)
        lines.append(f"pub const {name}: {t} = {e};")
    lines.append("")
    lines.append("/// sha256 (hex) of the bytes of the core/ai_dlp.py these were read from; the module exports it")
    lines.append("/// and the proxy refuses a module whose digest differs from its own ai_dlp.py's.")
    digest = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
    lines.append(f'pub const SOURCE_DIGEST: &str = "{digest}";')
    lines.append("")
    lines.append("/// Every pattern, under its Python expression (see iter_patterns in gen_patterns.py).")
    lines.append("pub const ALL_PATTERNS: &[(&str, Pat)] = &[")
    for expr, p in iter_patterns(module):
        lines.append(f"    ({str_lit(expr)}, {pat_lit(p)}),")
    lines.append("];")
    return "\n".join(lines) + "\n"


def write_if_changed(path: str, text: str) -> None:
    try:
        with open(path, encoding="utf-8", newline="") as f:
            if f.read() == text:
                return
    except OSError:
        pass
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gen_patterns.py OUT_PATH", file=sys.stderr)
        return 2
    write_if_changed(argv[1], generate(load_ai_dlp()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
