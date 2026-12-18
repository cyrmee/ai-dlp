#!/usr/bin/env python3
"""Write core/rules/*.json from core/ai_dlp.py: /usr/bin/python3 -I scan/tools/export_rules.py OUTDIR

One-time exporter (deleted once the rules live only in core/rules/). It imports core/ai_dlp.py
the way scan/gen_patterns.py does (every AI_DLP_* path in a temporary folder) and writes the
names gen_patterns.py writes into the Rust file (its selection(): module-level ALL_CAPS
constants of a supported type, without the settings in RUNTIME, and without KEPT_IN_SOURCE),
in the same order, to:

- OUTDIR/patterns.json: every name whose value is a compiled pattern or a container holding one;
- OUTDIR/constants.json: the rest.

Each file is {"format": 1, "items": [{"name": NAME, "value": TYPED}, ...]}, where TYPED is one of
{"str": s}, {"bytes": base64}, {"int": n}, {"float": repr(f)}, {"bool": b}, {"none": null},
{"pattern": {"text": TYPED str or bytes, "flags": re.Pattern.flags}}, {"tuple"|"list"|"set"|
"frozenset": [TYPED, ...]} (set items sorted as gen_patterns.py sorts them) and
{"dict": [[TYPED key, TYPED value], ...]} (in insertion order). ai_dlp.load_rules reads them.
Written with ensure_ascii=True: every non-ASCII character, lone surrogates included, is a \\uXXXX
escape, so no value is ever written as raw text (on a machine running ai-dlp, text shown by
tools can be redacted or filled in; these files are written by code only)."""
import base64
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Names gen_patterns.py writes that stay literal lines of ai_dlp.py, not rules: VERSION is
# the product version, which scripts read from the file's text (sed '^VERSION = "..."$').
KEPT_IN_SOURCE = frozenset({"VERSION"})
sys.path.insert(0, str(HERE.parent))
import gen_patterns  # noqa: E402


def typed(v):
    """The TYPED JSON form of a value (exact types only; anything else is an error)."""
    t = type(v)
    if v is None:
        return {"none": None}
    if t is bool:
        return {"bool": v}
    if t is int:
        return {"int": v}
    if t is float:
        return {"float": repr(v)}
    if t is str:
        return {"str": v}
    if t is bytes:
        return {"bytes": base64.b64encode(v).decode("ascii")}
    if t is re.Pattern:
        return {"pattern": {"text": typed(v.pattern), "flags": v.flags}}
    if t in (tuple, list):
        return {t.__name__: [typed(x) for x in v]}
    if t in (set, frozenset):
        return {t.__name__: [typed(x) for x in sorted(v)]}
    if t is dict:
        return {"dict": [[typed(k), typed(x)] for k, x in v.items()]}
    raise TypeError(f"cannot export a {t.__name__}")


def holds_pattern(v) -> bool:
    if isinstance(v, re.Pattern):
        return True
    if type(v) is dict:
        return any(holds_pattern(k) or holds_pattern(x) for k, x in v.items())
    if type(v) in (tuple, list, set, frozenset):
        return any(holds_pattern(x) for x in v)
    return False


def export(module, outdir: Path) -> tuple[int, int]:
    patterns, constants = [], []
    for name, v, why in gen_patterns.selection(module):
        if why is None and name not in KEPT_IN_SOURCE:
            (patterns if holds_pattern(v) else constants).append({"name": name, "value": typed(v)})
    outdir.mkdir(parents=True, exist_ok=True)
    for file, items in (("patterns.json", patterns), ("constants.json", constants)):
        with open(outdir / file, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"format": 1, "items": items}, f, ensure_ascii=True, indent=1)
            f.write("\n")
    return len(patterns), len(constants)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: export_rules.py OUTDIR", file=sys.stderr)
        return 2
    n_pat, n_const = export(gen_patterns.load_ai_dlp(), Path(argv[1]))
    print(f"{n_pat} patterns, {n_const} constants")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
