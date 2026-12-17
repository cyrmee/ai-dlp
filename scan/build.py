#!/usr/bin/env python3
"""Build the aidlp_scan extension module.

    python3 scan/build.py [--out DIR] [--features parity] [--python PATH]

Runs `cargo build --release --locked` and copies the library to DIR/aidlp_scan.abi3.so (Linux, macOS)
or DIR\\aidlp_scan.pyd (Windows). The default DIR is scan/dist. --python is the interpreter
the module is for (default: the one running this script): the tables the scanner needs from
Python (scan/gen_tables.py) and the patterns and constants of core/ai_dlp.py
(scan/gen_patterns.py) are taken from it. Exit code 0 means the file exists."""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(HERE / "dist"))
    ap.add_argument("--features", default="")
    ap.add_argument("--python", default=sys.executable)
    args = ap.parse_args(argv)

    for gen, out in (("gen_tables.py", "pytables.rs"), ("gen_patterns.py", "pypatterns.rs")):
        subprocess.run([args.python, str(HERE / gen), str(HERE / "src" / out)], check=True)

    # --locked: the crate versions in Cargo.lock, never newer ones resolved at build time.
    cmd = ["cargo", "build", "--release", "--locked"]
    if args.features:
        cmd += ["--features", args.features]
    # An extension module must not link libpython (manylinux, and the Python it is loaded into).
    env = dict(os.environ, PYO3_BUILD_EXTENSION_MODULE="1", PYO3_PYTHON=args.python)
    # From scan/, so that rustup picks up scan/rust-toolchain.toml (it looks at the current
    # directory, not at --manifest-path).
    subprocess.run(cmd, check=True, env=env, cwd=HERE)

    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "target")) / "release"
    if os.name == "nt":
        built, name = target / "aidlp_scan.dll", "aidlp_scan.pyd"
    elif sys.platform == "darwin":
        built, name = target / "libaidlp_scan.dylib", "aidlp_scan.abi3.so"
    else:
        built, name = target / "libaidlp_scan.so", "aidlp_scan.abi3.so"
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    dest = out / name
    shutil.copyfile(built, dest)
    print(dest)
    return 0 if dest.is_file() else 1


if __name__ == "__main__":
    sys.exit(main())
