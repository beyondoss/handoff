#!/usr/bin/env python3
"""Mutant sweep for the protocol model (tests/protocol_model.rs).

Each mutant is a one-place edit of a decision kernel (`src/kernel/*.rs`) that
must turn its property red. The sweep runs the model's `probe_configs` (every
configuration, no assertions) on the pristine tree to learn which properties
are red anyway, then applies each mutant, probes again, and requires the
mutant's property to be among the newly red ones. The mutated file is restored
from memory, never from git, so uncommitted edits to the kernels survive.

    python3 crates/handoff/tests/mutants/run.py            # all mutants
    python3 crates/handoff/tests/mutants/run.py M7 M13     # some

`CARGO` overrides the cargo command (e.g. a resource-capped wrapper). The probe
is a release build: it includes the deep configurations (millions of states).
Exit status is non-zero if a pattern no longer matches or a mutant stays green.
"""
import ast
import os
import re
import shlex
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
KERNEL = os.path.join(ROOT, "crates", "handoff", "src", "kernel")
CARGO = shlex.split(os.environ.get("CARGO", "cargo"))

# (id, properties it must turn red (any one config), file, old, new)
MUTANTS = []


def mutant(mid, props, file, old, new):
    MUTANTS.append((mid, props, file, old, new))


exec(open(os.path.join(os.path.dirname(__file__), "mutants.py")).read())


def probe():
    r = subprocess.run(
        CARGO + ["test", "--release", "-p", "beyond-handoff", "--test", "protocol_model",
                 "--", "--ignored", "--nocapture", "probe_configs"],
        cwd=ROOT, capture_output=True, text=True, timeout=1800)
    out = r.stdout + r.stderr
    red = {}
    for line in out.splitlines():
        m = re.match(r"PROBE (\S+): RED=(.*)", line)
        if m:
            red[m.group(1)] = set(ast.literal_eval(m.group(2)))
    if not red:
        raise RuntimeError("probe produced no PROBE lines:\n" + out[-3000:])
    return red


def main():
    only = set(sys.argv[1:])
    try:
        base = probe()
    except RuntimeError as e:
        sys.exit(str(e))
    print("baseline red:", {k: sorted(v) for k, v in base.items() if v})
    failed = []
    for mid, props, f, old, new in MUTANTS:
        if only and mid not in only:
            continue
        path = os.path.join(KERNEL, f)
        src = open(path).read()
        if old not in src:
            print(f"{mid}: PATTERN MISSING in {f}")
            failed.append(mid)
            continue
        try:
            open(path, "w").write(src.replace(old, new))
            red = probe()
        except RuntimeError as e:
            print(f"{mid}: DOES NOT COMPILE / RUN\n{e}")
            failed.append(mid)
            continue
        finally:
            open(path, "w").write(src)
        newly = {k: sorted(v - base.get(k, set())) for k, v in red.items()}
        got = set().union(*[set(v) for v in newly.values()])
        ok = any(p in got for p in props)
        print(f"{mid} {'/'.join(props)}: {'RED (ok)' if ok else 'STILL GREEN'}  new={ {k: v for k, v in newly.items() if v} }")
        sys.stdout.flush()
        if not ok:
            failed.append(mid)
    if failed:
        sys.exit(f"mutants not killed: {failed}")
    print("all mutants red")


main()
