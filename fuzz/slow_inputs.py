#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Look for a file that makes a rule slow: a pull request can hold one, and it would stall the scan.

Each rule runs on its own vulnerable fixture, so its prefilters pass, after one short unit of text is repeated at the
end or the start of every file. A rule whose time grows with the square of the file is reported: at the 2 MiB a file
may have, it would run for minutes or hours.

    python fuzz/slow_inputs.py                 # every rule
    python fuzz/slow_inputs.py CI-012 IOS-009  # some rules
"""

import multiprocessing
import os
import shutil
import signal
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "tests")]

import helpers  # noqa: E402
from masaudit import engine, safety  # noqa: E402
from masaudit.model import Project  # noqa: E402

SIZE = 120_000                 # bytes of padding per file
LIMIT = 2.5                    # seconds for one rule on one padded fixture; a linear rule needs about 0.05
UNITS = [" ", " \n", "\n", "\t", "a", "a ", "a.", "a(", "(", "{", "[", "<", "`", "\"", "'", "/*", "/* ", "//", "<![CDATA[", "<!--", "<!-- ",
         "<a ", "<a>", "a = ", "a: ", "a, ", "a\n", "@a ", "@A\n", "- a\n", "$", "${", "\\", "#", "if (", "if (a) { ",
         "fun a(", "func a() {\n", "class A ", "val a = ", "let a = ", "const a = ", "\"a\" + ", "a -> ", "?.", "1", "a_", "A"]


class Slow(Exception):
    pass


def _stop(_signal, _frame):
    raise Slow


def _copy(rule_id: str) -> str:
    """The rule's vulnerable fixture in a folder of its own."""
    target = tempfile.mkdtemp(prefix="masaudit-slow-")
    source = helpers._materialized(os.path.join(helpers.FIXTURES, rule_id, "vulnerable"))
    shutil.copytree(source, target, dirs_exist_ok=True)
    return target


def check(job) -> list:
    """[(rule, where, unit, seconds)] for the padded fixtures of one rule that took too long."""
    rule_id, units = job
    signal.signal(signal.SIGALRM, _stop)
    folder, slow = _copy(rule_id), []
    try:
        rule = next(r for r in engine.load_rules() if r.id == rule_id)
        originals = {}
        for name in safety.walk(folder):
            with open(os.path.join(folder, name), encoding="utf-8", errors="replace", newline="") as fh:
                originals[name] = fh.read()
        for unit in units:
            pad = unit * (SIZE // len(unit))
            for where in ("end", "start"):
                for name, text in originals.items():
                    with open(os.path.join(folder, name), "w", encoding="utf-8", newline="") as fh:
                        fh.write(text + "\n" + pad + " x" if where == "end" else pad + "\n" + text)
                project = Project(root=folder, platforms=helpers.ALL_PLATFORMS, files=safety.walk(folder))
                start = time.monotonic()
                signal.setitimer(signal.ITIMER_REAL, LIMIT)
                try:
                    engine.run(project, [rule])
                except Slow:
                    slow.append((rule_id, where, unit, time.monotonic() - start))
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return slow


def main() -> int:
    only = set(sys.argv[1:])
    rules = [r.id for r in engine.load_rules() if (not only or r.id in only)
             and os.path.isdir(os.path.join(helpers.FIXTURES, r.id, "vulnerable"))]
    third = len(UNITS) // 3 + 1
    jobs = [(r, UNITS[i:i + third]) for r in rules for i in range(0, len(UNITS), third)]
    started = time.monotonic()
    with multiprocessing.Pool() as pool:
        slow = [hit for hits in pool.imap_unordered(check, jobs) for hit in hits]
    # A pause on a busy machine looks like a slow rule. Look again, one at a time: a slow rule is slow every time.
    slow = [hit for rule_id, unit in sorted({(hit[0], hit[2]) for hit in slow}) for hit in check((rule_id, [unit]))]
    for rule_id, where, unit, seconds in sorted(slow):
        print(f"SLOW {rule_id}: over {seconds:.1f} s with {unit!r} repeated to {SIZE:,} bytes at the {where} of its files")
    print(f"{len(rules)} rules, {len(UNITS)} units, {len(slow)} slow, {time.monotonic() - started:.0f} s")
    return 1 if slow else 0


if __name__ == "__main__":
    sys.exit(main())
