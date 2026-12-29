# SPDX-License-Identifier: Apache-2.0
"""Shared test helpers: scan a fixture directory with every platform enabled."""

import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from masaudit import engine, safety  # noqa: E402
from masaudit.model import Project  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
ALL_PLATFORMS = ["android", "ios", "kmp", "ci", "flutter", "react-native"]


def _materialized(path):
    """Copy a fixture to a temp dir with {{FAKE_*}} placeholders filled in, if it has any."""
    import shutil
    import tempfile

    from fake_secrets import materialize

    needs = False
    for dirpath, _dirs, names in os.walk(path):
        for name in names:
            try:
                with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                    if "{{FAKE_" in fh.read():
                        needs = True
            except (UnicodeDecodeError, OSError):
                pass
    if not needs:
        return path
    tmp = os.path.join(tempfile.mkdtemp(prefix="masaudit-fixture-"), os.path.basename(path))
    shutil.copytree(path, tmp)
    for dirpath, _dirs, names in os.walk(tmp):
        for name in names:
            full = os.path.join(dirpath, name)
            try:
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            if "{{FAKE_" in text:
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(materialize(text))
    return tmp


def scan_dir(path, rule_ids=None):
    path = _materialized(path)
    files = safety.walk(path)
    project = Project(root=path, platforms=ALL_PLATFORMS, files=files)
    rules = engine.load_rules()
    if rule_ids:
        rules = [r for r in rules if r.id in rule_ids]
    return engine.run(project, rules)


REFERENCE_SECONDS = 0.0125  # `_reference_job` on the Mac the time limits were set on


def _reference_job():
    """Time a fixed job that works like a rule: a regex over a file, and a dict filled from its matches."""
    text = "val card = read(input) // note\n" * 4000
    start = time.monotonic()
    for _ in range(3):
        counts = {}
        for match in re.finditer(r"\b[A-Za-z_]\w*\s*\(?", text):
            counts[match.group()] = counts.get(match.group(), 0) + 1
    return time.monotonic() - start


def _reference_runs():
    return [_reference_job() for _ in range(5)]


def _slowness(runs):
    """How many times slower this machine is than the one the limits were set on, from 1 to 5. The average, not the
    fastest run: a busy CI machine slows a long job all the way through, and one quiet moment would hide that."""
    return min(5.0, max(1.0, sum(runs) / len(runs) / REFERENCE_SECONDS))


def seconds(work):
    """How long one call of `work` takes."""
    start = time.monotonic()
    work()
    return time.monotonic() - start


def assert_fast(case, measure, limit):
    """Fail when `measure()`, the seconds one run took, is over `limit` three times in a row. A slow rule is slow every
    time, a pause on a busy CI runner isn't. The limit also grows with how slow the machine was just before and after."""
    tries = []
    around = []                               # what the fixed job took before and after the run
    for _ in range(3):
        took = measure()
        if took < limit:
            return
        after = _reference_runs()
        slowness = _slowness(around + after)
        if took < limit * slowness:
            return
        around = after
        tries.append(f"{took:.2f} s with the machine {slowness:.1f} times slower than usual")
    case.fail(f"over the limit of {limit} s in 3 runs: {', '.join(tries)}")
