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


def machine_slowness():
    """How many times slower this machine is right now than the one the limits were set on, from 1 to 5."""
    return min(5.0, max(1.0, min(_reference_job() for _ in range(3)) / REFERENCE_SECONDS))


def assert_fast(case, seconds, limit):
    """Fail when `seconds` is over `limit`, which grows on a slow machine: a busy CI runner can take 4 times as long."""
    if seconds >= limit:
        case.assertLess(seconds, limit * machine_slowness())
