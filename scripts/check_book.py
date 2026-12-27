#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the book's headings with the snapshot that masaudit's book links are built from.

    python3 scripts/check_book.py            # read the live book; fail if a link broke
    python3 scripts/check_book.py --update   # rewrite the snapshot and the link list from the live book

The snapshot is tests/book_headings.json. The links are src/masaudit/rules/_book_sections.json.
Only this script uses the network. The scanner never does.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAPSHOT = os.path.join(ROOT, "tests", "book_headings.json")
SECTIONS = os.path.join(ROOT, "src", "masaudit", "rules", "_book_sections.json")
RAW = "https://raw.githubusercontent.com/hossam9k/mobile-app-security/main/"
PAGE = "https://github.com/hossam9k/mobile-app-security/blob/main/book/"

FENCE = re.compile(r"\s*(?:```|~~~)")
HEADING = re.compile(r"#{2,3} ((?:Chapter )?\d+(?:\.\d+)?\b.*)")
LABEL = re.compile(r"(Chapter )?(\d+(?:\.\d+)?)")
BOOK_FILE = re.compile(r"\bbook/([\w-]+\.md)\b")

Snapshot = Dict[str, List[str]]   # book file -> its chapter and section headings, in order


def headings(markdown: str) -> List[str]:
    found, in_fence = [], False
    for line in markdown.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence:
            m = HEADING.match(line)
            if m:
                found.append(m.group(1).strip())
    return found


def anchor(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


def label(heading: str) -> str:
    """How rules cite a heading: "Chapter 8" or "§8.6"."""
    m = LABEL.match(heading)
    if m is None:
        raise ValueError(f"not a chapter or section heading: {heading!r}")
    return m.group(0) if m.group(1) else "§" + m.group(2)


def links(snapshot: Snapshot) -> Dict[str, str]:
    return {label(h): f"{PAGE}{name}#{anchor(h)}" for name, found in snapshot.items() for h in found}


def compare(old: Dict[str, str], live: Dict[str, str]) -> Tuple[List[str], List[str]]:
    """(broken, new): links that no longer work, and book sections masaudit doesn't list yet."""
    broken = []
    for ref, url in old.items():
        if ref not in live:
            broken.append(f"{ref} is gone from the book. masaudit links to {url}")
        elif live[ref] != url:
            broken.append(f"{ref} moved. masaudit links to {url}, and the book has {live[ref]}")
    return broken, [f"{ref}: {url}" for ref, url in live.items() if ref not in old]


def fetch(path: str) -> str:
    for attempt in range(3):
        try:
            with urllib.request.urlopen(RAW + path, timeout=20) as response:
                return response.read().decode("utf-8")
        except OSError as error:
            if attempt == 2:
                sys.exit(f"Couldn't read {RAW + path}: {error}. This says nothing about the links; run it again.")
            time.sleep(2 * (attempt + 1))
    raise AssertionError("unreachable")


def live_book() -> Snapshot:
    names = sorted(set(BOOK_FILE.findall(fetch("README.md"))))
    with ThreadPoolExecutor(max_workers=5) as pool:
        pages = pool.map(fetch, ["book/" + name for name in names])
        book = {name: headings(page) for name, page in zip(names, pages)}
    return {name: found for name, found in book.items() if found}


def load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save(path: str, data) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
    print("wrote", os.path.relpath(path, ROOT))


def in_link_order(found: Dict[str, str]) -> Dict[str, str]:
    """Keep the list's order, so an update shows only what changed. New sections go last."""
    old = load(SECTIONS)
    return {ref: found[ref] for ref in [r for r in old if r in found] + [r for r in found if r not in old]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="rewrite the snapshot and the link list")
    args = parser.parse_args()
    book = live_book()
    if not book:
        sys.exit("Found no chapters. Has the book's README or folder layout changed?")
    if args.update:
        save(SNAPSHOT, book)
        save(SECTIONS, in_link_order(links(book)))
        return 0
    broken, new = compare(load(SECTIONS), links(book))
    for line in new:
        print("New in the book:", line)
    for line in broken:
        print("Broken link:", line)
    print(f"{len(broken)} broken, {len(new)} new, {len(load(SECTIONS))} checked")
    if broken or new:
        print("Run 'python3 scripts/check_book.py --update', then fix any rule that the tests name.")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
