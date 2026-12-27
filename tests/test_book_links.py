# SPDX-License-Identifier: Apache-2.0
"""masaudit's book links must match the committed snapshot of the book's headings. No network."""

import contextlib
import io
import os
import sys
import unittest
import urllib.error
from unittest import mock

import helpers  # noqa: F401  (sets sys.path)

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import check_book  # noqa: E402

UPDATE = "run 'python3 scripts/check_book.py --update'; don't edit either file by hand"


class CommittedLinks(unittest.TestCase):
    snapshot = check_book.load(check_book.SNAPSHOT)
    sections = check_book.load(check_book.SECTIONS)

    def test_every_link_matches_the_snapshot(self):
        self.assertEqual(self.sections, check_book.links(self.snapshot), UPDATE)

    def test_no_section_is_listed_twice(self):
        labels = [check_book.label(h) for found in self.snapshot.values() for h in found]
        self.assertEqual(sorted(labels), sorted(set(labels)))


class Headings(unittest.TestCase):
    def test_reads_chapters_and_sections_only(self):
        page = ("# Part 5\n## Chapter 0.2: Keys\n### 5.1 One\n```bash\n### 5.9 In code\n```\n"
                "### Three that matter\n#### 5.1.1 Deep\n### 5.2 Two\n")
        self.assertEqual(check_book.headings(page), ["Chapter 0.2: Keys", "5.1 One", "5.2 Two"])

    def test_anchor_follows_github(self):
        # Copied from the pages GitHub renders.
        for heading, expected in {
            "8.3 The honest synthesis *(contested)*": "83-the-honest-synthesis-contested",
            "8.4 What to pin, and why SPKI": "84-what-to-pin-and-why-spki",
            "Chapter 14: Obfuscation and tamper detection — the honest chapter":
                "chapter-14-obfuscation-and-tamper-detection--the-honest-chapter",
            '17.1 Android app components, and the word "exported"':
                "171-android-app-components-and-the-word-exported",
        }.items():
            with self.subTest(heading=heading):
                self.assertEqual(check_book.anchor(heading), expected)


class LiveCheck(unittest.TestCase):
    BOOK = {"05-resilience.md": ["Chapter 14: Tampering", "14.1 Cheap things", "14.2 Detection"]}

    def run_check(self, live):
        out = io.StringIO()
        with mock.patch.object(check_book, "live_book", return_value=live), \
                mock.patch.object(check_book, "load", return_value=check_book.links(self.BOOK)), \
                mock.patch.object(sys, "argv", ["check_book.py"]), contextlib.redirect_stdout(out):
            return check_book.main(), out.getvalue()

    def test_same_book_passes(self):
        code, out = self.run_check(self.BOOK)
        self.assertEqual(code, 0)
        self.assertIn("0 broken, 0 new, 3 checked", out)

    def test_changed_book_fails_and_names_the_section(self):
        for name, live in {
            "renamed": {"05-resilience.md": ["Chapter 14: Tampering", "14.1 Cheap things", "14.2 Detecting"]},
            "removed": {"05-resilience.md": ["Chapter 14: Tampering", "14.1 Cheap things"]},
            "file renamed": {"05-tampering.md": self.BOOK["05-resilience.md"]},
        }.items():
            with self.subTest(change=name):
                code, out = self.run_check(live)
                self.assertEqual(code, 1)
                self.assertIn("Broken link: §14.2", out)

    def test_new_section_is_reported_but_passes(self):
        code, out = self.run_check({"05-resilience.md": self.BOOK["05-resilience.md"] + ["14.3 More"]})
        self.assertEqual(code, 0)
        self.assertIn("New in the book: §14.3", out)

    def test_empty_book_is_an_error(self):
        with self.assertRaises(SystemExit) as stop:
            self.run_check({})
        self.assertIn("Found no chapters", str(stop.exception))

    def test_network_failure_is_not_reported_as_a_broken_link(self):
        with mock.patch.object(check_book.urllib.request, "urlopen", side_effect=urllib.error.URLError("offline")) as net, \
                mock.patch.object(check_book.time, "sleep"), self.assertRaises(SystemExit) as stop:
            check_book.fetch("README.md")
        self.assertEqual(net.call_count, 3)
        self.assertIn("says nothing about the links", str(stop.exception))


if __name__ == "__main__":
    unittest.main()
