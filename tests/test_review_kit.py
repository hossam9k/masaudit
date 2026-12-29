# SPDX-License-Identifier: Apache-2.0
"""scripts/review_kit.py: the blind review file and the comparison with the published verdicts."""

import contextlib
import csv
import glob
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import review_kit  # noqa: E402


PUBLISHED = sorted(glob.glob(os.path.join(ROOT, "docs", "benchmark-judgments*.json")))


class PublishedJudgments(unittest.TestCase):
    def test_no_weakness_is_tied_to_an_app(self):
        self.assertEqual(len(PUBLISHED), 8)
        for path in PUBLISHED:
            with self.subTest(file=os.path.basename(path)):
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                data = json.loads(text)
                self.assertEqual({x["verdict"] for x in data["judged"]}, {"false"})
                allowed = {"tool", "pool", "supplementary", "rule", "verdict"}
                self.assertEqual(set().union(*data["withheld"]) - allowed, set())
                # In the order they were judged, neighbours are often from the same app.
                keys = [[str(x.get(k, "")) for k in ("tool", "pool", "supplementary", "rule", "verdict")]
                        for x in data["withheld"]]
                self.assertEqual(keys, sorted(keys))
                self.assertNotRegex(text, r"(?<!\w)/(?:Users|home|private)/")

    def test_a_published_file_is_refused_for_review(self):
        with self.assertRaises(SystemExit) as stop:
            review_kit.make("5", PUBLISHED[0], os.devnull, 1)
        self.assertIn("Use the full judgments file", str(stop.exception))


class ReviewKit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, "review.csv")
        self.full = os.path.join(self.tmp, "full.json")
        apps = sorted(review_kit._apps("5"))
        self.judged = [{"tool": tool, "pool": "check by hand", "app": apps[i % len(apps)], "rule": "CI-007",
                        "path": f"src/File{i}.kt", "line": i + 1, "message": "A message.", "reason": "A reason.",
                        "verdict": review_kit.VERDICTS[i % 4]}
                       for i, tool in enumerate(["masaudit", "mobsfscan", "rnsec", "semgrep"] * 5)]
        with open(self.full, "w", encoding="utf-8") as fh:
            json.dump({"judged": self.judged}, fh)
        with contextlib.redirect_stdout(io.StringIO()):
            review_kit.make("5", self.full, self.out, 1)
        with open(self.out, newline="", encoding="utf-8") as fh:
            self.rows = list(csv.DictReader(fh))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_blind_and_complete(self):
        self.assertEqual(sorted(int(r["id"]) for r in self.rows), list(range(len(self.judged))))
        text = open(self.out, encoding="utf-8").read().lower()
        for hidden in ("mobsfscan", "rnsec", "semgrep", "overrated", "check by hand"):
            self.assertNotIn(hidden, text)
        for r in self.rows:
            self.assertRegex(r["link"], r"^https://github\.com/[\w.-]+/[\w.-]+/blob/[0-9a-f]{40}/.+#L\d+$")
            self.assertTrue(r["message"] and not r["verdict"] and not r["reason"])

    def test_the_published_verdicts_agree_with_themselves(self):
        for r in self.rows:
            r["verdict"] = self.judged[int(r["id"])]["verdict"]
        with open(self.out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(self.rows[0]))
            w.writeheader()
            w.writerows(self.rows)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(review_kit.compare(self.full, self.out), 0)
        self.assertIn("same verdict on 20 (100%)", out.getvalue())
        self.assertIn("Cohen's kappa: 1.00", out.getvalue())


if __name__ == "__main__":
    unittest.main()
