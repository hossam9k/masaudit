# SPDX-License-Identifier: Apache-2.0
"""The time limits must fail a slow rule and pass a slow machine."""

import unittest
from unittest import mock

import helpers


class AssertFast(unittest.TestCase):
    def _check(self, seconds, reference):
        runs = iter(seconds if isinstance(seconds, list) else [seconds] * 3)
        with mock.patch.object(helpers, "_reference_job", return_value=reference):
            helpers.assert_fast(self, lambda: next(runs), 3.0)

    def test_one_pause_passes(self):
        self._check([3.78, 0.9], helpers.REFERENCE_SECONDS)

    def test_slow_machine_passes(self):
        self._check(3.19, helpers.REFERENCE_SECONDS * 3.8)

    def test_a_quiet_moment_does_not_hide_a_slow_machine(self):
        slow = helpers.REFERENCE_SECONDS * 3
        references = iter(([slow] * 4 + [helpers.REFERENCE_SECONDS]) * 6)
        with mock.patch.object(helpers, "_reference_job", side_effect=lambda: next(references)):
            helpers.assert_fast(self, lambda: 2.62, 2.0)

    def test_slow_rule_fails(self):
        for reference in (helpers.REFERENCE_SECONDS, helpers.REFERENCE_SECONDS / 2):
            with self.subTest(reference=reference), self.assertRaises(AssertionError):
                self._check(3.19, reference)

    def test_very_slow_machine_does_not_lift_the_limit(self):
        with self.assertRaises(AssertionError):
            self._check(60.0, helpers.REFERENCE_SECONDS * 100)


if __name__ == "__main__":
    unittest.main()
