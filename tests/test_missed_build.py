# SPDX-License-Identifier: Apache-2.0
"""Weaknesses in build files, workflows, and Firebase rules that 0.12 missed: how each finding is rated, that whole
projects reach the rules, and that crafted files stay fast."""

import os
import shutil
import tempfile
import unittest
from functools import partial

from helpers import ALL_PLATFORMS, FIXTURES, assert_fast, scan_dir, seconds
from masaudit import cli, engine, profile, safety
from masaudit.model import Project

PROFILE = profile.make("banking", "flag")
WORKFLOW = ".github/workflows/build.yml"
OLD_CHECKOUT = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"


def rated(rule_id, variant):
    """{(path, line): severity} of a fixture's findings."""
    findings = engine.calibrate(scan_dir(os.path.join(FIXTURES, rule_id, variant), {rule_id}), PROFILE)
    return {(f.location.path, f.location.line): f.effective_severity for f in findings}


class Projects(unittest.TestCase):
    def project(self, files):
        root = tempfile.mkdtemp(prefix="masaudit-missed-")
        self.addCleanup(shutil.rmtree, root)
        for rel, text in files.items():
            full = os.path.join(root, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(text)
        return root

    def findings(self, files, rule_id):
        """The rule's findings from a full scan, which works out the platforms itself."""
        result = cli.scan(self.project(files), cli_type="banking", cfg={}, allow_prompt=False)
        return [f for f in result.findings if f.rule.id == rule_id]


class FirebaseRules(Projects):
    PACKAGE = '{"name": "x", "dependencies": {"react-native": "0.80.0"}}'

    def test_severity_follows_who_gets_in_and_what_they_can_do(self):
        self.assertEqual(set(rated("XPL-052", "vulnerable").values()), {"critical"})
        self.assertEqual(rated("XPL-052", "vulnerable_variants"), {
            ("one-header/firestore.rules", 4): "high",            # everyone reads
            ("one-header/firestore.rules", 5): "critical",        # everyone creates
            ("two-wildcards/firestore.rules", 5): "critical",     # /{collection}/{document}
            ("wizard/firestore.rules", 4): "critical",            # open until a date in the future
            ("realtime/database.rules.json", 1): "high",          # one line: the worse of the two grants
        })
        self.assertEqual(set(rated("XPL-052", "signed_in").values()), {"medium"})

    def test_a_project_scan_reads_the_rules_files(self):
        rules = ("service cloud.firestore { match /databases/{database}/documents {\n"
                 "match /{document=**} { allow read, write: if true; } } }\n")
        found = self.findings({"package.json": self.PACKAGE, "firestore.rules": rules}, "XPL-052")
        self.assertEqual([(f.location.path, f.location.line, f.bucket) for f in found],
                         [("firestore.rules", 2, "fix-before-release")])

    def test_a_date_that_can_not_exist_is_no_crash(self):
        for condition in ("request.time < timestamp.date(2999, 99, 99)", "request.time < timestamp.date(0, 1, 1)"):
            rules = ("service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read: if "
                     + condition + "; } } }")
            self.assertEqual(self.findings({"package.json": self.PACKAGE, "firestore.rules": rules}, "XPL-052"), [])
        rules = '{"rules": {".read": "now < 99999999999999"}}'
        self.assertEqual(
            len(self.findings({"package.json": self.PACKAGE, "database.rules.json": rules}, "XPL-052")), 1)


class PrivilegedWorkflows(Projects):
    def test_pull_request_target_and_a_checkout_that_refuses_forks(self):
        def severity(step):
            text = f"on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n{step}      - run: make\n"
            found = self.findings({"app/src/main/AndroidManifest.xml": "<manifest/>", WORKFLOW: text}, "CI-003")
            return [(f.location.line, f.effective_severity) for f in found]
        ref = "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        self.assertEqual(severity(f"      - uses: {OLD_CHECKOUT}  # v4.2.2\n{ref}"), [(8, "critical")])
        self.assertEqual(severity(f"      - uses: actions/checkout@v7\n{ref}"), [(8, "medium")])
        self.assertEqual(severity(f"      - uses: actions/checkout@v7\n{ref}          allow-unsafe-pr-checkout: true\n"),
                         [(8, "critical")])
        self.assertEqual(severity("      - run: git fetch origin pull/${{ github.event.number }}/head && git checkout FETCH_HEAD\n"),
                         [(6, "critical")])

    def test_workflow_run(self):
        self.assertEqual(rated("CI-003", "mustfire_workflow_run"), {
            (WORKFLOW, 15): "critical",
            (WORKFLOW, 24): "critical",      # its own folder, and a later step works in it
            (WORKFLOW, 36): "medium",        # only this repository's branches
            (WORKFLOW, 45): "medium",        # a branch name is looked up in this repository
            (WORKFLOW, 54): "medium",        # actions/checkout v7 refuses forks
            (WORKFLOW, 63): "critical",      # ... unless the step allows them
            (WORKFLOW, 73): "critical",      # the fork's own repository
        })

    def test_issue_comment(self):
        self.assertEqual(rated("CI-003", "mustfire_issue_comment"), {
            (WORKFLOW, 11): "critical",
            (WORKFLOW, 20): "critical",      # gh pr checkout, and the same script builds it
            (WORKFLOW, 28): "critical",      # git fetch pull/N/merge
            (WORKFLOW, 36): "medium",        # author_association
            (WORKFLOW, 49): "medium",        # a permission check in an earlier step
            (WORKFLOW, 64): "medium",        # a check in the job this one waits for
            (WORKFLOW, 74): "critical",      # the pull request's author may comment: no check at all
        })

    def test_a_started_by_name_that_is_not_in_the_repository_stays_reported(self):
        text = ("on:\n  workflow_run:\n    workflows: [Elsewhere]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
                "      - uses: " + OLD_CHECKOUT + "\n        with: {ref: \"${{ github.event.workflow_run.head_sha }}\"}\n"
                "      - run: make\n")
        self.assertEqual(len(self.findings({"Package.swift": "", WORKFLOW: text}, "CI-003")), 1)


class ScriptInjection(unittest.TestCase):
    def test_every_script_is_rated_like_a_run_step(self):
        self.assertEqual(set(rated("CI-004", "vulnerable_scripts").values()), {"high"})


class Signing(Projects):
    def test_a_password_without_its_keystore_is_one_level_lower(self):
        self.assertEqual(rated("CI-006", "mustfire_gradle_password"), {
            ("app/build.gradle.kts", 8): "high",
            ("app/build.gradle.kts", 12): "medium",      # staging
            ("legacy/build.gradle", 7): "high",
            ("legacy/build.gradle", 13): "high",         # android.signingConfigs.play.storePassword = '...'
        })

    def test_the_password_is_never_in_the_report(self):
        for f in scan_dir(os.path.join(FIXTURES, "CI-006", "mustfire_gradle_password"), {"CI-006"}):
            self.assertNotRegex(f.location.snippet + f.message, "hunter|S3cret|St4ging")

    def test_a_keystore_next_to_its_password_says_so_unless_it_is_a_placeholder(self):
        for password, said in (("Sup3rS3cret91xQ", True), ("PLACEHOLDER_STORE_PASSWORD", False),
                               ("\n# storePassword says which key opens it", False)):
            with self.subTest(password=password):
                found = self.findings({
                    "app/src/main/AndroidManifest.xml": "<manifest/>", "keys/upload.jks": "\0\1\2",
                    "keys/upload.properties": f"storeFile=upload.jks\nstorePassword={password}\n"}, "CI-006")
                jks = [f for f in found if f.location.path == "keys/upload.jks"]
                self.assertEqual([("Its password is in the repository too" in f.message, f.effective_severity)
                                  for f in jks], [(said, "critical")])

    def test_the_debug_key_on_a_release_build_is_checked_by_hand(self):
        findings = engine.calibrate(scan_dir(os.path.join(FIXTURES, "AND-077", "vulnerable"), {"AND-077"}), PROFILE)
        self.assertEqual({f.bucket for f in findings}, {"check-by-hand"})


class ReactNativeKeychain(Projects):
    """IOS-008 reads the JavaScript of any project with an iOS app, committed or generated by Expo."""
    CODE = ("import * as SecureStore from 'expo-secure-store';\nimport * as Keychain from 'react-native-keychain';\n"
            "export const a = (t) => SecureStore.setItemAsync('t', t, { keychainAccessible: SecureStore.ALWAYS });\n"
            "export const b = (t) => Keychain.setGenericPassword('u', t, { accessible: Keychain.ACCESSIBLE.ALWAYS });\n")

    def test_always_is_reported_once_per_line(self):
        package = '{"name": "x", "dependencies": {"react-native": "0.80.0", "expo": "53.0.0"}}'
        for ios in ({"ios/Podfile": "platform :ios, '16.0'\n"}, {"app.json": '{"expo": {"name": "x", "slug": "x"}}'}):
            with self.subTest(ios=ios):
                files = {"package.json": package, "src/store.ts": self.CODE, **ios}
                self.assertEqual(sorted(f.location.line for f in self.findings(files, "IOS-008")), [3, 4])


N = 20_000
_FIRESTORE = "service cloud.firestore {\nmatch /databases/{d}/documents {\n"
_JOB = "on: [workflow_run, issue_comment]\njobs:\n  a:\n    runs-on: x\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n"
_APP = "plugins { id 'com.android.application' }\nandroid {\n"
_CHECKOUT = "      - uses: " + OLD_CHECKOUT + "\n        with: {ref: \"refs/pull/1/head\"%s}\n"
_ACTION = "runs:\n  using: composite\n  steps:\n    - run: |\n"
CRAFTED = [  # (rule, files)
    ("XPL-052", {"firestore.rules": _FIRESTORE + "match /{x=**} { allow read: if true; }\n" * N}),
    ("XPL-052", {"firestore.rules": _FIRESTORE + "match /{x=**} {" * N}),
    ("XPL-052", {"firestore.rules": _FIRESTORE + "match /{x=**} {" + "allow read, " * N}),
    ("XPL-052", {"firestore.rules": _FIRESTORE + "match " + "/{x=**}" * N}),
    ("XPL-052", {"firestore.rules": _FIRESTORE + "function a() { return " * N}),
    ("XPL-052", {"firestore.rules": _FIRESTORE + "match /{x=**} { allow read: if " + "(" * N + ")" * N + "; }"}),
    ("XPL-052", {"database.rules.json": '{"rules": {' + '".read": true, ' * N}),
    ("XPL-052", {"database.rules.json": '{"rules": ' * N}),
    ("XPL-052", {"database.rules.json": '\\"' * N * 5}),
    ("CI-003", {WORKFLOW: _JOB + _CHECKOUT % "" * (N // 2)}),
    ("CI-003", {WORKFLOW: _JOB + "".join(_CHECKOUT % f", path: p{i}" for i in range(N // 2))}),
    ("CI-003", {WORKFLOW: _JOB + _CHECKOUT % "" * (N // 2) + "      - run: make\n" * (N // 2)}),
    ("CI-003", {WORKFLOW: _JOB + "      - run: |\n" + "          gh pr checkout 1\n" * N}),
    ("CI-003", {WORKFLOW: _JOB + "      - run: git fetch " + "pull/" * N + "\n"}),
    ("CI-003", {WORKFLOW: "on: issue_comment\njobs:\n" + "".join(
        f"  j{i}:\n    needs: [j{i + 1}]\n    steps:\n" + _CHECKOUT % "" + "      - run: make\n" for i in range(4000))}),
    ("CI-004", {WORKFLOW: _JOB + "      - run: \"" + "${{" * N * 5 + "\"\n"}),
    ("CI-004", {WORKFLOW: _JOB + "      - uses: actions/github-script@v7\n        with:\n          script: "
                + "'${{ toJSON(github.event.issue.title) }}" * N + "\n"}),
    ("CI-004", {WORKFLOW: _JOB + "      - uses: ./a\n        with: {t: \"${{ github.event.issue.title }}\"}\n" * (N // 2),
                "a/action.yml": _ACTION + "        echo ${{ inputs.t }}\n" * N}),
    ("CI-006", {"app/build.gradle": _APP + "signingConfigs { release {\n" + "storePassword 'hunter2'\n" * N}),
    ("CI-006", {"app/build.gradle": _APP + "signingConfigs { release { storePassword 'hunter2'\n" * N}),
    ("CI-006", {"app/build.gradle": _APP + "signingConfigs {\n" + "a { storePassword 'hunter2' }\n" * N}),
    ("CI-006", {"app/build.gradle": _APP + "signingConfigs.a.storePassword = 'hunter2'\n" * N}),
    ("AND-077", {"app/build.gradle": _APP + "buildTypes { release {\n" + "signingConfig signingConfigs.debug\n" * N}),
    ("AND-077", {"app/build.gradle": _APP + "buildTypes { release { signingConfig signingConfigs.debug\n" * N}),
    ("AND-077", {"app/build.gradle": _APP + "buildTypes {\n" + "release { signingConfig signingConfigs.debug }\n" * N}),
]


class CraftedFiles(Projects):
    def test_repeats_stay_fast(self):
        rules = {r.id: r for r in engine.load_rules()}
        for number, (rule_id, files) in enumerate(CRAFTED):
            root = self.project(files)
            with self.subTest(rule=rule_id, case=number):
                assert_fast(self, partial(self.time_rule, rules[rule_id], root), 2.0)

    @staticmethod
    def time_rule(rule, root):
        project = Project(root=root, platforms=ALL_PLATFORMS, files=safety.walk(root))
        return seconds(lambda: engine.run(project, [rule]))


if __name__ == "__main__":
    unittest.main()
