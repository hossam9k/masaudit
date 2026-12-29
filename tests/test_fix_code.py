# SPDX-License-Identifier: Apache-2.0
"""A rule's own code example must not set off that rule: whoever pastes the fix would be told to fix it again."""

import os

import test_round8
from masaudit import engine

FILES = {"swift": ["ios/App/A.swift"], "dart": ["lib/a.dart"], "ts": ["src/a.ts"], "tsx": ["src/a.tsx"],
         "js": ["src/a.js"], "javascript": ["src/a.js"]}
# The example is only the code; the finding is about a line that belongs in Info.plist.
NEEDS_MORE = {"IOS-026"}
LINKS = """import { Linking } from 'react-native';
%s
Linking.addEventListener('url', ({ url }) => {
  const target = pick(url);
  if (target) Linking.openURL(target);
});
"""


def paths_for(rule):
    lang, code = rule.fix_code["lang"], rule.fix_code["code"].lstrip()
    if lang == "kotlin":
        gradle = code.startswith(("android {", "plugins {", "dependencies {"))
        return ["app/build.gradle.kts"] if gradle else ["app/src/main/java/com/acme/A.kt"]
    if lang == "xml" and rule.platform == "ios":
        return ["ios/App/App.entitlements", "ios/App/Info.plist"]
    if lang == "xml":
        return ["app/src/main/AndroidManifest.xml", "app/src/main/res/xml/a.xml"]
    return FILES.get(lang, [])


class OwnExample(test_round8.Files):
    def test_the_fix_does_not_set_off_its_rule(self):
        checked = 0
        for rule in engine.load_rules():
            if not rule.fix_code or rule.kind == "hardening" or rule.id in NEEDS_MORE:
                continue
            for path in paths_for(rule):
                checked += 1
                with self.subTest(rule=rule.id, file=os.path.basename(path)):
                    self.assertEqual([f.message for f in self.found(rule.id, {path: rule.fix_code["code"]})], [])
        self.assertGreater(checked, 100)


class CheckedLinks(test_round8.Files):
    """RN-009: a value from a function that checks the link is clean, and one from any other function isn't."""

    def lines_for(self, function):
        return self.lines("RN-009", {"src/links.ts": LINKS % function})

    def test_a_function_that_checks_the_host(self):
        self.assertEqual(self.lines_for("const pick = (raw) => { const u = new URL(raw); "
                                        "return ALLOWED.has(u.hostname) ? u.href : null; };"), [])

    def test_a_function_that_only_reads_the_host(self):
        self.assertEqual(self.lines_for("const pick = (raw) => { const u = new URL(raw); log(u.hostname); "
                                        "return u.searchParams.get('next'); };"), [5])

    def test_a_function_that_lets_look_alikes_in(self):
        self.assertEqual(self.lines_for("const pick = (raw) => { const u = new URL(raw); "
                                        "return u.hostname.endsWith('example.com') ? u.href : null; };"), [5])

    def test_the_link_is_opened_instead_of_the_result(self):
        code = (LINKS % "const pick = (raw) => ALLOWED.has(new URL(raw).hostname) ? raw : null;").replace(
            "openURL(target)", "openURL(url)").replace("if (target) ", "")
        self.assertEqual(self.lines("RN-009", {"src/links.ts": code}), [5])


if __name__ == "__main__":
    import unittest
    unittest.main()
