# SPDX-License-Identifier: Apache-2.0
"""The same weakness rates differently by app type, and by what an attacker would gain."""

import dataclasses
import unittest
from unittest import mock

import test_round8
from masaudit import engine, profile

NSC = """<network-security-config><base-config><trust-anchors>
<certificates src="user"/></trust-anchors></base-config></network-security-config>
"""
WORKFLOW = """on: push
%s
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/lint@v2
%s"""
READ_ONLY = "permissions:\n  contents: read"


class Ratings(test_round8.Files):
    def rated(self, rule, files, app_type="general"):
        found = self.found(rule, files)
        engine.calibrate(found, profile.make(app_type, "flag"))
        return [(f.location.line, f.effective_severity) for f in found]

    def test_user_certificates_by_app_type(self):
        files = {"app/src/main/AndroidManifest.xml": test_round8.MANIFEST.replace(
                     "<application>", '<application android:networkSecurityConfig="@xml/nsc">'),
                 "app/src/main/res/xml/nsc.xml": NSC}
        self.assertEqual(self.rated("AND-003", files), [(2, "medium")])
        self.assertEqual(self.rated("AND-003", files, "banking"), [(2, "high")])

    def test_web_view_inspection_by_app_type(self):
        files = {"App/Web.swift": "import WebKit\nfunc f(w: WKWebView) {\n    w.isInspectable = true\n}\n"}
        self.assertEqual(self.rated("IOS-014", files), [(3, "medium")])
        self.assertEqual(self.rated("IOS-014", files, "health"), [(3, "high")])

    def test_the_reason_is_given(self):
        found = self.found("IOS-014", {"App/Web.swift": "import WebKit\nfunc f(w: WKWebView) { w.isInspectable = true }\n"})
        engine.calibrate(found, profile.make("general", "flag"))
        self.assertIn("high for one that handles sensitive data", found[0].bucket_reason)

    def test_unknown_severity_is_refused(self):
        rule = next(r for r in engine.load_rules() if r.id == "AND-003")
        raw = b'{"rules": [%s]}' % engine.json.dumps(
            dict(dataclasses.asdict(rule), severity_l1="mild")).encode()
        meta = b'{"rule_files": ["x.json"]}'
        with mock.patch.object(engine, "rules_data", lambda name: meta if name == "_meta.json" else raw):
            with self.assertRaisesRegex(ValueError, "severity_l1"):
                engine.load_rules()

    def test_action_in_a_job_with_nothing_to_steal(self):
        path = ".github/workflows/ci.yml"
        secret = "        env:\n          KEY: ${{ secrets.KEY }}\n"
        for permissions, extra, wanted in ((READ_ONLY, "", "medium"), (READ_ONLY, secret, "high"), ("", "", "high"),
                                           ("permissions:\n  contents: write", "", "high")):
            with self.subTest(permissions=permissions, extra=extra):
                self.assertIn((8 + permissions.count("\n"), wanted),
                              self.rated("CI-001", {path: WORKFLOW % (permissions, extra)}))

    def test_read_only_token_left_by_checkout(self):
        path = ".github/workflows/ci.yml"
        self.assertEqual([s for _, s in self.rated("CI-005", {path: WORKFLOW % (READ_ONLY, "")})], ["low"])
        self.assertEqual([s for _, s in self.rated("CI-005", {path: WORKFLOW % ("", "")})], ["medium"])

    def test_inline_html(self):
        page = """package com.acme
import android.webkit.WebView
fun show(w: WebView, html: String) {
    w.settings.javaScriptEnabled = true
    w.%s
}
"""
        path = test_round8.JAVA + "Report.kt"
        inline, asset = 'loadDataWithBaseURL(null, html, "text/html", "utf-8", null)', 'loadUrl("file:///android_asset/a.html")'
        self.assertEqual(self.rated("AND-059", {path: page % inline}), [(4, "low")])
        self.assertEqual(self.rated("AND-059", {path: page % asset}), [(4, "medium")])
        self.assertEqual(self.rated("AND-059", {path: page % (inline + "\n    w." + asset)}), [(4, "medium")])

    def test_old_cipher_used_only_to_decrypt(self):
        code = """package com.acme;
class %s {
    byte[] run(byte[] data) throws Exception {
        SecretKey key = SecretKeyFactory.getInstance("DES").generateSecret(new DESKeySpec(K));
        Cipher c = Cipher.getInstance("DES");
        c.init(%s, key);
        return c.doFinal(data);
    }
}
"""
        reads, writes = code % ("Old", "Cipher.DECRYPT_MODE"), code % ("Lock", "Cipher.ENCRYPT_MODE")
        old, lock = test_round8.JAVA + "Old.java", test_round8.JAVA + "Lock.java"
        self.assertEqual(self.rated("XPL-013", {old: reads}), [(4, "medium"), (5, "medium")])
        self.assertEqual(self.rated("XPL-013", {old: writes}), [(4, "high"), (5, "high")])
        # Another class still encrypts with it, so the old data isn't only old.
        self.assertEqual({s for _, s in self.rated("XPL-013", {old: reads, lock: writes})}, {"high"})
        # The mode comes from the caller.
        self.assertEqual({s for _, s in self.rated("XPL-013", {old: code % ("Old", "mode")})}, {"high"})
        # A test that makes old data to read back.
        test = "app/src/test/java/com/acme/OldTest.java"
        self.assertIn((5, "medium"), self.rated("XPL-013", {old: reads, test: writes}))
        # Code that encrypts is never "old data", also when it is the only code and is named like a test.
        self.assertEqual({f.severity for f in self.found("XPL-013", {test_round8.JAVA + "MastgTest.java": writes})}, {""})


if __name__ == "__main__":
    unittest.main()
