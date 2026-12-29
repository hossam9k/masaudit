# SPDX-License-Identifier: Apache-2.0
"""False alarms from benchmark round 8 (docs/benchmark.md), each beside the weakness it must still find."""

import json
import os
import shutil
import tempfile
import unittest

from helpers import scan_dir

JAVA = "app/src/main/java/com/acme/"
MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
            '<activity android:name=".Main"/></application></manifest>')
PLIST = '<?xml version="1.0"?><plist version="1.0"><dict>%s</dict></plist>'


class Files(unittest.TestCase):
    """Runs one rule on a few files written for the test."""

    def found(self, rule, files):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for path, text in files.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(text)
        return list(scan_dir(root, {rule}))

    def lines(self, rule, files):
        return [f.location.line for f in self.found(rule, files)]


class Round8(Files):
    def test_a_certificate_the_user_accepted(self):
        handler = """import Foundation
class Session: NSObject, URLSessionDelegate {
    func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if Certs.shared.checkTrusted(challenge) {
            completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}
"""
        helper = """import Foundation
class Certs {
    func checkTrusted(_ challenge: URLAuthenticationChallenge) -> Bool {
        guard let trust = challenge.protectionSpace.serverTrust, let data = leafCertificate(of: trust)
        else { return false }
        %s
    }
    private func leafCertificate(of trust: SecTrust) -> Data? {
        guard let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else { return nil }
        return SecCertificateCopyData(leaf) as Data
    }
}
"""
        compares = helper % "return accepted[challenge.protectionSpace.host] == data"
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": handler, "App/C.swift": compares}), [])
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": handler, "App/C.swift": helper % "return true"}), [3])
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": handler}), [3])
        clauses = handler.replace("if Certs.shared.checkTrusted(challenge) {", """if challenge.isServerTrust,
           Certs.shared.checkTrusted(challenge),
           let trust = challenge.protectionSpace.serverTrust {""")
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": clauses, "App/C.swift": compares}), [])
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": clauses, "App/C.swift": helper % "return true"}), [3])
        # The function is asked, but not to decide.
        ignored = handler.replace("if Certs.shared.checkTrusted(challenge) {", """if verbose { print("x") }
        _ = Certs.shared.checkTrusted(challenge)
        if ready {""")
        self.assertEqual(self.lines("IOS-004", {"App/S.swift": ignored, "App/C.swift": compares}), [3])

    def test_a_text_that_is_not_requested(self):
        code = """class A {
    void a(String link) {
        if (link.contains("http://www.acme.org/entity/")) {
            id = link.substring("http://www.acme.org/entity/".length());
        }
        load("http://www.acme.org/entity/" + id);
    }
}
"""
        self.assertEqual(self.lines("XPL-009", {JAVA + "A.java": code}), [6])
        code = """fun a() {
    properties["Referer"] =
        "http://maps.acme.org/"
    properties["Endpoint"] = "http://maps.acme.org/"
}
"""
        self.assertEqual(self.lines("XPL-009", {JAVA + "A.kt": code}), [4])

    def test_a_webview_that_loads_no_page(self):
        code = """class A {
    fun render(context: Context) {
        val web = WebView(context)
        web.settings.javaScriptEnabled = true
        web.addJavascriptInterface(Data(), "data")
        web.evaluateJavascript(script, null)%s
    }
}
"""
        self.assertEqual(self.lines("AND-012", {JAVA + "A.kt": code % ""}), [])
        for more in ('\n        web.loadUrl(url)', '\n        open(web, url)', '\n        web.loadData(html, "text/html", null)',
                     '\n        return web'):
            self.assertEqual(self.lines("AND-012", {JAVA + "A.kt": code % more}), [5], more)

    def test_release_builds_leave_before_the_logging(self):
        code = """class L(private val logs: Logs) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        %s
        return HttpLoggingInterceptor { log(it) }.apply {
            level = HttpLoggingInterceptor.Level.BODY
        }.intercept(chain)
    }
}
"""
        leaves = "if (!BuildConfig.DEBUG && logs.level > DEBUG) {\n            return chain.proceed(chain.request())\n        }"
        self.assertEqual(self.lines("AND-030", {JAVA + "L.kt": code % leaves}), [])
        self.assertEqual(self.lines("AND-030", {JAVA + "L.kt": code % "if (logs.on) { count() }"}), [5])

    def test_the_time_a_token_was_fetched(self):
        code = "fun a() {\n    prefs.%s = System.currentTimeMillis()\n}\n"
        self.assertEqual(self.lines("XPL-045", {JAVA + "A.kt": code % "pushTokenLatestFetch"}), [])
        self.assertEqual(self.lines("XPL-045", {JAVA + "A.kt": code % "sessionToken"}), [2])

    def test_a_leftover_passcode_is_thrown_away(self):
        code = """class A {
    void a() {
        if ("OldMarkerValue".equals(store.getPasscode())) {
            %s;
        }
    }
}
"""
        self.assertEqual(self.lines("XPL-043", {JAVA + "A.java": code % "store.clearPasscode()"}), [])
        self.assertEqual(self.lines("XPL-043", {JAVA + "A.java": code % "unlock()"}), [3])
        self.assertEqual(self.lines("XPL-043", {JAVA + "A.java": code % "clearErrors()"}), [3])

    def test_expo_signs_store_builds(self):
        gradle = """android {
    signingConfigs { debug { storeFile file('debug.keystore') } }
    buildTypes {
        release {
            signingConfig signingConfigs.debug
        }
    }
}
"""
        def lines(eas):
            files = {"android/app/build.gradle": "apply plugin: 'com.android.application'\n" + gradle,
                     "android/app/src/main/AndroidManifest.xml": MANIFEST, "package.json": "{}"}
            if eas is not None:
                files["eas.json"] = json.dumps(eas)
            return self.lines("AND-077", files)
        self.assertEqual(lines({"build": {"production": {"channel": "production"}}}), [])
        self.assertEqual(lines({"build": {"production": {"withoutCredentials": True}}}), [6])
        self.assertEqual(lines({"build": {"development": {"developmentClient": True}}}), [6])
        self.assertEqual(lines(None), [6])

    def test_nfc_through_a_library(self):
        entitlements = PLIST % ("<key>com.apple.developer.nfc.readersession.formats</key><array><string>TAG</string>"
                                "</array>")
        project = {"App/App.entitlements": entitlements, "App/Info.plist": PLIST % ""}
        for use in ("import YubiKit\n", "let r = try await reader.scanNfcMdocReader(x)\n"):
            self.assertEqual(self.found("IOS-039", dict(project, **{"App/A.swift": use})), [], use)
        self.assertEqual(len(self.found("IOS-039", dict(project, **{"App/A.swift": "import UIKit\n"}))), 1)

    def test_a_minimum_build_and_an_attestation(self):
        app = {"App.xcodeproj/project.pbxproj": '// !$*UTF8*$!\n{ isa = PBXNativeTarget; name = App; '
                                                'productType = "com.apple.product-type.application"; }\n'}

        def count(rule, code):
            return len(self.found(rule, dict(app, **{"App/A.swift": "import UIKit\n" + code})))
        self.assertEqual(count("XPL-040", "let required = current < release.minimumSupportedBuild\n"), 0)
        self.assertEqual(count("XPL-021", "let a = DeviceCheck.generateAttestation(secureArea)\n"), 0)
        self.assertEqual(count("XPL-040", "let minimumSupportedWidth = 3\n"), 1)
        self.assertEqual(count("XPL-021", "import DeviceCheck\n"), 1)

    def test_native_code_of_a_desktop_app(self):
        code = """void a(void) {
    nw_endpoint_t endpoint = nw_endpoint_create_host("telemetry.example.com", "9000");
    nw_connection_create(endpoint, nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NULL));
}
"""
        files = {"settings.gradle.kts": 'include(":app")\ninclude(":desktop")\n',
                 "app/build.gradle.kts": 'plugins { id("com.android.application") }\n',
                 "app/src/main/AndroidManifest.xml": MANIFEST,
                 "desktop/build.gradle.kts": 'plugins { kotlin("jvm") }\ncompose.desktop { application { } }\n',
                 "ios/App/Info.plist": PLIST % ""}
        got = self.found("IOS-044", dict(files, **{"desktop/src/main/c/a.m": code}))
        self.assertEqual({f.scope for f in got}, {"unshipped"})
        got = self.found("IOS-044", dict(files, **{"ios/App/a.m": code}))
        self.assertEqual({f.scope for f in got}, {"main"})
        # The same module also builds for Android.
        files["desktop/build.gradle.kts"] = "kotlin { androidTarget() }\ncompose.desktop { application { } }\n"
        got = self.found("IOS-044", dict(files, **{"desktop/src/main/c/a.m": code}))
        self.assertEqual({f.scope for f in got}, {"main"})


if __name__ == "__main__":
    unittest.main()
