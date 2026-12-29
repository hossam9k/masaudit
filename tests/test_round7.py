# SPDX-License-Identifier: Apache-2.0
"""False alarms from benchmark round 7 (docs/benchmark.md), each beside the weakness it must still find."""

import os
import shutil
import tempfile
import unittest

from helpers import scan_dir
from masaudit import detect

JAVA = "app/src/main/java/com/acme/"
MANIFEST = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>%s</application></manifest>'


class Round7(unittest.TestCase):
    def lines(self, rule, files):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for path, text in files.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(text)
        return [f.location.line for f in scan_dir(root, {rule})]

    def test_a_namespace_or_link_relation_is_not_fetched(self):
        code = """class A {
    private static final String TAG_NAMESPACE =
            "http://www.acme.org/xforms/encrypted";
    static final String LIST =
            "http://files.acme.org/list.json";
}
"""
        self.assertEqual(self.lines("XPL-009", {JAVA + "A.java": code}), [5])
        self.assertEqual(self.lines("XPL-009", {JAVA + "WebFingerRel.kt": """enum class WebFingerRel(val uri: String) {
    SERVER("http://webfinger.acme.org/rel/server-instance")
}
"""}), [])

    def test_a_key_in_encrypted_preferences(self):
        code = """class A @Inject constructor(%sprivate val prefs: SharedPreferences) {
    fun passphrase(): ByteArray {
        val key = KeyGenerator.getInstance("AES").generateKey().encoded
        prefs.edit().putString("p", String(key, ISO_8859_1)).apply()
        return key
    }
}
"""
        self.assertEqual(self.lines("XPL-026", {JAVA + "A.kt": code % "@PreferencesMode(Encrypted) "}), [])
        self.assertEqual(self.lines("XPL-026", {JAVA + "A.kt": code % ""}), [3])

    def test_git_crypt(self):
        def found(attributes, *paths):
            return len(self.lines("CI-006", dict({p: "x" for p in paths}, **{".gitattributes": attributes})))
        crypt = "# keys\nios/keys/* filter=git-crypt diff=git-crypt\n*.jks filter=git-crypt diff=git-crypt\n"
        self.assertEqual(found(crypt, "ios/keys/dist.p12", "android/release.jks"), 0)
        self.assertEqual(found(crypt, "ios/dist.p12", "ios/keys/old/dist.p12"), 2)
        self.assertEqual(found(crypt + "*.jks !filter !diff\n", "android/release.jks"), 1)
        self.assertEqual(found("*.p12 filter=lfs diff=lfs\n", "ios/dist.p12"), 1)
        self.assertEqual(found("ios/** filter=crypt\n", "ios/keys/dist.p12"), 0)

    def test_state_the_app_saved_itself(self):
        code = """public class A extends Activity {
    protected void %s(Bundle state) {
        items = (HashSet<Long>) state.getSerializable("items");
    }
}
"""
        manifest = MANIFEST % '<activity android:name=".A" android:exported="true"/>'
        for name, want in (("onRestoreInstanceState", []), ("open", [3])):
            self.assertEqual(self.lines("AND-065", {JAVA + "A.java": code % name,
                                                    "app/src/main/AndroidManifest.xml": manifest}), want)

    PACKAGE = {"package.json": '{"dependencies": {"react-native": "0.85.0", "redux-logger": "3.0.6"}}'}

    def test_a_logger_with_a_development_predicate(self):
        code = """import { createLogger } from "redux-logger";
const isLocal = %s;
const logger = createLogger({ predicate: (): boolean => isLocal, collapsed: true });
export const store = createStore(reducers, applyMiddleware(saga, logger));
"""
        for value, want in (("isDevEnv && !!navigator.userAgent", []), ("__DEV__", []), ("__DEV__ || flag", [4]),
                            ("settings.verbose", [4])):
            self.assertEqual(self.lines("RN-003", dict(self.PACKAGE, **{"src/store.ts": code % value})), want, value)

    def test_a_kind_of_credential_is_not_a_password(self):
        code = 'if (analyticsCredential === "CARD_V2") {\n  track();\n}\nif (password === "ADMIN_1") {\n  open();\n}\n'
        self.assertEqual(self.lines("XPL-043", dict(self.PACKAGE, **{"src/a.ts": code})), [4])

    def test_a_library_from_a_convention_plugin(self):
        build = 'plugins {\n id("com.acme.android-%s-config")\n}\nandroid { buildTypes { release {\n isMinifyEnabled = false\n} } }\n'
        self.assertEqual(self.lines("AND-027", {"features/build.gradle.kts": build % "lib"}), [])
        self.assertEqual(self.lines("AND-027", {"features/build.gradle.kts": build % "libs"}), [5])

    def test_a_minimum_version_or_a_lock_check_in_the_code(self):
        plist = {"App.xcodeproj/project.pbxproj":
                 "isa = PBXNativeTarget;\nname = App;\n"
                 'productType = "com.apple.product-type.application";\n'}
        swift = "func ok() -> Bool { service.currentVersion >= info.%s }\n"
        self.assertEqual(self.lines("XPL-040", dict(plist, **{"App/A.swift": swift % "minimumVersion"})), [])
        self.assertEqual(len(self.lines("XPL-040", dict(plist, **{"App/A.swift": swift % "otherVersion"}))), 1)
        app = dict(self.PACKAGE, **{"app.json": '{"expo": {"name": "a", "android": {"package": "com.acme"}}}'})
        self.assertEqual(self.lines("XPL-028", dict(app, **{"src/a.ts": "if (await isScreenLockSet()) { go(); }"})), [])
        self.assertEqual(len(self.lines("XPL-028", dict(app, **{"src/a.ts": "go();"}))), 1)

    def test_digits_only_segments(self):
        code = """class P : ContentProvider() {
    val matcher = UriMatcher(-1).apply { addURI("a", "file/%s", 1) }
    override fun query(uri: Uri): Cursor {
        val folder = uri.pathSegments[1]
        builder.appendWhere("parent=" + folder)
        builder.appendWhere("_id=" + uri.pathSegments[1])
    }
}
"""
        self.assertEqual(self.lines("AND-020", {JAVA + "P.kt": code % "#"}), [])
        self.assertEqual(self.lines("AND-020", {JAVA + "P.kt": code % "*"}), [5, 6])

    def test_where_a_file_ships(self):
        for path, scope in (
                ("app/src/qa/AndroidManifest.xml", "debug"),
                ("app/src/integration/res/xml/network_security_config.xml", "debug"),
                ("app/src/stagingDebug/java/com/acme/A.kt", "debug"),
                ("src/integration/api.ts", "main"),
                ("src/staging/index.ts", "main"),
                ("app/src/production/res/xml/network_security_config.xml", "main"),
                ("App/Properties/AcmeIntegration-Info.plist", "debug"),
                ("App/Properties/Info-Staging.plist", "debug"),
                ("App/Properties/Acme-Info.plist", "main"),
                ("App/Properties/Info.plist", "main"),
                ("apps/dev-api-server/src/config.ts", "test"),
                ("apps/server/src/config.ts", "main"),
                ("Projects/Codegen/Sources/Codegen/Script.swift", "build-script"),
                ("Projects/Core/Sources/Codegen.swift", "main")):
            self.assertEqual(detect.scope_of(path), scope, path)


if __name__ == "__main__":
    unittest.main()
