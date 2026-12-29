# SPDX-License-Identifier: Apache-2.0
"""Crafted files from the 0.5.0 code review: each one made a rule quadratic (or crash) before its fix.

A repository masaudit scans can't be trusted, so a 200 KB file built to hit a rule's worst case must still
scan in a few seconds. Each case names the rule, the files, and what the review measured before the fix.
"""

import os
import shutil
import tempfile
import time
import unittest
from functools import partial

import helpers  # sets sys.path
from masaudit import detect, engine, profile, safety
from masaudit.model import Project

N = 200_000
K = "app/src/main/java/a/A.kt"
MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">'
            '<application/></manifest>')


def rep(unit: str) -> str:
    return unit * (N // len(unit))


CASES = [  # (rule, files, Android project, time before the fix)
    ("AND-073", {K: "fun f() {\nval s = SSLSocketFactory.getDefault().createSocket(h, 443)\ns.startHandshake()\n}\n"
                    "val x = verify" + "Host" * (N // 4) + "\n"}, True, "32 s"),
    ("AND-076", {"app/src/main/res/layout/a.xml": rep("<EditText ")}, True, "1.1 s"),
    ("XPL-033", {"app/src/main/res/layout/a.xml": rep("<EditText ")}, True, "about 4 s; 19.7 s at 1 MB"),
    ("AND-046", {K: "val p = Button(c).apply { filterTouchesWhenObscured = true }\n",
                 "app/src/main/res/layout/a.xml": rep("<Button ")}, True, "slow"),
    ("AND-046", {K: "val p = Button(c).apply { filterTouchesWhenObscured = true }\n",
                 "app/src/main/res/layout/a.xml": '<Button android:text="@string/a"/>',
                 "app/src/main/res/values/strings.xml": rep('<string name="a" ')}, True, "slow"),
    ("AND-020", {K: "class P {\nval qb = SQLiteQueryBuilder()\noverride fun query(u: Uri, p: X, " + "a" * 40_000
                    + "!, d: X, e: X): Cursor? {\nreturn qb.query(db)\n}\n}\n"}, True, "15 s"),
    ("AND-020", {K: "val cols = " + " + ".join(f"KEY_COLUMN_NAME_{i}" for i in range(40)) + " + x\n"
                    + 'fun f() { db.rawQuery("SELECT * FROM t WHERE a=" + cols, null) }\n'}, True, "never finished"),
    ("AND-020", {"app/src/main/java/A.java": "class A{long getId(){return 1;}" * (N // 40)
                    + 'void f(){' + 'db.rawQuery("SELECT * FROM t WHERE a=" + a.getId(), null);' * 200 + "}A a;"}, True,
     "0.9 s; 4.3 s on a CI runner"),
    ("AND-020", {"app/src/main/java/A.java": "class A{long getId(){" * (N // 40)
                    + 'db.rawQuery("SELECT * FROM t WHERE a=" + getKey(), null);' * 200}, True, "new"),
    ("AND-020", {K: 'fun f() { db.rawQuery("SELECT ' + "${a" * (N // 3) + '", null) }\n'}, True, "new"),
    ("AND-020", {K: 'fun f() { db.rawQuery("SELECT * FROM t WHERE a=\'${a.joinToString("\n' * (N // 60)}, True, "new"),
    ("AND-020", {K: 'fun f(ids: List<UUID>) { db.rawQuery("SELECT * FROM ' + "a, " * (N // 3) + "'${ids.joinToString()}'"
                    + '\", null) }\n'}, True, "new"),
    ("AND-020", {K: 'fun f() { db.rawQuery("SELECT 1 ' + "".join(f"${{a{i}}}" for i in range(N // 10)) + '", null) }\n'},
     True, "new"),
    ("AND-020", {K: "class A(" * (N // 40) + "{\n" + 'db.rawQuery("SELECT * FROM t WHERE a=" + getId(), null)\n' * 200},
     True, "new"),
    ("AND-074", {K: "val b = KeyGenParameterSpec.Builder(a, 1).setUserAuthenticationRequired(true)"
                    ".setUserAuthenticationValidityDurationSeconds(" + "9" * 5000 + ")\n"}, True, "ValueError"),
    ("XPL-009", {K: "".join(f'val a{i} = "http://"\n' for i in range(N // 18))
                    + "".join(f"val u{i} = a{i} + host\n" for i in range(200))}, True, "19.7 s"),
    ("XPL-010", {K: "fun f() {\n" + rep("user.a" + "token" * 400 + "\n" + "println(user)\n" * 140) + "}\n"}, True,
     "19 s"),
    # Card data (0.9.0): wrapped loggers, labels before a value, masking calls around it, one long identifier.
    ("XPL-010", {K: "// emv\n" + rep("LogUtil.e(TAG, \"pan: \" + a(b(c(pan, ") + rep("PosLogger.e(")}, True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("Log.e(t, \"card no: ${" + "card.no" * 40 + "} $track2\")\n")}, True, "new"),
    ("XPL-010", {K: "// emv\nval x = " + "Log" * (N // 3) + "\nval y = " + "track2Pan" * (N // 9) + "\n"}, True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("println(mask(cardNumber, ")}, True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("Napier.e { \"pan: \" + a(b(c(pan, ") + rep("Logger.e {")}, True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("fun Logger.e(") + rep("Timber.tag(") + rep("AppLog.d(pan) {")}, True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("AppLog.d(TAG, \"pan: \" + pan)\n"),
                 "app/src/main/java/a/AppLog.kt": "object AppLog {\n" + rep("fun d(a: String) { if (BuildConfig.DEBUG) Log.d(a, ")},
     True, "new"),
    ("XPL-010", {K: "// emv\n" + rep("Log.d(t, \"pan:\" + pan[")}, True, "new"),
    ("XPL-010", {"ios/App/A.swift": rep("logger.info(\"\\(token, privacy: .public) ")}, False, "new"),
    ("XPL-010", {"ios/App/A.swift": rep("a.log(\\(\\(token,") + "x, privacy: .public)"}, False, "new"),
    ("XPL-010", {"ios/App/A.swift": rep("AppLog.d(\"\\(password)\")\n"),
                 "ios/App/AppLog.swift": "enum AppLog {\n" + rep("#if DEBUG\nprint(a)\n")}, False, "new"),
    ("XPL-010", {K: "// emv\n" + rep("aLog.d(\n" * 40 + ('"' + "$a" * 20 + '"') * 5 + ")" * 40 + "\n")}, True, "5.0 s"),
    ("XPL-010", {K: "// emv\n" + rep("println(\n" * 50 + "!pan" * 48 + ")" * 50 + "\n")}, True, "2.5 s"),
    ("XPL-050", {K: "// emv\n@Entity\n" + rep("data class A(val cvv: String, ")}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep("@Entity class A { val track2: String\n")}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep('val c = "CREATE TABLE t (" + COL_CVV + ')}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep('prefs.edit().putString("cvv", ')}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep("File(d).writeText(track2 + ")}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep("@DatabaseField(") + rep("@ColumnInfo ")}, True, "new"),
    ("XPL-050", {K: "// emv\n" + rep("@Entity ") + "\nval cvv = 1\n"}, True, "new"),
    ("XPL-050", {K: "val cvv = 1\n" + rep("class A : RealmObject { ")}, True, "new"),
    ("XPL-050", {"ios/A.swift": "// emv\nlet cvv = 1\n" + rep("SecItemAdd(q as CFDictionary, ")}, False, "new"),
    ("XPL-050", {"ios/A.swift": "// emv\nlet cvv = 1\n" + rep("q[kSecAttrAccount as String] = [\nSecItemAdd(q, nil)\n")}, False, "new"),
    ("XPL-051", {K: "// emv\n" + rep('prefs.edit().putString("card_number", ')}, True, "new"),
    ("XPL-051", {K: "// emv\n" + rep("File(d).writeText(cardNumber + ")}, True, "new"),
    ("XPL-051", {K: "val pan: String\n" + rep('"card')}, True, "new"),
    ("XPL-051", {K: "val pan: String\nval cardNumber = " + rep("credit_")}, True, "new"),
    ("XPL-050", {K: rep('val o = "$cvv"; f.writeText(o); ')}, True, "new"),
    ("XPL-050", {"App/A.swift": rep("@Model class A{ var cvv:")}, True, "new"),
    ("XPL-050", {"App/A.swift": rep("cvv.write(to:mask(cvv+")}, True, "new"),
    ("XPL-050", {"App/A.m": "int cvv;\n" + rep("@interface A : RLMObject\n")}, True, "new"),
    ("XPL-050", {"lib/a.dart": rep("f.writeAsString(cvv ")}, True, "new"),
    ("XPL-050", {K: "val a = " + "try  " * 60 + ";\nval cvv = 1\n"}, True, "never ended"),
    ("XPL-050", {K: "a" + " " * N + ";\n@Entity class A" + " " * N + ";\nval cvv = 1\n"}, True, "over 60 s"),
    ("XPL-050", {"App/A.swift": "defaults" + " " * N + ";\nvar cvv = 1\n"}, True, "over 60 s"),
    ("XPL-050", {"assets/a.sql": rep("/*")}, True, "new"),
    ("XPL-050", {"assets/a.sql": rep("'") + rep("--") + rep("create table a (cvv ")}, True, "new"),
    ("XPL-044", {K: rep("f.writeText(")}, True, "27 s"),
    ("XPL-044", {"lib/a.dart": rep("f.writeAsString(token ")}, True, "32 s"),
    ("XPL-011", {K: "".join(f'fun f{i}(k: ByteArray) {{ SecretKeySpec(k, "AES") }}\n' for i in range(N // 50))}, True,
     "6.4 s"),
    ("XPL-015", {K: "".join(f"fun k{i}(p: CharArray, s: ByteArray, n: Int) {{ PBEKeySpec(p, s, n, 256) }}\n"
                            for i in range(N // 75))}, True, "11.7 s"),
    ("XPL-016", {K: "".join(f"fun k{i}(p: CharArray, s: ByteArray, n: Int) {{ PBEKeySpec(p, s, n, 256) }}\n"
                            for i in range(N // 75))}, True, "9.3 s"),
    ("XPL-031", {"App/User.swift": "import RealmSwift\nclass User: Object {\n" + rep("@a\n") + "}\n"}, False, "94 s"),
    ("XPL-031", {"App/User.m": "#import <Realm/Realm.h>\n@interface User : RLMObject\n@property " + "a" * N
                 + "\n@end\n"}, False, "over 120 s"),
    ("XPL-031", {"App/Model.xcdatamodeld/Model.xcdatamodel/contents": rep("<entity>"),
                 "App/A.swift": "let u = User(context: c)\n"}, False, "10.6 s"),
    ("XPL-031", {"App/Model.xcdatamodeld/Model.xcdatamodel/contents":
                 '<entity name="User"><attribute ' + rep('name="a" ') + "</entity>",
                 "App/A.swift": "let u = User(context: c)\n"}, False, "2.5 s"),
    # Found by the 0.12.1 audit and fuzz/slow_inputs.py: openers that never close, blank lines before an import.
    ("CI-012", {"AGENTS.md": rep("<!--")}, True, "over 50 s"),
    ("CI-012", {"AGENTS.md": rep("[//]: # (a\n")}, True, "new"),
    ("AND-076", {"app/src/main/res/layout/a.xml": "<EditText/>" + rep("<!-- ")}, True, "over 30 s"),
    ("AND-020", {K: rep("{") + 'fun f() { db.rawQuery("SELECT * FROM t WHERE a=" + a, null) }\n' * 20}, True, "over 7 s"),
    ("IOS-009", {"App/A.swift": "KeychainAccess" + rep(" \n") + " x"}, False, "over 60 s"),
    ("IOS-022", {"App/A.swift": "FLEX" + rep("\n")}, False, "over 7 s"),
    ("XPL-031", {K: "@Entity " + rep("class A ")}, True, "over 7 s"),
    ("XPL-010", {K: "fun f(password: String) {\n" + rep('val a = "$password"\n') + "Log.d(t, a)\n" * 200 + "}\n"}, True, "new"),
    ("XPL-010", {K: rep("if (BuildConfig.DEBUG) ") + "Log.d(t, password)\n"}, True, "new"),
    ("XPL-010", {K: "fun f() {\n" + rep("if (!BuildConfig.DEBUG) { return }\nLog.d(t, password)\n") + "}\n"}, True, "new"),
    ("XPL-010", {K: "fun f() {\nif (" + rep("!(") + "BuildConfig.DEBUG)\nLog.d(t, password)\n}\n"}, True, "new"),
    ("XPL-010", {K: "fun f() {\nif (a) b\n" + rep("else if (!BuildConfig.DEBUG) a\n") + "Log.d(t, password)\n}\n"}, True, "new"),
    ("XPL-003", {K: rep('val PASSWORD = "a')}, True, "new"),
    ("IOS-009", {"App/A.swift": "func f() {\n" + rep("[kSecClass: a, kSecAttrAccessible: kSecAttrAccessibleWhenUnlocked]\n") + "}\n"}, False, "new"),
    ("IOS-009", {"App/A.swift": "".join(f"func f{i}() {{ [kSecClass: a, kSecAttrAccessible: kSecAttrAccessibleWhenUnlocked] }}\n" for i in range(N // 90))},
     False, "new"),
    ("IOS-009", {"App/A.swift": rep("[") + "kSecAttrAccessibleWhenUnlocked\n" * 2000}, False, "new"),
    ("IOS-012", {"App/A.swift": "let p = [.biometryCurrentSet]\n" + "".join(
        f"c{i}.evaluatePolicy(.a, localizedReason: r)\nf(c{i} )\n" for i in range(N // 60)),
        "App/B.swift": ".authenticationContext(c)"}, False, "new"),
    ("XPL-009", {K: "".join(f'private const val A{i} = "http://a{i}.com/x"\n' for i in range(N // 45))}, True, "new"),
    ("AND-025", {K: "import androidx.biometric.BiometricPrompt\n" + rep("p.authenticate(i, c) ?: p.authenticate(i)\n")},
     True, "new"),
    ("CI-003", {".github/workflows/a.yml": "on: pull_request_target\njobs:\n  a:\n    steps:\n" + rep(
        "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n          path: pr\n"
        "      - run: npm ci\n")}, False, "new"),
    # AI coding-agent files: commands that nearly run a download, quotes that never close, and nested settings.
    ("CI-015", {".claude/skills/a/a.sh": rep("curl a ")}, True, "new"),
    ("CI-015", {".claude/skills/a/a.sh": rep("curl " + "x" * 250 + " | sudo -a -a -a -a ")}, True, "new"),
    ("CI-015", {".claude/skills/a/a.sh": rep("curl | A=a A=a A=a A=a A=a ")}, True, "new"),
    ("CI-015", {".claude/skills/a/a.sh": rep('curl a | sh "')}, True, "new"),
    ("CI-015", {".claude/skills/a/a.sh": rep("curl a \\\n")}, True, "new"),
    ("CI-015", {".claude/skills/a/a.py": rep("eval(") + "\n" + rep("exec(fetch ")}, True, "new"),
    ("CI-015", {".claude/skills/a/a.sh": " " * N + "curl a | sh"}, True, "new"),
    ("CI-016", {".claude/skills/a/SKILL.md": rep("`curl a | sh` ")}, True, "new"),
    ("CI-016", {".claude/skills/a/SKILL.md": rep("curl a | sh\n") + "```"}, True, "new"),
    ("CI-016", {".claude/skills/a/SKILL.md": "```\n" + rep("curl a | sh\n")}, True, "new"),
    ("CI-016", {".claude/skills/a/SKILL.md": rep("`") + "\n" + rep("``` ") + "\n" + rep("`a``b")}, True, "new"),
    ("CI-013", {".claude/skills/a/SKILL.md": "---\nallowed-tools: " + rep("Bash(") + "\n---\n"}, True, "new"),
    ("CI-013", {".claude/skills/a/SKILL.md": rep("---\n")}, True, "new"),
    ("CI-014", {".codex/config.toml": "[mcp_servers.a]\n" + rep("a = [\n")}, True, "new"),
    ("CI-014", {".codex/config.toml": "[mcp_servers.a]\na = [" + rep('"\\"')}, True, "new"),
    ("CI-010", {".codex/config.toml": rep("[mcp_servers.a.env]\nTOKEN = 'a1b2c3d4e5f6a7'\n")}, True, "new"),
    ("CI-009", {".codex/config.toml": "".join(f"[mcp_servers.a{i}]\ncommand = 'npx b'\n" for i in range(N // 40))},
     True, "new"),
    ("CI-014", {".claude/settings.json": '{"hooks":' + "[" * 900 + "]" * 900 + "}"}, True, "new"),
    ("CI-014", {".claude/settings.json": '{"hooks":{"a":[' + ",".join(['{"command":"curl a | sh"}'] * (N // 30)) + "]}}"},
     True, "new"),
    ("CI-017", {".mcp.json": '{"mcpServers":{' + ",".join(f'"a{i}":{{"url":"http://a.b"}}' for i in range(N // 30)) + "}}"},
     True, "new"),
    # Certificate checks turned off by a library, or by a catch that carries on (0.13.0).
    ("IOS-004", {"App/A.swift": "import Alamofire\n" + rep('let a = ["b": DisabledTrustEvaluator()]\n')}, False, "new"),
    ("IOS-004", {"App/A.swift": rep("sec_protocol_options_set_verify_block(o, { a, b, c in c(true)")}, False, "new"),
    ("IOS-004", {"App/A.swift": rep("func f() { x.certificateVerification = .none }\n")}, False, "new"),
    ("IOS-004", {"App/A.swift": "func f(didReceive c: URLAuthenticationChallenge) {\n" + rep("SecTrustEvaluateWithError(t, &e)\n")
                 + "URLCredential(trust: t); x(.useCredential)\n}\n"}, False, "new"),
    ("AND-005", {K: rep("fun checkServerTrusted(a: B) { try { ")}, True, "new"),
    ("AND-005", {K: "fun checkServerTrusted(a: B) { " + rep("Log.d(a, b); ") + "x() }\n"}, True, "new"),
    ("AND-005", {K: rep("fun checkServerTrusted(a: B) { Log.d(")}, True, "new"),
    ("AND-005", {K: rep("HostnameVerifier { a, b -> Log.d(")}, True, "new"),
    ("AND-004", {K: rep("fun onReceivedSslError(a: B) ")}, True, "new"),
    ("FLT-001", {"pubspec.yaml": "name: a\n", "lib/a.dart": rep("onBadCertificate: (c) { print(a); ")}, False, "new"),
    ("FLT-001", {"pubspec.yaml": "name: a\n", "lib/a.dart": rep("onBadCertificate: (c) => true, ")}, False, "new"),
    # Secrets in bundled files, and keys that reach a cipher through a name.
    ("XPL-001", {"app/src/main/assets/a.json": rep('"eyJhbGciOiJIUzI1NiJ9.eyJhbGciOiJIUzI1NiJ9.')}, True, "new"),
    ("XPL-001", {"app/src/main/assets/a.json": "eyJ" + "a" * N}, True, "new"),
    ("XPL-001", {K: rep('val a = "postgres://a:')}, True, "new"),
    ("XPL-001", {K: rep("SG.aaaaaaaaaaaaaaaaaaaa")}, True, "new"),
    ("XPL-001", {"App/Info.plist": "<plist>" + rep("$(A)") + "</plist>",
                 "App/a.xcconfig": "".join(f"K{i} = 1\n" for i in range(20_000))}, False, "new"),
    ("XPL-001", {"pubspec.yaml": rep("    - a/")}, False, "new"),
    ("XPL-003", {"app/build.gradle": rep('buildConfigField "String", "A_SECRET", "')}, True, "new"),
    ("XPL-011", {K: rep("SecretKeySpec(A.KEY.toByteArray(), ")}, True, "new"),
    ("XPL-011", {K: "".join(f'val key{i} = "aaaaaaaa{i}"\nval b{i} = SecretKeySpec(key{i}, "AES")\n' for i in range(4000))}, True,
     "new"),
    ("XPL-011", {K: 'const val KEY = "q8Zt5vLp2XwRk9Nd"\n' + rep("fun f(a: B) = SecretKeySpec(KEY.toByteArray())\n")}, True, "new"),
    ("XPL-011", {"App/A.m": rep("CCCrypt(a, b, c, (((((((((((")}, False, "new"),
    ("XPL-011", {"lib/a.dart": rep("openDatabase(a, password")}, False, "new"),
    ("XPL-055", {"build.gradle": rep("maven { url ")}, True, "new"),
    ("XPL-055", {"build.gradle": rep("maven(\n")}, True, "new"),
    ("XPL-055", {"build.gradle": rep('maven { url "http://a')}, True, "new"),
    ("XPL-055", {"Package.swift": rep('.package(name: "a", ')}, False, "new"),
    ("XPL-055", {"Podfile": rep("source ") + rep(":git => 'http://a.com'\n")}, False, "new"),
    ("XPL-055", {"pubspec.yaml": rep(" ") + rep("  url: http://a.com\n") + rep(" # ")}, False, "new"),
    ("XPL-056", {K: "// replay\nval replay = 1\n" + rep("maskAllText = false\n")}, True, "new"),
    ("XPL-056", {K: "val replay = 1\n" + rep("autoMaskedViews = setOf<")}, True, "new"),
    # Round 8's checks: a helper that judges certificates, a WebView without a page, text that is only compared.
    ("IOS-004", {"App/A.swift": "func f(didReceive c: URLAuthenticationChallenge) {\n"
                 + "".join(f"if a{i}(challenge) {{ d(.useCredential, URLCredential(trust: t)) }}\n" for i in range(N // 65))
                 + "d(.performDefaultHandling, nil)\n}\n"
                 + "".join(f"func a{i}(x: Int) {{ }}\n" for i in range(N // 25))}, False, "new"),
    ("IOS-004", {"App/A.swift": "func f(didReceive c: URLAuthenticationChallenge) {\n" + rep("if ") + "a" * N
                 + "\nd(.useCredential, URLCredential(trust: t)); d(.performDefaultHandling, nil)\n}\n"}, False, "new"),
    ("IOS-004", {"App/A.swift": "func f(didReceive c: URLAuthenticationChallenge) {\n" + rep("if " + "a" * 78 + "\n")
                 + "d(.useCredential, URLCredential(trust: t)); d(.performDefaultHandling, nil)\n}\n"}, False, "new"),
    ("AND-012", {K: "".join(f'val w{i} = WebView(c)\nw{i}.addJavascriptInterface(o, "x")\n' for i in range(N // 55))},
     True, "new"),
    ("AND-012", {K: rep('w.addJavascriptInterface(o, "x")\n') + rep("= a ")}, True, "new"),
    ("AND-030", {K: "fun f() {\nHttpLoggingInterceptor()\n" + rep("if (!BuildConfig.DEBUG && a)\n")
                 + rep("x.level = Level.BODY\n") + "}\n"}, True, "new"),
    ("XPL-009", {K: rep('a.contains("http://b.c/d")\n')}, True, "new"),
    ("XPL-009", {K: rep('h["Referer"] = "http://b.c/d"; ')}, True, "new"),
    ("XPL-043", {K: rep('if ("abcde".equals(getPasscode())) { clear')}, True, "new"),
    ("XPL-045", {K: rep("tokenFetchFetch = System.currentTimeMillis()\n")}, True, "new"),
    ("XPL-040", {K: rep("min_supported_build_")}, True, "new"),
]


class CraftedInputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, rule_id, files, android):
        root = tempfile.mkdtemp(dir=self.tmp)
        if android:
            files = dict({"app/src/main/AndroidManifest.xml": MANIFEST}, **files)
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        found = safety.walk(root)
        project = Project(root=root, platforms=detect.platforms(found, root) or ["ios"], files=found)
        rule = next(r for r in engine.load_rules() if r.id == rule_id)
        start = time.monotonic()
        engine.run(project, [rule], profile.make("banking", "flag"))
        return time.monotonic() - start

    def test_crafted_files_scan_fast(self):
        for rule_id, files, android, before in CASES:
            with self.subTest(rule=rule_id, before=before):
                helpers.assert_fast(self, partial(self._run, rule_id, files, android), 3.0)


if __name__ == "__main__":
    unittest.main()
