# SPDX-License-Identifier: Apache-2.0
"""Weaknesses a crafted-app audit found missing: look-alike host checks, SQL outside Android's rawQuery, provider file
paths, intent: links, web page permissions, and code from another package. The fixtures hold the plain cases; this
file holds the levels, the words of a finding, and the time a crafted file takes."""

import os
import shutil
import tempfile
import time
import unittest

from helpers import assert_fast, scan_dir

JAVA = "app/src/main/java/com/bank/"
REPEATS = 20_000
MAX_BYTES = 2_000_000             # a bigger file is skipped, which would prove nothing
LIMIT = 2.0


class Missed(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def scan(self, rule, **files):
        for path, text in files.items():
            path = os.path.join(self.root, path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        return scan_dir(self.root, {rule})

    def scan_one(self, rule, path, text):
        return self.scan(rule, **{path: text})

    def assert_quick(self, rule, path, text):
        start = time.perf_counter()
        self.scan_one(rule, path, text)
        assert_fast(self, time.perf_counter() - start, LIMIT)


MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.bank">
    %s
    <application />
</manifest>
"""
CHROME_CLIENT = """class HelpClient : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) {
        %s
    }
}
"""


class HostChecks(Missed):
    def activity(self, check):
        return self.scan_one("AND-014", JAVA + "Help.kt", f"""class Help : Activity() {{
    override fun onCreate(state: Bundle?) {{
        val uri = intent.data ?: return
        if ({check}) webView.loadUrl(uri.toString())
    }}
}}
""")

    def test_names_a_domain_that_passes(self):
        [suffix] = self.activity('uri.host?.endsWith("bank.com") == true')
        self.assertIn("evilbank.com", suffix.message)
        [part] = self.activity('uri.host.orEmpty().contains("bank.com")')
        self.assertIn("bank.com.evil.example", part.message)

    def test_a_dotted_suffix_or_an_exact_host_is_a_check(self):
        for check in ('uri.host == "bank.com" || uri.host?.endsWith(".bank.com") == true',
                      'uri.host?.endsWith(".bank.com") == true', 'uri.host in hosts',
                      'hosts.any { uri.host == it || uri.host!!.endsWith("." + it) }', 'uri.host == "www.bank.com"',
                      'uri.host?.endsWith("www.bank.com") == true'):       # only bank.com's owner can register that
            with self.subTest(check=check):
                self.assertEqual(self.activity(check), [])


class SqlValues(Missed):
    def swift(self, query, params="name: String"):
        return self.scan_one("XPL-053", "App/Store.swift",
                             f"import SQLite3\nfunc find({params}) {{\n    sqlite3_exec(db, {query}, nil, nil, nil)\n}}\n")

    def test_text_in_a_value_position(self):
        for query in (r'''"SELECT * FROM a WHERE name = '\(name)'"''', r'''"SELECT * FROM a WHERE name = '" + name + "'"''',
                      r'''"INSERT INTO a VALUES (1, \(name))"'''):
            with self.subTest(query=query):
                self.assertEqual(len(self.swift(query)), 1)

    def test_numbers_constants_and_identifiers_are_quiet(self):
        for query, params in ((r'"SELECT * FROM a WHERE id = \(key)"', "key: Int64"),
                              (r'"SELECT * FROM \(name)"', "name: String"),
                              (r'"SELECT * FROM a ORDER BY \(name)"', "name: String"),
                              (r'"SELECT * FROM a WHERE kind = \(Kind.saved.rawValue)"', "name: String"),
                              (r'"SELECT * FROM a WHERE total > \(names.count)"', "names: [String]"),
                              (r'"SELECT * FROM a WHERE seen = \(on ? 1 : 0)"', "on: Bool")):
            with self.subTest(query=query):
                self.assertEqual(self.swift(query, params), [])

    def test_appended_text_is_followed(self):
        self.assertEqual(len(self.scan_one("XPL-053", "lib/store.dart", """import 'package:sqflite/sqflite.dart';
Future<void> find(Database db, String name) async {
  var sql = 'SELECT * FROM accounts';
  sql += " WHERE name = '$name'";
  await db.rawQuery(sql);
}
""")), 1)

    def test_a_uri_segment_limited_to_digits_is_a_number(self):
        provider = """class P : ContentProvider() {
    private val matcher = UriMatcher(NO_MATCH).apply { addURI("com.bank", "a/%s", 1) }
    override fun delete(uri: Uri, s: String?, a: Array<String>?) =
        helper.writableDatabase.delete("a", "_id=" + uri.lastPathSegment, null)
}
"""
        self.assertEqual(self.scan_one("AND-020", JAVA + "P.kt", provider % "#"), [])
        self.assertEqual(len(self.scan_one("AND-020", JAVA + "P.kt", provider % "*")), 1)


    def test_a_choice_between_two_numbers_is_a_number(self):
        self.assertEqual(self.scan_one("AND-020", JAVA + "S.java", """class S { SQLiteDatabase db;
    void f(long id, boolean seen) { db.delete("t", "_id = " + id + " AND seen = " + (seen ? 1 : 0), null); }
}
"""), [])

    ROOM = """import androidx.sqlite.db.SimpleSQLiteQuery
enum class Sync { DONE, PENDING }
abstract class Dao {
    fun mark(ids: List<%s>, to: Sync, at: %s) = run(SimpleSQLiteQuery(
        "UPDATE t SET sync = '$to', at = '$at' WHERE id IN (${ids.joinToString(prefix = "'", postfix = "'", separator = "','")})"))
}
"""

    def test_ids_and_dates_hold_no_quote_and_text_may(self):
        self.assertEqual(self.scan_one("AND-020", JAVA + "Dao.kt", self.ROOM % ("UUID", "Instant")), [])
        for types, named in ((("String", "Instant"), "ids.joinToString"), (("UUID", "String"), "`at`")):
            got = self.scan_one("AND-020", JAVA + "Dao.kt", self.ROOM % types)
            self.assertEqual(len(got), 1, types)
            self.assertIn(named, got[0].message)

    def test_a_quoted_name_is_not_a_value(self):
        tables = """fun SQLiteDatabase.f(table: String, column: String, other: String, standard: String, name: String) {
    execSQL("DROP TABLE \\"$table\\"")
    execSQL(\"\"\"ALTER TABLE "$table" ADD "$column" TEXT DEFAULT $standard\"\"\")
    execSQL(\"\"\"CREATE INDEX "${table}_by_id" ON "$table" (id)\"\"\")
    rawQuery(\"\"\"SELECT * FROM "$table" a, "$other" b WHERE a.id = b.id\"\"\", null)%s
}
"""
        self.assertEqual(self.scan_one("AND-020", JAVA + "T.kt", tables % ""), [])
        for value in ('SELECT * FROM t WHERE name = "$name"', """SELECT * FROM "$table" WHERE name = '$name'""",
                      """INSERT INTO "$table" VALUES ('a', "$name")"""):
            got = self.scan_one("AND-020", JAVA + "T.kt", tables % f'\n    rawQuery(\"\"\"{value}\"\"\", null)')
            self.assertEqual([f.location.line for f in got], [6], value)

    def test_a_resolver_runs_the_query_in_the_other_app(self):
        self.assertEqual(self.scan_one("AND-020", JAVA + "S.kt", """class S(val resolver: ContentResolver, h: SQLiteOpenHelper) {
    fun f(key: String) = resolver.query(Contacts.CONTENT_URI, null, "lookup = '$key'", null, null, null, null)
}
"""), [])


class IntentLinks(Missed):
    def client(self, check):
        return self.scan_one("AND-079", JAVA + "Pay.java", f"""class Pay extends WebViewClient {{
    public boolean shouldOverrideUrlLoading(WebView view, String url) {{
        Intent target = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);
        if ({check}) context.startActivity(target);
        return true;
    }}
}}
""")

    def test_a_listed_package_is_a_check_and_any_package_is_not(self):
        self.assertEqual(self.client('"com.pay".equals(target.getPackage())'), [])
        self.assertEqual(self.client("allowedPackages.contains(target.getPackage())"), [])
        self.assertEqual(len(self.client("target.getPackage() != null")), 1)

    def test_says_what_is_missing(self):
        [hit] = self.client("true")
        self.assertIn("the selector isn't cleared", hit.message)


class WebPagePermissions(Missed):
    def client(self, body, permission='<uses-permission android:name="android.permission.CAMERA" />', **more):
        return self.scan("XPL-054", **{"app/src/main/AndroidManifest.xml": MANIFEST % permission,
                                       JAVA + "HelpClient.kt": CHROME_CLIENT % body, **more})

    def test_level_follows_what_a_page_can_reach(self):
        grant = "request.grant(request.resources)"
        self.assertEqual([f.severity or "medium" for f in self.client(grant)], ["medium"])
        self.assertEqual([f.severity for f in self.client(grant, permission="")], ["low"])
        self.assertEqual([f.severity for f in self.client("launcher.launch(CAMERA)\n" + grant)], ["low"])
        self.assertEqual([f.severity for f in self.client(grant, **{
            JAVA + "Help.kt": 'fun show(w: WebView) = w.loadUrl("file:///android_asset/help.html")\n'})], ["low"])

    def test_a_dialog_or_the_site_is_a_check(self):
        for body in ("if (request.origin.host in hosts) request.grant(request.resources)",
                     "AlertDialog.Builder(c).setPositiveButton(yes) { _, _ -> request.grant(request.resources) }.show()",
                     "request.deny()"):
            with self.subTest(body=body):
                self.assertEqual(self.client(body), [])


class CraftedFilesStayFast(Missed):
    def test_repeated_triggers(self):
        cases = [
            ("AND-014", JAVA + "A.kt", "class A : Activity() { fun f() {\n val url = intent.dataString\n",
             ' if (host.endsWith("bank.com")) webView.loadUrl(url)\n', "}}"),
            ("AND-014", JAVA + "A.kt", "class A : Activity() {\n fun f() { val u = intent.dataString\n"
             " if (isAllowed(u)) webView.loadUrl(u) }\n",
             ' fun isAllowed(h: String) = h.host.endsWith("bank.com")\n', "}"),
            ("AND-075", JAVA + "A.kt", "class A {\n",
             ' fun shouldOverrideUrlLoading(v: V, u: U): Boolean { if (u.host.contains("bank.com")) return false\n return true }\n',
             "}"),
            ("RN-009", "src/a.ts", "import { Linking } from 'react-native';\nLinking.addEventListener('url', ({ url }) => {\n",
             " if (host.endsWith('bank.com')) Linking.openURL(url);\n", "});"),
            ("RN-007", "src/a.tsx", "import { WebView } from 'react-native-webview';\n"
             "const { url } = useLocalSearchParams();\n", " if (host.endsWith('bank.com')) x = <WebView source={{ uri: url }} />;\n", ""),
            ("IOS-048", "App/A.swift", "import WebKit\nfunc webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction) {\n",
             ' if host.hasSuffix("bank.com") { open() }\n', "}"),
            ("IOS-048", "App/A.swift", "import WebKit\n",
             'func webView(_ w: W, decidePolicyFor a: WKNavigationAction) { x(host.contains("bank.com") ? .allow : .cancel) }\n', ""),
            ("AND-020", JAVA + "A.kt", "class A(val db: SQLiteDatabase) { fun f(name: String) {\n",
             " db.delete(\"a\", \"name = '$name'\", null)\n", "}}"),
            ("AND-020", JAVA + "A.kt", "class A(val db: SQLiteDatabase) { fun f(name: String) {\n",
             ' val w = "a = $name"; db.query("a", w)\n', "}}"),
            ("AND-031", JAVA + "A.kt", "class A {\n", " c.createPackageContext(name, (a)\n", "}"),
            ("AND-031", JAVA + "A.kt", "class A {\n", " pm.checkSignatures(a, b)\n", "}"),
            ("AND-078", JAVA + "A.kt", "class A : ContentProvider() {\n",
             " fun openFile(uri: Uri, mode: String) = File(dir, uri.path)\n", "}"),
            ("AND-078", JAVA + "A.kt", "class A : ContentProvider() { fun openFile(uri: Uri, mode: String) {\n",
             " val a = uri.path; File(dir, x(a))\n", "}}"),
            ("AND-079", JAVA + "A.kt", "class A : Activity() { fun shouldOverrideUrlLoading(v: V, u: String) {\n",
             " val i = Intent.parseUri(u, 1); startActivity(i)\n", "}}"),
            ("AND-079", JAVA + "A.kt", "class A : Activity() {\n",
             " fun shouldOverrideUrlLoading(v: V, u: String) { startActivity(Intent.parseUri(u, 1)) }\n", "}"),
            ("XPL-053", "App/A.swift", "import SQLite3\nfunc f(name: String) {\n",
             " let sql = \"SELECT '\\(name)'\"; sqlite3_exec(db, sql, nil)\n", "}"),
            ("XPL-053", "App/A.m", "#import <FMDB/FMDB.h>\n",
             "[db executeQuery:[NSString stringWithFormat:@\"a = '%@'\", name\n", ""),
            ("XPL-053", "lib/a.dart", "import 'package:sqflite/sqflite.dart';\n",
             "f(String name) { sql += \"a = '$name'\"; db.rawQuery(sql); }\n", ""),
            ("XPL-053", "App/A.swift", "import SQLite3\nfunc g(name: Int) {}\nfunc f(name: String) {\n",
             " sqlite3_exec(db, \"a = '\\(name)'\", nil)\n", "}"),
            ("XPL-053", "lib/a.dart", "import 'package:sqflite/sqflite.dart';\nvar q = db.rawQuery(\n", "'a${b' +\n", ""),
            ("XPL-054", JAVA + "A.kt", "class A {\n",
             " fun onPermissionRequest(r: PermissionRequest) { r.grant(r.resources) }\n", "}"),
            ("XPL-054", "lib/a.dart", "", "w(onPermissionRequest: (r) => r.grant(),\n", ""),
            ("XPL-054", "App/A.swift", "", "func w(requestMediaCapturePermissionFor o: WKSecurityOrigin) { d(.grant)\n", ""),
        ]
        for rule, path, head, unit, tail in cases:
            with self.subTest(rule=rule, unit=unit):
                shutil.rmtree(self.root, ignore_errors=True)
                self.assert_quick(rule, path, head + unit * min(REPEATS, MAX_BYTES // len(unit)) + tail)


if __name__ == "__main__":
    unittest.main()
