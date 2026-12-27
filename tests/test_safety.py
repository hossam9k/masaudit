# SPDX-License-Identifier: Apache-2.0
"""Reading untrusted repositories: symlinks, XML entities, huge files, secret masking."""

import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)
from masaudit import safety
from masaudit.parsers import xmlsafe


class Safety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "repo")
        self.outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(self.root)
        os.makedirs(self.outside)

    def tearDown(self):
        self.tmp.cleanup()

    def _empty(self):
        self.tearDown()
        self.setUp()

    def _write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_windows_long_path_prefix(self):
        for path, plain in ((r"\\?\C:\app\a.txt", r"C:\app\a.txt"), (r"\\?\UNC\srv\share\a", r"\\srv\share\a"),
                            (r"C:\app", r"C:\app"), ("/app/a.txt", "/app/a.txt"),
                            (r"\\?\Volume{1b3b1146}\a", r"\\?\Volume{1b3b1146}\a")):
            with self.subTest(path=path):
                self.assertEqual(safety._plain(path), plain)

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_symlink_outside_root_is_not_read(self):
        secret = os.path.join(self.outside, "secret.xml")
        self._write(secret, "<secret>" + "AKIA" + "ABCDEFGHIJKLMNOP</secret>")   # split: no key-shaped literal
        self._write(os.path.join(self.root, "ok.xml"), "<ok/>")
        try:
            os.symlink(secret, os.path.join(self.root, "link.xml"))
            os.symlink(self.outside, os.path.join(self.root, "linkdir"))
        except (OSError, NotImplementedError):
            self.skipTest("can't create symlinks here")
        files = safety.walk(self.root)
        self.assertIn("ok.xml", files)
        self.assertNotIn("link.xml", files)
        self.assertFalse(any(f.startswith("linkdir/") for f in files))
        self.assertIsNone(safety.read_text(self.root, "link.xml"))
        self.assertIsNone(safety.read_text(self.root, "../outside/secret.xml"))
        self.assertIsNone(safety.read_bytes(self.root, "link.xml"))

    def test_xml_with_entities_is_refused(self):
        bomb = ('<?xml version="1.0"?>\n<!DOCTYPE lolz [<!ENTITY lol "lol">'
                '<!ENTITY lol2 "&lol;&lol;&lol;">]>\n<manifest>&lol2;</manifest>')
        self.assertTrue(safety.reject_xml_entities(bomb))
        self.assertIsNone(xmlsafe.parse(bomb))
        late = "<a>" + " " * 5000 + '<!ENTITY x SYSTEM "file:///etc/passwd"></a>'
        self.assertIsNone(xmlsafe.parse(late))
        self.assertIsNotNone(xmlsafe.parse("<manifest><application/></manifest>"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_is_not_read(self):
        # Reading a FIFO blocks forever; a tarball or shared folder can contain one.
        os.mkfifo(os.path.join(self.root, "pipe.kt"))
        os.symlink("pipe.kt", os.path.join(self.root, "Link.kt"))
        self.assertEqual(safety.walk(self.root), [])
        self.assertIsNone(safety.read_text(self.root, "pipe.kt"))
        self.assertIsNone(safety.read_bytes(self.root, "Link.kt"))

    def test_skipped_files_are_reported_not_hidden(self):
        # A skipped manifest must not look like a clean one: the report lists what wasn't scanned.
        self._write(os.path.join(self.root, "Big.kt"), "x" * (safety.MAX_FILE_BYTES + 1))
        self._write(os.path.join(self.root, "notes.png"), "x" * (safety.MAX_FILE_BYTES + 1))
        skipped = []
        self.assertEqual(safety.walk(self.root, skipped), [])
        self.assertEqual(skipped, [("Big.kt", "larger than 2 MiB")])      # not the image: never scanned
        from masaudit import cli
        result = cli.scan(self.root, cli_type="general", cfg={}, allow_prompt=False)
        self.assertIn("Not scanned (larger than 2 MiB): Big.kt.", result.project.unknowns)

    def test_large_file_is_skipped(self):
        big = os.path.join(self.root, "big.xml")
        with open(big, "wb") as fh:
            fh.write(b"<a>" + b"x" * (safety.MAX_FILE_BYTES + 10) + b"</a>")
        self._write(os.path.join(self.root, "small.xml"), "<a/>")
        files = safety.walk(self.root)
        self.assertNotIn("big.xml", files)
        self.assertIn("small.xml", files)
        self.assertIsNone(safety.read_text(self.root, "big.xml"))

    def test_skip_dirs_and_binary(self):
        self._write(os.path.join(self.root, "build", "gen.xml"), "<a/>")
        with open(os.path.join(self.root, "bin.json"), "wb") as fh:
            fh.write(b"{\x00\x01}")
        self.assertNotIn("build/gen.xml", safety.walk(self.root))
        self.assertIsNone(safety.read_text(self.root, "bin.json"))

    def test_a_package_named_like_build_output_is_scanned(self):
        code = ["app/src/main/java/com/acme/build/Api.kt", "app/src/main/kotlin/com/acme/port/out/Repo.kt",
                "shared/src/commonMain/kotlin/acme/generated/build/Deep.kt", "Sources/App/coverage/Claim.swift"]
        output = ["app/build/generated/source/com/acme/R.java", "app/build/src/main/java/com/acme/Copy.kt",
                  "app/src/main/cpp/build/gen.c", "app/src/main/assets/dist/app.js", "build/gen.xml", "out/Main.java",
                  "app/src/main/java/com/acme/node_modules/x.js", "coverage/lcov-report/sorter.js"]
        for path in code + output:
            self._write(os.path.join(self.root, *path.split("/")), "x")
        self.assertEqual(sorted(safety.walk(self.root)), sorted(code))
        self.assertEqual(sorted(safety.walk_names(self.root)[0]), sorted(code))

    def test_flutter_and_react_native_packages_named_like_build_output(self):
        for top in ("", "apps/one/"):
            with self.subTest(top=top or "the root"):
                self._empty()
                code = [top + "lib/build/api.dart", top + "lib/a/generated/b.dart", top + "pubspec.yaml"]
                output = [top + "build/app/x.dart", "other/lib/build/x.dart"]
                for path in code + output:
                    self._write(os.path.join(self.root, *path.split("/")), "x")
                self.assertEqual(sorted(safety.walk(self.root)), sorted(code))
                self._empty()
                code = [top + "src/coverage/Claim.tsx", top + "src/a/build/b.ts", top + "package.json"]
                output = [top + "src/dist/x.js", top + "src/a/out/x.js", top + "coverage/x.js", top + "dist/x.js"]
                for path in code + output:
                    self._write(os.path.join(self.root, *path.split("/")), "x")
                self.assertEqual(sorted(safety.walk(self.root)), sorted(code))

    def test_a_module_inside_a_source_folder_keeps_its_build_output_out(self):
        for project in ("build.gradle", "build.gradle.kts", "settings.gradle", "pom.xml", "package.json", "pubspec.yaml",
                        "Package.swift", "CMakeLists.txt", "App.xcodeproj/project.pbxproj"):
            for source_root in ("src/mobile/java", "Sources"):
                with self.subTest(project=project, source_root=source_root):
                    self._empty()
                    for path in (project, "build/generated/A.java", "a/B.java"):
                        self._write(os.path.join(self.root, *f"{source_root}/app/{path}".split("/")), "x")
                    found = [p for p in safety.walk(self.root) if p.endswith(".java")]
                    self.assertEqual(found, [f"{source_root}/app/a/B.java"])

    def test_a_link_to_a_folder_is_not_entered_in_a_source_root(self):
        self._write(os.path.join(self.root, "real", "A.kt"), "x")
        os.makedirs(os.path.join(self.root, "app", "src", "main", "java"))
        try:
            os.symlink(os.path.join(self.root, "real"), os.path.join(self.root, "app", "src", "main", "java", "build"))
        except OSError:
            self.skipTest("needs symbolic links")
        self.assertEqual(safety.walk(self.root), ["real/A.kt"])

    def test_binary_file_under_a_source_name_is_reported_not_hidden(self):
        # It passes the walk (its name says Kotlin), then holds binary content: listed as not scanned, never
        # treated as a clean file. A compiled plist is read by the plist parser, so it isn't a gap.
        os.makedirs(os.path.join(self.root, "app"))
        with open(os.path.join(self.root, "app", "Blob.kt"), "wb") as fh:
            fh.write(b"\x00\x01binary")
        with open(os.path.join(self.root, "app", "Info.plist"), "wb") as fh:
            fh.write(b"bplist00\x00\x01")
        self.assertEqual(safety.read_text_why(self.root, "app/Blob.kt"),
                         (None, "binary content in a file of a scanned type"))
        self.assertEqual(safety.read_text_why(self.root, "app/Info.plist"), (None, ""))
        self._write(os.path.join(self.root, "app", "Main.kt"), "fun main() {}\n")
        from masaudit import cli
        result = cli.scan(self.root, cli_type="general", cfg={}, allow_prompt=False)
        self.assertEqual(result.project.skipped, [("app/Blob.kt", "binary content in a file of a scanned type")])
        self.assertIn("Not scanned (binary content in a file of a scanned type): app/Blob.kt.", result.project.unknowns)
        self.assertTrue(cli.incomplete(result.project))

    def test_mask_hides_aws_keys(self):
        line = 'val key = "AKIAIOSFODNN7EXAMPLE" // AWS'
        masked = safety.mask(line)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", masked)
        self.assertNotIn("IOSFODNN7EXAMPLE", masked)
        self.assertIn("[masked]", masked)
        self.assertNotIn("ghp_" + "a" * 36, safety.mask("token=ghp_" + "a" * 36))
        self.assertLessEqual(len(safety.mask("x" * 1000 + " y")), 160)



class OwnSource(unittest.TestCase):
    def test_masaudit_holds_no_hidden_characters_itself(self):
        # A scanner that reports Trojan Source must not carry it: every such character in masaudit's own code,
        # tests, and docs is written as an escape (\\u202e), never raw. Fixtures hold them on purpose.
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        found = []
        for top in ("src", "scripts", "fuzz", "tests", "docs", "plugin"):
            for dirpath, dirnames, names in os.walk(os.path.join(root, top)):
                dirnames[:] = [d for d in dirnames if d not in ("fixtures", "__pycache__")]
                for name in names:
                    if not name.endswith((".py", ".md", ".json", ".yml", ".yaml")):
                        continue
                    path = os.path.join(dirpath, name)
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        for n, line in enumerate(fh, 1):
                            if safety.INVISIBLE.search(line.rstrip("\n")):
                                found.append(f"{os.path.relpath(path, root)}:{n}")
        for name in ("README.md", "CHANGELOG.md", "action.yml"):
            with open(os.path.join(root, name), encoding="utf-8") as fh:
                found += [f"{name}:{n}" for n, line in enumerate(fh, 1) if safety.INVISIBLE.search(line.rstrip("\n"))]
        self.assertEqual(found, [])

if __name__ == "__main__":
    unittest.main()
