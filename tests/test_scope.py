# SPDX-License-Identifier: Apache-2.0
"""Which code ships: file scope from the path, and debug-only blocks inside a file."""

import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)
from masaudit import guards, lexer
from masaudit.context import Context
from masaudit.detect import scope_of
from masaudit.detectors import android_modules
from masaudit.model import Project

# Paths taken from real apps scanned during the precision review (2026-10-24).
CASES = {
    "app/src/main/java/org/wikipedia/analytics/ABTest.kt": "main",
    "core/src/main/java/com/x/attest/KeyAttest.kt": "main",
    "app/src/main/kotlin/com/acme/Latest.kt": "main",
    "analytics/testkitchen/src/main/java/a/SessionController.kt": "main",
    "app/src/main/java/com/acme/testing/Production.kt": "main",
    "app/src/testShared/org/x/DonationResponses.kt": "test",
    "app/src/benchmarkShared/java/org/x/Harness.kt": "test",
    "mail/testing/src/main/java/a/VeryTrustingTrustManager.kt": "test",
    "SignalUI/Calls/CallLinkTest.swift": "test",
    "WikipediaUnitTests/Code/NSURL+WMFExtrasTests.m": "test",
    "WMFData/Sources/WMFDataMocks/WMFMockURLSession.swift": "test",
    "feature/x/src/commonTest/kotlin/FooTest.kt": "test",
    "test/widget_test.dart": "test",
    "build-logic/plugins/src/main/java/Licenses.kt": "build-script",
    "app/build.gradle.kts": "build-script",
    "components/ui/catalog/src/main/kotlin/a/TabRowItems.kt": "debug",
    "features/m/impl/src/main/kotlin/a/BannerStatePreviewParam.kt": "debug",
    "app/src/debug/AndroidManifest.xml": "debug",
    "app/src/main/AndroidManifest.xml": "main",
    "lib/main.dart": "main",
    ".github/workflows/ci.yml": "ci",
    "Sources/Networking/URLTests.swift": "test",
    "app/src/internal/java/com/acme/DevMenu.kt": "debug",
    "sync/sync-internal/src/main/java/com/ddg/SyncInternal.kt": "debug",
    "app/settings/internal/src/main/kotlin/Playground.kt": "debug",
    "app/src/main/java/com/acme/internal/Crypto.kt": "main",
}


class Scope(unittest.TestCase):
    def test_paths(self):
        for path, expected in CASES.items():
            with self.subTest(path=path):
                self.assertEqual(scope_of(path), expected)


class MultiplatformSourceSets(unittest.TestCase):
    """Kotlin Multiplatform's desktop and web code is not in the mobile app; code Android compiles is."""

    def test_source_sets(self):
        paths = {
            "crypto/src/androidMain/kotlin/A.kt": "", "crypto/src/commonMain/kotlin/A.kt": "",
            "crypto/src/iosMain/kotlin/A.kt": "", "crypto/src/desktopMain/kotlin/A.kt": "unshipped",
            "crypto/src/wasmJsMain/kotlin/A.kt": "unshipped", "crypto/src/jvmMain/kotlin/A.kt": "unshipped",
            "domain/src/jvmMain/kotlin/A.kt": "",         # its only target, so an Android app can use it
        }
        with tempfile.TemporaryDirectory() as tmp:
            for path in paths:
                os.makedirs(os.path.join(tmp, os.path.dirname(path)))
                with open(os.path.join(tmp, path), "w", encoding="utf-8") as fh:
                    fh.write("class A\n")
            ctx = Context(Project(root=tmp, platforms=["android"], files=sorted(paths)))
            for path, expected in paths.items():
                with self.subTest(path=path):
                    self.assertEqual(android_modules.module_scope(ctx, path), expected)


def _guarded(check, code, marker, lang):
    blank = lexer.strip(code, lang, keep_strings=False)
    return check(blank, code.index(marker))


# Each Kotlin body logs at HERE. True: only a debug build gets there.
KOTLIN = {
    "if (BuildConfig.DEBUG) { HERE }": True,
    "if (BuildConfig.DEBUG) HERE": True,
    "if (BuildConfig.DEBUG)\n  HERE": True,
    "if (BuildConfig.DEBUG)\n  Timber\n    .tag(HERE)": True,
    "if (BuildConfig.DEBUG && verbose) { HERE }": True,
    "if (com.acme.BuildConfig.DEBUG) { HERE }": True,
    "if (BuildConfig.DEBUG == true) { HERE }": True,
    "if (BuildConfig.DEBUG) { list.forEach { HERE } }": True,
    "if (!BuildConfig.DEBUG) return\n\n val a = b()\n\n HERE": True,
    "if (!BuildConfig.DEBUG) { return }\n HERE": True,
    "if (!BuildConfig.DEBUG) { clean(); return }\n HERE": True,
    "if (!BuildConfig.DEBUG) throw IllegalStateException()\n HERE": True,
    "if (!(BuildConfig.STRICT && BuildConfig.DEBUG)) return\n\n val a = b()\n\n HERE": True,
    "if (!BuildConfig.STRICT || !BuildConfig.DEBUG) return\n val a = b()\n HERE": True,
    "if (BuildConfig.DEBUG == false) return\n val a = b()\n HERE": True,
    "if (!BuildConfig.DEBUG) { quiet() } else { HERE }": True,
    "if (!BuildConfig.DEBUG) { quiet() } else if (loud) { HERE }": True,
    "val dev = BuildConfig.DEBUG\n if (dev) { HERE }": True,
    "val shipped = !BuildConfig.DEBUG\n if (shipped) return\n HERE": True,
    "if ((flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) { HERE }": True,
    "if (0 != (flags and FLAG_DEBUGGABLE)) { HERE }": True,
    "HERE": False,
    "if (!BuildConfig.DEBUG) { HERE }": False,
    "if (!(BuildConfig.DEBUG)) HERE": False,
    "if (BuildConfig.DEBUG || force) { HERE }": False,
    "if (!(BuildConfig.STRICT || BuildConfig.DEBUG)) return\n HERE": False,
    "if (!BuildConfig.DEBUG && quiet) return\n HERE": False,
    "if (BuildConfig.DEBUG) { a() } else { HERE }": False,
    "if (BuildConfig.DEBUG) { a() }\n HERE": False,
    "if (BuildConfig.DEBUG) a()\n HERE": False,
    "if (BuildConfig.DEBUG) return\n HERE": False,
    "if (!BuildConfig.DEBUG) { quiet() }\n HERE": False,
    "if (!BuildConfig.DEBUG) { if (x) return }\n HERE": False,
    "list.forEach { if (!BuildConfig.DEBUG) return@forEach }\n HERE": False,
    "val dev = BuildConfig.DEBUG || force\n if (dev) { HERE }": False,
    "if ((flags and FLAG_DEBUGGABLE) == 0) { HERE }": False,
    "if (isDebuggable(BuildConfig.DEBUG, x)) { HERE }": False,
}

SWIFT = {
    "#if DEBUG\nHERE\n#endif": True,
    "#if DEBUG && targetEnvironment(simulator)\nHERE\n#endif": True,
    "#if !DEBUG\na\n#else\nHERE\n#endif": True,
    "#if os(iOS)\n#if DEBUG\nHERE\n#endif\n#endif": True,
    "#ifdef DEBUG\nHERE\n#endif": True,
    "#if defined(DEBUG)\nHERE\n#endif": True,
    "#ifndef DEBUG\na\n#else\nHERE\n#endif": True,
    "#ifndef NDEBUG\nHERE\n#endif": True,
    "#if BETA\na\n#elseif DEBUG\nHERE\n#endif": True,
    "#if DEBUG || BETA\nHERE\n#endif": False,
    "#if !DEBUG\nHERE\n#endif": False,
    "#ifndef DEBUG\nHERE\n#endif": False,
    "#if DEBUG\na\n#else\nHERE\n#endif": False,
    "#if DEBUG\na\n#elseif BETA\nHERE\n#endif": False,
    "#if DEBUG\na\n#endif\nHERE": False,
    "#if DEBUG_MENU\nHERE\n#endif": False,
}

DART = {
    "if (kDebugMode) { HERE; }": True,
    "if (kProfileMode) { HERE; }": True,
    "if (!kReleaseMode) { HERE; }": True,
    "if (kReleaseMode) return;\n HERE;": True,
    "if (foundation.kDebugMode && loud) { HERE; }": True,
    "if (kReleaseMode) { HERE; }": False,
    "if (kDebugMode || force) { HERE; }": False,
    "if (!kReleaseMode || force) { HERE; }": False,
    "if (kDebugMode) { a(); }\n HERE;": False,
}


class DebugGuards(unittest.TestCase):
    def check(self, cases, check, lang, frame="{}"):
        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(_guarded(check, frame.format(code), "HERE", lang), expected)

    def test_kotlin(self):
        self.check(KOTLIN, guards.jvm_debug_guarded, "kotlin", "fun f() {{\n {}\n}}\n")

    def test_swift_and_c(self):
        self.check(SWIFT, guards.preprocessor_debug_guarded, "swift")

    def test_dart(self):
        self.check(DART, guards.dart_debug_guarded, "dart", "void f() {{\n {}\n}}\n")

    def test_every_answer_holds_for_every_build(self):
        """implies() against the truth table: when it says a condition means a debug build, no release build may
        meet it, for thousands of random conditions."""
        import itertools
        import random

        rng = random.Random(7)

        def make(depth):
            if depth == 0 or rng.random() < 0.25:
                return rng.choice(["BuildConfig.DEBUG", "a", "b"])
            kind = rng.randrange(5)
            if kind == 0:
                return "!(" + make(depth - 1) + ")"
            if kind == 1:
                return "(" + make(depth - 1) + ")" + rng.choice(["==true", "==false", "!=true", "!=false"])
            return "(" + make(depth - 1) + ")" + rng.choice(["&&", "||"]) + "(" + make(depth - 1) + ")"

        said = 0
        for _ in range(3000):
            cond = make(4)
            python = (cond.replace("BuildConfig.DEBUG", "D").replace("!=", "~").replace("!", " not ").replace("~", "!=")
                      .replace("&&", " and ").replace("||", " or ").replace("true", "True").replace("false", "False"))
            run = eval("lambda D, a, b: bool(" + python + ")")  # noqa: S307 (a condition built above)
            when_true, when_false = guards.implies(cond, guards.jvm_atom)
            said += when_true or when_false
            for a, b in itertools.product((False, True), repeat=2):
                release = run(False, a, b)
                self.assertFalse(when_true and release, cond)
                self.assertFalse(when_false and not release, cond)
        self.assertGreater(said, 500)                 # it does answer, not only "unknown"


class BracketMatch(unittest.TestCase):
    def test_same_answers_as_the_plain_walk(self):
        """textscan.bracket_match pairs all brackets once per text; `match` counts forward from one."""
        import random

        from masaudit import textscan
        rng = random.Random(5)
        for _ in range(200):
            text = "".join(rng.choice("(){}a ") for _ in range(rng.choice((30, 3000))))
            for i in [k for k, ch in enumerate(text) if ch in "({"][:40]:
                closer = ")" if text[i] == "(" else "}"
                self.assertEqual(textscan.bracket_match(text, i, text[i], closer), textscan.match(text, i, text[i], closer))


if __name__ == "__main__":
    unittest.main()
