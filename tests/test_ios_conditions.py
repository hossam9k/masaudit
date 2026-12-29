# SPDX-License-Identifier: Apache-2.0
"""Shared schemes, shipping configurations and #if evaluation for the iOS detectors."""

import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)
from masaudit.detectors import ios_code, ios_network
from masaudit.parsers import pbxproj, xcscheme

SCHEME = """<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForArchiving = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "D8EC3DCE1E9BDA35006712EB"
               BuildableName = "Alpha.app" BlueprintName = "Alpha" ReferencedContainer = "container:Wikipedia.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForArchiving = "NO">
            <BuildableReference BlueprintIdentifier = "AAAA" BlueprintName = "AlphaTests"></BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction buildConfiguration = "AlphaDebug"></LaunchAction>
   <ArchiveAction buildConfiguration = "Alpha" revealArchiveInOrganizer = "YES"></ArchiveAction>
</Scheme>
"""


class SchemeTests(unittest.TestCase):
    def test_parse(self):
        s = xcscheme.parse(SCHEME, "Alpha")
        self.assertEqual((s.name, s.archive_config, s.launch_config), ("Alpha", "Alpha", "AlphaDebug"))
        self.assertEqual(s.archive_targets, ["D8EC3DCE1E9BDA35006712EB"])
        self.assertEqual(s.archive_target_names, ["Alpha"])

    def test_rejects_non_schemes_and_entities(self):
        for text in ("", "<Workspace/>", "not xml", '<!DOCTYPE x [<!ENTITY a "b">]><Scheme/>'):
            self.assertIsNone(xcscheme.parse(text), text)

    def test_shared_schemes_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "App.xcodeproj", "xcshareddata", "xcschemes")
            os.makedirs(folder)
            with open(os.path.join(folder, "App.xcscheme"), "w", encoding="utf-8") as fh:
                fh.write(SCHEME)
            with open(os.path.join(folder, "notes.txt"), "w", encoding="utf-8") as fh:
                fh.write("x")
            self.assertEqual([s.name for s in xcscheme.shared_schemes(tmp, "App.xcodeproj")], ["App"])
            self.assertEqual(xcscheme.shared_schemes(tmp, "Missing.xcodeproj"), [])
            self.assertEqual(xcscheme.shared_schemes(tmp, "../outside"), [])

    def test_debug_config_names(self):
        for name in ("UITests", "Test-Staging", "Profile", "Local", "app-dev"):
            self.assertTrue(pbxproj.is_debug_config(name), name)
        for name in ("Release", "Alpha", "Experimental", "App Store Release", "Staging"):
            self.assertFalse(pbxproj.is_debug_config(name), name)


# MAIN and LEVEL: set by the app target. EXTENSION: set only by extensions (both branches ship).
# WMF_ALPHA: set only by another app flavor. DEBUG: Debug configurations only.
ENV = ios_code.CondEnv(defined={"MAIN": "1", "LEVEL": "2"}, partial={"EXTENSION"},
                  known={"MAIN", "EXTENSION", "LEVEL", "WMF_ALPHA", "DEBUG"}, targets={"EXTENSION": ["Share", "Widget"]})


class ConditionTests(unittest.TestCase):
    def test_eval(self):
        cases = {
            "DEBUG": False, "!DEBUG": True, "MAIN": True, "EXTENSION": None, "!EXTENSION": None,
            "WMF_ALPHA || WMF_EXPERIMENTAL": None, "WMF_ALPHA || DEBUG": False, "UNKNOWN": None,
            "MAIN && !DEBUG": True, "EXTENSION || MAIN": True, "EXTENSION && DEBUG": False,
            "os(iOS)": None, "targetEnvironment(simulator)": False, "canImport(UIKit) && DEBUG": False,
            "swift(>=5.9)": None, "defined(DEBUG)": False, "defined MAIN": True, "DEBUG == 0": True,
            "LEVEL >= 2": True, "(MAIN)": True, "false": False, "1": True, "0": False,
            "canImport(X, _version: 1.2)": None, "((": None, "A B": None,
        }
        for expr, want in cases.items():
            with self.subTest(expr=expr):
                self.assertIs(ios_code._eval_cond(expr, ENV), want)

    def test_blank_inactive(self):
        code = ("a()\n#if WMF_ALPHA\nb()\n#elseif EXTENSION\nc()\n#else\nd()\n#endif\n"
                "#if UNKNOWN\ne()\n#else\nf()\n#endif\n#ifdef DEBUG\ng()\n#elif EXTENSION\nh()\n#endif\n"
                "#if MAIN\ni()\n#else\nj()\n#endif\n")
        out = ios_code._blank_inactive(code, ENV)
        self.assertEqual(len(out), len(code))
        self.assertEqual({c for c in "abcdefghij" if f"{c}()" in out}, {"a", "c", "d", "e", "f", "h", "i"})

    def test_branch_variants(self):
        body = "{\n#if EXTENSION\ntrustAll()\n#else\nevaluate()\n#endif\nend()\n}"
        texts = [(("trustAll" in t), ("evaluate" in t), conds) for t, conds in ios_network._branch_variants(body, ENV)]
        # Extension-only flag: both branches compile into some binary.
        self.assertEqual(texts, [(True, False, ["EXTENSION"]), (False, True, [])])
        # Set by the app itself: its #else is dead.
        self.assertEqual(len(ios_network._branch_variants(body.replace("EXTENSION", "MAIN"), ENV)), 1)
        self.assertIn("compiled into Share, Widget", ios_network._variant_note(ENV, ["EXTENSION"]))
        self.assertEqual(ios_network._branch_variants("{ no directives }", ENV), [("{ no directives }", [])])


class ConfigSymbolTests(unittest.TestCase):
    def test_tokens(self):
        self.assertEqual(ios_code._cond_tokens("OTHER_SWIFT_FLAGS", "$(inherited) -D DEBUG -DWMF_ALPHA -Onone"),
                         {"DEBUG": "1", "WMF_ALPHA": "1"})
        self.assertEqual(ios_code._cond_tokens("GCC_PREPROCESSOR_DEFINITIONS", '"DEBUG=1" $(inherited) COCOAPODS=1'),
                         {"DEBUG": "1", "COCOAPODS": "1"})
        self.assertEqual(ios_code._cond_tokens("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "$(inherited) EXTENSION"),
                         {"EXTENSION": "1"})


class AuditedSeverity(unittest.TestCase):
    """Per-hit severity and scope the final precision audit asked for (ios-code audit)."""

    @staticmethod
    def _hits(rule_id, variant):
        return helpers.scan_dir(os.path.join(helpers.FIXTURES, rule_id, variant), {rule_id})

    def test_biometric_gate_is_medium_when_repo_binds_a_key(self):
        self.assertEqual([h.severity for h in self._hits("IOS-012", "vulnerable_binds_elsewhere")], ["medium"])
        self.assertEqual([h.severity for h in self._hits("IOS-012", "vulnerable")], [""])

    def test_internal_only_pasteboard_is_debug_scope(self):
        self.assertEqual([h.scope for h in self._hits("IOS-020", "internal_only")], ["debug"])

    def test_unarchiver_of_app_group_or_decrypted_data_is_medium(self):
        self.assertEqual({h.severity for h in self._hits("IOS-018", "vulnerable_app_group")}, {"medium"})
        self.assertEqual({h.severity for h in self._hits("IOS-018", "vulnerable")}, {""})

    def test_delegate_only_message_handler_is_medium(self):
        self.assertEqual([h.severity for h in self._hits("IOS-015", "vulnerable_delegate_action")], ["medium"])
        self.assertEqual([h.severity for h in self._hits("IOS-015", "vulnerable")], [""])

    def test_cookie_sync_session_is_low_and_flutter_web_auth_fires(self):
        self.assertEqual([h.severity for h in self._hits("IOS-017", "cookie_sync")], ["low"])
        lines = sorted(h.location.line for h in self._hits("IOS-017", "vulnerable_flutter"))
        self.assertEqual(lines, [7, 12])

    def test_redirect_that_never_reaches_the_os_is_low(self):
        # ASWebAuthenticationSession, FlutterWebAuth2, or the app's own web view receives the callback: only
        # client impersonation is left. A redirect routed through the OS keeps the rule's severity.
        for variant in ("vulnerable", "vulnerable_flutter", "webview_captured"):
            self.assertEqual({h.severity for h in self._hits("IOS-017", variant)}, {"low"}, variant)
        self.assertEqual([h.severity for h in self._hits("IOS-017", "vulnerable_os_redirect")], [""])


if __name__ == "__main__":
    unittest.main()
