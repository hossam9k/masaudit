# SPDX-License-Identifier: Apache-2.0
"""Cross-platform code rules: debug-only hits are lowered (debug scope), never dropped, and the
structural helpers find the right function."""

import os
import tempfile
import unittest

from fake_secrets import FAKES
from helpers import FIXTURES, scan_dir
from masaudit import carddata, safety
from masaudit.detectors import cross


def _scopes(rule_id, variant):
    hits = scan_dir(os.path.join(FIXTURES, rule_id, variant), {rule_id})
    return sorted(h.scope for h in hits)


class DebugScope(unittest.TestCase):
    def test_guarded_log_lines_are_debug(self):
        self.assertEqual(_scopes("XPL-010", "debug"), ["debug", "debug"])

    def test_secret_under_if_debug_is_debug(self):
        self.assertEqual(_scopes("XPL-003", "debug"), ["debug"])

    def test_staging_url_chosen_by_debug_flag_is_debug(self):
        self.assertEqual(_scopes("XPL-036", "debug"), ["debug"])

    def test_unguarded_hits_stay_main(self):
        hits = scan_dir(os.path.join(FIXTURES, "XPL-010", "vulnerable"), {"XPL-010"})
        self.assertEqual({h.scope for h in hits if h.location.path.startswith("app/src/main/")}, {"main"})


class Recall(unittest.TestCase):
    """Misses found by scanning real apps on 2026-12-25: a fully-qualified log call, and a secret pasted
    into a string resource instead of a source file."""

    def test_fully_qualified_log_call(self):
        hits = scan_dir(os.path.join(FIXTURES, "XPL-010", "fully_qualified"), {"XPL-010"})
        self.assertEqual([(h.location.path.rsplit("/", 1)[-1], h.location.line) for h in hits],
                         [("Logs.java", 5)])

    def test_secret_in_a_string_resource(self):
        hits = scan_dir(os.path.join(FIXTURES, "XPL-001", "res_values"), {"XPL-001"})
        self.assertEqual(sorted((h.location.path.rsplit("/", 1)[-1], h.location.line) for h in hits),
                         [("strings.xml", 4), ("strings.xml", 5)])


    def test_square_application_secret(self):
        hits = scan_dir(os.path.join(FIXTURES, "XPL-001", "square"), {"XPL-001"})
        # Not the sandbox secret, which reaches test data only, or the application ID, which is public.
        self.assertEqual([h.location.line for h in hits], [4])
        for name in ("FAKE_SQUARE_SECRET", "FAKE_SQUARE_SANDBOX"):
            self.assertFalse(any(FAKES[name] in h.location.snippet for h in hits), "a report must not repeat a secret")
            self.assertNotIn(FAKES[name], safety.mask(f'val key = "{FAKES[name]}"'))


class CardDataInLogs(unittest.TestCase):
    """Found in 35 public payment apps on 2026-12-27: full card numbers and PIN blocks that were missed, and masked
    numbers that were reported."""

    def _logged(self, line, name="F.kt", header="class Reader"):
        """What XPL-010 says about one line of code in a file of its own, or None."""
        folder = {"kt": "app/src/main/java/a", "swift": "ios/App", "dart": "lib"}[name.rsplit(".", 1)[1]]
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, folder))
            with open(os.path.join(root, folder, name), "w", encoding="utf-8") as f:
                f.write(f"{header} {{}}\nfun f() {{\n{line}\n}}\n")
            if folder == "lib":
                with open(os.path.join(root, "pubspec.yaml"), "w", encoding="utf-8") as f:
                    f.write("name: t\ndependencies:\n  flutter:\n    sdk: flutter\n")
            hits = scan_dir(root, {"XPL-010"})
        return hits[0].message if hits else None

    def _messages(self, variant):
        return {(h.location.path.rsplit("/", 1)[-1], h.location.line): h.message
                for h in scan_dir(os.path.join(FIXTURES, "XPL-010", variant), {"XPL-010"})}

    def test_messages_name_the_kind_of_data(self):
        found = self._messages("card_data")
        self.assertEqual(found[("Reader.kt", 12)], "A PIN block (`hexStr`) is written to the log.")
        self.assertEqual(found[("Reader.kt", 16)], "Magnetic-stripe data (`track2`) is written to the log.")
        self.assertEqual(found[("Emv.java", 7)], "A card number (`pan`) is written to the log.")

    def test_pan_and_track_need_a_file_about_cards(self):
        self.assertTrue(carddata.has_context("class EmvReader", "class emvreader"))
        self.assertTrue(carddata.has_context("private val mEMVOptV2: EMVOptV2", "private val memvoptv2: emvoptv2"))
        self.assertFalse(carddata.has_context("holder.itemView.removeView(panel)", "holder.itemview.removeview(panel)"))
        self.assertEqual(carddata.kind("track2Data", True), carddata.TRACK)
        for name in ("track2", "pan", "trackData"):
            self.assertIsNone(carddata.kind(name, False))
        for name in ("span", "panel", "expand", "isCardNo", "maskedPan", "encryptedPinBlock", "giftCardNumber", "cardNumberLength", "discard_no"):
            self.assertIsNone(carddata.kind(name, True), name)


    def test_masking_words_hide_only_masked_card_data(self):
        for line in ('Log.d(TAG, "n " + cardToken)', 'Log.d(TAG, "n " + discardedToken)', "Log.d(TAG, mask(password))",
                     'Log.d(TAG, "n " + unmaskedCardNumber)', 'Log.d(TAG, "n " + encryptor.decrypt(cardNumber))',
                     'Log.d(TAG, "p " + hashMapOf("n" to cardNumber))', 'Log.d(TAG, "r " + TokenRequest(cardNumber))',
                     'Log.d(TAG, "card number: " + number.replace(" ", ""))'):
            self.assertIsNotNone(self._logged(line), line)
        for line in ("Log.d(TAG, mask(cardNumber))", "Log.d(TAG, CardMask.apply(cardNumber))",
                     'Log.d(TAG, "n " + cardNumber.masked())', 'Log.d(TAG, "n " + aes.encrypt(cardNumber))',
                     'Log.d(TAG, mask("cardNo=$cardNo"))', 'Log.d(TAG, "n " + sha256(cardNumber))'):
            self.assertIsNone(self._logged(line), line)

    def test_label_before_a_value(self):
        for line in ('Log.d(TAG, "Card number is: " + number)', 'Log.d(TAG, "CVV entered: " + code)',
                     'Log.d(TAG, "debit card details: " + d)', 'Log.d(TAG, "business credit card number: " + cc)',
                     'Log.d(TAG, "member $name, card number: $cc")'):
            self.assertIsNotNone(self._logged(line), line)
        for line in ('Log.d("CreditCard", msg)', 'Log.d("CVV", response)', 'Log.d(TAG, "cvv: $isRequired")',
                     'Log.d(TAG, "Card no: $count")', 'Log.d(TAG, "pin block: " + ret)', 'Log.d(TAG, "gift card no: " + c)',
                     'Log.d(TAG, "x " + TextUtils.isEmpty(cvv))', 'Log.d(TAG, "x " + R.string.card_number)',
                     'Log.d(TAG, "x " + saveCardNo(orderId))'):
            self.assertIsNone(self._logged(line), line)
        self.assertEqual(self._logged('NSLog("credit card: %@ cvv: %@", num, code)', "F.swift"),
                         "A card number (`num`) is written to the log.")

    def test_own_loggers_are_read_for_card_data_only(self):
        for variable in ("authToken", "password"):
            self.assertIsNone(self._logged(f'LogUtil.d(TAG, "x " + {variable})'), variable)
        for name, line in (("F.kt", 'LogUtils.dTag(TAG, "x " + cardNo)'), ("F.dart", "_logger.d('cardNo $cardNo');"),
                           ("F.dart", "Logger().d('cardNo $cardNo');")):
            self.assertIsNotNone(self._logged(line, name), line)
        self.assertIsNone(self._logged('AppLog.d("card " + cardNumber)', "F.swift"))

    def test_pan_and_track_labels_need_a_file_about_cards(self):
        for line in ('Log.d(TAG, "pan: $x")', 'Log.d(TAG, "track 1: $x")', 'Log.d(TAG, "pan: " + pan)'):
            self.assertIsNone(self._logged(line, header="class CardHolder(v: View)"), line)
            self.assertIsNone(self._logged(line, header="class PinPadView"), line)
            self.assertIsNotNone(self._logged(line, header="class EmvReader"), line)
        for line in ('"x " + pinBlock.toHexString()', '"x " + pan.toHex()', '"x " + track2EquivalentData'):
            self.assertIsNotNone(self._logged(f"Log.d(TAG, {line})", header="class EmvReader"), line)
        for name in ("idCardNo", "healthCardNo", "sdCardNo", "busCardNo"):
            self.assertIsNone(self._logged(f'Log.d(TAG, "x " + {name})'), name)


class Stability(unittest.TestCase):
    def test_zip_entry_reports_the_first_use(self):
        # One finding per function. Its line is in the fingerprint, so it can't depend on the order of a set.
        hits = scan_dir(os.path.join(FIXTURES, "XPL-020", "several_names"), {"XPL-020"})
        self.assertEqual([h.location.line for h in hits], [14])


class Structure(unittest.TestCase):
    def test_enclosing_function_skips_control_blocks(self):
        code = "fun derive(p: String) {\n    if (p.isEmpty()) {\n        val x = 1\n    }\n}\n"
        start, end, head = cross._enclosing_function(code, code.index("val x"), "A.kt")
        self.assertEqual(cross._function_name(head), "derive")
        self.assertEqual(code[start], "{")

    def test_java_method_head(self):
        code = "class A {\n  byte[] decrypt(byte[] in) throws Exception {\n    for (int i = 0; i < 2; i++) {\n" \
               "      x();\n    }\n  }\n}\n"
        _s, _e, head = cross._enclosing_function(code, code.index("x();"), "A.java")
        self.assertEqual(cross._function_name(head), "decrypt")

    def test_fixed_buffer_filled_by_arraycopy_is_not_literal(self):
        code = ("byte[] a() { byte[] nonce = getSecretBytes(12); use(nonce); }\n"
                "byte[] b(byte[] in) { byte[] nonce = new byte[12]; System.arraycopy(in, 0, nonce, 0, 12); "
                "use(nonce); }\n")
        self.assertFalse(cross._var_is_literal(code, "nonce", code.index("use(nonce)", 60), "A.java"))
        self.assertFalse(cross._var_is_literal(code, "nonce", code.index("use(nonce)"), "A.java"))

    def test_zero_buffer_never_written_is_literal(self):
        code = "fun a(key: SecretKey) {\n    val iv = ByteArray(16)\n    init(key, IvParameterSpec(iv))\n}\n"
        self.assertTrue(cross._var_is_literal(code, "iv", code.index("IvParameterSpec"), "A.kt"))


def _severities(rule_id, variant):
    hits = scan_dir(os.path.join(FIXTURES, rule_id, variant), {rule_id})
    return {f"{h.location.path}:{h.location.line}": h.severity for h in hits}


class AuditedSeverity(unittest.TestCase):
    """Per-hit severities the final precision audit asked for (ios-code audit)."""

    def test_pbkdf2_legacy_fallback_is_low(self):
        self.assertEqual(set(_severities("XPL-015", "vulnerable_legacy").values()), {"low"})
        # The enum's weakest entry is reported once, at the entry, not at each call site.
        self.assertIn("app/src/main/java/com/demo/crypto/CryptoHelper.kt:12", _severities("XPL-015", "vulnerable_legacy"))

    def test_pbkdf2_100k_is_medium(self):
        self.assertEqual(list(_severities("XPL-015", "vulnerable_medium").values()), ["medium"])

    def test_cbc_auth_bound_keystore_key_is_low(self):
        self.assertEqual(list(_severities("XPL-005", "vulnerable_auth_bound").values()), ["low"])

    def test_ecb_nsae_fallback_and_legacy_rsa_are_low(self):
        self.assertEqual(list(_severities("XPL-004", "vulnerable_fallback").values()), ["low"])
        self.assertEqual(list(_severities("XPL-023", "vulnerable_legacy").values()), ["low"])
        self.assertIn("", _severities("XPL-004", "vulnerable").values())

    def test_mac_compare_is_low_without_remote_io(self):
        self.assertEqual(set(_severities("XPL-025", "vulnerable").values()), {"low"})
        self.assertEqual(list(_severities("XPL-025", "vulnerable_network").values()), [""])

    def test_http_link_opened_in_browser_is_low(self):
        sev = _severities("XPL-009", "vulnerable")
        self.assertEqual(sev["app/src/main/java/com/demo/Help.kt:2"], "low")
        self.assertEqual(sev["app/src/main/java/com/demo/Api.kt:2"], "")

    def test_absence_anchor_skips_watch_app(self):
        hits = scan_dir(os.path.join(FIXTURES, "XPL-021", "watch_anchor"), {"XPL-021"})
        self.assertEqual([h.location.path for h in hits], ["ios/Bank/Application/Support/Info.plist"])


class DebuggerEvidence(unittest.TestCase):
    def test_watchdog_and_debug_only_checks_are_not_evidence(self):
        text = "if (!uiRan && !Debug.isDebuggerConnected()) report()"
        m = cross.DEBUGGER_ANDROID.search(text)
        self.assertFalse(cross._real_debugger_check("app/src/main/java/A.kt", text, m))
        text = "val attached = Debug.isDebuggerConnected()"
        self.assertTrue(cross._real_debugger_check("app/src/main/java/A.kt", text, cross.DEBUGGER_ANDROID.search(text)))
        self.assertFalse(cross._real_debugger_check("anrs/anrs-impl/src/main/java/AnrSupervisor.kt", text,
                                                    cross.DEBUGGER_ANDROID.search(text)))
        objc = "#ifdef DEBUG\nBOOL f(void) { return p_flag & P_TRACED; }\n#endif\nint g;\n"
        self.assertFalse(cross._real_debugger_check("Utils.m", objc, cross.DEBUGGER_IOS.search(objc)))
        release = "#ifndef DEBUG\nBOOL f(void) { return p_flag & P_TRACED; }\n#endif\n"
        self.assertTrue(cross._real_debugger_check("Utils.m", release, cross.DEBUGGER_IOS.search(release)))


if __name__ == "__main__":
    unittest.main()
