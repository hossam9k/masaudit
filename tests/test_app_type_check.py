# SPDX-License-Identifier: Apache-2.0
"""The code can suggest a riskier app type than the one chosen. masaudit warns, never switches silently."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401  (sets sys.path)
from masaudit import cli, config, engine, profile, safety
from masaudit.report import jsonout, markdown, sarif

RULES = engine.load_rules()


def clues_for(files):
    root = tempfile.mkdtemp()
    try:
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)) or root, exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        return cli.collect_clues(root, safety.walk(root))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def warnings_for(app_type, files):
    return profile.check(profile.make(app_type, "flag"), clues_for(files), RULES)


CARD = {"app/src/main/java/a/Checkout.kt": "class Checkout { var cardNumber = \"\"; var cvv = \"\" }"}


class Evidence(unittest.TestCase):
    """False clues found on real apps during the precision review (2026-10-24)."""

    def test_words_that_only_look_like_payments_are_not_clues(self):
        self.assertEqual(clues_for({
            # Signal iOS names a ConversationViewController `cvc`.
            "Signal/ConversationCollectionView.swift": "func cvc_reloadData(cvc: ConversationViewController) {}",
            # Bitwarden lists website names for autofill; Wikipedia declares a URL scheme.
            "app/src/main/kotlin/a/KnownUsernameFieldUtil.kt": 'val sites = listOf("paypal", "amazon")',
            "Wikipedia/Info.plist": "<string>paypal</string>",
            # AntennaPod is a podcast player with Android Auto, not a car controller.
            "gradle/libs.versions.toml": 'car = { module = "androidx.car.app:app", version = "1.4.0" }',
            # Signal and Thunderbird show .pkpass attachments; they don't issue passes.
            "app/src/main/java/a/MimeTypeUtil.java": 'map.put("pkpass", "application/vnd.apple.pkpass");',
        }), [])

    def test_real_sdks_are_clues(self):
        labels = {c.label for c in clues_for({
            "app/build.gradle.kts": 'dependencies { implementation("com.paypal.android:paypal-web-payments:1.5.0") }',
            "ios/Podfile": "pod 'Adyen'",
            "lib/pubspec.yaml": "dependencies:\n  flutter_stripe: ^11.0.0\n",
            "ios/App/Health.swift": "import HealthKit\nlet store = HKHealthStore()",
        })}
        self.assertEqual(labels, {"a payment SDK", "a payment SDK (Stripe)", "a health data API"})

    def test_every_kind_of_evidence_is_found(self):
        # One real-world example per clue, so a too-narrow prefilter can't hide a match.
        examples = {
            "a payment SDK (Stripe)": 'implementation("com.stripe:stripe-android:21.0.0")',
            "a payment SDK": "import PayPalCheckout",
            "an in-person payment SDK": 'implementation("com.stripe:stripeterminal:4.5.0")',
            "Google Pay or Apple Pay": "let request = PKPaymentRequest()",
            "card-number fields": "var cardExpiry = \"\"",
            "an open-banking SDK": 'implementation("com.plaid.link:sdk-core:4.0.0")',
            "a crypto wallet library": 'implementation("org.web3j:core:4.12.0")',
            "an identity-verification (KYC) SDK": "import Onfido",
            "passport or ID-card NFC reading": "import org.jmrtd.PassportService",
            "a health data API": "val client = HealthConnectClient.getOrCreate(context)",
            "a smart-home API": "let manager = HMHomeManager()",
            "managed-device (MDM) configuration": 'val r = "android.content.APP_RESTRICTIONS"',
            "a game engine": "class Main : UnityPlayerActivity()",
            "a Google Wallet pass": "walletClient.savePasses(json, activity, 1000)",
            "loyalty or points code": "val RewardPoints = 1",
        }
        self.assertEqual(set(examples), {label for _p, label, _t, _n in profile.CLUES})
        for label, code in examples.items():
            with self.subTest(label=label):
                self.assertIn(label, {c.label for c in clues_for({"app/src/main/java/a/Code.kt": code})})

    def test_each_in_person_payment_sdk_suggests_pos(self):
        for code in (
                "import com.stripe.stripeterminal.Terminal", "import StripeTerminal", "pod 'StripeTerminal'",
                '"@stripe/stripe-terminal-react-native": "0.0.1"', "mek_stripe_terminal: ^4.0.0",
                'implementation("com.squareup.sdk:mobile-payments-sdk:2.0.0")', "import com.squareup.sdk.mobilepayments.Api",
                "import com.squareup.sdk.reader.ReaderSdk", "import SquareMobilePaymentsSDK",
                '"mobile-payments-sdk-react-native": "1.0.0"', "square_mobile_payments_sdk: ^1.0.0",
                '"react-native-square-reader-sdk": "1.4.3"', "square_reader_sdk: ^4.0.0",
                'implementation "com.sumup:merchant-sdk:5.0.0"', "import com.sumup.merchant.reader.api.SumUpAPI",
                "import com.sumup.taptopay.TapToPay", "import SumUpSDK",
                "import com.zettle.sdk.ZettleSDK", "import iZettleSDK", "import com.adyen.ipp.api.InPersonPayments", "import AdyenPOS",
                "import com.clover.connector.sdk.v3.PaymentConnector", "import com.clover.sdk.v3.connector.IPaymentConnector",
                "import com.clover.remote.client.CloverConnectorFactory", "import CloverConnector",
                'implementation "com.clover.sdk:clover-android-connector-sdk:1"', "remote-pay-android-connector:4",
                "import com.mypos.smartsdk.MyPOSAPI", "import com.mypos.slavesdk.POSHandler", "import com.mypos.glasssdk.X",
                "import com.mercadolibre.android.point_integration_sdk.nativesdk.MPManager", "import io.nearpay.sdk.NearPay",
                "import com.edfapay.softpos.EdfaPayPlugin", "import EdfaPaySoftPOS", "edfapay_softpos_sdk: ^1.0.0",
                'implementation "com.2c2p:softpos-sdk:1"', "import com.sunmi.pay.hardware.aidl.AidlConstants", "import sunmi.paylib.SunmiPayKernel",
                'implementation "com.sunmi:PayLib-release:2.0"', "import ProximityReader\nlet reader = PaymentCardReader()",
                "com.apple.developer.proximity-reader.payment.acceptance", "import com.pax.dal.IMag", "import com.pax.poslink.PosLink",
                "import com.verifone.payment_sdk.PaymentSdk", "import com.newland.sdk.emvl3.api", "import com.newland.nsdk.core.api.internal.emvl2.EMVL2",
                "import com.nexgo.oaf.apiv3.device.reader.CardReader", "import com.topwise.cloudpos.aidl.magcard.AidlMagCard", "import com.ftpos.library.smartpos.emv",
                "import com.telpo.tps550.api.reader.SmartCardReader", "import com.telpo.emv.EmvService", "import com.bbpos.bbdevice.BBDeviceController", "import com.usdk.apiservice.aidl.pinpad.UPinpad",
                "group = \"com.stripe\", name = \"stripeterminal-core\"", "implementation group: 'com.stripe', name: 'stripeterminal'"):
            with self.subTest(code=code):
                self.assertEqual([c.app_type for c in clues_for({"app/src/main/java/a/Code.kt": code})], ["pos"])

    def test_online_payments_printers_and_scanners_are_not_pos(self):
        for code in ('implementation("com.stripe:stripe-android:21.0.0")', "import StripePaymentSheet", "pod 'Stripe'",
                     'implementation("com.adyen.checkout:drop-in:5.0.0")', "import SquareInAppPaymentsSDK",
                     "import com.squareup.sdk.in-app-payments", "import com.mypos:checkoutsdk", "import com.sunmi.peripheral.printer.X",
                     'implementation "com.sunmi:printerx:1.0"', "import com.urovo.sdk.print.PrinterProviderImpl",
                     "import com.clover.sdk.v3.order.Order", "import ProximityReader", "class PaymentCardReader", "import com.pax.market.android.app",
                     "import com.pax.dal.IDAL\nimport com.pax.dal.IPrinter", "import com.telpo.tps550.api.printer.UsbThermalPrinter",
                     "import com.usdk.apiservice.aidl.printer.UPrinter", "import com.usdk.apiservice.aidl.scanner.UScanner",
                     "import com.nexgo.oaf.apiv3.device.printer.Printer", "import com.topwise.cloudpos.aidl.printer.AidlPrinter",
                     "import com.newland.sdk.module.scanner.ScannerModule"):
            with self.subTest(code=code):
                self.assertNotIn("pos", [c.app_type for c in clues_for({"app/src/main/java/a/Code.kt": code})])

    def test_nfc_smart_card_code_alone_is_not_a_passport_reader(self):
        # A payment app and a hardware-wallet app read cards with the same APIs.
        self.assertEqual(clues_for({"a/Tap.kt": "val card = IsoDep.get(tag)",
                                    "ios/App/Tap.swift": "session = NFCTagReaderSession(pollingOption: .iso14443, delegate: self)"}), [])
        for code in ('val aid = "A0000002471001".hexToBytes()', "byte[] aid = {(byte) 0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};",
                     "val aid = byteArrayOf(0xA0.toByte(), 0x00, 0x00, 0x02, 0x47, 0x10, 0x01)", '"A0 00 00 02 47 10 01"',
                     "import 'package:dmrtd/dmrtd.dart';", "import NFCPassportReader", 'let aid = "e80704007f00070302"'):
            with self.subTest(code=code):
                self.assertEqual([c.app_type for c in clues_for({"app/src/main/java/a/Code.kt": code})], ["identity"])

    def test_comments_tests_and_demos_are_not_evidence(self):
        self.assertEqual(clues_for({
            "app/src/main/java/a/Notes.kt": "// TODO: maybe accept cardNumber here one day",
            "app/src/test/java/a/CheckoutTest.kt": "val cardNumber = \"4242\"",
            "sample/src/main/java/a/Demo.kt": "val cardNumber = \"4242\"",
        }), [])


class Check(unittest.TestCase):
    def test_card_fields_in_a_news_app_warn_with_the_type_to_use(self):
        warnings = warnings_for("content", CARD)
        self.assertEqual(len(warnings), 1)
        w = warnings[0]
        self.assertEqual((w.suggested, w.evidence, w.path), ("ecommerce-cards", "card-number fields",
                                                             "app/src/main/java/a/Checkout.kt"))
        self.assertIn("To fix:     run again with --app-type ecommerce-cards.", w.lines())

    def test_evidence_that_changes_nothing_stays_quiet(self):
        # A payment SDK suggests ecommerce, which runs the same checks as a news app.
        self.assertEqual(warnings_for("content", {"app/build.gradle.kts": 'implementation("com.stripe:stripe-android:21.0.0")'}), [])
        # A riskier choice than the evidence is never a problem.
        self.assertEqual(warnings_for("banking", CARD), [])
        self.assertEqual(warnings_for("identity", {"a/Env.swift": 'let k = "com.apple.configuration.managed"'}), [])

    def test_any_kind_of_evidence_can_warn(self):
        self.assertTrue(warnings_for("general", {"unity/build.gradle": "implementation 'com.unity3d.ads:unity-ads:4.0'"}))
        self.assertTrue(warnings_for("social", {"ios/App/Kyc.swift": "import Onfido"}))
        self.assertTrue(warnings_for("content", {"a/Home.swift": "let manager = HMHomeManager()"}))

    def test_the_warning_names_findings_that_were_hidden_as_not_needed(self):
        f = engine.Finding(rule=next(r for r in RULES if r.id == "AND-007"),
                           location=engine.Location(path="app/src/main/AndroidManifest.xml", line=1))
        f.bucket = "not-needed"
        w = profile.check(profile.make("content", "flag"), clues_for(CARD), RULES, [f])[0]
        self.assertEqual(w.hidden[0][0], "AND-007")
        f.status = "suppressed"           # an accepted finding is not hidden by the app type
        self.assertEqual(profile.check(profile.make("content", "flag"), clues_for(CARD), RULES, [f])[0].hidden, [])

    def test_counts_only_checks_for_this_projects_platforms(self):
        clues = clues_for(CARD)
        everything = profile.check(profile.make("content", "flag"), clues, RULES)[0].extra_checks
        android = profile.check(profile.make("content", "flag"), clues, RULES,
                                applies=lambda r: engine.applies_to_platforms(r, ["android"]))[0].extra_checks
        self.assertLess(android, everything)

    def test_a_warning_another_covers_is_dropped(self):
        # Bitwarden iOS: MDM suggests enterprise, card fields suggest ecommerce-cards, which needs
        # every check enterprise needs and more. Offer only the one that covers both.
        warnings = warnings_for("content", dict(CARD, **{"a/Env.swift": 'let k = "com.apple.configuration.managed"'}))
        self.assertEqual([w.suggested for w in warnings], ["ecommerce-cards"])

    def test_a_reviewed_type_does_not_warn(self):
        self.assertEqual(profile.check(profile.make("content", "config"), clues_for(CARD), RULES,
                                       reviewed=["ecommerce-cards"]), [])

    def test_advice_matches_where_the_type_came_from(self):
        clues = clues_for(CARD)
        config_w = profile.check(profile.make("content", "config"), clues, RULES)[0].lines()
        self.assertIn("To fix:     set app_type = ecommerce-cards in .masaudit.ini.", config_w)
        default_w = profile.check(profile.make("general", "default"), clues, RULES)[0].lines()
        self.assertIn("No app type was given, so masaudit assumed general.", default_w)
        self.assertTrue(all(len(line) < 120 and line.isascii() for line in config_w))


class Outputs(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "app/src/main/java/a"))
        with open(os.path.join(self.root, "app/src/main/AndroidManifest.xml"), "w") as fh:
            fh.write('<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                     '<uses-permission android:name="android.permission.INTERNET" /><application /></manifest>')
        with open(os.path.join(self.root, "app/src/main/java/a/Checkout.kt"), "w") as fh:
            fh.write(CARD["app/src/main/java/a/Checkout.kt"])

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_every_report_carries_the_warning(self):
        result = cli.scan(self.root, cli_type="news", allow_prompt=False)
        self.assertEqual(len(result.profile.warnings), 1)
        md = markdown.render(result)
        self.assertIn("**⚠ Check your app type.**", md)
        self.assertIn("check your app type first", md)
        data = json.loads(jsonout.render(result))["profile"]["warnings"][0]
        self.assertEqual((data["suggested"], data["evidence"]["path"]), ("ecommerce-cards", "app/src/main/java/a/Checkout.kt"))
        note = sarif.to_dict(result)["runs"][0]["invocations"][0]["toolConfigurationNotifications"][0]
        self.assertEqual(note["descriptor"]["id"], "masaudit/app-type")
        self.assertEqual(note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "app/src/main/java/a/Checkout.kt")
        # The Clue line for the same evidence isn't repeated under the warning.
        self.assertFalse(any("card-number" in s for s in result.profile.suggestions))

    def test_github_annotation_goes_to_stderr_so_stdout_stays_valid_json(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            cli.main([self.root, "--app-type", "news", "--format", "json"])
        json.loads(out.getvalue())
        self.assertIn("::warning file=app/src/main/java/a/Checkout.kt,title=masaudit - check your app type::",
                      err.getvalue())

    def test_annotation_paths_are_relative_to_the_checkout(self):
        # The Action may scan a subfolder; GitHub resolves annotation paths from the checkout root.
        err = io.StringIO()
        env = {"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": os.path.dirname(self.root)}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            cli.main([self.root, "--app-type", "news", "--format", "json"])
        self.assertIn(f"::warning file={os.path.basename(self.root)}/app/src/main/java/a/Checkout.kt,",
                      err.getvalue())

    def test_annotation_properties_are_escaped(self):
        self.assertEqual(cli._gh_escape("a:b,c%\nd", True), "a%3Ab%2Cc%25%0Ad")

    def test_the_first_run_question_offers_the_suggested_type(self):
        answers = iter(["news", "y", "n"])
        with mock.patch.object(cli, "_is_interactive", return_value=True), \
                mock.patch.object(cli, "_ask", side_effect=lambda prompt: next(answers)), \
                contextlib.redirect_stderr(io.StringIO()):
            result = cli.scan(self.root)
        self.assertEqual(result.profile.app_type, "ecommerce-cards")
        self.assertEqual(result.profile.warnings, [])

    def test_the_question_accepts_another_type_by_name(self):
        answers = iter(["news", "banking", "n"])
        with mock.patch.object(cli, "_is_interactive", return_value=True), \
                mock.patch.object(cli, "_ask", side_effect=lambda prompt: next(answers)), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.scan(self.root).profile.app_type, "banking")

    def test_keeping_the_type_records_it_as_reviewed(self):
        # Enter keeps "news"; saying yes to saving writes app_type and the declined type as reviewed.
        answers = iter(["news", "", "y"])
        with mock.patch.object(cli, "_is_interactive", return_value=True), \
                mock.patch.object(cli, "_ask", side_effect=lambda prompt: next(answers)), \
                contextlib.redirect_stderr(io.StringIO()):
            result = cli.scan(self.root)
        self.assertEqual(result.profile.app_type, "content")
        self.assertEqual(result.profile.warnings, [])             # not repeated right after the question
        cfg = config.load(self.root)
        self.assertEqual(cfg["app_type"], "content")
        self.assertEqual(cfg["app_type_reviewed"], ["ecommerce-cards"])
        self.assertEqual(cli.scan(self.root, allow_prompt=False).profile.warnings, [])

    def test_saving_replaces_an_empty_key_and_reads_a_bom(self):
        path = os.path.join(self.root, ".masaudit.ini")
        with open(path, "w", encoding="utf-8-sig", newline="\r\n") as fh:   # Windows Notepad
            fh.write("[masaudit]\napp_type =\nfail_on = high\n")
        config.save_app_type(self.root, "banking")
        cfg = config.load(self.root)
        self.assertEqual((cfg["app_type"], cfg["fail_on"]), ("banking", "high"))
        with open(path, encoding="utf-8-sig") as fh:
            self.assertEqual(fh.read().count("app_type"), 1)

    def test_a_reviewed_type_in_the_config_file_is_quiet_and_noted(self):
        with open(os.path.join(self.root, ".masaudit.ini"), "w") as fh:
            fh.write("[masaudit]\napp_type = news\napp_type_reviewed = ecommerce-cards\n")
        result = cli.scan(self.root, allow_prompt=False)
        self.assertEqual(result.profile.warnings, [])
        self.assertTrue(any("app_type_reviewed" in n for n in result.notes))


class PointOfSale(unittest.TestCase):
    """A till names card fields and a reader SDK: one suggestion, `pos`, not two competing ones."""

    READER = {"app/build.gradle.kts": 'implementation("com.stripe:stripeterminal:4.5.0")'}

    def test_a_reader_and_card_fields_suggest_pos_only(self):
        self.assertEqual([w.suggested for w in warnings_for("content", {**CARD, **self.READER})], ["pos"])

    def test_the_suggestion_is_the_only_one_shown(self):
        clues = clues_for({**CARD, **self.READER})
        self.assertEqual([c.app_type for c in profile.distinct(clues)], ["pos"])
        self.assertEqual([c.app_type for c in profile.distinct(clues, "content")], ["pos"])
        # In a pos app, the reader says nothing new, but card fields may mean that it should be `banking`.
        self.assertEqual([c.app_type for c in profile.distinct(clues, "pos")], ["ecommerce-cards"])

    def test_pos_runs_every_banking_check_except_pinning(self):
        skipped = profile._needed("banking", RULES) - profile._needed("pos", RULES)
        self.assertEqual(skipped, {"AND-007", "IOS-007", "IOS-047"})
        self.assertEqual(profile._needed("pos", RULES) - profile._needed("banking", RULES), set())
        for rule in RULES:
            if rule.id in skipped:
                self.assertIn("pinning", rule.not_needed_reason.lower())
                self.assertIn("point-of-sale", rule.not_needed_reason)

    def test_card_fields_do_not_warn_in_a_pos_app(self):
        self.assertEqual(warnings_for("pos", CARD), [])
        clue = clues_for(CARD)[0]
        self.assertIn("banking may fit better", clue.describe("pos"))
        self.assertIn("ecommerce-cards may fit", clue.describe("content"))

    def test_a_declined_pos_no_longer_speaks_for_card_fields(self):
        clues = clues_for({**CARD, **self.READER})
        warnings = profile.check(profile.make("content", "flag"), clues, RULES, reviewed=["pos"])
        self.assertEqual([w.suggested for w in warnings], ["ecommerce-cards"])

    def test_the_warning_says_what_the_suggested_type_skips(self):
        w = warnings_for("ecommerce-cards", self.READER)[0]
        self.assertEqual(w.suggested, "pos")
        self.assertGreater(w.fewer_checks, 0)
        self.assertEqual(w.to_dict()["fewer_checks"], w.fewer_checks)
        self.assertIn(f"It skips {w.fewer_checks} that ecommerce-cards runs.", "\n".join(w.lines()))
        self.assertNotIn("skips", "\n".join(warnings_for("content", self.READER)[0].lines()))

    def test_a_banking_app_with_a_reader_is_left_alone(self):
        self.assertEqual(warnings_for("banking", {**CARD, **self.READER}), [])


class Hostile(unittest.TestCase):
    def test_a_folder_name_cannot_steer_the_suggestion(self):
        clues = clues_for({"--app-type nope/src/main/java/a/Checkout.kt": CARD["app/src/main/java/a/Checkout.kt"]})
        w = profile.check(profile.make("content", "prompt"), clues, RULES)[0]
        self.assertEqual(w.suggested, "ecommerce-cards")

    def test_comment_stripping_is_linear_on_blank_lines(self):
        import time
        text = "pod 'X'\n" + "\n" * 400_000 + "# pod 'Stripe'\n"
        start = time.monotonic()
        cli._without_comments("ios/Podfile", text)
        self.assertLess(time.monotonic() - start, 1.0)

    def test_a_shipping_catalog_folder_still_counts(self):
        self.assertTrue(clues_for({"Shop/Catalog/Checkout.swift": "var cardNumber = \"\""}))


if __name__ == "__main__":
    unittest.main()
