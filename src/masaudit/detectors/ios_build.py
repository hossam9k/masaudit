# SPDX-License-Identifier: Apache-2.0
"""iOS rules: debug tools, entitlements, attestation, and release build settings."""

from __future__ import annotations

import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.ios_code import _COND_KEYS, _cond_tokens, _deps_text, _entitlements, _release_code, _search_code
from masaudit.detectors.ios_project import (
    CODE_SUFFIXES, Origin, Value, _anchor_hits, _is_test_path, _managed_expo, _plist_hit, _setting_hits,
)
from masaudit.model import Rule
from masaudit.parsers import pbxproj, plist, xcconfig


# ============================================================================ build and resilience


_DEBUG_PODS = re.compile(r"^(?:FLEX|FLEXing|Reveal-SDK|netfox|Wormholy|CocoaDebug|DBDebugToolkit|FlipperKit|Flipper"
                         r"|Flipper-[\w-]+|LookinServer|Atlantis|DoraemonKit(?:/[\w]+)?|Bagel|GDPerformanceView-Swift)$")
_POD_LINE = re.compile(r"^[ \t]*pod\s+['\"]([^'\"]+)['\"]([^\n]*)$", re.MULTILINE)
_POD_CONFIGS = re.compile(r"(?::configurations?\s*=>|configurations?\s*:)\s*(\[[^\]]*\]|['\"][^'\"]+['\"])")
_DEBUG_IMPORT = re.compile(
    r"^[ \t]*(?:@?import)\s+(FLEX|netfox|Wormholy|CocoaDebug|DBDebugToolkit|LookinServer|Atlantis|DoraemonKit|FlipperKit)\b"
    r"|^[ \t]*#import\s*<(FLEX|FlipperKit|CocoaDebug|DoraemonKit|LookinServer)/|\b(FLEXManager)\s*\.\s*shared\b",
    re.MULTILINE)


_DEBUG_TOOL_LITERALS = ("FLEX", "netfox", "Wormholy", "CocoaDebug", "DBDebugToolkit", "LookinServer", "Atlantis",
                        "DoraemonKit", "FlipperKit")


def _podfile_debug_pods(text: str) -> Iterator[Tuple[int, str]]:
    """(offset, pod) for debug-tool pods that are linked into a non-test target in every configuration."""
    stack: List[str] = []
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        line = raw_line.split("#", 1)[0]
        t = re.match(r"\s*(?:abstract_)?target\s+['\"]([^'\"]+)['\"]", line)
        if t:
            stack.append(t.group(1))
        elif re.search(r"\bdo\b\s*(?:\|[^|]*\|)?\s*$", line):
            stack.append("")
        m = _POD_LINE.match(line.rstrip("\n"))
        if m:
            name, rest = m.group(1), m.group(2)
            in_test = any("test" in s.lower() for s in stack if s)
            if _DEBUG_PODS.match(name) and not in_test:
                cfg = _POD_CONFIGS.search(rest)
                cfgs = re.findall(r"['\"]([^'\"]+)['\"]", cfg.group(1)) if cfg else []
                if not cfgs or not all(pbxproj.is_debug_config(c) for c in cfgs):
                    yield offset + m.start(1), name
        if re.match(r"\s*end\b", line) and stack:
            stack.pop()
        offset += len(raw_line)


@detector("ios_debug_tool_release")
def debug_tool_release(ctx: Context, rule: Rule) -> Iterable[Hit]:
    reported: Set[str] = set()
    for path in ctx.files(name="Podfile"):
        text = ctx.text(path) or ""
        for off, name in _podfile_debug_pods(text):
            reported.add(name.split("/")[0].split("-")[0].lower())
            line = ctx.line_of(text, off)
            yield Hit(path, line, ctx.snippet(path, line),
                      f"Debug tool pod {name} is linked in every configuration, including Release.")
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path):
            continue
        raw = ctx.text(path)
        if raw is None or not any(t in raw for t in _DEBUG_TOOL_LITERALS) or not _DEBUG_IMPORT.search(raw):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if code is None:
            continue
        for m in _DEBUG_IMPORT.finditer(code):
            name = next(g for g in m.groups() if g)
            key = "flex" if name == "FLEXManager" else name.lower()
            if key in reported or re.search(rf"canImport\s*\(\s*{re.escape(name)}\s*\)", code):
                continue
            reported.add(key)
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"Debug tool {name} is used in code that also compiles into release builds.")


@detector("ios_get_task_allow")
def get_task_allow(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for doc, shipping in _entitlements(ctx):
        if shipping and plist.truthy(plist.get(doc.data, "get-task-allow")):
            yield _plist_hit(ctx, doc, ("get-task-allow",),
                             "get-task-allow is true in entitlements a release build signs with, so any debugger "
                             "can attach to the app.")


@detector("ios_appattest_development")
def appattest_development(ctx: Context, rule: Rule) -> Iterable[Hit]:
    key = "com.apple.developer.devicecheck.appattest-environment"
    for doc, shipping in _entitlements(ctx):
        value = plist.get(doc.data, key)
        if shipping and isinstance(value, str) and value.strip().lower() == "development":
            yield _plist_hit(ctx, doc, (key,),
                             "App Attest uses the development environment in entitlements a release build signs "
                             "with; Apple's production attestation is never requested.")


@detector("ios_release_debug_flag")
def release_debug_flag(ctx: Context, rule: Rule) -> Iterable[Hit]:
    def check(key: str, value: str, _settings: Dict[str, Value], _o: Optional[Origin]) -> Optional[str]:
        if "sdk=iphonesimulator" in key:
            return None
        base = key.split("[", 1)[0]
        syms = _cond_tokens(base, value)
        if base == "GCC_PREPROCESSOR_DEFINITIONS":
            if "DEBUG" in syms and syms["DEBUG"].strip() not in ("0",):
                return f"{base} defines DEBUG={syms['DEBUG']}, so #if DEBUG code compiles into the release build."
            return None
        if "DEBUG" in syms:
            return f"{base} contains DEBUG, so #if DEBUG code compiles into the release build."
        return None

    yield from _setting_hits(ctx, check, lambda k: k.split("[", 1)[0] in _COND_KEYS)


@detector("ios_release_testability")
def release_testability(ctx: Context, rule: Rule) -> Iterable[Hit]:
    def check(key: str, value: str, _settings: Dict[str, Value], origin: Optional[Origin]) -> Optional[str]:
        if key == "ENABLE_TESTABILITY" and xcconfig.is_yes(value):
            return "ENABLE_TESTABILITY = YES exports internal symbols and skips stripping."
        if key == "STRIP_INSTALLED_PRODUCT" and xcconfig.is_no(value):
            return "STRIP_INSTALLED_PRODUCT = NO ships the binary with its symbols."
        if key == "STRIP_SWIFT_SYMBOLS" and xcconfig.is_no(value):
            return "STRIP_SWIFT_SYMBOLS = NO keeps Swift symbols in the shipped binary."
        if key == "STRIP_STYLE" and origin is not None and origin.target.is_app \
                and value.strip().strip('"').lower() in ("debugging", "non-global"):
            return f"STRIP_STYLE = {value.strip()} leaves symbols in the app binary (use all for an app)."
        return None

    yield from _setting_hits(ctx, check, lambda k: k in ("ENABLE_TESTABILITY", "STRIP_INSTALLED_PRODUCT",
                                                         "STRIP_SWIFT_SYMBOLS", "STRIP_STYLE"))


_ATTEST_EVIDENCE = re.compile(
    r"\bDCAppAttestService\b|\bAppAttestProvider\w*|AppleProvider\s*\.\s*appAttest|\bappAttest(?:WithDeviceCheckFallback)?\b"
    r"|\bfreerasp\b|\bTalsec\b|com\.aheaditec|\bApproov\w*|\bapproov\b|\bPromon\b|\biXGuard\b|\bAppdome\b"
    r"|\bZimperium\b|\bzDefend\b|\bVerimatrix\b|\bOneSpan\b|\bBuild38\b")
_ATTEST_LITERALS = ("AppAttest", "appAttest", "freerasp", "Talsec", "aheaditec", "pproov", "Promon", "iXGuard",
                    "Appdome", "Zimperium", "zDefend", "Verimatrix", "OneSpan", "Build38")
_DEVICECHECK = re.compile(r"\bDCDevice\b|\bDeviceCheckProvider\w*|AppleProvider\s*\.\s*deviceCheck")


# React Native: App Attest through React Native Firebase App Check (provider 'appAttest' or
# 'appAttestWithDeviceCheckFallback'; its default on iOS is DeviceCheck), @expo/app-integrity, or a RASP SDK.
_RN_ATTEST_DEPS = re.compile(r"^(?:@expo/app-integrity|freerasp-react-native|@talsec/[\w-]+|[\w@/-]*app-?attest[\w-]*"
                             r"|react-native-device-attest)$",
                             re.IGNORECASE)
_RN_ATTEST_CODE = re.compile(r"['\"`]appAttest(?:WithDeviceCheckFallback)?['\"`]")


@detector("ios_app_attest_missing")
def app_attest_missing(ctx: Context, rule: Rule) -> Iterable[Hit]:
    suffixes = CODE_SUFFIXES + (".kt", ".dart")
    if not ctx.files(*CODE_SUFFIXES) and _managed_expo(ctx) is None:
        return
    if rn_expo.is_rn_app(ctx) and (rn_expo.dep_matching(ctx, _RN_ATTEST_DEPS) or rn_expo.js_evidence(
            ctx, "attest", _RN_ATTEST_CODE, ("appAttest",), keep_strings=True)):
        return
    if _search_code(ctx, _ATTEST_EVIDENCE, suffixes, literals=_ATTEST_LITERALS) \
            or _ATTEST_EVIDENCE.search(_deps_text(ctx)):
        return
    if _search_code(ctx, _DEVICECHECK, suffixes, literals=("DCDevice", "DeviceCheck", "deviceCheck")):
        yield from _anchor_hits(ctx, lambda name: (
            f"App {name} uses DeviceCheck only (a device-level signal, not app integrity); App Attest isn't "
            "integrated, so the server can't tell your app from a modified copy or a script."))
        return
    yield from _anchor_hits(ctx, lambda name: (
        f"App Attest isn't integrated in app {name} (no DCAppAttestService, Firebase App Attest provider or "
        "attestation SDK), so the server can't tell your app from a modified copy or a script."))


# entitlement -> (code evidence regex, feature description)
_ENTITLEMENT_FEATURES: List[Tuple[str, re.Pattern[str], str]] = [
    ("com.apple.developer.healthkit", re.compile(r"\bHKHealthStore\b|\bHealthKit\b|\bhealth\s*:|\bhealthkit\b", re.I),
     "HealthKit"),
    ("com.apple.security.application-groups", re.compile(
        r"suiteName|ApplicationGroupIdentifier|app_?group|appGroup|group\.[\w.-]+\"|home_widget|AppGroup", re.I),
     "App Groups"),
    ("com.apple.developer.icloud-container-identifiers", re.compile(
        r"\bCKContainer\b|\bCloudKit\b|NSUbiquitous|forUbiquityContainerIdentifier|ubiquityIdentityToken|icloud",
        re.I), "iCloud"),
    ("com.apple.developer.homekit", re.compile(r"\bHMHomeManager\b|\bHomeKit\b"), "HomeKit"),
    ("com.apple.developer.nfc.readersession.formats", re.compile(r"\bNFC\w*ReaderSession\b|\bCoreNFC\b|nfc_manager|flutter_nfc"
                                                                 r"|\bYubiKit\b|\bYKF\w+|\bscanNfc\w*|\bNfcTagReader\w*",
                                                                 re.I), "NFC tag reading"),
    ("com.apple.developer.networking.vpn.api", re.compile(r"\bNEVPNManager\b|\bNETunnelProviderManager\b|NetworkExtension"),
     "Personal VPN"),
    ("com.apple.developer.contacts.notes", re.compile(r"\bCNContactNoteKey\b|\bnote\b"), "contact notes"),
    ("com.apple.developer.siri", re.compile(r"\bINPreferences\b|\bIntents\b|\bINInteraction\b|AppIntent|\bSiri", re.I),
     "SiriKit"),
]


@detector("ios_unused_entitlement")
def unused_entitlement(ctx: Context, rule: Rule) -> Iterable[Hit]:
    docs = [(d, s) for d, s in _entitlements(ctx) if s and isinstance(d.data, dict)]
    if not docs:
        return
    suffixes = CODE_SUFFIXES + (".kt", ".dart", ".js", ".ts", ".tsx")
    deps = _deps_text(ctx)
    for key, rx, feature in _ENTITLEMENT_FEATURES:
        holders = [d for d, _s in docs if key in d.data and d.data.get(key) not in (False, None, [], "")]
        if not holders:
            continue
        if rx.search(deps) or _search_code(ctx, rx, suffixes, keep_strings=True):
            continue
        for doc in holders:
            yield _plist_hit(ctx, doc, (key,), f"The {feature} entitlement is granted, and no code uses {feature}.")
