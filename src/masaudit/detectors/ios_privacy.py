# SPDX-License-Identifier: Apache-2.0
"""iOS rules: keyboards, app-switcher snapshots, tracking, privacy manifests, and purpose strings."""

from __future__ import annotations

import bisect
import posixpath
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import rn_expo
from masaudit.detectors.ios_code import (
    _EVAL_POLICY, _NON_TRACKING_PATH, _body, _deps_text, _functions, _release_code, _search_code,
)
from masaudit.detectors.ios_project import (
    CODE_SUFFIXES, PlistDoc, _anchor_hits, _app_plists, _cache, _demo_project, _infoplist_keys, _is_test_path,
    _load_plists, _managed_expo, _plist_hit, _projects, _shipping_plists,
)
from masaudit.model import Rule
from masaudit.parsers import pbxproj, plist
from masaudit.textscan import bracket_match, holds_any


# ============================================================================ platform


_KEYBOARD_METHOD = re.compile(
    r"shouldAllowExtensionPointIdentifier\s+\w+\s*:\s*UIApplication\s*\.\s*ExtensionPointIdentifier"
    r"|shouldAllowExtensionPointIdentifier\s*:\s*\(\s*(?:UIApplicationExtensionPointIdentifier|NSString)"
)
_REFUSES_KEYBOARD = re.compile(
    r"(?:!=|==)\s*(?:UIApplication\s*\.\s*ExtensionPointIdentifier)?\s*\.keyboard\b|\.keyboard\s*(?:!=|==)"
    r"|UIApplicationKeyboardExtensionPointIdentifier|case\s+\.keyboard\b")


@detector("ios_third_party_keyboard")
def third_party_keyboard(ctx: Context, rule: Rule) -> Iterable[Hit]:
    code_files = ctx.files(*CODE_SUFFIXES)
    if not code_files and _managed_expo(ctx) is None:
        return
    found = False
    for path, line, body, _code, _m, _s in _functions(ctx, _KEYBOARD_METHOD):
        found = True
        refuses = _REFUSES_KEYBOARD.search(body) and (re.search(r"\breturn\s+(?:false|NO)\b", body)
                                                       or re.search(r"!=\s*(?:UIApplication\s*\.\s*"
                                                                    r"ExtensionPointIdentifier)?\s*\.keyboard\b|"
                                                                    r"\.keyboard\s*!=", body))
        if not refuses:
            yield Hit(path, line, ctx.snippet(path, line),
                      "shouldAllowExtensionPointIdentifier exists but doesn't return false for keyboards, so "
                      "third-party keyboards still see what users type.")
    if found:
        return
    yield from _anchor_hits(ctx, lambda name: (
        f"App {name} never refuses third-party keyboards (no shouldAllowExtensionPointIdentifier returning false "
        "for .keyboard), so a keyboard with Full Access can log what users type."))


@detector("ios_keyboard_full_access")
def keyboard_full_access(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for doc in _shipping_plists(ctx):
        ext = plist.get(doc.data, "NSExtension")
        if not isinstance(ext, dict) or ext.get("NSExtensionPointIdentifier") != "com.apple.keyboard-service":
            continue
        if plist.truthy(plist.get(ext, "NSExtensionAttributes", "RequestsOpenAccess")):
            yield _plist_hit(ctx, doc, ("NSExtension", "NSExtensionAttributes", "RequestsOpenAccess"),
                             "This keyboard extension requests Full Access (network and shared storage).")


_WORD_TOKEN = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_SECRET_FIELD_WORDS = {"password": "a password", "passwd": "a password", "passcode": "a passcode",
                       "pin": "a PIN", "pincode": "a PIN", "otp": "a one-time code", "cvv": "a card security code",
                       "cvc": "a card security code", "cvv2": "a card security code", "iban": "an account number",
                       "ssn": "a social security number"}
_SECRET_FIELD_PAIRS = {("card", "number"): "a card number", ("card", "no"): "a card number",
                       ("card", "num"): "a card number", ("account", "number"): "an account number",
                       ("account", "no"): "an account number", ("account", "num"): "an account number",
                       ("security", "code"): "a security code"}
# Words that make a password-like label something else: a hint, or a "show password" toggle.
_NOT_SECRET_FIELD = {"hint", "show", "hide", "forgot", "reveal", "visible", "strength"}


def _secret_field_kind(label: str) -> Optional[str]:
    """What secret a field with this name, placeholder or identifier takes (None: nothing sensitive)."""
    tokens = [t.lower() for t in _WORD_TOKEN.findall(label[:200])]
    if not tokens or _NOT_SECRET_FIELD.intersection(tokens):
        return None
    for t in tokens:
        if t in _SECRET_FIELD_WORDS:
            return _SECRET_FIELD_WORDS[t]
    for pair in zip(tokens, tokens[1:]):
        if pair in _SECRET_FIELD_PAIRS:
            return _SECRET_FIELD_PAIRS[pair]
    return None


# Settings that keep the keyboard from learning: a secure field, autocorrection off, or a number pad
# (no predictive text, and third-party keyboards can't replace it).
_NO_LEARNING = (r"(?:isSecureTextEntry|secureTextEntry)\s*=|setSecureTextEntry\s*:"
                r"|autocorrectionType\s*=\s*(?:\.no\b|UITextAutocorrectionTypeNo\b)"
                r"|setAutocorrectionType\s*:\s*UITextAutocorrectionTypeNo\b"
                r"|keyboardType\s*=\s*(?:\.(?:numberPad|decimalPad|phonePad|asciiCapableNumberPad)\b"
                r"|UIKeyboardType(?:NumberPad|DecimalPad|PhonePad|ASCIICapableNumberPad)\b)")
_NO_LEARNING_RX = re.compile(_NO_LEARNING)
_NO_LEARNING_TARGET = re.compile(r"\b(\w+)\s*[?!]?\s*\.\s*(?:" + _NO_LEARNING + r")|\[\s*(\w+)\s+(?:setSecureTextEntry"
                                 r"|setAutocorrectionType\s*:\s*UITextAutocorrectionTypeNo|setKeyboardType)")
_ALERT_FIELD = re.compile(r"\baddTextField\s*(?:\(\s*configurationHandler\s*:\s*)?\{"
                          r"|\baddTextFieldWithConfigurationHandler\s*:\s*\^\s*\([^)]{0,80}\)\s*\{")
_FIELD_LABEL = re.compile(r"\b(?:placeholder|accessibilityIdentifier|accessibilityLabel)\s*=\s*@?\"([^\"\n]{1,120})\"")
_NAMED_FIELD_LABEL = re.compile(r"\b(\w+)\s*[?!]?\s*\.\s*(?:placeholder|accessibilityIdentifier)\s*=\s*@?\"([^\"\n]{1,120})\"")
_UIKIT_FIELD_DECL = re.compile(
    r"\b(?:let|var)\s+(\w+)\s*(?::\s*UITextField\s*[!?]?\s*)?=\s*UITextField\s*\("
    r"|\b(?:let|var)\s+(\w+)\s*:\s*UITextField\s*[!?]?\s*=\s*\{"
    r"|\bUITextField\s*\*\s*(\w+)\s*=\s*\[\s*\[\s*UITextField\s+alloc\s*\]")
_SWIFTUI_FIELD = re.compile(r"(?<![\w.])TextField\s*\(\s*(?:\"([^\"\n]{1,120})\"|([^,()\"\n]{0,120}?(?:\([^()\n]{0,160}\))?))"
                            r"\s*,\s*text\s*:\s*\$([\w.]+)")
_SECURE_FIELD_BINDING = re.compile(r"(?<![\w.])SecureField\s*\([^\n]{0,240}?\btext\s*:\s*\$([\w.]+)")
_SWIFTUI_NO_LEARNING = re.compile(r"\.autocorrectionDisabled\s*\(\s*(?!false\b)|\.disableAutocorrection\s*\(\s*true\b"
                                  r"|\.keyboardType\s*\(\s*\.(?:numberPad|decimalPad|phonePad|asciiCapableNumberPad)\b")
_IB_FIELD = re.compile(r"<textField\b([^>]{0,4000})>")
_IB_ATTR = re.compile(r"\b(placeholder|userLabel|customClass|id)=\"([^\"]{0,200})\"")
_IB_ACCESSIBILITY = re.compile(r"<accessibility\b[^>]{0,400}?\b(?:identifier|label)=\"([^\"]{1,120})\"")
_IB_NO_LEARNING = re.compile(r"\bsecureTextEntry=\"YES\"|\bautocorrectionType=\"no\""
                             r"|\bkeyboardType=\"(?:numberPad|decimalPad|phonePad|asciiCapableNumberPad)\"")
_IB_OUTLET = re.compile(r"<outlet\s+property=\"(\w+)\"\s+destination=\"([^\"]+)\"")


_SWIFTUI_VIEW = re.compile(r"\bstruct\s+(\w+)\s*(?::[^{]{0,200}?\bView\b[^{]{0,200}?)?\{")
_CALL_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


class _SwiftUIViews:
    """The structs of one file, which set a no-learning modifier, and where each name is called: built in
    one pass, so asking about every text field stays linear."""

    def __init__(self, code: str):
        self.code = code
        marks = [m.start() for m in _SWIFTUI_NO_LEARNING.finditer(code)]
        self.anywhere = bool(marks)
        self.names: List[str] = []
        self.starts: List[int] = []
        self.ends: List[int] = []
        self.parent: List[int] = []
        flagged: List[Tuple[int, int]] = []
        self.flagged: Set[int] = set()
        stack: List[int] = []
        for v in _SWIFTUI_VIEW.finditer(code):
            end = bracket_match(code, v.end() - 1, "{", "}")
            while stack and self.ends[stack[-1]] <= v.start():
                stack.pop()
            self.parent.append(stack[-1] if stack else -1)
            stack.append(len(self.names))
            self.names.append(v.group(1))
            self.starts.append(v.start())
            self.ends.append(end)
            k = bisect.bisect_left(marks, v.start())
            if k < len(marks) and marks[k] < end:
                flagged.append((v.start(), end))
                self.flagged.add(len(self.names) - 1)
        merged: List[List[int]] = []
        for a, b in sorted(flagged):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self.covered_starts = [a for a, _b in merged]
        self.covered = merged
        self.calls: Dict[str, List[int]] = {}
        for c in _CALL_NAME.finditer(code):
            self.calls.setdefault(c.group(1), []).append(c.start())
        self.used: Dict[str, bool] = {}

    def _in_flagged(self, pos: int) -> bool:
        k = bisect.bisect_right(self.covered_starts, pos) - 1
        return k >= 0 and pos < self.covered[k][1]

    def no_learning(self, pos: int) -> bool:
        """Does a no-learning modifier reach a field at `pos`: on its own view or a view around it, or on a
        view in this file that uses its view? Outside any struct, the whole file decides, as before 0.6.3."""
        i = bisect.bisect_right(self.starts, pos) - 1
        for _ in range(64):                     # out through enclosing structs to the innermost around `pos`
            if i < 0 or pos < self.ends[i]:
                break
            i = self.parent[i]
        else:
            return self.anywhere
        if i < 0:
            return self.anywhere
        own = i
        while i >= 0:
            if i in self.flagged:
                return True
            i = self.parent[i]
        name = self.names[own]
        if name not in self.used:
            self.used[name] = any(self._in_flagged(p) for p in self.calls.get(name, ()))
        return self.used[name]


def _keyboard_message(label: str, kind: str) -> str:
    return (f"The field \"{label}\" takes {kind}, but it isn't a secure field and keeps autocorrection on, so the "
            "keyboard can learn what is typed and suggest it later.")


def _configured_fields(ctx: Context) -> Set[str]:
    """Names of text fields whose code sets secure entry, autocorrection off or a number pad somewhere."""
    cache = _cache(ctx)
    if "no_learning_fields" not in cache:
        names: Set[str] = set()
        for path in ctx.files(*CODE_SUFFIXES):
            if not holds_any(ctx, path, ("ecureTextEntry", "utocorrectionType", "eyboardType")):
                continue
            for m in _NO_LEARNING_TARGET.finditer(ctx.code(path, keep_strings=False) or ""):
                names.add(m.group(1) or m.group(2))
        cache["no_learning_fields"] = names
    return cache["no_learning_fields"]


@detector("ios_keyboard_cache")
def keyboard_cache(ctx: Context, rule: Rule) -> Iterable[Hit]:
    configured = _configured_fields(ctx)
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, ("TextField", "addTextField")):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        # Alert text fields configured in a closure: the closure holds the whole configuration.
        for m in _ALERT_FIELD.finditer(code):
            end = bracket_match(code, m.end() - 1, "{", "}")
            body = code[m.end():min(end, m.end() + 3000)]
            labels = [lb.group(1) for lb in _FIELD_LABEL.finditer(body)]
            kind = next((k for k in map(_secret_field_kind, labels) if k), None)
            if kind and not _NO_LEARNING_RX.search(body):
                line = ctx.line_of(code, m.start())
                label = next(lb for lb in labels if _secret_field_kind(lb))
                yield Hit(path, line, ctx.snippet(path, line), _keyboard_message(label, kind))
        # UIKit fields created in code.
        assigned: Dict[str, List[str]] = {}
        for lb in _NAMED_FIELD_LABEL.finditer(code):
            assigned.setdefault(lb.group(1), []).append(lb.group(2))
        closure_end = -1        # `let field = UITextField()` inside a `var x: UITextField = { ... }()` is the same field
        for m in _UIKIT_FIELD_DECL.finditer(code):
            if m.start() < closure_end:
                continue
            name = m.group(1) or m.group(2) or m.group(3)
            if m.group(2):
                closure_end = bracket_match(code, m.end() - 1, "{", "}")
            if name in configured:
                continue
            labels = [name] + assigned.get(name, [])
            if m.group(2):          # `var field: UITextField = { ... }()`: the closure configures it
                end = bracket_match(code, m.end() - 1, "{", "}")
                body = code[m.end():min(end, m.end() + 3000)]
                if _NO_LEARNING_RX.search(body):
                    continue
                labels += [lb.group(1) for lb in _FIELD_LABEL.finditer(body)]
            label = next((lb for lb in labels if _secret_field_kind(lb)), None)
            if label is not None:
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line), _keyboard_message(label, _secret_field_kind(label) or ""))
        # SwiftUI: a plain TextField for a secret, with no autocorrection modifier on its view, or on a view in
        # this file that contains it (the modifier is inherited from a parent container).
        if "TextField" in code:
            views = _SwiftUIViews(code)
            # A "show password" toggle swaps a SecureField for a TextField bound to the same value: the user
            # chose to reveal it.
            revealed = set(_SECURE_FIELD_BINDING.findall(code))
            for m in _SWIFTUI_FIELD.finditer(code):
                if m.group(3) in revealed or views.no_learning(m.start()):
                    continue
                title, binding = m.group(1) or m.group(2) or "", m.group(3).rsplit(".", 1)[-1]
                label = title.strip() if _secret_field_kind(title) else binding
                kind = _secret_field_kind(label)
                if kind:
                    line = ctx.line_of(code, m.start())
                    yield Hit(path, line, ctx.snippet(path, line), _keyboard_message(label, kind))
    # Storyboards and XIBs.
    for path in ctx.files(".storyboard", ".xib"):
        if _is_test_path(path) or not holds_any(ctx, path, ("<textField",)):
            continue
        text = ctx.text(path) or ""
        outlets = {dest: prop for prop, dest in _IB_OUTLET.findall(text)}
        for m in _IB_FIELD.finditer(text):
            inner = ""
            if not m.group(0).endswith("/>"):           # text fields don't nest: the next close is this one's
                end = text.find("</textField>", m.end())
                inner = text[m.end():end if end != -1 else m.end()]
            attrs = dict(_IB_ATTR.findall(m.group(1)))
            if attrs.get("customClass") or _IB_NO_LEARNING.search(m.group(1) + inner):
                continue
            outlet = outlets.get(attrs.get("id", ""), "")
            if outlet in configured:
                continue
            labels = [attrs.get("placeholder", ""), attrs.get("userLabel", ""), outlet]
            labels += _IB_ACCESSIBILITY.findall(inner)
            label = next((lb for lb in labels if lb and _secret_field_kind(lb)), None)
            if label is not None:
                line = ctx.line_of(text, m.start())
                yield Hit(path, line, ctx.snippet(path, line), _keyboard_message(label, _secret_field_kind(label) or ""))


_SWITCHER_EVIDENCE = re.compile(
    r"\bsceneCaptureState\b|\bisCaptured\b|capturedDidChangeNotification|userDidTakeScreenshotNotification"
    r"|privacySensitive\s*\(|\.redacted\s*\(\s*reason\s*:\s*\.privacy|\bsecure_application\b|\bscreen_protector\b"
    r"|\bprivacy_screen\b|\bno_screenshot\b|\bflutter_privacy_screen\b|isSecureTextEntry\s*=\s*true[^\n]{0,80}layer"
    r"|screenBlocking|ScreenShield|ScreenProtectorKit|SecureView\b|privacyScreen|PrivacyScreen|BlurWindow"
    r"|appSwitcher|AppSwitcher|snapshotProtect\w*|hideContentsInAppSwitcher|screenSecurity|ScreenSecurity")
_RESIGN_HANDLER = re.compile(
    r"\b(?:func\s+(?:sceneWillResignActive|applicationWillResignActive|sceneDidEnterBackground"
    r"|applicationDidEnterBackground)|-\s*\(\s*void\s*\)\s*(?:applicationWillResignActive|applicationDidEnterBackground"
    r"|sceneWillResignActive|sceneDidEnterBackground))\b")
_COVERS_VIEW = re.compile(r"addSubview|insertSubview|UIVisualEffectView|UIBlurEffect|\bisHidden\s*=|\.alpha\s*=|"
                          r"makeKeyAndVisible|setHidden\s*:|blur|cover|privacy|overlay|obscure|snapshot|lock",
                          re.IGNORECASE)
_COVERS_VIEW_STRICT = re.compile(r"addSubview|insertSubview|UIVisualEffectView|UIBlurEffect|\bisHidden\s*=|"
                                 r"makeKeyAndVisible|setHidden\s*:|privacy|[bB]lur|[cC]over(?:View|Window)\b|"
                                 r"[oO]bscure|[sS]napshot[A-Z]\w*")
_RESIGN_SELECTOR = re.compile(
    r"#selector\s*\(\s*(?:[\w.]+\.)?(\w+)[^)]*\)[^\n]{0,120}?(?:willResignActive|didEnterBackground)Notification"
    r"|(?:willResignActive|didEnterBackground)Notification[^\n]{0,160}?#selector\s*\(\s*(?:[\w.]+\.)?(\w+)")
# A literal from each _SWITCHER_EVIDENCE alternative ("privacy_screen" also in flutter_privacy_screen,
# "AppSwitcher" in hideContentsInAppSwitcher).
_SWITCHER_LITERALS = ("sceneCaptureState", "isCaptured", "capturedDidChangeNotification",
                      "userDidTakeScreenshotNotification", "privacySensitive", "redacted", "secure_application",
                      "screen_protector", "privacy_screen", "no_screenshot", "isSecureTextEntry", "screenBlocking",
                      "ScreenShield", "ScreenProtectorKit", "SecureView", "privacyScreen", "PrivacyScreen", "BlurWindow",
                      "appSwitcher", "AppSwitcher", "snapshotProtect", "screenSecurity", "ScreenSecurity")
_DART_LIFECYCLE_COVER = re.compile(
    r"AppLifecycleState\s*\.\s*(?:inactive|paused|hidden)[\s\S]{0,400}?(?:[oO]verlay|[bB]lur|[oO]bscur|[pP]rivacy|[sS]ecureScreen)"
    r"|(?:[oO]verlay|[bB]lur|[oO]bscur|[pP]rivacy|[sS]ecureScreen)\w*\s*=[^;\n]{0,200}AppLifecycleState\s*\.")
_SCENE_PHASE_COVER = re.compile(r"scenePhase[\s\S]{0,400}?(?:\.blur\s*\(|\.overlay\s*\(|redacted|PrivacyView|"
                                r"LockScreen|Placeholder)")


# React Native: libraries that cover the app-switcher snapshot or block capture on iOS, and JS that shows a
# cover when AppState leaves "active".
_RN_SWITCHER_DEPS = re.compile(r"^(?:expo-screen-capture|react-native-privacy-snapshot|react-native-screenshot-prevent"
                               r"|react-native-prevent-screenshot[\w-]*|react-native-capture-protection"
                               r"|react-native-screenguard|freerasp-react-native|@talsec/[\w-]+)$")
_RN_SWITCHER_CODE = re.compile(
    r"\b(?:enableAppSwitcherProtectionAsync|preventScreenCaptureAsync|usePreventScreenCapture|enableSecureView"
    r"|CaptureProtection|ScreenGuardModule)\b"
    r"|\bAppState\s*\.\s*addEventListener\s*\([\s\S]{0,400}?(?:BlurView|[bB]lur(?:Overlay|Screen|Cover)|[oO]verlay|[oO]bscur|[pP]rivacy[A-Z]"
    r"|[sS]ecureScreen|[cC]over(?:View|Screen)|[lL]ockScreen)")
_RN_SWITCHER_NEEDLES = ("enableAppSwitcherProtectionAsync", "reventScreenCapture", "enableSecureView",
                        "CaptureProtection", "ScreenGuardModule", "AppState")


def _rn_switcher_evidence(ctx: Context) -> bool:
    return bool(rn_expo.dep_matching(ctx, _RN_SWITCHER_DEPS)
                or rn_expo.js_evidence(ctx, "switcher", _RN_SWITCHER_CODE, _RN_SWITCHER_NEEDLES))


@detector("ios_app_switcher_snapshot")
def app_switcher_snapshot(ctx: Context, rule: Rule) -> Iterable[Hit]:
    code_files = ctx.files(*CODE_SUFFIXES)
    if not code_files and _managed_expo(ctx) is None:
        return
    if rn_expo.is_rn_app(ctx) and _rn_switcher_evidence(ctx):
        return
    if _search_code(ctx, _SWITCHER_EVIDENCE, CODE_SUFFIXES + (".dart",), literals=_SWITCHER_LITERALS) or re.search(
            r"\b(?:secure_application|screen_protector|privacy_screen|no_screenshot|flutter_privacy_screen)\s*:",
            _deps_text(ctx)):
        return
    for _p, _l, body, _c, _m, _s in _functions(ctx, _RESIGN_HANDLER):
        if _COVERS_VIEW.search(body):
            return
    # Every _SCENE_PHASE_COVER match holds "scenePhase"; each _DART_LIFECYCLE_COVER alternative "AppLifecycleState".
    if _search_code(ctx, _SCENE_PHASE_COVER, (".swift",), literals=("scenePhase",)) or _search_code(
            ctx, _DART_LIFECYCLE_COVER, (".dart",), include_tests=False, literals=("AppLifecycleState",)):
        return
    # Observers of willResignActive / didEnterBackground: look at the selector they call.
    for path in ctx.files(".swift", ".m"):
        raw = ctx.text(path)
        if raw is None or ("ResignActive" not in raw and "EnterBackground" not in raw):
            continue
        code = _release_code(ctx, path, keep_strings=False) or ""
        for sel in _RESIGN_SELECTOR.finditer(code):
            name = sel.group(1) or sel.group(2)
            for f in re.finditer(rf"\bfunc\s+{re.escape(name)}\s*\(|^\s*-\s*\(\s*void\s*\)\s*{re.escape(name)}\b", code,
                                 re.MULTILINE):
                span = _body(code, f.end())
                if span and _COVERS_VIEW_STRICT.search(code[span[0]:span[1]]):
                    return
    yield from _anchor_hits(ctx, lambda name: (
        f"App {name} never covers its screen when it goes to the background or is recorded (no "
        "sceneWillResignActive overlay, sceneCaptureState check or privacySensitive()), so the app switcher "
        "snapshot and screen recordings show whatever was on screen."))


# ============================================================================ privacy


_IDFA = re.compile(r"\bASIdentifierManager\b|\badvertisingIdentifier\b")


@detector("ios_idfa_without_att")
def idfa_without_att(ctx: Context, rule: Rule) -> Iterable[Hit]:
    uses = []
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path):
            continue
        raw = ctx.text(path)
        if raw is None or ("dvertisingIdentifier" not in raw and "ASIdentifierManager" not in raw):
            continue
        code = _release_code(ctx, path, keep_strings=False) or ""
        m = _IDFA.search(code)
        if m:
            uses.append((path, ctx.line_of(code, m.start())))
    if not uses:
        return
    # Swift `requestTrackingAuthorization {`, Objective-C `requestTrackingAuthorizationWithCompletionHandler:`.
    asks = _search_code(ctx, re.compile(r"\brequestTrackingAuthorization(?:WithCompletionHandler)?\b"),
                        CODE_SUFFIXES + (".dart", ".kt"),
                        literals=("requestTrackingAuthorization",))
    purpose = any("NSUserTrackingUsageDescription" in d.data for d in _shipping_plists(ctx) if isinstance(d.data, dict)) \
        or "NSUserTrackingUsageDescription" in _infoplist_keys(ctx)
    if asks and purpose:
        return
    missing = "App Tracking Transparency prompt (requestTrackingAuthorization)" if not asks \
        else "an NSUserTrackingUsageDescription purpose string"
    for path, line in uses:
        yield Hit(path, line, ctx.snippet(path, line),
                  f"The advertising identifier is read, and the project has no {missing}.")


_RR_CATEGORIES: List[Tuple[str, re.Pattern[str]]] = [
    ("UserDefaults", re.compile(r"\bUserDefaults\b|\bNSUserDefaults\b|@AppStorage\b")),
    ("FileTimestamp", re.compile(
        r"\bFileAttributeKey\s*\.\s*(?:creationDate|modificationDate)\b|\[\s*\.(?:creationDate|modificationDate)\s*\]"
        r"|\b(?:contentModificationDate|creationDate|contentAccessDate|attributeModificationDate)Key\b"
        r"|\bNSFile(?:CreationDate|ModificationDate)\b|\bNSURL(?:Creation|ContentModification|ContentAccess)DateKey\b"
        r"|\bfileModificationDate\s*\(|(?<![\w.])(?:getattrlist|getattrlistbulk|fgetattrlist|getattrlistat|fstatat"
        r"|lstat|fstat|stat)\s*\(")),
    ("SystemBootTime", re.compile(r"\bsystemUptime\b|\bmach_absolute_time\s*\(")),
    ("DiskSpace", re.compile(
        r"\bvolume(?:Available|Total)Capacity(?:ForImportantUsage|ForOpportunisticUsage)?Key\b"
        r"|\bNSURLVolume(?:Available|Total)Capacity\w*Key\b|\bsystemFreeSize\b|\bNSFileSystem(?:Free)?Size\b"
        r"|(?<![\w.])(?:statfs|statvfs|fstatfs|fstatvfs)\s*\(")),
    ("ActiveKeyboards", re.compile(r"\bactiveInputModes\b")),
]
# Per category, literals at least one of which every match of its regex contains (alternative by alternative).
_RR_NEEDLES: Dict[str, Tuple[str, ...]] = {
    "UserDefaults": ("UserDefaults", "@AppStorage"),
    "FileTimestamp": ("FileAttributeKey", "creationDate", "modificationDate", "DateKey", "NSFile",
                      "fileModificationDate", "getattrlist", "stat"),
    "SystemBootTime": ("systemUptime", "mach_absolute_time"),
    "DiskSpace": ("Capacity", "systemFreeSize", "NSFileSystem", "statfs", "statvfs"),
    "ActiveKeyboards": ("activeInputModes",),
}


def _manifests(ctx: Context) -> List[PlistDoc]:
    return [d for d in _load_plists(ctx, ".xcprivacy", "manifests") if isinstance(d.data, dict)]


@detector("ios_required_reason_api")
def required_reason_api(ctx: Context, rule: Rule) -> Iterable[Hit]:
    manifests = _manifests(ctx)
    if not manifests:
        return            # IOS-019 reports the missing manifest
    declared: Set[str] = set()
    for doc in manifests:
        for entry in plist.get(doc.data, "NSPrivacyAccessedAPITypes") or []:
            if not isinstance(entry, dict):
                continue
            cat = entry.get("NSPrivacyAccessedAPIType")
            reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
            if isinstance(cat, str) and isinstance(reasons, list) and reasons:
                declared.add(cat.replace("NSPrivacyAccessedAPICategory", ""))
    todo = [(c, rx) for c, rx in _RR_CATEGORIES if c not in declared]
    for path in ctx.files(*CODE_SUFFIXES):
        if not todo:
            break
        if scope_of(path) != "main" or _is_test_path(path):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if not code:
            continue
        for cat, rx in list(todo):
            if not holds_any(ctx, path, _RR_NEEDLES[cat]):
                continue
            m = rx.search(code)
            if m:
                todo.remove((cat, rx))
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          f"{m.group(0).strip('(').strip()} is a required-reason API (category {cat}), and no "
                          f"PrivacyInfo.xcprivacy in the repo declares NSPrivacyAccessedAPICategory{cat} with a reason.")


# (regex of API use, required keys: any one of these satisfies it)
_PURPOSE_APIS: List[Tuple[re.Pattern[str], Tuple[str, ...], str]] = [
    (re.compile(r"\brequestWhenInUseAuthorization\b|\bstartUpdatingLocation\b|\brequestLocation\s*\("),
     ("NSLocationWhenInUseUsageDescription", "NSLocationAlwaysAndWhenInUseUsageDescription"), "location"),
    (re.compile(r"\brequestAlwaysAuthorization\b"), ("NSLocationAlwaysAndWhenInUseUsageDescription",), "background location"),
    (re.compile(r"\brequestAccess\s*\(\s*for\s*:\s*(?:AVMediaType\s*)?\.video\b|requestAccessForMediaType\s*:\s*AVMediaTypeVideo"
                r"|\bAVCaptureDeviceInput\s*\(|\bsourceType\s*=\s*\.camera\b|UIImagePickerControllerSourceTypeCamera"),
     ("NSCameraUsageDescription",), "the camera"),
    (re.compile(r"\brequestAccess\s*\(\s*for\s*:\s*(?:AVMediaType\s*)?\.audio\b|requestAccessForMediaType\s*:\s*AVMediaTypeAudio"
                r"|\brequestRecordPermission\b|\bAVAudioRecorder\s*\("),
     ("NSMicrophoneUsageDescription",), "the microphone"),
    (re.compile(r"\brequestAccess\s*\(\s*for\s*:\s*(?:CNEntityType\s*)?\.contacts\b|requestAccessForEntityType\s*:\s*CNEntityTypeContacts"
                r"|\benumerateContacts\s*\(|\bunifiedContacts\s*\("),
     ("NSContactsUsageDescription",), "contacts"),
    (re.compile(r"\bPHPhotoLibrary\s*\.\s*requestAuthorization\s*\((?!\s*for\s*:\s*\.addOnly)|\bPHAsset\s*\.\s*fetchAssets\s*\("),
     ("NSPhotoLibraryUsageDescription",), "the photo library"),
    (re.compile(r"\brequestAuthorization\s*\(\s*for\s*:\s*\.addOnly|\bUIImageWriteToSavedPhotosAlbum\s*\("),
     ("NSPhotoLibraryAddUsageDescription", "NSPhotoLibraryUsageDescription"), "saving to the photo library"),
    (re.compile(r"\bHKHealthStore\b[\s\S]{0,400}?\brequestAuthorization\s*\(\s*toShare"),
     ("NSHealthShareUsageDescription", "NSHealthUpdateUsageDescription"), "HealthKit data"),
    (re.compile(r"\bCBCentralManager\s*\(|\bCBPeripheralManager\s*\(|initWithDelegate\s*:[^\]]{0,80}\]\s*;?[^\n]*CBCentralManager"),
     ("NSBluetoothAlwaysUsageDescription",), "Bluetooth"),
    (re.compile(r"\bCMMotionActivityManager\s*\(|\bCMPedometer\s*\("), ("NSMotionUsageDescription",), "motion activity"),
    (re.compile(r"\bSFSpeechRecognizer\s*\.\s*requestAuthorization\b"), ("NSSpeechRecognitionUsageDescription",),
     "speech recognition"),
    (re.compile(r"\brequestAccess\s*\(\s*to\s*:\s*\.event\b|\brequestFullAccessToEvents\b|\brequestWriteOnlyAccessToEvents\b"),
     ("NSCalendarsUsageDescription", "NSCalendarsFullAccessUsageDescription", "NSCalendarsWriteOnlyAccessUsageDescription"),
     "calendars"),
    (re.compile(r"\brequestAccess\s*\(\s*to\s*:\s*\.reminder\b|\brequestFullAccessToReminders\b"),
     ("NSRemindersUsageDescription", "NSRemindersFullAccessUsageDescription"), "reminders"),
    (re.compile(r"\bATTrackingManager\s*\.\s*requestTrackingAuthorization\b"), ("NSUserTrackingUsageDescription",),
     "tracking"),
    (re.compile(r"\bNFC(?:NDEF|Tag|VAS)ReaderSession\s*\("), ("NFCReaderUsageDescription",), "NFC"),
    (_EVAL_POLICY, ("NSFaceIDUsageDescription",), "Face ID"),
]
_PURPOSE_LITERALS = ("Authorization", "requestAccess", "AVCaptureDeviceInput", ".camera", "SourceTypeCamera",
                     "RecordPermission", "AVAudioRecorder", "enumerateContacts", "unifiedContacts", "PHAsset",
                     "SavedPhotosAlbum", "CBCentralManager", "CBPeripheralManager", "CMMotionActivityManager",
                     "CMPedometer", "AccessToEvents", "AccessToReminders", "ReaderSession", "evaluatePolicy",
                     "startUpdatingLocation", "requestLocation")
_PLACEHOLDER = re.compile(r"^\s*(?:todo|tbd|fixme|lorem|placeholder|description|usage description|xxx+)\b|lorem ipsum"
                          r"|^\s*we need (?:access|permission)\.?\s*$|^\s*\$\(PRODUCT_NAME\) (?:needs|requires) access\.?\s*$",
                          re.IGNORECASE)


def _expo_purpose_strings(ctx: Context, expo: rn_expo.ExpoApp) -> Iterator[Hit]:
    """Purpose strings a managed Expo app sets in ios.infoPlist, or through a config plugin's option
    (`["expo-camera", { "cameraPermission": "..." }]`), that are empty or placeholders."""
    info = expo.get("ios", "infoPlist")
    for k, v in (info.items() if isinstance(info, dict) else []):
        if isinstance(k, str) and k.endswith("UsageDescription") and isinstance(v, str) \
                and (not v.strip() or _PLACEHOLDER.search(v)):
            line = expo.line("ios", "infoPlist", k)
            yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                      f"{k} is empty or a placeholder (\"{v.strip()[:40]}\"); people see this text in the permission "
                      "prompt and App Review rejects it.")
    for p in rn_expo.rn.as_list(expo.get("plugins")):
        if not (isinstance(p, list) and len(p) > 1 and isinstance(p[0], str) and isinstance(p[1], dict)):
            continue
        for k, v in p[1].items():
            if isinstance(k, str) and k.endswith("Permission") and isinstance(v, str) \
                    and (not v.strip() or _PLACEHOLDER.search(v)):
                line = expo.line(p[0], k)
                yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                          f"The {p[0]} option {k} is empty or a placeholder (\"{v.strip()[:40]}\"); it becomes the "
                          "purpose string people see in the permission prompt, and App Review rejects it.")


@detector("ios_purpose_string")
def purpose_string(ctx: Context, rule: Rule) -> Iterable[Hit]:
    plists = _app_plists(ctx) or [d for d in _shipping_plists(ctx) if isinstance(d.data, dict)
                                   and "CFBundleIdentifier" in d.data and scope_of(d.path) == "main"]
    if not plists and not _projects(ctx):
        expo = _managed_expo(ctx)
        if expo is not None:
            yield from _expo_purpose_strings(ctx, expo)
        return
    keys: Dict[str, Tuple[PlistDoc, Any]] = {}
    for doc in _shipping_plists(ctx):
        if isinstance(doc.data, dict) and scope_of(doc.path) == "main":
            for k, v in doc.data.items():
                if isinstance(k, str) and (k.endswith("UsageDescription") or k == "NFCReaderUsageDescription"):
                    keys.setdefault(k, (doc, v))
    generated = _infoplist_keys(ctx)
    for k, (doc, v) in keys.items():
        if isinstance(v, str) and (not v.strip() or _PLACEHOLDER.search(v)):
            yield _plist_hit(ctx, doc, (k,), f"{k} is empty or a placeholder (\"{v.strip()[:40]}\"); people see this "
                             "text in the permission prompt and App Review rejects it.")
    expo = _managed_expo(ctx) if not keys else None
    if expo is not None:
        yield from _expo_purpose_strings(ctx, expo)
    have = set(keys) | generated
    # Localized InfoPlist.strings values count too (the bundle's info dictionary merges them).
    for path in ctx.files(".strings"):
        if posixpath.basename(path).lower() == "infoplist.strings" and not _is_test_path(path):
            have.update(re.findall(r"^[ \t]*\"?(\w+UsageDescription)\"?\s*=", ctx.text(path) or "", re.MULTILINE))
    todo = list(_PURPOSE_APIS)
    for path in ctx.files(*CODE_SUFFIXES):
        if not todo:
            break
        if scope_of(path) != "main" or _is_test_path(path):
            continue
        if not holds_any(ctx, path, _PURPOSE_LITERALS):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if not code:
            continue
        for item in list(todo):
            rx, needed, what = item
            if any(k in have for k in needed):
                todo.remove(item)
                continue
            m = rx.search(code)
            if m:
                todo.remove(item)
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          f"This code asks for {what}, and no shipping Info.plist or INFOPLIST_KEY_ setting has "
                          f"{' or '.join(needed)}; the request fails or the app is rejected.")


_TRACKING_DOMAINS = (
    "app-measurement.com", "google-analytics.com", "googleadservices.com", "doubleclick.net", "googlesyndication.com",
    "graph.facebook.com", "connect.facebook.net", "appsflyer.com", "appsflyersdk.com", "adjust.com", "adjust.io",
    "branch.io", "kochava.com", "singular.net", "mixpanel.com", "amplitude.com", "onesignal.com", "braze.com",
    "appboy.com", "segment.io", "segment.com", "flurry.com", "applovin.com", "unityads.unity3d.com", "chartboost.com",
    "vungle.com", "inmobi.com", "ironsrc.com", "criteo.com", "taboola.com", "outbrain.com", "scorecardresearch.com",
    "heapanalytics.com", "clevertap-prod.com", "wzrkt.com", "moengage.com", "leanplum.com", "smartlook.com",
    "uxcam.com", "fullstory.com",
)
_HOST_LITERAL = re.compile(r"\"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(/[^\"\s]*)?\"", re.IGNORECASE)
# A vendor's website, not its SDK endpoint: help.branch.io, docs.mixpanel.com, www.amplitude.com.
_NON_TRACKING_HOST = re.compile(r"^(?:www|help|support|docs|developers?|blog|legal|privacy|status|dashboard)\.",
                                re.IGNORECASE)


def _tracking_domain(host: str) -> Optional[str]:
    h = host.lower()
    for d in _TRACKING_DOMAINS:
        if h == d or h.endswith("." + d):
            return d
    return None


@detector("ios_tracking_domains")
def tracking_domains(ctx: Context, rule: Rule) -> Iterable[Hit]:
    manifests = _manifests(ctx)
    if not manifests:
        return
    tracking = any(plist.truthy(plist.get(d.data, "NSPrivacyTracking")) for d in manifests)
    declared: List[str] = []
    for d in manifests:
        for v in plist.get(d.data, "NSPrivacyTrackingDomains") or []:
            if isinstance(v, str):
                declared.append(v.strip().lower().lstrip("*."))
    seen: Set[str] = set()
    for path in ctx.files(*CODE_SUFFIXES):
        if scope_of(path) != "main" or _is_test_path(path):
            continue
        if not holds_any(ctx, path, _TRACKING_DOMAINS):
            continue
        code = _release_code(ctx, path, keep_strings=True) or ""
        for m in _HOST_LITERAL.finditer(code):
            host = m.group(1).lower()
            dom = _tracking_domain(host)
            if dom is None or (m.group(2) and _NON_TRACKING_PATH.search(m.group(2))) \
                    or (host != dom and _NON_TRACKING_HOST.match(host)):
                continue
            # A declared domain covers itself and its subdomains; a declared subdomain covers only a bare
            # vendor domain in code (`mixpanel.com`), not a sibling host (`api-eu` doesn't cover `api`).
            covered = tracking and any(host == x or host.endswith("." + x) or (host == dom and x.endswith("." + dom))
                                       for x in declared)
            if covered or host in seen:
                continue
            seen.add(host)
            line = ctx.line_of(code, m.start())
            why = "NSPrivacyTracking is not true" if not tracking else "it isn't in NSPrivacyTrackingDomains"
            yield Hit(path, line, ctx.snippet(path, line),
                      f"The app contacts {host}, a known tracking domain, and the privacy manifest doesn't declare "
                      f"it ({why}).")


# ============================================================================ privacy and build


PRIVACY_MANIFEST = "PrivacyInfo.xcprivacy"


def _exists_under(ctx: Context, folder: str, name: str) -> bool:
    folder = posixpath.normpath(folder) if folder else ""
    prefix = "" if folder in ("", ".") else folder.rstrip("/") + "/"
    found = any(f.startswith(prefix) and f.rsplit("/", 1)[-1] == name
                for listing in (ctx.project.files, ctx.all_names(links=True, excluded=True)) for f in listing)
    return found or not ctx.names_complete       # past the listing cap it may exist: all_names noted it


# An app target that only hosts unit tests (WireDataModelTestHost, Utilities-tests-host).
_TEST_HOST = re.compile(r"(?i)tests?[-_ ]?host(?:app)?$|^test[-_ ]?host")


def _macos_only(proj: pbxproj.Project, target: pbxproj.Target) -> bool:
    """A Mac app: SDKROOT macosx in the target's settings (or the project's, when the target sets none), or a
    Flutter project's macos/ runner."""
    if proj.path.startswith("macos/") or "/macos/" in proj.path:
        return True
    roots = {str(c.settings.get("SDKROOT", "")).strip('"') for c in target.configs.values()} - {""}
    if not roots:
        roots = {str(c.settings.get("SDKROOT", "")).strip('"') for c in proj.project_configs().values()} - {""}
    return bool(roots) and roots <= {"macosx"}


@detector("ios_privacy_manifest")
def privacy_manifest(ctx: Context, rule: Rule) -> Iterable[Hit]:
    projects = list(_projects(ctx))
    if not projects:
        if _managed_expo(ctx) is not None:
            ctx.note_unknown(f"Managed Expo app: `expo prebuild` writes {PRIVACY_MANIFEST} from `ios.privacyManifests` "
                             "in the app config. Check that it declares the required-reason APIs your code and SDKs use.")
        else:
            ctx.note_unknown(f"No Xcode project was found, so app targets couldn't be checked for {PRIVACY_MANIFEST}.")
        return
    for proj in projects:
        if _demo_project(ctx, proj):
            continue
        in_project = any(isinstance(o, dict) and o.get("isa") == "PBXFileReference"
                         and proj.file_name(oid) == PRIVACY_MANIFEST for oid, o in proj.objects.items())
        for target in proj.targets():
            if not target.is_app or _TEST_HOST.search(target.name) or _macos_only(proj, target):
                continue                      # a unit-test host app or a Mac app: neither ships to the iOS App Store
            refs = proj.phase_files(target, "PBXResourcesBuildPhase")
            if any(proj.file_name(r) == PRIVACY_MANIFEST for r in refs):
                continue
            if any(_exists_under(ctx, g, PRIVACY_MANIFEST) for g in target.synchronized_groups):
                continue
            if in_project:
                msg = (f"{PRIVACY_MANIFEST} is in the project but not in app target {target.name}'s "
                       "Copy Bundle Resources, so it doesn't ship.")
            else:
                msg = f"App target {target.name} has no {PRIVACY_MANIFEST}."
            yield Hit(proj.path, target.line, ctx.snippet(proj.path, target.line), msg)
