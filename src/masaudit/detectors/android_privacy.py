# SPDX-License-Identifier: Apache-2.0
"""Android rules: permissions, identifiers, screen content, input fields, and device integrity."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import dart_project, rn_expo
from masaudit.detectors.android_code import _camel, _function_at, _is_import, _match, _sites
from masaudit.detectors.android_modules import _module_kinds, _module_of, _scope
from masaudit.detectors.android_project import (
    _ack, _code_files, _code_files_any, _expo_anchor, _hit, _main_application, _managed_expo, _manifests,
    _release_path, _sdk_value, _simple,
)
from masaudit.model import Rule
from masaudit.parsers import manifest
from masaudit.parsers.xmlsafe import Element
from masaudit.safety import small_int
from masaudit.textscan import holds_any, name_index, text_memo, without_comments, xml_tags


# ---------------------------------------------------------------------------- input fields

_SECRET_WORDS = {"password", "passwd", "passcode", "pin", "pincode"}
_SENSITIVE_WORDS = {"otp", "cvv", "cvc", "cvv2", "iban", "ssn"}
_SENSITIVE_PAIRS = {("card", "number"), ("account", "number"), ("security", "code"), ("verification", "code"),
                    ("one", "time")}
_EDIT_NEW = re.compile(r"(?<![\w.])(?:new\s+)?(?:EditText|AppCompatEditText|TextInputEditText)\s*\(")
# Input types that keep the keyboard from learning: password variations and the no-suggestions flag.
_NO_LEARN = re.compile(r"PASSWORD|NO_SUGGESTIONS|NO_PERSONALIZED_LEARNING|[Pp]assword|textNoSuggestions"
                       r"|flagNoPersonalizedLearning")


_XML_EDIT_TEXT = re.compile(r"<(?:[\w.]+\.)?(?:EditText|TextInputEditText|AppCompatEditText)\b")


def _field_kind(text: str) -> str:
    """"secret" (password, PIN), "sensitive" (one-time code, card or account number), or ""."""
    tokens = [t for piece in re.findall(r"[A-Za-z0-9]+", text) for t in _camel(piece)]
    if any(t in _SECRET_WORDS for t in tokens):
        return "secret"
    if any(t in _SENSITIVE_WORDS for t in tokens) or any(p in _SENSITIVE_PAIRS for p in zip(tokens, tokens[1:])):
        return "sensitive"
    return ""


def _learns(kind: str, input_type: Optional[str]) -> bool:
    """Does a field of this kind with this input type let the keyboard learn what is typed? A password or PIN
    field needs a password type or no suggestions; another sensitive field only when it takes free text."""
    if input_type is not None and _NO_LEARN.search(input_type):
        return False
    if kind == "secret":
        return True
    return input_type is None or not re.search(r"(?i)number|phone|datetime|date\b", input_type)


@detector("android_keyboard_cache")
def keyboard_cache(ctx: Context, rule: Rule) -> Iterable[Hit]:
    # Layout XML: password and PIN fields belong to XPL-033 (shown and learned); here, other sensitive fields.
    for path in ctx.files(".xml"):
        if "/res/layout" not in "/" + path:
            continue
        text = ctx.text(path) or ""
        if "EditText" not in text:
            continue
        clean = without_comments(text, blank=True)
        for at, tag in xml_tags(clean, _XML_EDIT_TEXT):
            names = " ".join(re.findall(r"android:(?:id|hint|autofillHints)\s*=\s*\"([^\"]*)\"", tag))
            if _field_kind(names) != "sensitive" or "android:password=\"true\"" in tag or _NO_LEARN.search(tag):
                continue
            it = re.search(r"android:inputType\s*=\s*\"([^\"]*)\"", tag)
            if _learns("sensitive", it.group(1) if it else None):
                yield _hit(ctx, path, ctx.line_of(clean, at),
                           "This field takes a one-time code, card or account number as free text, so the keyboard "
                           "can learn it and suggest it later (no textNoSuggestions).")
    # Code: an EditText built in Kotlin or Java, with its hint and the last input type it is given.
    for path, code, blank in _code_files_any(ctx, ("EditText(",)):
        for m in _sites(_EDIT_NEW.finditer(blank)):
            lo, hi, _fn = _function_at(blank, m.start())
            end = _match(blank, m.end() - 1, "(", ")")
            block = re.match(r"\s*\.\s*(?:apply|also)\s*\{", blank[end + 1:end + 40])
            region_end = _match(blank, end + 1 + block.end() - 1, "{", "}") if block else end
            region = code[m.start():region_end + 1]
            var = re.search(r"\b(?:val|var)\s+(\w+)\s*(?::\s*\w+\s*)?=\s*$|\b(?:EditText|\w*EditText)\s+(\w+)\s*=\s*$",
                            blank[max(lo, m.start() - 80):m.start()])
            name = (var.group(1) or var.group(2)) if var else None
            later = " ".join(_field_settings(code, name, region_end + 1, hi)) if name else ""
            hint = re.search(r"(?:\bhint\s*=|\bsetHint\s*\()\s*\"([^\"\n]*)\"", region + " " + later)
            kind = _field_kind(hint.group(1)) if hint else ""
            if not kind or re.search(r"(?:imeOptions\s*=|setImeOptions\s*\()[^\n;]*NO_PERSONALIZED_LEARNING",
                                     region + " " + later):
                continue
            types = list(re.finditer(r"(?:\binputType\s*=|\bsetInputType\s*\()\s*([^\n;]*)", region + " " + later))
            input_type = types[-1].group(1) if types else None
            if input_type is not None and not re.search(r"InputType\s*\.|TYPE_", input_type):
                continue          # a type masaudit can't resolve
            if _learns(kind, input_type):
                what = "password or PIN" if kind == "secret" else "one-time code, card or account number"
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"This {what} field's input type lets the keyboard learn what is typed and suggest it "
                           "later (no password type or TYPE_TEXT_FLAG_NO_SUGGESTIONS).")


# ---------------------------------------------------------------------------- privacy: identifiers

_HW_ID = re.compile(
    r"\bSettings\s*\.\s*Secure\s*\.\s*ANDROID_ID\b|\bSecure\s*\.\s*getString\s*\([^)]*\"android_id\"|"
    r"\bBuild\s*\.\s*(?:getSerial\s*\(\s*\)|SERIAL\b)|"
    r"(?:\b\w*(?:[Tt]elephony|[Pp]hone|\btm|\bTM)\w*\s*\??|\))\s*\.\s*(?:getDeviceId|getImei|getMeid"
    r"|getSimSerialNumber|getSubscriberId)\s*\(|"
    r"\bgetMacAddress\s*\(\s*\)|\bgetHardwareAddress\s*\(\s*\)|\.\s*hardwareAddress\b|"
    r"\b(?:wifiInfo|connectionInfo|info)\s*\??\s*\.\s*macAddress\b|"
    r"\b\w*(?:[Tt]elephony|[Pp]hone)\w*\s*\??\s*\.\s*(?:imei|meid|deviceId|simSerialNumber|subscriberId)\b|"
    r"\b\w*[Aa]dapter\s*\??\s*\.\s*(?:address\b|getAddress\s*\(\s*\))")


@detector("android_hardware_id")
def hardware_id(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files_any(ctx, ("ANDROID_ID", "android_id", "Telephony", "getSerial", "SERIAL",
                                                   "MacAddress", "macAddress", "HardwareAddress", "hardwareAddress",
                                                   "BluetoothAdapter")):
        raw = ctx.text(path) or ""
        tele = "Telephony" in raw
        bt = "Bluetooth" in raw
        for m in _sites(_HW_ID.finditer(code)):
            if _is_import(blank, m.start()) or blank[m.start()] == " ":
                continue
            text = m.group(0)
            if re.search(r"get(?:DeviceId|Imei|Meid|SimSerialNumber|SubscriberId)", text) and not tele:
                continue
            if text.startswith(")") and not re.search(r"TelephonyManager|TELEPHONY_SERVICE",
                                                      code[max(0, m.start() - 150):m.start()]):
                continue          # `(... as TelephonyManager).getImei()`, not `account().getDeviceId()`
            if "dapter" in text and not bt:
                continue
            kind = "ANDROID_ID" if "ANDROID_ID" in text or "android_id" in text else "a hardware identifier"
            yield _hit(ctx, path, ctx.line_of(code, m.start()),
                       f"The app reads {kind} ({text.lstrip(').').strip()[:40]}), which can track the user across "
                       "apps or resets.")


# ---------------------------------------------------------------------------- platform features and absence checks

_SAFETYNET_ATTEST = re.compile(r"\bSafetyNet\s*\.\s*getClient\s*\([^)]*\)\s*\.\s*attest\s*\(|\bSafetyNetClient\b[^\n;]*"
                               r"\.\s*attest\s*\(|\bSafetyNetApi\s*\.\s*attest\s*\(|\bSafetyNet\s*\.\s*SafetyNetApi\s*\.\s*"
                               r"attest\s*\(|\bSafetyNetAppCheckProviderFactory\b")


@detector("android_safetynet")
def safetynet(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "SafetyNet"):
        for m in _SAFETYNET_ATTEST.finditer(blank):
            if _is_import(blank, m.start()):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "The app still calls SafetyNet Attestation, which Google turned off in January 2025, so "
                       "any decision based on it is broken.")


def _evidence(ctx: Context, key: str, code_rx: re.Pattern[str], dep_rx: re.Pattern[str],
              layouts: bool = False, needles: Tuple[str, ...] = ()) -> bool:
    """Is there any evidence of a control in shipping code, build files, or Flutter/RN manifests?
    With layouts=True, layout and style XML counts too (view attributes such as filterTouchesWhenObscured).
    `needles`: literals (case-sensitive) at least one of which every match of code_rx contains."""
    def compute() -> bool:
        for path in ctx.files(".kt", ".java", ".dart", ".js", ".ts", ".tsx", ".xml"):
            if path.endswith(".xml") and not (layouts and re.search(r"/res/(?:layout|values)[\w-]*/", "/" + path)):
                continue
            if scope_of(path) == "test":
                continue
            if needles and not holds_any(ctx, path, needles):
                continue
            raw = ctx.text(path) or ""
            if not code_rx.search(raw):
                continue
            if path.endswith(".xml"):
                if code_rx.search(without_comments(raw)):
                    return True
                continue
            if code_rx.search(ctx.code(path, True) or ""):
                return True
        for path in ctx.files(".gradle", ".kts", ".toml", ".yaml", ".json", ".lock"):
            base = path.rsplit("/", 1)[-1]
            if path.endswith((".yaml", ".lock", ".json")) and base not in ("pubspec.yaml", "pubspec.lock",
                                                                            "package.json"):
                continue
            text = ctx.code(path, True) if path.endswith((".gradle", ".kts")) else ctx.text(path)
            if text and dep_rx.search(text):
                return True
        return False
    return ctx.memo("evidence:" + key, compute)


def _is_app_project(ctx: Context) -> bool:
    return _main_application(ctx) is not None and (
        any(k == "app" for k in _module_kinds(ctx).values()) or not _module_kinds(ctx))


# Commercial RASP SDKs, accepted as evidence by the absence rules.
_RASP = (r"(?i:com\.aheaditec\.talsec|freerasp|\bpromon\b|dexguard|io\.approov|approov|zimperium|verimatrix|onespan"
         r"|build38|appdome)")
_SCREEN_EVIDENCE = re.compile(r"\bFLAG_SECURE\b|setRecentsScreenshotEnabled\s*\(\s*false|SecureFlagPolicy\s*\.\s*SecureOn"
                              r"|\bsetSecure\s*\(\s*true|secureFlagPolicy|screen_protector|no_screenshot"
                              r"|secure_application|flutter_windowmanager|[Ss]creenshotPrevent|[Pp]reventScreenCapture"
                              r"|[Pp]reventScreenshot")
# A literal from each alternative above, in order (the [Ss] and [Pp] classes left out).
_SCREEN_NEEDLES = ("FLAG_SECURE", "setRecentsScreenshotEnabled", "SecureFlagPolicy", "setSecure", "secureFlagPolicy",
                   "screen_protector", "no_screenshot", "secure_application", "flutter_windowmanager",
                   "creenshotPrevent", "reventScreenCapture", "reventScreenshot")
_SCREEN_DEPS = re.compile(r"screen_protector|no_screenshot|secure_application|flutter_windowmanager|"
                          r"react-native-(?:screenshot-prevent|prevent-screenshot|screenguard|capture-protection"
                          r"|flag-secure)|expo-screen-capture|" + _RASP, re.IGNORECASE)


@detector("android_no_screenshot_protection")
def no_screenshot_protection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    expo = None if _is_app_project(ctx) else _expo_anchor(ctx)
    if not _is_app_project(ctx) and expo is None:
        return
    if _evidence(ctx, "screenshot", _SCREEN_EVIDENCE, _SCREEN_DEPS, needles=_SCREEN_NEEDLES):
        return
    if expo is not None:
        yield _hit(ctx, *expo, "No screen-capture protection found for this Expo app (expo-screen-capture, or a "
                   "library that sets FLAG_SECURE), so screenshots, screen recording and the recents thumbnail can "
                   "capture balances, card numbers or one-time codes.")
        return
    outside = dart_project.outside_packages(ctx)
    if outside:
        ctx.note_unknown("No FLAG_SECURE was found, but local Flutter packages outside the scanned folder ("
                         + ", ".join(outside[:5]) + ") weren't scanned and may set it. Scan the repository root "
                         "to check them.")
        return
    main = _main_application(ctx)
    if main is None:
        return
    path, app = main
    yield _hit(ctx, path, app.line,
               "No screen gets FLAG_SECURE (or SecureFlagPolicy.SecureOn), so screenshots, screen recording and the "
               "recents thumbnail can capture balances, card numbers or one-time codes.")


_OVERLAY_EVIDENCE = re.compile(r"filterTouchesWhenObscured|setHideOverlayWindows\s*\(\s*true|FLAG_WINDOW_IS_OBSCURED"
                               r"|FLAG_WINDOW_IS_PARTIALLY_OBSCURED|onFilterTouchEventForSecurity")
_OVERLAY_NEEDLES = ("filterTouchesWhenObscured", "setHideOverlayWindows", "FLAG_WINDOW_IS_",
                    "onFilterTouchEventForSecurity")


# A label for an action an overlay would trick the user into confirming.
_SENSITIVE_ACTION = re.compile(r"(?i)\b(?:pay(?:ment)?|transfer|send\s+money|confirm|authori[sz]e|approve|withdraw"
                               r"|purchase|grant)\b")
_BUTTON_NEW = re.compile(r"(?<![\w.])(?:new\s+)?(?:Button|MaterialButton|AppCompatButton)\s*\(")
_XML_BUTTON = re.compile(r"<(?:[\w.]+\.)?(?:Button|MaterialButton|AppCompatButton)\b")
_XML_LAYOUT = re.compile(r"<(?:[\w.]+\.)?\w*Layout\b")
_VIEW_FILTER = re.compile(r"filterTouchesWhenObscured|setFilterTouchesWhenObscured|onFilterTouchEventForSecurity"
                          r"|FLAG_WINDOW_IS_(?:PARTIALLY_)?OBSCURED")


def _window_overlay_filter(ctx: Context) -> bool:
    """Is the filter set for a whole window: on the decor view, in a theme or style (res/values), or by hiding
    overlay windows?"""
    def compute() -> bool:
        for path, _code, blank in _code_files(ctx, "setHideOverlayWindows"):
            if scope_of(path) != "test" and re.search(r"\bsetHideOverlayWindows\s*\(\s*true", blank):
                return True
        for path, _code, blank in _code_files(ctx, "filterTouchesWhenObscured"):
            if scope_of(path) != "test" and re.search(r"decorView\s*\.\s*(?:filterTouchesWhenObscured\s*=\s*true|"
                                                      r"setFilterTouchesWhenObscured\s*\(\s*true)|getDecorView\s*\("
                                                      r"\s*\)\s*\.\s*setFilterTouchesWhenObscured\s*\(\s*true", blank):
                return True
        for path in ctx.files(".xml"):
            if re.search(r"/res/values[\w-]*/", "/" + path) and "filterTouchesWhenObscured" in (ctx.text(path) or ""):
                return True
        return False
    return bool(ctx.memo("overlay_window", compute))


def _string_res(ctx: Context) -> Dict[str, str]:
    """`@string/name` values from res/values*/strings*.xml (the first one found wins)."""
    def compute() -> Dict[str, str]:
        out: Dict[str, str] = {}
        for path in ctx.files(".xml"):
            if not re.search(r"/res/values[\w-]*/[^/]*strings[^/]*\.xml$", "/" + path):
                continue
            for m in re.finditer(r"<string\s+name=\"(\w+)\"[^>]{0,400}>([^<]{0,200})</string>", ctx.text(path) or ""):
                out.setdefault(m.group(1), m.group(2))
        return out
    return ctx.memo("string_res", compute)


_FIELD_SETTING = re.compile(r"(?=(\b(\w+)\s*\.\s*(hint\s*=|setHint\s*\(|inputType\s*=|setInputType\s*\("
                            r"|imeOptions\s*=|setImeOptions\s*\()[^\n;]*))")


def _field_settings(code: str, name: str, lo: int, hi: int) -> List[str]:
    """The `name.hint = ...`, `name.inputType = ...` (and set...) statements in code[lo:hi], each cut at `hi`,
    as a search of that slice finds them, from one pass over the file (one per field was quadratic)."""
    if not re.fullmatch(r"\w+", name):
        return [x.group(0) for x in re.finditer(
            r"\b" + re.escape(name) + r"\s*\.\s*(?:hint\s*=|setHint\s*\(|inputType\s*=|setInputType\s*\("
            r"|imeOptions\s*=|setImeOptions\s*\()[^\n;]*", code[lo:hi])]

    def build() -> Dict[str, Tuple[List[int], List[re.Match[str]]]]:
        out: Dict[str, Tuple[List[int], List[re.Match[str]]]] = {}
        for m in _FIELD_SETTING.finditer(code):
            starts, found = out.setdefault(m.group(2), ([], []))
            starts.append(m.start(1))
            found.append(m)
        return out
    starts, found = text_memo(code, ("and_field_settings",), build).get(name, ([], []))
    texts, taken = [], lo                       # a search finds matches that don't overlap: skip those inside one
    for k in range(bisect.bisect_left(starts, lo), len(starts)):
        m = found[k]
        if m.start(1) >= hi:
            break
        if m.start(1) < taken or m.end(3) > hi:
            continue
        taken = min(m.end(1), hi)
        texts.append(code[m.start(1):taken])
    return texts


_FILTERS_TOUCHES = r"\s*\.\s*(?:filterTouchesWhenObscured\s*=\s*true|setFilterTouchesWhenObscured\s*\(\s*true)"


def _filters_touches(blank: str, name: str) -> bool:
    """Does `name.filterTouchesWhenObscured = true` appear anywhere in the file? One pass per file for every
    name (a search of the file per button made a file of buttons quadratic)."""
    if re.fullmatch(r"[A-Za-z_]\w*", name):
        return name in name_index(blank, _FILTERS_TOUCHES)
    return re.search(r"\b" + re.escape(name) + _FILTERS_TOUCHES, blank) is not None


def _unprotected_sensitive_buttons(ctx: Context) -> Iterator[Hit]:
    """The app filters obscured touches on some views only: report buttons for sensitive actions (pay, confirm,
    transfer) that don't, in code (`Button(context).apply { text = ... }`) and in layout XML."""
    msg = ("This button confirms a sensitive action but doesn't filter touches when another window covers it, while "
           "other views in the app do. A partial overlay can trick the user into tapping it.")
    for path, code, blank in _code_files_any(ctx, ("Button(",)):
        if scope_of(path) == "test":
            continue
        for m in _sites(_BUTTON_NEW.finditer(blank)):
            end = _match(blank, m.end() - 1, "(", ")")
            rest = re.match(r"\s*\{", blank[end + 1:end + 40])
            if rest:                                       # object : Button(context) { ... }
                end = _match(blank, end + 1 + rest.end() - 1, "{", "}")
            block = re.match(r"\s*\.\s*(?:apply|also)\s*\{", blank[end + 1:end + 40])
            if not block:
                continue
            open_brace = end + 1 + block.end() - 1
            region = code[m.start():_match(blank, open_brace, "{", "}") + 1]
            label = re.search(r"(?:\btext\s*=|\bsetText\s*\()\s*\"([^\"\n]*)\"", region)
            if not label or not _SENSITIVE_ACTION.search(label.group(1)) or _VIEW_FILTER.search(region):
                continue
            var = re.search(r"\b(?:val|var)\s+(\w+)\s*(?::\s*\w+\s*)?=\s*$|\b(\w+)\s*=\s*$",
                            blank[max(0, m.start() - 80):m.start()])
            name = (var.group(1) or var.group(2)) if var else None
            if name and _filters_touches(blank, name):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()), msg)
    strings = None
    for path in ctx.files(".xml"):
        if "/res/layout" not in "/" + path or scope_of(path) == "test":
            continue
        text = ctx.text(path) or ""
        if "Button" not in text:
            continue
        clean = without_comments(text, blank=True)
        if "filterTouchesWhenObscured=\"true\"" in clean and any(
                "filterTouchesWhenObscured=\"true\"" in tag for _at, tag in xml_tags(clean, _XML_LAYOUT)):
            continue          # a container filters touches for everything inside it
        for at, tag in xml_tags(clean, _XML_BUTTON):
            if "filterTouchesWhenObscured=\"true\"" in tag:
                continue
            shown = re.search(r"android:text\s*=\s*\"([^\"]*)\"", tag)
            if not shown:
                continue
            words = shown.group(1)
            if words.startswith("@string/"):
                if strings is None:
                    strings = _string_res(ctx)
                words = words[8:].replace("_", " ") + " " + strings.get(words[8:], "")
            if _SENSITIVE_ACTION.search(words):
                yield _hit(ctx, path, ctx.line_of(clean, at), msg)


@detector("android_no_overlay_protection")
def no_overlay_protection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    expo = None if _is_app_project(ctx) else _expo_anchor(ctx)
    if expo is not None:
        if not _evidence(ctx, "overlay", _OVERLAY_EVIDENCE, re.compile(_RASP), layouts=True, needles=_OVERLAY_NEEDLES):
            yield _hit(ctx, *expo, "No overlay (tapjacking) protection found for this Expo app: nothing sets "
                       "filterTouchesWhenObscured or hides overlay windows, so a partial overlay can trick users into "
                       "confirming actions. Add it to MainActivity with a config plugin.")
        return
    if not _is_app_project(ctx):
        # no app manifest to anchor a whole-app finding, but code that protects some views can still be checked
        if _evidence(ctx, "overlay", _OVERLAY_EVIDENCE, re.compile(_RASP), layouts=True, needles=_OVERLAY_NEEDLES) \
                and not _window_overlay_filter(ctx):
            yield from _unprotected_sensitive_buttons(ctx)
        return
    hide_perm = None
    for path, root in _manifests(ctx):
        if not _release_path(ctx, path):
            continue
        for p in manifest.uses_permissions(root):
            if p.get("android:name") == "android.permission.HIDE_OVERLAY_WINDOWS":
                hide_perm = (path, p.line)
    calls = []
    for path, _code, blank in _code_files(ctx, "setHideOverlayWindows"):
        for m in re.finditer(r"\bsetHideOverlayWindows\s*\(\s*true", blank):
            calls.append((path, ctx.line_of(blank, m.start())))
    if hide_perm and not calls:
        yield _hit(ctx, hide_perm[0], hide_perm[1],
                   "HIDE_OVERLAY_WINDOWS is declared but no screen calls setHideOverlayWindows(true), so overlays "
                   "are never hidden.")
        return
    if calls and not hide_perm:
        path, line = calls[0]
        yield _hit(ctx, path, line,
                   "setHideOverlayWindows(true) needs the HIDE_OVERLAY_WINDOWS permission, which the manifest doesn't "
                   "declare, so the call does nothing.")
        return
    if _evidence(ctx, "overlay", _OVERLAY_EVIDENCE, re.compile(_RASP), layouts=True, needles=_OVERLAY_NEEDLES):
        if not (calls and hide_perm) and not _window_overlay_filter(ctx):
            yield from _unprotected_sensitive_buttons(ctx)
        return
    main = _main_application(ctx)
    if main is None:
        return
    path, app = main
    yield _hit(ctx, path, app.line,
               "No screen filters touches when another window covers it (filterTouchesWhenObscured or "
               "setHideOverlayWindows), so a partial overlay can trick users into confirming actions. Android 12+ "
               "blocks most full overlays, but not partial ones.")


_INTEGRITY_EVIDENCE = re.compile(r"IntegrityManagerFactory|StandardIntegrityManager|prepareIntegrityToken|requestIntegrityToken"
                                 r"|PlayIntegrityAppCheckProviderFactory|AndroidProvider\s*\.\s*playIntegrity"
                                 r"|app_integrity_checker")
_INTEGRITY_NEEDLES = ("IntegrityManagerFactory", "StandardIntegrityManager", "prepareIntegrityToken",
                      "requestIntegrityToken", "PlayIntegrityAppCheckProviderFactory", "playIntegrity",
                      "app_integrity_checker")
# React Native: @react-native-firebase/app-check, react-native-google-play-integrity, @expo/app-integrity.
_INTEGRITY_DEPS = re.compile(r"com\.google\.android\.play:integrity|play[-.]integrity|firebase[-_/]app[-_]?check|"
                             r"app_integrity_checker|appcheck-playintegrity|@expo/app-integrity|react-native-device-attest|"
                             + _RASP, re.IGNORECASE)


@detector("android_no_play_integrity")
def no_play_integrity(ctx: Context, rule: Rule) -> Iterable[Hit]:
    expo = None if _is_app_project(ctx) else _expo_anchor(ctx)
    if not _is_app_project(ctx) and expo is None:
        return
    if _evidence(ctx, "integrity", _INTEGRITY_EVIDENCE, _INTEGRITY_DEPS, needles=_INTEGRITY_NEEDLES):
        return
    if _evidence(ctx, "safetynet", _SAFETYNET_ATTEST, re.compile(r"play-services-safetynet"), needles=("SafetyNet",)):
        return                       # AND-044 reports the SafetyNet call instead
    if expo is not None:
        yield _hit(ctx, *expo, "No Play Integrity integration found for this Expo app (no App Check or Play "
                   "Integrity library), so the backend can't tell this app from a modified copy or a script.")
        return
    main = _main_application(ctx)
    if main is None:
        return
    path, app = main
    yield _hit(ctx, path, app.line,
               "No Play Integrity integration found (no integrity dependency, IntegrityManager call, or App Check "
               "provider), so the backend can't tell this app from a modified copy or a script.")


_SECURE_CLEARED = re.compile(r"\bclearFlags\s*\([^)]*FLAG_SECURE|\bsetFlags\s*\(\s*0\s*,[^)]*FLAG_SECURE"
                             r"|SecureFlagPolicy\s*\.\s*SecureOff\b|\bsetRecentsScreenshotEnabled\s*\(\s*true\s*\)")


_SECURE_SET = re.compile(r"\baddFlags\s*\([^)]*FLAG_SECURE|\bsetFlags\s*\([^)]*FLAG_SECURE[^)]*,[^)]*FLAG_SECURE"
                         r"|SecureFlagPolicy\s*\.\s*SecureOn\b|\bsetRecentsScreenshotEnabled\s*\(\s*false\s*\)")


@detector("android_screen_capture_cleared")
def screen_capture_cleared(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(".kt", ".java", ".dart"):
        raw = ctx.text(path) or ""
        if "FLAG_SECURE" not in raw and "SecureOff" not in raw and "setRecentsScreenshotEnabled" not in raw:
            continue
        blank = ctx.code(path, False) or ""
        # Turning the protection on and off in the same file is a toggle (a user setting, or a screen that
        # removes the flag it added when it closes); clearing a flag set somewhere else is the risk.
        if _SECURE_SET.search(blank):
            continue
        for m in _SECURE_CLEARED.finditer(blank):
            if "RecentsScreenshot" in m.group(0):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "Screen-capture protection is switched off here; check that this screen never shows "
                       "secrets.")


# ---------------------------------------------------------------------------- privacy: permissions

DANGEROUS_PERMISSIONS = {
    "ACCESS_FINE_LOCATION": "precise location",
    "ACCESS_BACKGROUND_LOCATION": "location in the background",
    "ACCESS_MEDIA_LOCATION": "the location stored in photos",
    "READ_EXTERNAL_STORAGE": "all shared files",
    "WRITE_EXTERNAL_STORAGE": "all shared files",
    "MANAGE_EXTERNAL_STORAGE": "every file on shared storage",
    "READ_MEDIA_IMAGES": "the whole photo library",
    "READ_MEDIA_VIDEO": "every video",
    "READ_MEDIA_AUDIO": "every audio file",
    "QUERY_ALL_PACKAGES": "the list of every installed app",
    "SYSTEM_ALERT_WINDOW": "drawing over other apps",
    "REQUEST_INSTALL_PACKAGES": "installing other apps",
    "READ_CONTACTS": "the contact list",
    "WRITE_CONTACTS": "changing contacts",
    "READ_CALENDAR": "the calendar",
    "WRITE_CALENDAR": "changing the calendar",
    "READ_SMS": "text messages",
    "RECEIVE_SMS": "incoming text messages",
    "SEND_SMS": "sending text messages",
    "READ_CALL_LOG": "the call log",
    "READ_PHONE_STATE": "phone identity and call state",
    "READ_PHONE_NUMBERS": "the phone number",
    "RECORD_AUDIO": "the microphone",
    "CAMERA": "the camera",
    "BODY_SENSORS": "body sensors",
    "BLUETOOTH_SCAN": "nearby Bluetooth devices (and location)",
    "USE_FULL_SCREEN_INTENT": "full-screen notifications over the lock screen",
}
# Fraud-relevant: OTP interception, overlays, package visibility, sideloading. Background location and
# all-files access are Play-restricted too, but they are privacy surface (AND-033), not fraud tooling.
HIGH_RISK_PERMISSIONS = {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "QUERY_ALL_PACKAGES",
                         "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"}
_LEGACY_ONLY = {"READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "ACCESS_FINE_LOCATION", "BLUETOOTH_SCAN"}
_LINT_PERMISSION = ("QueryAllPackagesPermission", "ScopedStorage", "PhotoAndVideoPolicy")


@dataclass
class _Perm:
    name: str
    sites: List[Tuple[str, Element]] = field(default_factory=list)
    acks: List[str] = field(default_factory=list)


def _expo_permissions(ctx: Context) -> Optional[Tuple[rn_expo.ExpoApp, int, List[str]]]:
    """A managed Expo app's android.permissions (less blockedPermissions): (config, line, short names)."""
    expo = _managed_expo(ctx)
    listed = expo.get("android", "permissions") if expo is not None else None
    if expo is None or not isinstance(listed, list):
        return None
    blocked = {str(b).rsplit(".", 1)[-1] for b in rn_expo.rn.as_list(expo.get("android", "blockedPermissions"))
               if isinstance(b, str)}
    names = []
    for p in listed:
        if isinstance(p, str) and (p.startswith("android.permission.") or "." not in p):
            short = p.rsplit(".", 1)[-1]
            if short in DANGEROUS_PERMISSIONS and short not in blocked and short not in names:
                names.append(short)
    return expo, expo.line("android", "permissions"), sorted(names)


def _permission_inventory(ctx: Context) -> Tuple[Optional[Tuple[str, Element]], Dict[str, _Perm], str]:
    """The app's effective sensitive permissions, merged across modules: (anchor, permissions, scope)."""
    def compute():
        perms: Dict[str, _Perm] = {}
        release = False
        for path, root in _manifests(ctx):
            scope = _scope(ctx, path)
            if scope == "test":
                continue
            for p in manifest.uses_permissions(root):
                name = (p.get("android:name") or "").strip()
                short = name.rsplit(".", 1)[-1]
                if not name.startswith("android.permission.") or short not in DANGEROUS_PERMISSIONS:
                    continue
                max_sdk = (p.get("android:maxSdkVersion") or "").strip()
                if short in _LEGACY_ONLY and small_int(max_sdk) is not None and small_int(max_sdk) <= 32:
                    continue          # the narrow legacy grant paired with READ_MEDIA_* / NEARBY_WIFI_DEVICES
                if short == "BLUETOOTH_SCAN" and "neverForLocation" in (p.get("android:usesPermissionFlags") or ""):
                    continue
                entry = perms.setdefault(short, _Perm(short))
                entry.sites.append((path, p))
                ack = _ack(ctx, path, p, *_LINT_PERMISSION)
                if ack:
                    entry.acks.append(ack)
                release = release or scope == "main"
        anchor = _main_application(ctx)
        return anchor, perms, "main" if release else "debug"
    return ctx.memo("permissions", compute)


def _perm_sites(entry: _Perm) -> str:
    modules = sorted({_module_of(p) or "." for p, _el in entry.sites})
    return entry.name + (f" ({', '.join(modules)})" if len(modules) > 1 else "")


@detector("android_dangerous_permissions")
def dangerous_permissions(ctx: Context, rule: Rule) -> Iterable[Hit]:
    anchor, perms, scope = _permission_inventory(ctx)
    expo = _expo_permissions(ctx) if not perms else None
    if expo is not None and expo[2]:
        items = [f"{p}: {DANGEROUS_PERMISSIONS[p]}" for p in expo[2]]
        yield _hit(ctx, expo[0].path, expo[1],
                   f"The Expo config asks for {len(items)} sensitive permission{'s' if len(items) != 1 else ''}: "
                   + "; ".join(items) + ". Check that a feature needs each one and that a narrower option won't do.")
        return
    if not perms:
        return
    release_perms = {k: v for k, v in perms.items() if any(_scope(ctx, p) == "main" for p, _e in v.sites)}
    shown = release_perms or perms
    if anchor is None:
        first = next(iter(shown.values())).sites[0]
        anchor = (first[0], first[1])
    path, el = anchor
    items = [f"{_perm_sites(v)}: {DANGEROUS_PERMISSIONS[k]}" for k, v in sorted(shown.items())]
    write = shown.get("WRITE_EXTERNAL_STORAGE")
    if write and (_sdk_value(ctx, "targetSdk") or 0) >= 30 and \
            not any((el.get("android:maxSdkVersion") or "").strip() for _p, el in write.sites):
        items = [i + (" (it has no effect on Android 11 and higher; add android:maxSdkVersion=\"29\")"
                      if i.startswith("WRITE_EXTERNAL_STORAGE") else "") for i in items]
    yield _hit(ctx, path, el.line,
               f"The app asks for {len(items)} sensitive permission{'s' if len(items) != 1 else ''}: "
               + "; ".join(items) + ". Check that a feature needs each one and that a narrower option won't do.",
               scope="" if release_perms else "debug")


@detector("android_high_risk_permissions")
def high_risk_permissions(ctx: Context, rule: Rule) -> Iterable[Hit]:
    anchor, perms, _scope_ = _permission_inventory(ctx)
    risky = {k: v for k, v in perms.items() if k in HIGH_RISK_PERMISSIONS}
    accessibility = []
    for path, root in _manifests(ctx):
        for c in manifest.components(root, ("service",)):
            if c.get("android:permission") == "android.permission.BIND_ACCESSIBILITY_SERVICE":
                accessibility.append((path, c))
    if not risky and not accessibility:
        expo = _expo_permissions(ctx) if not perms else None
        shown_expo = [p for p in expo[2] if p in HIGH_RISK_PERMISSIONS] if expo else []
        if expo and shown_expo:
            yield _hit(ctx, expo[0].path, expo[1],
                       f"The Expo config requests fraud-relevant access: {', '.join(shown_expo)}. These let it read "
                       "one-time codes, draw over other apps, list installed apps or install packages; Play restricts "
                       "them and reviewers expect a written justification.")
        return
    release = {k: v for k, v in risky.items() if any(_scope(ctx, p) == "main" for p, _e in v.sites)}
    acc_release = [a for a in accessibility if _scope(ctx, a[0]) == "main"]
    shown = release if (release or acc_release) else risky
    acc_shown = acc_release if (release or acc_release) else accessibility
    if anchor is None:
        site = next(iter(shown.values())).sites[0] if shown else acc_shown[0]
        anchor = (site[0], site[1])
    path, el = anchor
    items = [_perm_sites(v) for _k, v in sorted(shown.items())]
    if acc_shown:
        items.append(f"an accessibility service ({_simple(acc_shown[0][1].get('android:name') or '')})")
    acked = [a for v in shown.values() for a in v.acks]
    all_acked = bool(acked) and not acc_shown and all(v.acks for v in shown.values())
    msg = (f"The app requests fraud-relevant access: {', '.join(items)}. These let it read one-time codes, draw "
           "over other apps, list installed apps or install packages; Play restricts them and reviewers expect "
           "a written justification.")
    yield _hit(ctx, path, el.line, msg, ack="; ".join(sorted(set(acked))) if all_acked else "",
               scope="" if (release or acc_release) else "debug")
