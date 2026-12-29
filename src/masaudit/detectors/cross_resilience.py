# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: device checks, tamper detection, biometrics fallback, and compiler protections."""

from __future__ import annotations

import re
from typing import Callable, Dict, Iterable, List, Optional, Pattern, Sequence, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    APPLE, DART, JS, JVM, NATIVE, _NEEDLES, _RASP_NEEDLES, _files_with, _found, _hit_at, _js_sources, _minified,
)
from masaudit.guards import preprocessor_debug_guarded
from masaudit.model import Rule
from masaudit.textscan import bracket_match


# ---------------------------------------------------------------------------- XPL-018

BIO_FALLBACK: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bsetAllowedAuthenticators\s*\([^;\n]*\bDEVICE_CREDENTIAL\b"),
     "The biometric prompt accepts the device PIN, pattern, or password instead of a biometric."),
    (re.compile(r"\bsetDeviceCredentialAllowed\s*\(\s*true\s*\)"),
     "The biometric prompt accepts the device PIN, pattern, or password instead of a biometric."),
    (re.compile(r"\bSecAccessControlCreateWithFlags\s*\([^;]{0,300}?(?:\.userPresence|\.devicePasscode|"
                r"kSecAccessControlUserPresence|kSecAccessControlDevicePasscode)\b"),
     "The Keychain item opens with the device passcode as well as a biometric."),
    (re.compile(r"(?:\.|\bLAPolicy)deviceOwnerAuthentication\b(?!WithBiometrics)|\bLAPolicyDeviceOwnerAuthentication\b"
                r"(?!WithBiometrics)"),
     "LocalAuthentication falls back to the device passcode; for a sensitive action, require biometrics."),
]


@detector("xpl_biometric_fallback")
def biometric_fallback(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, JVM + APPLE, ("DEVICE_CREDENTIAL", "setDeviceCredentialAllowed",
                                                           "SecAccessControlCreateWithFlags", "deviceOwnerAuthentication",
                                                           "DeviceOwnerAuthentication")):
        seen: Set[int] = set()
        for regex, message in BIO_FALLBACK:
            for m in regex.finditer(blank):
                line = ctx.line_of(code, m.start())
                if re.search(r"canEvaluatePolicy\s*\(\s*(?:LAPolicy)?\s*$", blank[max(0, m.start() - 60):m.start()]):
                    continue                  # an availability check, not the authentication itself
                if line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), message, blank)
    for path, code, blank in _files_with(ctx, DART, ("local_auth",)):
        for m in re.finditer(r"\.\s*authenticate\s*\(", blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            args = code[m.end():close]
            if "localizedReason" not in args or re.search(r"\bbiometricOnly\s*:\s*true\b", args):
                continue
            yield _hit_at(ctx, path, code, m.start(), "local_auth's `authenticate` without `biometricOnly: true` "
                                                      "accepts the device PIN or passcode.", blank)
    yield from _js_biometric_fallback(ctx)


# ---------------------------------------------------------------------------- absence rules: shared

# Commercial RASP and attestation SDKs bundle root, debugger, emulator, and hook detection.
_RASP = (r"com\.aheaditec\.talsec|\bfreerasp\b|\bTalsec\b|\bpromon\b|\bShieldSDK\b|\bdexguard\b|\bixguard\b|"
         r"\bappdome\b|\bio\.approov\b|\bApproov\b|\bzimperium\b|\bzDefend\b|\bverimatrix\b|\bonespan\b|"
         r"\bbuild38\b|\bGuardsquare\b")


_NOT_APP_PLIST_DIR = re.compile(r"(?i)(?:^|/)[^/]*(?:watch|test|mock|harness)[^/]*/")


def _app_anchors(ctx: Context) -> List[Tuple[str, str, int]]:
    """(platform, path, line) for each app the project builds: an Android manifest with a launcher
    activity, an Xcode application target. Library-only projects have none."""
    out: List[Tuple[str, str, int]] = []
    for path in ctx.files(name="AndroidManifest.xml"):
        if scope_of(path) != "main":
            continue
        text = ctx.text(path) or ""
        if re.search(r"(?i)(?:^|/)[^/]*(?:wear|watch)[^/]*/", path) or "android.hardware.type.watch" in text:
            continue                          # a Wear OS app, not the phone app
        if "android.intent.action.MAIN" in text and "<application" in text:
            out.append(("android", path, ctx.line_of(text, text.index("<application"))))
            break
    for path in ctx.files(".pbxproj"):
        if scope_of(path) != "main" or "/macos/" in "/" + path:
            continue                          # Flutter's macos/ project builds a Mac app
        text = ctx.text(path) or ""
        for m in re.finditer(r"com\.apple\.product-type\.application\"", text):
            # A watchOS app is also an "application"; its target block names it (WatchApp, SDKROOT watchos).
            block = text[max(0, text.rfind("isa = PBXNativeTarget", 0, m.start())):m.start()]
            if re.search(r"(?im)^\s*(?:name|productName)\s*=\s*[^;\n]*watch|SDKROOT\s*=\s*watchos", block):
                continue
            out.append(("ios", path, ctx.line_of(text, m.start())))
            break
        if any(p == "ios" for p, _, _ in out):
            break
    if not any(p == "ios" for p, _, _ in out):
        # No readable Xcode project (XcodeGen, or a project file over the size limit): an app's Info.plist,
        # not a watchOS app's or an extension's. A top folder named like the repository wins a tie in depth.
        repo = {w for w in re.split(r"[^a-z0-9]+", ctx.root.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower())
                if len(w) > 2}
        plists = [p for p in ctx.files("Info.plist") if scope_of(p) == "main" and "/macos/" not in "/" + p
                  and not _NOT_APP_PLIST_DIR.search(p)]
        for path in sorted(plists, key=lambda p: (p.count("/"), p.split("/", 1)[0].lower() not in repo, p)):
            text = ctx.text(path) or ""
            if re.search(r"CFBundlePackageType</key>\s*<string>(?:APPL|\$\(PRODUCT_BUNDLE_PACKAGE_TYPE\))", text) \
                    and "NSExtension" not in text and "<key>CFBundleExecutable</key>" in text \
                    and not re.search(r"<key>(?:WKApplication|WKWatchKitApp|WKCompanionAppBundleIdentifier)</key>",
                                      text):
                out.append(("ios", path, ctx.line_of(text, text.index("CFBundlePackageType"))))
                break
    # A managed Expo app commits no native project: `expo prebuild` generates it from app.json, so the
    # app is anchored there, for each platform it targets.
    from masaudit.detectors import rn_expo
    for platform, managed in (("android", rn_expo.managed_android), ("ios", rn_expo.managed_ios)):
        if any(p == platform for p, _, _ in out) or platform not in ctx.project.platforms:
            continue
        app = managed(ctx)
        if app is not None:
            out.append((platform, app.path, app.line(platform) if app.get(platform) is not None else app.line("expo")))
    return out


def _absence(ctx: Context, rule: Rule, android: Pattern[str], ios: Pattern[str], shared: Pattern[str],
             what: str, accept: Optional[Callable[[str, str, re.Match[str]], bool]] = None) -> Iterable[Hit]:
    if _found(ctx, shared):
        return
    missing: Dict[Tuple[str, int], List[str]] = {}
    for platform, path, line in _app_anchors(ctx):
        if not _found(ctx, android if platform == "android" else ios, platform, accept):
            missing.setdefault((path, line), []).append("Android" if platform == "android" else "iOS")
    for (path, line), names in missing.items():
        # One Expo config holds both apps: one finding that names both.
        apps = " and ".join(names) + (" apps" if len(names) > 1 else " app")
        yield Hit(path, line, ctx.snippet(path, line), f"No {what} found in the {apps}.")


# ---------------------------------------------------------------------------- XPL-021

ROOT_ANDROID = re.compile(r"/system/xbin/su|/sbin/su\b|/system/bin/su\b|com\.topjohnwu\.magisk|me\.weishu\.kernelsu|"
                          r"me\.bmax\.apatch|\btest-keys\b|\bRootBeer\b|com\.scottyab:rootbeer|isDeviceRooted|"
                          r"\bisRooted\b|\bRootDetect\w*|IntegrityManagerFactory|StandardIntegrityManager|"
                          r"play[.:-]integrity|PlayIntegrityAppCheckProviderFactory")
ROOT_IOS = re.compile(r"/Applications/Cydia\.app|/var/jb\b|/Applications/Sileo\.app|cydia://|sileo://|"
                      r"IOSSecuritySuite|amIJailbroken|DTTJailbreakDetection|\bisJailbroken\b|\bJailbreak\w*Detect\w*|"
                      r"DCAppAttestService|AppAttestProvider")
ROOT_SHARED = re.compile(_RASP + r"|flutter_jailbreak_detection|\bsafe_device\b|jailbreak_root_detection|"
                         r"\bfirebase_app_check\b[^\n]*|AndroidProvider\.playIntegrity|AppleProvider\.appAttest|"
                         r"\bDeviceCheck\s*\.\s*generateAttestation\b")


@detector("xpl_no_root_detection")
def no_root_detection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "root", RN_ROOT_DEPS, RN_ROOT_JS, ("Jail", "jail", "Rooted")):
        return
    yield from _absence(ctx, rule, ROOT_ANDROID, ROOT_IOS, ROOT_SHARED, "root or jailbreak detection (or attestation)")


# ---------------------------------------------------------------------------- XPL-022

DEBUGGER_ANDROID = re.compile(r"\bisDebuggerConnected\b|\bwaitingForDebugger\b|\bTracerPid\b|/proc/self/status|"
                              r"\bptrace\s*\(")
DEBUGGER_IOS = re.compile(r"\bPT_DENY_ATTACH\b|\bptrace\s*\(|\bP_TRACED\b|\bkinfo_proc\b|"
                          r"\btask_get_exception_ports\b|\bgetppid\s*\(\s*\)\s*!=\s*1|amIDebugged|denyDebugger")
DEBUGGER_SHARED = re.compile(_RASP + r"|\bsafe_device\b|\bdebugger_detection\b")


# Debugger checks that aren't anti-debugging: an ANR watchdog skipping reports while a debugger is
# attached, or a debug-build helper that traps into the debugger.
_WATCHDOG_FILE = re.compile(r"(?i)/anrs?[-/_]|anr\w*(?:detector|supervisor|watchdog|monitor)|watchdog")
_NEGATED_DEBUG = re.compile(r"!\s*(?:android\s*\.\s*os\s*\.\s*)?Debug\s*\.\s*$")


def _real_debugger_check(path: str, text: str, m: re.Match[str]) -> bool:
    if _WATCHDOG_FILE.search("/" + path):
        return False
    if path.endswith((".kt", ".java")) and _NEGATED_DEBUG.search(text[max(0, m.start() - 40):m.start()]):
        return False
    if path.endswith(APPLE + NATIVE) and preprocessor_debug_guarded(text, m.start()):
        return False
    return True


@detector("xpl_no_debugger_detection")
def no_debugger_detection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "debugger", RN_DEBUGGER_DEPS, RN_DEBUGGER_JS, ("isDebug",)):
        return
    yield from _absence(ctx, rule, DEBUGGER_ANDROID, DEBUGGER_IOS, DEBUGGER_SHARED, "debugger detection",
                        _real_debugger_check)


# ---------------------------------------------------------------------------- XPL-038

EMULATOR_ANDROID = re.compile(r"Build\.FINGERPRINT[^\n]{0,80}generic|\bgoldfish\b|\branchu\b|\bgoogle_sdk\b|"
                              r"ro\.kernel\.qemu|\bisEmulator\b|\bisProbablyAnEmulator\b|EmulatorDetector")
EMULATOR_IOS = re.compile(r"\bSIMULATOR_DEVICE_NAME\b|environment\s*\[\s*\"SIMULATOR_|\bisSimulator\b\s*\(|"
                          r"amIRunInEmulator|amIRunningInSimulator")
EMULATOR_SHARED = re.compile(_RASP + r"|\bsafe_device\b|\bisRealDevice\b|\bdevice_info_plus\b[^\n]*isPhysicalDevice|"
                             r"\bisPhysicalDevice\b")


@detector("xpl_no_emulator_detection")
def no_emulator_detection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "emulator", RN_EMULATOR_DEPS, RN_EMULATOR_JS, ("isEmulator", "isDevice", "isRealDevice")):
        return
    yield from _absence(ctx, rule, EMULATOR_ANDROID, EMULATOR_IOS, EMULATOR_SHARED, "emulator or simulator detection")


# ---------------------------------------------------------------------------- XPL-039

HOOK_ANDROID = re.compile(r"(?i)frida-server|frida-agent|frida-gadget|re\.frida|gum-js-loop|\blinjector\b|\b27042\b|"
                          r"libfrida|/proc/self/maps|de\.robv\.android\.xposed|XposedBridge|\blsposed\b|"
                          r"com\.saurik\.substrate|\bzygisk\b")
HOOK_IOS = re.compile(r"(?i)frida-server|frida-agent|FridaGadget|re\.frida|\b27042\b|"
                      r"_dyld_get_image_name[\s\S]{0,400}?(?:Frida|Substrate|libhooker|SSLKillSwitch|cycript)|"
                      r"amIReverseEngineered|amIRuntimeHooked|MobileSubstrate")
HOOK_SHARED = re.compile(_RASP)


@detector("xpl_no_hook_detection")
def no_hook_detection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "hook", RN_HOOK_DEPS, RN_HOOK_JS, ("hookDetected", "isHooked", "isFridaDetected")):
        return
    yield from _absence(ctx, rule, HOOK_ANDROID, HOOK_IOS, HOOK_SHARED, "hooking or instrumentation detection")


# ---------------------------------------------------------------------------- XPL-040

UPDATE_ANDROID = re.compile(r"AppUpdateManagerFactory|AppUpdateType\.IMMEDIATE|startUpdateFlow\w*|"
                            r"com\.google\.android\.play:app-update|play[.-]app[.-]update|RemoteDeprecation|"
                            r"ExpiredBuild\w*|isClientDeprecated|minAppVersion|MIN_APP_VERSION")
UPDATE_IOS = re.compile(r"itunes\.apple\.com/lookup|SKStoreProductViewController|\bSiren\b|\bAppExpiry\b|"
                        r"isAppExpired|minAppVersion|minimumAppVersion|"
                        r"\b(?:current|app|installed|bundle)Version\s*[<>]=?\s*(?:\w+\.){0,3}min(?:imum)?Version\b")
# Dart packages (dependency lines in pubspec.yaml) and app-version keys compared at runtime.
UPDATE_SHARED = re.compile(r"(?mi)^[ \t]+(?:upgrader|in_app_update|new_version_plus|new_version|force_update_helper|"
                           r"version_check|update_available)[ \t]*:|"
                           r"\b(?:min|minimum)_?(?:supported_?|required_?)?app_?version\b|"
                           r"\bforce_?update_?(?:required|version|app)\b|\brequired_?app_?version\b|"
                           r"\bapp_?version_?(?:expired|unsupported|deprecated)\b|"
                           r"\bmin(?:imum)?[-_]?client[-_]?version\b|"
                           r"(?i:\bmin(?:imum)?_?(?:supported|required|allowed)_?build(?:_?(?:number|code))?\b)|"
                           r"[Vv]ersion_?[Bb]lock(?:er|ed|Check)")


@detector("xpl_no_forced_update")
def no_forced_update(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "update", RN_UPDATE_DEPS, RN_UPDATE_JS, ("version", "Version", "VERSION", "update",
                                                                    "Update", "UPDATE", "itunes", "eprecated",
                                                                    "EPRECATED"), fold=True):
        return
    yield from _absence(ctx, rule, UPDATE_ANDROID, UPDATE_IOS, UPDATE_SHARED, "way to force an update")


# ---------------------------------------------------------------------------- XPL-028

LOCK_ANDROID = re.compile(r"\bisDeviceSecure\b|\bisKeyguardSecure\b|BiometricManager[\w.]*\s*\.\s*canAuthenticate\b|"
                          r"\bcanAuthenticate\s*\(|setUserAuthenticationRequired\s*\(\s*true|"
                          r"setUnlockedDeviceRequired\s*\(\s*true")
LOCK_IOS = re.compile(r"\bcanEvaluatePolicy\b|kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly|"
                      r"\.whenPasscodeSetThisDeviceOnly\b|SecAccessControlCreateWithFlags")
LOCK_SHARED = re.compile(r"\bisDeviceSupported\b|\bcanCheckBiometrics\b|\bgetAvailableBiometrics\b|"
                         r"passcode_set_this_device|\bscreen_lock_check\b")

RN_LOCK_JS = re.compile(r"\b(?:isScreenLockSet|getEnrolledLevelAsync|isPinOrFingerprintSet|isDevicePasscodeSet)\w*\s*\(")

_NEEDLES.update({
    ROOT_ANDROID.pattern: ("/su", "magisk", "kernelsu", "apatch", "test-keys", "rootbeer", "rooted", "rootdetect",
                           "integritymanager", "integrity"),
    ROOT_IOS.pattern: ("cydia", "/var/jb", "sileo", "iossecuritysuite", "jailbr", "appattest"),
    ROOT_SHARED.pattern: _RASP_NEEDLES + ("jailbreak", "safe_device", "firebase_app_check", "playintegrity",
                                          "appattest", "generateattestation"),
    DEBUGGER_ANDROID.pattern: ("debugger", "tracerpid", "/proc/self/status", "ptrace"),
    DEBUGGER_IOS.pattern: ("pt_deny_attach", "ptrace", "p_traced", "kinfo_proc", "exception_ports", "getppid",
                           "amidebugged", "denydebugger"),
    DEBUGGER_SHARED.pattern: _RASP_NEEDLES + ("safe_device", "debugger_detection"),
    EMULATOR_ANDROID.pattern: ("fingerprint", "goldfish", "ranchu", "google_sdk", "qemu", "emulator"),
    EMULATOR_IOS.pattern: ("simulator", "emulator"),
    EMULATOR_SHARED.pattern: _RASP_NEEDLES + ("safe_device", "isrealdevice", "isphysicaldevice"),
    HOOK_ANDROID.pattern: ("frida", "gum-js-loop", "linjector", "27042", "/proc/self/maps", "xposed", "lsposed",
                           "substrate", "zygisk"),
    HOOK_IOS.pattern: ("frida", "27042", "_dyld_get_image_name", "amireverseengineered", "amiruntimehooked",
                       "substrate"),
    HOOK_SHARED.pattern: _RASP_NEEDLES,
    UPDATE_ANDROID.pattern: ("appupdate", "startupdateflow", "app-update", "app.update", "deprecat", "expiredbuild",
                             "minappversion", "min_app_version"),
    UPDATE_IOS.pattern: ("itunes.apple.com/lookup", "skstoreproductviewcontroller", "siren", "appexpir",
                         "minappversion", "minimumappversion", "minimumversion", "minversion"),
    UPDATE_SHARED.pattern: ("upgrader", "in_app_update", "new_version", "force_update", "version_check",
                            "update_available", "appversion", "app_version", "forceupdate", "clientversion",
                            "client-version", "client_version", "supportedbuild", "requiredbuild", "allowedbuild",
                            "supported_build", "required_build", "allowed_build"),
    LOCK_ANDROID.pattern: ("isdevicesecure", "iskeyguardsecure", "canauthenticate", "setuserauthenticationrequired",
                           "setunlockeddevicerequired"),
    LOCK_IOS.pattern: ("canevaluatepolicy", "whenpasscodeset", "secaccesscontrolcreatewithflags"),
    LOCK_SHARED.pattern: ("isdevicesupported", "cancheckbiometrics", "getavailablebiometrics",
                          "passcode_set_this_device", "screen_lock_check"),
})


@detector("xpl_no_screen_lock_check")
def no_screen_lock_check(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if _rn_evidence(ctx, "screen_lock", None, RN_LOCK_JS, ("isScreenLockSet", "getEnrolledLevelAsync",
                                                           "isPinOrFingerprintSet", "isDevicePasscodeSet")):
        return
    yield from _absence(ctx, rule, LOCK_ANDROID, LOCK_IOS, LOCK_SHARED, "check that the device has a screen lock")


# ---------------------------------------------------------------------------- XPL-035

COMPILER_FLAGS: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"-fno-stack-protector\b"), "turns off stack canaries"),
    (re.compile(r"(?<![\w-])-(?:fno-pie|fno-PIE|fno-pic|fno-PIC|no-pie)\b"), "turns off position-independent code"),
    (re.compile(r"-z\s*,?\s*execstack\b"), "makes the stack executable"),
    (re.compile(r"-z\s*,?\s*norelro\b"), "turns off RELRO"),
    (re.compile(r"-D\s*_FORTIFY_SOURCE\s*=\s*0\b"), "turns off FORTIFY_SOURCE"),
    (re.compile(r"\bCLANG_ENABLE_OBJC_ARC\s*=\s*NO\b"), "turns off Automatic Reference Counting"),
    (re.compile(r"-fno-objc-arc\b"), "turns off Automatic Reference Counting for a file"),
    (re.compile(r"\bGCC_DYNAMIC_NO_PIC\s*=\s*YES\b"), "turns off position-independent code"),
]


@detector("xpl_compiler_protections")
def compiler_protections(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(".txt", ".xcconfig", ".pbxproj", ".gradle", ".kts", ".cmake"):
        base = path.rsplit("/", 1)[-1]
        if path.endswith(".txt") and base != "CMakeLists.txt":
            continue
        raw = ctx.text(path) or ""
        if not any(k in raw for k in ("-fno", "-no-pie", "execstack", "norelro", "FORTIFY", "OBJC_ARC", "DYNAMIC_NO_PIC")):
            continue
        if base == "CMakeLists.txt":
            text = re.sub(r"#[^\n]*", lambda c: " " * len(c.group(0)), raw)
        elif path.endswith(".xcconfig"):
            text = re.sub(r"//[^\n]*", lambda c: " " * len(c.group(0)), raw)
        elif path.endswith((".gradle", ".kts")):
            text = ctx.code(path, keep_strings=True) or ""
        else:
            text = raw
        seen: Set[int] = set()
        for regex, what in COMPILER_FLAGS:
            for m in regex.finditer(text):
                line = ctx.line_of(text, m.start())
                if line not in seen:
                    seen.add(line)
                    yield Hit(path, line, ctx.snippet(path, line), f"`{m.group(0)}` {what}.")


# ---------------------------------------------------------------------------- XPL-048

def _js_files_with(ctx: Context, needles: Sequence[str]) -> Iterable[Tuple[str, str, str]]:
    """(path, code, blank) of the RN app's JS/TS files holding a needle; none outside RN projects."""
    if not rn.is_react_native(ctx):
        return
    for path, code, blank in _files_with(ctx, JS, needles):
        if path.endswith(".d.ts") or ".min." in path.rsplit("/", 1)[-1] or _minified(code):
            continue
        yield path, code, blank


def _rn_evidence(ctx: Context, key: str, deps: Optional[Pattern[str]], js: Pattern[str],
                 needles: Sequence[str], fold: bool = False) -> bool:
    """Whether an RN app has the protection: a dependency that provides it, or a call to it in JS (in the
    lower-cased code with `fold`). RN libraries are autolinked from node_modules, so they never show up in
    the Podfile or Gradle files."""
    if not rn.is_react_native(ctx):
        return False

    def build() -> bool:
        if deps is not None and any(deps.search(name) for name in rn.package_deps(ctx)):
            return True
        for path, code, _blank in _js_files_with(ctx, needles):
            if scope_of(path) != "test" and js.search(code.lower() if fold else code):
                return True
        return False
    return bool(ctx.memo("xpl:evidence:" + key, build))


_RN_RASP_DEPS = r"freerasp|talsec|approov|appdome|promon|zimperium|guardsquare|ixguard|dexguard"
RN_ROOT_DEPS = re.compile(_RN_RASP_DEPS + r"|jail-?monkey|root-?detect|jailbreak|rootbeer|is-?device-?rooted|"
                          r"^@react-native-firebase/app-check$|^react-native-attestation|^react-native-device-attest$|"
                          r"play-?integrity")
RN_ROOT_JS = re.compile(r"\bisJailBroken\s*\(|\bisJailbroken\s*\(|\bisRooted\s*\(|\bisDeviceRooted\s*\(|"
                        r"\bJailMonkey\s*\.")
RN_DEBUGGER_DEPS = re.compile(_RN_RASP_DEPS)
RN_DEBUGGER_JS = re.compile(r"\bisDebuggedMode\s*\(|\bisDebuggerAttached\s*\(|\bisDebuggerConnected\s*\(")
RN_EMULATOR_DEPS = re.compile(_RN_RASP_DEPS)
# isEmulator() and Device.isDevice also gate push registration and device labels; only a call near a
# security word (root, tamper, integrity, block) counts as emulator detection.
RN_EMULATOR_JS = re.compile(r"(?i)\b(?:isEmulator(?:Sync)?\s*\(|Device\s*\.\s*isDevice\b|isRealDevice\b)"
                            r"(?=[^;]{0,300}?\b(?:root\w{0,20}|jail\w{0,20}|tamper\w{0,20}|integrity|compromised|security|"
                            r"fraud|rasp|block\w{0,20})\b)|"
                            r"\b(?:root\w{0,20}|jail\w{0,20}|tamper\w{0,20}|integrity|compromised|security|fraud|rasp)\b"
                            r"[^;]{0,300}?\b(?:isEmulator(?:Sync)?\s*\(|Device\s*\.\s*isDevice\b|isRealDevice\b)")
RN_HOOK_DEPS = re.compile(_RN_RASP_DEPS)
RN_HOOK_JS = re.compile(r"\bhookDetected\s*\(|\bisHooked\s*\(|\bisFridaDetected\s*\(")
RN_UPDATE_DEPS = re.compile(r"react-native-version-check|in-app-updates?$|react-native-store-version|"
                            r"react-native-update-check|react-native-force-update|^siren$")
# Matched against lower-cased code (`fold`), so each branch can start with its literal, which the regex
# engine finds much faster than `(?i)\bmin...`; `min(?<!\wmin)` is `\bmin`.
RN_UPDATE_JS = re.compile(r"min(?<!\wmin)(?:imum)?_?(?:supported_?|required_?)?app_?version\b"
                          r"|force(?<!\wforce)_?update_?(?:required|version|app|message|screen)\b"
                          r"|required(?<!\wrequired)_?app_?version\b"
                          r"|app(?<!\wapp)_?version_?(?:expired|unsupported|deprecated)\b"
                          r"|isclientdeprecated(?<!\wisclientdeprecated)\b|itunes\.apple\.com/lookup"
                          # useAppVersionBlockCheck, AppVersionBlocker: a screen that blocks an outdated version
                          r"|version_?block(?:er|ed|check|_?check)")


# ---------------------------------------------------------------------------- XPL-018 (JS)

JS_BIO_FALLBACK: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bACCESS_CONTROL\s*\.\s*(?:BIOMETRY_ANY_OR_DEVICE_PASSCODE|BIOMETRY_CURRENT_SET_OR_DEVICE_PASSCODE|"
                r"DEVICE_PASSCODE|USER_PRESENCE)\b"),
     "The Keychain item opens with the device passcode as well as a biometric."),
    (re.compile(r"\ballowDeviceCredentials\s*:\s*true\b"),
     "The biometric prompt accepts the device PIN, pattern, or password instead of a biometric."),
    (re.compile(r"\bdisableDeviceFallback\s*:\s*false\b"),
     "The biometric prompt falls back to the device passcode; for a sensitive action, require biometrics."),
]


def _js_biometric_fallback(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("ACCESS_CONTROL", "allowDeviceCredentials", "disableDeviceFallback")):
        seen: Set[int] = set()
        for regex, what in JS_BIO_FALLBACK:
            for m in regex.finditer(blank):
                line = ctx.line_of(code, m.start())
                if line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), what, blank)
