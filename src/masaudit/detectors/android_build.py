# SPDX-License-Identifier: Apache-2.0
"""Android rules: what the release build turns on, keeps, and logs."""

from __future__ import annotations

import itertools
import posixpath
import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import dart_project
from masaudit.detectors.android_code import BUILD_FILES, CODE_SUFFIXES, _function_at, _is_import, _match, _sites
from masaudit.detectors.android_modules import (
    _APP_PLUGIN, _TEST_VARIANT, _build_files, _build_types_of, _module_kinds, _module_of, _modules, _scope,
    _variant_kind,
)
from masaudit.detectors.android_project import (
    _ack, _app_id_prefixes, _class_index, _code_files, _code_files_any, _debug_only, _expo_anchor, _hit,
    _managed_expo, _manifests, _release_path, _sdk_levels,
)
from masaudit.model import Rule
from masaudit.parsers import gradle, manifest, proguard, xmlsafe
from masaudit.textscan import matches_in


# ---------------------------------------------------------------------------- build

class _Unreported:
    """The indexes in [0, n) not taken yet. A rule that meets the same build-script setting (or block) from
    several nested blocks reports it only the first time: the engine keeps only the first finding per rule
    and line anyway, and a crafted script of thousands of nested blocks made the repeats quadratic."""

    def __init__(self, n: int):
        self.next = list(range(n + 1))

    def _find(self, i: int) -> int:
        nxt = self.next
        while nxt[i] != i:
            nxt[i] = nxt[nxt[i]]
            i = nxt[i]
        return i

    def take(self, lo: int, hi: int) -> List[int]:
        """The indexes in [lo, hi) not taken before, in order; they are taken now."""
        out = []
        i = self._find(lo)
        while i < hi:
            out.append(i)
            self.next[i] = i + 1
            i = self._find(i + 1)
        return out


def _new_settings(code: str, pattern: re.Pattern[str], block: gradle.Block,
                  unreported: _Unreported) -> List[Tuple[int, str]]:
    """gradle.find_settings(code, pattern, body of block), less the script's matches already taken."""
    first, lo, hi = gradle.settings_in(code, pattern, block.body_start, block.body_end)
    found = gradle.settings_list(code, pattern)
    return first + [(found[i][0], found[i][2]) for i in unreported.take(lo, hi)]


_DEBUGGABLE = gradle.setting(r"isDebuggable|debuggable|setDebuggable")
_MINIFY = gradle.setting(r"isMinifyEnabled|minifyEnabled|setMinifyEnabled")
_ENABLE = gradle.setting(r"enable|isEnable")


@detector("android_debuggable")
def debuggable(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _manifests(ctx):
        if not _release_path(ctx, path):
            continue        # a debug-only manifest is where debuggable belongs
        for app in manifest.applications(root):
            value = app.get("android:debuggable")
            if manifest.is_placeholder(value):
                ctx.note_unknown(f"{path}: android:debuggable comes from a placeholder.")
            elif xmlsafe.is_true(value):
                yield _hit(ctx, path, app.line,
                           "android:debuggable=\"true\" in the main manifest makes every build debuggable.",
                           ack=_ack(ctx, path, app, "HardcodedDebugMode"))
    for path, code, blank in _build_files(ctx):
        # Each release block once (build_type_blocks repeats one under nested buildTypes), and each setting
        # once across nested release blocks: a repeat only repeats a finding or note already made.
        unreported = _Unreported(len(gradle.settings_list(code, _DEBUGGABLE)))
        for block in gradle.blocks_named_within(code, blank, "buildTypes", "release"):
            for idx, val in _new_settings(code, _DEBUGGABLE, block, unreported):
                if val == "true":
                    yield _hit(ctx, path, ctx.line_of(code, idx), "The release build type is debuggable.")
                elif val != "false":
                    ctx.note_unknown(f"{path}: release debuggable is set from '{val}'.")


_NATIVE_DEBUG = gradle.setting(r"isJniDebuggable|jniDebuggable|setJniDebuggable|isRenderscriptDebuggable"
                               r"|renderscriptDebuggable|setRenderscriptDebuggable|testCoverageEnabled"
                               r"|isTestCoverageEnabled|enableAndroidTestCoverage|enableUnitTestCoverage")


def _release_like_blocks(ctx: Context, path: str, code: str, blank: str) -> List[gradle.Block]:
    """Build type blocks that ship: release, and custom types that aren't debug-derived."""
    module = posixpath.dirname(path)
    out = []
    for name, bt in _build_types_of(ctx, path, code, blank).items():
        if _variant_kind(ctx, module, name) == "release":
            out.append(bt.block)
    return out


@detector("android_release_native_debug")
def release_native_debug(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _manifests(ctx):
        if not _release_path(ctx, path):
            continue
        for app in manifest.applications(root):
            if xmlsafe.is_true(app.get("android:testOnly")):
                yield _hit(ctx, path, app.line, "android:testOnly=\"true\" marks the app as a test build.")
    for path, code, blank in _build_files(ctx):
        unreported = _Unreported(len(gradle.settings_list(code, _NATIVE_DEBUG)))   # see _Unreported
        for block in _release_like_blocks(ctx, path, code, blank):
            for idx, val in _new_settings(code, _NATIVE_DEBUG, block, unreported):
                if val == "true":
                    key = re.split(r"\W", code[idx:idx + 60], maxsplit=1)[0]
                    what = ("ships coverage instrumentation" if "overage" in key else
                            "lets a debugger attach to native code" if "Jni" in key or "jni" in key else
                            "makes RenderScript debuggable")
                    yield _hit(ctx, path, ctx.line_of(code, idx),
                               f"The {block.name} build type sets {key} = true, which {what}.")


# `def enableProguardInReleaseBuilds = false` (the React Native template), `val minify = true` (Kotlin DSL), and
# Expo's `def enableMinifyInReleaseBuilds = (findProperty('android.enableMinifyInReleaseBuilds') ?: false).toBoolean()`.
_SCRIPT_VAR = re.compile(r"^[ \t]*(?:def|val|var|boolean|final\s+def)\s+(\w+)\s*(?::\s*Boolean\s*)?=[ \t]*([^\n]{1,300})$",
                         re.MULTILINE)
_FIND_PROPERTY = re.compile(r"^\(?\s*(?:project\s*\.\s*)?(?:findProperty|property)\s*\(\s*['\"]([\w.-]{1,100})['\"]\s*\)"
                            r"\s*(?:\?\.\s*toString\s*\(\s*\)\s*)?(?:\?\.\s*toBoolean\s*\(\s*\)\s*)?\?:\s*(true|false)\s*\)?"
                            r"(?:\s*\.\s*toBoolean\s*\(\s*\))?\s*$")


_PROPERTY_LINE = re.compile(r"^[ \t]*([\w.-]{1,100})[ \t]*[=:][ \t]*(\S{1,40})[ \t]*$", re.MULTILINE)


def _gradle_property(ctx: Context, build_file: str, name: str) -> Optional[Tuple[str, str]]:
    """(value, path) of a gradle.properties entry visible to this build file (its folder or a parent)."""
    folder = posixpath.dirname(build_file)
    best: Optional[Tuple[int, str, str]] = None
    for path in ctx.files(name="gradle.properties"):
        base = posixpath.dirname(path)
        if base and not (folder == base or folder.startswith(base + "/")):
            continue
        props = ctx.memo("gradle_props:" + path, lambda p=path: {
            m.group(1): m.group(2).lower() for m in _PROPERTY_LINE.finditer(ctx.text(p) or "")})
        if name in props and (best is None or len(base) > best[0]):
            best = (len(base), props[name], path)
    return (best[1], best[2]) if best else None


def _script_flag(ctx: Context, path: str, code: str, name: str) -> Optional[Tuple[str, str]]:
    """("true" | "false", how) for a boolean variable the same build script defines, or None."""
    def index() -> Dict[str, Tuple[str, int]]:
        out: Dict[str, Tuple[str, int]] = {}
        for m in _SCRIPT_VAR.finditer(code):
            out.setdefault(m.group(1), (m.group(2).strip().rstrip(";").strip(), m.start()))
        return out
    found_var = ctx.memo("script_vars:" + path, index).get(name)
    if found_var is None:
        return None
    rhs, at = found_var
    line = ctx.line_of(code, at)
    if rhs in ("true", "false"):
        return rhs, f"{name} is {rhs} on line {line}"
    prop = _FIND_PROPERTY.match(rhs)
    if prop:
        found = _gradle_property(ctx, path, prop.group(1))
        if found is None:
            return prop.group(2), f"{name} defaults to {prop.group(2)}: no gradle.properties sets {prop.group(1)}"
        if found[0] in ("true", "false"):
            return found[0], f"{found[1]} sets {prop.group(1)}={found[0]}"
    return None


@detector("android_r8_off")
def r8_off(ctx: Context, rule: Rule) -> Iterable[Hit]:
    expo = _managed_expo(ctx) if "android" in ctx.project.platforms else None
    if expo is not None:
        # Prebuild writes `enableProguardInReleaseBuilds` from expo-build-properties; it is off by default.
        props = expo.plugin("expo-build-properties") or {}
        android = safety.as_dict(props.get("android"))
        keys = ("enableMinifyInReleaseBuilds", "enableProguardInReleaseBuilds")
        if not any(android.get(k) is True for k in keys) and not any(expo.mentions(k) for k in keys):
            path, line = _expo_anchor(ctx) or (expo.path, 1)
            yield _hit(ctx, path, line, "R8 is off for this Expo app's release build: expo-build-properties doesn't "
                       "set android.enableMinifyInReleaseBuilds (older SDKs: enableProguardInReleaseBuilds) to true.")
    for path, code, blank in _build_files(ctx):
        # Each release block, `optimization` block, and setting once (see _Unreported).
        minify = _Unreported(len(gradle.settings_list(code, _MINIFY)))
        enable = _Unreported(len(gradle.settings_list(code, _ENABLE)))
        opts: Optional[_Unreported] = None
        for block in gradle.blocks_named_within(code, blank, "buildTypes", "release"):
            for idx, val in _new_settings(code, _MINIFY, block, minify):
                via = ""
                if val not in ("true", "false"):
                    resolved = _script_flag(ctx, path, code, val)
                    if resolved is not None:
                        val, via = resolved
                if val == "false":
                    yield _hit(ctx, path, ctx.line_of(code, idx),
                               "R8 minification is off in the release build type" + (f" ({via})." if via else "."))
                elif val != "true":
                    ctx.note_unknown(f"{path}: release minification is set from '{val}'.")
            named, lo, hi = gradle.named_range(code, blank, "optimization", block)
            opts = opts or _Unreported(len(named))
            for opt in (named[i] for i in opts.take(lo, hi)):
                for idx, val in _new_settings(code, _ENABLE, opt, enable):
                    if val == "false":
                        yield _hit(ctx, path, ctx.line_of(code, idx),
                                   "App optimization (R8) is off in the release build type.")
    yield from _r8_left_at_default(ctx)


# Any build file or convention plugin that turns minification or optimization on or off.
_R8_SETTING = re.compile(r"\b(?:isMinifyEnabled|minifyEnabled|setMinifyEnabled)\b|\boptimization\s*\{")


def _r8_left_at_default(ctx: Context) -> Iterator[Hit]:
    """An app module whose release build never sets minification: the Android Gradle plugin leaves R8 off.
    Flutter's plugin turns it on by itself, and a convention plugin (build-logic, buildSrc) may set it."""
    if dart_project.is_flutter(ctx):
        return
    apps = [p for p in ctx.files(*BUILD_FILES) if p.rsplit("/", 1)[-1] in BUILD_FILES
            and scope_of(p) not in ("test", "debug") and _module_kinds(ctx).get(posixpath.dirname(p)) == "app"]
    if not apps:
        return
    for path in ctx.files(".gradle", ".kts", ".kt", ".toml", ".properties"):
        if path.endswith((".kt", ".kts")) and path.rsplit("/", 1)[-1] not in BUILD_FILES \
                and "/build-logic/" not in "/" + path and "/buildSrc/" not in "/" + path:
            continue
        if _R8_SETTING.search(ctx.code(path, True) or ctx.text(path) or ""):
            return
    path = sorted(apps, key=lambda p: (p.count("/"), p))[0]
    code = ctx.code(path, True) or ""
    m = _APP_PLUGIN.search(code)
    yield _hit(ctx, path, ctx.line_of(code, m.start()) if m else 1,
               "R8 is off in the release build: no build file sets isMinifyEnabled, and the Android Gradle plugin "
               "leaves it off by default.")


@detector("android_target_sdk")
def target_sdk(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _sdk_levels(ctx, "targetSdk", 36, "targetSdk")


_DEBUG_TOOLS = [
    (re.compile(r"^com\.facebook\.stetho:stetho"), "Stetho", "exposes databases and preferences over Chrome DevTools"),
    (re.compile(r"^com\.facebook\.flipper:flipper(?!-noop)(?:$|-)"), "Flipper",
     "exposes databases, preferences and network traffic to a desktop client"),
    (re.compile(r"^com\.github\.chuckerteam\.chucker:library$"), "Chucker", "records every HTTP request and response"),
    (re.compile(r"^com\.readystatesoftware\.chuck:library$"), "Chuck", "records every HTTP request and response"),
    (re.compile(r"^com\.squareup\.leakcanary:leakcanary-android(?!-release)(?:$|-core$|-instrumentation$)"),
     "LeakCanary", "writes heap dumps that contain in-memory secrets"),
    (re.compile(r"^com\.amitshekhar\.android:debug-db(?!-no-op)"), "Android Debug Database",
     "serves the app's databases over HTTP"),
    (re.compile(r"^com\.willowtreeapps\.hyperion:"), "Hyperion", "adds an in-app debug menu"),
    (re.compile(r"^com\.plutolib(?:\.plugins)?:(?!.*no-op)"), "Pluto", "adds an in-app debug menu with network and storage views"),
]
_DEBUG_TOOL_INIT = re.compile(r"\bStetho\s*\.\s*initialize\w*\s*\(|\bAndroidFlipperClient\s*\.\s*getInstance\s*\("
                              r"|\bDebugDB\s*\.\s*\w+\s*\(")


def _catalog_libraries(ctx: Context) -> Dict[str, Tuple[str, str, int]]:
    """Version catalog accessor key ("leakcanary.android") -> (coordinate, toml path, line)."""
    def compute():
        out: Dict[str, Tuple[str, str, int]] = {}
        for path in ctx.files(".toml"):
            for alias, (coord, line) in gradle.toml_libraries(ctx.text(path) or "").items():
                out[gradle.alias_key(alias)] = (coord, path, line)
        return out
    return ctx.memo("catalog_libraries", compute)


@detector("android_debug_tool_release")
def debug_tool_release(ctx: Context, rule: Rule) -> Iterable[Hit]:
    catalog = _catalog_libraries(ctx)
    for module in _modules(ctx).values():
        path = next((p for p in (module.dir + "/build.gradle.kts", module.dir + "/build.gradle",
                                 "build.gradle.kts" if not module.dir else "", "build.gradle" if not module.dir else "")
                     if p and ctx.text(p) is not None), None)
        main_src = (module.dir + "/" if module.dir else "") + "src/main/AndroidManifest.xml"
        if path is None or _scope(ctx, main_src) != "main":
            continue
        code = ctx.code(path, True) or ""
        for dep in module.deps:
            if _TEST_VARIANT.search(dep.variant) or _variant_kind(ctx, module.dir, dep.variant) != "release":
                continue
            coords = list(dep.coords) + [catalog[gradle.alias_key(a)][0] for a in dep.aliases
                                         if gradle.alias_key(a) in catalog]
            for coord in coords:
                for rx, label, what in _DEBUG_TOOLS:
                    if rx.search(coord):
                        yield _hit(ctx, path, ctx.line_of(code, dep.index),
                                   f"{label} ({coord}) is added with {dep.config}, so it ships in release builds and "
                                   f"{what}.")
    for path, _code, blank in _code_files_any(ctx, ("Stetho", "AndroidFlipperClient", "DebugDB")):
        if not _release_path(ctx, path):
            continue
        for m in _sites(_DEBUG_TOOL_INIT.finditer(blank)):
            if _debug_only(ctx, blank, m.start()):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "A debug tool is started outside a debug-only source set or BuildConfig.DEBUG check.")


_KEEP_SECURITY = re.compile(r"(?i)root|jailbreak|integrity|attest|tamper|pinning|security|detector|rasp|signals?\b")
_KEEP_MODEL = re.compile(r"(?i)\.(?:model|models|dto|dtos|data|entity|entities|api|response|request|json|network\.model"
                         r"|serial\w*)\.|\$\w+|\bR\$|\.R\b|\.BuildConfig\b")
_PROGUARD_REF = re.compile(r"(?<![\w.])(?:(?P<kind>test|consumer)P|p)roguardFiles?\b[ \t]*\(?")


_MINIFY_VALUE = re.compile(r"\b(?:isMinifyEnabled|minifyEnabled)\s*=?\s*(true|false)\b"
                           r"|\bsetMinifyEnabled\s*\(\s*(true|false)\s*\)")


@detector("android_keep_rules")
def keep_rules(ctx: Context, rule: Rule) -> Iterable[Hit]:
    kinds = _module_kinds(ctx)
    ids = [i.lower() for i in _app_id_prefixes(ctx)]
    referenced_release: Set[str] = set()
    referenced_other: Set[str] = set()
    unminified: Set[str] = set()              # modules whose build file only ever sets minify to false
    for path, code, blank in _build_files(ctx, ("app",)):
        module = posixpath.dirname(path)
        values = {v.lower() for pair in _MINIFY_VALUE.findall(blank) for v in pair if v}
        if values == {"false"}:
            unminified.add(module)
        types = _build_types_of(ctx, path, code, blank)
        per_type: Dict[str, Set[str]] = {}
        inherits: Set[str] = set()
        for m in _PROGUARD_REF.finditer(blank):
            if blank[m.end() - 1] == "(":
                end = _match(blank, m.end() - 1, "(", ")")
            else:                                   # Groovy: proguardFiles a, b (to the end of the line)
                nl = blank.find("\n", m.end())
                end = nl if nl != -1 else len(blank)
            args = code[m.end():end]
            files = {posixpath.normpath(posixpath.join(module, f))
                     for f in re.findall(r"[\"']([\w./-]+\.(?:pro|txt|cfg))[\"']", args)}
            owner = next((n for n, bt in types.items() if bt.block.body_start <= m.start() < bt.block.body_end), None)
            if m.group("kind"):                     # testProguardFiles / consumerProguardFiles
                referenced_other.update(files)
                continue
            if owner is None:
                referenced_release.update(files)    # defaultConfig applies to every build type
                continue
            per_type.setdefault(owner, set()).update(files)
            if _variant_kind(ctx, module, owner) == "release":   # proguardFiles(*buildTypes["debug"].proguardFiles...)
                for a, b in re.findall(r"buildTypes\s*(?:\[\s*\"(\w+)\"\s*\]|\.getByName\(\s*\"(\w+)\"\s*\))\s*\.\s*"
                                       r"proguardFiles", args):
                    inherits.add(a or b)
        for name, files in per_type.items():
            if _variant_kind(ctx, module, name) == "release" or name in inherits:
                referenced_release.update(files)
            else:
                referenced_other.update(files)
        for m in (re.finditer(r"getDefaultProguardFile\s*\(\s*[\"']proguard-android\.txt[\"']", code)
                  if module not in unminified else ()):
            in_release = any(bt.block.body_start <= m.start() < bt.block.body_end for n, bt in types.items()
                             if _variant_kind(ctx, module, n) == "release")
            if in_release:
                yield _hit(ctx, path, ctx.line_of(code, m.start()),
                           "The release build uses proguard-android.txt, which turns R8 optimization off (AGP 9 "
                           "rejects it); use proguard-android-optimize.txt.")
    for path in ctx.files(".pro", ".txt", ".cfg"):
        base = path.rsplit("/", 1)[-1].lower()
        if path.endswith(".txt") and "proguard" not in base and "r8" not in base:
            continue
        if path.endswith(".cfg") and "proguard" not in base:
            continue
        module = _module_of(path) if "/src/" in "/" + path else posixpath.dirname(path)
        while module and module not in kinds:
            module = posixpath.dirname(module)
        if kinds.get(module) != "app" or not _release_path(ctx, path) or "consumer" in base:
            continue
        norm = posixpath.normpath(path)
        if norm in referenced_other and norm not in referenced_release:
            continue
        if module in unminified:
            continue                          # R8 never runs on this module, so its keep rules change nothing
        for opt in proguard.parse(ctx.text(path) or ""):
            msg = None
            if opt.name == "dontobfuscate":
                msg = "-dontobfuscate turns off name obfuscation for the whole app."
            elif opt.name in ("keep", "keepnames") and "allowobfuscation" not in opt.spec.split(" ", 1)[0]:
                cls = proguard.class_pattern(opt.spec)
                head = opt.spec.split("{", 1)[0]
                if "@" in head or re.search(r"\b(?:extends|implements)\b", head):
                    continue
                if cls in ("*", "**"):
                    msg = f"-{opt.name} class {cls} keeps the name of every class, which undoes obfuscation."
                elif cls and not _KEEP_MODEL.search("." + cls + "."):
                    pkg = cls.rstrip("*").rstrip(".").lower()
                    if cls.endswith(".**") and any(i == pkg or i.startswith(pkg + ".") and pkg.count(".") >= 1
                                                   for i in ids):
                        msg = f"-{opt.name} class {cls} keeps the names of the app's own classes."
                    elif _KEEP_SECURITY.search(cls.rsplit(".", 1)[-1]) and not cls.endswith("**"):
                        msg = f"-{opt.name} class {cls} keeps a security class's name readable for attackers."
            if msg:
                yield _hit(ctx, path, opt.line, msg)


_STRICT_MODE = re.compile(r"\bStrictMode\s*\.\s*set(?:ThreadPolicy|VmPolicy)\s*\(")
_STRICT_NOISY = re.compile(r"\bpenaltyLog\b|\bpenaltyDropBox\b|\bdetectAll\b|\bpenaltyDeath\w*\b")


def _called_only_under_debug(ctx: Context, name: str, own_path: str) -> bool:
    """Every call of function `name` in the project sits under a debug check (or in debug code)."""
    if not name:
        return False
    calls = 0
    rx = re.compile(r"(?<![\w.])(?:\w+\.)?" + re.escape(name) + r"\s*\(")
    decl = re.compile(r"\bfun\s+(?:[\w.]+\.)?" + re.escape(name) + r"\s*\(|\bvoid\s+" + re.escape(name) + r"\s*\(")
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path) or ""
        if name not in raw:
            continue
        blank = ctx.code(path, False) or ""
        for m in _sites(rx.finditer(blank)):
            line_start = blank.rfind("\n", 0, m.start()) + 1
            if decl.search(blank[line_start:m.end()]):
                continue
            calls += 1
            if not (_debug_only(ctx, blank, m.start()) or not _release_path(ctx, path)):
                return False
    return calls > 0


@detector("android_strict_mode_release")
def strict_mode_release(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "StrictMode"):
        if not _release_path(ctx, path):
            continue
        for m in _sites(_STRICT_MODE.finditer(blank)):
            lo, hi, fn = _function_at(blank, m.start())
            if not _STRICT_NOISY.search(blank[lo:hi]):
                continue
            if _debug_only(ctx, blank, m.start()) or _called_only_under_debug(ctx, fn, path):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "StrictMode reporting is set up outside a BuildConfig.DEBUG check, so release builds log "
                       "internal file and network details.")


_KEEP_SYMBOLS = re.compile(r"\bkeepDebugSymbols\s*(?:\+=|\.add\w*\s*\(|=)|\bdoNotStrip\b")
_CMAKE_DEBUG = re.compile(r"CMAKE_BUILD_TYPE=Debug|[\"']-g[\"']|[\"']-g\d?\s")


@detector("android_native_debug_symbols")
def native_debug_symbols(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _build_files(ctx, ("app", "lib", "unknown")):
        module = posixpath.dirname(path)
        types = _build_types_of(ctx, path, code, blank)
        debug_spans = [bt.block for n, bt in types.items() if _variant_kind(ctx, module, n) != "release"]
        for m in _KEEP_SYMBOLS.finditer(code):
            if gradle.inside(m.start(), debug_spans) or blank[m.start()] == " ":
                continue
            yield _hit(ctx, path, ctx.line_of(code, m.start()),
                       "Native libraries keep their debug symbols in the release APK, which makes them easier to "
                       "reverse engineer.")
        for bt_name, bt in types.items():
            if _variant_kind(ctx, module, bt_name) != "release":
                continue
            for nb in gradle.child_blocks(code, blank, bt.block, "externalNativeBuild"):
                for cm in _CMAKE_DEBUG.finditer(code, nb.body_start, nb.body_end):
                    yield _hit(ctx, path, ctx.line_of(code, cm.start()),
                               f"The {bt_name} build compiles native code with debug settings ({cm.group(0).strip()}).")


_V2_OFF = gradle.setting(r"enableV2Signing|v2SigningEnabled|isV2SigningEnabled")
_V3_ON = gradle.setting(r"enableV3Signing|v3SigningEnabled|isV3SigningEnabled")


@detector("android_v1_signing_only")
def v1_signing_only(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _build_files(ctx):
        # A v2 setting a nested config repeats is reported once (see _Unreported); "true" among a config's v3
        # settings is counted, not listed.
        unreported = _Unreported(len(gradle.settings_list(code, _V2_OFF)))
        v3_all = gradle.settings_list(code, _V3_ON)
        v3_true = list(itertools.accumulate((v == "true" for _s, _e, v in v3_all), initial=0))
        for sc in gradle.named_blocks(code, blank, "signingConfigs"):
            for cfg in gradle.direct_children(code, blank, sc):
                if _variant_kind(ctx, posixpath.dirname(path), cfg.name) == "debug":
                    continue
                first3, lo3, hi3 = gradle.settings_in(code, _V3_ON, cfg.body_start, cfg.body_end)
                if any(v == "true" for _i, v in first3) or v3_true[hi3] > v3_true[lo3]:
                    continue                  # no v2 setting here is reported
                for idx, val in _new_settings(code, _V2_OFF, cfg, unreported):
                    if val == "false":
                        yield _hit(ctx, path, ctx.line_of(code, idx),
                                   f"The {cfg.name} signing config turns off APK Signature Scheme v2 and doesn't "
                                   "turn on v3, so the APK relies on the v1 (JAR) scheme.")


# What a `signingConfig` is set to: `signingConfigs.debug`, `signingConfigs.getByName("release")`,
# `signingConfigs["debug"]`.
_SIGNING_CONFIG = re.compile(r"\bsigningConfigs\s{0,20}(?:\.\s{0,20}(?:getByName|findByName|named|maybeCreate|getAt)\s{0,20}\(\s{0,20}"
                             r"[\"'](?P<a>\w+)[\"']|\.\s{0,20}(?P<b>\w+)|\[\s{0,20}[\"'](?P<c>\w+)[\"'])")
_SIGNING_SET = re.compile(r"(?<![\w.])(?:signingConfig\b(?!\s{0,20}\.)|setSigningConfig\s{0,20}\()")
# The release build type's signing set from outside its block: `buildTypes.release.signingConfig = ...`.
_RELEASE_SIGNED_ELSEWHERE = re.compile(
    r"\b(?:release|getByName\(\s{0,20}[\"']release[\"']\s{0,20}\)|\[\s{0,20}[\"']release[\"']\s{0,20}\])\s{0,20}\.\s{0,20}signingConfig\b"
    r"(?!\s{0,20}=?\s{0,20}(?:android\s{0,20}\.\s{0,20})?signingConfigs\s{0,20}\.\s{0,20}debug\b)")


def _release_signed_elsewhere(ctx: Context) -> bool:
    """A line outside the release block, or a script or convention plugin, picks a config other than debug."""
    def find() -> bool:
        for path in ctx.files(".gradle", ".kts", ".kt"):
            if "signingConfig" not in (ctx.text(path) or ""):
                continue
            code = ctx.code(path) or ""
            if _RELEASE_SIGNED_ELSEWHERE.search(code):
                return True
            if path.rsplit("/", 1)[-1] not in BUILD_FILES and _SIGNING_SET.search(code) and any(
                    (m.group("a") or m.group("b") or m.group("c")) != "debug" for m in _SIGNING_CONFIG.finditer(code)):
                return True
        return False
    return ctx.memo("release_signed_elsewhere", find)


def _eas_signs(ctx: Context, path: str) -> str:
    """The eas.json of the Expo app this build script belongs to, when its store builds are signed by EAS: its
    build server puts the project's own key in place of the script's."""
    for eas in ctx.files(name="eas.json"):
        if not path.startswith(posixpath.join(posixpath.dirname(eas), "android") + "/"):
            continue
        data = safety.parse_json(ctx.text(eas) or "")
        build = data.get("build") if isinstance(data, dict) else None
        store = build.get("production") if isinstance(build, dict) else None
        if isinstance(store, dict) and store.get("withoutCredentials") is not True:
            return eas
    return ""


@detector("android_release_debug_signed")
def release_debug_signed(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _build_files(ctx):
        if "signingConfigs" not in blank:
            continue
        reach = -1
        for block in gradle.blocks_named_within(code, blank, "buildTypes", "release"):
            if block.start < reach:
                continue                      # inside a release block already read
            reach = block.body_end
            sets = matches_in(code, _SIGNING_SET, block.body_start, block.body_end)
            picks = [(m.start(), m.group("a") or m.group("b") or m.group("c"))
                     for m in matches_in(code, _SIGNING_CONFIG, block.body_start, block.body_end)]
            # Another config, or a value from somewhere else, in the same block: the debug key is the fallback for a
            # computer without the keystore.
            if not picks or any(name != "debug" for _at, name in picks) or len(sets) != 1:
                continue
            before = blank[block.body_start:sets[0].start()]
            if before.count("{") > before.count("}") or re.search(r"\bif\b[^\n]{0,300}$", before[-320:]):
                continue                      # only under a condition, such as "no keystore on this computer"
            value = code[sets[0].end():picks[0][0]]
            if re.fullmatch(r"\s{0,40}[=(]?\s{0,40}(?:android\s{0,20}\.\s{0,20})?", value) and not _release_signed_elsewhere(ctx):
                eas = _eas_signs(ctx, path)
                if eas:
                    ctx.note_unknown(f"{path}:{ctx.line_of(code, sets[0].start())}: the release build uses the debug "
                                     f"key, and {eas} has a production profile, which signs with the key EAS holds. "
                                     "Confirm no release is built outside EAS.")
                    continue
                yield _hit(ctx, path, ctx.line_of(code, sets[0].start()),
                           "The release build type is signed with the debug key, unless your build server signs the app "
                           "again.")


_DEBUG_TREE = re.compile(r"\bplant\s*\(\s*(?:new\s+)?(?:Timber\s*\.\s*)?(?P<cls>\w*DebugTree|\w+)\s*\(")


@detector("android_timber_debug_tree")
def timber_debug_tree(ctx: Context, rule: Rule) -> Iterable[Hit]:
    subs, _sup, files = _class_index(ctx)
    debug_trees = {"DebugTree"}
    todo = ["DebugTree"]
    while todo:
        for s in subs.get(todo.pop(), ()):
            if s not in debug_trees:
                debug_trees.add(s)
                todo.append(s)
    filtered: Set[str] = set()
    for cls in debug_trees - {"DebugTree"}:
        for p in files.get(cls, []):
            body = ctx.code(p, False) or ""
            if re.search(r"\bisLoggable\s*\(|priority\s*(?:>=?|<=?)\s*(?:Log\.)?(?:WARN|ERROR|INFO|ASSERT)", body):
                filtered.add(cls)
    for path, _code, blank in _code_files(ctx, "plant"):
        if not _release_path(ctx, path) or "Timber" not in (ctx.text(path) or ""):
            continue
        for m in _sites(_DEBUG_TREE.finditer(blank)):
            cls = m.group("cls")
            if cls not in debug_trees or cls in filtered:
                continue
            if _debug_only(ctx, blank, m.start()):
                continue
            lo, _hi, fn = _function_at(blank, m.start())
            if _called_only_under_debug(ctx, fn, path):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       f"Timber plants {cls} in every build, so release builds write all log calls to logcat.")


# `if (!BuildConfig.DEBUG && level > DEBUG) { return chain.proceed(...) }`: release builds leave before the logging
# unless another setting is on too.
_RELEASE_LEAVES = re.compile(r"\bif\s*\(\s*!\s*BuildConfig\s*\.\s*DEBUG\b[^{};\n]{0,200}\)\s*\{?\s*return\b")
_LEVEL_BODY = re.compile(r"\bLevel\.BODY\b")


@detector("android_http_logging_body")
def http_logging_body(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "HttpLoggingInterceptor"):
        leaves: Dict[int, int] = {}           # function start -> where a release build returns from it
        for m in _sites(_LEVEL_BODY.finditer(blank)):
            if _is_import(blank, m.start()):
                continue
            if _debug_only(ctx, blank, m.start()):
                continue
            line_start = blank.rfind("\n", 0, m.start()) + 1
            before = blank[line_start:m.start()]
            after = blank[m.end():m.end() + 120]       # may continue on the next line (`.takeIf { ... }`)
            sets = re.search(r"(?:\blevel\s*=|\bsetLevel\s*\(|\.level\s*\()\s*(?:HttpLoggingInterceptor\s*\.\s*)?$",
                             before)
            line = ctx.line_of(blank, m.start())
            if not sets:
                if re.search(r"(?:==|!=)\s*(?:HttpLoggingInterceptor\s*\.\s*)?$", before) or \
                        re.match(r"\s*(?:==|!=)", after) or "->" in before:
                    continue          # a comparison or a `when` branch, not a setting
                if re.search(r"(?:\bif\b|\?)", before) or "takeIf" in after or "?:" in after:
                    ctx.note_unknown(f"{path}:{line}: HTTP body logging is chosen by a condition; confirm it's off "
                                     "in release.")
                continue
            body = _function_at(blank, m.start())[0]
            if body not in leaves:
                left = _RELEASE_LEAVES.search(blank, body)
                leaves[body] = left.start() if left else len(blank)
            if leaves[body] < m.start() or re.search(r"\bif\b", before) or re.match(r"\s*\.\s*take(?:If|Unless)\b|\s*\?:|\s*else\b", after) or \
                    re.search(r"\belse\b", before):
                ctx.note_unknown(f"{path}:{line}: HTTP body logging is chosen by a condition; confirm it's off "
                                 "in release.")
                continue
            yield _hit(ctx, path, line,
                       "HttpLoggingInterceptor logs full request and response bodies, including tokens, "
                       "in every build.")


@detector("android_min_sdk")
def min_sdk(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _sdk_levels(ctx, "minSdk", 24, "minSdk")
