# SPDX-License-Identifier: Apache-2.0
"""Which Gradle modules, build types, and flavors ship in the app: the module graph and each file's scope."""

from __future__ import annotations

import collections
import posixpath
import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context
from masaudit.detect import scope_of
from masaudit.detectors.android_code import BUILD_FILES, _camel, _named_by_constant, _norm, _string_constants
from masaudit.parsers import gradle


# ---------------------------------------------------------------------------- helpers

def _build_types_of(ctx: Context, path: str, code: str, blank: str) -> Dict[str, gradle.BuildType]:
    return ctx.memo("build_types:" + path, lambda: gradle.build_types(_named_by_constant(ctx, code), blank))


def _module_of(path: str) -> str:
    p = "/" + path
    if "/src/" in p:
        return p[: p.index("/src/")].lstrip("/")
    return posixpath.dirname(path)


def _source_set(path: str) -> str:
    p = "/" + path
    if "/src/" not in p:
        return ""
    return p.split("/src/", 1)[1].split("/", 1)[0]


_APP_PLUGIN = re.compile(r"com\.android\.application|android[.-]application")
_LIB_PLUGIN = re.compile(r"com\.android\.library|android[.-]lib(?:rary)?\b|com\.android\.test\b|java-library"
                         r"|kotlin\(\s*\"jvm\"\s*\)|kotlin\(\s*\"multiplatform\"\s*\)")


def _module_kinds(ctx: Context) -> Dict[str, str]:
    """module dir -> "app" | "lib" | "unknown", from each build.gradle(.kts)."""
    def compute() -> Dict[str, str]:
        out: Dict[str, str] = {}
        for path in ctx.files(*BUILD_FILES):
            if path.rsplit("/", 1)[-1] not in BUILD_FILES:
                continue
            code = ctx.code(path) or ""
            if _APP_PLUGIN.search(code):
                kind = "app"
            elif _LIB_PLUGIN.search(code):
                kind = "lib"
            else:
                kind = "unknown"
            out[posixpath.dirname(path)] = kind
        return out
    return ctx.memo("module_kinds", compute)


def _build_files(ctx: Context, kinds: Tuple[str, ...] = ("app", "unknown")) -> Iterator[Tuple[str, str, str]]:
    modules = _module_kinds(ctx)
    for path in ctx.files(*BUILD_FILES):
        if path.rsplit("/", 1)[-1] not in BUILD_FILES:
            continue
        if modules.get(posixpath.dirname(path), "unknown") not in kinds:
            continue
        code = ctx.code(path, keep_strings=True)
        blank = ctx.code(path, keep_strings=False)
        if code is not None and blank is not None:
            yield path, code, blank


# ---------------------------------------------------------------------------- project model: variants

@dataclass
class _Module:
    dir: str
    kind: str
    build_types: Dict[str, gradle.BuildType] = field(default_factory=dict)
    flavors: List[str] = field(default_factory=list)
    deps: List[gradle.Dependency] = field(default_factory=list)
    ids: List[str] = field(default_factory=list)      # applicationId and namespace literals


_ID_SETTING = re.compile(r"(?<![\w.])(?:applicationId|namespace)\s*(?:=\s*|\(\s*|[ \t]+)"
                         r"(?:[\"'](?P<lit>[\w.]+)[\"']|(?P<const>[A-Z][A-Z0-9_]*)\b)")


def _modules(ctx: Context) -> Dict[str, _Module]:
    def compute() -> Dict[str, _Module]:
        kinds = _module_kinds(ctx)
        out: Dict[str, _Module] = {}
        for path in ctx.files(*BUILD_FILES):
            if path.rsplit("/", 1)[-1] not in BUILD_FILES:
                continue
            code, blank = ctx.code(path, True), ctx.code(path, False)
            if code is None or blank is None:
                continue
            d = posixpath.dirname(path)
            ids = []
            for m in _ID_SETTING.finditer(code):
                if m.group("lit"):
                    ids.append(m.group("lit"))
                else:       # a constant from buildSrc or the build script itself
                    local = re.search(r"\b" + m.group("const") + r"\s*=\s*[\"']([\w.]+)[\"']", code)
                    value = local.group(1) if local else _string_constants(ctx).get(m.group("const"))
                    if value:
                        ids.append(value)
            out[d] = _Module(d, kinds.get(d, "unknown"), _build_types_of(ctx, path, code, blank),
                             gradle.product_flavors(_named_by_constant(ctx, code), blank), gradle.dependencies(code),
                             ids)
        return out
    return ctx.memo("modules", compute)


_NONRELEASE_FLAVOR = re.compile(r"(?i)^(?:staging|stage|stg|internal|dev|devel|develop|development|qa|uat|mock|mocked"
                                r"|sandbox|test|testing|demo|local|preprod)$|(?:Staging|Dev|Develop|Internal|Qa|QA|Uat"
                                r"|UAT|Mock|Mocked|Sandbox|Local)$")


def _build_type_kind(name: str, types: Dict[str, gradle.BuildType], depth: int = 0) -> str:
    """"debug" (debuggable), "nonrelease" (derived from debug but not debuggable), or "release"."""
    if name == "debug":
        return "debug"
    bt = types.get(name)
    if bt is None or depth > 5:
        return "release"
    if bt.debuggable is True:
        return "debug"
    if bt.init_from and bt.init_from != name:
        parent = _build_type_kind(bt.init_from, types, depth + 1)
        if parent == "debug":
            return "nonrelease" if bt.debuggable is False else "debug"
        if parent == "nonrelease":
            return "nonrelease"
    if "debug" in bt.fallbacks and "release" not in bt.fallbacks:
        return "nonrelease"
    return "release"


def _variant_names(ctx: Context) -> Tuple[Dict[str, gradle.BuildType], Set[str]]:
    """Build types and flavors declared by app modules (used when a library has none of its own)."""
    def compute():
        types: Dict[str, gradle.BuildType] = {}
        flavors: Set[str] = set()
        for m in _modules(ctx).values():
            if m.kind == "app":
                types.update(m.build_types)
                flavors.update(m.flavors)
        return types, flavors
    return ctx.memo("variant_names", compute)


def _variant_kind(ctx: Context, module_dir: str, variant: str) -> str:
    """Classify a source set or configuration prefix such as `nightlyStaging` or `internalDebug`."""
    if not variant or variant == "main":
        return "release"
    mod = _modules(ctx).get(module_dir)
    types, flavors = (mod.build_types, set(mod.flavors)) if mod and (mod.build_types or mod.flavors) else (
        {}, set())
    app_types, app_flavors = _variant_names(ctx)
    types = {**app_types, **types}
    flavors = flavors | app_flavors
    tokens = _camel(variant)
    kinds = set()
    for name in set(types) | flavors | {"debug", "release"}:
        nt = _camel(name)
        if not nt or len(nt) > len(tokens):
            continue
        if any(tokens[i:i + len(nt)] == nt for i in range(len(tokens) - len(nt) + 1)):
            if name in flavors and name not in types:
                kinds.add("nonrelease" if _NONRELEASE_FLAVOR.search(name) else "release")
            else:
                kinds.add(_build_type_kind(name, types))
    if not kinds and _NONRELEASE_FLAVOR.search(variant):
        kinds.add("nonrelease")
    if "debug" in kinds:
        return "debug"
    if "nonrelease" in kinds:
        return "nonrelease"
    return "release"


_TEST_VARIANT = re.compile(r"(?i)test|benchmark|screenshot|lint|ksp|kapt|detekt")


def _module_scopes(ctx: Context) -> Dict[str, str]:
    """Module dir -> "debug", "test", or "unshipped" for modules the shipped app doesn't use as release code.
    From the module graph when it can be read (see _ship_graph); otherwise modules wired in only through debug
    or non-release configurations (`internalImplementation`) are "debug"."""
    def compute() -> Dict[str, str]:
        graph = _ship_graph(ctx)
        return graph if graph is not None else _debug_only_modules(ctx)
    return ctx.memo("module_scopes", compute)


def _debug_only_modules(ctx: Context) -> Dict[str, str]:
    """Modules every direct reference to wires in through a debug or non-release configuration."""
    mods = _modules(ctx)
    refs: Dict[str, Set[str]] = {}
    for m in mods.values():
        for dep in m.deps:
            for target in _dep_targets(ctx, m.dir, dep):
                refs.setdefault(target, set()).add(_edge_kind(ctx, m, dep))
    out: Dict[str, str] = {}
    for target, kinds in refs.items():
        if mods.get(target) and mods[target].kind == "app":
            continue
        if "release" not in kinds and kinds & {"debug", "nonrelease"}:
            out[target] = "debug"
    return out


# An app module that isn't the product: a feature demo, a sample, an end-to-end or benchmark harness.
_DEMO_APP = re.compile(r"(?i)(?:^|[-_.])(?:demo|demos|sample|samples|example|examples|e2e|integration|playground|showcase|sandbox"
                       r"|catalog|benchmark|benchmarks|test|tests|testapp|harness)(?:$|[-_.])"
                       r"|^(?:demo|sample|example|test)\w*apps?$|(?:demo|sample|example|test)apps?$")
# Gradle plugins and build logic: never part of the app, and never "unshipped" either (they shape the build).
_PLUGIN_MODULE = re.compile(r"`kotlin-dsl`|\bkotlin-dsl\b|java-gradle-plugin|\bgradlePlugin\s*\{")
_BUILD_LOGIC_DIR = re.compile(r"(?i)(?:^|/)(?:build-?logic|buildSrc|build-?plugins?|convention|gradle)(?:/|$)")
# A Kotlin Multiplatform module that an Xcode project links: it ships in the iOS app.
# Any module with an iOS target counts: one an Xcode project links is easy to miss (`binaries { framework {`).
_IOS_FRAMEWORK = re.compile(r"\bbinaries\b|\bXCFramework\b|\bcocoapods\s*\{|\.framework\s*\{|\bembedAndSignAppleFrameworkForXcode\b"
                            r"|\bios(?:X64|Arm64|SimulatorArm64)?\s*\(")
# The Android app plugin, also as a catalog alias (`libs.plugins.androidApplication`) or convention plugin id.
_APP_PLUGIN_ANY = re.compile(r"com\.android\.application|android[.-]?[Aa]pplication")
_APPLICATION_ID = re.compile(r"(?<![\w.])applicationId\s*(?:=|\(|[ \t]+[\"'A-Z])")
_PLUGIN_ID = re.compile(r"\bid\s*\(?\s*[\"']([\w.-]+)[\"']|alias\s*\(\s*libs\.plugins\.([\w.]+)\s*\)")
# Folders whose package manifest links native modules without Gradle (React Native autolinking, Flutter plugins).
_PACKAGE_MANIFESTS = ("package.json", "pubspec.yaml")
_APPLE_FILE = re.compile(r"\.(?:swift|m|mm|h|plist|entitlements|xcconfig|pbxproj|storyboard|xib|xcscheme)$|\.xc(?:odeproj|workspace)/")
_SETTINGS_FILES = ("settings.gradle", "settings.gradle.kts")
_PROJECT_DIR = re.compile(r"project\s*\(\s*[\"'](?P<path>:[^\"']+)[\"']\s*\)\s*\.\s*projectDir\s*=\s*(?:file|File)\s*\("
                          r"\s*(?:rootDir\s*,\s*|rootProject\.projectDir\s*,\s*)?[\"'](?:\$rootDir/|\$\{rootDir\}/)?"
                          r"(?P<dir>[^\"']+)[\"']")
# Any Gradle project path in quotes (`":core"`, also inside `project(":core")` or a `listOf(":a", ":b")` loop) or
# type-safe accessor (`projects.core.ui`).
_ANY_PROJECT_REF = re.compile(r"[\"'](:[\w.-]+(?::[\w.-]+)*)[\"']|(?<![\w.])projects\.((?:\w+\.)*\w+)")
# Project dependencies computed by code: `project(name)`, `project("$prefix:$name")`, `findProject(...)`,
# `rootProject.subprojects.filter { }`. Then any module may be wired in, and only demo apps are decided.
_DYNAMIC_PROJECT = re.compile(r"\b(?:project|findProject)\s*\(\s*(?!(?:path\s*[:=]\s*)?[\"'](?::[\w.-]+)+[\"']\s*[,)])"
                              r"|\b(?:subprojects|childProjects|allprojects)\s*(?:\.\s*(?:values\s*\.\s*)?)?"
                              r"(?:forEach|filter|map|each|findAll|onEach|asSequence)\b"
                              r"|[\"']:[\w.:-]*\$")
_TEST_MODULE_WORDS = {"test", "tests", "testing", "testutils", "fake", "fakes", "mock", "mocks", "fixtures", "stub", "stubs"}
_TEST_BLOCK = re.compile(r"(?:\b[Tt]est|[a-z0-9]Test)\w*")


def _settings_roots(ctx: Context) -> List[str]:
    """Folders holding a settings.gradle(.kts), deepest first: each roots one Gradle build."""
    def compute() -> List[str]:
        roots = {posixpath.dirname(p) for p in ctx.files(*_SETTINGS_FILES) if p.rsplit("/", 1)[-1] in _SETTINGS_FILES}
        return sorted(roots, key=lambda d: -d.count("/") - (1 if d else 0))
    return ctx.memo("settings_roots", compute)


def _build_root(ctx: Context, module_dir: str) -> str:
    cache: Dict[str, str] = ctx.memo("build_root", dict)
    if module_dir not in cache:
        cache[module_dir] = next((root for root in _settings_roots(ctx)
                                  if not root or module_dir == root or module_dir.startswith(root + "/")), "")
    return cache[module_dir]


def _module_names(ctx: Context) -> Tuple[Dict[str, List[str]], Dict[Tuple[str, str], List[str]]]:
    """Module dirs by normalized path, and by (build root, normalized folder name)."""
    def compute():
        by_path: Dict[str, List[str]] = {}
        by_base: Dict[Tuple[str, str], List[str]] = {}
        for d in _modules(ctx):
            by_path.setdefault(_norm(d), []).append(d)
            by_base.setdefault((_build_root(ctx, d), _norm(d.rsplit("/", 1)[-1])), []).append(d)
        return by_path, by_base
    return ctx.memo("module_names", compute)


def _project_dirs(ctx: Context) -> Dict[Tuple[str, str], str]:
    """(build root, ":gradle:path") -> module dir, from `project(":x").projectDir = file("...")` in settings."""
    def compute() -> Dict[Tuple[str, str], str]:
        out: Dict[Tuple[str, str], str] = {}
        for path in ctx.files(*_SETTINGS_FILES):
            if path.rsplit("/", 1)[-1] not in _SETTINGS_FILES:
                continue
            root = posixpath.dirname(path)
            for m in _PROJECT_DIR.finditer(ctx.code(path, True) or ""):
                d = posixpath.normpath(posixpath.join(root, m.group("dir").strip("/")))
                out[(root, m.group("path"))] = "" if d == "." else d
        return out
    return ctx.memo("project_dirs", compute)


def _resolve_project(ctx: Context, from_dir: str, gradle_path: str) -> Optional[str]:
    """The module dir a `project(":a:b")` or `projects.a.b` reference in `from_dir`'s build file names."""
    mods = _modules(ctx)
    root = _build_root(ctx, from_dir)
    mapped = _project_dirs(ctx).get((root, gradle_path))
    if mapped is not None and mapped in mods:
        return mapped
    rel = gradle_path.strip(":").replace(":", "/")
    direct = posixpath.join(root, rel) if root else rel
    if direct in mods:
        return direct
    # Type-safe accessors drop dashes and use camel case (projects.feature.homeDemo for :feature:home-demo).
    by_path, by_base = _module_names(ctx)
    same = by_path.get(_norm(direct), [])
    if len(same) == 1:
        return same[0]
    named = by_base.get((root, _norm(rel.rsplit("/", 1)[-1])), [])
    return named[0] if len(named) == 1 else None


def _dep_targets(ctx: Context, from_dir: str, dep: gradle.Dependency) -> List[str]:
    if not dep.projects:
        return []
    out = []
    for proj in dep.projects:
        target = _resolve_project(ctx, from_dir, proj)
        if target is not None and target != from_dir:
            out.append(target)
    return out


def _test_source_set_deps(ctx: Context, path: str, code: str, blank: str, indexes: List[int]) -> Set[int]:
    """The dependency offsets in `indexes` that sit inside a Kotlin Multiplatform test source set:
    `commonTest.dependencies { }`, `val androidUnitTest by getting { }`, `getByName("jvmTest") { }`.
    One pass over the braces, keeping whether any enclosing block is a test one."""
    def compute() -> Set[int]:
        events: List[Tuple[int, int]] = []            # (offset, +1 open / -1 close)
        for open_at, close_at in gradle._brace_pairs(blank).items():
            events.append((open_at, 1))
            events.append((close_at, -1))
        events.sort()
        out: Set[int] = set()
        stack: List[bool] = []
        targets = sorted(indexes)
        t = 0
        for at, kind in events + [(len(blank) + 1, 0)]:
            while t < len(targets) and targets[t] < at:
                if stack and stack[-1]:
                    out.add(targets[t])
                t += 1
            if kind == 1:
                line_start = blank.rfind("\n", 0, at) + 1
                test = bool(_TEST_BLOCK.search(code[max(line_start, at - 120):at]))
                stack.append(test or (bool(stack) and stack[-1]))
            elif kind == -1 and stack:
                stack.pop()
        return out
    return ctx.memo("test_source_set_deps:" + path, compute)


def _edge_kind(ctx: Context, module: _Module, dep: gradle.Dependency) -> str:
    """"release", "debug", "nonrelease", or "test": which builds a dependency declaration is part of."""
    if _TEST_VARIANT.search(dep.variant):
        return "test"
    kind = _variant_kind(ctx, module.dir, dep.variant)
    if kind == "release" and not dep.variant:
        path = next((module.dir + "/" + f if module.dir else f for f in BUILD_FILES
                     if ctx.text(module.dir + "/" + f if module.dir else f) is not None), None)
        if path is not None:
            code, blank = ctx.code(path, True) or "", ctx.code(path, False) or ""
            if "Test" in code and dep.index in _test_source_set_deps(ctx, path, code, blank,
                                                                     [d.index for d in module.deps]):
                return "test"
    return kind


def _convention_apps(ctx: Context) -> Set[str]:
    """Ids of the convention plugins in build logic that apply the Android app plugin: a precompiled script
    `<id>.gradle.kts`, or a plugin class registered under that id."""
    def compute() -> Set[str]:
        out: Set[str] = set()
        sources = [p for p in ctx.files(".kts", ".kt", ".gradle") if _BUILD_LOGIC_DIR.search(p)]
        apps = {p for p in sources if _APP_PLUGIN_ANY.search(ctx.code(p, True) or "")}
        for p in apps:
            name = p.rsplit("/", 1)[-1]
            if name.endswith((".gradle.kts", ".gradle")):
                out.add(re.sub(r"\.gradle(?:\.kts)?$", "", name))
            out.add(re.sub(r"\.kt$", "", name))          # a plugin class, matched by implementationClass below
        for p in sources:
            code = ctx.code(p, True) or ""
            for m in re.finditer(r"\bid\s*=\s*[\"']([\w.-]+)[\"'][^}]{0,300}?implementationClass\s*=\s*[\"']([\w.]+)[\"']",
                                 code):
                if m.group(2).rsplit(".", 1)[-1] in out:
                    out.add(m.group(1))
        return out
    return ctx.memo("convention_apps", compute)


def _is_app_module(ctx: Context, code: str) -> bool:
    """The build file makes an Android app: applies the app plugin (not only `apply false`, as a root build
    file does), a convention plugin that applies it, or sets an applicationId (only apps have one)."""
    if _applies_app_plugin(code) or _APPLICATION_ID.search(code):
        return True
    conventions = _convention_apps(ctx)
    for m in _PLUGIN_ID.finditer(code):
        pid = m.group(1) or m.group(2)
        if pid in conventions or pid.replace(".", "-") in conventions:
            return True
    return False


def _applies_app_plugin(code: str) -> bool:
    """The build file applies the Android app plugin: not only lists it with `apply false` (a root build file)."""
    for m in _APP_PLUGIN_ANY.finditer(code):
        nl = code.find("\n", m.end())
        if not re.search(r"\bapply\s*\(?\s*false\b", code[m.end():len(code) if nl == -1 else nl]):
            return True
    return False


def _ship_graph(ctx: Context) -> Optional[Dict[str, str]]:
    """Which Gradle modules end up in the shipped app, from the module graph.

    Roots are the app modules that are the product (not a demo, sample, or test harness) and Kotlin
    Multiplatform modules an iOS app links. A module reached from a root through release dependencies ships;
    through debug or non-release ones it is "debug"; only through test ones, "test". A module no root reaches
    is "unshipped", but only when every reference to it in a build file is a dependency masaudit read: a
    module named anywhere else (a loop, a convention plugin, a custom configuration) is left alone.
    None when there is no root to start from (a library, or only demo apps): nothing is decided then."""
    mods = _modules(ctx)
    if not mods:
        return None
    ios = "ios" in ctx.project.platforms

    def build_file(d: str) -> Optional[str]:
        return next((d + "/" + f if d else f for f in BUILD_FILES if ctx.text(d + "/" + f if d else f) is not None), None)

    plugin_like: Set[str] = set()
    roots: List[str] = []
    demo_apps: List[str] = []
    for d in mods:
        code = ctx.code(build_file(d) or "", True) or ""
        if _BUILD_LOGIC_DIR.search(d) or _PLUGIN_MODULE.search(code):
            plugin_like.add(d)
            continue
        name = d.rsplit("/", 1)[-1]
        not_product = bool(any(_DEMO_APP.search(seg) for seg in d.split("/")) or _NONRELEASE_FLAVOR.search(name)
                           or scope_of(d + "/x.kt") in ("test", "debug"))
        if _is_app_module(ctx, code):
            (demo_apps if not_product else roots).append(d)
        elif ios and _IOS_FRAMEWORK.search(code) and not not_product:
            roots.append(d)
    if not roots:
        return None

    edges: Dict[str, List[Tuple[str, str]]] = {}
    parsed_refs: Dict[str, collections.Counter[str]] = {}      # module -> project paths read as dependencies
    for d, m in mods.items():
        for dep in m.deps:
            for target in _dep_targets(ctx, d, dep):
                edges.setdefault(d, []).append((target, _edge_kind(ctx, m, dep)))
            parsed_refs.setdefault(d, collections.Counter()).update(dep.projects)
    # Modules named somewhere masaudit didn't read as a dependency: never call those unshipped.
    unclear: Set[str] = set()
    by_name: Dict[str, List[str]] = {}
    for d in mods:
        by_name.setdefault(_norm(d.rsplit("/", 1)[-1]), []).append(d)
    dynamic = False
    logic_dirs = tuple(d + "/" for d in plugin_like if d)
    for path in ctx.files(".gradle", ".kts", ".kt"):
        name = path.rsplit("/", 1)[-1]
        if name in _SETTINGS_FILES:
            continue
        if path.endswith(".kt") and not (_BUILD_LOGIC_DIR.search(path) or path.startswith(logic_dirs)):
            continue
        code = ctx.code(path, True) or ""
        if not dynamic and _DYNAMIC_PROJECT.search(code):
            dynamic = True
        refs = collections.Counter(r.group(1) or ":" + r.group(2).replace(".", ":")
                                   for r in _ANY_PROJECT_REF.finditer(code))
        if not refs:
            continue
        d = posixpath.dirname(path)
        if name in BUILD_FILES and d in mods:
            refs -= parsed_refs.get(d, collections.Counter())
        for proj in refs:
            named = _resolve_project(ctx, d if d in mods else _build_root(ctx, d), proj)
            if named is not None:
                unclear.add(named)
            # Build logic is often its own included build, so its paths name modules of another build: take
            # every module with that folder name.
            unclear.update(by_name.get(_norm(proj.rsplit(":", 1)[-1]), ()))

    # A Gradle build's root project (settings, wrapper, top-level build file) and any folder holding a shipped
    # app module belong to the build itself.
    builds = set(_settings_roots(ctx))
    holders = {d for d in mods if any(r.startswith(d + "/") for r in roots)}
    names = set(ctx.project.files)

    def linked_by_package(d: str) -> bool:
        """Inside a React Native or Flutter package, which links its native code without Gradle."""
        while True:
            if any((d + "/" + f if d else f) in names for f in _PACKAGE_MANIFESTS):
                return True
            if not d:
                return False
            d = posixpath.dirname(d)

    ctx.memo("ship_edges", lambda: edges)                 # for _release_deps

    def reach(allowed: Set[str]) -> Set[str]:
        seen = set(roots)
        stack = list(roots)
        while stack:
            for target, kind in edges.get(stack.pop(), []):
                if kind in allowed and target not in seen:
                    seen.add(target)
                    stack.append(target)
        return seen

    if dynamic:
        out = _debug_only_modules(ctx)
        # A module named as test code (common-test, fakes, testing) and wired in only through test
        # configurations: dynamic wiring adds features, not test fixtures.
        def test_named(d: str) -> bool:
            return bool(set(re.split(r"[-_.]", d.rsplit("/", 1)[-1].lower())) & _TEST_MODULE_WORDS)

        test_refs: Dict[str, Set[str]] = {}
        for src, targets in edges.items():
            if src in demo_apps or test_named(src):
                continue                      # a demo app or a fake wiring a fixture in says nothing
            for target, kind in targets:
                test_refs.setdefault(target, set()).add(kind)
        for target, kinds in test_refs.items():
            if kinds == {"test"} and test_named(target) and target not in holders:
                out[target] = "test"
        for d in demo_apps:
            if d not in holders and not linked_by_package(d):
                out[d] = "unshipped"
        return out
    release = reach({"release"})
    debug = reach({"release", "debug", "nonrelease"})
    anything = reach({"release", "debug", "nonrelease", "test"})
    scopes: Dict[str, str] = {}
    for d in mods:
        if d in release or d in plugin_like or not d or d in builds or d in holders or linked_by_package(d):
            continue
        if d in debug:
            scopes[d] = "debug"
        elif d in anything:
            scopes[d] = "test"
        elif d not in unclear:
            scopes[d] = "unshipped"
    return scopes


_PLAYGROUND = {"playground", "showcase", "testharness", "test-harness"}


def _scope(ctx: Context, path: str) -> str:
    """scope_of(path), refined with Gradle variants and Android resource conventions."""
    base = scope_of(path)
    if base != "main":
        return base
    module = _module_of(path)
    if any(seg in _PLAYGROUND for seg in module.lower().split("/")):
        return "debug"
    if re.search(r"/res/xml/\w+_debug\.xml$", "/" + path):
        return "debug"          # Android loads <name>_debug.xml only in debuggable builds
    ss = _source_set(path)
    if ss and ss != "main" and _variant_kind(ctx, module, ss) != "release":
        return "debug"
    module_scope = _module_scope(ctx, path)
    if module_scope:
        return module_scope
    return "main"


def _module_scope(ctx: Context, path: str) -> str:
    """"debug", "test", or "unshipped" when the Gradle module holding `path` isn't part of the shipped app
    as release code; "" otherwise."""
    scopes = _module_scopes(ctx)
    if not scopes or _APPLE_FILE.search(path):
        return ""            # an Xcode project kept inside a Gradle module folder is the iOS app's
    d = posixpath.dirname(path)
    while True:
        if d in scopes:
            return scopes[d]
        if d in _modules(ctx) or not d:
            return ""
        d = posixpath.dirname(d)


def module_scope(ctx: Context, path: str) -> str:
    """For the engine: the module scope of any file in an Android project (see _module_scope)."""
    if "android" not in ctx.project.platforms:
        return ""
    source_set = _source_set(path)
    if _NOT_MOBILE_SET.fullmatch(source_set) or (source_set == "jvmMain" and _has_android_set(ctx, _module_of(path))):
        return "unshipped"
    if source_set == "main" and _module_of(path) in _desktop_apps(ctx):
        return "unshipped"
    return _module_scope(ctx, path)


_DESKTOP_APP = re.compile(r"\bcompose\s*\.\s*desktop\b|\bnativeDistributions\s*\{")
_ANDROID_BUILD = re.compile(r"\bcom\.android\b|\bandroidTarget\b|\bandroid\w*\s*\{")


def _desktop_apps(ctx: Context) -> Set[str]:
    """Modules that build a Compose desktop app and nothing for Android: their src/main never reaches a phone."""
    def compute() -> Set[str]:
        out = set()
        for p in ctx.files(*BUILD_FILES):
            code = ctx.code(p, False) or ""
            if p.rsplit("/", 1)[-1] in BUILD_FILES and "/" in p and _DESKTOP_APP.search(code) \
                    and not _ANDROID_BUILD.search(ctx.code(p, True) or ""):
                out.add(posixpath.dirname(p))
        return out
    return ctx.memo("desktop_apps", compute)


# Kotlin Multiplatform source sets of desktop and web targets. `jvmMain` is one only next to an `androidMain`: an
# Android app can use a module that has just a JVM target.
_NOT_MOBILE_SET = re.compile(r"(?:desktop|js|wasmJs|wasmWasi|web|macos\w*|linux\w*|mingw\w*)Main")


def _has_android_set(ctx: Context, module: str) -> bool:
    return module in ctx.memo("modules_with_android_set", lambda: {
        _module_of(p) for p in ctx.project.files if "/src/androidMain/" in "/" + p})


def in_app_module(ctx: Context, path: str) -> bool:
    """The Gradle module holding `path` builds an Android app, so no project outside this one calls its code
    (a library module's public functions may be called by apps that aren't in the repository)."""
    def compute() -> Dict[str, bool]:
        return {posixpath.dirname(p): _is_app_module(ctx, ctx.code(p) or "")
                for p in ctx.files(*BUILD_FILES) if p.rsplit("/", 1)[-1] in BUILD_FILES}
    apps = ctx.memo("app_module_dirs", compute)
    d = posixpath.dirname(path)
    while True:
        if d in apps:
            return apps[d]
        if not d:
            return False
        d = posixpath.dirname(d)
