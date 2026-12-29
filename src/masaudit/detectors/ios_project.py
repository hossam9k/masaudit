# SPDX-License-Identifier: Apache-2.0
"""The Xcode project the rules share: plists, build settings, targets, and which files the shipped app uses."""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit
from masaudit.detect import scope_of
from masaudit.detectors import rn_expo
from masaudit.parsers import pbxproj, plist, xcconfig, xcscheme


CODE_SUFFIXES = (".swift", ".m", ".mm", ".h")


# ============================================================================ shared helpers


def _cache(ctx: Context) -> Dict[str, Any]:
    return ctx.memo("ios", dict)


def _listdir(ctx: Context, rel: str) -> List[str]:
    full = os.path.join(ctx.root, rel)
    if not safety.is_within(ctx.root, full) or os.path.islink(full) or not os.path.isdir(full):
        return []
    try:
        return sorted(os.listdir(full))
    except OSError:
        return []


_TEST_DIR = re.compile(r"(?:^|/)(?:[^/]*Tests?|Tests?[^/]*|[^/]*TestHelpers?|Mocks?|[^/]*Mocks|Fixtures|Previews?"
                       r"|PreviewContent|Preview Content)/", re.IGNORECASE)


def _is_test_path(path: str) -> bool:
    """Test, mock and preview code (wider than detect.scope_of: `WikipediaUnitTests/`, `Mocks/`)."""
    return scope_of(path) in ("test", "debug") or bool(_TEST_DIR.search(path)) \
        or posixpath.basename(path).startswith(("Mock", "Fake", "Stub"))


# ---------------------------------------------------------------------------- plists

@dataclass
class PlistDoc:
    path: str
    data: Any
    lines: Dict[tuple, int]

    def line(self, *path: Any) -> int:
        return plist.line_of(self.lines, *path)


def _load_plists(ctx: Context, suffix: str, key: str) -> List[PlistDoc]:
    cache = _cache(ctx)
    if key not in cache:
        docs: List[PlistDoc] = []
        for path in ctx.files(suffix):
            raw = safety.read_bytes(ctx.root, path)
            if not raw:
                continue
            data = plist.loads(raw)
            if data is None:
                ctx.note_unknown(f"Couldn't parse {path} (invalid plist, or it declares entities).")
                continue
            lines = {} if plist.is_binary(raw) else plist.key_lines(ctx.text(path) or "")
            docs.append(PlistDoc(path, data, lines))
        cache[key] = docs
    return cache[key]


def _plists(ctx: Context) -> List[PlistDoc]:
    return _load_plists(ctx, ".plist", "plists")


def _shipping_plists(ctx: Context) -> List[PlistDoc]:
    """Plists that can end up in a release build (not referenced only by Debug configurations)."""
    debug_only = _debug_only_plists(ctx)
    return [d for d in _plists(ctx) if d.path not in debug_only]


def _plist_hit(ctx: Context, doc: PlistDoc, path: tuple, message: str) -> Hit:
    line = doc.line(*path)
    return Hit(doc.path, line, ctx.snippet(doc.path, line) if line else "", message)


_UI_APP_KEYS = ("UILaunchScreen", "UILaunchStoryboardName", "UIApplicationSceneManifest", "UIMainStoryboardFile",
                "UISupportedInterfaceOrientations", "LSRequiresIPhoneOS")
_NOT_APP_DIR = re.compile(r"(?:^|/)[^/]*(?:test|mock|harness|sample|example|demo|preview)[^/]*/", re.IGNORECASE)


def _app_plists(ctx: Context) -> List[PlistDoc]:
    """Info.plists of iOS apps (not extensions, frameworks, watch apps, tests or demos)."""
    out = []
    for doc in _shipping_plists(ctx):
        d = doc.data
        if not isinstance(d, dict) or "CFBundleIdentifier" not in d or "NSExtension" in d:
            continue
        if any(k in d for k in ("WKApplication", "WKWatchKitApp", "WKCompanionAppBundleIdentifier")):
            continue
        pkg = d.get("CFBundlePackageType")
        if isinstance(pkg, str) and pkg not in ("APPL", "$(PRODUCT_BUNDLE_PACKAGE_TYPE)"):
            continue
        if not any(k in d for k in _UI_APP_KEYS) or _NOT_APP_DIR.search(doc.path) or scope_of(doc.path) != "main":
            continue
        out.append(doc)
    return out


# ---------------------------------------------------------------------------- Xcode projects

def _projects(ctx: Context) -> List[pbxproj.Project]:
    cache = _cache(ctx)
    if "projects" not in cache:
        out = []
        for path in ctx.files(name="project.pbxproj"):
            data = pbxproj.parse(ctx.text(path))
            if data is None:
                ctx.note_unknown(f"Couldn't parse {path} (not a valid project file).")
                continue
            out.append(pbxproj.Project(data, path))
        cache["projects"] = out
    return cache["projects"]


# ---------------------------------------------------------------------------- which files ship

# Files whose target membership masaudit decides: sources and Info.plists. Other plists, resources and
# configuration can reach the app through build scripts.
_MEMBER_SOURCE = re.compile(r"\.(?:swift|m|mm)$")
_INFO_PLIST = re.compile(r"(?i)info[^/]*\.plist$")
# A project or target that isn't the product: a sample, demo, or example app, a test host.
_DEMO_PART = re.compile(r"(?i)(?:^|[-_ .])(?:demo|demos|sample|samples|example|examples|playground|showcase|sandbox"
                        r"|catalog|e2e|integration)(?:$|[-_ .])|^(?:demo|sample|example)\w*$|\w*(?:Demo|Sample|Example)"
                        r"(?:App|Apps|Project)?$")


def _demo_name(name: str) -> bool:
    return bool(_DEMO_PART.search(name))


def _target_kinds(ctx: Context) -> Optional[Tuple[Dict[str, Set[str]], Dict[str, Set[str]], Set[str], Set[str]]]:
    """Target membership across every Xcode project: (file -> kinds, folder -> kinds, demo project roots,
    project roots). A kind is "ship", "test", or "demo". None without a project."""
    cache = _cache(ctx)
    if "target_kinds" in cache:
        return cache["target_kinds"]
    projects = _projects(ctx)
    if not projects:
        cache["target_kinds"] = None
        return None
    files: Dict[str, Set[str]] = {}
    folders: Dict[str, Set[str]] = {}
    demo_roots: Set[str] = set()
    roots: Set[str] = set()
    for proj in projects:
        roots.add(proj.source_root)
        demo_project = any(_demo_name(seg) for seg in posixpath.dirname(proj.path).split("/") if seg)
        if demo_project:
            demo_roots.add(proj.source_root)
        for target in proj.targets():
            if demo_project or _demo_name(target.name):
                kind = "demo"
            elif target.is_test or pbxproj.is_debug_config(target.name):
                kind = "test"
            else:
                kind = "ship"
            for phase in ("PBXSourcesBuildPhase", "PBXResourcesBuildPhase", "PBXHeadersBuildPhase",
                          "PBXCopyFilesBuildPhase"):
                for ref in proj.phase_files(target, phase):
                    path = proj.file_path(ref)
                    if path is None:
                        continue
                    if proj.obj(ref).get("isa") != "PBXFileReference" or "folder" in str(
                            proj.obj(ref).get("lastKnownFileType", "")):
                        folders.setdefault(path, set()).add(kind)    # a group or folder reference: all of it
                    else:
                        files.setdefault(path, set()).add(kind)
            for folder in target.synchronized_groups:
                folders.setdefault(folder, set()).add(kind)
            for cfg in target.configs.values():
                for key in ("INFOPLIST_FILE", "CODE_SIGN_ENTITLEMENTS"):
                    value = cfg.settings.get(key)
                    if isinstance(value, str):
                        path = proj.settings_path(value)
                        if path is None:                    # a variable masaudit can't resolve
                            folders.setdefault(proj.source_root, set()).add(kind)
                        else:
                            files.setdefault(path, set()).add(kind)
    cache["target_kinds"] = (files, folders, demo_roots, roots)
    return cache["target_kinds"]


def target_scope(ctx: Context, path: str) -> str:
    """"test" or "unshipped" when an Xcode project decides that `path` isn't in a shipped target: a Swift or
    Objective-C file or an Info.plist in a project folder that only test or demo targets use, or none; or any
    file of a project kept in a sample or demo folder. "" when it ships or masaudit can't tell."""
    if "ios" not in ctx.project.platforms:
        return ""
    memo = _cache(ctx).setdefault("target_scope", {})
    if path not in memo:
        memo[path] = _target_scope(ctx, path)
    return memo[path]


def _target_scope(ctx: Context, path: str) -> str:
    model = _target_kinds(ctx)
    if model is None:
        return ""
    files, folders, demo_roots, roots = model
    owner = max((r for r in roots if not r or path == r or path.startswith(r + "/")), key=len, default=None)
    if owner is None:
        return ""
    names = _file_names(ctx)
    d = posixpath.dirname(path)
    while True:            # code a Swift package or a local pod links, with no Xcode file reference
        if (d + "/Package.swift" if d else "Package.swift") in names or d in _podspec_dirs(ctx) \
                or posixpath.basename(d) in ("Pods", "Carthage"):
            return ""
        if d == owner or not d:
            break
        d = posixpath.dirname(d)
    kinds = set(files.get(path, set()))
    d = path
    while True:                                  # folders are keyed by path: look up each ancestor
        kinds |= folders.get(d, set())
        if not d:
            break
        d = posixpath.dirname(d)
    if "ship" in kinds:
        return ""
    if owner in demo_roots:
        return "unshipped"
    if not (_MEMBER_SOURCE.search(path) or _INFO_PLIST.search(path)):
        return ""
    if "test" in kinds and "demo" not in kinds:
        return "test"
    return "unshipped"


def _file_names(ctx: Context) -> Set[str]:
    cache = _cache(ctx)
    if "file_names" not in cache:
        cache["file_names"] = set(ctx.project.files)
    return cache["file_names"]


def _podspec_dirs(ctx: Context) -> Set[str]:
    """Folders holding a .podspec (a local or development pod)."""
    cache = _cache(ctx)
    if "podspec_dirs" not in cache:
        cache["podspec_dirs"] = {posixpath.dirname(p) for p in ctx.project.files if p.endswith(".podspec")}
    return cache["podspec_dirs"]


def _schemes(ctx: Context, proj: pbxproj.Project) -> List[xcscheme.Scheme]:
    """Shared schemes (of the project, or of a workspace next to it) that archive this project's targets."""
    cache = _cache(ctx).setdefault("schemes", {})
    if proj.path not in cache:
        xcodeproj = posixpath.dirname(proj.path)
        parent = posixpath.dirname(xcodeproj)
        containers = [(xcodeproj, True)]
        containers += [(posixpath.join(parent, n) if parent else n, False)
                       for n in _listdir(ctx, parent) if n.endswith(".xcworkspace")]
        out: List[xcscheme.Scheme] = []
        for container, own in containers:
            for scheme in xcscheme.shared_schemes(ctx.root, container):
                if not scheme.archive_config:
                    continue
                ours = any(t in proj.objects for t in scheme.archive_targets)
                if ours or (own and not scheme.archive_targets):
                    out.append(scheme)
        cache[proj.path] = out
    return cache[proj.path]


def _archive_configs(ctx: Context, proj: pbxproj.Project) -> Set[str]:
    """Configurations that the project's shared schemes archive (empty: no shared schemes)."""
    return {s.archive_config for s in _schemes(ctx, proj) if s.archive_config}


def _primary_configs(ctx: Context, proj: pbxproj.Project, primary: Optional[pbxproj.Target]) -> Set[str]:
    """Shipping configurations of the main product: those archived by a scheme that builds the primary
    app target (an Alpha scheme archiving an Alpha configuration builds a different product)."""
    names = set(proj.project_configs())
    for t in proj.targets():
        names |= set(t.configs)
    shipping = {n for n in names if _is_shipping(ctx, proj, n)}
    if primary is None:
        return shipping
    own = {s.archive_config for s in _schemes(ctx, proj) if primary.id in s.archive_targets and s.archive_config}
    return (own & shipping) or shipping


def _is_shipping(ctx: Context, proj: pbxproj.Project, cfg_name: str) -> bool:
    """A configuration ships when a shared scheme archives it (or, with no shared schemes, when its
    name isn't Debug-like). Test- and Debug-named configurations never count."""
    if pbxproj.is_debug_config(cfg_name):
        return False
    archived = _archive_configs(ctx, proj)
    return not archived or cfg_name in archived


Value = Tuple[Optional[str], str, int]       # (value or None if not a string, file, line)


def _xc_layer(ctx: Context, rel: str) -> Dict[str, Value]:
    cache = _cache(ctx).setdefault("xc", {})
    if rel not in cache:
        unknowns: List[str] = []
        settings = xcconfig.resolve(ctx.root, rel, read=lambda r, p: ctx.text(p), unknowns=unknowns)
        for u in unknowns:
            ctx.note_unknown(u)
        cache[rel] = {k: (s.value, s.path, s.line) for k, s in settings.items()}
    return cache[rel]


def _pbx_layer(proj: pbxproj.Project, cfg: pbxproj.BuildConfig) -> Dict[str, Value]:
    out: Dict[str, Value] = {}
    for k, v in cfg.settings.items():
        if isinstance(v, list):
            v = " ".join(x for x in v if isinstance(x, str))
        out[k] = (v if isinstance(v, str) else None, proj.path, cfg.lines.get(k, cfg.line))
    return out


def _layers(ctx: Context, proj: pbxproj.Project, target: pbxproj.Target, cfg_name: str) -> List[Dict[str, Value]]:
    layers: List[Dict[str, Value]] = []
    for cfg in (proj.project_configs().get(cfg_name), target.configs.get(cfg_name)):
        if cfg is None:
            continue
        if cfg.base_xcconfig:
            layers.append(_xc_layer(ctx, cfg.base_xcconfig))
        layers.append(_pbx_layer(proj, cfg))
    return layers


def _effective(ctx: Context, proj: pbxproj.Project, target: pbxproj.Target,
               cfg_name: str) -> Dict[str, Value]:
    """Build settings of one target in one configuration, lowest precedence first."""
    merged: Dict[str, Value] = {}
    for layer in _layers(ctx, proj, target, cfg_name):
        for k, v in layer.items():
            if v[0] is not None and v[0].strip() == "$(inherited)" and k in merged:
                continue
            merged[k] = v
    return merged


@dataclass
class Origin:
    proj: pbxproj.Project
    target: pbxproj.Target
    cfg: str


def _release_setting_sets(ctx: Context) -> Iterator[Tuple[str, Dict[str, Value], Optional[Origin]]]:
    """(label, settings, origin) for every shipping configuration we can see.

    From each project: every non-test target in every shipping configuration (see _is_shipping).
    Plus root .xcconfig files no project references (XcodeGen/Tuist repos), unless their name
    says Debug.
    """
    referenced: Set[str] = set()
    for proj in _projects(ctx):
        configs = proj.project_configs()
        for cfg in configs.values():
            if cfg.base_xcconfig:
                referenced.add(cfg.base_xcconfig)
        demo = _demo_project(ctx, proj)
        for target in proj.targets():
            for cfg in target.configs.values():
                if cfg.base_xcconfig:
                    referenced.add(cfg.base_xcconfig)
            if target.is_test or demo:
                continue
            for name in sorted(set(target.configs) | set(configs)):
                if not _is_shipping(ctx, proj, name):
                    continue
                yield f"{target.name} ({name})", _effective(ctx, proj, target, name), Origin(proj, target, name)
    included: Set[str] = set()
    all_xc = ctx.files(".xcconfig")
    for path in all_xc:
        for inc, _opt, _line in xcconfig.parse(ctx.text(path) or "").includes:
            target_path = xcconfig.include_path(path, inc)
            if target_path:
                included.add(target_path)
    for path in all_xc:
        if path in referenced or path in included:
            continue
        stem = posixpath.splitext(posixpath.basename(path))[0]
        if pbxproj.is_debug_config(stem) or scope_of(path) in ("test", "debug"):
            continue
        yield path, _xc_layer(ctx, path), None


Check = Callable[[str, str, Dict[str, Value], Optional[Origin]], Optional[str]]


def _setting_hits(ctx: Context, check: Check, keys: Callable[[str], bool]) -> Iterator[Hit]:
    found: Dict[Tuple[str, int], List[Any]] = {}       # (path, line) -> [message, key, [labels], [origins]]
    order: List[Tuple[str, int]] = []
    for label, settings, origin in _release_setting_sets(ctx):
        for key, (value, path, line) in settings.items():
            if value is None or not keys(key):
                continue
            plain = value.replace("$(inherited)", "").replace("${inherited}", "")
            if xcconfig.is_unresolved(plain):
                ctx.note_unknown(f"{key} in {label} is set from a variable ({value}); couldn't decide.")
                continue
            message = check(key, plain, settings, origin)
            if not message:
                continue
            rec = found.get((path, line))
            if rec is None:
                rec = found[(path, line)] = [message, key, [], []]
                order.append((path, line))
            rec[2].append(label)
            rec[3].append(origin)
    for path, line in order:
        message, key, labels, origins = found[(path, line)]
        origin = origins[0]
        label = labels[0]
        if origin is not None:
            pcfg = origin.proj.project_configs().get(origin.cfg)
            if path == origin.proj.path and pcfg is not None and pcfg.lines.get(key) == line:
                n = len({o.target.name for o in origins if o is not None})
                label = f"project-level {origin.cfg}, inherited by {n} target{'s' if n != 1 else ''}"
            elif len(labels) > 1:
                label = f"{labels[0]} and {len(labels) - 1} more"
        yield Hit(path, line, ctx.snippet(path, line), f"{message} [{label}]")


def _debug_only_plists(ctx: Context) -> Set[str]:
    cache = _cache(ctx)
    if "debug_plists" not in cache:
        kinds: Dict[str, Set[bool]] = {}
        for proj in _projects(ctx):
            configs = proj.project_configs()
            for target in proj.targets():
                for name in sorted(set(target.configs) | set(configs)):
                    value = _effective(ctx, proj, target, name).get("INFOPLIST_FILE", (None, "", 0))[0]
                    if not value:
                        continue
                    path = proj.settings_path(value)
                    if path is not None:
                        kinds.setdefault(path, set()).add(not _is_shipping(ctx, proj, name))
        cache["debug_plists"] = {p for p, k in kinds.items() if k == {True}}
    return cache["debug_plists"]


def _infoplist_keys(ctx: Context) -> Set[str]:
    """Info.plist keys added through INFOPLIST_KEY_<Key> build settings (generated Info.plist)."""
    cache = _cache(ctx)
    if "infoplist_keys" not in cache:
        keys: Set[str] = set()
        for _label, settings, _origin in _release_setting_sets(ctx):
            for k, (v, _p, _l) in settings.items():
                if k.startswith("INFOPLIST_KEY_") and v and v.strip():
                    keys.add(k[len("INFOPLIST_KEY_"):].split("[", 1)[0])
        cache["infoplist_keys"] = keys
    return cache["infoplist_keys"]


# ---------------------------------------------------------------------------- targets that don't ship

def _kmp_scaffold(ctx: Context, proj: pbxproj.Project) -> bool:
    """The Kotlin Multiplatform wizard's iosApp shell: two Swift files and an empty TEAM_ID."""
    src = proj.source_root
    prefix = src + "/" if src else ""
    team_unset = False
    for path in ctx.files(".xcconfig"):
        if not path.startswith(prefix):
            continue
        text = ctx.text(path) or ""
        if "$(TEAM_ID)" in text and re.search(r"^[ \t]*TEAM_ID[ \t]*=[ \t]*$", text, re.MULTILINE):
            team_unset = True
    if not team_unset:
        return False
    swift = [p for p in ctx.files(".swift") if p.startswith(prefix)]
    names = {posixpath.basename(p) for p in swift}
    return 0 < len(swift) <= 3 and names <= {"iOSApp.swift", "ContentView.swift", "App.swift"}


_DEMO_NAME = re.compile(r"^(?:Sample|Example|Demo|Showcase)|(?:Sample|Example|Demo|Showcase)(?:App)?$")


def _demo_project(ctx: Context, proj: pbxproj.Project) -> bool:
    """Projects that don't ship: a demo or showcase app inside a Swift package (when another
    project in the repo holds the real app), or the KMP wizard's unconfigured iosApp shell."""
    cache = _cache(ctx).setdefault("demo", {})
    if proj.path in cache:
        return cache[proj.path]
    cache[proj.path] = False            # recursion guard
    result = _kmp_scaffold(ctx, proj)
    if not result:
        files = set(ctx.project.files)
        parts = proj.source_root.split("/") if proj.source_root else []
        for i in range(len(parts), 0, -1):
            folder = "/".join(parts[:i])
            if folder + "/Package.swift" not in files:
                continue
            others = [p for p in _projects(ctx) if p is not proj
                      and not (p.source_root + "/").startswith(folder + "/")
                      and any(t.is_app for t in p.targets())]
            if others:
                result = True
                break
    if not result and _DEMO_NAME.search(proj.path.split(".xcodeproj")[0].rsplit("/", 1)[-1]):
        # SampleBrowser.xcodeproj, ExampleApp.xcodeproj next to the real app's project.
        result = any(p is not proj and not _DEMO_NAME.search(p.path.split(".xcodeproj")[0].rsplit("/", 1)[-1])
                     and any(t.is_app for t in p.targets()) for p in _projects(ctx))
    cache[proj.path] = result
    return result


def _primary_app(proj: pbxproj.Project) -> Optional[pbxproj.Target]:
    apps = [t for t in proj.targets() if t.is_app]
    if not apps:
        return None
    stem = posixpath.basename(posixpath.dirname(proj.path))
    stem = stem[: -len(".xcodeproj")] if stem.endswith(".xcodeproj") else stem
    for t in apps:
        if t.name == stem:
            return t
    return max(apps, key=lambda t: len(proj.phase_files(t, "PBXSourcesBuildPhase")) + 1000 * len(t.synchronized_groups))


def _anchors(ctx: Context) -> List[Tuple[str, int, str]]:
    """Where an absence finding points: the primary app target of each shipping project, or, with no
    Xcode project (XcodeGen, Tuist), each app Info.plist. (path, line, app name)."""
    out: List[Tuple[str, int, str]] = []
    projects = [p for p in _projects(ctx) if not _demo_project(ctx, p)]
    for proj in sorted(projects, key=lambda p: (p.path.count("/"), p.path)):
        app = _primary_app(proj)
        if app is not None:
            out.append((proj.path, app.line, app.name))
            break
    if out or _projects(ctx):
        return out
    docs = _app_plists(ctx)
    expo = _managed_expo(ctx) if not docs and "ios" in ctx.project.platforms else None
    if expo is not None:
        # A managed Expo app: prebuild generates the app target from the app config. Any Info.plist in the
        # repository belongs to an extension or a module, not the app.
        name = expo.get("name")
        if not isinstance(name, str) or not name.strip():
            name = os.path.basename(os.path.normpath(ctx.root)) or "the app"   # a computed app.config.js
        return [(expo.path, expo.line("ios") if expo.get("ios") is not None else expo.line("expo"), name)]
    docs = docs or [d for d in _shipping_plists(ctx) if plist.get(d.data, "CFBundleIdentifier") is not None][:1]
    for doc in docs:
        name = next((n for n in (plist.get(doc.data, "CFBundleDisplayName"), plist.get(doc.data, "CFBundleName"))
                     if isinstance(n, str) and n.strip() and not xcconfig.is_unresolved(n)), None)
        if name is None:
            # `$(PRODUCT_NAME)`: the folder that holds Info.plist is named after the target (ios/Wallet/Info.plist);
            # a generic folder (ios/Info.plist) says nothing, so the repository's name stands in.
            folders = [f for f in doc.path.split("/")[:-1] if f.lower() not in _GENERIC_FOLDERS]
            name = folders[-1] if folders else os.path.basename(os.path.normpath(ctx.root)) or "the app"
        # Line 0 (the whole file), as before: the line's text is part of a baseline fingerprint.
        out.append((doc.path, 0, name))
    return out


_GENERIC_FOLDERS = {"ios", "macos", "supporting files", "resources", "config", "app", "src", "sources"}


def _anchor_hits(ctx: Context, message: Callable[[str], str]) -> Iterator[Hit]:
    for path, line, name in _anchors(ctx):
        yield Hit(path, line, ctx.snippet(path, line) if line else "", message(name))


# ---------------------------------------------------------------------------- compilation conditions

def _managed_expo(ctx: Context) -> Optional[rn_expo.ExpoApp]:
    """The Expo app config of a managed app (no ios/ folder): prebuild generates Info.plist and the
    entitlements from it, so the plist rules read it instead."""
    if not rn_expo.is_rn_app(ctx):
        return None
    return rn_expo.managed_ios(ctx)
