# SPDX-License-Identifier: Apache-2.0
"""The Android project the rules share: files, manifest components, SDK levels, debug flags, lint suppressions."""

from __future__ import annotations

import bisect
import fnmatch
import posixpath
import re
from typing import Dict, Iterator, List, Optional, Set, Tuple

from masaudit import guards
from masaudit.context import Context, Hit
from masaudit.detect import scope_of
from masaudit.detectors import rn_expo
from masaudit.detectors.android_code import CODE_SUFFIXES, _CLASS_HEAD, _Spans, _class_at, _xml
from masaudit.detectors.android_modules import (
    _build_files, _build_types_of, _module_kinds, _module_of, _modules, _scope, _source_set, _variant_kind,
)
from masaudit.parsers import gradle, manifest, xmlsafe
from masaudit.parsers.xmlsafe import Element
from masaudit.safety import small_int
from masaudit.textscan import finditer_lit, holds_all, holds_any, without_comments


# ---------------------------------------------------------------------------- helpers

def _hit(ctx: Context, path: str, line: int, message: str, ack: str = "", scope: str = "",
         severity: str = "") -> Hit:
    """A hit whose scope also knows Gradle variants: code in a debug or non-release flavor or build
    type (src/staging/, src/internal/, a debug-derived build type) is reported as debug code.
    `severity` overrides the rule's severity for this one hit ("" keeps the rule's)."""
    base = scope_of(path)
    if not scope:
        scope = _scope(ctx, path)
    return Hit(path, line, ctx.snippet(path, line), message,
               scope=scope if scope != base else "", acknowledged=ack, severity=severity)


def _manifests(ctx: Context) -> Iterator[Tuple[str, Element]]:
    for path in ctx.files(name="AndroidManifest.xml"):
        root = _xml(ctx, path)
        if root is not None and root.tag == "manifest":
            yield path, root


def _res_xml(ctx: Context, root_tag: str) -> Iterator[Tuple[str, Element]]:
    for path in ctx.files(".xml"):
        if "/res/xml/" not in "/" + path:
            continue
        text = ctx.text(path) or ""
        if f"<{root_tag}" not in text:
            continue
        root = _xml(ctx, path)
        if root is not None and root.tag == root_tag:
            yield path, root


def _code_files(ctx: Context, *needles: str) -> Iterator[Tuple[str, str, str]]:
    """(path, code, blank) for Kotlin/Java files whose raw text contains every needle.

    `code` has comments blanked; `blank` also blanks string contents. Offsets are identical.
    """
    for path in ctx.files(*CODE_SUFFIXES):
        if not holds_all(ctx, path, needles):
            continue
        code = ctx.code(path, keep_strings=True)
        blank = ctx.code(path, keep_strings=False)
        if code is not None and blank is not None:
            yield path, code, blank


def _code_files_any(ctx: Context, needles: Tuple[str, ...]) -> Iterator[Tuple[str, str, str]]:
    """Like _code_files, for files whose raw text contains at least one needle. A needle without
    whitespace that occurs in `code` or `blank` occurs at the same offset in the raw text (the lexer only
    turns characters into spaces), so this is a sound prefilter for any search that needs a needle."""
    for path in ctx.files(*CODE_SUFFIXES):
        if not holds_any(ctx, path, needles):
            continue
        code = ctx.code(path, keep_strings=True)
        blank = ctx.code(path, keep_strings=False)
        if code is not None and blank is not None:
            yield path, code, blank


# ---------------------------------------------------------------------------- project model: variants

def _release_path(ctx: Context, path: str) -> bool:
    """The file ships in a release build (not test, debug, sample, or a non-release variant)."""
    return _scope(ctx, path) in ("main", "build-script")


# ---------------------------------------------------------------------------- project model: identity, SDK

def _app_id_prefixes(ctx: Context) -> List[str]:
    def compute() -> List[str]:
        ids: Set[str] = set()
        for m in _modules(ctx).values():
            ids.update(i for i in m.ids if i.count(".") >= 1)
        for _path, root in _manifests(ctx):
            pkg = root.get("package")
            if pkg and not manifest.is_placeholder(pkg) and pkg.count(".") >= 1:
                ids.add(pkg)
        return sorted(ids)
    return ctx.memo("app_ids", compute)


_EXT_REF = re.compile(r"(?:rootProject\.)?(?:project\.)?ext\.(\w+)|rootProject\.(\w+)")


def _ext_value(build_files, val: str) -> Optional[Tuple[str, int, int, str]]:
    """A Gradle extra property (`rootProject.ext.minSdkVersion`, as the React Native template writes it) set to a
    number in a build file's `ext` block or by `ext.name = 24`: (path, line, value, where)."""
    m = _EXT_REF.fullmatch(val)
    if m is None:
        return None
    name = m.group(1) or m.group(2)
    define = re.compile(r"(?:\bext\.|(?<![\w.]))" + re.escape(name) + r"\s*=\s*(\d{1,4})\b")
    for path, code, _blank in build_files:
        for d in define.finditer(code):
            n = small_int(d.group(1))
            if n is not None:
                return path, code.count("\n", 0, d.start()) + 1, n, f"in {path.rsplit('/', 1)[-1]}"
    return None


def _sdk_entries(ctx: Context, rule_key: str) -> List[Tuple[str, int, Optional[int], str, str]]:
    """Every place targetSdk or minSdk is set: (path, line, value or None, where, raw text)."""
    def compute():
        key_re = re.compile(r"(?<![\w])(" + rule_key + r"Version|" + rule_key + r")[ \t]*(?:=\s*|\(\s*|[ \t]+)"
                            r"(?P<val>[^\s,}]+)")
        catalog_key_re = re.compile(r"(?i)(?:^|[-_.])" + re.sub(r"Sdk", r"[-_.]?sdk", rule_key) + r"(?:version)?$")
        versions: Dict[str, Tuple[str, int, str]] = {}
        out: List[Tuple[str, int, Optional[int], str, str]] = []
        for path in ctx.files(".toml"):
            for key, (val, line) in gradle.toml_versions(ctx.text(path) or "").items():
                versions[key] = (val, line, path)
                if catalog_key_re.search(key) and small_int(val) is not None:
                    out.append((path, line, small_int(val), "in the version catalog", key))
        found_in_gradle = False
        build_like = list(_build_files(ctx))
        known = {p for p, _c, _b in build_like}
        for path in ctx.files(".kt", ".kts"):
            if path not in known and ("/build-logic/" in "/" + path or "/buildSrc/" in "/" + path):
                code, blank = ctx.code(path, True), ctx.code(path, False)
                if code is not None and blank is not None:
                    build_like.append((path, code, blank))
        for path, code, blank in build_like:
            skip = _Spans([b for name in ("lint", "lintOptions", "testOptions")
                           for b in gradle.named_blocks(code, blank, name)])
            for m in key_re.finditer(code):
                prefix = code[max(0, m.start() - 12):m.start()]
                if skip.holds(m.start()) or re.search(r"(?:lint|testOptions|lintOptions)\.$", prefix):
                    continue
                val = m.group("val").rstrip(";")
                while val.endswith(")") and val.count("(") < val.count(")"):
                    val = val[:-1]
                found_in_gradle = True
                n = gradle.int_literal(val)
                if n is not None:
                    out.append((path, ctx.line_of(code, m.start()), n, f"in {path.rsplit('/', 1)[-1]}", val))
                    continue
                accessor = gradle.catalog_key(val)
                quoted = re.search(r"\b(?:findVersion|\w*[vV]ersion)\(\s*[\"']([\w.-]+)[\"']", val)
                if accessor is None and quoted:      # libs.findVersion("targetSdk"), convention helpers
                    accessor = re.sub(r"[-_]", ".", quoted.group(1))
                entry = None
                if accessor:
                    for key, (v, line, src) in versions.items():
                        if re.sub(r"[-_]", ".", key).lower() == accessor.lower():
                            entry = (v, line, src)
                ext = _ext_value(build_like, val) if entry is None else None
                if entry is not None and small_int(entry[0]) is not None:
                    out.append((entry[2], entry[1], small_int(entry[0]), "in the version catalog", val))
                elif ext is not None:
                    out.append(ext + (val,))
                else:
                    out.append((path, ctx.line_of(code, m.start()), None, f"in {path}", f"{m.group(1)}={val}"))
        if found_in_gradle or any(catalog_key_re.search(k) for k in versions):
            return out
        attr = "android:" + rule_key + "Version"
        for path, root in _manifests(ctx):
            for el in root.children:
                if el.tag != "uses-sdk":
                    continue
                val = el.get(attr)
                if manifest.is_placeholder(val):
                    out.append((path, el.line, None, f"in {path}", f"{attr} placeholder"))
                elif small_int(val or "") is not None:
                    out.append((path, el.line, small_int(val or ""), "in the manifest", val))
        return out
    return ctx.memo("sdk:" + rule_key, compute)


def _sdk_value(ctx: Context, rule_key: str) -> Optional[int]:
    """The app's targetSdk (highest found) or minSdk (lowest found), or None if unknown."""
    kinds = _module_kinds(ctx)
    entries = [e for e in _sdk_entries(ctx, rule_key) if e[2] is not None]
    app_entries = [e for e in entries if kinds.get(posixpath.dirname(e[0])) == "app"]
    values = [e[2] for e in (app_entries or entries) if e[2] is not None]
    if not values:
        return None
    return max(values) if rule_key == "targetSdk" else min(values)


# ---------------------------------------------------------------------------- Lint acknowledgements

def _lint_xml_ignores(ctx: Context) -> List[Tuple[str, str, str]]:
    """(lint.xml dir, issue id, path glob or "") for every issue a lint.xml turns off."""
    def compute():
        out: List[Tuple[str, str, str]] = []
        for path in ctx.files(name="lint.xml"):
            root = _xml(ctx, path)
            if root is None or root.tag != "lint":
                continue
            base = posixpath.dirname(path)
            for issue in root.iter("issue"):
                ids = [i.strip() for i in (issue.get("id") or "").split(",") if i.strip()]
                if (issue.get("severity") or "").strip() == "ignore":
                    out += [(base, i, "") for i in ids]
                for ign in issue.children:
                    if ign.tag == "ignore" and ign.get("path"):
                        out += [(base, i, ign.get("path") or "") for i in ids]
        return out
    return ctx.memo("lint_xml", compute)


def _glob(pattern: str, path: str) -> bool:
    rx = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return bool(re.fullmatch(rx, path))


def _ack(ctx: Context, path: str, el: Optional[Element], *issue_ids: str) -> str:
    """How the project tells Android Lint this is intentional: `tools:ignore` on the element or an
    ancestor (with the nearby comment as the reason), or a lint.xml rule. Empty if it doesn't."""
    if el is not None:
        text = xmlsafe.ack_text(el, *issue_ids)
        if text:
            return text
    wanted = {i.lower() for i in issue_ids}
    for base, issue, pattern in _lint_xml_ignores(ctx):
        if issue.lower() not in wanted:
            continue
        if base and not path.startswith(base + "/"):
            continue                # a module's lint.xml covers only that module; the root one covers all
        rel = path[len(base) + 1:] if base and path.startswith(base + "/") else path
        if not pattern or _glob(pattern, rel) or _glob(pattern, path) or fnmatch.fnmatch(rel, pattern):
            return f"lint.xml ignores {issue}" + (f" for {pattern}" if pattern else "")
    return ""


# ---------------------------------------------------------------------------- shared by several rules

def _managed_expo(ctx: Context) -> Optional[rn_expo.ExpoApp]:
    """The Expo app config of a managed app (no android/ folder and no app manifest): prebuild generates the
    manifest from it, so the manifest rules read it instead."""
    if not rn_expo.is_rn_app(ctx) or _main_application(ctx) is not None:
        return None
    return rn_expo.managed_android(ctx)


def _expo_anchor(ctx: Context) -> Optional[Tuple[str, int]]:
    """(path, line) of a managed Expo app's Android config, where whole-app findings anchor; None otherwise."""
    expo = _managed_expo(ctx) if "android" in ctx.project.platforms else None
    if expo is None:
        return None
    return expo.path, expo.line("android") if expo.get("android") is not None else expo.line("expo")


def _main_application(ctx: Context) -> Optional[Tuple[str, Element]]:
    """The <application> of the app module's src/main manifest: where whole-app findings anchor."""
    kinds = _module_kinds(ctx)
    apps: List[Tuple[str, Element]] = []
    for path, root in _manifests(ctx):
        if _scope(ctx, path) == "main":
            apps.extend((path, a) for a in manifest.applications(root))
    if not apps:
        return None
    apps.sort(key=lambda a: ("/src/main/" not in "/" + a[0], kinds.get(_module_of(a[0])) != "app",
                             a[0].count("/"), -len(a[1].children), a[0]))
    return apps[0]


# ---------------------------------------------------------------------------- components (shared by code rules)

_SYSTEM_PERMISSION = re.compile(r"^(?:android\.permission\.|com\.google\.android\.c2dm\.permission\.SEND$"
                                r"|com\.google\.android\.gms\.)")


def _permission_strength(perm: str, declared: Dict[str, str]) -> str:
    """"strong" (system or signature), "weak" (normal/dangerous, any app can get it), or "unknown"."""
    if _SYSTEM_PERMISSION.match(perm):
        return "strong"
    if perm in declared:
        return "strong" if "signature" in declared[perm] else "weak"
    return "unknown"


def _declared_permissions(ctx: Context) -> Dict[str, str]:
    def compute() -> Dict[str, str]:
        out: Dict[str, str] = {}
        for _path, root in _manifests(ctx):
            out.update(manifest.declared_permissions(root))
        return out
    return ctx.memo("declared_permissions", compute)


def _simple(name: str) -> str:
    return (name or "").strip().rsplit(".", 1)[-1].rsplit("$", 1)[-1]


def _component_reach(ctx: Context) -> Tuple[Set[str], Set[str]]:
    """(simple class names of components other apps can start, names declared but not reachable)."""
    def compute():
        declared = _declared_permissions(ctx)
        exported: Set[str] = set()
        private: Set[str] = set()
        for path, root in _manifests(ctx):
            if scope_of(path) == "test":
                continue
            app_perm = next((a.get("android:permission") for a in manifest.applications(root)
                             if a.get("android:permission")), None)
            for c in manifest.components(root, ("activity", "activity-alias", "service", "receiver")):
                attr = c.get("android:exported")
                filters = manifest.intent_filters(c)
                if manifest.is_placeholder(attr):
                    reach = True
                else:
                    reach = xmlsafe.is_true(attr) if attr is not None else bool(filters)
                perm = c.get("android:permission") or app_perm
                if reach and perm and not manifest.is_placeholder(perm) and \
                        _permission_strength(perm.strip(), declared) == "strong":
                    reach = False
                names = [_simple(c.get("android:name") or "")]
                if c.tag == "activity-alias" and c.get("android:targetActivity"):
                    names.append(_simple(c.get("android:targetActivity") or ""))
                for n in names:
                    if n:
                        (exported if reach else private).add(n)
        return exported, private
    return ctx.memo("component_reach", compute)


def _open_providers(ctx: Context) -> Set[str]:
    """Simple class names of content providers any app can query: exported, with no read permission (or only
    one any app can request) and no path permissions."""
    def compute() -> Set[str]:
        declared = _declared_permissions(ctx)
        out: Set[str] = set()
        for path, root in _manifests(ctx):
            if scope_of(path) == "test":
                continue
            for c in manifest.components(root, ("provider",)):
                if not xmlsafe.is_true(c.get("android:exported")) or \
                        any(ch.tag == "path-permission" for ch in c.children):
                    continue
                perms = [c.get(a) for a in ("android:readPermission", "android:permission") if c.get(a)]
                if any(manifest.is_placeholder(p) or _permission_strength((p or "").strip(), declared) != "weak"
                       for p in perms):
                    continue
                out.add(_simple(c.get("android:name") or ""))
        return out
    return ctx.memo("open_providers", compute)


_KT_SUPER = re.compile(r"\bclass\s+(?P<name>[A-Z]\w*)(?:\s*<[^>{}]*>)?[^{:\n]*?(?:\([^{}]*?\))?\s*:\s*(?P<sup>(?:[a-z]\w*\.)*[A-Z][\w.]*)")
_JAVA_SUPER = re.compile(r"\bclass\s+(?P<name>[A-Z]\w*)(?:\s*<[^>{}]*>)?\s+extends\s+(?P<sup>[A-Z][\w.]*)")


# _KT_SUPER in pieces, for _kt_supers.
_KT_HEAD = re.compile(r"\bclass\s+(?P<name>[A-Z]\w*)")
_KT_GENERIC = re.compile(r"\s*<[^>{}]*>")
_KT_REST = re.compile(r"\s*:\s*(?P<sup>(?:[a-z]\w*\.)*[A-Z][\w.]*)")
_NON_SPACE = re.compile(r"\S")


class _KtSupers:
    """The (name, sup) of every _KT_SUPER match in a text, as finditer finds them, in linear time.

    The regex itself backtracks: for every `class` it tries each offset to the end of the line, and at each
    `(` it scans to the next brace for a `)`, so a file of `class A (` lines (or one long line) took time
    quadratic in its size. Its parts are deterministic except where it searches, so the search is done
    here with indexes, in the order the regex tries things:
      * the name is the longest run the regex can take (a shorter name only leaves letters for the lazy
        part to skip), and the generic `<...>` matches in at most one way; with one, the rest is tried
        first after it, then (as the regex backtracks) after the name;
      * the lazy part tries offsets y = x, x+1, ... until a `{`, `:`, or newline: at y, the paren group
        succeeds with the first `)` before the next brace that _KT_REST matches after, else _KT_REST is
        tried at y, which equals _KT_REST at the first non-space at or after y. The outcome from y onward
        doesn't depend on where the walk started, so it's remembered for every offset walked."""

    def __init__(self, text: str):
        self.text = text
        self.rest: Dict[int, Optional[Tuple[int, str]]] = {}
        self.walk: Dict[int, Optional[Tuple[int, str]]] = {}
        self.closers: Optional[List[int]] = None      # `)` offsets that _KT_REST matches after
        self.braces: List[int] = []

    def _rest(self, z: int) -> Optional[Tuple[int, str]]:
        if z not in self.rest:
            m = _KT_REST.match(self.text, z)
            self.rest[z] = (m.end(), m.group("sup")) if m else None
        return self.rest[z]

    def _group(self, y: int) -> Optional[Tuple[int, str]]:
        """`\\([^{}]*?\\)` at the `(` at y, then _KT_REST."""
        if self.closers is None:
            self.closers = [m.start() for m in re.finditer(r"\)", self.text) if self._rest(m.start() + 1)]
            self.braces = [m.start() for m in re.finditer(r"[{}]", self.text)]
        k = bisect.bisect_right(self.closers, y)
        if k == len(self.closers):
            return None
        b = bisect.bisect_right(self.braces, y)
        if b < len(self.braces) and self.braces[b] < self.closers[k]:
            return None
        return self._rest(self.closers[k] + 1)

    def _lazy(self, x: int) -> Optional[Tuple[int, str]]:
        text, n = self.text, len(self.text)
        path: List[int] = []
        found: Optional[Tuple[int, str]] = None
        y, space_end = x, -1
        while True:
            if y in self.walk:
                found = self.walk[y]
                break
            path.append(y)
            hit = self._group(y) if y < n and text[y] == "(" else None
            if hit is None:
                if y < n and text[y].isspace() and y >= space_end:
                    m = _NON_SPACE.search(text, y)
                    space_end = m.start() if m else n
                hit = self._rest(space_end if y < space_end else y)
            if hit is not None:
                found = hit
                break
            if y >= n or text[y] in "{:\n":
                break
            y += 1
        for q in path:
            self.walk[q] = found
        return found

    def matches(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        text = self.text
        after = 0                                  # finditer resumes after the previous match
        i = text.find("class")
        while i >= 0:
            head = _KT_HEAD.match(text, i) if i >= after else None
            if head:
                generic = _KT_GENERIC.match(text, head.end())
                found = self._lazy(generic.end()) if generic else None
                if found is None:
                    found = self._lazy(head.end())
                if found is not None:
                    out.append((head.group("name"), found[1]))
                    after = found[0]
            i = text.find("class", max(i + 1, after))
        return out


def _class_index(ctx: Context) -> Tuple[Dict[str, Set[str]], Dict[str, str], Dict[str, List[str]]]:
    """(superclass -> subclasses, class -> superclass, class -> files declaring it), from Kotlin and Java."""
    def compute():
        subs: Dict[str, Set[str]] = {}
        sup_of: Dict[str, str] = {}
        files: Dict[str, List[str]] = {}
        for path in ctx.files(*CODE_SUFFIXES):
            if scope_of(path) == "test":
                continue
            blank = ctx.code(path, False) or ""
            for m in finditer_lit(_CLASS_HEAD, blank, ("class", "object", "interface")):
                files.setdefault(m.group("name"), []).append(path)
            pairs = _KtSupers(blank).matches() + [(m.group("name"), m.group("sup"))
                                                  for m in finditer_lit(_JAVA_SUPER, blank, ("class",))]
            for name, sup in pairs:
                sup = sup.rsplit(".", 1)[-1]
                subs.setdefault(sup, set()).add(name)
                sup_of.setdefault(name, sup)
        return subs, sup_of, files
    return ctx.memo("class_index", compute)


def _reachable(ctx: Context, cls: str, hosts: bool = True) -> Optional[bool]:
    """Can another app start this class (or a subclass of it) as a component?

    True: an exported component. False: declared, but never exported. None: not a component (helper,
    fragment without a known host) or no manifest to check against.
    """
    exported, private = _component_reach(ctx)
    if not exported and not private:
        return None
    subs, sup_of, files = _class_index(ctx)
    seen: Set[str] = set()
    todo = [cls]
    declared = False
    while todo and len(seen) < 5000:
        c = todo.pop()
        if c in seen:
            continue
        seen.add(c)
        if c in exported:
            return True
        if c in private:
            declared = True
        todo.extend(sorted(subs.get(c, ())))
    if declared:
        return False
    if not hosts:
        return None
    # A fragment or view runs inside the activities that use it.
    chain: List[str] = []
    c = cls
    while c in sup_of and len(chain) < 6:
        c = sup_of[c]
        chain.append(c)
    if not any(re.search(r"Fragment|Sheet|Dialog|View|Screen", s) for s in chain + [cls]):
        return None
    verdicts = set()
    word = re.compile(r"\b" + re.escape(cls) + r"\b")
    for path in ctx.files(*CODE_SUFFIXES):
        if path in files.get(cls, []) or scope_of(path) == "test":
            continue
        raw = ctx.text(path) or ""
        if cls not in raw:
            continue
        blank = ctx.code(path, False) or ""
        if not word.search(blank):
            continue
        for m in _CLASS_HEAD.finditer(blank):
            v = _reachable(ctx, m.group("name"), hosts=False)
            if v is not None:
                verdicts.add(v)
    if True in verdicts:
        return True
    if False in verdicts:
        return False
    return None


def _exposed(ctx: Context, path: str, blank: str, idx: int, what: str) -> bool:
    """Gate for code rules that matter only in components other apps can start."""
    cls = _class_at(blank, idx)
    verdict = _reachable(ctx, cls) if cls else None
    if verdict is None:
        exported, private = _component_reach(ctx)
        if not exported and not private:
            return True               # no manifest to check against: report
        ctx.note_unknown(f"{path}:{ctx.line_of(blank, idx)}: {what} in {cls or 'code'} that masaudit can't tie "
                         "to a manifest component; check whether another app can reach it.")
        return False
    return verdict


# ---------------------------------------------------------------------------- shared by several rules

def _debug_only_bools(ctx: Context) -> Set[str]:
    """`R.bool` names that are false in src/main/res and true only in debug or non-release source sets."""
    def compute() -> Set[str]:
        main_false: Set[str] = set()
        true_release: Set[str] = set()
        rx = re.compile(r"<bool\s+name=\"(\w+)\"\s*>\s*(true|false)\s*</bool>")
        for path in ctx.files(".xml"):
            if "/res/values" not in "/" + path:
                continue
            text = ctx.text(path) or ""
            if "<bool" not in text:
                continue
            for name, val in rx.findall(without_comments(text)):
                ss = _source_set(path)
                if ss == "main" and val == "false":
                    main_false.add(name)
                elif val == "true" and (ss in ("main", "") or _release_path(ctx, path)):
                    true_release.add(name)
        return main_false - true_release
    return ctx.memo("debug_bools", compute)


_BUILDCONFIG_FIELD = re.compile(r"\bbuildConfigField\s*\(?\s*(?:type\s*=\s*)?[\"']boolean[\"']\s*,\s*(?:name\s*=\s*)?"
                                r"[\"'](?P<name>\w+)[\"']\s*,\s*(?:value\s*=\s*)?"
                                r"[\"'](?P<val>[^\"']*)[\"']")


def _buildconfig_release(ctx: Context) -> Dict[str, Set[str]]:
    """Boolean BuildConfig fields -> the values a shipping variant can get ({"false"} = off in release)."""
    def compute() -> Dict[str, Set[str]]:
        default: Dict[str, str] = {}
        release: Dict[str, Set[str]] = {}
        for path, code, blank in _build_files(ctx, ("app",)):
            module = posixpath.dirname(path)
            types = _build_types_of(ctx, path, code, blank)
            flavors = [b for pf in gradle.named_blocks(code, blank, "productFlavors")
                       for b in gradle.direct_children(code, blank, pf)]
            for m in _BUILDCONFIG_FIELD.finditer(code):
                name, val = m.group("name"), m.group("val").strip().lower()
                bt = next((n for n, t in types.items() if t.block.body_start <= m.start() < t.block.body_end), None)
                fl = next((f for f in flavors if f.body_start <= m.start() < f.body_end), None)
                if bt is not None:
                    if _variant_kind(ctx, module, bt) == "release":
                        release.setdefault(name, set()).add(val)
                elif fl is not None:
                    if _variant_kind(ctx, module, fl.name) == "release":
                        release.setdefault(name, set()).add(val)
                else:
                    default.setdefault(name, val)
        out: Dict[str, Set[str]] = {}
        for name in set(default) | set(release):
            out[name] = release.get(name) or {default.get(name, "?")}
        return out
    return ctx.memo("buildconfig", compute)


_RES_BOOL = re.compile(r"getBoolean\(R\.bool\.(\w+)\)$")
_BUILDCONFIG_NAME = re.compile(r"(?:\w+\.)*BuildConfig\.(\w+)")


def _debug_flags(ctx: Context, blank: str) -> guards.Classifier:
    """The debug flags of an Android file: BuildConfig.DEBUG, FLAG_DEBUGGABLE and the file's names for them, a
    BuildConfig field every release variant sets to false, and an `R.bool` that is true only in debug builds."""
    flags = guards.named_flags(blank)
    bools, fields = _debug_only_bools(ctx), _buildconfig_release(ctx)

    def classify(atom: str) -> int:
        says = flags(atom)
        if says:
            return says
        field, res = _BUILDCONFIG_NAME.fullmatch(atom), _RES_BOOL.search(atom)
        if field and fields.get(field.group(1)) == {"false"} or res and res.group(1) in bools:
            return guards.DEBUG
        return guards.UNKNOWN
    return classify


def _debug_only(ctx: Context, blank: str, idx: int) -> bool:
    """idx runs only in debug builds, by any of the flags _debug_flags knows."""
    return guards.guarded_by(blank, idx, _debug_flags(ctx, blank), "android")


def _sdk_levels(ctx: Context, rule_key: str, threshold: int, label: str) -> Iterator[Hit]:
    """Shared logic for targetSdk / minSdk: Gradle (both DSLs), version catalogs, and the manifest."""
    seen: Set[Tuple[str, int]] = set()
    for path, line, value, where, raw in _sdk_entries(ctx, rule_key):
        if value is None:
            ctx.note_unknown(f"{path}: {raw} is set from a value masaudit can't resolve.")
            continue
        needed, device = _play_floor(ctx, path, threshold) if rule_key == "targetSdk" else (threshold, "")
        if (path, line) in seen or value >= needed:
            continue
        seen.add((path, line))
        yield _hit(ctx, path, line, f"{label} is {value} {where}; it should be at least {needed}{device}.")


# Google Play's lower targetSdk for other devices, by the feature the app's manifest requires.
_OTHER_DEVICES = (("android.hardware.type.watch", 35, "Wear OS"), ("android.hardware.type.automotive", 35, "Android Automotive"),
                  ("android.software.leanback", 34, "Android TV"))


def _play_floor(ctx: Context, path: str, phone: int) -> Tuple[int, str]:
    """(the least targetSdk Google Play takes, " for Wear OS" and the like) for the app a build file builds."""
    manifest = posixpath.join(posixpath.dirname(path), "src/main/AndroidManifest.xml")
    root = next((r for p, r in _manifests(ctx) if p == manifest), None)
    for feature in root.children if root is not None else ():
        for name, floor, device in _OTHER_DEVICES:
            if feature.tag == "uses-feature" and feature.get("android:name") == name and feature.get("android:required") != "false":
                return floor, f" for {device}"
    return phone, ""


# ---------------------------------------------------------------------------- network security config

def _nsc_names(ctx: Context) -> Set[str]:
    """Names of the network security config files the manifests point at (`@xml/<name>`)."""
    def compute() -> Set[str]:
        out: Set[str] = set()
        for _path, root in _manifests(ctx):
            for app in manifest.applications(root):
                ref = (app.get("android:networkSecurityConfig") or "").strip()
                if ref.startswith("@xml/"):
                    out.add(ref[5:])
        return out
    return ctx.memo("nsc_names", compute)


def _nsc_files(ctx: Context) -> Iterator[Tuple[str, Element]]:
    """Network security config files that a build uses. When the manifests name one, only those files
    (and their `_debug` variants) count; templates nobody references are noted, not reported."""
    names = _nsc_names(ctx)
    for path, root in _res_xml(ctx, "network-security-config"):
        if names:
            stem = path.rsplit("/", 1)[-1][:-4]
            if stem not in names and not (stem.endswith("_debug") and stem[:-6] in names):
                ctx.note_unknown(f"{path} is a network security config no manifest references; not evaluated.")
                continue
        yield path, root
