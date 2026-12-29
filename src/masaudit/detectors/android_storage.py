# SPDX-License-Identifier: Apache-2.0
"""Android rules: backups, preferences, encrypted storage libraries, and files."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.android_code import (
    BUILD_FILES, _TYPED_TEXT, _args, _function_at, _is_import, _match, _sites, _xml,
)
from masaudit.detectors.android_modules import _module_kinds, _module_of, _module_scopes, _scope, _source_set
from masaudit.detectors.android_project import (
    _ack, _code_files, _code_files_any, _hit, _managed_expo, _manifests, _release_path, _sdk_value,
)
from masaudit.model import Rule
from masaudit.parsers import gradle, manifest, xmlsafe
from masaudit.parsers.xmlsafe import Element
from masaudit.safety import small_int
from masaudit.textscan import name_index, text_memo


# ---------------------------------------------------------------------------- project model: variants

def _release_deps(ctx: Context, module_dir: str) -> Set[str]:
    """The modules `module_dir` pulls into its release build through project dependencies, transitively."""
    _module_scopes(ctx)                          # builds the dependency edges
    edges: Dict[str, List[Tuple[str, str]]] = ctx.memo("ship_edges", dict)
    seen: Set[str] = set()
    stack = [module_dir]
    while stack:
        for target, kind in edges.get(stack.pop(), []):
            if kind == "release" and target not in seen:
                seen.add(target)
                stack.append(target)
    return seen


# ---------------------------------------------------------------------------- storage: backup

@dataclass
class _AppBackup:
    module: str
    kind: str
    main: Optional[Tuple[str, Element]] = None                       # src/main <application>
    release: List[Tuple[str, Element]] = field(default_factory=list)  # src/main and release overlays
    other: List[Tuple[str, Element]] = field(default_factory=list)    # debug and non-release overlays

    def attr(self, name: str) -> Optional[Tuple[str, Element, str]]:
        """The explicit value a shipping manifest gives, overlays last (they win in the merge)."""
        found = None
        for path, app in self.release:
            v = app.get(name)
            if v is not None:
                found = (path, app, v)
        return found


def _backup_apps(ctx: Context) -> Tuple[Dict[str, _AppBackup], List[Tuple[str, Element]]]:
    """Per app module: its shipping <application> elements; plus every library <application>."""
    def compute():
        kinds = _module_kinds(ctx)
        apps: Dict[str, _AppBackup] = {}
        libs: List[Tuple[str, Element]] = []
        for path, root in _manifests(ctx):
            module = _module_of(path)
            kind = kinds.get(module, "unknown")
            for app in manifest.applications(root):
                if kind == "lib":
                    libs.append((path, app))
                    continue
                entry = apps.setdefault(module, _AppBackup(module, kind))
                if _source_set(path) == "main":
                    entry.main = (path, app)
                    entry.release.insert(0, (path, app))
                elif _scope(ctx, path) in ("main", "build-script"):
                    entry.release.append((path, app))
                else:
                    entry.other.append((path, app))
        return apps, libs
    return ctx.memo("backup_apps", compute)


def _custom_agent_only(entry: _AppBackup) -> bool:
    """A custom BackupAgent without fullBackupOnly="true" turns Auto Backup off: only the agent's
    key/value data is backed up."""
    agent = entry.attr("android:backupAgent")
    full = entry.attr("android:fullBackupOnly")
    return agent is not None and not (full and xmlsafe.is_true(full[2]))


@detector("android_backup")
def backup(ctx: Context, rule: Rule) -> Iterable[Hit]:
    apps, libs = _backup_apps(ctx)
    for entry in apps.values():
        if _custom_agent_only(entry):
            continue
        rules = entry.attr("android:dataExtractionRules") or entry.attr("android:fullBackupContent")
        ab = entry.attr("android:allowBackup")
        if ab is not None and manifest.is_placeholder(ab[2]):
            ctx.note_unknown(f"{ab[0]}: android:allowBackup comes from a placeholder.")
            continue
        if ab is not None and not xmlsafe.is_true(ab[2]):
            continue
        if rules:
            yield from _secret_files_backed_up(ctx, entry, len(apps) == 1)
            continue
        if ab is not None:
            path, app, _v = ab
            yield _hit(ctx, path, app.line, "allowBackup is true and there are no rules excluding sensitive files.",
                       ack=_ack(ctx, path, app, "AllowBackup", "DataExtractionRules"))
        elif entry.main is not None and entry.kind == "app":
            path, app = entry.main
            # The manifest merger takes a library's value when the app sets none: a library module the app
            # ships with that turns backup off, or adds backup rules, does it for the app.
            deps = _release_deps(ctx, entry.module)
            manifests = libs + [m for e in apps.values() for m in e.release]
            inherited = [a for p, a in manifests if _module_of(p) in deps and _scope(ctx, p) == "main"]
            values = {xmlsafe.is_true(a.get("android:allowBackup")) for a in inherited
                      if a.get("android:allowBackup") is not None}
            off = values == {False} or (not values and any(a.get("android:dataExtractionRules")
                                                           or a.get("android:fullBackupContent") for a in inherited))
            from_lib = [p for p, a in libs if xmlsafe.is_true(a.get("android:allowBackup"))]
            msg = ("allowBackup isn't set, so Android backs up the app's files by default, and there are no rules "
                   "excluding sensitive files.")
            if from_lib:
                msg += f" The library manifest {from_lib[0]} also sets allowBackup=\"true\"."
            if not off:
                yield _hit(ctx, path, app.line, msg, ack=_ack(ctx, path, app, "AllowBackup", "DataExtractionRules"))
        # debug or non-release overlays that turn backup on are reported in their own (lowered) scope
        for path, app in entry.other:
            if xmlsafe.is_true(app.get("android:allowBackup")):
                yield _hit(ctx, path, app.line, "allowBackup is true and there are no rules excluding sensitive "
                                                "files.", ack=_ack(ctx, path, app, "AllowBackup"))
    expo = _managed_expo(ctx) if not apps else None
    if expo is not None:
        yield from _expo_backup(ctx, expo)


def _expo_backup(ctx: Context, expo: rn_expo.ExpoApp) -> Iterator[Hit]:
    """expo.android.allowBackup: Expo writes it into the generated manifest, and it defaults to true."""
    value = expo.get("android", "allowBackup")
    flag = expo.js_flag("allowBackup")
    if value is False or (flag is not None and not flag[0]):
        return
    if rn_expo.has_dep(ctx, "expo-secure-store") or expo.plugin("expo-secure-store") is not None:
        ctx.note_unknown(f"{expo.path}: expo-secure-store's config plugin can add backup rules to the generated "
                         "manifest; check android:dataExtractionRules after prebuild.")
        return
    if value is True:
        yield _hit(ctx, expo.path, expo.line("android", "allowBackup"),
                   "android.allowBackup is true in the Expo config and there are no rules excluding sensitive files.")
    elif flag is not None:
        yield _hit(ctx, rn_expo.dynamic_path(ctx, expo), flag[1],
                   "allowBackup is true in the Expo config and there are no rules excluding sensitive files.")
    elif rn_expo.config_mentions(ctx, expo, re.compile(r"allowBackup|dataExtractionRules|fullBackupContent")):
        ctx.note_unknown(f"{expo.path}: the app config or one of its local config plugins may set allowBackup or "
                         "backup rules.")
    else:
        line = expo.line("android") if expo.get("android") is not None or not expo.data else expo.line("expo")
        yield _hit(ctx, expo.path, line, "The Expo config doesn't set android.allowBackup, so it defaults to true: "
                                         "Android backs up the app's files, and there are no rules excluding "
                                         "sensitive files.")


# A file written under filesDir: File(filesDir, "name"), File(context.filesDir, "name"), openFileOutput("name", ...).
_FILES_DIR_WRITE = re.compile(r"\bFile\s*\(\s*(?P<dir>(?:[\w.]+\s*\.\s*)?(?:filesDir|getFilesDir\s*\(\s*\))|\w+)\s*,\s*"
                              r"\"(?P<name>[^\"\n/]{1,120})\"\s*\)|\bopenFileOutput\s*\(\s*\"(?P<out>[^\"\n/]{1,120})\"")
_SECRET_NAME = re.compile(r"(?i)secret|token|passw|credential|(?<![a-z])keys?(?![a-z])|private_?key|api_?key")


def _backed_up(section: Optional[Element], name: str) -> bool:
    """Does a backup rules section (<full-backup-content> or <cloud-backup>) back up filesDir/<name>?"""
    if section is None:
        return True
    def covers(el: Element) -> bool:
        p = (el.get("path") or ".").strip().strip("/")
        return (el.get("domain") or "") == "file" and p in (".", "", name)
    if any(covers(c) for c in section.iter("exclude")):
        return False
    includes = list(section.iter("include"))
    return not includes or any(covers(c) for c in includes)


def _secret_files_backed_up(ctx: Context, entry: _AppBackup, only_app: bool) -> Iterator[Hit]:
    """Backup rules exist, but a file the app writes under filesDir with a secret's name isn't excluded. With one
    app module, its libraries' code counts too; with several, only the module's own code."""
    sections: List[Optional[Element]] = []
    for attr, tag in (("android:dataExtractionRules", "cloud-backup"), ("android:fullBackupContent", None)):
        found = entry.attr(attr)
        if found is None or not found[2].startswith("@xml/"):
            continue
        roots = _resolve_xml(ctx, entry.module, found[2])
        if not roots:
            ctx.note_unknown(f"{found[0]}: {found[2]} wasn't found; check that it excludes sensitive files.")
            return
        for _p, root in roots:
            sections.append(next(iter(root.iter(tag)), None) if tag else root)
    if not sections:
        return
    prefix = entry.module + "/" if entry.module and not only_app else ""
    for path, code, _blank in _code_files_any(ctx, ("filesDir", "FilesDir", "openFileOutput")):
        if not path.startswith(prefix) or _scope(ctx, path) != "main":
            continue
        dirs = {d.group(1) for d in re.finditer(r"\b(?:val|var)\s+(\w+)\s*(?::\s*File\??\s*)?=\s*(?:[\w.]+\s*\.\s*)?"
                                                r"(?:filesDir|getFilesDir\s*\(\s*\))\s*$", code, re.MULTILINE)}
        for m in _sites(_FILES_DIR_WRITE.finditer(code)):
            name = m.group("name") or m.group("out")
            d = m.group("dir")
            if d is not None and not re.search(r"ilesDir", d) and d not in dirs:
                continue
            if not _SECRET_NAME.search(name) or not any(_backed_up(sec, name) for sec in sections):
                continue
            yield _hit(ctx, path, ctx.line_of(code, m.start()),
                       f"The app writes `{name}` to its files directory, and the backup rules don't exclude it, so "
                       "this secret is copied into backups.")


def _resolve_xml(ctx: Context, module: str, ref: str) -> List[Tuple[str, Element]]:
    if not ref.startswith("@xml/"):
        return []
    name = ref[5:].strip()
    found = []
    for path in ctx.files(".xml"):
        if path.endswith(f"/res/xml/{name}.xml"):
            root = _xml(ctx, path)
            if root is not None:
                found.append((path, root))
    own = [f for f in found if _module_of(f[0]) == module]
    return own or found


def _excludes(section: Element) -> bool:
    if any(c.tag == "exclude" for c in section.iter() if c is not section):
        return True
    includes = [c for c in section.iter("include")]
    return bool(includes) and not all((i.get("path") or ".").strip() in (".", "", "/") and
                                      (i.get("domain") or "") in ("root", "file", "database", "sharedpref", "")
                                      for i in includes)


@detector("android_backup_device_transfer")
def backup_device_transfer(ctx: Context, rule: Rule) -> Iterable[Hit]:
    apps, _libs = _backup_apps(ctx)
    target = None
    for entry in apps.values():
        if entry.main is None or entry.kind == "lib" or _custom_agent_only(entry):
            continue
        dxr = entry.attr("android:dataExtractionRules")
        fbc = entry.attr("android:fullBackupContent")
        ab = entry.attr("android:allowBackup")
        backup_off = ab is not None and not manifest.is_placeholder(ab[2]) and not xmlsafe.is_true(ab[2])
        if dxr is None:
            if target is None:
                target = _sdk_value(ctx, "targetSdk") or 0
            if target >= 31:
                path, app = entry.main
                if backup_off:
                    yield _hit(ctx, path, app.line,
                               "allowBackup=\"false\" stops cloud backup but not device-to-device transfer on Android "
                               f"12 and higher (targetSdk {target}); there are no dataExtractionRules to exclude "
                               "files from it.")
                    continue
                if fbc is not None and fbc[2].strip().lower() not in ("false", "true"):
                    yield _hit(ctx, path, app.line,
                               "fullBackupContent is set but dataExtractionRules isn't, so on Android 12 and higher "
                               f"(targetSdk {target}) device-to-device transfer doesn't follow these exclusions.")
                    continue
            elif target == 0:
                ctx.note_unknown("Backup rules check: masaudit couldn't find targetSdk to tell whether Android 12 "
                                 "device-transfer rules apply.")
        for attr in (dxr, fbc):
            if attr is None:
                continue
            for path, root in _resolve_xml(ctx, entry.module, attr[2]):
                if root.tag == "data-extraction-rules":
                    cloud = next((c for c in root.children if c.tag == "cloud-backup"), None)
                    d2d = next((c for c in root.children if c.tag == "device-transfer"), None)
                    if d2d is None:
                        if cloud is not None and _excludes(cloud):
                            yield _hit(ctx, path, cloud.line,
                                       "The rules exclude files from cloud backup but have no <device-transfer> "
                                       "section, so a device-to-device transfer copies those files.")
                        elif not backup_off:
                            yield _hit(ctx, path, root.line, "The data extraction rules exclude nothing from cloud "
                                                             "backup or device transfer.")
                    elif not _excludes(d2d):
                        yield _hit(ctx, path, d2d.line, "<device-transfer> excludes nothing, so every file moves to "
                                                        "a new device.")
                    if cloud is not None and not backup_off and not _excludes(cloud) and d2d is not None:
                        yield _hit(ctx, path, cloud.line, "<cloud-backup> excludes nothing, so every file is "
                                                          "uploaded to the user's cloud backup.")
                elif root.tag == "full-backup-content" and not backup_off and not _excludes(root):
                    yield _hit(ctx, path, root.line, "The backup rules exclude nothing, so every file is backed up.")


# ---------------------------------------------------------------------------- storage: libraries and prefs

def _deprecated_dependency(ctx: Context, coords: re.Pattern[str], imports: re.Pattern[str],
                           what: str, import_needle: str) -> Iterator[Hit]:
    """`import_needle`: a literal every match of `imports` contains."""
    for path in ctx.files(".gradle", ".kts", ".toml"):
        if path.endswith(".toml"):
            for lineno, line in gradle.toml_lines(ctx.text(path) or ""):
                if coords.search(line):
                    yield _hit(ctx, path, lineno, f"The version catalog declares {what}.")
            continue
        if path.rsplit("/", 1)[-1] not in BUILD_FILES:
            continue
        code = ctx.code(path) or ""
        for m in coords.finditer(code):
            yield _hit(ctx, path, ctx.line_of(code, m.start()), f"The build depends on {what}.")
    # Imports: one finding per module, at the first file, so a migration shows up once.
    per_module: Dict[str, List[Tuple[str, int]]] = {}
    for path, _code, blank in _code_files(ctx, import_needle):
        used = imports.search(blank)
        if used:
            per_module.setdefault(_module_of(path) + "|" + _scope(ctx, path), []).append(
                (path, ctx.line_of(blank, used.start())))
    for files in per_module.values():
        path, at = files[0]
        more = f" ({len(files) - 1} more file{'s' if len(files) > 2 else ''} in this module)" if len(files) > 1 else ""
        yield _hit(ctx, path, at, f"This file uses {what}{more}.")


@detector("android_security_crypto")
def security_crypto(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _deprecated_dependency(
        ctx,
        re.compile(r"androidx\.security:security-crypto|group\s*=\s*[\"']androidx\.security[\"'][^\n]*"
                   r"name\s*=\s*[\"']security-crypto|\bAndroidX\.security\.crypto\b"),
        re.compile(r"^[ \t]*import\s+androidx\.security\.crypto\.", re.MULTILINE),
        "the deprecated Jetpack Security library (androidx.security:security-crypto)",
        "androidx.security.crypto.",
    )


@detector("android_sqlcipher_legacy")
def sqlcipher_legacy(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _deprecated_dependency(
        ctx,
        re.compile(r"net\.zetetic:android-database-sqlcipher|group\s*=\s*[\"']net\.zetetic[\"'][^\n]*"
                   r"name\s*=\s*[\"']android-database-sqlcipher"),
        re.compile(r"^[ \t]*import\s+net\.sqlcipher\.", re.MULTILINE),
        "the end-of-life SQLCipher package (net.zetetic:android-database-sqlcipher)",
        "net.sqlcipher.",
    )


@detector("android_tink_keystore")
def tink_keystore(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "AndroidKeysetManager", "withMasterKeyUri"):
        if "AndroidKeysetManager" not in blank or "isUsingKeystore" in blank:
            continue
        m = re.search(r"\bwithMasterKeyUri\s*\(", blank)
        if m:
            line = ctx.line_of(blank, m.start())
            yield _hit(ctx, path, line,
                       "The keyset uses a Keystore master key, but nothing checks isUsingKeystore() "
                       "for Tink's silent cleartext fallback.")


_SENSITIVE_KEY = re.compile(r"(?i)token|password|passwd|secret|jwt|credential|api_?key|private_?key|pin_?code")
_NOT_SENSITIVE = re.compile(r"(?i)fcm|push|apns|firebase|notification|messaging|device_?token|csrf_?header")
_PREFS_WRITE = re.compile(r"(?<![\w$])putString\s*\(\s*(\"[^\"\n]*\"|[A-Za-z_][\w.]*)\s*,")
_DATASTORE_KEY = re.compile(
    r"\b(?:stringPreferencesKey|stringSetPreferencesKey|preferencesKey\s*<\s*String\s*>)\s*\(\s*"
    r"(\"[^\"\n]*\"|[A-Za-z_][\w.]*)\s*\)"
)
# A file that encrypts (Tink, a Cipher, or an encryptor) is assumed to store ciphertext.
_ENCRYPTS = re.compile(r"(?i)encrypt|\baead\b|\bcipher\b|tink")
_EDIT_BLOCK = re.compile(r"\bedit\s*(?:\([^(){}]*\))?\s*\{")
_BUNDLE_RECEIVER = re.compile(r"^(?:outState|savedInstanceState|arguments|args|bundle|extras|result|intent|data|b|"
                              r"options|values|contentValues|cv|state|out)$", re.IGNORECASE)


def _key_name(code: str, arg: str) -> str:
    """The key's text: the literal itself, or a constant's name plus its value."""
    if arg.startswith('"'):
        return arg.strip('"')
    name = arg.rsplit(".", 1)[-1]
    if not re.fullmatch(r"[A-Za-z_]\w*", name):  # `Keys.`, `k.1x`: not an identifier, searched as 0.6.1 did
        found = re.search(r"\b" + re.escape(name) + r"\s*(?::\s*String)?\s*=\s*\"([^\"\n]*)\"", code)
        return name + " " + (found.group(1) if found else "")
    # One pass per file for every constant, not a search of the file per key (quadratic with many keys).
    found = name_index(code, r"\s*(?::\s*String)?\s*=\s*\"([^\"\n]*)\"").get(name)
    return name + " " + (found.group(2) if found else "")


class _Statements:
    """Where _is_prefs_editor's statement starts, for many offsets in one text. Walking back to the last
    `;`, `{`, or `}` and over the lines of a chain, and copying the text before each line to strip it, cost
    a pass over the file per call; this indexes the same facts once."""

    def __init__(self, blank: str):
        self.marks = [m.start() for m in re.finditer(r"[;{}]", blank)]
        self.newlines = [m.start() for m in re.finditer(r"\n", blank)]
        # For newline k: the last non-whitespace character before it ends with `.`, `(`, or `,` (the
        # walk's `blank[:nl].rstrip().endswith(...)`), and the walk passes it from the line below.
        self.prev_ends: List[bool] = []
        self.passes: List[bool] = []
        last = ""
        for k, nl in enumerate(self.newlines):
            seg = blank[(self.newlines[k - 1] if k else 0):nl].rstrip()
            if seg:
                last = seg[-1]
            self.prev_ends.append(last in (".", "(", ","))
            line_end = self.newlines[k + 1] if k + 1 < len(self.newlines) else len(blank)
            self.passes.append(blank[nl:line_end].lstrip().startswith(".") or self.prev_ends[k])
        # For newline k: the last newline at or before it that the walk stops at, or -1.
        self.stop: List[int] = []
        for k, passes in enumerate(self.passes):
            self.stop.append(self.stop[k - 1] if passes and k else (-1 if passes else k))

    def start(self, blank: str, idx: int) -> int:
        k = bisect.bisect_left(self.marks, idx) - 1
        stmt_start = self.marks[k] if k >= 0 else -1
        k = bisect.bisect_left(self.newlines, idx) - 1             # the newline before idx
        if k < 0 or self.newlines[k] <= stmt_start:
            return stmt_start
        nl = self.newlines[k]
        if not (blank[nl:idx].lstrip().startswith(".") or self.prev_ends[k]):
            return max(stmt_start, nl)
        k = self.stop[k - 1] if k else -1                           # walk on over whole lines
        return max(stmt_start, self.newlines[k]) if k >= 0 else stmt_start


# Recent texts _is_prefs_editor was asked about: [text, _Statements once asked twice].
_STATEMENTS: List[list] = []


def _statement_start(blank: str, idx: int) -> int:
    """The offset before the statement holding the `.putString(` at idx (see _is_prefs_editor)."""
    if 0 <= idx <= len(blank):
        for entry in _STATEMENTS:
            if entry[0] is blank:
                if entry[1] is None:
                    entry[1] = _Statements(blank)
                return entry[1].start(blank, idx)
        _STATEMENTS.insert(0, [blank, None])
        del _STATEMENTS[4:]
    stmt_start = max(blank.rfind(";", 0, idx), blank.rfind("{", 0, idx), blank.rfind("}", 0, idx))
    j = idx
    while True:          # walk back over a chain split across lines (`prefs.edit()\n  .putString(`)
        nl = blank.rfind("\n", 0, j)
        if nl == -1 or nl <= stmt_start:
            break
        prev = blank[:nl].rstrip()
        if blank[nl:j].lstrip().startswith(".") or prev.endswith((".", "(", ",")):
            j = nl
            continue
        stmt_start = max(stmt_start, nl)
        break
    return stmt_start


# A character no receiver expression's tail (`name`, `name!!`, `name?.`, whitespace) can contain.
_HARD = re.compile(r"[^\w\s?.!]")


def _chain_facts(blank: str, start: int, idx: int) -> Tuple[bool, str, bool]:
    """For the call chain blank[start:idx] before a `.putString(`: (it calls `.edit()`, the receiver's name,
    the chain is empty or `this`/`it` once a trailing `?.` is dropped). A chain of thousands of
    continuation lines made each of these a pass over the whole chain per call. For a long chain they
    are read from its tail after the last character no receiver can contain (so the receiver and the
    dropped `?.` lie after it, and the chain isn't empty), and `.edit()` from the file's matches (the
    pattern has no anchors, and two matches can't overlap)."""
    if idx - start > 4096:
        hard = next((j for j in range(idx - 1, idx - 4097, -1) if _HARD.match(blank, j)), None)
        if hard is not None:
            edits = text_memo(blank, ("edit_calls",), lambda: [
                (e.start(), e.end()) for e in re.finditer(r"\.\s*edit\s*\(\s*\)", blank)])
            k = bisect.bisect_left(edits, (start, -1))
            tail = re.sub(r"\s*\??\s*\.\s*$", "", blank[hard:idx])
            recv = re.search(r"(\w+)\s*(?:!!)?\s*$", tail)
            return k < len(edits) and edits[k][1] <= idx, recv.group(1) if recv else "", False
    chain = blank[start:idx]
    has_edit = bool(re.search(r"\.\s*edit\s*\(\s*\)", chain))
    chain = re.sub(r"\s*\??\s*\.\s*$", "", chain)
    recv = re.search(r"(\w+)\s*(?:!!)?\s*$", chain)
    return has_edit, recv.group(1) if recv else "", not chain.strip() or chain.strip() in ("this", "it")


def _is_prefs_editor(blank: str, idx: int) -> bool:
    """Is the `.putString(` at idx called on a SharedPreferences.Editor (not a Bundle or an Intent)?"""
    stmt_start = _statement_start(blank, idx)
    has_edit, name, bare = _chain_facts(blank, stmt_start + 1, idx)
    if has_edit:
        return True
    if name and _BUNDLE_RECEIVER.match(name):
        return False
    paren = blank.find("(", idx)
    if paren < 0:
        return False
    close = _match(blank, paren, "(", ")")
    if re.match(r"\s*\.\s*(?:apply|commit)\s*\(\s*\)", blank[close + 1:close + 80]):
        return True
    if name:
        decl = text_memo(blank, ("editor", name), lambda: re.search(
            r"(?:\bEditor\s+" + re.escape(name) + r"\b|\b" + re.escape(name) +
            r"\s*(?::\s*(?:SharedPreferences\.)?Editor\??)?\s*=\s*[\w.()?!\s]*\.edit\s*\(\s*\))", blank))
        if decl:
            return True
    if bare:
        for m in _EDIT_BLOCK.finditer(blank, max(0, idx - 3000), idx):
            if _match(blank, m.end() - 1, "{", "}") > idx:
                prefix = blank[max(0, m.start() - 120):m.start()]
                return not re.search(r"\b(?:Bundle|Intent|ContentValues)\s*\(", prefix)
    return False


def _plain_value(code: str, blank: str, open_paren: int) -> bool:
    """In a file that encrypts: is the value of the putString( at open_paren visibly plain text? Only a string
    literal, typed text, or a variable initialized with one counts. Anything else may be ciphertext."""
    spans = _args(blank, open_paren)
    if len(spans) < 2:
        return False
    value = code[spans[1][0]:spans[1][1]].strip()
    if _ENCRYPTS.search(value):
        return False
    if re.fullmatch(r"\"[^\"\n]*\"", value) or _TYPED_TEXT.search(value):
        return True
    name = re.fullmatch(r"(?:this\s*\.\s*)?(\w+)(?:\s*!!)?(?:\s*\.\s*toString\s*\(\s*\))?", value)
    if not name:
        return False
    plain, sealed = text_memo(code, ("plain_vars",), lambda: _plain_vars(code))
    return name.group(1) in plain and name.group(1) not in sealed


def _plain_vars(code: str) -> Tuple[Set[str], Set[str]]:
    """(variables first declared with a string literal or typed text, variables assigned an encrypt call),
    from one pass over the file."""
    plain: Set[str] = set()
    declared: Set[str] = set()
    for d in re.finditer(r"\b(?:val|var|String)\s+(\w+)\s*(?::\s*String\??\s*)?=\s*([^\n;]*)", code):
        if d.group(1) in declared:
            continue
        declared.add(d.group(1))
        if re.fullmatch(r"\s*\"[^\"\n]*\"\s*", d.group(2)) or _TYPED_TEXT.search(d.group(2)):
            plain.add(d.group(1))
    sealed = {a.group(1) for a in re.finditer(r"(?<![\w.])(\w+)[ \t]*=(?!=)([^\n;=]*)", code)
              if re.search(r"(?i)encrypt|cipher|aead|seal", a.group(2))}
    return plain, sealed


@detector("android_prefs_token")
def prefs_token(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(".kt", ".java"):
        raw = ctx.text(path) or ""
        if "putString" not in raw and "PreferencesKey" not in raw and "preferencesKey" not in raw:
            continue
        if "EncryptedSharedPreferences" in raw:
            continue                                   # AND-022 covers the deprecated wrapper
        code = ctx.code(path, keep_strings=True) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        # A file that encrypts may store ciphertext: judge each value there, and skip DataStore keys (the value
        # isn't visible where the key is declared).
        encrypts = bool(_ENCRYPTS.search(blank))
        seen: Set[int] = set()
        for regex, store in ((_PREFS_WRITE, "SharedPreferences"), (_DATASTORE_KEY, "DataStore")):
            if encrypts and store == "DataStore":
                continue
            for m in regex.finditer(code):
                if blank[m.start()] != code[m.start()]:
                    continue                           # inside a string: sample code, not a call
                key = _key_name(code, m.group(1))
                if not _SENSITIVE_KEY.search(key) or _NOT_SENSITIVE.search(key):
                    continue
                if store == "SharedPreferences" and not _is_prefs_editor(blank, m.start() + m.group(0).index("putString")):
                    continue
                if encrypts and not _plain_value(code, blank, m.start() + m.group(0).index("(")):
                    continue
                line = ctx.line_of(code, m.start())
                if line in seen:
                    continue
                seen.add(line)
                yield _hit(ctx, path, line, f"A value under the key `{m.group(1).strip(chr(34))}` is stored "
                                            f"in plain {store}.")


# ---------------------------------------------------------------------------- storage: files

_PUBLIC_WRITE = re.compile(r"\bgetExternalStoragePublicDirectory\s*\(|\bEnvironment\s*\.\s*getExternalStorageDirectory"
                           r"\s*\(|\bEnvironment\s*\.\s*externalStorageDirectory\b|\bMediaStore\s*\.\s*(?:Downloads|Files)"
                           r"\s*\.\s*(?:EXTERNAL_CONTENT_URI|getContentUri)")
_PUBLIC_WRITE_NEEDLES = ("getExternalStoragePublicDirectory", "getExternalStorageDirectory", "externalStorageDirectory",
                         "MediaStore")
_SENSITIVE_FILE = re.compile(r"(?i)\"[^\"\n]*(?:token|backup|export|\.db|database|statement|report|logs?|secret|"
                             r"\.key|keystore)[^\"\n]*\"")
_SHARED_WRITE = re.compile(r"\bFileOutputStream\s*\(|\.writeBytes\s*\(|\.writeText\s*\(|\.outputStream\s*\(|\.copyTo\s*\("
                           r"|\bcreateNewFile\s*\(|\bopenOutputStream\s*\(|\bFiles\s*\.\s*(?:write|copy)\s*\(|\.renameTo\s*\("
                           r"|\bFileWriter\s*\(|\.insert\s*\(|\bsink\s*\(|\bDownloadManager\.Request\b"
                           r"|setDestinationInExternalPublicDir")


# File names and written text that mark a secret (narrower than _SENSITIVE_FILE: an export or a report saved to
# Downloads is usually what the user asked for).
_SECRET_FILE_NAME = re.compile(r"(?i)\"[^\"\n]*(?:secret|token|passw|credential|private_?key|api_?key|\.key\b|keystore"
                               r"|\.db\b|database)[^\"\n]*\"")
_SECRET_CONTENT = re.compile(r"(?i)\"[^\"\n]*(?:passw|secret|api_?key|token|private_?key)[^\"\n]*\"\s*\.\s*"
                             r"(?:toByteArray|getBytes)\s*\(")


def _mediastore_secret(ctx: Context, path: str, code: str, blank: str, idx: int, seen: Set[int]) -> Optional[Hit]:
    lo, hi, _fn = _function_at(blank, idx)
    if lo in seen or not re.search(r"\.\s*insert\s*\(", blank[lo:hi]):
        return None
    body = code[lo:hi]
    if not (_SECRET_FILE_NAME.search(body) or _SECRET_CONTENT.search(body)):
        return None
    seen.add(lo)
    return _hit(ctx, path, ctx.line_of(blank, idx),
                "The app saves a file to the shared Downloads or Files collection, which the user and other apps can "
                "open, and its name or content suggests a secret.")


@detector("android_external_storage")
def external_storage(ctx: Context, rule: Rule) -> Iterable[Hit]:
    broad = None
    for path, root in _manifests(ctx):
        if not _release_path(ctx, path):
            continue
        for p in manifest.uses_permissions(root):
            name = (p.get("android:name") or "").rsplit(".", 1)[-1]
            max_sdk = (p.get("android:maxSdkVersion") or "").strip()
            if name == "MANAGE_EXTERNAL_STORAGE" or (name == "WRITE_EXTERNAL_STORAGE" and not (
                    (sdk := small_int(max_sdk)) is not None and sdk <= 28)):
                broad = broad or f"{name} in {path}"
        for app in manifest.applications(root):
            if xmlsafe.is_true(app.get("android:requestLegacyExternalStorage")):
                broad = broad or f"requestLegacyExternalStorage in {path}"
    for path, code, blank in _code_files_any(ctx, _PUBLIC_WRITE_NEEDLES):
        seen: Set[int] = set()
        for m in _sites(_PUBLIC_WRITE.finditer(blank)):
            if _is_import(blank, m.start()):
                continue
            if broad is None:
                # Without broad storage access, only a MediaStore Downloads or Files insert reaches shared storage
                # (no permission is needed for it), and only one that looks sensitive is reported.
                if "MediaStore" in m.group(0):
                    hit = _mediastore_secret(ctx, path, code, blank, m.start(), seen)
                    if hit is not None:
                        yield hit
                continue
            lo, hi, _fn = _function_at(blank, m.start())
            if lo in seen:
                continue
            body = blank[lo:hi]
            # a write in the same function: a path computed for reading or display isn't a leak
            wm = _SHARED_WRITE.search(body)
            if not wm or ("MediaStore" in m.group(0) and "insert" not in body):
                continue
            seen.add(lo)
            line = ctx.line_of(blank, m.start())
            if _SENSITIVE_FILE.search(code[lo:hi]):
                yield _hit(ctx, path, line, f"The app writes to shared storage, which other apps can read ({broad}). "
                                            "The file names suggest sensitive data.")
            else:
                yield _hit(ctx, path, line,
                           f"The app writes to shared storage, which other apps can read ({broad}). Nothing here "
                           "suggests sensitive data, as with a download or export the user asked for; check what "
                           "ends up there.", severity="low")


_WORLD_MODE = re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b|\bset(?:Readable|Writable|Executable)\s*\(\s*true\s*,"
                         r"\s*false\s*\)")


@detector("android_world_readable")
def world_readable(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files_any(ctx, ("MODE_WORLD_", "setReadable", "setWritable", "setExecutable")):
        if "MODE_WORLD" not in blank and "true" not in blank:
            continue
        for m in _WORLD_MODE.finditer(blank):
            if _is_import(blank, m.start()):
                continue
            what = "Every app on the device can read or write this file." if "MODE_" in m.group(0) else \
                "This file is opened up to every app on the device (owner-only flag is false)."
            yield _hit(ctx, path, ctx.line_of(blank, m.start()), what)
