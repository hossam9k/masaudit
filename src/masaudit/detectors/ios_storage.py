# SPDX-License-Identifier: Apache-2.0
"""iOS rules: Keychain, files, preferences, pasteboard, archives, and biometric checks."""

from __future__ import annotations

import bisect
import itertools
import re
from collections import Counter
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.ios_code import (
    _EVAL_POLICY, _code_hits, _enclosing_function, _entitlements, _in_function, _paren_end, _release_code,
    _search_code, _stored_properties,
)
from masaudit.detectors.ios_project import (
    CODE_SUFFIXES, _app_plists, _cache, _infoplist_keys, _is_test_path, _managed_expo, _plist_hit, _shipping_plists,
)
from masaudit.model import Rule
from masaudit.parsers import plist
from masaudit.textscan import bracket_match, holds_any, text_memo


# ============================================================================ storage


_KC_MIGRATABLE = re.compile(
    r"\bkSecAttrAccessible(?:WhenUnlocked|AfterFirstUnlock)\b|\.accessibility\(\s*\.(?:whenUnlocked|afterFirstUnlock)\s*[,)]"
)
_KC_SYNC = re.compile(r"kSecAttrSynchronizable\b[^\n]{0,40}\b(?:true|kCFBooleanTrue|YES)\b|\.synchronizable\(\s*true\s*\)")
_KA_INIT = re.compile(r"\bKeychain\s*\(\s*(?:service|server|accessGroup)\s*:")
# A KeychainAccess write: `keychain["k"] = v`, `keychain[data: "k"] = v` or `try keychain.set(v, key:)`.
_KA_WRITE = re.compile(r"\b\w*[kK]eychain\w*\s*\[[^\]\n]{1,120}\]\s*=(?!=)|\b\w*[kK]eychain\w*\s*\.\s*set\s*\(")


_KC_ALWAYS = re.compile(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b|\.accessibility\(\s*\.always(?:ThisDeviceOnly)?\b")


def _js_keychain_hits(ctx: Context, always: bool) -> Iterator[Hit]:
    """React Native: classes passed to react-native-keychain or expo-secure-store (IOS-008 for the Always
    classes, IOS-009 for the others without ThisDeviceOnly, and writes that keep a migratable default)."""
    if not rn_expo.is_rn_app(ctx):
        return
    for use in rn_expo.keychain_uses(ctx):
        scope = "debug" if use.debug else ""
        if use.default:
            if not always:
                yield Hit(use.path, use.line, ctx.snippet(use.path, use.line),
                          f"This {use.library} write sets no accessibility class, so the item gets the library "
                          f"default {use.default}, which has no THIS_DEVICE_ONLY suffix.", scope=scope)
        elif ("Always" in use.value) == always and not (not always and use.value.endswith("ThisDeviceOnly")):
            msg = (f"This {use.library} item uses an 'Always' accessibility class ({use.value})." if always else
                   f"This {use.library} accessibility class ({use.value}) has no THIS_DEVICE_ONLY suffix.")
            yield Hit(use.path, use.line, ctx.snippet(use.path, use.line), msg, scope=scope)


# A write or attribute with no protection class; not a comparison that reads one (`== .none`, `case`).
_NO_PROTECTION = re.compile(
    r"(?<!isEqualToString:)(?<!isEqualToString: )(?<![=!]=)(?<![=!]= )(?<!case )(?:\bNSFileProtectionNone\b"
    r"|\.noFileProtection\b|\bFileProtectionType\.none\b|\bprotectionKey\s*:\s*\.none\b"
    r"|\bNSDataWritingFileProtectionNone\b)(?!\s*[=!]=)")
_DATA_PROTECTION_KEY = "com.apple.developer.default-data-protection"


@detector("ios_no_file_protection")
def no_file_protection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "rotection" not in raw:
            continue
        code = ctx.code(path, keep_strings=False)
        if code is None:
            continue
        for m in _NO_PROTECTION.finditer(code):
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line), "This file is written with no Data Protection class.")
    # The app-wide default class: an entitlement that sets it to NSFileProtectionNone covers every file the app
    # writes without its own class, including what React Native libraries write.
    msg = (f"The {_DATA_PROTECTION_KEY} entitlement is NSFileProtectionNone, so every file the app writes "
           "without its own class has no Data Protection.")
    for doc, shipping in _entitlements(ctx):
        if shipping and plist.get(doc.data, _DATA_PROTECTION_KEY) == "NSFileProtectionNone":
            yield _plist_hit(ctx, doc, (_DATA_PROTECTION_KEY,), msg)
    expo = rn_expo.managed_ios(ctx) if rn_expo.is_rn_app(ctx) else None
    if expo is not None and expo.get("ios", "entitlements", _DATA_PROTECTION_KEY) == "NSFileProtectionNone":
        line = expo.line("ios", "entitlements", _DATA_PROTECTION_KEY)
        yield Hit(expo.path, line, ctx.snippet(expo.path, line), msg)


@detector("ios_keychain_always")
def keychain_always(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "lways" not in raw:
            continue
        code = ctx.code(path, keep_strings=False)
        if code is None:
            continue
        for m in _KC_ALWAYS.finditer(code):
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line), "This Keychain item uses an 'Always' accessibility class.")
    yield from _js_keychain_hits(ctx, always=True)


@detector("ios_keychain_migratable")
def keychain_migratable(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        # A file reports only through a _KC_MIGRATABLE match (it holds "kSecAttrAccessible" or
        # "accessibility(") or an `import KeychainAccess`.
        if not holds_any(ctx, path, ("kSecAttrAccessible", "accessibility(", "KeychainAccess")):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if code is None or _KC_SYNC.search(code):
            continue
        for m in _KC_MIGRATABLE.finditer(code):
            before = code[max(0, code.rfind("\n", 0, m.start()) + 1):m.start()]
            after = code[m.end():m.end() + 40]
            # A comparison or a switch case reads the class; it doesn't store an item.
            if re.search(r"(?:==|!=|===|!==)\s*\(?\s*$", before) or re.search(r"\bcase\s+$", before) \
                    or re.match(r"\s*(?:as\s+String\s*)?\)?\s*(?:==|!=)", after):
                continue
            if _only_searches(code, m.start()):
                continue
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      "This Keychain accessibility class has no ThisDeviceOnly suffix.")
        if re.search(r"^[ \t]*(?:@\w+[ \t]+)*import[ \t]+KeychainAccess\b", code, re.MULTILINE) \
                and not re.search(r"\.accessibility\s*\(", code) and _KA_WRITE.search(code):
            made = _KA_INIT.search(code)
            if made:
                line = ctx.line_of(code, made.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          "This KeychainAccess keychain never sets .accessibility(...), so its items use the "
                          "library default .afterFirstUnlock, which isn't ThisDeviceOnly.")
    yield from _js_keychain_hits(ctx, always=False)


_FUNC_NAME = re.compile(r"func\s+(\w+)")
_CALLED = re.compile(r"(?<!\w)(?<!func )([A-Za-z_]\w*)\s{0,20}\(")
# A search call, and the function called for its first argument if there is one: `SecItemUpdate(Self.oldItems(`.
_SEARCH_CALL = re.compile(r"\bSecItem(?:Update|CopyMatching|Delete)\s{0,20}\(\s{0,200}(?:[A-Za-z_]\w*\s{0,20}\.\s{0,20})?"
                          r"(?:([A-Za-z_]\w*)\s{0,20}\()?")


def _only_searches(code: str, pos: int) -> bool:
    """The class at `pos` belongs to a query that finds items and never stores one, as when an app looks for items an
    older version wrote. The dictionary holds kSecClass, which the attributes an update writes can't, and either its
    function calls SecItem search functions and not SecItemAdd, or every call to its function is such a search."""
    start = max(0, pos - 1500)
    depth, opened = 0, -1
    for i in range(pos - 1, start - 1, -1):
        if code[i] == "]":
            depth += 1
        elif code[i] == "[":
            if depth == 0:
                opened = i
                break
            depth -= 1
    if opened == -1 or "kSecClass" not in code[opened:bracket_match(code, opened, "[", "]")]:
        return False
    begin, end = _enclosing_function(code, pos)
    return text_memo(code, ("only_searches", begin, end), lambda: _function_only_searches(code, begin, end))


def _function_only_searches(code: str, begin: int, end: int) -> bool:
    if code.find("SecItemAdd", begin, end) != -1:
        return False
    if _SEARCH_CALL.search(code, begin, end):
        return True
    name = _FUNC_NAME.match(code, begin, end)
    if not name:
        return False
    calls = text_memo(code, ("calls",), lambda: Counter(_CALLED.findall(code)))[name.group(1)]
    searches = text_memo(code, ("search_calls",), lambda: Counter(_SEARCH_CALL.findall(code)))[name.group(1)]
    return 0 < calls == searches


_UD_KEY = r"(?![^\"]*(?:fcm|apns|push|device))[^\"]*(?:token|password|passwd|secret|jwt|credential|api_?key|session_?key)[^\"]*"
_UD_WRITE = re.compile(
    r"(?:UserDefaults|NSUserDefaults)\b[^\n;]{0,120}?\b(?:set|setValue|setObject)\s*[(:][^\n]{0,160}?forKey\s*:\s*@?\"("
    + _UD_KEY + r")\"|@AppStorage\(\s*\"(" + _UD_KEY + r")\"", re.IGNORECASE)
_UD_READ = re.compile(
    r"(?:UserDefaults|defaults)\b[^\n;]{0,80}?\.(?:string|data|object|value|array|dictionary)\s*\(\s*forKey\s*:\s*\"("
    + _UD_KEY + r")\"|NSUserDefaults\b[^\n;]{0,120}?\b(?:string|object|data)ForKey\s*:\s*@\"(" + _UD_KEY + r")\"",
    re.IGNORECASE)


@detector("ios_userdefaults_secret")
def userdefaults_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    writes: List[Hit] = []
    reads: List[Tuple[str, Hit]] = []
    written: Set[str] = set()
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or ("efaults" not in raw and "AppStorage" not in raw):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        for m in _UD_WRITE.finditer(code):
            written.add((m.group(1) or m.group(2) or "").lower())
            line = ctx.line_of(code, m.start())
            writes.append(Hit(path, line, ctx.snippet(path, line),
                              "A value whose key names a token or secret is written to UserDefaults."))
        for m in _UD_READ.finditer(code):
            key = m.group(1) or m.group(2) or ""
            line = ctx.line_of(code, m.start())
            reads.append((key.lower(), Hit(path, line, ctx.snippet(path, line),
                                           f"UserDefaults key \"{key}\" names a token or secret and is read here, so "
                                           "it is stored there in plain text (it may be written from Dart, "
                                           "JavaScript or another target).")))
    yield from writes
    seen: Set[str] = set()
    for key, hit in reads:
        if key in written or key in seen:
            continue
        seen.add(key)
        yield hit


_PB_WRITE = re.compile(
    r"(?:UIPasteboard\s*\.\s*general|\[\s*UIPasteboard\s+generalPasteboard\s*\])\s*"
    r"(?:\.\s*(?:string|strings|url|urls|items)\s*=|\.?\s*(?:setValue|setData|setItems|addItems|setString|setObjects)\s*[(:])"
)
_PB_SECRET = re.compile(
    r"password|passcode|passphrase|token|secret|otp|\bpin\b|iban|card|cvv|cvc|seed|mnemonic|recovery|backup_?key"
    r"|private_?key|api_?key|e2e", re.IGNORECASE)
_PB_LOCAL_ONLY = re.compile(r"\.localOnly\s*:\s*(?!false\b)|UIPasteboardOptionLocalOnly\s*:\s*(?!@NO\b|@\(NO\))")
_PB_EXPIRY = re.compile(r"\.expirationDate\b|UIPasteboardOptionExpirationDate")
_INTERNAL_GUARD = re.compile(r"guard\s+(?:DebugFlags\.\w*[iI]nternal|isInternal\w*|FeatureFlags\.\w*[iI]nternal)"
                             r"|\bdebugOnly_\w+")


@detector("ios_pasteboard_secret")
def pasteboard_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "asteboard" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        for m in _PB_WRITE.finditer(code):
            tail = code[m.end() - 1:]
            if m.group(0).rstrip().endswith("("):
                end = _paren_end(code, m.end() - 1, limit=800)
                span = code[m.end():end] if end != -1 else code[m.end():m.end() + 300]
            else:
                stop = re.search(r"[;\n]", tail[1:])
                span = tail[1:1 + stop.start()] if stop else tail[1:200]
            if not _PB_SECRET.search(span):
                continue
            line = ctx.line_of(code, m.start())
            fstart, fend = _enclosing_function(code, m.start())
            note = (" This path looks internal-only (guarded by an internal or debug flag)."
                    if _INTERNAL_GUARD.search(code[fstart:fend]) else "")
            # An internal-only path is dead code in App Store builds: report it as debug scope (lowered).
            scope = "debug" if note else ""
            if _PB_LOCAL_ONLY.search(span):
                if _PB_EXPIRY.search(span):
                    continue
                yield Hit(path, line, ctx.snippet(path, line),
                          "A value that looks secret goes to the general pasteboard with .localOnly but no "
                          ".expirationDate, so it stays there until something else is copied." + note, scope=scope)
                continue
            yield Hit(path, line, ctx.snippet(path, line),
                      "A value that looks secret goes to the general pasteboard without .localOnly, so Universal "
                      "Clipboard can send it to the user's other devices." + note, scope=scope)


_DOCS_WRITE_NAME = re.compile(
    r"(?:appendingPathComponent|appending\s*\(\s*(?:path|component)\s*:|URLByAppendingPathComponent\s*:|"
    r"stringByAppendingPathComponent\s*:|fileURLWithPath\s*:)\s*\(?\s*@?\"([^\"\n]{1,80})\"")
_SENSITIVE_FILE = re.compile(
    r"token|session|secret|credential|password|\.db$|\.sqlite\w*$|\.realm$|keystore|keychain|\bkeys?\b|backup|export",
    re.IGNORECASE)
_DOCS_DIR = re.compile(r"\bdocumentDirectory\b|\bdocumentsDirectory\b|\bNSDocumentDirectory\b")


_PROPERTY_CLOSURE = re.compile(r"\b(?:var|let)\s+\w+\s*(?::\s*[\w.?]+\s*)?(?:=\s*)?\{")


def _property_closure(code: str, idx: int) -> Optional[Tuple[int, int]]:
    """The body of the property around idx (`static var documents: URL = { ... }()`): nothing after it is part of it."""
    for m in reversed(list(_PROPERTY_CLOSURE.finditer(code, max(0, idx - 1500), idx))):
        end = bracket_match(code, m.end() - 1, "{", "}")
        if end > idx:
            return m.end() - 1, end
    return None


@detector("ios_documents_exposed")
def documents_exposed(ctx: Context, rule: Rule) -> Iterable[Hit]:
    exposed: Optional[Tuple[str, int]] = None
    for doc in _app_plists(ctx) or _shipping_plists(ctx):
        if plist.truthy(plist.get(doc.data, "UIFileSharingEnabled")):
            exposed = (doc.path, doc.line("UIFileSharingEnabled"))
            break
    if exposed is None and "UIFileSharingEnabled" in _infoplist_keys(ctx):
        exposed = ("build setting INFOPLIST_KEY_UIFileSharingEnabled", 0)
    expo = _managed_expo(ctx) if exposed is None else None
    if expo is not None and expo.get("ios", "infoPlist", "UIFileSharingEnabled") is True:
        exposed = (expo.path, expo.line("ios", "infoPlist", "UIFileSharingEnabled"))
    if exposed is None:
        return
    if rn_expo.is_rn_app(ctx):
        where = f"{exposed[0]}:{exposed[1]}" if exposed[1] else exposed[0]
        for use in rn_expo.documents_writes(ctx, _SENSITIVE_FILE):
            yield Hit(use[0], use[1], ctx.snippet(use[0], use[1]),
                      f"\"{use[2]}\" is stored in Documents, which UIFileSharingEnabled ({where}) shows in the Files "
                      "app and Finder, and which ends up in unencrypted computer backups.")
    where = f"{exposed[0]}:{exposed[1]}" if exposed[1] else exposed[0]
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path):
            continue
        raw = ctx.text(path)
        if raw is None or "ocument" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        reported: Set[int] = set()
        for d in _DOCS_DIR.finditer(code):
            closure = None if _in_function(code, d.start()) else _property_closure(code, d.start())
            fstart, fend = closure or _enclosing_function(code, d.start())
            for n in _DOCS_WRITE_NAME.finditer(code, fstart, fend):
                name = n.group(1)
                if not _SENSITIVE_FILE.search(name) or n.start() in reported:
                    continue
                reported.add(n.start())
                line = ctx.line_of(code, n.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          f"\"{name}\" is stored in Documents, which UIFileSharingEnabled ({where}) shows in the Files "
                          "app and Finder, and which ends up in unencrypted computer backups.")


_GROUP_CONTAINER = re.compile(r"containerURL\s*\(\s*forSecurityApplicationGroupIdentifier\s*:"
                              r"|containerURLForSecurityApplicationGroupIdentifier\s*:")
_FILE_WRITE = re.compile(r"\.write\s*\(\s*to\s*:|\bcreateFile\s*\(\s*atPath|\bcreateFileAtPath\s*:|writeToURL\s*:"
                         r"|writeToFile\s*:|\bNSPersistentStoreDescription\s*\(|addPersistentStore")
_SECRET_NAME = re.compile(r"token|password|passwd|secret|credential|session(?!Configuration)|jwt|api_?key", re.IGNORECASE)
# What is written: `x.write(to:)`, `JSONEncoder().encode(x).write(to:)`, `x.data(using: .utf8)?.write(to:)`.
_WRITE_RECEIVER = re.compile(r"\b(\w+)\s*\.\s*write\s*\(\s*to\s*:"
                             r"|\.encode\s*\(\s*(\w+)\s*\)\s*\.\s*write\s*\(\s*to\s*:"
                             r"|\b(\w+)\s*\.\s*data\s*\([^()\n]{0,40}\)\s*[?!]?\s*\.\s*write\s*\(\s*to\s*:")


@detector("ios_app_group_secret_file")
def app_group_secret_file(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "ApplicationGroupIdentifier" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        for g in _GROUP_CONTAINER.finditer(code):
            fstart, fend = _enclosing_function(code, g.start())
            fn = code[fstart:fend]
            if not _FILE_WRITE.search(fn):
                continue
            names = [n.group(1) for n in _DOCS_WRITE_NAME.finditer(fn)]
            receivers = [w.group(1) or w.group(2) or w.group(3) for w in _WRITE_RECEIVER.finditer(fn)]
            hit = next((x for x in names + receivers if _SECRET_NAME.search(x) and "URLSession" not in x), None)
            if hit is None:
                continue
            line = ctx.line_of(code, g.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"\"{hit}\" is written to a file in the shared App Group container, which every app and "
                      "extension in the group can read, without Keychain protection.")
            break


_BACKED_UP_DIR = re.compile(r"\b(?:documentDirectory|documentsDirectory|libraryDirectory|applicationSupportDirectory"
                            r"|NSDocumentDirectory|NSLibraryDirectory|NSApplicationSupportDirectory)\b"
                            r"|\bNSHomeDirectory\s*\(|\bURL\s*\.\s*(?:documentsDirectory|libraryDirectory"
                            r"|applicationSupportDirectory)\b")
_BACKUP_WRITE = re.compile(r"\.write\s*\(\s*(?:to|toFile)\s*:|\bcreateFile\s*\(\s*atPath\s*:|\bcreateFileAtPath\s*:"
                           r"|\bwriteToURL\s*:|\bwriteToFile\s*:")
_BACKUP_EXCLUDED = re.compile(r"isExcludedFromBackup|NSURLIsExcludedFromBackupKey|excludedFromBackup|ExcludedFromBackup")
_PATH_NAME_VAR = re.compile(r"(?:appendingPathComponent|appending\s*\(\s*(?:path|component)\s*:|URLByAppendingPathComponent\s*:"
                            r"|stringByAppendingPathComponent\s*:)\s*\(?\s*([A-Za-z_]\w*)\s*[,)\]]")
_FOLDER_BASE = re.compile(r"\b(\w+)\s*[?!]?\s*\.\s*(?:appendingPathComponent|appending|URLByAppendingPathComponent"
                          r"|stringByAppendingPathComponent)\b|\[\s*(\w+)\s+(?:URLByAppendingPathComponent"
                          r"|stringByAppendingPathComponent)\s*:")
_BACKUP_SECRET_NAME = re.compile(r"secret|token(?!iz)|password|passwd|credential|\bjwt\b|api_?key|private_?key"
                                 r"|\.(?:key|pem|p12)$", re.IGNORECASE)


def _excludes_per_file(code: str) -> bool:
    """True when every isExcludedFromBackup in this file sits in a function that writes a file itself: each
    write is excluded on its own, so a write elsewhere without it is not covered. Otherwise (a folder
    excluded in `init`, a helper) the whole file counts as excluded, as before 0.6.3."""
    for m in itertools.islice(_BACKUP_EXCLUDED.finditer(code), 50):
        if not _in_function(code, m.start()):
            return False
        start, end = _enclosing_function(code, m.start())
        if not _BACKUP_WRITE.search(code, start, end):
            return False
    return True


@detector("ios_backup_secret_file")
def backup_secret_file(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, ("Directory",)):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None or not _BACKED_UP_DIR.search(code):
            continue
        if _BACKUP_EXCLUDED.search(code) and not _excludes_per_file(code):
            continue
        done: Set[int] = set()
        for w in _BACKUP_WRITE.finditer(code):
            fstart, fend = _enclosing_function(code, w.start())
            if fstart in done:              # one look (and at most one finding) per function
                continue
            done.add(fstart)
            fn = code[fstart:fend]
            if _BACKUP_EXCLUDED.search(fn):
                continue                    # this function excludes what it writes
            if not _BACKED_UP_DIR.search(fn):
                # The folder may be a stored property of the type (`let docs = ...documentDirectory...`).
                stored = _stored_properties(code)
                if not any(_BACKED_UP_DIR.search(stored.get(b.group(1) or b.group(2), ""))
                           for b in itertools.islice(_FOLDER_BASE.finditer(fn), 20)):
                    continue
            names = [n.group(1) for n in _DOCS_WRITE_NAME.finditer(fn)]
            for v in itertools.islice(_PATH_NAME_VAR.finditer(fn), 20):
                value = re.search(rf"\b(?:let|var)\s+{re.escape(v.group(1))}\s*(?::\s*String\s*)?=\s*@?\"([^\"\n]{{1,80}})\"",
                                  fn)
                if value:
                    names.append(value.group(1))
            name = next((n for n in names if _BACKUP_SECRET_NAME.search(n)), None)
            if name is None:
                continue
            line = ctx.line_of(code, w.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"\"{name}\" is written under Documents or Library and never excluded from backup, so it is "
                      "copied into iCloud and computer backups.")


_UNARCHIVE = re.compile(
    r"\bNSKeyedUnarchiver\s*\.\s*unarchiveObject\s*\(\s*(?:with|withFile)\s*:|\bunarchiveTopLevelObjectWithData\b"
    r"|\[\s*NSKeyedUnarchiver\s+unarchiveObjectWith(?:Data|File)\s*:|\brequiresSecureCoding\s*=\s*(?:false|NO)\b")
_TYPE_DECL = re.compile(r"\b(?:class|struct|actor|enum)\s+([A-Z]\w*)|@interface\s+([A-Z]\w*)")


def _group_container_types(ctx: Context) -> Tuple[Set[str], Dict[str, str]]:
    """Files that open an App Group container, and their code (strings blanked); cached."""
    cache = _cache(ctx)
    if "group_container_files" not in cache:
        files: Dict[str, str] = {}
        for path in ctx.files(*CODE_SUFFIXES):
            raw = ctx.text(path) or ""
            if "ApplicationGroupIdentifier" not in raw or _is_test_path(path):
                continue
            code = ctx.code(path, keep_strings=False) or ""
            if _GROUP_CONTAINER.search(code):
                files[path] = code
        cache["group_container_files"] = files
    files = cache["group_container_files"]
    return set(files), files


def _trusted_archive(ctx: Context, path: str, code: str, idx: int) -> bool:
    """Does the archive come from the app's own App Group container, or is it decrypted first? Then only
    apps signed by the same team can have written it."""
    fstart, _fend = _enclosing_function(code, idx)
    if re.search(r"\bdecrypt\w*\s*\(", code[fstart:idx], re.IGNORECASE):
        return True
    paths, files = _group_container_types(ctx)
    if path in paths:
        return True
    names = {a or b for a, b in _TYPE_DECL.findall(code)}
    for other_code in files.values():
        if any(re.search(r"\b" + re.escape(n) + r"\s*\(", other_code) for n in names):
            return True
    return False


@detector("ios_insecure_unarchiver")
def insecure_unarchiver(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "Unarchiver" not in raw:
            continue
        code = ctx.code(path, keep_strings=False)
        if code is None:
            continue
        for m in _UNARCHIVE.finditer(code):
            line = ctx.line_of(code, m.start())
            msg = "This NSKeyedUnarchiver call doesn't restrict which classes it builds."
            severity = ""
            if _trusted_archive(ctx, path, code, m.start()):
                severity = "medium"
                msg += (" The archive comes from the app's own App Group container or is decrypted first, so only "
                        "apps signed by the same team can write it; still move to secure coding.")
            yield Hit(path, line, ctx.snippet(path, line), msg, severity=severity)
_KEY_BOUND = re.compile(r"kSecAttrAccessControl|SecAccessControlCreateWithFlags|kSecUseAuthenticationContext"
                        r"|SecKeyCreateSignature")
_BIO_BINDING = re.compile(r"\.biometry(?:CurrentSet|Any)\b|\.userPresence\b"
                          r"|kSecAccessControl(?:BiometryCurrentSet|BiometryAny|UserPresence|TouchIDCurrentSet|TouchIDAny)\b")


# A keychain read made with an LAContext: Security's attribute, or KeychainAccess's `.authenticationContext(context)`.
_READS_WITH_CONTEXT = re.compile(r"\bkSecUseAuthenticationContext\b|\.authenticationContext\s*\(")
# A call whose one argument is a plain name: `onSuccess(context)`, `read(with: context)`.
_SOLE_ARGUMENT = re.compile(r"(?<=\w)\(\s{0,200}(?:\w{1,60}\s{0,20}:\s{0,200})?([A-Za-z_]\w*)\s{0,200}\)")
_CONTEXT_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*$")


def _hands_context_on(code: str, call: re.Match[str]) -> bool:
    """After evaluatePolicy, its function passes the evaluated context to another call: `onSuccess(context)`."""
    name = _CONTEXT_NAME.search(code, max(0, call.start() - 80), call.start())
    if not name:
        return False
    passed = text_memo(code, ("sole_arguments",), lambda: _positions(_SOLE_ARGUMENT, code)).get(name.group(1), [])
    k = bisect.bisect_left(passed, call.end())
    return k < len(passed) and passed[k] < _enclosing_function(code, call.start())[1]


def _positions(rx: re.Pattern[str], code: str) -> Dict[str, List[int]]:
    out: Dict[str, List[int]] = {}
    for m in rx.finditer(code):
        out.setdefault(m.group(1), []).append(m.start())
    return out


@detector("ios_biometric_boolean")
def biometric_boolean(ctx: Context, rule: Rule) -> Iterable[Hit]:
    binds_elsewhere = reads_with_context = None
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "evaluatePolicy" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if code is None or _KEY_BOUND.search(code):
            continue
        for m in _EVAL_POLICY.finditer(code):
            if binds_elsewhere is None:
                binds_elsewhere = _search_code(ctx, _BIO_BINDING, include_tests=False,
                                               literals=("biometry", "userPresence", "kSecAccessControl"))
            if binds_elsewhere and _hands_context_on(code, m):
                if reads_with_context is None:
                    reads_with_context = _search_code(ctx, _READS_WITH_CONTEXT, include_tests=False,
                                                      literals=("uthenticationContext",))
                if reads_with_context:
                    continue                  # the keychain, not the boolean, decides
            line = ctx.line_of(code, m.start())
            msg = "evaluatePolicy is used, and this file never touches a key protected by SecAccessControl."
            if binds_elsewhere:
                # The real unlock most likely reads the biometry-bound item; this call is a confirmation
                # or user-verification gate, which is weaker but not the whole vault.
                msg += (" This repo binds a key to biometrics elsewhere (SecAccessControl), so this is likely a "
                        "confirmation gate; confirm it isn't the unlock path.")
            yield Hit(path, line, ctx.snippet(path, line), msg, severity="medium" if binds_elsewhere else "")


_REUSE_DURATION = re.compile(
    r"\btouchIDAuthenticationAllowableReuseDuration\s*=\s*(?:LATouchIDAuthenticationMaximumAllowableReuseDuration\b"
    r"|TimeInterval\s*\(\s*0*[1-9]|0*[1-9]\d*(?:\.\d+)?\b|0*\.\d*[1-9])"
    r"|\bsetTouchIDAuthenticationAllowableReuseDuration\s*:\s*(?:LATouchIDAuthenticationMaximumAllowableReuseDuration\b"
    r"|0*[1-9]|0*\.\d*[1-9])"
)


@detector("ios_biometric_reuse")
def biometric_reuse(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _code_hits(ctx, _REUSE_DURATION, "AllowableReuseDuration",
                          "A recent device unlock satisfies this LocalAuthentication check without a new prompt, "
                          "so whoever picks up an unlocked phone passes it.")
