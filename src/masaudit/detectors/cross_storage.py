# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: secrets left in files, databases, the clipboard, notifications, and on screen."""

from __future__ import annotations

import itertools
import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    APPLE, CODE, DART, INTERP, JVM, NATIVE, _NON_SECRET_ANYWHERE, _args_of, _enclosing_function, _files_with, _found,
    _function_name, _hit_at, _identifier_words, _js_module_file, _js_sources, _js_test_path, _last_match, _line_span,
    _rn_js_set, _test_file, _words_of,
)
from masaudit.model import Rule
from masaudit.textscan import bracket_match, holds_any, text_memo, xml_tags


# ---------------------------------------------------------------------------- XPL-011

# Words that name a secret a user or server would not want exposed.
_SECRET_WORDS = {"password", "passwd", "passcode", "passphrase", "token", "secret", "otp", "totp", "pin", "pincode",
                 "iban", "cvv", "cvc", "mnemonic", "seedphrase", "recoveryphrase", "recoverycode", "recoverykey",
                 "privatekey", "apikey", "secretkey", "cardnumber", "accesstoken", "refreshtoken"}


def _secret_words(text: str) -> List[str]:
    return sorted(_words_of(text) & _SECRET_WORDS)


# ---------------------------------------------------------------------------- XPL-012

CLIP_JVM = re.compile(r"\bClipData\s*\.\s*newPlainText\s*\(|\bsetText\s*\(\s*AnnotatedString\s*\(|"
                      r"\bsetPrimaryClip\s*\(\s*ClipData\s*\.\s*newPlainText\s*\(")
CLIP_DART = re.compile(r"\bClipboard\s*\.\s*setData\s*\(\s*(?:const\s+)?ClipboardData\s*\(")
_CLIP_SENSITIVE_FLAG = re.compile(r"EXTRA_IS_SENSITIVE|android\.content\.extra\.IS_SENSITIVE")


@detector("xpl_clipboard_secret")
def clipboard_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, JVM + DART, ("newPlainText", "AnnotatedString", "ClipboardData")):
        is_dart = path.endswith(".dart")
        regex = CLIP_DART if is_dart else CLIP_JVM
        if not is_dart and _CLIP_SENSITIVE_FLAG.search(code):
            continue
        if is_dart and re.search(r"ClipboardData\s*\(\s*text:\s*(?:''|\"\")", code):
            continue                          # the app clears the clipboard after copying
        seen: Set[int] = set()
        for m in regex.finditer(blank):
            open_paren = m.end() - 1
            close = bracket_match(blank, open_paren, "(", ")")
            args_blank = blank[open_paren:close]
            args_code = code[open_paren:close]
            literals = " ".join(re.findall(r"[\"']([^\"'\n]{1,60})[\"']", args_code))
            found = _secret_words(args_blank) or _secret_words(literals)
            line = ctx.line_of(code, m.start())
            if not found or line in seen:
                continue
            seen.add(line)
            how = ("Flutter's Clipboard can't mark it sensitive, so clear it after a short timeout"
                   if is_dart else "the clip isn't marked with `ClipDescription.EXTRA_IS_SENSITIVE`")
            yield _hit_at(ctx, path, code, m.start(), f"A `{found[0]}` is copied to the clipboard and {how}.", blank)
    yield from _js_clipboard_secret(ctx)


# ---------------------------------------------------------------------------- XPL-029

# Writes only: `el.textContent` alone reads the DOM, it doesn't put a secret there.
_DOM_SINK = re.compile(r"(?:innerHTML|outerHTML|textContent|innerText|\.value)\s*\+?=(?!=)|document\.write|"
                       r"insertAdjacentHTML|\.setAttribute\s*\(\s*\\?[\"']value")
_DOM_SECRET = {"otp", "token", "password", "passcode", "pin", "balance", "card", "cardnumber", "iban", "account",
               "accountnumber", "ssn", "cvv", "secret"}
JS_EVAL = re.compile(r"\bevaluateJavaScript\s*\(|\bevaluateJavascript\s*\(|\bloadUrl\s*\(\s*\"javascript:|"
                     r"\brunJavaScript\w*\s*\(")


@detector("xpl_webview_dom_secret")
def webview_dom_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("evaluateJavaScript", "evaluateJavascript", "javascript:",
                                                    "runJavaScript")):
        for m in JS_EVAL.finditer(code):
            open_paren = code.index("(", m.start())
            args = _args_of(blank, open_paren)
            # The script is the first argument; a completion handler after it only receives a result.
            close = args[0][1] if args else bracket_match(blank, open_paren, "(", ")")
            text = code[open_paren:min(close, open_paren + 800)]
            if not _DOM_SINK.search(text):
                continue
            exprs = " ".join(next(x for x in g.groups() if x is not None) for g in INTERP.finditer(text))
            exprs += " " + blank[open_paren:min(close, open_paren + 800)]     # concatenated identifiers
            found = sorted(_words_of(exprs) & _DOM_SECRET)
            if found:
                yield _hit_at(ctx, path, code, m.start(), f"Native code writes a `{found[0]}` into the web page's DOM, "
                                                          "where every script on the page can read it.", blank)
    yield from _js_webview_dom_secret(ctx)


# ---------------------------------------------------------------------------- XPL-031

_DB_SECRET_FIELD = re.compile(
    r"(?:^|[(,])[ \t]*(?:@\w+(?:\([^)\n]*\))?\s+)*(?:(?:private|public|protected|internal|override|final|open|lateinit|"
    r"@JvmField)\s+)*(?:val|var|String|Int|Long|dynamic|late\s+String\??|final\s+String\??)\s+"
    r"(password|passwd|passcode|pin|pinCode|accessToken|refreshToken|authToken|sessionToken|token|apiKey|secret|"
    r"clientSecret|privateKey|cardNumber|iban|ssn)\b", re.MULTILINE | re.IGNORECASE)
_DB_ENCRYPTED = re.compile(r"SupportOpenHelperFactory\s*\(|SupportFactory\s*\(|net\.zetetic|sqlcipher|"
                           r"SQLiteDatabase\.loadLibs|encryptionKey\b|encryptionCipher\s*:|HiveAesCipher|"
                           r"sqflite_sqlcipher|encrypted_shared|EncryptedRealm|NSPersistentStoreFileProtectionKey")


_DB_SECRET_NAMES = {"password", "passwd", "passcode", "pin", "pincode", "accesstoken", "refreshtoken", "authtoken",
                    "sessiontoken", "token", "apikey", "secret", "clientsecret", "privatekey", "cardnumber",
                    "creditcard", "iban", "ssn", "useraccesstoken", "appaccesstoken"}
# Whose credential it is: a bare `token` or `secret` in a SQL table, and any field of a Realm or Core Data
# model, counts only on a user, account, or session record (a share link's password or a password-history
# entry the app encrypted first are not the user's login).
_DB_OWNER = {"account", "user", "session", "auth", "authentication", "credential", "credentials", "login",
             "profile", "member", "customer"}
# Realm models: Swift `class User: Object {`, Objective-C `@interface User : RLMObject`.
REALM_MODEL = re.compile(r"\bclass\s+(\w+)\s*:\s*(?:Realm\w*\.)?Object\b[^{\n]*\{|@interface\s+(\w+)\s*:\s*RLMObject\b")
# Whitespace stays on one line (`\s+` across lines rescans the rest of the body from every line start), and an
# Objective-C property's name is the last word of its declaration, taken in Python, not by a lazy match.
REALM_SECRET_FIELD = re.compile(r"(?m)^[ \t]*(?:@\w+(?:\([^)\n]*\))?[ \t]+)*(?:(?:private|public|internal|"
                                r"fileprivate|dynamic)[ \t]+)*var[ \t]+(\w+)[ \t]*[:=]|^[ \t]*@property\b([^;\n]*);")
# A literal `CREATE TABLE name (col TYPE, ...)` handed to SQLite.
SQL_CREATE = re.compile(r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?[`\"]?(\w+)[`\"]?\s*\(([^)\"\n]{1,600})\)")


def _db_secret_name(name: str, owner: Set[str]) -> bool:
    norm = re.sub(r"[_\-]", "", name).lower()
    if norm not in _DB_SECRET_NAMES:
        return False
    return norm not in ("token", "secret") or bool(owner & _DB_OWNER)


def _current_core_data_models(ctx: Context) -> List[str]:
    """The `contents` file of each Core Data model, newest version only: `Model 10.xcdatamodel` over
    `Model 9.xcdatamodel` over `Model.xcdatamodel` (old versions stay in the bundle for migration)."""
    newest: Dict[str, Tuple[int, str]] = {}
    for path in ctx.files(name="contents"):
        parts = path.split("/")
        if len(parts) < 2 or not parts[-2].endswith(".xcdatamodel"):
            continue
        group = "/".join(parts[:-2])
        num = re.search(r"(\d+)\.xcdatamodel$", parts[-2])
        rank = (safety.small_int(num.group(1)) or 1) if num else 1
        if group not in newest or rank > newest[group][0]:
            newest[group] = (rank, path)
    return [p for _r, p in newest.values()]


def _core_data_created(ctx: Context) -> Set[str]:
    """Entity and class names the app's code creates: `insertNewObject(forEntityName: "User", …)`,
    `NSEntityDescription.entity(forEntityName: "User", …)`, `User(context: …)`."""
    names: Set[str] = set()
    for _path, code, _blank in _files_with(ctx, APPLE, ("forEntityName", "(context:")):
        names.update(re.findall(r"forEntityName\s*:\s*@?\"(\w+)\"", code))
        names.update(re.findall(r"\b([A-Z]\w*)\s*\(\s*context\s*:", code))
    return names


@detector("xpl_db_plain_credentials")
def db_plain_credentials(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _db_plain_native(ctx)
    yield from _js_db_plain_credentials(ctx)
    if _found(ctx, _DB_ENCRYPTED):
        return
    for path, code, blank in _files_with(ctx, JVM, ("@Entity", "RealmObject")):
        marks = [m.start() for m in re.finditer(r"@Entity\b|\bclass\s+\w+[^{\n]{0,400}?\bRealmObject\b", blank)]
        for i, start in enumerate(marks):
            end = marks[i + 1] if i + 1 < len(marks) else min(len(code), start + 4000)
            region = code[start:end]
            owner = _words_of(region[:300])
            for m in _DB_SECRET_FIELD.finditer(region):
                if m.group(1).lower() == "token" and not owner & {"account", "user", "session", "auth", "credential",
                                                                   "login", "profile"}:
                    continue                  # a share or page token, not a credential
                yield _hit_at(ctx, path, code, start + m.start(1),
                              f"Database field `{m.group(1)}` is stored without database encryption.", blank)
    for path, code, blank in _files_with(ctx, DART, ("Hive", "openBox")):
        if not re.search(r"\.\s*put\s*\(\s*['\"](?:\w*_)?(?:token|password|secret|pin|access_?token|refresh_?token)"
                         r"['\"]", code, re.IGNORECASE):
            continue
        for m in re.finditer(r"\bHive\s*\.\s*openBox\s*(?:<[^>]*>)?\s*\(", blank):
            args = code[m.end():bracket_match(blank, m.end() - 1, "(", ")")]
            if "encryptionCipher" not in args:
                yield _hit_at(ctx, path, code, m.start(), "A Hive box that stores a token or password is opened "
                                                          "without `encryptionCipher`.", blank)
    for path, code, blank in _files_with(ctx, (".swift",), ("Realm.Configuration", "Object")):
        if not re.search(r"@Persisted\s+var\s+(?:password|token|accessToken|refreshToken|pin|secret)\b", code):
            continue
        for m in re.finditer(r"\bRealm\s*\.\s*Configuration\s*\(", blank):
            yield _hit_at(ctx, path, code, m.start(), "A Realm that stores a token or password is configured "
                                                      "without an `encryptionKey`.", blank)


_VENDORED = re.compile(r"(?i)/(?:vendor|vendors|third[_-]?party|3rdparty)/")


def _db_encryption_evidence(ctx: Context) -> Set[str]:
    """Which local stores the app encrypts: "sql" (SQLCipher), "realm" (an `encryptionKey` in a file that
    uses Realm), "coredata" (a file-protection class on the store or app-wide). Looked for per store, so
    an unrelated `encryptionKey` (a crypto library's parameter) doesn't hide every database."""
    found: Set[str] = set()
    for path, code, _blank in _files_with(ctx, CODE + NATIVE + (".gradle", ".kts", ".toml", ".entitlements"),
                                          ("sqlcipher", "zetetic", "SupportFactory", "loadLibs", "PRAGMA key",
                                           "sqlite3_key", "encryptionKey", "FileProtection", "data-protection")):
        if _VENDORED.search("/" + path):
            continue                          # a bundled library's own code (YapDatabase calls sqlite3_key)
        if re.search(r"(?i)sqlcipher|net\.zetetic|SQLiteDatabase\.loadLibs|SupportOpenHelperFactory|"
                     r"SupportFactory\s*\(|PRAGMA\s+key\b|sqlite3_key\b", code):
            found.update(("sql", "coredata"))
        if "Realm" in code and re.search(r"\bencryptionKey\s*[:=(]", code):
            found.add("realm")
        if re.search(r"NSPersistentStoreFileProtectionKey|SQLITE_OPEN_FILEPROTECTION_|"
                     r"com\.apple\.developer\.default-data-protection", code):
            found.add("coredata")
    return found


# Tags are bounded so a crafted model with no closing `>` or `</entity>` can't make every tag rescan the file.
_CORE_DATA_ENTITY = re.compile(r"<entity\b([^>]{0,2000})>")
_CORE_DATA_ATTRIBUTE = re.compile(r"<attribute\b([^>]{0,2000})>")


def _core_data_entities(text: str) -> Iterator[Tuple[str, int, int]]:
    """(entity tag attributes, body start, body end) for each `<entity ...>...</entity>` in a Core Data model."""
    pos = 0
    while True:
        m = _CORE_DATA_ENTITY.search(text, pos)
        if not m:
            return
        end = text.find("</entity>", m.end())
        if end < 0:
            return                            # no entity after this one can close either
        yield m.group(1), m.end(), end
        pos = end + len("</entity>")


def _db_plain_native(ctx: Context) -> Iterable[Hit]:
    """Raw SQLite tables, Realm models, and Core Data entities that hold a password or token."""
    encrypted = _db_encryption_evidence(ctx)
    for path, code, blank in _files_with(ctx, APPLE, ("Object", "RLMObject")):
        if "realm" in encrypted or ("import RealmSwift" not in code and "Realm/" not in code
                                    and "RLMObject" not in code):
            continue
        for m in REALM_MODEL.finditer(blank):
            owner = _words_of(code[m.start():m.end()])
            body_end = bracket_match(blank, m.end() - 1, "{", "}") if blank[m.end() - 1] == "{" else \
                blank.find("@end", m.end())
            for f in REALM_SECRET_FIELD.finditer(code, m.end(), body_end if body_end > 0 else len(code)):
                name = f.group(1) or (re.findall(r"\w+", f.group(2)) or [""])[-1]
                if owner & _DB_OWNER and _db_secret_name(name, owner):
                    yield _hit_at(ctx, path, code, f.start(), f"Realm field `{name}` is stored without an "
                                                              "`encryptionKey`.", blank)
    for path, code, blank in _files_with(ctx, CODE, ("CREATE TABLE", "create table")):
        if "sql" in encrypted:
            break
        for m in SQL_CREATE.finditer(code):
            owner = _words_of(m.group(1))
            for col in re.split(r",", m.group(2)):
                name = col.split()[0] if col.split() else ""
                if _db_secret_name(name, owner):
                    yield _hit_at(ctx, path, code, m.start(), f"Table `{m.group(1)}` stores a `{name}` column "
                                                              "without database encryption.", blank)
                    break
    models = [] if "coredata" in encrypted else _current_core_data_models(ctx)
    created = _core_data_created(ctx) if models else set()
    for path in models:
        text = ctx.text(path) or ""
        for head, body_start, body_end in _core_data_entities(text):
            names = set(re.findall(r"\b(?:name|representedClassName)=\"\.?(\w+)\"", head))
            if not names & created:
                continue                      # an entity no code makes any more (kept for migration)
            owner = _words_of(" ".join(names))
            for a in _CORE_DATA_ATTRIBUTE.finditer(text, body_start, body_end):
                name = re.search(r"\bname=\"([^\"]+)\"", a.group(1))
                if not name or 'attributeType="String"' not in a.group(1):
                    continue
                if owner & _DB_OWNER and _db_secret_name(name.group(1), owner):
                    line = ctx.line_of(text, a.start())
                    yield Hit(path, line, ctx.snippet(path, line), f"Core Data attribute `{name.group(1)}` is "
                              "stored in a plain SQLite file.")


# ---------------------------------------------------------------------------- XPL-032

_NOTIF_SECRET = {"otp", "passcode", "password", "pin", "balance", "iban", "cardnumber", "cvv", "onetimecode",
                 "verificationcode", "securitycode", "authcode", "smscode", "logincode", "otpcode", "accountbalance"}
NOTIF_TEXT = re.compile(r"\.\s*(?:setContentText|setContentTitle|bigText|setTicker|setSubText)\s*\(")
IOS_NOTIF = re.compile(r"\.\s*(?:body|title|subtitle)\s*=\s*")
_NOTIF_PRIVATE = re.compile(r"VISIBILITY_(?:PRIVATE|SECRET)|setPublicVersion\s*\(|NotificationVisibility\.(?:private|"
                            r"secret)")


def _notif_found(text_code: str, text_blank: str) -> List[str]:
    exprs = " ".join(next(x for x in g.groups() if x is not None) for g in INTERP.finditer(text_code))
    return sorted(_words_of(exprs + " " + text_blank) & _NOTIF_SECRET)


@detector("xpl_notification_secret")
def notification_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, JVM, ("setContentText", "setContentTitle", "bigText")):
        for m in NOTIF_TEXT.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            found = _notif_found(code[m.end():close], blank[m.end():close])
            if not found:
                continue
            start, end, _head = _enclosing_function(blank, m.start(), path)
            if text_memo(blank, ("notif_private", start, end),
                         lambda b=blank, s=start, e=end: bool(_NOTIF_PRIVATE.search(b[s:e]))):
                continue                      # (searched once per function, not once per call in it)
            yield _hit_at(ctx, path, code, m.start(), f"A notification shows `{found[0]}`, which appears on the "
                                                      "lock screen unless the notification is private.", blank)
    for path, code, blank in _files_with(ctx, (".swift",), ("UNMutableNotificationContent",)):
        for m in IOS_NOTIF.finditer(blank):
            s, e = _line_span(code, m.end())
            found = _notif_found(code[m.end():e], blank[m.end():e])
            if found:
                yield _hit_at(ctx, path, code, m.start(), f"A notification shows a `{found[0]}` on the lock screen.",
                              blank)
    for path, code, blank in _files_with(ctx, DART, ("flutter_local_notifications",)):
        if _NOTIF_PRIVATE.search(code):
            continue
        for m in re.finditer(r"\.\s*show\s*\(", blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            found = _notif_found(code[m.end():close], blank[m.end():close])
            if found:
                yield _hit_at(ctx, path, code, m.start(), f"A notification shows a `{found[0]}` on the lock screen.",
                              blank)
    yield from _js_notification_secret(ctx)


# ---------------------------------------------------------------------------- XPL-033

_FIELD_SECRET = re.compile(r"(?i)pass(?:word|code|wd)|(?<![a-z])pin(?![a-z])|(?<![a-z])pin(?=[A-Z_]|code)")
_XML_FIELD = re.compile(r"<(?:[\w.]+\.)?(?:EditText|TextInputEditText|AppCompatEditText|MaterialAutoCompleteTextView)"
                        r"\b")
# The deprecated `android:password="true"` masks the input too.
_MASKED_TYPE = re.compile(r"android:inputType\s*=\s*\"[^\"]*(?:textPassword|numberPassword|textWebPassword)|"
                          r"android:password\s*=\s*\"true\"")
COMPOSE_FIELD = re.compile(r"(?<![\w.])(?:OutlinedTextField|TextField|BasicTextField)\s*\(")
DART_FIELD = re.compile(r"(?<![\w.])(?:TextField|TextFormField|CupertinoTextField)\s*\(")
SWIFTUI_FIELD = re.compile(r"(?<![\w.])TextField\s*\(\s*(?:String\s*\(\s*localized:\s*)?\"([^\"\n]*)\"")


def _field_label_secret(args_code: str) -> bool:
    labels = re.findall(r"(?:label|placeholder|hint|labelText|hintText|helperText)\s*[=:]\s*([^,\n]{0,120})", args_code)
    return any(_FIELD_SECRET.search(lbl) for lbl in labels)


# UIKit: `field.isSecureTextEntry = false`, `field.secureTextEntry = NO`, `[field setSecureTextEntry:NO]`.
UIKIT_UNMASKED = re.compile(r"(?<![\w.$])([$\w][\w.$]*?)\s*\.\s*(?:isSecureTextEntry|secureTextEntry)\s*=\s*"
                            r"(?:false|NO)\b|\[\s*([$\w][\w.$]*)\s+setSecureTextEntry\s*:\s*NO\s*\]")
# A show-password toggle turns masking off on purpose, after the user asks.
_REVEAL_NAME = re.compile(r"(?i)toggle|reveal|show|hide|visib|unmask|eye|peek")


def _innermost_block(blank: str, idx: int, limit: int = 4000) -> Tuple[int, int]:
    """(start, end) of the innermost `{ }` block around `idx`, looked for within `limit` characters,
    or (-1, -1)."""
    depth = 0
    for i in range(idx - 1, max(0, idx - limit) - 1, -1):
        c = blank[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                return i, bracket_match(blank, i, "{", "}")
            depth -= 1
    return -1, -1


def _uikit_field_is_secret(code: str, blank: str, idx: int, receiver: str, path: str) -> bool:
    """Is the UIKit field whose masking is turned off at `idx` a password or PIN field? Its name, or the
    placeholder, accessibility ID, or content type set on it in the same block, must say so. A switch
    made in a branch or a show-password function is a toggle, not a field that never masks."""
    start, end = _innermost_block(blank, idx)
    if start < 0:
        return False
    head = blank[max(0, start - 200):start]
    head = head[max(head.rfind(";"), head.rfind("}"), head.rfind("{")) + 1:]
    if re.search(r"\b(?:if|else|guard|switch|case|while|for)\b|\?", head):
        return False
    _s, _e, fn_head = _enclosing_function(blank, idx, path)
    if _REVEAL_NAME.search(_function_name(fn_head)) or _REVEAL_NAME.search(receiver):
        return False
    name = receiver.rsplit(".", 1)[-1]
    if _FIELD_SECRET.search(name):
        return True
    props = re.finditer(re.escape(receiver) + r"\s*\.\s*(?:placeholder|accessibilityIdentifier|accessibilityLabel|"
                        r"textContentType)\s*=\s*([^;\n]{1,120})", code[start:end])
    return any(_FIELD_SECRET.search(p.group(1)) for p in props)


@detector("xpl_unmasked_secret_field")
def unmasked_secret_field(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(".xml"):
        if "/res/layout" not in "/" + path:
            continue
        text = ctx.text(path) or ""
        if "EditText" not in text:
            continue
        for at, tag in xml_tags(text, _XML_FIELD):
            names = " ".join(re.findall(r"android:(?:id|hint|autofillHints|contentDescription)\s*=\s*\"([^\"]*)\"",
                                        tag))
            if not _FIELD_SECRET.search(names) or _MASKED_TYPE.search(tag):
                continue
            if "textVisiblePassword" not in tag and "android:inputType" in tag and \
                    not re.search(r"android:inputType\s*=\s*\"(?:text|number|phone)\"", tag):
                continue
            line = ctx.line_of(text, at)
            yield Hit(path, line, ctx.snippet(path, line),
                      "A password or PIN field shows the typed characters (no password input type).")
    for path, code, blank in _files_with(ctx, (".kt",), ("TextField",)):
        for m in COMPOSE_FIELD.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            args = code[m.end():close]
            if "visualTransformation" in args or not _field_label_secret(args):
                continue
            yield _hit_at(ctx, path, code, m.start(), "A password or PIN text field has no "
                                                      "`PasswordVisualTransformation`, so it shows what's typed.", blank)
        for m in re.finditer(r"\btextObfuscationMode\s*=\s*TextObfuscationMode\s*\.\s*Visible\b", blank):
            yield _hit_at(ctx, path, code, m.start(), "A `SecureTextField` is set to show its text.", blank)
    for path, code, blank in _files_with(ctx, DART, ("TextField", "TextFormField")):
        for m in DART_FIELD.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            args = code[m.end():close]
            if re.search(r"\bobscureText\s*:\s*(?!false\b)", args) or not _field_label_secret(args):
                continue
            yield _hit_at(ctx, path, code, m.start(), "A password or PIN field without `obscureText: true` shows "
                                                      "what's typed.", blank)
    for path, code, blank in _files_with(ctx, (".swift",), ("TextField",)):
        for m in SWIFTUI_FIELD.finditer(code):
            if _FIELD_SECRET.search(m.group(1)):
                yield _hit_at(ctx, path, code, m.start(), "A password or PIN is typed into a `TextField`; use "
                                                          "`SecureField`.", blank)
    for path, code, blank in _files_with(ctx, APPLE, ("SecureTextEntry",)):
        for m in UIKIT_UNMASKED.finditer(blank):
            receiver = m.group(1) or m.group(2)
            if _uikit_field_is_secret(code, blank, m.start(), receiver, path):
                yield _hit_at(ctx, path, code, m.start(), "A password or PIN text field turns off "
                                                          "`isSecureTextEntry`, so it shows what's typed.", blank)
    yield from _js_unmasked_field(ctx)


# ---------------------------------------------------------------------------- XPL-044

# A card security code or a PIN block belongs to XPL-050 (encrypting it isn't a fix), and a card number to XPL-051.
_PIN_BLOCK = re.compile(r"(?i)\b\w{0,40}pin_?block\w*")
_FILE_SECRET_WORDS = (_SECRET_WORDS | {"pwd", "credential", "credentials", "creds"}) - {"cvv", "cvc", "cardnumber"}
# Opening a file for writing in the JVM; the writes that follow go to that file.
_JVM_FILE_OPEN = re.compile(r"\b(?:FileWriter|FileOutputStream|PrintWriter|BufferedWriter|OutputStreamWriter|"
                            r"RandomAccessFile)\s*\(|\bopenFileOutput\s*\(")
_JVM_FILE_WRITE = re.compile(r"\.\s*(?:write|append|print|println)\s*\(|\.\s*(?:writeText|writeBytes|appendText)\s*\(|"
                             r"\bFiles\s*\.\s*(?:write|writeString)\s*\(")
# Kotlin and java.nio writes that name their file themselves: `File(dir, "x").writeText(token)`.
_JVM_DIRECT_WRITE = re.compile(r"\.\s*(?:writeText|writeBytes|appendText)\s*\(|\bFiles\s*\.\s*(?:write|writeString)\s*\(")
# Apple: a plist, data, or string written to a path; Yap and Couchbase documents; cookies.
_APPLE_FILE_WRITE = re.compile(r"\.\s*write\s*\(\s*to(?:File)?\s*:|\bwriteToFile\s*:|\bwriteToURL\s*:|"
                               r"\bcreateFile\s*\(\s*atPath\s*:|\bputProperties\s*\(|\bHTTPCookie\s*\(\s*properties\s*:|"
                               r"\bsetObject\s*\([^;\n]{0,120}\binCollection\s*:")
_DART_FILE_WRITE = re.compile(r"\.\s*writeAs(?:String|Bytes)(?:Sync)?\s*\(")
# The value is protected first, or the "secret" is about it rather than it.
_FILE_PROTECTED = re.compile(r"(?i)encrypt|cipher|\bseal|aead|tink|EncryptedFile|keystore|keychain|hash|digest|sha\d|"
                             r"\bmac\b|wrap")
_NOT_A_FILE_WRITE = re.compile(r"UserDefaults|SharedPreferences|\bprefs?\b|\bLog\b|\bSystem\s*\.\s*out|\bresponse\b|"
                               r"\bsocket\b|\bhttp|\bconnection\b|\boutputStream\s*\(\s*\)|\bconsole\b")


def _key_literals(text: str) -> str:
    """Dictionary keys and names given as literals: `forKey: "password"`, `"password": x`, `.name: "token"`."""
    keys = re.findall(r"forKey\s*:\s*@?\"([^\"\n]{1,60})\"|@?\"([^\"\n]{1,60})\"\s*:|\.name\s*:\s*\"([^\"\n]{1,60})\"|"
                      r"\[\s*\"([^\"\n]{1,60})\"\s*\]\s*=", text)
    return " ".join(k for group in keys for k in group if k)


def _file_secret(ctx: Context, path: str, code: str, blank: str, idx: int, call_end: int) -> List[str]:
    """Secret words in what a file write stores: its arguments and receiver, the keys set on the receiver in
    the same function, or the file's own name (`File(dir, "secret.txt")`)."""
    start, end, _head = _enclosing_function(blank, idx, path)
    start = max(start, idx - 3000)
    line_s = max(_line_span(blank, idx)[0], idx - 3000)
    stmt_blank = _PIN_BLOCK.sub("", blank[line_s:call_end])
    if _FILE_PROTECTED.search(blank[start:min(end, idx + 600)]) or _NOT_A_FILE_WRITE.search(stmt_blank):
        return []
    found = set(_words_of(stmt_blank)) & _FILE_SECRET_WORDS
    recv = re.search(r"([A-Za-z_]\w*)\s*\??\s*\.\s*\w+\s*\($|([A-Za-z_]\w*)\s*$", blank[line_s:idx].rstrip(" ."))
    names = [n for n in (recv.groups() if recv else ()) if n]
    args_names = re.findall(r"[A-Za-z_]\w*", blank[idx:call_end])
    scope = code[start:idx]
    for name in set(names + args_names):
        # Keys stored on the object (`data.setValue(password, forKey: "password")`), or the literal it holds.
        for m in re.finditer(r"\b" + re.escape(name) + r"\b[^\n]{0,200}", scope):
            if re.match(re.escape(name) + r"\s*(?:\??\.\s*(?:setValue|setObject|set|put\w*)\s*\(|\[|:\s*\[|=\s*\[|"
                        r"(?::\s*[\w\[\]: ?]+)?\s*=\s*\[)", m.group(0)):
                found |= _words_of(_key_literals(m.group(0))) & _FILE_SECRET_WORDS
    for lit in re.findall(r"\b(?:File|openFileOutput|appendingPathComponent|appendingFormat|appending)\s*\([^;\n]{0,120}?"
                          r"\"([^\"\n]{1,60})\"", scope):
        found |= _words_of(lit) & _FILE_SECRET_WORDS
    return sorted(found)


def _file_writes(path: str, blank: str) -> Iterator[Tuple[int, int]]:
    """(start, end) of each call that writes to a file, at most 600 characters of it."""
    if path.endswith(JVM):
        if not (_JVM_FILE_OPEN.search(blank) or _JVM_DIRECT_WRITE.search(blank)):
            return
        regex = _JVM_FILE_WRITE
    else:
        regex = _DART_FILE_WRITE if path.endswith(".dart") else _APPLE_FILE_WRITE
    done = 0
    for m in regex.finditer(blank):
        if m.start() < done:
            continue                          # inside the arguments of the write before it
        if path.endswith(JVM) and not re.search(r"writeText|writeBytes|appendText|Files", m.group(0)):
            start = _enclosing_function(blank, m.start(), path)[0]
            if not _JVM_FILE_OPEN.search(blank, max(start, m.start() - 3000), m.start()):
                continue                      # a write to something other than a file opened here
        open_paren = blank.find("(", m.start())
        call_end = bracket_match(blank, open_paren, "(", ")") if open_paren >= 0 else m.end()
        done = min(call_end, m.start() + 600)
        yield m.start(), done


@detector("xpl_plaintext_secret_file")
def plaintext_secret_file(ctx: Context, rule: Rule) -> Iterable[Hit]:
    # Each language needs its own literal before its write regex can match: a JVM file must open a file.
    candidates = itertools.chain(
        _files_with(ctx, JVM, ("FileWriter", "FileOutputStream", "PrintWriter", "BufferedWriter",
                               "OutputStreamWriter", "RandomAccessFile", "openFileOutput", "writeText", "writeBytes",
                               "appendText", "Files")),
        _files_with(ctx, APPLE, ("write", "createFile", "putProperties", "HTTPCookie", "inCollection")),
        _files_with(ctx, DART, ("writeAs",)))
    for path, code, blank in candidates:
        if scope_of(path) == "test" or _test_file(ctx, path):
            continue
        seen: Set[int] = set()
        for at, call_end in _file_writes(path, blank):
            found = _file_secret(ctx, path, code, blank, at, call_end)
            line = ctx.line_of(code, at)
            if found and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, at, f"A `{found[0]}` is written to a file in plain text.", blank)
    yield from _js_plaintext_secret_file(ctx)


# ---------------------------------------------------------------------------- XPL-012 (JS)

# @react-native-clipboard/clipboard and react-native's old Clipboard: setString; expo-clipboard: setStringAsync.
JS_CLIP = re.compile(r"(?<![\w$])(?:[A-Za-z_$][\w$]*\s*\.\s*)?(setString|setStringAsync)\s*\(")
_JS_DECL = r"(?:const|let|var)\s+{name}\s*(?::\s*[\w<>\[\]| ]{{1,40}})?=\s*([^;\n]{{1,200}})"


def _js_clipboard_secret(ctx: Context) -> Iterable[Hit]:
    for path in sorted(_rn_js_set(ctx)):
        if _js_test_path(path) or _test_file(ctx, path) or not holds_any(ctx, path, ("setString",)):
            continue
        code = ctx.code(path) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        clip = set(rn.names_from(code, "@react-native-clipboard/clipboard", "expo-clipboard", "react-native",
                                 imported=("default", "*", "Clipboard", "setString", "setStringAsync")))
        if not clip:
            continue
        seen: Set[int] = set()
        for m in JS_CLIP.finditer(blank):
            receiver = re.match(r"([A-Za-z_$][\w$]*)\s*\.", m.group(0))
            if (receiver.group(1) if receiver else m.group(1)) not in clip:
                continue
            open_paren = m.end() - 1
            close = bracket_match(blank, open_paren, "(", ")")
            if close - open_paren > 2000:
                continue
            args_blank, args_code = blank[open_paren:close], code[open_paren:close]
            found = _secret_words(args_blank) or _secret_words(" ".join(re.findall(r"['\"`]([^'\"`\n]{1,60})['\"`]",
                                                                                     args_code)))
            arg = re.fullmatch(r"\(\s*([A-Za-z_$][\w$]*)\s*(?:\|\||\?\?)?\s*(?:''|\"\")?\s*", args_code)
            if not found and arg:
                # `Clipboard.setString(t)` after `const t = await AsyncStorage.getItem('@auth_token')`.
                decl = _last_match(re.compile(_JS_DECL.format(name=re.escape(arg.group(1)))), code,
                                   max(0, m.start() - 2000), m.start())
                if decl is not None:
                    # Names in the initializer, and the key a getter reads (`getItem('@auth_token')`), not
                    # words in a message the code builds.
                    keys = re.findall(r"\bget\w*\s*\(\s*['\"`]([^'\"`\n]{1,60})['\"`]", decl.group(1))
                    found = _secret_words(blank[decl.start(1):decl.end(1)]) or _secret_words(" ".join(keys))
            line = ctx.line_of(code, m.start())
            if not found or line in seen or _NON_SECRET_ANYWHERE.search(args_blank):
                continue                      # a push or FCM token identifies a device; it isn't a secret
            seen.add(line)
            yield _hit_at(ctx, path, code, m.start(), f"A `{found[0]}` is copied to the clipboard, where other apps "
                                                      "and clipboard history can read it; clear it after a short time.",
                          blank)


# ---------------------------------------------------------------------------- JS crypto (XPL-004/006/007/008/011/

def _js_literals(text: str) -> str:
    return " ".join(re.findall(r"['\"`]([^'\"`\n]{1,80})['\"`]", text))


# ---------------------------------------------------------------------------- XPL-033 (JSX)

_JSX_SECRET_TYPE = re.compile(r"^(?:password|newPassword|current-password|new-password|oneTimeCode)$")
_JSX_LABEL_BEFORE = re.compile(r">\s*(?:[^<>{}\n]{0,30}\s)?(?:Password|PIN|Passcode|password|passcode)\s*:?\s*<")


def _js_wrapper_masks(ctx: Context, path: str, module: str) -> Optional[bool]:
    """For a project component that wraps TextInput (imported from `module`, a relative path): whether its
    source mentions secureTextEntry. None when it isn't such a wrapper."""
    source = _js_module_file(ctx, path, module)
    text = ctx.code(source) if source is not None else None
    return None if text is None or "<TextInput" not in text else "secureTextEntry" in text


def _js_unmasked_field(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("TextInput", "Input")):
        if not _FIELD_SECRET.search(code):
            continue
        local = {n: module for n, (module, _imp) in rn.imports(code).items()
                 if module.startswith(".") and n[:1].isupper()}
        names = sorted({"TextInput"} | set(local))
        for el in rn.jsx_elements(code, blank, names):
            if el.spread or "secureTextEntry" in el.props:
                continue
            props = el.props
            texts = [props[k].text(code) for k in ("placeholder", "label", "accessibilityLabel", "testID", "nativeID")
                     if k in props]
            kinds = [props[k].text(code).strip("{}'\" ") for k in ("textContentType", "autoComplete")
                     if k in props]
            values = [props[k].text(code) for k in ("value", "onChangeText") if k in props and props[k].kind == "expr"]
            secret = any(_JSX_SECRET_TYPE.match(k) for k in kinds) \
                or any(_FIELD_SECRET.search(t) for t in texts) \
                or any(_FIELD_SECRET.search(v) for v in values) \
                or bool(_JSX_LABEL_BEFORE.search(code[max(0, el.start - 200):el.start]))
            if not secret or any(re.fullmatch(r"(?i)(?:username|email|text|none|oneTimeCode)", k) for k in kinds):
                continue
            if el.name != "TextInput":
                masks = _js_wrapper_masks(ctx, path, local.get(el.name, ""))
                if masks is None or masks:
                    continue                  # a library input, or a wrapper that handles masking
            yield _hit_at(ctx, path, code, el.start, "A password or PIN `TextInput` has no `secureTextEntry`, so it "
                                                     "shows what's typed.", blank)


# ---------------------------------------------------------------------------- XPL-029 (JS)

_JS_WEBVIEW_SECRET = {"token", "password", "passwd", "secret", "session", "sessionid", "jwt", "accesstoken",
                      "authtoken", "refreshtoken", "cookie", "credentials", "apikey"}


def _js_webview_dom_secret(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("injectedJavaScript", "injectJavaScript")):
        spans: List[Tuple[int, int]] = []
        for el in rn.jsx_elements(code, blank, ["WebView"]):
            for name in ("injectedJavaScript", "injectedJavaScriptBeforeContentLoaded"):
                prop = el.props.get(name)
                if prop is not None and prop.kind == "expr":
                    spans.append((prop.start, prop.end))
        for m in re.finditer(r"\binjectJavaScript\s*\(", blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            spans.append((m.end(), min(close, m.end() + 3000)))
        for m in re.finditer(r"\b(?:const|let|var)\s+(\w*(?:[Ss]cript|JS|Js))\s*=\s*", blank):
            if re.search(r"\b(?:injectedJavaScript\w*\s*=\s*\{\s*|injectJavaScript\s*\(\s*)" + re.escape(m.group(1))
                         + r"\b", blank):
                end = blank.find(";", m.end(), m.end() + 3000)
                spans.append((m.end(), end if end > 0 else min(len(blank), m.end() + 3000)))
        seen: Set[int] = set()
        for start, end in spans:
            region = code[start:end]
            exprs = " ".join(next(x for x in g.groups() if x is not None) for g in INTERP.finditer(region))
            exprs += " " + " ".join(re.findall(r"\+\s*([A-Za-z_$][\w$.]*)", blank[start:end]))
            found = sorted(_words_of(exprs) & _JS_WEBVIEW_SECRET)
            line = ctx.line_of(code, start)
            if found and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, start, f"`{found[0]}` is written into the WebView's page script, "
                                                      "where any script on the page can read it.", blank)


# ---------------------------------------------------------------------------- XPL-032 (JS)

_JS_NOTIF_CALL = re.compile(r"\b(?:displayNotification|scheduleNotificationAsync|presentNotificationAsync|"
                            r"createTriggerNotification|localNotification|presentLocalNotification)\s*\(")
_JS_NOTIF_PRIVATE = re.compile(r"\bvisibility\s*:\s*(?:[\w.]*\.)?(?:PRIVATE|SECRET)\b|"
                               r"lockscreenVisibility\s*:\s*(?:[\w.]*\.)?(?:PRIVATE|SECRET)\b")


def _js_notification_secret(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("Notification",)):
        for m in _JS_NOTIF_CALL.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            if close - m.end() > 3000:
                continue
            region_code, region_blank = code[m.end():close], blank[m.end():close]
            if _JS_NOTIF_PRIVATE.search(region_blank):
                continue
            texts = []
            for k in re.finditer(r"\b(?:body|title|subtitle|message|bigText)\s*:\s*", region_blank):
                stop = re.search(r",\s*[A-Za-z_$][\w$]*\s*:|\}", region_blank[k.end():])
                end = k.end() + (stop.start() if stop else 200)
                texts.append((region_code[k.end():end], region_blank[k.end():end]))
            found = sorted(set().union(*(_notif_found(c, b) for c, b in texts)) if texts else set())
            if found:
                yield _hit_at(ctx, path, code, m.start(), f"A notification shows `{found[0]}`, which appears on the "
                                                          "lock screen; set its visibility to private.", blank)


# ---------------------------------------------------------------------------- XPL-044 (JS)

_JS_FILE_WRITE = re.compile(r"\b(?:RNFS|FileSystem|RNFetchBlob\s*\.\s*fs|ReactNativeBlobUtil\s*\.\s*fs|fs)\s*\.\s*"
                            r"(writeFile|appendFile|writeAsStringAsync|write)\s*\(|\bnew\s+File\s*\([^)]{0,200}\)\s*\.\s*"
                            r"(write)\s*\(")
_FILE_SECRET = {"password", "passwd", "passcode", "token", "secret", "mnemonic", "seedphrase", "privatekey",
                "accesstoken", "refreshtoken", "apikey", "credentials", "pin"}


def _js_file_writes(code: str, blank: str) -> Iterator[Tuple[int, int]]:
    """(opening parenthesis, end) of each call that writes to a file with an RN file library."""
    if not any(mod in code for mod in ("react-native-fs", "expo-file-system", "rn-fetch-blob",
                                       "react-native-blob-util")):
        return
    for m in _JS_FILE_WRITE.finditer(blank):
        paren = blank.find("(", m.end() - 1)
        end = bracket_match(blank, paren, "(", ")")
        if end - paren <= 2000:
            yield paren, end


def _js_plaintext_secret_file(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("writeFile", "appendFile", "writeAsStringAsync", ".write(")):
        for paren, _end in _js_file_writes(code, blank):
            args = rn.call_args(blank, paren)
            if not args:
                continue
            region_blank = _PIN_BLOCK.sub("", blank[args[0][0]:args[-1][1]])
            found = sorted((_words_of(region_blank) | _words_of(_js_literals(code[args[0][0]:args[0][1]])))
                           & _FILE_SECRET)
            if not found or re.search(r"(?i)encrypt|cipher|seal", region_blank):
                continue
            yield _hit_at(ctx, path, code, paren, f"A `{found[0]}` is written to a file in plain text.", blank)


# ---------------------------------------------------------------------------- XPL-031 (JS)

JS_REALM_SCHEMA_PROP = re.compile(r"\b([A-Za-z_$][\w$]*)\s*:\s*(?:['\"]string\??['\"]|\{\s*type\s*:\s*['\"]string['\"])")
JS_CREATE_TABLE = re.compile(r"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?(\w+)[`\"\]]?\s*\(([^;`'\"]{0,2000})\)")
_DB_SECRET_COL = {"password", "passwd", "passcode", "pin", "token", "accesstoken", "refreshtoken", "authtoken",
                  "secret", "privatekey", "mnemonic", "apikey", "sessiontoken", "cardnumber"}


def _js_db_plain_credentials(ctx: Context) -> Iterable[Hit]:
    deps = rn.package_deps(ctx)
    encrypted_sqlite = any("sqlcipher" in d for d in deps)
    for path, code, blank in _js_sources(ctx, ("realm", "Realm", "CREATE TABLE", "create table")):
        if "realm" in code and re.search(r"['\"]realm['\"]|@realm/react", code) and "encryptionKey" not in code:
            done = 0                          # end of the text already read (schemas don't nest)
            for m in re.finditer(r"\bproperties\s*:\s*\{", blank):
                close = bracket_match(blank, m.end() - 1, "{", "}")
                start, done = max(m.end(), done), max(done, min(close, m.end() + 3000))
                for p in JS_REALM_SCHEMA_PROP.finditer(code, start, done):
                    name = p.group(1)
                    if (_identifier_words(name) | {name.lower()}) & _DB_SECRET_COL and blank[p.start()] != " " \
                            and not _PIN_BLOCK.match(name):
                        yield _hit_at(ctx, path, code, p.start(), f"Realm property `{name}` is stored in an "
                                                                  "unencrypted Realm file.", blank)
        if encrypted_sqlite or re.search(r"(?i)PRAGMA\s+key|encryptionKey|SQLCipher", code):
            continue
        if not re.search(r"react-native-sqlite-storage|expo-sqlite|@op-engineering/op-sqlite|react-native-quick-sqlite|"
                         r"react-native-sqlite-2|@nozbe/watermelondb", code):
            continue
        for t in JS_CREATE_TABLE.finditer(code):
            for col in re.split(r",", t.group(2)):
                cm = re.match(r"\s*[`\"\[]?(\w+)[`\"\]]?\s+(?:TEXT|VARCHAR|CHAR|BLOB|STRING)", col, re.IGNORECASE)
                if cm and (_identifier_words(cm.group(1)) | {cm.group(1).lower()}) & _DB_SECRET_COL \
                        and not _PIN_BLOCK.match(cm.group(1)):
                    yield _hit_at(ctx, path, code, t.start(), f"Column `{cm.group(1)}` of `{t.group(1)}` is stored "
                                                              "in a plain SQLite file.", blank)
                    break
