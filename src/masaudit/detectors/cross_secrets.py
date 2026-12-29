# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: secrets, keys, and credentials written in the source, and hidden characters in it."""

from __future__ import annotations

import base64
import itertools
import os
import re
from collections import Counter
from typing import Dict, Iterable, Iterator, List, Optional, Pattern, Set, Tuple

from masaudit import lexer, safety
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    APPLE, CODE, DART, JS, JVM, _DART_LITERAL_BYTES, _JS_ENC_PARSE, _LITERAL_BYTES, _args_of, _enclosing_function,
    _files_with, _hit_at, _hit_scope, _identifier_words, _js_crypto_sources, _js_hits, _js_test_path,
    _literal_arg_callers, _mask_literals, _param_index, _rn_js_set, _scan, _string_constant, _test_file, _var_is_literal, _words_of,
)
from masaudit.detectors.secret_formats import looks_secret, secret_name
from masaudit.model import Rule
from masaudit.textscan import bracket_match, holds_any, text_memo


# ---------------------------------------------------------------------------- React Native: __DEV__

def _placeholder(value: str) -> bool:
    v = value.upper()
    return "EXAMPLE" in v or bool(re.search(r"(.)\1{7,}", value))


# ---------------------------------------------------------------------------- XPL-001

# A PEM header alone is how code strips or assembles a PEM; a key needs base64 body after it, in the
# same literal or a concatenated one.
PEM_WITH_BODY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"(?:\\[nr]|[ \t\r\n]|\"[ \t\r\n]*\+[ \t\r\n]*@?\"|\"\"\")*[A-Za-z0-9+/]{32}"
)
RESTRICTED: List[Tuple[Pattern[str], str]] = [
    (PEM_WITH_BODY, "A private key is embedded in the code."),
    (re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
     "An AWS access key ID; its secret key is usually stored next to it."),
    (re.compile(r"(?<![\w-])sk-[A-Za-z0-9_\-]{20,}"),
     "This looks like a model-provider API key (`sk-…`), which is billed to you per use."),
    (re.compile(r"(?<![\w])[sr]k_live_[0-9A-Za-z]{20,}"),
     "A live Stripe secret or restricted key; it can move money on your account."),
    # The live format only: a `sandbox-sq0cs…` secret reaches test data, like Stripe's `sk_test_`.
    (re.compile(r"(?<![\w-])sq0csp-(?=[A-Za-z_\-]*\d)[0-9A-Za-z_\-]{20,}"),
     "A Square application secret; with it, someone can act as your app and reach your sellers' accounts."),
    (re.compile(r"(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
     "A GitHub token; it can read or change your repositories."),
    (re.compile(r"(?<![\w])xox[baprs]-[A-Za-z0-9-]{10,}"),
     "A Slack token; it can read or post to your workspace."),
    (re.compile(r"(?<![\w])glpat-(?=[A-Za-z_\-]*\d)[A-Za-z0-9_\-]{20,100}"),
     "A GitLab token; it can read or change your repositories."),
    (re.compile(r"(?<![\w.])SG\.[A-Za-z0-9_\-]{16,64}\.[A-Za-z0-9_\-]{16,100}"),
     "A SendGrid key; it can send email as you."),
    (re.compile(r"(?<![\w])sb_secret_[A-Za-z0-9_\-]{20,100}"),
     "A Supabase secret key; it passes every row-level security rule, so it can read and change all your data."),
    (re.compile(r"(?<![\w])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"), "An npm token; it can publish or read your packages."),
    (re.compile(r"(?<![\w])shp(?:at|ss|ca)_[a-fA-F0-9]{32}(?![A-Za-z0-9])"),
     "A Shopify token; it can read or change your store."),
]
# A JSON Web Token; Supabase's own say in the payload which role they give.
_JWT = re.compile(r"(?<![\w.-])eyJ[A-Za-z0-9_\-]{10,200}\.(eyJ[A-Za-z0-9_\-]{10,1000})\.[A-Za-z0-9_\-]{20,200}")
_DATABASE_URL = re.compile(r"\b(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|rediss?|amqps?)://"
                           r"([^\s:/@'\"`${}<>]{0,64}):([^\s:/@'\"`${}<>]{6,128})@([\w.-]{1,253})")
_SECRET_WORDS = ("PRIVATE KEY", "AKIA", "ASIA", "sk-", "k_live_", "sq0csp-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
                 "github_pat_", "xox", "glpat-", "SG.", "sb_secret_", "npm_", "shpat_", "shpss_", "shpca_", "eyJ",
                 "mongodb", "postgres", "mysql://", "mariadb://", "redis", "amqp")


def _service_role(token: str) -> bool:
    """Does this Supabase JWT carry the service_role? Its sibling, the anon key, is meant to ship."""
    try:
        payload = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except ValueError:
        return False
    return re.search(rb'"role"\s*:\s*"service_role"', payload) is not None


def _more_secrets(code: str) -> Iterator[Tuple[int, str, str]]:
    """(offset, value, message) for the secrets a format alone doesn't show."""
    for m in _JWT.finditer(code) if "eyJ" in code else ():
        if _service_role(m.group(1)):
            yield m.start(), m.group(0), ("A Supabase service_role key; it passes every row-level security rule, so it can "
                                          "read and change all your data.")
    for m in _DATABASE_URL.finditer(code) if "://" in code else ():
        password, host = m.group(3), m.group(4).lower()
        local = host in ("localhost", "host", "db") or re.match(r"(?:127|10|192\.168)\.", host)
        if not local and "example" not in host and not _FAKE_VALUE.match(password) \
                and not re.fullmatch(r"(?i)(?:my|the|db)?_?pass(?:word)?\d{0,3}|\*+|x+", password):
            yield m.start(), password, "A database address with its password; anyone with the app can open the database."


# Files that ship as they are: an iOS property list, and what sits in an app's assets, raw, or resources folder.
_BUNDLED_TEXT = (".json", ".xml", ".properties", ".yml", ".yaml", ".toml")
_PUBSPEC_ENV = re.compile(r"(?m)^[ \t]*-[ \t]*[\"']?([\w./-]{0,200}\.env[\w.-]{0,40})[\"']?[ \t]*(?:#.*)?$")


def _bundled_config(ctx: Context) -> List[str]:
    """Configuration that ends up inside the app: Info.plist and other property lists, JSON and the like in assets or
    res/raw, an .xcconfig whose values a property list pulls in, and a dotenv file a Flutter pubspec lists as an asset."""
    out = [p for p in ctx.files(".plist") if not p.endswith("GoogleService-Info.plist")]
    out += [p for p in ctx.files(*_BUNDLED_TEXT) if _SHIPPED_DIR.search("/" + p) and not _LOTTIE.search(p)]
    configs = ctx.files(".xcconfig")
    if configs:
        used = {name for p in ctx.files(".plist") for name in re.findall(r"\$\((\w{1,80})\)", ctx.text(p) or "")}
        out += [p for p in configs if used and any(name in used for name in re.findall(r"(?m)^\s*(\w{1,80})", ctx.text(p) or ""))]
    names = set(ctx.project.files)
    for spec in ctx.files(name="pubspec.yaml"):
        folder = spec.rpartition("/")[0]
        for m in _PUBSPEC_ENV.finditer(ctx.text(spec) or ""):
            path = f"{folder}/{m.group(1)}" if folder else m.group(1)
            if path in names and not re.search(r"(?i)example|sample|template", path):
                out.append(path)
    return out


_LOTTIE = re.compile(r"(?i)/(?:lottie|animations?)/")


def _android_value_resources(ctx: Context) -> List[str]:
    """res/values*/**.xml: where a token gets pasted as a string resource, out of reach of a code scan."""
    return [p for p in ctx.files(".xml") if re.search(r"/res/values[\w-]*/", "/" + p)]


@detector("xpl_restricted_secret")
def restricted_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    paths = ctx.files(*CODE) + _android_value_resources(ctx) + _rn_secret_files(ctx, config=True) + _bundled_config(ctx)
    for path in dict.fromkeys(paths):
        if not holds_any(ctx, path, _SECRET_WORDS):
            continue
        code = ctx.code(path, keep_strings=True) or ""
        if path.endswith(".xcconfig"):
            code = re.sub(r"//[^\n]*", "", code)
        seen: Set[int] = set()
        for at, value, message in _more_secrets(code):
            line = ctx.line_of(code, at)
            if line not in seen and not _placeholder(value):
                seen.add(line)
                yield Hit(path, line, safety.mask_value(ctx.snippet(path, line), value), message, _hit_scope(ctx, path, at))
        for regex, message in RESTRICTED:
            for m in regex.finditer(code):
                if _placeholder(m.group(0)[-32:] if m.group(0).startswith("-----") else m.group(0)):
                    continue
                line = ctx.line_of(code, m.start())
                if line in seen:
                    continue
                seen.add(line)
                snippet = ctx.snippet(path, line)
                if not m.group(0).startswith("-----"):      # a PEM header line is not itself secret
                    snippet = safety.mask_value(snippet, m.group(0))
                yield Hit(path, line, snippet, message, _hit_scope(ctx, path, m.start()))


# ---------------------------------------------------------------------------- XPL-002

GOOGLE_KEY = re.compile(r"(?<![\w-])AIza[0-9A-Za-z_\-]{35}(?![\w-])")


@detector("xpl_google_api_key")
def google_api_key(ctx: Context, rule: Rule) -> Iterable[Hit]:
    msg = ("A Google API key. Maps and Firebase keys ship by design; if this one calls a paid API "
           "such as Gemini, it's a restricted key and belongs behind your backend.")
    for hit in _scan(ctx, [(GOOGLE_KEY, msg)], prefilter=("AIza",), mask_group=0):
        yield hit
    if rn.is_react_native(ctx):
        for hit in _scan(ctx, [(GOOGLE_KEY, msg)], suffixes=JS, prefilter=("AIza",), mask_group=0):
            if hit.path in _rn_js_set(ctx):
                yield hit


# ---------------------------------------------------------------------------- XPL-003

SECRET_ASSIGN = re.compile(
    r"\b(k?(?:client|api|app|consumer)[_\-]?secret)\b[\"']?"
    r"(?:\s*:\s*[A-Za-z_][\w.]*[?!]?)?"            # optional type annotation (Swift/Kotlin)
    r"\s*(?:=|:|\bto\b)\s*@?(?:\"([^\"\n]{8,})\"|'([^'\n]{8,})')",    # Dart also quotes with '...'
    re.IGNORECASE,
)
_FAKE_VALUE = re.compile(r"(?i)^(?:fake|dummy|test|mock|sample|example|changeme|secret$|your|replace|change|"
                         r"placeholder|todo|insert|xxx|none|null|redacted)")


def _real_secret_value(value: str, key: str = "") -> bool:
    v = value.strip()
    if any(s in v for s in ("${", "$(", "{{", "%", "<", "\\(")) or re.search(r"\$[A-Za-z_]", v):
        return False                                # an interpolated or formatted value
    if _FAKE_VALUE.match(v):
        return False
    if re.fullmatch(r"[a-z]+(?:[_.\-][a-z]+)*", v) or re.fullmatch(r"[A-Z]+(?:_[A-Z]+)*", v):
        return False                                # a key name such as "client_secret", not a value
    if re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]*)+", v):
        return False                                # a camelCase key name such as "clientSecret"
    norm = re.sub(r"[_\-]", "", v).lower()
    if key and norm == re.sub(r"[_\-]", "", key).lower().lstrip("k"):
        return False
    return not _placeholder(v)


# `const val DB_PASSWORD = "Sup3rS3cret!"`: a declaration whose name ends in the word, and a value that looks made
# up to be hard to guess. A name alone isn't enough: most strings beside `password` are labels, keys and hints.
PASSWORD_ASSIGN = re.compile(
    r"\b(?:val|var|let|const|final|String|string)\s{1,8}(\w{0,60}(?:password|passwd|passphrase|PASSWORD|PASSWD|PASSPHRASE|"
    r"Password|Passwd|Passphrase))\s{0,8}(?::\s{0,8}String\??\s{0,8})?=\s{0,8}@?(?:\"([^\"\s]{8,200})\"|'([^'\s]{8,200})')")


def _strong_password(value: str) -> bool:
    """At least three of: lower case, upper case, a digit, a symbol. And not a sample that says what it is."""
    kinds = sum(bool(re.search(rx, value)) for rx in ("[a-z]", "[A-Z]", "[0-9]", r"[^\w]"))
    return kinds >= 3 and not re.search(r"(?i)pass|test|demo|sample|qwerty|://|^[\w.+-]+@\w|^\W*[a-z]+(?:[-_.][a-z]+)+\W*$", value)


def _inside_json_literal(code: str, blank: str, key_start: int) -> bool:
    """`"{\"clientSecret\": …}"` written inside a string literal: test data or a request body. The quote
    before the key is then itself string content, which the blanked copy hides."""
    i = key_start - 1
    return i >= 0 and code[i] in "\"'" and blank[i] not in "\"'"


@detector("xpl_secret_assignment")
def secret_assignment(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE):
        raw = ctx.text(path)
        low = ctx.lower(path) or ""
        if raw is None or not ("secret" in low or "passw" in low or "passphrase" in low):
            continue
        code = ctx.code(path, keep_strings=True) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        found = [m for m in PASSWORD_ASSIGN.finditer(code) if _strong_password(m.group(2) or m.group(3))]
        for m in itertools.chain(SECRET_ASSIGN.finditer(code), found):
            value = m.group(2) or m.group(3)
            if not _real_secret_value(value, m.group(1)) or _inside_json_literal(code, blank, m.start(1)):
                continue
            line = ctx.line_of(code, m.start())
            if line in seen:
                continue
            seen.add(line)
            yield Hit(path, line, safety.mask_value(ctx.snippet(path, line), value),
                      f"`{m.group(1)}` is set to a literal value, so it ships inside the app.",
                      _hit_scope(ctx, path, m.start()))
    yield from _c_define_secrets(ctx)
    yield from _gradle_secrets(ctx)
    yield from _js_secret_assignment(ctx)


# `buildConfigField("String", "CLIENT_SECRET", "\"q8Zt…\"")` (Kotlin), `buildConfigField 'String', 'X', '"q8Zt…"'`
# (Groovy), and `resValue("string", "client_secret", "q8Zt…")`: the value is compiled into the app.
_GRADLE_VALUE = re.compile(r"\b(?:buildConfigField\s*\(?\s*[\"']String[\"']|resValue\s*\(?\s*[\"']string[\"'])\s*,\s*"
                           r"[\"'](\w{1,80})[\"']\s*,\s*(?:\"\\\"([^\"\\\n]{1,400})\\\"\"|'\"([^\"'\n]{1,400})\"'"
                           r"|[\"']([^\"'\\\n]{1,400})[\"'])")


def _gradle_values(ctx: Context) -> Iterator[Tuple[str, str, int, str, str]]:
    """(path, code, offset, name, value) for each literal a Gradle file compiles into the app."""
    for path in ctx.files(".gradle", ".kts"):
        if not holds_any(ctx, path, ("buildConfigField", "resValue")):
            continue
        code = ctx.code(path, keep_strings=True) or ""
        for m in _GRADLE_VALUE.finditer(code):
            yield path, code, m.start(), m.group(1), m.group(2) or m.group(3) or m.group(4)


def _gradle_secrets(ctx: Context) -> Iterable[Hit]:
    for path, code, at, name, value in _gradle_values(ctx):
        if secret_name(name) and looks_secret(value) and _real_secret_value(value, name):
            line = ctx.line_of(code, at)
            yield Hit(path, line, safety.mask_value(ctx.snippet(path, line), value),
                      f"`{name}` is set to a literal value and compiled into the app.", _hit_scope(ctx, path, at))


# C and Objective-C: `#define VENDORKEY "olsdfgad;lh"`.
C_DEFINE_SECRET = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w*(?:SECRET|PASSWORD|PASSWD|PASSPHRASE|KEY|Secret|Password|"
                             r"Passphrase|Key))[ \t]+@?\"([^\"\s]{6,})\"")
# A define that names a key's location or label, not the key.
_DEFINE_LABEL = {"name", "file", "filename", "path", "url", "uri", "tag", "id", "pref", "prefs", "notification",
                 "defaults", "header", "field", "param", "column", "table", "dir", "ext", "type", "attr", "attribute",
                 "keychain", "service", "account", "label", "length", "len", "size", "public"}


def _c_define_secrets(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, (".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".h", ".hpp"), ("define",)):
        for m in C_DEFINE_SECRET.finditer(code):
            name, value = m.group(1), m.group(2)
            if _identifier_words(name) & _DEFINE_LABEL or not _real_secret_value(value, name) or \
                    re.search(r"\.[A-Za-z]{2,4}$|^[a-z]+://|/", value):
                continue
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, safety.mask_value(ctx.snippet(path, line), value),
                      f"`{name}` is defined as a literal value, so it ships inside the app.",
                      _hit_scope(ctx, path, m.start(), blank))


# ---------------------------------------------------------------------------- XPL-011

KEY_INLINE = re.compile(
    r"\bSecretKeySpec\(\s*(?:" + _LITERAL_BYTES
    + r"|(?:java\.util\.)?Base64\.(?:getDecoder\(\)\.decode|decode)\(\s*\"[^\"\n]+\")"
)
KEY_CALL_VAR = re.compile(r"\bSecretKeySpec\(\s*([A-Za-z_]\w*)\s*[,)]")
KEY_CALL_STRING_VAR = re.compile(
    r"\bSecretKeySpec\(\s*(?:[A-Za-z_][\w.]*\.)?([A-Za-z_]\w*)\s*\.\s*(?:toByteArray|getBytes|encodeToByteArray)\s*\("
)
SWIFT_KEY = re.compile(
    r"\bSymmetricKey\(\s*data:\s*(?:Data\(\s*\[|Data\(\s*\"|\"[^\"\n]*\"\s*\.data\(|\[|Array\(\s*\""
    r"|Data\(\s*base64Encoded:\s*\")"
    r"|\b(?:P256|P384|P521|Curve25519)\.(?:Signing|KeyAgreement)\.PrivateKey\(\s*rawRepresentation:\s*"
    r"(?:Data\(\s*(?:\[|\"|base64Encoded:\s*\")|\[)"
    r"|\bSecKeyCreateWithData\(\s*(?:Data\(\s*base64Encoded:\s*\"|\"[^\"\n]*\"\s*\.data\()"
)
SWIFT_KEY_VAR = re.compile(r"\bSymmetricKey\(\s*data:\s*(?:Data\(\s*)?([A-Za-z_]\w*)\s*(?:\.utf8|\.data\()")
# package:encrypt (Key.fromLength is all zeros; Key.fromSecureRandom is the safe one) and PointyCastle.
DART_KEY = re.compile(
    r"\bKey\s*\.\s*(?:from(?:Utf8|Base64|Base16)\s*\(\s*r?[\"']|fromLength\s*\()"
    r"|\bKey\s*\(\s*" + _DART_LITERAL_BYTES
    + r"|\bKeyParameter\s*\(\s*(?:" + _DART_LITERAL_BYTES + r"|utf8\.encode\s*\(\s*r?[\"'])"
)
_KEY_MSG = ("The encryption key is written in the code, so anyone who unpacks the app can read it "
            "and decrypt the data.")


# A key made from a variable: `SecKeyCreateWithData(privateKeyData as CFData, …)`,
# `P256.Signing.PrivateKey(rawRepresentation: privateKeyData)`, `SymmetricKey(data: keyData)`.
SWIFT_KEY_FROM_VAR = re.compile(
    r"\bSecKeyCreateWithData\(\s*([A-Za-z_]\w*)\s*(?:as\s+CFData\s*)?,"
    r"|\b(?:P256|P384|P521|Curve25519)\.(?:Signing|KeyAgreement)\.PrivateKey\(\s*rawRepresentation:\s*([A-Za-z_]\w*)\s*\)"
    r"|\bSymmetricKey\(\s*data:\s*([A-Za-z_]\w*)\s*\)")
# RNCryptor with a literal password: Swift `password: "…"`/`withPassword: "…"`, Objective-C `password:@"…"`.
RNCRYPTOR_PASSWORD = re.compile(r"\bRN(?:En|De)cryptor\b[^;\n]{0,200}?\b(?:withPassword|password)\s*:\s*@?\"([^\"\n]{4,})\"")


def _swift_literal_bytes(code: str, blank: str, name: Optional[str], idx: int, path: str, depth: int = 0) -> bool:
    """Is the Swift variable `name` a byte-array, base64, or string literal, directly or through
    `Data(otherName)`? Looked for in the function around `idx`, then in the file."""
    if not name or depth > 2:
        return False
    start, end, _head = _enclosing_function(blank, idx, path)
    decl = re.compile(r"\b(?:let|var)\s+" + re.escape(name) + r"\s*(?::\s*[\w\[\]]+)?\s*=\s*")
    m = decl.search(code, start, end) or text_memo(code, ("swift_decl", name), lambda: decl.search(code))
    if not m:
        return False
    init = code[m.end():m.end() + 200]
    if re.match(r"\[\s*(?:0x[0-9A-Fa-f]+|\d+)\s*,(?:\s*(?:0x[0-9A-Fa-f]+|\d+)\s*,){14}|Data\(\s*\[\s*(?:0x|\d)|"
                r"Data\(\s*base64Encoded:\s*\"|\"[^\"\n]{16,}\"\s*\.data\(|Data\(\s*\"[^\"\n]{16,}\"\.utf8", init):
        return True
    inner = re.match(r"Data\(\s*([A-Za-z_]\w*)\s*\)", init)
    return inner is not None and _swift_literal_bytes(code, blank, inner.group(1), m.start(), path, depth + 1)


# Calls that take a key or a database password, and which argument it is. Two shapes of the same call that mean
# something else are told apart by the literal: android.database's openOrCreateDatabase takes a factory there.
_KEY_ARGUMENTS: List[Tuple[Pattern[str], Tuple[str, ...], int, str]] = [
    (re.compile(r"\bSecretKeySpec\s*(?=\()"), JVM, 0, _KEY_MSG),
    (re.compile(r"\b(?:SupportOpenHelperFactory|SupportFactory)\s*(?=\()"), JVM, 0,
     "The SQLCipher database password is written in the code, so anyone who unpacks the app can open the database."),
    (re.compile(r"\bSQLiteDatabase\s*\.\s*(?:openOrCreateDatabase|openDatabase)\s*(?=\()"), JVM, 1,
     "The SQLCipher database password is written in the code, so anyone who unpacks the app can open the database."),
    (re.compile(r"\bmmkvWithID\s*(?=\()"), JVM, 2,
     "The MMKV encryption key is written in the code, so anyone who unpacks the app can decrypt the store."),
    (re.compile(r"\bAlgorithm\s*\.\s*HMAC(?:256|384|512)\s*(?=\()|\bKeys\s*\.\s*hmacShaKeyFor\s*(?=\()"), JVM, 0,
     "A JWT signing secret is written in the code; anyone who unpacks the app can forge tokens."),
    (re.compile(r"\bCCCrypt\s*(?=\()"), APPLE, 3, _KEY_MSG),
    (re.compile(r"\bCCHmac\s*(?=\()"), APPLE, 1, _KEY_MSG),
    (re.compile(r"\bSymmetricKey\s*(?=\()"), APPLE, 0, _KEY_MSG),
    (re.compile(r"\bKey\s*\.\s*from(?:Utf8|Base64|Base16)\s*(?=\()|\bHiveAesCipher\s*(?=\()"), DART, 0, _KEY_MSG),
]
_KEY_CALL_WORDS = ("SecretKeySpec", "SupportOpenHelperFactory", "SupportFactory", "openOrCreateDatabase", "openDatabase",
                   "mmkvWithID", "HMAC", "hmacShaKeyFor", "CCCrypt", "CCHmac", "SymmetricKey", "Key.from", "HiveAesCipher",
                   "encryptionKey")
_LITERAL_AT = re.compile(r"@?r?(?:\"([^\"\n]{4,200})\"|'([^'\n]{4,200})')")
# Words that wrap the key without changing whose it is: `"…".toByteArray(…)`, `Data("…".utf8)`, `[key UTF8String]`.
_KEY_WRAPPER = re.compile(r"^(?:[\s(\[&*]|data:|\b(?:char|void|const|unsigned|uint8_t|NSString)\b|\*|Data\s*\(|Array\s*\(|"
                          r"String\s*\(|utf8\s*\.\s*encode\s*\(|(?:net\.\w+\.\w+\.)?SQLiteDatabase\s*\.\s*getBytes\s*\()*")
_KEY_NAME = re.compile(r"((?:[A-Za-z_]\w{0,60}\s*\.\s*){0,3})([A-Za-z_]\w{0,80})\s*(\(?)")
_CONST_DECL = re.compile(r"\b(?:const\s+val|val|static\s+let|let|final|String|const)\s+(?:String\s+)?([A-Za-z_]\w{0,80})\s*"
                         r"(?::\s*String\s*)?=\s*@?r?(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})')\s*(?:;|,|$)", re.MULTILINE)
_BYTES_AFTER = {"toByteArray", "getBytes", "encodeToByteArray", "utf8", "data", "toCharArray", "UTF8String", "bytes"}


def _project_constants(ctx: Context) -> Dict[str, Optional[str]]:
    """The text of each string constant declared once in the shipped code, or None when several files declare the name.
    Only a file that declares a name with "key", "secret", "pass", or "salt" in it is read."""
    def build() -> Dict[str, Optional[str]]:
        table: Dict[str, Optional[str]] = {}
        for path in ctx.files(".kt", ".java", ".swift", ".dart"):
            low = ctx.lower(path) or ""
            if _test_file(ctx, path) or not any(w in low for w in ("key", "secret", "pass")):
                continue
            for m in _CONST_DECL.finditer(ctx.code(path) or ""):
                name = m.group(1)
                table[name] = None if name in table else m.group(2) or m.group(3)
        for _path, _code, _at, name, value in _gradle_values(ctx):
            table[name] = value if table.get(name, value) == value else None
        return table
    return ctx.memo("xpl011:constants", build)


_EXPRESSION_BODY = re.compile(r"\bfun\s[^\n{}]{0,300}\)\s*(?::\s*[\w.<>?]{1,80}\s*)?=(?!=)")


def _is_parameter(blank: str, idx: int, path: str, name: str) -> bool:
    """Is `name` a parameter of the function around `idx`, so the caller decides its value?"""
    if _param_index(_enclosing_function(blank, idx, path)[2], name) >= 0:
        return True
    line = blank.rfind("\n", 0, blank.rfind("\n", 0, idx) if blank.rfind("\n", 0, idx) > 0 else 0) + 1
    heads = list(_EXPRESSION_BODY.finditer(blank, max(line, idx - 600), idx))
    return bool(heads) and _param_index(heads[-1].group(0).rstrip("= \n"), name) >= 0


def _made_up(value: Optional[str], shortest: int = 4) -> bool:
    """A value that could be a real key: long enough, not interpolated, and not a sample."""
    return bool(value) and len(value or "") >= shortest and "$" not in (value or "") and "\\(" not in (value or "") \
        and not _FAKE_VALUE.match(value or "") and not _placeholder(value or "")


def _literal_key(ctx: Context, path: str, code: str, blank: str, start: int, end: int) -> bool:
    """Is the argument at [start, end) a string written in the code: a literal, a constant of this file, or a
    constant of another one (`Constants.AES_KEY`)?"""
    text = code[start:min(end, start + 400)].strip()
    text = text[_KEY_WRAPPER.match(text).end():]                       # type: ignore[union-attr]
    literal = _LITERAL_AT.match(text)
    if literal:
        return _made_up(literal.group(1) or literal.group(2))
    m = _KEY_NAME.match(text)
    if not m:
        return False
    names = [w for w in re.split(r"[\s.]+", m.group(1)) if w] + [m.group(2)]
    if m.group(3) and names[-1] not in _BYTES_AFTER:
        return False                                                  # some other call makes the key
    while len(names) > 1 and names[-1] in _BYTES_AFTER:
        names.pop()
    if len(names) > 1 and not names[-2][:1].isupper():
        return False                                                  # a field of an object: `config.key`
    here = text_memo(code, ("xpl011:decls",), lambda: Counter(d.group(1) for d in _CONST_DECL.finditer(code)))
    if len(names) == 1:
        if here[names[0]] != 1 or _is_parameter(blank, start, path, names[0]):
            return False                                              # reassigned, or the caller's value
        return _made_up(text_memo(code, ("xpl011:values",), lambda: {d.group(1): d.group(2) or d.group(3)
                                                                  for d in _CONST_DECL.finditer(code)}).get(names[0]), 8)
    return _made_up(_project_constants(ctx).get(names[-1]), 8)


# A named argument: sqflite_sqlcipher's `openDatabase(…, password: '…')`, Realm's `encryptionKey: …`.
_KEY_NAMED = re.compile(r"\bopenDatabase\s*\([^;]{0,400}?\bpassword\s*:\s*|\bencryptionKey\s*:\s*")


def _keys_in_arguments(ctx: Context) -> Iterator[Hit]:
    for path, code, blank in _files_with(ctx, CODE, _KEY_CALL_WORDS):
        if _test_file(ctx, path):
            continue
        for call, suffixes, index, message in _KEY_ARGUMENTS:
            if not path.endswith(suffixes):
                continue
            for m in call.finditer(blank):
                args = _args_of(blank, m.end())
                if len(args) > index and _literal_key(ctx, path, code, blank, *args[index]):
                    yield _hit_at(ctx, path, code, m.start(), message, blank, mask=True)
        for m in _KEY_NAMED.finditer(blank) if path.endswith((".dart", ".swift", ".m", ".mm")) else ():
            if _literal_key(ctx, path, code, blank, m.end(), m.end() + 300):
                yield _hit_at(ctx, path, code, m.start(), "The database's encryption key is written in the code, so anyone "
                                                          "who unpacks the app can open it.", blank, mask=True)


@detector("xpl_hardcoded_key")
def hardcoded_key(ctx: Context, rule: Rule) -> Iterable[Hit]:
    seen: Set[Tuple[str, int]] = set()
    for hit in itertools.chain(_known_key_calls(ctx), _keys_in_arguments(ctx)):
        if (hit.path, hit.line) not in seen:
            seen.add((hit.path, hit.line))
            yield hit


def _known_key_calls(ctx: Context) -> Iterable[Hit]:
    for path in ctx.files(*JVM):
        raw = ctx.text(path) or ""
        if "SecretKeySpec" not in raw:
            continue
        code = ctx.code(path, keep_strings=True) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        for regex, check in ((KEY_INLINE, None), (KEY_CALL_VAR, _var_is_literal),
                             (KEY_CALL_STRING_VAR, _string_constant)):
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if line in seen or (check is not None and not check(code, m.group(1), m.start(), path, blank)):
                    continue
                if check is _string_constant and _is_parameter(blank, m.start(), path, m.group(1)):
                    continue
                seen.add(line)
                yield Hit(path, line, _mask_literals(ctx.snippet(path, line)), _KEY_MSG,
                          _hit_scope(ctx, path, m.start(), blank))
        for m in KEY_CALL_VAR.finditer(code):
            for call in _literal_arg_callers(code, blank, m.group(1), m.start(), path):
                line = ctx.line_of(code, call)
                if line not in seen:
                    seen.add(line)
                    yield Hit(path, line, _mask_literals(ctx.snippet(path, line)),
                              _KEY_MSG[:-1] + ": it reaches `SecretKeySpec` through a helper in this file.",
                              _hit_scope(ctx, path, call, blank))
    for path in ctx.files(".swift"):
        raw = ctx.text(path) or ""
        if not any(p in raw for p in ("SymmetricKey", "PrivateKey(", "SecKeyCreateWithData")):
            continue
        code = ctx.code(path, keep_strings=True) or ""
        seen = set()
        for m in SWIFT_KEY.finditer(code):
            line = ctx.line_of(code, m.start())
            seen.add(line)
            yield Hit(path, line, _mask_literals(ctx.snippet(path, line)), _KEY_MSG, _hit_scope(ctx, path, m.start()))
        for m in SWIFT_KEY_VAR.finditer(code):
            line = ctx.line_of(code, m.start())
            if line not in seen and _string_constant(code, m.group(1)):
                seen.add(line)
                yield Hit(path, line, _mask_literals(ctx.snippet(path, line)), _KEY_MSG,
                          _hit_scope(ctx, path, m.start()))
        blank = ctx.code(path, keep_strings=False) or ""
        for m in SWIFT_KEY_FROM_VAR.finditer(code):
            line = ctx.line_of(code, m.start())
            name = m.group(1) or m.group(2) or m.group(3)
            if line in seen or not _swift_literal_bytes(code, blank, name, m.start(), path):
                continue
            if m.group(0).startswith("SecKey"):
                start, end, _head = _enclosing_function(blank, m.start(), path)
                if "kSecAttrKeyClassPrivate" not in code[start:end]:
                    continue                  # a public key ships by design
            seen.add(line)
            yield Hit(path, line, _mask_literals(ctx.snippet(path, line)), _KEY_MSG,
                      _hit_scope(ctx, path, m.start(), blank))
    for path, code, blank in _files_with(ctx, APPLE, ("RNEncryptor", "RNDecryptor", "RNCryptor")):
        for m in RNCRYPTOR_PASSWORD.finditer(code):
            value = m.group(1)                # `$` is not interpolation in Swift or Objective-C strings
            if "\\(" not in value and not _FAKE_VALUE.match(value) and not _placeholder(value):
                yield _hit_at(ctx, path, code, m.start(), "RNCryptor encrypts with a password written in the code, "
                                                          "so anyone who unpacks the app can decrypt the data.",
                              blank, mask=True)
    for path in ctx.files(*DART):
        raw = ctx.text(path) or ""
        if "Key" not in raw:
            continue
        code = ctx.code(path, keep_strings=True) or ""
        seen = set()
        for m in DART_KEY.finditer(code):
            line = ctx.line_of(code, m.start())
            if line not in seen:
                seen.add(line)
                yield Hit(path, line, _mask_literals(ctx.snippet(path, line)), _KEY_MSG,
                          _hit_scope(ctx, path, m.start()))
    yield from _js_hardcoded_key(ctx)


# ---------------------------------------------------------------------------- XPL-019

PEM_PRIVATE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_SHIPPED_DIR = re.compile(r"/(?:assets|res/raw|resources|Resources|raw)/")
KEYSTORE_LOAD = re.compile(r"\.\s*load\s*\(\s*[^;\n]{0,160}?(?:assets|open|resources|openRawResource|"
                           r"getResourceAsStream)[^;\n]{0,160}?,\s*\"([^\"\n]+)\"\s*\.\s*toCharArray\s*\(")
P12_IMPORT = re.compile(r"\bkSecImportExportPassphrase\b[^\n:]{0,20}:\s*@?\"([^\"\n]+)\"")
DART_CLIENT_CERT = re.compile(r"\.\s*(?:useCertificateChain(?:Bytes)?|usePrivateKey(?:Bytes)?|setClientAuthorities"
                              r"(?:Bytes)?)\s*\([^;]*?\bpassword\s*:\s*r?[\"']([^\"'\n]+)[\"']")


def _shipped_key_files(ctx: Context) -> List[str]:
    """Names (never contents) of .pem and .key files in shipped resource folders; safety.walk skips them."""
    return [rel for rel in ctx.all_names()
            if rel.lower().endswith((".pem", ".key")) and _SHIPPED_DIR.search("/" + rel)][:200]


@detector("xpl_bundled_private_key")
def bundled_private_key(ctx: Context, rule: Rule) -> Iterable[Hit]:
    from masaudit import safety
    # (a) a PEM private key in a shipped text file (XPL-001 reports one inside source code).
    for path in ctx.files():
        if path.endswith(CODE + (".gradle", ".kts", ".toml", ".properties", ".pro")) or "/.github/" in "/" + path:
            continue
        if not (_SHIPPED_DIR.search("/" + path) or re.search(r"/src/\w+/(?:res|assets)/", "/" + path)
                or path.endswith((".plist", ".strings"))):
            continue                          # only files that end up in the app package
        raw = ctx.text(path) or ""
        if "PRIVATE KEY-----" not in raw:
            continue
        m = PEM_PRIVATE.search(raw)
        if m and PEM_WITH_BODY.search(raw):
            line = ctx.line_of(raw, m.start())
            yield Hit(path, line, "-----BEGIN PRIVATE KEY-----", "A private key ships inside the app package.")
    for path in _shipped_key_files(ctx):
        text = safety.read_text(ctx.root, path) or ""
        if PEM_PRIVATE.search(text):
            yield Hit(path, 0, path.rsplit("/", 1)[-1], "A private key file ships inside the app package.")
    # (c) a client certificate keystore opened with a password written in the code.
    for path, code, blank in _files_with(ctx, JVM, ("toCharArray",)):
        if "KeyManagerFactory" not in code and "PKCS12" not in code:
            continue
        for m in KEYSTORE_LOAD.finditer(code):
            yield _hit_at(ctx, path, code, m.start(), "A bundled client-certificate keystore is opened with a "
                                                      "password written in the code.", blank, mask=True)
    for path, code, blank in _files_with(ctx, APPLE, ("kSecImportExportPassphrase",)):
        for m in P12_IMPORT.finditer(code):
            yield _hit_at(ctx, path, code, m.start(), "A bundled PKCS #12 identity is imported with a passphrase "
                                                      "written in the code.", blank, mask=True)
    for path, code, blank in _files_with(ctx, DART, ("password",)):
        for m in DART_CLIENT_CERT.finditer(code):
            yield _hit_at(ctx, path, code, m.start(), "A client certificate is loaded with a password written in "
                                                      "the code.", blank, mask=True)


# ---------------------------------------------------------------------------- XPL-043

# `password.equals("…")`, `"…".equals(username)`, `hckey.getText().toString().equals("…")`, `pin == "…"`.
# Each pattern anchors on the comparison; the operand before it is read from a short window.
_EQ_CALL = re.compile(r"\.\s*(?:equals|equalsIgnoreCase|contentEquals)\s*\(\s*\"([^\"\n]*)\"\s*\)")
_EQ_OP = re.compile(r"(?<![!<>=])===?\s*@?\"([^\"\n]*)\"")
_OPERAND = r"((?:[A-Za-z_]\w*(?:\(\s*\))?[?!]?\s*\.\s*)*[A-Za-z_]\w*(?:\(\s*\))?[?!]?)"
_OPERAND_BEFORE = re.compile(_OPERAND + r"\s*$")
_EQ_CALL_REV = re.compile(r"\"([^\"\n]*)\"\s*\.\s*(?:equals|equalsIgnoreCase)\s*\(\s*" + _OPERAND + r"\s*\)")
_EQ_OP_REV = re.compile(r"@?\"([^\"\n]*)\"\s*===?\s*" + _OPERAND + r"(?![\w(])")
# The compared value names a credential; input-field wrappers (`text`, `getText().toString()`) are dropped first.
_CRED_NAMES = {"password", "passwd", "pwd", "passcode", "pin", "pincode", "passphrase", "secret", "otp", "username",
               "credential", "credentials", "hckey", "vendorkey", "secretkey", "licensekey", "masterkey"}
_INPUT_WRAPPERS = re.compile(r"(?:\s*\.\s*(?:getText|toString|text|trim|trimmed|lowercase|uppercase|toLowerCase|"
                             r"toUpperCase|stringValue|getValue|orEmpty)\b(?:\s*\(\s*\))?[?!]?)+$")
_FIELD_SUFFIX = re.compile(r"(?:TextField|Field|EditText|Input|Text|Txt|Tf|Et|Box|Entry)$")
# A literal that names a field or a state, not a credential value.
_NOT_CRED_VALUE = {"null", "nil", "true", "false", "none", "undefined", "password", "username", "user", "pin",
                   "passcode", "login", "secret", "otp"}


def _credential_operand(expr: str) -> str:
    """The credential a compared expression names (`password` from `passwordTextField.text`), or "" when
    its last name is something else (`user.role`, `field.type`)."""
    base = _INPUT_WRAPPERS.sub("", expr.strip().rstrip("?!"))
    parts = [re.sub(r"\(\s*\)$", "", p.strip()) for p in re.split(r"[.?!]", base) if p.strip()]
    if not parts or (len(parts) > 1 and _identifier_words(parts[-2]) & {"url", "uri", "components", "link"}):
        return ""                             # `proxyUrl.user` is part of an address
    stem = _FIELD_SUFFIX.sub("", parts[-1]) or parts[-1]
    # The name must end with the credential: `passwordField` yes, `showUsernamePreference` no.
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", stem)
    joined = stem.lower().replace("_", "")
    tail = words[-1].lower() if words else ""
    for cred in sorted(_CRED_NAMES):
        if tail == cred or (joined.endswith(cred) and (len(words) < 2 or words[-1].lower() in cred)):
            return cred
    return ""


# Every name in _CRED_NAMES contains one of these (lower case), so an operand with none of them can't match.
# Plain substring tests: a case-insensitive alternation over every file is several times slower.
_CRED_HINTS = ("pass", "pwd", "pin", "secret", "otp", "username", "credential", "hckey", "vendorkey", "licensekey",
               "masterkey")


def _has_cred_hint(text: str) -> bool:
    low = text.lower()
    return any(h in low for h in _CRED_HINTS)


def _credential_compares(code: str, blank: str) -> Iterator[Tuple[int, str]]:
    """(offset, credential) of each comparison of a credential-named value with a literal."""
    found: List[Tuple[int, str, str]] = []            # (operand offset, operand, literal)
    for regex in (_EQ_CALL, _EQ_OP):
        for m in regex.finditer(code):
            window = code[max(0, m.start() - 150):m.start()]
            if not _has_cred_hint(window):
                continue                      # no credential word in the operand's window
            before = _OPERAND_BEFORE.search(window)
            if before:
                found.append((m.start() - len(before.group(0)), before.group(1), m.group(1)))
    for regex in (_EQ_CALL_REV, _EQ_OP_REV):
        for m in regex.finditer(code):
            found.append((m.start(2), m.group(2), m.group(1)))
    for at, expr, value in sorted(found):
        if blank[at:at + len(expr)] != expr:
            continue                          # the operand sits inside a string literal
        v = value.strip()
        if len(v) < 3 or v.lower() in _NOT_CRED_VALUE or "\\(" in v or re.search(r"\$[A-Za-z_{]", v):
            continue                          # empty, a type name, or an interpolated string
        cred = _credential_operand(expr)
        if cred and not _removed_when_equal(blank, at, cred):
            yield at, cred


def _removed_when_equal(blank: str, at: int, cred: str) -> bool:
    """`if ("OldMarker".equals(getPasscode())) { clearPasscode() }`: a leftover value is thrown away, not accepted."""
    opened = re.match(r"[^{}\n;]{0,200}\)\s*\{\s*(?:if\s*\(\s*)?(?:\w+\s*\.\s*)?(?:clear|remove|delete|reset)(\w*)\s*\(",
                      blank[at:at + 400])
    return opened is not None and opened.group(1).lower().endswith(re.sub(r"^get|\W|_", "", cred.lower()))


@detector("xpl_hardcoded_credential_check")
def hardcoded_credential_check(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("equals", "==")):
        if scope_of(path) == "test" or not _has_cred_hint(code) or _test_file(ctx, path):
            continue                          # tests compare against fixed values on purpose
        seen: Set[int] = set()
        for at, cred in _credential_compares(code, blank):
            line = ctx.line_of(code, at)
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, at, f"The `{cred}` is checked against a value written in the code; "
                                                   "anyone who unpacks the app can read it.", blank, mask=True)
    yield from _js_credential_check(ctx)


# ---------------------------------------------------------------------------- XPL-048

SWIFT_EVAL_JS = re.compile(r"\b(?:evaluateJavaScript|callAsyncJavaScript)\s*\(")
# A script that reads the page: a DOM lookup whose text or value is taken, not set.
_DOM_READ = re.compile(r"(?:querySelector(?:All)?|getElementById|getElementsBy\w+)\s*\([^()]*\)\s*(?:\[\s*\d+\s*\]\s*)?"
                       r"\.\s*(?:textContent|innerText|innerHTML|value|getAttribute\s*\([^()]*\))(?!\s*\+?=(?!=))")
_DOM_READ_SENSITIVE = {"account", "accountnumber", "balance", "amount", "iban", "recipient", "payee", "card",
                       "cardnumber", "otp", "token", "password", "passcode", "pin", "total", "price", "beneficiary"}


@detector("xpl_webview_page_world_read")
def webview_page_world_read(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, (".swift",), ("evaluateJavaScript", "callAsyncJavaScript")):
        for m in SWIFT_EVAL_JS.finditer(blank):
            args = _args_of(blank, m.end() - 1)
            if not args:
                continue
            script = code[args[0][0]:args[0][1]]
            read = _DOM_READ.search(script)
            if not read:
                continue
            rest = blank[args[0][1]:bracket_match(blank, m.end() - 1, "(", ")") + 1]
            if re.search(r"\bin\s*:\s*(?!nil\b)|\bcontentWorld\s*:|\.defaultClient\b|WKContentWorld\s*\.\s*world", rest):
                if not re.search(r"\.page\b", rest):
                    continue                  # run in an isolated content world
            words = _words_of(" ".join(re.findall(r"['\"]([^'\"\n]{1,80})['\"]", script)) + " " + read.group(0))
            found = sorted(words & _DOM_READ_SENSITIVE)
            if found:
                yield _hit_at(ctx, path, code, m.start(), f"The app reads a `{found[0]}` from the page in the page's "
                                                          "own JavaScript world, where the page can fake the answer.",
                              blank)


# Bundled config next to the JS: react-native-config and react-native-dotenv compile `.env` into the app,
# and Expo reads app.json, app.config.json, and eas.json at build time. Example and local-only files don't ship.
_RN_ENV_FILE = re.compile(r"^\.env(?:\.(?!example|sample|template|dist|test|local|development|dev\b)[\w.-]+)?$")
_RN_CONFIG_JSON = {"app.json", "app.config.json", "eas.json"}


def _rn_secret_files(ctx: Context, config: bool = False) -> List[str]:
    """JS/TS files of an RN app, plus (with config) its .env and Expo config files; [] elsewhere."""
    if not rn.is_react_native(ctx):
        return []
    out = sorted(p for p in _rn_js_set(ctx) if not _js_test_path(p))
    if config:
        for path in ctx.files():
            base = path.rsplit("/", 1)[-1]
            if (base in _RN_CONFIG_JSON or _RN_ENV_FILE.match(base)) and scope_of(path) != "test" \
                    and "/node_modules/" not in "/" + path:
                out.append(path)
    return out


# ---------------------------------------------------------------------------- XPL-003 (JS)

# `const API_SECRET = '…'`, `apiKey: "…"`, `this.password = '…'`, `PRIVATE_KEY: string = '…'`. The name
# says the value is a secret; the value must look random (letters and digits, no spaces, long enough).
# A secret-named key or variable set to a literal: `apiSecret = '…'`, `"API_KEY": "…"`. Every name the rule wants ends
# in one of _JS_SECRET_SUFFIX, so matching starts there and walks back to the name (a pattern starting at every
# identifier made this rule the slowest on large apps).
_JS_SECRET_SUFFIX = re.compile(r"(?i)(?:secret|key|token|passwd|password)(?![\w$])")
_JS_ASSIGN_LITERAL = re.compile(r"['\"]?\s*(?::\s*string\s*)?(?<![=!<>])[:=](?!=)\s*(['\"`])([^'\"`\\\n$]{16,200})\1"
                                r"(?!\s*[+\[.])")


# _JS_SECRET_SUFFIX on lower-cased code, literal first, kept only where an assignment of a string follows:
# far fewer matches to check one by one, and the regex engine finds a leading literal much faster.
_JS_SECRET_CANDIDATE = re.compile(r"(?:secret|key|token|passw(?:or)?d)(?![\w$])"
                                  r"(?=['\"]?\s*(?::\s*string\s*)?[:=](?!=)\s*['\"`])")


def _js_named_secrets(code: str, low: Optional[str] = None) -> Iterator[Tuple[int, str, str]]:
    """(name offset, name, value) for each `name = 'literal'` / `name: 'literal'` whose name ends in a secret
    word. `low` is code.lower() when the caller has it."""
    low = code.lower() if low is None else low
    matches = (_JS_SECRET_CANDIDATE.finditer(low) if len(low) == len(code)   # offsets agree (ASCII lower-casing)
               else _JS_SECRET_SUFFIX.finditer(code))
    for m in matches:
        start = m.start()
        lo = max(0, m.end() - 61)
        while start > lo and (code[start - 1].isalnum() or code[start - 1] in "_$"):
            start -= 1
        if start > 0 and (code[start - 1].isalnum() or code[start - 1] in "_$"):
            continue                          # a longer name than any the rule wants
        if m.end() - start < 3 or not (code[start].isalpha() or code[start] in "_$"):
            continue
        a = _JS_ASSIGN_LITERAL.match(code, m.end())
        if a:
            yield start, code[start:m.end()], a.group(2)
_JS_SECRET_NAME = re.compile(r"(?:client|api|app|consumer|private|signing|jwt|hmac|master|encryption)?secret(?:key)?$|"
                             r"(?:api|private|secret|signing|master|admin)key$|(?:access|auth|api|bearer|admin)token$|"
                             r"password$|passwd$")
_JS_NOT_SECRET_NAME = re.compile(r"public|publishable|placeholder|label|title|hint|message|text|field|name$|"
                                 r"storage|header|param|url|endpoint|route|path|type|regex|pattern|error|"
                                 r"prefix|format|selector|test|example|sample|mock|dummy")
# A value that names a thing rather than holding a secret: a public key prefix, a URL, a path, an
# i18n key, a storage key.
_JS_PUBLIC_VALUE = re.compile(r"^(?:pk_|pk\.|AIza|https?://|/|\.|[\w-]+\.[\w.-]+$)|\s")
# JWT libraries whose sign/verify take the shared secret as the second argument.
JWT_LITERAL = re.compile(r"\b(?:jwt|jsonwebtoken|JWT|jws|KJUR\.jws\.JWS)\s*\.\s*(sign|verify|encode|decode)\s*\("
                         r"[^;]{0,300}?,\s*(['\"`])([^'\"`\\\n$]{6,200})\2")
JWT_ENCODED_KEY = re.compile(r"\bnew\s+TextEncoder\s*\(\s*\)\s*\.\s*encode\s*\(\s*(['\"`])([^'\"`\\\n$]{6,200})\1")
# `https://user:pass@host` and base64 of a literal `user:pass` (an HTTP Basic credential).
USERINFO_URL = re.compile(r"(['\"`])(?:https?|wss?|ftp)://([^\s:/@'\"`${}]{1,64}):([^\s:/@'\"`${}]{3,64})@[\w.-]+")
BASIC_LITERAL = re.compile(r"\b(?:btoa|base64\s*\.\s*encode|Base64\s*\.\s*encode|encodeBase64)\s*\(\s*(['\"`])"
                           r"([^'\"`\\\n:$]{1,64}):([^'\"`\\\n$]{3,64})\1\s*\)|"
                           r"\bBuffer\s*\.\s*from\s*\(\s*(['\"`])([^'\"`\\\n:$]{1,64}):([^'\"`\\\n$]{3,64})\4"
                           r"[^;\n]{0,40}?\.\s*toString\s*\(\s*['\"]base64['\"]")
_JS_FAKE_CRED = re.compile(r"(?i)^(?:user(?:name)?|pass(?:word)?|login|admin|test\w*|demo|foo|bar|x+|\*+|"
                           r"<[^>]*>|\.\.\.|anonymous|guest|secret|changeme|example)$")


def _looks_random(value: str) -> bool:
    """Letters and digits mixed, no spaces, not a word or a key name: what a generated secret looks like."""
    v = value.strip()
    if len(v) < 16 or _JS_PUBLIC_VALUE.search(v) or not _real_secret_value(v):
        return False
    if not v.isascii() or not any(re.search(r"[A-Za-z]", run) and re.search(r"\d", run)
                                  for run in re.findall(r"[A-Za-z0-9]{12,}", v)):
        return False                                # words joined by `_` or `-` (a storage key, an event name)
    return len(set(v)) >= 10


def _js_secret_assignment(ctx: Context) -> Iterable[Hit]:
    for path in sorted(_rn_js_set(ctx)):
        if _js_test_path(path) or _test_file(ctx, path):
            continue                          # tests sign in with fixed values on purpose
        if not holds_any(ctx, path, ("ecret", "ECRET", "Key", "KEY", "key", "oken", "OKEN", "assw", "ASSW", "://",
                                     "btoa", "ncode", "Buffer")):
            continue
        code = ctx.code(path) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        low = code.lower()
        found: List[Tuple[int, str, str]] = []                    # (offset, value, message)

        # Each pattern runs only when the code holds a word every match of it contains.
        for m in SECRET_ASSIGN.finditer(code) if "secret" in low else ():
            value = m.group(2) or m.group(3)
            if blank[m.start(1)] == " " or not _real_secret_value(value, m.group(1)) \
                    or re.search(r"\s", value) or not value.isascii() or re.fullmatch(r"[A-Z]?[a-z]+", value) \
                    or _inside_json_literal(code, blank, m.start(1)):
                continue
            found.append((m.start(), value, f"`{m.group(1)}` is set to a literal value, so it ships inside the app."))
        for start, name, value in _js_named_secrets(code, low):
            key = name.lower().replace("_", "")
            if blank[start] == " " or not _JS_SECRET_NAME.search(key) or _JS_NOT_SECRET_NAME.search(key) \
                    or not _looks_random(value):
                continue
            found.append((start, value, f"`{name}` is set to a literal value, so it ships inside the app."))
        for m in JWT_LITERAL.finditer(code) if "jw" in low or "jsonwebtoken" in code else ():
            value = m.group(3)
            if blank[m.start()] == " " or not _real_secret_value(value) or _JS_FAKE_CRED.match(value):
                continue
            found.append((m.start(), value, f"`{m.group(1)}` uses a JWT signing secret written in the code; anyone "
                                             "who unpacks the app can forge tokens."))
        for m in JWT_ENCODED_KEY.finditer(code) if "SignJWT" in code or "jwtVerify" in code else ():
            value = m.group(2)
            if blank[m.start()] == " " or not _real_secret_value(value):
                continue
            found.append((m.start(), value, "A JWT signing secret is written in the code; anyone who unpacks the "
                                             "app can forge tokens."))
        for m in USERINFO_URL.finditer(code) if "://" in code and "@" in code else ():
            user, password = m.group(2), m.group(3)
            if _JS_FAKE_CRED.match(password) or _JS_FAKE_CRED.match(user) and _JS_FAKE_CRED.match(password):
                continue
            found.append((m.start(), password, "A URL carries a user name and password, so they ship inside the app."))
        for m in BASIC_LITERAL.finditer(code) if "btoa" in code or "ncode" in code or "Buffer" in code else ():
            user, password = (m.group(2), m.group(3)) if m.group(2) else (m.group(5), m.group(6))
            if blank[m.start()] == " " or _JS_FAKE_CRED.match(password):
                continue
            found.append((m.start(), password, "An HTTP Basic credential (`user:password`) is written in the code."))
        seen: Set[int] = set()
        for at, value, message in found:
            line = ctx.line_of(code, at)
            if line not in seen:
                seen.add(line)
                yield Hit(path, line, safety.mask_value(ctx.snippet(path, line), value), message, _hit_scope(ctx, path, at, blank))


# ---------------------------------------------------------------------------- XPL-043 (JS)

_JS_OPERAND = re.compile(r"[A-Za-z_$][\w$]*(?:\(\s*\))?(?:\??\s*\.\s*[A-Za-z_$][\w$]*(?:\(\s*\))?){0,8}")
_JS_EQ = re.compile(r"(?<![!<>=])===?(?!=)")
_JS_LITERAL_AT = re.compile(r"\s*(['\"`])([^'\"`\\\n$]{0,100})\1")
_JS_NAME_AT = re.compile(r"\s*([A-Za-z_$][\w$]*)(?![\w$(.])")
_JS_OPERAND_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.()? \t")
JS_STRING_CONST = re.compile(r"(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*"
                             r"(['\"])([^'\"\\\n]{1,100})\2\s*(?=[,;\n])")
_JS_CRED_TAIL = {"pass", "pw"}
_KIND_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_JS_NOT_CRED_VALUE = {"string", "number", "boolean", "object", "function", "symbol", "bigint", "include", "omit",
                      "same-origin"}


def _js_credential(expr: str) -> str:
    cred = _credential_operand(expr)
    if cred:
        return cred
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", expr.rsplit(".", 1)[-1])
    return "password" if words and words[-1].lower() in _JS_CRED_TAIL else ""


def _js_credential_check(ctx: Context) -> Iterable[Hit]:
    for path in sorted(_rn_js_set(ctx)):
        if _js_test_path(path) or _test_file(ctx, path) or not holds_any(ctx, path, ("==",)):
            continue
        code = ctx.code(path) or ""
        if not _has_cred_hint(code):
            continue
        blank = ctx.code(path, keep_strings=False) or ""
        declared = [m for m in JS_STRING_CONST.finditer(code) if blank[m.start(1)] != " "]
        ends = dict(rn._rest_of_block(blank, [m.start(1) for m in declared]))
        # name -> (value, where the block it's declared in starts to hold it, and ends)
        consts = {m.group(1): (m.group(3), m.start(1), ends[m.start(1)]) for m in declared}
        found: List[Tuple[int, str, str]] = []                    # (offset, credential, value)
        for eq in _JS_EQ.finditer(blank):
            left, right = _js_operand_before(code, eq.start()), eq.end()
            lit = _JS_LITERAL_AT.match(code, right)
            name = None if lit else _JS_NAME_AT.match(code, right)
            if left is not None:
                at, expr = left
                if lit:
                    cred = _js_credential(expr)
                    if cred.startswith("credential") and _KIND_NAME.match(lit.group(2)):
                        continue              # which kind of credential (`"ITW_TS_V2"`), not its value
                    found.append((at, cred, lit.group(2)))
                elif name and name.group(1) in consts:
                    value, since, until = consts[name.group(1)]
                    if since < at < until:    # outside that block the same name is something else, a parameter say
                        found.append((at, _js_credential(expr) or _js_credential(name.group(1)), value))
            rev = _js_literal_before(code, eq.start())
            if rev is not None:
                op = _JS_OPERAND.match(code, right + len(code[right:right + 20]) - len(code[right:right + 20].lstrip()))
                if op and not re.match(r"[\w$(.]", code[op.end():op.end() + 1]):
                    found.append((op.start(), _js_credential(op.group(0)), rev))
        seen: Set[int] = set()
        for at, cred, value in sorted(found):
            v = value.strip()
            if not cred or blank[at] == " " or len(v) < 3 or v.lower() in _NOT_CRED_VALUE | _JS_NOT_CRED_VALUE \
                    or re.search(r"\btypeof\s*$", blank[max(0, at - 20):at]):
                continue                      # `typeof password === 'string'`, fetch's `credentials: 'include'`
            line = ctx.line_of(code, at)
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, at, f"The `{cred}` is checked against a value written in the code; "
                                                   "anyone who unpacks the app can read it.", blank, mask=True)


def _js_operand_before(code: str, idx: int) -> Optional[Tuple[int, str]]:
    """(offset, text) of the member chain that ends just before idx (`this.state.password`), or None."""
    j = idx
    while j > 0 and code[j - 1] in " \t":
        j -= 1
    i = j
    while i > 0 and j - i < 150 and code[i - 1] in _JS_OPERAND_CHARS:
        i -= 1
    while i < j:
        m = _JS_OPERAND.match(code, i)
        if m and m.end() == j:
            return i, m.group(0)
        i += 1
        while i < j and not (code[i].isalpha() or code[i] in "_$") or (i < j and (code[i - 1].isalnum() or code[i - 1] in "_$")):
            i += 1
    return None


def _js_literal_before(code: str, idx: int) -> Optional[str]:
    """The text of the string literal that ends just before idx (`'x' === value`), or None."""
    j = idx
    while j > 0 and code[j - 1] in " \t":
        j -= 1
    if j == 0 or code[j - 1] not in "'\"`":
        return None
    start = code.rfind(code[j - 1], max(0, j - 102), j - 1)
    if start < 0:
        return None
    text = code[start + 1:j - 1]
    return None if any(c in text for c in "\n\\$'\"`") else text


# ---------------------------------------------------------------------------- JS crypto (XPL-004/006/007/008/011/

_JS_LIT = r"(['\"`])([^'\"`\\\n$]{1,200})"


JS_KEY_LITERAL_CALL = re.compile(r"\b(?:AES|DES|TripleDES|Rabbit|RC4|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(\s*"
                                 r"[^,;]{1,200},\s*(?:" + _JS_ENC_PARSE + r")?" + _JS_LIT + r"\1")
JS_KEY_NAME_CALL = re.compile(r"\b(?:AES|DES|TripleDES|Rabbit|RC4|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(\s*"
                              r"[^,;]{1,200},\s*([A-Za-z_$][\w$]*)\s*[,)]")
JS_KEY_DECL = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$]*(?:[Kk]ey|KEY|[Ss]ecret|SECRET|[Pp]assphrase))\s*"
                         r"(?::\s*[\w.]+\s*)?=\s*" + _JS_ENC_PARSE + _JS_LIT + r"\2")
JS_CIPHERIV_LITERAL_KEY = re.compile(r"\bcreate(?:De)?[Cc]ipheriv\s*\(\s*[^,()]+,\s*(?:Buffer\s*\.\s*from\s*\(\s*)?"
                                     + _JS_LIT + r"\1")
JS_HMAC_KEY = re.compile(r"\bHmac(?:SHA\d{1,3}|MD5|RIPEMD160)\s*\(\s*[^,;]{1,200},\s*" + _JS_LIT + r"\1")
JS_MMKV_KEY = re.compile(r"\bencryptionKey\s*:\s*" + _JS_LIT + r"\1")


def _js_hardcoded_key(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for rx in (JS_KEY_LITERAL_CALL, JS_KEY_DECL, JS_CIPHERIV_LITERAL_KEY, JS_HMAC_KEY):
                for m in rx.finditer(c):
                    if not _FAKE_VALUE.match(m.group(rx.groups)):
                        yield p, c, b, m.start(), _KEY_MSG
            if "MMKV" in c:
                for m in JS_MMKV_KEY.finditer(c):
                    if re.search(r"\b(?:new\s+MMKV|createMMKV)\s*\(\s*\{[^}]{0,400}$", b[max(0, m.start() - 400):m.start()]):
                        yield p, c, b, m.start(), ("The MMKV encryption key is written in the code, so anyone who "
                                                   "unpacks the app can decrypt the store.")
            consts = None
            for m in JS_KEY_NAME_CALL.finditer(c):
                if consts is None:
                    consts = {d.group(1): d.group(3) for d in JS_STRING_CONST.finditer(c) if b[d.start(1)] != " "}
                if m.group(1) in consts and not _FAKE_VALUE.match(consts[m.group(1)]):
                    yield p, c, b, m.start(), _KEY_MSG
    yield from _js_hits(ctx, items(), mask=True)


# ---------------------------------------------------------------------------- XPL-049 Trojan Source

# Bidirectional formatting characters (CVE-2021-42574). The marks LRM, RLM and ALM are left out: they can't
# reorder text, and Arabic and Hebrew strings use them.
_BIDI_CONTROL = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_BIDI_NAMES = {
    "\u202a": "left-to-right embedding", "\u202b": "right-to-left embedding", "\u202c": "pop directional formatting",
    "\u202d": "left-to-right override", "\u202e": "right-to-left override", "\u2066": "left-to-right isolate",
    "\u2067": "right-to-left isolate", "\u2068": "first strong isolate", "\u2069": "pop directional isolate",
}
_EMBEDDINGS = "\u202a\u202b\u202d\u202e"            # closed by U+202C
_ISOLATES = "\u2066\u2067\u2068"                     # closed by U+2069
_QUOTES = "\"'`"
_RIGHT_TO_LEFT = "\u202b\u2067"                     # RLE, RLI: reorder the left-to-right code they span
# Open to the end of a line, these can reorder ASCII code after them: right-to-left ones, and a first-strong
# isolate followed by right-to-left text. LRE and LRI keep left-to-right code as it is.
_REORDERS_ASCII = "\u202b\u2067\u2068"
_TEMPLATE_EXPR = re.compile(r"\$\{[^{}\n]{0,200}\}")
TROJAN_SOURCE_FILES = CODE + (".c", ".cc", ".cpp", ".kts", ".gradle", ".podspec", ".sh", ".yml", ".yaml") + JS
# Translations and generated localization code: their strings may hold a stray embedding a translator left, so
# only an override, or a control outside any string or comment, is reported there.
_LOCALIZATION = re.compile(r"(?i)(?:^|/)(?:l10n|i18n|locales?|langs?|languages|translations?)/"
                           r"|(?:^|/)[\w-]*locali[sz]ations?[\w-]*\.\w+$")


def _bidi_name(ch: str) -> str:
    return f"U+{ord(ch):04X} ({_BIDI_NAMES[ch]})"


def _literal_around(line: str, blank: str, i: int) -> Optional[str]:
    """The text of the string or character literal holding column i: between the nearest quotes the lexer
    kept as code on either side. None when i isn't between two such quotes (a comment, say)."""
    left = next((j for j in range(i - 1, -1, -1) if blank[j] == line[j] and line[j] in _QUOTES), None)
    right = next((j for j in range(i + 1, len(line)) if blank[j] == line[j] and line[j] in _QUOTES), None)
    return None if left is None or right is None else line[left + 1:right]


def _bidi_problem(line: str, blank: Optional[str], balance: bool) -> Optional[Tuple[int, str]]:
    """The first place on one line where a bidirectional control can make the code read differently from how
    it runs, as (column, message), or None. `blank` is the same line with strings and comments blanked (None
    when the language has no lexer). Each line is its own paragraph to the Unicode bidi algorithm, so a
    control's effect ends at the line's end.

    Trojan Source puts a control inside a comment or string, next to the text it disguises, or reorders code
    with a right-to-left control. What legitimate code does is left alone: a literal that holds only control
    characters names the character (`const val RLO = "\u202e"`, a sanitizer's `'\u202a'..'\u202e'`), and a
    left-to-right or first-strong isolate around a value (`"\u2068" + name + "\u2069"`) is what localization
    guides recommend; neither can reorder ASCII code."""
    def literal(i: int) -> bool:
        return blank is None or blank[i] != line[i]

    def constant(i: int) -> bool:
        if blank is None or not literal(i):
            return False
        text = _literal_around(line, blank, i)
        return text is not None and all(c.isspace() or _BIDI_CONTROL.match(c) for c in text)

    open_at: List[Tuple[int, str]] = []                 # (column, character) of each open embedding or isolate
    for m in _BIDI_CONTROL.finditer(line):
        i, ch = m.start(), m.group(0)
        if not literal(i):
            return i, (f"{_bidi_name(ch)} sits in the code itself, outside any string or comment, where no program "
                       "needs it; it can hide or reorder what a reviewer sees.")
        if constant(i):
            continue
        if ch in safety.BIDI_OVERRIDES:
            return i, (f"{_bidi_name(ch)} shows the text after it in reverse order, so a reviewer reads different "
                       "code from the code that runs.")
        if ch in _EMBEDDINGS or ch in _ISOLATES:
            open_at.append((i, ch))
            continue
        # A closer: PDI closes the innermost isolate (and any embedding inside it); PDF closes an embedding.
        if ch == "\u2069":
            while open_at and open_at[-1][1] not in _ISOLATES:
                open_at.pop()
            if not open_at:
                continue                                 # a stray closer changes nothing
        elif not open_at or open_at[-1][1] in _ISOLATES:
            continue
        start, opener = open_at.pop()
        # Code between them means the pair spans two strings or comments, and a right-to-left one shows that
        # code reordered. A template literal's `${name}` doesn't count (Kotlin, Swift and Dart interpolations
        # are blanked anyway).
        if (opener in _RIGHT_TO_LEFT and blank is not None
                and _TEMPLATE_EXPR.sub("", blank[start + 1:i]).strip()):
            return start, (f"{_bidi_name(opener)} opens in one string or comment and closes in another, so the "
                           "code between them is shown reordered.")
    unclosed = [(i, ch) for i, ch in open_at if ch in _REORDERS_ASCII]
    if unclosed and balance:
        start, ch = unclosed[0]
        return start, (f"{_bidi_name(ch)} is never closed on this line, so everything after it, code included, is "
                       "shown reordered.")
    return None


@detector("xpl_trojan_source")
def trojan_source(ctx: Context, rule: Rule) -> Iterable[Hit]:
    paths = ctx.files(*TROJAN_SOURCE_FILES) + ctx.files(name="Podfile")
    for path in paths:
        if path.endswith((".min.js", ".min.mjs", ".min.cjs")):
            continue                                     # a bundled library's minified copy: not code anyone reviews
        text = ctx.text(path)
        if not text or text.isascii() or not _BIDI_CONTROL.search(text):
            continue
        lines = safety.lines(text)
        blanks = None                                    # no lexer for the language: only overrides and balance
        if os.path.splitext(path)[1] in lexer.LANG_BY_SUFFIX:
            code = ctx.code(path, keep_strings=False)
            if code is not None and len(code) == len(text):
                blanks = safety.lines(code)
        balance = not _LOCALIZATION.search(path)
        for n, line in enumerate(lines, start=1):
            if not _BIDI_CONTROL.search(line):
                continue
            blank = blanks[n - 1] if blanks is not None and len(blanks[n - 1]) == len(line) else None
            problem = _bidi_problem(line, blank, balance)
            if problem is not None:
                yield Hit(path, n, ctx.snippet(path, n), problem[1])
