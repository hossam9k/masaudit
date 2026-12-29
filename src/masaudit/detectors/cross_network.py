# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: plain-text connections, embedded TLS, endpoints, and OAuth flows."""

from __future__ import annotations

import bisect
import re
from collections import Counter
from typing import Dict, Iterable, List, Pattern, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors.cross_code import (
    CODE, JVM, NATIVE, _NON_RELEASE_SOURCE_SET, _files_with, _has_test_import, _hit_at, _hit_scope, _identifier_words,
    _js_sources, _js_test_path, _line_span, _rn_js_set, _test_file, js_dev_guarded,
)
from masaudit.model import Rule
from masaudit.textscan import bracket_match, holds_any, text_memo


# ---------------------------------------------------------------------------- XPL-009

HTTP_URL = re.compile(r"[\"']http://([^\"'\s/?#]*)")
DART_URI_HTTP = re.compile(r"\bUri\s*\.\s*http\s*\(\s*[\"']([^\"'\s/?#]*)")
_PORT = r"(?::(?:\d+|\$\{[^}]*\}|\$\w+|\\\([^)]*\)|%\w))?"
SAFE_HOSTS = re.compile(
    r"^(?:localhost|127\.0\.0\.1|10\.0\.2\.2|10\.0\.3\.2|0\.0\.0\.0|\[::1\]|"
    r"(?:[\w-]+\.)*example\.(?:com|org|net)|schemas\.android\.com|schemas\.xmlsoap\.org|"
    r"schemas\.microsoft\.com|www\.w3\.org|w3\.org|ns\.adobe\.com|ns\.apple\.com|schema\.org|www\.apple\.com|purl\.org|"
    r"maps\.apple\.com|"                       # Apple's documented Maps link: iOS opens the Maps app
    r"xmlpull\.org|(?:www\.)?itunes\.com|search\.yahoo\.com|podlove\.org|"
    r"ns\.(?:[\w-]+\.)+[a-z]{2,}|"               # XML and XMP namespace names (ns.google.com/photos/1.0/)
    # Captive-portal checks are plain HTTP by design: the OS and VPN clients look for the redirect.
    r"captive\.apple\.com|connectivitycheck\.(?:gstatic|android)\.com|clients[13]\.google\.com|"
    r"cp\.cloudflare\.com|detectportal\.firefox\.com|(?:www\.)?msftconnecttest\.com|"
    r"(?:[\w-]+\.)*(?:localhost|test|invalid|local))" + _PORT + "$",
    re.IGNORECASE,
)
PLACEHOLDER_HOST = re.compile(
    r"^(?:www\.)?(?:domain|mydomain|myserver|yourserver|your-server|server|host|hostname|foo|bar|local-ip|"
    r"ip-address|ip|address|example|not[.-]?required|not[.-]?set|change[.-]?me|replace[.-]?me|placeholder|todo)"
    r"(?:\.(?:com|org|net|tld))?" + _PORT + "$", re.IGNORECASE)
# Private address ranges are XPL-036's job (non-production endpoints).
PRIVATE_IP = re.compile(r"^(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)" + _PORT + "$")
_NOT_A_FETCH = {"ns", "nsuri", "namespace", "namespaces", "xmlns", "dtd", "license", "licenses", "placeholder",
                "hint", "prefix", "prefixes", "schema", "rel", "referer", "referrer", "library", "libraries", "homepage"}


# The value of the Referer header, right before the URL: `headers["Referer"] = "http://..."`.
_REFERER_KEY = re.compile(r"[\"']Referr?er[\"']\s*(?:\]\s*=|,|\bto\b|:|=>)\s*$", re.IGNORECASE)
# The URL is only compared with, or cut from, another string: `link.contains("http://...")`, `"http://...".length()`.
_TEXT_TEST = re.compile(r"\.\s*(?:contains|startsWith|hasPrefix|removePrefix|indexOf|substringAfter|removeprefix)\s*\(\s*$")


def _only_text(code: str, quote: int) -> bool:
    """The URL starting at `quote` is a header value or a piece of text to compare with, so nothing requests it."""
    before = code[max(0, quote - 120):quote]
    if _REFERER_KEY.search(before) or _TEXT_TEST.search(before):
        return True
    end = code.find(code[quote], quote + 1, quote + 400)
    return end > 0 and re.match(r"\s*\.\s*(?:length|count)\b", code[end + 1:end + 20]) is not None


# The URL is opened in the user's browser (a help link), not fetched by the app.
_BROWSER_OPEN = re.compile(r"\b(?:launchUri|launchUrl|launchUrlString|launchBrowser|openInBrowser|openBrowser|"
                           r"openExternal\w*|openUri|openURL|openUrl)\s*\(|\bIntent\s*\.\s*ACTION_VIEW\b|"
                           r"\bACTION_VIEW\b|\bCustomTabsIntent\b|\bUIApplication\s*\.\s*shared\s*\.\s*open\s*\(|"
                           r"\bSFSafariViewController\s*\(|\buriHandler\s*\.\s*openUri\b")


# A scheme constant (`String protocol = "http://"`) that URLs are built from.
HTTP_SCHEME_CONST = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*String\??)?\s*=\s*@?\"http://\"")


_CONCAT_USE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\+\s*(?:this\s*\.\s*)?[A-Za-z_]")


_TYPE_DECL = re.compile(r"\b(?:enum\s+class|class|object|enum|struct|interface|extension)\s+([A-Za-z_]\w*)")
_NAMESPACE_WORDS = {"namespace", "namespaces", "ns", "xmlns", "xmp", "schema", "schemas", "uri", "uris", "rel", "rels"}


def _in_namespace_type(blank: str, pos: int) -> bool:
    """Inside the body of a type named for namespace URIs (XmpNamespaces, XmlNs, SchemaUris): identifiers, not
    fetches. Types and their bodies come from one pass over the file; nested types are checked outward."""
    def build() -> List[Tuple[int, int, str]]:
        out = []
        for m in _TYPE_DECL.finditer(blank):
            brace = blank.find("{", m.end(), m.end() + 300)
            end = bracket_match(blank, brace, "{", "}") if brace != -1 else m.end()
            out.append((m.start(), end, m.group(1)))
        return out
    decls = text_memo(blank, ("xpl_type_decls",), build)
    k = bisect.bisect_left(decls, (pos,)) - 1
    steps = 0                                  # bounded: past 64 closed types, report as before (no skip)
    for _ in range(8):                         # the nearest enclosing types, innermost first
        while k >= 0 and decls[k][1] < pos and steps < 64:
            k -= 1
            steps += 1
        if steps >= 64:
            return False
        if k < 0:
            return False
        if _identifier_words(decls[k][2]) & _NAMESPACE_WORDS:
            return True
        k -= 1
    return False


def _names_an_identifier(blank: str, line_start: int, line_end: int) -> bool:
    """The line (or `NAMESPACE =` on the line above its URL) names the URL as something nobody fetches."""
    if blank[max(0, line_start - 2):line_start] == "=\n":
        line_start = blank.rfind("\n", 0, line_start - 1) + 1
    return bool(_identifier_words(blank[line_start:line_end]) & _NOT_A_FETCH)


# `private static final String STORE_URL =`, `private const val STORE_URL =`, `private let storeURL =`
_PRIVATE_CONST = re.compile(r"\bprivate\s+(?:static\s+|final\s+|const\s+){0,3}(?:val\s+|let\s+|String\s+)"
                            r"([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*$")
_WORD = re.compile(r"[A-Za-z_]\w*")


def _unused_private(code: str, line_start: int, quote: int) -> bool:
    """The URL is the value of a private constant that its own file never mentions again. `code` keeps its strings, so
    a use in a template (`"$STORE_URL/x"`) counts as one."""
    m = _PRIVATE_CONST.search(code, line_start, quote)
    if not m:
        return False
    return text_memo(code, ("word_counts",), lambda: Counter(_WORD.findall(code)))[m.group(1)] == 1


@detector("xpl_http_url")
def http_url(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE):
        if scope_of(path) in ("test", "build-script"):
            continue                         # tests and build tooling never ship
        raw = ctx.text(path)
        is_dart = path.endswith(".dart")
        if raw is None or not ("http://" in raw or (is_dart and "Uri.http" in raw)) or _has_test_import(raw):
            continue
        code = ctx.code(path, keep_strings=True) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        lines: Dict[int, Tuple[int, int, int, bool]] = {}
        matches = list(HTTP_URL.finditer(code))
        if is_dart:
            matches += list(DART_URI_HTTP.finditer(code))     # Uri.http('host', '/path') is plain HTTP
        for m in sorted(matches, key=lambda m: m.start()):
            host = m.group(1)
            if (not host or host.startswith(("%", "$", "\\(", "[")) or host.endswith(".")
                    or SAFE_HOSTS.match(host) or PLACEHOLDER_HOST.match(host) or PRIVATE_IP.match(host)):
                continue                     # a scheme prefix, a URL builder, a placeholder, or a safe host
            after = code[m.end():m.end() + 6]
            if re.match(r"[\"']\s*\+", after) and m.group(0)[-1:] != "/":
                continue                     # "http://" + host: a builder
            line = ctx.line_of(code, m.start())
            if line in seen or (code[m.start()] in "\"'" and _only_text(code, m.start())):
                continue
            if line not in lines:             # read each line once: a crafted file puts every URL on one
                line_start, line_end = _line_span(code, m.start())
                markup = re.compile(r"xmlns|DOCTYPE").search(code, line_start, line_end)
                lines[line] = (line_start, line_end, markup.start() if markup else line_end,
                               _names_an_identifier(blank, line_start, line_end))
            line_start, line_end, markup_at, identifier = lines[line]
            if markup_at < m.start() or identifier:
                continue
            if re.match(r"[^\"'\s]*/generate_204\b", code[m.end():m.end() + 80]):
                continue                     # a connectivity check, plain HTTP by design (generate_204)
            if _in_namespace_type(blank, m.start()):
                continue                     # class XmpNamespaces { static const gImage = 'http://...' }
            if not is_dart and _unused_private(code, line_start, code.rfind('"', line_start, m.start() + 1)):
                continue                     # a constant nothing opens
            seen.add(line)
            hit = Hit(path, line, ctx.snippet(path, line), f"A plain-HTTP URL to `{host}`.",
                      _hit_scope(ctx, path, m.start(), blank))
            prev_start = code.rfind("\n", 0, max(0, line_start - 1)) + 1
            if _BROWSER_OPEN.search(blank[prev_start:line_end]):
                hit.severity = "low"
                hit.message += " It's opened in the browser rather than fetched by the app; still link to https."
            yield hit
        # The scheme-constant regex has no literal to anchor on; run it only where the bare scheme is.
        names = set(HTTP_SCHEME_CONST.findall(code)) if '"http://"' in code else set()
        # `String protocol = "http://"`, then `new HttpPost(protocol + serverip + ...)`. One pass over the file for
        # every `name + identifier`, kept when the name holds the scheme (a pass per name is quadratic).
        for use in (_CONCAT_USE.finditer(blank) if names else ()):
            name = use.group(1)
            if name in names:
                line = ctx.line_of(code, use.start())
                if line not in seen:
                    seen.add(line)
                    yield Hit(path, line, ctx.snippet(path, line), f"A URL is built from `{name}`, which holds "
                              "`http://`, so the request goes out in plain HTTP.",
                              _hit_scope(ctx, path, use.start(), blank))
    yield from _js_http_url(ctx)


# ---------------------------------------------------------------------------- XPL-017

GRPC_PLAIN: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\.\s*usePlaintext\s*\(\s*(?:true)?\s*\)"), "`usePlaintext()`"),
    (re.compile(r"\bClientConnection\s*\.\s*insecure\s*\(\s*group\s*:"), "`ClientConnection.insecure`"),
    (re.compile(r"\btransportSecurity\s*:\s*\.plaintext\b"), "`transportSecurity: .plaintext`"),
    (re.compile(r"\bChannelCredentials\s*\.\s*insecure\s*\("), "`ChannelCredentials.insecure()`"),
]
_LOCAL_TARGET = re.compile(r"[\"'](?:localhost|127\.0\.0\.1|10\.0\.2\.2|10\.0\.3\.2|0\.0\.0\.0|\[::1\])[\"':]")


# The host a channel is opened to: ClientChannel('h', ...), forAddress("h", ...), forTarget("h:port"),
# .connect(host: "h", ...).
_GRPC_TARGET = re.compile(r"\b(?:ClientChannel|forAddress|forTarget)\s*\(\s*[\"']([^\"':]+)[\"':]"
                          r"|\.connect\s*\(\s*host\s*:\s*\"([^\"]+)\"")


@detector("xpl_grpc_plaintext")
def grpc_plaintext(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("usePlaintext", "insecure", "plaintext")):
        if path.endswith(JVM) and not re.search(r"ChannelBuilder|io\.grpc", code):
            continue
        targets = [a or b for a, b in _GRPC_TARGET.findall(code)]
        if targets and all(_LOCAL_TARGET.match(f'"{t}"') for t in targets):
            continue                  # every channel this file opens goes to the device itself (127.0.0.1)
        for regex, what in GRPC_PLAIN:
            for m in regex.finditer(code):
                window = code[max(0, m.start() - 400):m.start()]
                if _LOCAL_TARGET.search(window[window.rfind(";") + 1:] if ";" in window else window):
                    continue
                yield _hit_at(ctx, path, code, m.start(), f"A gRPC channel with {what} sends calls unencrypted.", blank)


# ---------------------------------------------------------------------------- XPL-030

NATIVE_TLS: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bCURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|0L|false|FALSE)\b"), "libcurl stops verifying the server certificate."),
    (re.compile(r"\bCURLOPT_SSL_VERIFYHOST\s*,\s*(?:0|0L|false|FALSE)\b"), "libcurl stops checking the host name."),
    (re.compile(r"\b(?:SSL_CTX_set_verify|SSL_set_verify|wolfSSL_CTX_set_verify)\s*\([^,;]*,\s*(?:SSL_VERIFY_NONE|"
                r"WOLFSSL_VERIFY_NONE)\b"), "The TLS library is told not to verify the peer."),
    (re.compile(r"\bmbedtls_ssl_conf_authmode\s*\([^,;]*,\s*MBEDTLS_SSL_VERIFY_(?:NONE|OPTIONAL)\b"),
     "mbedTLS doesn't require a valid server certificate."),
    (re.compile(r"\bSSL_CTX_set_min_proto_version\s*\([^,;]*,\s*(?:SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\b"),
     "The TLS library allows protocol versions below TLS 1.2."),
    (re.compile(r"\bmbedtls_ssl_conf_min_version\s*\([^;]*MBEDTLS_SSL_MINOR_VERSION_[0-2]\b"),
     "mbedTLS allows protocol versions below TLS 1.2."),
]


@detector("xpl_native_tls")
def native_tls(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, NATIVE, ("CURLOPT_SSL", "set_verify", "VERIFY_", "min_proto_version",
                                                      "conf_min_version")):
        seen: Set[int] = set()
        for regex, message in NATIVE_TLS:
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), message, blank)


# ---------------------------------------------------------------------------- XPL-036

URL_HOST = re.compile(r"[\"']https?://([A-Za-z0-9.-]+)(?::\d+)?(?=[/\"'?#:])")
# `staging-api.`, `api.dev.`, `api-qa.`; "test" and "sandbox" only as a whole label or a suffix, since
# `test-kitchen.` or `testflight.` name production services.
_NON_PROD_LABEL = re.compile(r"(?:^|[.-])(?:staging|stage|stg|dev|develop|qa|uat|preprod|pre-prod)(?=[.-])|"
                             r"(?:^|[.-])(?:test|testing|sandbox|integration)(?=\.)", re.IGNORECASE)
_PRIVATE_HOST = re.compile(r"^(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$")
_DOC_HOSTS = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|test|invalid|localhost|w3\.org|apple\.com|google\.com|"
                        r"android\.com|github\.com|githubusercontent\.com|mozilla\.org|wikipedia\.org)$",
                        re.IGNORECASE)


@detector("xpl_nonprod_endpoint")
def nonprod_endpoint(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("http",)):
        if (scope_of(path) in ("test", "build-script", "debug") or _has_test_import(code)
                or _NON_RELEASE_SOURCE_SET.search("/" + path)):
            continue                          # only code that ships in the release variant
        seen: Set[int] = set()
        for m in URL_HOST.finditer(code):
            host = m.group(1).lower().rstrip(".")
            if host in ("10.0.2.2", "10.0.3.2"):
                why = "the Android emulator's host address"
            elif _PRIVATE_HOST.match(host):
                why = "a private network address"
            elif "." in host and not _DOC_HOSTS.search(host) and _NON_PROD_LABEL.search("." + host.rsplit(".", 1)[0]):
                why = "a non-production host name"
            else:
                continue
            line = ctx.line_of(code, m.start())
            if line in seen:
                continue
            seen.add(line)
            yield _hit_at(ctx, path, code, m.start(), f"`{host}` is {why}, in code that ships.", blank)
    yield from _js_nonprod_endpoint(ctx)


# ---------------------------------------------------------------------------- XPL-037

OAUTH_BAD: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"response_type=(?:id_token(?:\+|%20| ))?token\b(?![-_])"), "the implicit flow (`response_type=token`)"),
    (re.compile(r"[\"']response_type[\"']\s*(?:,|to|:|=>)\s*[\"'](?:id_token )?token[\"']"),
     "the implicit flow (`response_type=token`)"),
    (re.compile(r"grant_type=password\b"), "the password grant"),
    (re.compile(r"[\"']grant_type[\"']\s*(?:,|to|:|=>)\s*[\"']password[\"']"), "the password grant"),
    (re.compile(r"code_challenge_method=plain\b|[\"']code_challenge_method[\"']\s*(?:,|to|:|=>)\s*[\"']plain[\"']"),
     "PKCE with the `plain` method"),
    (re.compile(r"\.\s*setCodeVerifier\s*\(\s*(?:null|nil)\b"), "an authorization request without PKCE"),
    (re.compile(r"\b(?:loadUrl|load)\s*\([^;\n]{0,200}(?:/oauth2?/authorize|/oauth2/auth\b|/authorize\?|"
                r"response_type=)"), "a sign-in page loaded in a WebView"),
]


@detector("xpl_oauth_flow")
def oauth_flow(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("response_type", "grant_type", "code_challenge_method",
                                                    "setCodeVerifier", "authorize", "oauth")):
        if re.search(r"(?i)/(?:server|backend)/", "/" + path):
            continue
        seen: Set[int] = set()
        for regex, what in OAUTH_BAD:
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), f"Sign-in uses {what}, which RFC 8252 and RFC 9700 "
                                                              "rule out for mobile apps.", blank)
    yield from _js_oauth_flow(ctx)


# ---------------------------------------------------------------------------- XPL-009 (JS)

# 'http://host', "ws://host", `http://${host}/api`: fetch, axios, WebSocket and socket.io take plain URLs.
JS_HTTP_URL = re.compile(r"(['\"`])(http|ws)://([^'\"`\s/?#]*)")
# react-native-app-auth: lets the OAuth requests go over plain HTTP.
JS_INSECURE_AUTH = re.compile(r"\bdangerouslyAllowInsecureHttpRequests\s*:\s*true\b")


def _js_http_url(ctx: Context) -> Iterable[Hit]:
    for path in sorted(_rn_js_set(ctx)):
        if scope_of(path) in ("test", "build-script") or _js_test_path(path) or _test_file(ctx, path) \
                or not holds_any(ctx, path, ("http://", "ws://", "dangerouslyAllowInsecureHttpRequests")):
            continue
        code = ctx.code(path) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        for m in JS_HTTP_URL.finditer(code):
            if blank[m.start()] != m.group(1):
                continue                     # inside another string (a quoted URL in prose)
            host, scheme = m.group(3), m.group(2)
            # `http://${host}` mostly completes an address the user typed; 'http://' + host is a builder.
            built = not host and bool(re.match(r"['\"]\s*\+", code[m.end():m.end() + 6]))
            if not built and (not host or host.startswith(("%", "$", "[")) or host.endswith(".") or "*" in host
                              or SAFE_HOSTS.match(host) or PLACEHOLDER_HOST.match(host) or PRIVATE_IP.match(host)):
                continue
            line_start, line_end = _line_span(code, m.start())
            if _names_an_identifier(blank, line_start, line_end):
                continue
            if re.search(r"\bnew\s+URL\s*\([^()]*,\s*$", blank[line_start:m.start()]):
                continue                     # new URL(path, 'http://base'): a base for parsing a path
            line = ctx.line_of(code, m.start())
            if line in seen:
                continue
            seen.add(line)
            what = "WebSocket" if scheme == "ws" else "HTTP"
            msg = (f"A URL is built on `{scheme}://`, so the request goes out in plain {what}." if built
                   else f"A plain-{what} URL to `{host}`.")
            hit = Hit(path, line, ctx.snippet(path, line), msg, _hit_scope(ctx, path, m.start(), blank))
            prev_start = code.rfind("\n", 0, max(0, line_start - 1)) + 1
            if _BROWSER_OPEN.search(blank[prev_start:line_end]):
                hit.severity = "low"
                hit.message += " It's opened in the browser rather than fetched by the app; still link to https."
            yield hit
        for m in JS_INSECURE_AUTH.finditer(blank):
            line = ctx.line_of(code, m.start())
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), "`dangerouslyAllowInsecureHttpRequests: true` lets the "
                                                          "OAuth sign-in requests go over plain HTTP.", blank)


# ---------------------------------------------------------------------------- XPL-036 (JS)

# An environment switch (`staging: 'https://…'`, `isStaging ? … : …`) picks the host at run time; the
# release build uses the production entry.
_JS_ENV_WORDS = {"staging", "stage", "stg", "dev", "develop", "development", "qa", "uat", "sandbox", "test", "testing",
                 "preprod", "local", "env", "environment", "environments", "e2e", "debug", "mock"}
JS_URL_HOST = re.compile(r"['\"`]https?://([A-Za-z0-9.-]+)(?::\d+)?(?=[/'\"`?#:])")
JS_DEBUG_PATH = re.compile(r"['\"`](?:https?://[^'\"`\s/]{1,100}(?:/[\w.-]{1,60}){0,6}|/api(?:/[\w.-]{1,60}){0,6})"
                           r"/(?:__debug\w{0,20}|debug|admin/debug)(?:/|['\"`?])")


def _js_nonprod_endpoint(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("http", "debug")):
        if scope_of(path) == "debug" or re.match(r"app\.config\.", path.rsplit("/", 1)[-1]):
            continue                          # app.config.js runs at build time
        seen: Set[int] = set()
        for m in JS_URL_HOST.finditer(code):
            host = m.group(1).lower().rstrip(".")
            if host in ("10.0.2.2", "10.0.3.2"):
                why = "the Android emulator's host address"
            elif _PRIVATE_HOST.match(host):
                why = "a private network address"
            else:
                continue                      # staging host names sit in build-time environment maps in RN apps
            line = ctx.line_of(code, m.start())
            if line in seen or blank[m.start()] not in "'\"`" or js_dev_guarded(code, blank, m.start()):
                continue
            ls, le = _line_span(blank, m.start())
            words = _identifier_words(blank[ls:le]) | _identifier_words(blank[max(0, ls - 120):ls])
            if words & (_JS_ENV_WORDS | _NOT_A_FETCH):
                continue                      # one entry of an environment switch, or a placeholder
            seen.add(line)
            yield _hit_at(ctx, path, code, m.start(), f"`{host}` is {why}, in code that ships.", blank)
        for m in JS_DEBUG_PATH.finditer(code):
            line = ctx.line_of(code, m.start())
            if line in seen or blank[m.start()] not in "'\"`" or js_dev_guarded(code, blank, m.start()):
                continue
            seen.add(line)
            yield _hit_at(ctx, path, code, m.start(), "A debug endpoint is called from code that ships.", blank)


# ---------------------------------------------------------------------------- XPL-037 (JS)

JS_OAUTH_BAD: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\busePKCE\s*:\s*false\b"), "an authorization request without PKCE (`usePKCE: false`)"),
    (re.compile(r"\bresponseType\s*:\s*(?:[\w.]*ResponseType\s*\.\s*Token\b|['\"](?:id_token )?token['\"])"),
     "the implicit flow (`responseType: token`)"),
    (re.compile(r"response_type=(?:id_token(?:\+|%20| ))?token\b(?![-_])"), "the implicit flow (`response_type=token`)"),
    (re.compile(r"\bgrant_type\s*[:=]\s*['\"]?password\b|grant_type=password\b"), "the password grant"),
]


def _js_oauth_flow(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("usePKCE", "responseType", "response_type", "grant_type")):
        seen: Set[int] = set()
        for regex, what in JS_OAUTH_BAD:
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if "PKCE" in what and re.search(r"code_?[Cc]hallenge", blank[max(0, m.start() - 1500):m.start()]):
                    continue                  # the app sends its own PKCE challenge (through `state`)
                if line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), f"OAuth sign-in uses {what}, which RFC 8252 rules out "
                                                              "for native apps.", blank)
