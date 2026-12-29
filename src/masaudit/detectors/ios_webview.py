# SPDX-License-Identifier: Apache-2.0
"""iOS rules: web views, deep links into them, and sign-in callbacks."""

from __future__ import annotations

import bisect
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.cross_code import lets_matching_host_through, weak_host_tests
from masaudit.detectors.ios_code import (
    _ASSIGNED, _body, _code_hits, _enclosing_function, _functions, _paren_balance_cut, _paren_end, _release_code,
    _stored_properties,
)
from masaudit.detectors.ios_project import CODE_SUFFIXES, _is_test_path, _shipping_plists
from masaudit.model import Rule
from masaudit.parsers import plist, xcconfig
from masaudit.textscan import holds_any, name_index, text_memo


# ============================================================================ WebViews


_INSPECTABLE = re.compile(r"\bisInspectable\s*=\s*true\b|\binspectable\s*=\s*YES\b|\bsetInspectable\s*:\s*YES\b")


@detector("ios_webview_inspectable")
def webview_inspectable(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _code_hits(ctx, _INSPECTABLE, "nspectable",
                          "Web inspection is switched on in code that also compiles into release builds.")
    if not rn_expo.is_rn_app(ctx):
        return
    # react-native-webview's `webviewDebuggingEnabled` prop sets isInspectable on iOS 16.4 and later.
    for use in rn_expo.webview_prop(ctx, "webviewDebuggingEnabled"):
        if use.value is True:
            yield Hit(use.path, use.line, ctx.snippet(use.path, use.line),
                      "webviewDebuggingEnabled makes this WebView inspectable from Safari in every build, including "
                      "release.", scope="debug" if use.debug else "")
        elif use.value is rn_expo.UNKNOWN and not (use.debug or use.passthrough):
            ctx.note_unknown(f"{use.path}:{use.line}: webviewDebuggingEnabled is set from `{use.text[:60]}`; "
                             "confirm it is false in release builds.")


_MESSAGE_HANDLER = re.compile(
    r"didReceive\s+(\w+)\s*:\s*WKScriptMessage\b|didReceiveScriptMessage\s*:\s*\(\s*WKScriptMessage\s*\*\s*\)\s*(\w+)"
)
_FRAMEINFO_ANY = re.compile(r"\.\s*frameInfo\b|\bframeInfo\s*\]|\[\s*\w+\s+frameInfo\s*\]")


# A handler that only maps the message to a typed action for its delegate, and touches nothing sensitive.
_DELEGATE_ACTION = re.compile(r"\bdelegate\s*[?!]?\s*\.\s*\w+\s*\(\s*action\s*:")
_HANDLER_SINK = re.compile(r"(?i)URLSession|NextcloudKit|download|upload|keychain|token|password|credential|cookie|"
                           r"FileManager|\.write\s*\(|evaluateJavaScript|callAsyncJavaScript|\.open\s*\(|openURL|"
                           r"\bsend\s*\(|\bpost\w*\s*\(|request|account|session")


_STUB_BODY = re.compile(r"(?:(?:Logger\b[\w.]*|os_log|NSLog|print|debugPrint|assertionFailure|fatalError|"
                        r"logger\b[\w.]*|log\b[\w.]*)\s*\([^;{}]{0,400}\)\s*;?\s*)*")


@detector("ios_message_handler_origin")
def message_handler_origin(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, line, body, code, m, start in _functions(ctx, _MESSAGE_HANDLER):
        param = m.group(1) or m.group(2)
        if not param or param == "_":
            continue
        p = re.escape(param)
        direct = re.compile(rf"\b{p}\s*\.\s*frameInfo\b|\[\s*{p}\s+frameInfo\s*\]"
                            r"|\.\s*frameInfo\s*\.\s*(?:isMainFrame|securityOrigin|request)\b")
        if direct.search(body):
            continue
        inner = body[1:-1].strip()
        # A stub that does nothing with the message, or only logs it (the reply-handler overload does the work).
        if _STUB_BODY.fullmatch(inner):
            continue
        # A trampoline that only forwards the message: the real handler is reported on its own.
        if re.fullmatch(rf"(?:return\s+)?(?:(?:self|[\w]+)[?!]?\s*\.\s*)*userContentController\s*\("
                        rf"[^()]{{0,200}}didReceive\s*:\s*{p}\s*(?:,[^()]{{0,200}})?\)\s*;?", inner):
            continue
        # Passed to a helper in this file that reads frameInfo.
        passes = re.search(rf"[(,]\s*(?:\w+\s*:\s*)?{p}\s*[,)]", body)
        rest = code[:start] + code[start + len(body):]
        if passes and _FRAMEINFO_ANY.search(rest):
            continue
        msg = (f"This script message handler never checks {param}.frameInfo (main frame and securityOrigin), "
               "so any page or iframe in the web view can call it.")
        severity = ""
        if _DELEGATE_ACTION.search(body) and not _HANDLER_SINK.search(body):
            severity = "medium"
            msg += (" It only turns the message into a typed action for its delegate (navigation and UI), "
                    "with no network, file, or credential access here.")
        yield Hit(path, line, ctx.snippet(path, line), msg, severity=severity)


_KVC_TRUE_SWIFT = (r"(?:true|1|kCFBooleanTrue|NSNumber\s*\(\s*(?:value|booleanLiteral)\s*:\s*(?:true|1)\s*\)"
                   r"|true\s+as\s+(?:NSNumber|AnyObject|Any))")
_KVC_FILE_KEYS = r"(allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)"
_KVC_FILE_ACCESS = re.compile(
    r"\bsetValue\s*\(\s*" + _KVC_TRUE_SWIFT + r"\s*,\s*forKey\s*:\s*(?:\"" + _KVC_FILE_KEYS + r"\"|([A-Za-z_][\w.]*))"
    r"|\bsetValue\s*:\s*(?:@YES|@\(\s*YES\s*\)|@1|@true|\[\s*NSNumber\s+numberWithBool\s*:\s*YES\s*\])\s+forKey\s*:\s*"
    r"(?:@\"" + _KVC_FILE_KEYS + r"\"|([A-Za-z_]\w*))"
)


def _kvc_key(code: str, m: re.Match[str]) -> Optional[str]:
    """The preference a match sets: a literal key, or a constant in the same file that holds one."""
    if m.group(1) or m.group(3):
        return m.group(1) or m.group(3)
    name = (m.group(2) or m.group(4) or "").rsplit(".", 1)[-1]
    const = name_index(code, r"\s*(?::\s*(?:String|NSString\s*\*)\s*)?=\s*@?\"" + _KVC_FILE_KEYS + r"\"").get(name)
    return const.group(2) if const else None


@detector("ios_webview_file_access_kvc")
def webview_file_access_kvc(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "FromFileURLs" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=True) or ""
        for m in _KVC_FILE_ACCESS.finditer(code):
            key = _kvc_key(code, m)
            if key is None:
                continue
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"The private WebKit preference {key} is switched on through key-value coding, so a "
                      "file:// page can read other local files" + (" and any web origin." if "Universal" in key
                                                                  else "."))


# One character of an Objective-C argument, or a whole message in it nested up to two levels. A message
# can span lines; `;` ends the statement, and the counts keep each attempt bounded.
_OBJC_ARG = r"(?:[^\[\];]|\[(?:[^\[\];]|\[[^\[\];]{0,200}\]){0,200}\])"
_LOAD_FILE_URL = re.compile(
    r"\bloadFileURL\s*\(\s*[^,;\n]{1,200}?,\s*allowingReadAccessTo\s*:\s*([^\n;]{1,200})"
    # Objective-C: either argument may hold messages two levels deep, `[[NSFileManager defaultManager] ...]`.
    r"|\bloadFileURL\s*:\s*" + _OBJC_ARG + r"{1,200}?\ballowingReadAccessToURL\s*:\s*(" + _OBJC_ARG + r"{1,300})\]"
)
_BROAD_DIR = re.compile(
    r"\b(?:documentDirectory|documentsDirectory|libraryDirectory|applicationSupportDirectory|cachesDirectory"
    r"|NSDocumentDirectory|NSLibraryDirectory|NSApplicationSupportDirectory|NSCachesDirectory|homeDirectory"
    r"|temporaryDirectory)\b|\bNSHomeDirectory\s*\(|\bNSTemporaryDirectory\s*\(|fileURLWithPath\s*:\s*@?\"/\""
)
_NARROWED = re.compile(r"appending(?:PathComponent)?\s*\(|URLByAppendingPathComponent|appendingPathComponent")


def _broad_expr(expr: str) -> bool:
    return bool(_BROAD_DIR.search(expr)) and not _NARROWED.search(expr)


@detector("ios_webview_broad_file_access")
def webview_broad_file_access(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "allowingReadAccessTo" not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        for m in _LOAD_FILE_URL.finditer(code):
            arg = (m.group(1) or m.group(2) or "").strip()
            close = _paren_balance_cut(arg)
            broad = _broad_expr(close)
            if not broad:
                ident = re.match(r"(?:(?:self|Self|[A-Z]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*$", close)
                if ident:
                    name = re.escape(ident.group(1))
                    fstart, _fend = _enclosing_function(code, m.start())
                    before = code[fstart:m.start()]
                    local = False
                    for a in re.finditer(rf"\b{name}\s*(?::\s*[\w.?!]+\s*)?=\s*{_ASSIGNED}", before):
                        broad, local = _broad_expr(a.group(1)), True
                    if not local:
                        # A stored property of the type (`private static let docDir = ...documentDirectory...`).
                        broad = _broad_expr(_stored_properties(code).get(ident.group(1), ""))
            if broad:
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          "The web view may read every file in an app container folder, not only the folder "
                          "that holds the page.")


_LOAD_HTML = re.compile(r"\bloadHTMLString\s*(?:\(\s*|:\s*)")
_PASSWORD_INPUT = re.compile(r"<input\b[^>]{0,400}?\btype\s*=\s*(?:\\?[\"'])?password\b", re.IGNORECASE)


_STRING_DECL = re.compile(r"(?:\b(?:let|var)\s+|\*\s*)(\w+)\s*(?::\s*String\s*)?=\s*")


def _literal_value(code: str, name: str, before: int) -> str:
    """The text assigned to `name` in its last declaration before `before` (a Swift multi-line string, or the
    rest of the statement, at most 4000 characters), or "" when there is none."""
    decls = text_memo(code, ("ios_string_decls",), lambda: _index_by_name(_STRING_DECL.finditer(code)))
    ends = decls.get(name, [])
    i = bisect.bisect_left(ends, before) - 1
    if i < 0:
        return ""
    start = ends[i]
    if code.startswith('"""', start):
        close = code.find('"""', start + 3, start + 20000)
        return code[start:close if close != -1 else start]
    stop = code.find(";", start, start + 4000)
    line_end = code.find("\n", start, start + 4000)
    end = stop if stop != -1 and (code.startswith("@", start) or line_end == -1 or stop < line_end) else line_end
    return code[start:end if end != -1 else start + 4000]


def _index_by_name(matches: Iterable[re.Match[str]]) -> Dict[str, List[int]]:
    out: Dict[str, List[int]] = {}
    for d in matches:
        out.setdefault(d.group(1), []).append(d.end())
    return out


@detector("ios_webview_password_input")
def webview_password_input(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, ("loadHTMLString",)):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None or not _PASSWORD_INPUT.search(code):
            continue
        for m in _LOAD_HTML.finditer(code):
            arg = code[m.end():m.end() + 4000]
            # `page`, `self.page`, `Self.page`, `LoginPage.html`: a constant this file defines.
            ident = re.match(r"(?:(?:self|Self|[A-Z]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*[,\s\]]", arg)
            if ident and ident.group(1) not in ("String", "NSString"):
                html = _literal_value(code, ident.group(1), m.start())
            else:
                close = arg.find('"""', 3) if arg.startswith('"""') else -1
                html = arg[:close] if close != -1 else arg.split("\n", 1)[0]
            if _PASSWORD_INPUT.search(html):
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          "The HTML loaded here has a password input, so the password lives in the page's DOM "
                          "where any script in the web view can read it.")


_DEEPLINK_HANDLER = re.compile(
    r"\bfunc\s+application\s*\([^)]{0,200}?\bopen\s+(\w+)\s*:\s*URL\b"
    r"|\bfunc\s+scene\s*\([^)]{0,200}?\bopenURLContexts\s+(\w+)\s*:"
    r"|\bfunc\s+application\s*\([^)]{0,200}?\bcontinue\s+(\w+)\s*:\s*NSUserActivity"
    r"|\bfunc\s+scene\s*\([^)]{0,200}?\bcontinue\s+(\w+)\s*:\s*NSUserActivity"
    r"|\.onOpenURL\s*(?:\(\s*perform\s*:\s*)?(?=\{\s*(\w+)\s+in)"
    # Objective-C: -application:openURL:options:, -application:continueUserActivity:restorationHandler:
    r"|-\s*\(\s*BOOL\s*\)\s*application\s*:\s*\([^)]{0,80}\)\s*\w+\s+openURL\s*:\s*\(\s*NSURL\s*\*\s*\)\s*(\w+)"
    r"|-\s*\(\s*BOOL\s*\)\s*application\s*:\s*\([^)]{0,80}\)\s*\w+\s+continueUserActivity\s*:"
    r"\s*\(\s*NSUserActivity\s*\*\s*\)\s*(\w+)"
)
_WEB_LOAD = re.compile(r"\.load\s*\(\s*(?:URLRequest\s*\(\s*url\s*:|request\s*\()|\bloadFileURL\s*\(|\bloadHTMLString\s*\("
                       r"|\bloadRequest\s*:|\bloadFileURL\s*:|\bloadHTMLString\s*:")    # the last three: Objective-C
_HOST_ALLOWLIST = re.compile(r"\.host\s*(?:==|!=)\s*\"|\"\s*(?:==|!=)\s*\w+\s*\.host\b|allowed\w*\s*\.contains\s*\("
                             r"|\.contains\s*\(\s*\w+\s*\.host\b|switch\s+[\w.?]+\.host\b|trusted\w*Host"
                             r"|\.host\s+isEqualToString\s*:|containsObject\s*:\s*[\w.]+\.host\b")   # Objective-C
# `if url.host == "ads.example" { return }` blocks one host and lets every other through: not an allowlist.
_HOST_BLOCKLIST = re.compile(r"\bif\s+(?:[\w.?]+\.host\s*==\s*\"[^\"\n]*\"|\"[^\"\n]*\"\s*==\s*[\w.?]+\.host"
                             r"|(?:blocked|denied|banned|black)\w*\s*\.contains\s*\([^()\n]*\))\s*\{\s*return\b"
                             r"|\bif\s*\(\s*\[\s*[\w.]+\.host\s+isEqualToString\s*:\s*@?\"[^\"\n]*\"\s*\]\s*\)\s*\{?\s*return\b",
                             re.IGNORECASE)
_CALL_WITH = r"\b(\w+)\s*\(\s*(?:\w+\s*:\s*)?{v}\b"


def _taint(body: str, seeds: Set[str]) -> Set[str]:
    """The seed names plus local constants derived from them (three rounds of `let x = f(seed)`, or
    Objective-C `NSURLRequest *x = [... seed];`)."""
    names = set(seeds)
    for _ in range(3):
        for a in re.finditer(r"\b(?:let|var)\s+(\w+)\s*(?::\s*[\w.?!<>\[\]]+\s*)?=\s*([^\n{;]+)"
                             r"|\b[A-Z]\w*\s*\*\s*(\w+)\s*=\s*([^{;]+)", body):
            name, value = (a.group(1), a.group(2)) if a.group(1) else (a.group(3), a.group(4))
            if name not in names and any(re.search(rf"\b{re.escape(n)}\b", value) for n in names):
                names.add(name)
    return names


def _tainted_load(body: str, seeds: Set[str]) -> Optional[int]:
    """Offset of a web view load whose arguments derive from the seed names, if any."""
    names = _taint(body, seeds)
    for m in _WEB_LOAD.finditer(body):
        if m.group().endswith(":"):             # Objective-C: the message's arguments, up to the statement end
            stop = body.find(";", m.end(), m.end() + 400)
            args = body[m.start():stop if stop != -1 else m.end() + 400]
        else:
            end = _paren_end(body, body.find("(", m.start()))
            args = body[m.start():end if end != -1 else m.end() + 200]
        if any(re.search(rf"\b{re.escape(n)}\b", args) for n in names):
            return m.start()
    return None


@detector("ios_deeplink_webview")
def deeplink_webview(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, line, body, code, m, start in _functions(ctx, _DEEPLINK_HANDLER,
                                                       literals=("UIApplication", "UIScene", "onOpenURL")):
        param = next((g for g in m.groups() if g), None)
        if not param or param == "_":
            continue
        if _HOST_ALLOWLIST.search(_HOST_BLOCKLIST.sub(" ", body)):
            continue
        seeds = {param}
        offset = _tainted_load(body, seeds)
        where = (start, body)
        if offset is None:
            # One level into helpers defined in this file that receive the URL.
            names = "|".join(re.escape(n) for n in sorted(_taint(body, seeds)))
            for call in re.finditer(_CALL_WITH.format(v=f"(?:{names})"), body):
                fn = call.group(1)
                for f in re.finditer(rf"\bfunc\s+{re.escape(fn)}\s*\(\s*(?:\w+\s+)?(\w+)\s*:", code):
                    span = _body(code, f.end())
                    if span is None:
                        continue
                    hbody = code[span[0]:span[1]]
                    if _HOST_ALLOWLIST.search(_HOST_BLOCKLIST.sub(" ", hbody)):
                        continue
                    off = _tainted_load(hbody, {f.group(1)})
                    if off is not None:
                        offset, where = off, (span[0], hbody)
                        break
                if offset is not None:
                    break
        if offset is None:
            continue
        hit_line = ctx.line_of(code, where[0] + offset)
        yield Hit(path, hit_line, ctx.snippet(path, hit_line),
                  f"A URL that arrives through a deep link or universal link (handler at line {line}) is loaded "
                  "into a web view with no exact host allowlist.")


# WKNavigationDelegate: webView(_:decidePolicyFor:decisionHandler:) and the async form, Swift and Objective-C.
_DECIDE_POLICY = re.compile(r"\bdecidePolicyFor\s+(?:\w+\s*:\s*)?(?:\w+\s*:\s*)?WKNavigationAction\b"
                            r"|\bdecidePolicyForNavigationAction\s*:")
_POLICY_ALLOW = re.compile(r"\.allow\b|\bWKNavigationActionPolicyAllow\b")
_POLICY_CANCEL = re.compile(r"\.cancel\b|\bWKNavigationActionPolicyCancel\b")


@detector("ios_webview_weak_host")
def webview_weak_host(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _line, body, blank, _m, start in _functions(ctx, _DECIDE_POLICY, literals=("decidePolicyFor",)):
        code = _release_code(ctx, path, keep_strings=True) or ""
        for w in weak_host_tests(code, blank, start, start + len(body)):
            if not lets_matching_host_through(blank, w, start, start + len(body), _POLICY_ALLOW, _POLICY_CANCEL):
                continue
            line = ctx.line_of(code, w.start)
            yield Hit(path, line, ctx.snippet(path, line),
                      f"This check decides which pages the web view may open, and it also accepts look-alike domains "
                      f"such as {w.example}.")
            break


# ============================================================================ deep links


_SDK_SCHEMES = re.compile(r"^(?:com\.googleusercontent\.apps\.|fb\d|msauth\.)", re.IGNORECASE)
_AUTH_WORDS = re.compile(
    r"(?:^|[/._?&=#-])(?:oauth2?|callback|redirect|auth|authori[sz]e|login|signin|sign-in|sso)(?=$|[/._?&=#-])",
    re.IGNORECASE)
_NON_AUTH_CTX = re.compile(r"checkout|billing|payment|3ds|threeDS|paypal|stripe|donat", re.IGNORECASE)
_AUTH_CTX = re.compile(r"oauth|authorize|\bsso\b|login|signIn|sign_in", re.IGNORECASE)
_SCHEME_LITERAL = re.compile(r'"([A-Za-z][A-Za-z0-9+.\-]*)://([^"\s]*)"')
_ASWEB = re.compile(r"ASWebAuthenticationSession\s*\(")
_CALLBACK_SCHEME = re.compile(r"callbackURLScheme\s*:\s*(?!nil\b)([^\s,)][^,)\n]*)"
                              r"|callback\s*:\s*\.customScheme\s*\(\s*([^)\n]*)\)")
_HTTPS_CALLBACK = re.compile(r"callback\s*:\s*\.https\s*\(")
_COOKIE_SYNC_CTX = re.compile(r"(?i)cookie|sync\w*with\w*browser|browser\w*sync")
_CODE_FLOW_CTX = re.compile(r"(?i)oauth|authorize|code_challenge|codeVerifier|\bsso\b|login|signIn|sign_in|token")
# flutter_web_auth / flutter_web_auth_2: ASWebAuthenticationSession on iOS.
_FLUTTER_WEB_AUTH = re.compile(r"\bFlutterWebAuth2?\s*\.\s*authenticate\s*\(")


def _flutter_web_auth_files(ctx: Context) -> Iterator[Tuple[str, str]]:
    for path in ctx.files(".dart"):
        raw = ctx.text(path)
        if raw is None or "FlutterWebAuth" not in raw or _is_test_path(path) or path.endswith("_test.dart"):
            continue
        code = ctx.code(path, keep_strings=True)
        if code:
            yield path, code
_AVAILABLE_174 = re.compile(r"#available\s*\(\s*iOS\s+17\.4\b")


def _url_schemes(ctx: Context) -> Set[str]:
    schemes: Set[str] = set()
    for doc in _shipping_plists(ctx):
        types = plist.get(doc.data, "CFBundleURLTypes")
        if not isinstance(types, list):
            continue
        for t in types:
            for s in (plist.get(t, "CFBundleURLSchemes") or []):
                if not isinstance(s, str):
                    continue
                if xcconfig.is_unresolved(s):
                    ctx.note_unknown(f"URL scheme {s} in {doc.path} comes from a build variable.")
                    continue
                schemes.add(s.lower())
    return schemes


def _unreachable_else_spans(code: str) -> List[Tuple[int, int]]:
    """`else` blocks of `if #available(iOS 17.4, *)`: the custom-scheme fallback there never runs on
    an OS that has the https callback, and is reported once through the main branch instead."""
    spans = []
    for m in _AVAILABLE_174.finditer(code):
        body = _body(code, m.end(), max_gap=200)
        if body is None:
            continue
        rest = re.match(r"\s*else\s*\{", code[body[1]:body[1] + 200])
        if rest:
            span = _body(code, body[1])
            if span:
                spans.append(span)
    return spans


def _resolve_scheme(expr: str, code_by_path: Dict[str, str], schemes: Set[str]) -> Optional[str]:
    """The registered scheme an ASWebAuthenticationSession callback expression names, if we can tell."""
    expr = expr.strip()
    lit = re.fullmatch(r'"([A-Za-z][A-Za-z0-9+.\-]*)"', expr)
    if lit:
        return lit.group(1).lower()
    name = re.search(r"(\w+)\s*$", expr)
    if not name:
        return None
    rx = re.compile(rf"\b{re.escape(name.group(1))}\s*(?::\s*String\s*)?=\s*\"([A-Za-z][A-Za-z0-9+.\-]*)\"")
    for code in code_by_path.values():
        for d in rx.finditer(code):
            if d.group(1).lower() in schemes:
                return d.group(1).lower()
    return None


# The session receives its own callback, so no other app gets the code through the OS; what remains is an app
# starting sign-in with your client ID and scheme (low).
_IN_SESSION = (" The session receives the callback itself, so the code doesn't pass through the OS; another app "
               "can still start sign-in with your client ID and scheme.")


@detector("ios_custom_scheme_auth")
def custom_scheme_auth(ctx: Context, rule: Rule) -> Iterable[Hit]:
    schemes = {s for s in _url_schemes(ctx) if not _SDK_SCHEMES.match(s)}
    files: Dict[str, str] = {}
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path):
            continue
        raw = ctx.text(path)
        if raw is None or ("://" not in raw and "ASWebAuthenticationSession" not in raw
                           and "callbackURLScheme" not in raw):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is not None:
            files[path] = code
    groups: Dict[Any, List[Tuple[int, str, int, str]]] = {}     # key -> [(rank, path, line, message)]
    order: List[Any] = []
    low: Set[Tuple[str, int]] = set()

    def add(key: Any, rank: int, path: str, line: int, message: str) -> None:
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append((rank, path, line, message))

    # The app's own WKWebView catches the redirect (a navigation delegate that looks at it and cancels).
    captured = any("decidePolicyFor" in code and re.search(r"(?i)redirect", code) for code in files.values())
    for path, code in files.items():
        seen_lines: Set[int] = set()
        dead = _unreachable_else_spans(code)
        https_here = bool(_HTTPS_CALLBACK.search(code))
        for m in _ASWEB.finditer(code):
            close = _paren_end(code, m.end() - 1, limit=1200)
            window = code[m.end():close if close != -1 else m.end() + 600]
            c = _CALLBACK_SCHEME.search(window)
            if not c:
                continue
            at = m.end() + c.start()
            if any(s <= at < e for s, e in dead):
                continue
            fstart, _fend = _enclosing_function(code, m.start())
            fhead = code[fstart:min(len(code), fstart + 200)].split("{", 1)[0]
            _fend = max(_fend, close if close != -1 else m.end())
            url_arg = re.search(r"url\s*:\s*([^,)\n]+)", window)
            context = " ".join([fhead, url_arg.group(1) if url_arg else "", c.group(0), path])
            if _NON_AUTH_CTX.search(context) and not _AUTH_CTX.search(context):
                continue
            line = ctx.line_of(code, at)
            seen_lines.add(line)
            scheme = _resolve_scheme(c.group(1) or c.group(2) or "", files, schemes)
            if https_here:
                msg = ("The web sign-in session still returns through a custom URL scheme as the fallback for "
                       "iOS before 17.4; any app can register that scheme.")
            else:
                msg = "The sign-in session returns through a custom URL scheme, which isn't tied to your app."
            msg += _IN_SESSION
            low.add((path, line))
            # A session that only shares Safari cookies (a browser sync) returns no authorization code.
            surround = code[max(0, fstart - 600):_fend]
            if _COOKIE_SYNC_CTX.search(surround) and not _CODE_FLOW_CTX.search(surround):
                msg += (" This session looks like a browser cookie sync rather than an OAuth code callback, so "
                        "less rides on the redirect.")
                low.add((path, line))
            add(scheme or ("asweb", path, line), 0, path, line, msg)
        for m in _SCHEME_LITERAL.finditer(code):
            scheme, rest = m.group(1).lower(), m.group(2)
            if scheme not in schemes or not _AUTH_WORDS.search(rest) or _NON_AUTH_CTX.search(rest):
                continue
            line = ctx.line_of(code, m.start())
            if line in seen_lines or any(s <= m.start() < e for s, e in dead):
                continue
            seen_lines.add(line)
            message = f"Auth redirect {scheme}://{rest} uses a custom URL scheme registered in CFBundleURLTypes."
            if captured:
                message += (" A web view navigation delegate in the app catches the redirect, so it may never "
                            "reach the OS; another app can still start sign-in with your client ID and scheme.")
                low.add((path, line))
            add(scheme, 1, path, line, message)
    for path, code in _flutter_web_auth_files(ctx):
        for m in _FLUTTER_WEB_AUTH.finditer(code):
            close = _paren_end(code, m.end() - 1, limit=1200)
            args = code[m.end():close if close != -1 else m.end() + 600]
            c = re.search(r"\bcallbackUrlScheme\s*:\s*([^,)\n]+)", args)
            if not c or re.search(r"\bhttpsHost\s*:", args):
                continue
            expr = c.group(1).strip()
            lit = re.fullmatch(r"['\"]([^'\"]*)['\"]", expr)
            if not lit:
                name = re.search(r"(\w+)\s*$", expr)
                d = name and re.search(r"\b" + re.escape(name.group(1)) + r"\s*=\s*['\"]([^'\"]*)['\"]", code)
                lit = d or None
            scheme = lit.group(1).lower() if lit else None
            if scheme == "https":
                continue
            line = ctx.line_of(code, m.start())
            low.add((path, line))
            add(scheme or ("flutter", path, line), 0, path, line,
                "FlutterWebAuth2 opens ASWebAuthenticationSession on iOS and returns through the custom URL scheme "
                f"`{scheme or expr}`, which isn't tied to your app." + _IN_SESSION)
    for key in order:
        items = sorted(groups[key], key=lambda x: x[0])
        _rank, path, line, message = items[0]
        others = [f"{p}:{ln}" for _r, p, ln, _msg in items[1:]]
        if others:
            shown = ", ".join(others[:4]) + (f" and {len(others) - 4} more" if len(others) > 4 else "")
            message += f" Same scheme also at {shown}."
        yield Hit(path, line, ctx.snippet(path, line), message, severity="low" if (path, line) in low else "")
