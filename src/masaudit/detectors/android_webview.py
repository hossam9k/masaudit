# SPDX-License-Identifier: Apache-2.0
"""Android rules: WebView settings, bridges, and the URLs it loads."""

from __future__ import annotations

import re
from typing import Iterable, Iterator, List, Optional, Set

from masaudit import guards
from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.android_code import (
    CODE_SUFFIXES, _TYPED_TEXT, _args, _class_at, _conditions, _function_at, _is_import, _match, _sites,
    _string_constants,
)
from masaudit.detectors.android_project import (
    _class_index, _code_files, _debug_flags, _debug_only, _exposed, _hit, _manifests, _sdk_value,
)
from masaudit.detectors.cross_code import WeakHostTest, lets_matching_host_through, weak_host_tests
from masaudit.model import Rule
from masaudit.parsers import manifest
from masaudit.textscan import text_memo


# ---------------------------------------------------------------------------- WebView

_WV_DEBUG = re.compile(r"\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)")


_DEBUGGISH = re.compile(r"BuildConfig\.DEBUG|FLAG_DEBUGGABLE|R\.bool\.|[Dd]ebug")


_MIXED_ALWAYS = re.compile(r"(?:mixedContentMode\s*=\s*|setMixedContentMode\s*\(\s*)(?:WebSettings\.)?"
                           r"(?:MIXED_CONTENT_ALWAYS_ALLOW\b|0\b)")


@detector("android_mixed_content")
def mixed_content(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or "ixedContentMode" not in raw:
            continue
        blank = ctx.code(path, keep_strings=False)
        if blank is None:
            continue
        for m in _MIXED_ALWAYS.finditer(blank):
            line = ctx.line_of(blank, m.start())
            yield Hit(path, line, ctx.snippet(path, line), "The WebView always allows HTTP content inside HTTPS pages.")
    if not rn_expo.is_rn_app(ctx):
        return
    # react-native-webview: mixedContentMode="never" is the default; "always" maps to MIXED_CONTENT_ALWAYS_ALLOW
    # and "compatibility" to MIXED_CONTENT_COMPATIBILITY_MODE (images and media over HTTP, not scripts).
    for use in rn_expo.webview_prop(ctx, "mixedContentMode"):
        if use.inline_html:
            continue                     # no https page, so nothing is mixed
        scope = "debug" if use.debug else ""
        if use.value == "always":
            yield Hit(use.path, use.line, ctx.snippet(use.path, use.line),
                      "mixedContentMode=\"always\" lets this WebView load HTTP scripts inside HTTPS pages on Android.",
                      scope=scope)
        elif use.value == "compatibility":
            yield Hit(use.path, use.line, ctx.snippet(use.path, use.line),
                      "mixedContentMode=\"compatibility\" lets this WebView load HTTP images and media inside HTTPS "
                      "pages on Android, which a network attacker can replace.", scope=scope, severity="low")
        elif use.value is rn_expo.UNKNOWN and not (use.debug or use.passthrough):
            ctx.note_unknown(f"{use.path}:{use.line}: mixedContentMode is set from `{use.text[:60]}`; confirm it is "
                             "\"never\" in release builds.")


_INTERNAL_BUILD = re.compile(r"(?i)debug|flavor|build_?type|internal|staging|\bqa\b|\bdev\b|isDev|beta|alpha|nightly")


def _maybe_debug(cond: str, flags: guards.Classifier) -> bool:
    """The condition mentions a debug flag, but whether a release build can meet it isn't clear. `!DEBUG` is clear
    (release only), and so is `DEBUG || force`: `force` has nothing to do with the build."""
    if not _DEBUGGISH.search(cond) or guards.implies(cond, flags)[1]:
        return False
    others = [c for c in guards.alternatives(cond) if not guards.implies(c, flags)[0]]
    return any(_INTERNAL_BUILD.search(c) for c in others)


@detector("android_webview_debugging")
def webview_debugging(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "setWebContentsDebuggingEnabled"):
        if "/src/debug/" in "/" + path:
            continue                          # Gradle compiles this folder into debug builds only
        for m in _sites(_WV_DEBUG.finditer(blank)):
            if _debug_only(ctx, blank, m.start()):
                continue
            line = ctx.line_of(blank, m.start())
            lo, _hi, _fn = _function_at(blank, m.start())
            if any(_maybe_debug(c, _debug_flags(ctx, blank)) for c in _conditions(blank, lo, m.start())):
                ctx.note_unknown(f"{path}:{line}: WebView debugging depends on a condition that mentions a debug "
                                 "flag masaudit can't resolve; confirm it's false in release.")
                continue
            yield _hit(ctx, path, line, "WebView debugging is turned on for every build, including release.")
    if rn_expo.is_rn_app(ctx):
        yield from _js_webview_debugging(ctx, "Android")


def _js_webview_debugging(ctx: Context, platform: str) -> Iterator[Hit]:
    """react-native-webview's `webviewDebuggingEnabled` prop (Chrome DevTools on Android, Safari on iOS)."""
    for use in rn_expo.webview_prop(ctx, "webviewDebuggingEnabled"):
        if use.value is True:
            yield Hit(use.path, use.line, ctx.snippet(use.path, use.line),
                      f"webviewDebuggingEnabled is on for this WebView in every build, so on {platform} anyone with "
                      "the device can inspect the page and run scripts in it.", scope="debug" if use.debug else "")
        elif use.value is rn_expo.UNKNOWN and not (use.debug or use.passthrough):
            ctx.note_unknown(f"{use.path}:{use.line}: webviewDebuggingEnabled is set from `{use.text[:60]}`; "
                             "confirm it is false in release builds.")


_URL_SOURCE = re.compile(
    r"getStringExtra\s*\(|getQueryParameter\s*\(|\bintent\??\.data(?:String)?\b"
    r"|getIntent\(\)\s*\.\s*getData(?:String)?\s*\(|\bintent\??\.extras\??\.getString\s*\("
    r"|getExtras\(\)\s*\.\s*getString\s*\("
)
_LOAD_URL = re.compile(r"\.loadUrl\s*\(")
_STRING_ASSIGN = re.compile(r"(?:\bval|\bvar|\bString|\bUri)\s+(\w+)\s*(?::\s*(?:String|Uri)\??\s*)?=\s*([^;\n]*)")
_URL_CHECK = re.compile(r"\bsanitize\w*\s*\(|\b\w*[Aa]llow\w*\s*\(|\bisSafe\w*\s*\(|\bisTrusted\w*\s*\(")


@detector("android_webview_untrusted_url")
def webview_untrusted_url(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "loadUrl"):
        inspects_host = bool(re.search(r"\.host\b|getHost\s*\(", blank))
        tainted = {m.group(1) for m in _STRING_ASSIGN.finditer(blank)
                   if _URL_SOURCE.search(m.group(2)) and not _URL_CHECK.search(m.group(2))}
        for m in _sites(_LOAD_URL.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            first = blank[spans[0][0]:spans[0][1]]
            name = re.fullmatch(r"\s*(\w+)\s*(?:!!|\.toString\(\))?\s*", first)
            if (_URL_SOURCE.search(first) and not _URL_CHECK.search(first)) or (name and name.group(1) in tainted):
                lo, _hi, _fn = _function_at(blank, m.start())
                weak = weak_host_tests(code, blank, lo, m.start())
                if inspects_host and not weak:
                    continue          # the file inspects the host: assume an allowlist check
                if not _exposed(ctx, path, blank, m.start(), "a WebView loads an intent URL"):
                    continue
                line = ctx.line_of(blank, m.start())
                yield _hit(ctx, path, line, _weak_host_message(ctx, blank, weak[0], "The WebView loads a URL that came "
                                                               "from an intent or deep link") if weak else
                           "The WebView loads a URL that came from an intent or deep link, with no host check.")


def _weak_host_message(ctx: Context, blank: str, weak: WeakHostTest, what: str) -> str:
    return (f"{what}, and the check on line {ctx.line_of(blank, weak.start)} also accepts look-alike domains such as "
            f"{weak.example}.")


_LOAD_CALL = re.compile(r"(?<![\w$])(?P<fn>loadUrl|loadDataWithBaseURL)\s*\(")
_HTTPS_LIT = re.compile(r"\s*\"https://")
_ASSET_LIT = re.compile(r"\s*\"file:///android_(?:asset|res)/")
_LOCAL_LIT = re.compile(r"\s*\"(?:file|content):")
_CONFIG_URL = re.compile(r"\s*BuildConfig\s*\.\s*\w*(?:URL|Url|HOST|Host|ORIGIN|Origin)\w*\s*")


def _webview_loads(ctx: Context, code: str, blank: str) -> Set[str]:
    """What the WebView loads in this file, one kind per loadUrl / loadDataWithBaseURL call:
    https (a fixed https:// page), asset (file:///android_asset/), config (a BuildConfig URL), local
    (another file: or content: page, or HTML with a file: base URL), inline (HTML with a null base URL),
    tainted (an intent or deep-link URL), or var (anything masaudit can't resolve). Empty when the file loads nothing."""
    consts = _string_constants(ctx)
    tainted = {m.group(1) for m in _STRING_ASSIGN.finditer(blank)
               if _URL_SOURCE.search(m.group(2)) and not _URL_CHECK.search(m.group(2))}
    kinds: Set[str] = set()
    for m in _sites(_LOAD_CALL.finditer(blank)):
        if _is_import(blank, m.start()) or re.search(r"\bfun\s+$|\bvoid\s+$", blank[max(0, m.start() - 12):m.start()]):
            continue          # a declaration, not a call
        spans = _args(blank, m.end() - 1)
        if not spans:
            continue
        first = code[spans[0][0]:spans[0][1]].strip()
        bare = blank[spans[0][0]:spans[0][1]].strip()
        cm = re.fullmatch(r"(?:[\w.]+\.)?([A-Z][A-Z0-9_]*)", first)
        if cm and cm.group(1) in consts:
            first = "\"" + consts[cm.group(1)] + "\""
        if re.match(r"\s*\"(?:about:blank|javascript:)", first):
            continue          # an empty page, or a script run in the page already loaded
        if m.group("fn") == "loadDataWithBaseURL" and first == "null":
            kinds.add("inline")
        elif m.group("fn") == "loadDataWithBaseURL" and _LOCAL_LIT.match(first):
            kinds.add("local")
        elif _ASSET_LIT.match(first):
            kinds.add("asset")
        elif _LOCAL_LIT.match(first):
            kinds.add("local")
        elif _HTTPS_LIT.match(first):
            kinds.add("https")
        elif _CONFIG_URL.fullmatch(first):
            kinds.add("config")
        elif _URL_SOURCE.search(bare) or re.sub(r"!!|\.toString\(\)", "", bare).strip() in tainted:
            kinds.add("tainted")
        else:
            kinds.add("var")
    return kinds


def _browser_file(ctx: Context, path: str) -> bool:
    """A browser's own tab code: the app is a browser (category APP_BROWSER) and the file is named for it.
    Its WebView navigates to whatever URL the user types or another app sends."""
    def compute() -> bool:
        for _p, root in _manifests(ctx):
            for f in root.iter("intent-filter"):
                if "android.intent.category.APP_BROWSER" in manifest.names(f, "category"):
                    return True
        return False
    return bool(ctx.memo("browser_app", compute)) and "Browser" in path.rsplit("/", 1)[-1]


def _origin_kinds(ctx: Context, path: str, code: str, blank: str) -> Set[str]:
    kinds = _webview_loads(ctx, code, blank)
    if _browser_file(ctx, path):
        kinds.add("tainted")
    return kinds


# `webView.addJavascriptInterface(` or a bare call inside `webView.apply { }` or a WebView subclass.
_ADD_JS = re.compile(r"(?:\.|(?<![\w.$]))addJavascriptInterface\s*\(")
# What comes before a declaration (`fun addJavascriptInterface(`, `public void addJavascriptInterface(`).
_DECL_BEFORE = re.compile(r"(?:\bfun|\bvoid|\b(?!return\b|else\b|in\b|is\b)[A-Za-z_]\w*(?:<[^<>\n]*>)?\??)[ \t]+$")
_FIXED_ORIGINS = {"https", "asset", "config"}
# A host allowlist or an origin test on the page URL (reading webView.url alone isn't a check).
_ORIGIN_CHECK = re.compile(r"allowed(?:Domains|Hosts|Origins|Urls)|isAllowed\w*\(|\.host\s+(?:!)?in\b|\bhost\s*[!=]=|"
                           r"getHost\(\)\s*\.equals|originAllowList|\bisTrusted\w*\(|\bis\w*(?:Url|Domain|Origin|Host)\s*\(",
                           re.IGNORECASE)


_LOADS_PAGE = re.compile(r"\b(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\b")
_LOCAL_WEBVIEW = re.compile(r"\b(?:val|WebView)\s+(\w{1,80})\s*(?::\s*WebView\s*)?=\s*(?:new\s+)?WebView\s*\(")
# The WebView goes to other code: an argument, a return value, another variable, or a scope function.
_HANDED_ON = re.compile(r"[(,]\s*(\w{1,80})\s*[,)]|\breturn\s+(\w{1,80})\b|=\s*(\w{1,80})\s*(?:[;\n]|$)|"
                        r"(?<![\w.])(\w{1,80})\s*\.\s*(?:apply|also|run|let)\b")


def _pageless_webviews(blank: str) -> Set[str]:
    """Variables holding a WebView this file makes, loads no page in, and hands to no other code. It only runs the
    app's own script, so no web page ever sees its bridge."""
    if _LOADS_PAGE.search(blank):
        return set()
    made = set(_LOCAL_WEBVIEW.findall(blank))
    return made - {name for m in _HANDED_ON.finditer(blank) for name in m.groups() if name} if made else made


@detector("android_js_bridge")
def js_bridge(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "addJavascriptInterface"):
        for m in _sites(_ADD_JS.finditer(blank)):
            if not m.group(0).startswith(".") and (
                    _is_import(blank, m.start())
                    or _DECL_BEFORE.search(blank, max(0, m.start() - 80), m.start())):
                continue          # a declaration or an override, not a call
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            owner = re.search(r"(?<![\w.])(\w{1,80})\s*$", blank[max(0, m.start() - 100):m.start()])
            if owner and owner.group(1) in text_memo(blank, ("pageless_webviews",),
                                                     lambda b=blank: _pageless_webviews(b)):
                continue
            obj = blank[spans[0][0]:spans[0][1]].strip()
            cm = re.match(r"(?:new\s+)?([A-Z]\w*)\s*\(", obj)
            where = [path]
            if cm:
                where += _class_index(ctx)[2].get(cm.group(1), [])
            checked = all(_ORIGIN_CHECK.search(ctx.code(p, False) or "") for p in where[1:]) if len(where) > 1 \
                else bool(text_memo(blank, ("origin_check",), lambda b=blank: _ORIGIN_CHECK.search(b)))
            line = ctx.line_of(blank, m.start())
            if checked:
                ctx.note_unknown(f"{path}:{line}: the JavaScript bridge appears to check the page origin in code; "
                                 "confirm every @JavascriptInterface method checks it.")
                continue
            kinds = text_memo(blank, ("origin_kinds", path),
                              lambda p=path, c=_code, b=blank: _origin_kinds(ctx, p, c, b))
            if kinds and kinds <= _FIXED_ORIGINS:
                yield _hit(ctx, path, line, "addJavascriptInterface exposes native methods to every frame in this "
                                            "WebView. It loads only fixed https or bundled pages, so an attacker needs "
                                            "a frame or script inside them.", severity="medium")
                continue
            yield _hit(ctx, path, line, "addJavascriptInterface exposes native methods to every frame in this WebView.")


_OVERRIDE_URL = re.compile(r"\bshouldOverrideUrlLoading\s*\(")
# Anything that inspects or compares the URL: its parts, a string test, or an allowlist helper.
_URL_INSPECT = re.compile(r"\.\s*(?:host|scheme|path|authority)\b|\bget(?:Host|Scheme|Path|Authority)\s*\(|startsWith|endsWith"
                          r"|\bcontains\s*\(|\bequals\s*\(|==|\bmatches\s*\(|\bin\b|[Aa]llow|[Tt]rust|[Ss]afe|[Dd]omain"
                          r"|[Ww]hitelist|[Bb]lacklist|[Dd]eny|[Bb]lock|[Oo]rigin|\bwhen\b|\bswitch\b|\bif\b")
_RETURN = re.compile(r"\breturn\b\s*([^;\n}]*)")


def _js_files(ctx: Context) -> List[str]:
    """Files that turn JavaScript on in a WebView."""
    return ctx.memo("js_files", lambda: [p for p, _c, b in _code_files(ctx, "avaScriptEnabled") if _JS_ON.search(b)])


@detector("android_webview_no_url_check")
def webview_no_url_check(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "shouldOverrideUrlLoading"):
        reported: Set[str] = set()          # one finding per class (the two overloads are one client)
        for m in _sites(_OVERRIDE_URL.finditer(blank)):
            head = blank[max(0, m.start() - 60):m.start()]
            if not re.search(r"\b(?:fun|boolean)\s*$", head):
                continue                          # a call (super.shouldOverrideUrlLoading), not the override
            close = _match(blank, m.end() - 1, "(", ")")
            after = re.match(r"\s*(?::\s*Boolean\s*)?(\{|=)", blank[close + 1:close + 40])
            if not after:
                continue
            if after.group(1) == "=":
                # The expression after `=`, which may start on the next line: `fun f(...)\n    = false`.
                start = close + 1 + after.end()
                end = blank.find("\n", start)
                body = blank[start:end if end >= 0 else len(blank)]
                if not body.strip() and end >= 0:            # `=` ends the line; the value is on the next one
                    nxt = blank.find("\n", end + 1)
                    body = blank[end + 1:nxt if nxt >= 0 else len(blank)]
                    start = end + 1
                returns = [body]
            else:
                start = close + 1 + after.end() - 1
                close = _match(blank, start, "{", "}")
                body = blank[start:close + 1]
                returns = [r.group(1) for r in _RETURN.finditer(body)]
            if not returns:
                continue
            weak = _lets_look_alikes_in(code, blank, start, start + len(body), returns)
            if weak is None and _URL_INSPECT.search(body):
                continue
            values = {re.sub(r"\s+", "", r) for r in returns}
            loads_itself = bool(re.search(r"\.\s*loadUrl\s*\(", body))
            if weak is None and not (values <= {"false"} or re.fullmatch(r"super\.shouldOverrideUrlLoading\(.*\)", "".join(values))
                    or (values <= {"true"} and loads_itself)):
                continue
            cls = _class_at(blank, m.start())
            if cls in reported:
                continue
            js = path in _js_files(ctx) or (cls and ctx.memo("js_ref:" + cls, lambda c=cls: any(
                re.search(r"\b" + re.escape(c) + r"\b", ctx.code(p, False) or "") for p in _js_files(ctx))))
            if not js:
                continue          # without JavaScript, a page the WebView navigates to can do much less
            reported.add(cls)
            if weak is not None:
                yield _hit(ctx, path, ctx.line_of(blank, weak.start), _weak_host_message(
                    ctx, blank, weak, "shouldOverrideUrlLoading decides which pages this WebView may open"))
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "shouldOverrideUrlLoading lets the WebView open every URL without checking its host or scheme, "
                       "so a link or redirect can load any site into a WebView that runs JavaScript.")


_STAYS, _LEAVES = re.compile(r"\breturn\s+false\b|^\s*false\b"), re.compile(r"\breturn\s+true\b|^\s*true\b")
# `return !host.endsWith("bank.com")`, `return !(url.scheme == "https" && host.endsWith("bank.com"))`.
_RETURNS_TEST = re.compile(r"(?:\breturn|^\s*=?)\s*!\s*(?:\([^;{}|]{0,300})?$")


def _lets_look_alikes_in(code: str, blank: str, start: int, end: int, returns: List[str]) -> Optional[WeakHostTest]:
    """The host test through which shouldOverrideUrlLoading keeps a look-alike domain in the WebView (it returns
    false for the hosts that pass, and true for the rest)."""
    for w in weak_host_tests(code, blank, start, end):
        before = blank[max(start, w.start - 400):w.start]
        if (len(returns) == 1 and _RETURNS_TEST.search(before)
                or lets_matching_host_through(blank, w, start, end, _STAYS, _LEAVES)):
            return w
    return None


_SAFE_BROWSING_OFF = re.compile(r"\bsetSafeBrowsingEnabled\s*\(\s*(?:[\w.]+\s*,\s*)?false\s*\)"
                                r"|\bsafeBrowsingEnabled\s*=\s*false\b")


@detector("android_safe_browsing_off")
def safe_browsing_off(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _manifests(ctx):
        for app in manifest.applications(root):
            for md in app.children:
                if md.tag != "meta-data" or md.get("android:name") != "android.webkit.WebView.EnableSafeBrowsing":
                    continue
                value = md.get("android:value")
                if manifest.is_placeholder(value):
                    ctx.note_unknown(f"{path}: WebView Safe Browsing is set from a placeholder.")
                elif (value or "").strip().lower() == "false":
                    yield _hit(ctx, path, md.line, "The manifest turns off WebView Safe Browsing for the whole app.")
    for path, _code, blank in _code_files(ctx, "afeBrowsingEnabled"):
        for m in _SAFE_BROWSING_OFF.finditer(blank):
            yield _hit(ctx, path, ctx.line_of(blank, m.start()), "This WebView has Safe Browsing turned off.")


_JS_ON = re.compile(r"\bsetJavaScriptEnabled\s*\(\s*true\s*\)|\bjavaScriptEnabled\s*=\s*true\b")
_CONTENT_OFF = re.compile(r"\bsetAllowContentAccess\s*\(\s*false\s*\)|\ballowContentAccess\s*=\s*false\b")


_FILE_ACCESS_ON = re.compile(r"\b(?:setAllowFileAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)"
                             r"\s*\(\s*true\s*\)|\b(?:allowFileAccess|allowFileAccessFromFileURLs|"
                             r"allowUniversalAccessFromFileURLs)\s*=\s*true\b")
_FILE_URL_ACCESS_ON = re.compile(r"\b(?:setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)\s*\(\s*true"
                                 r"\s*\)|\b(?:allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)\s*=\s*true\b")


@detector("android_webview_content_access")
def webview_content_access(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "avaScriptEnabled"):
        if _CONTENT_OFF.search(blank):
            continue
        sites = list(_JS_ON.finditer(blank))
        if not sites:
            continue
        kinds = _origin_kinds(ctx, path, code, blank)
        # content:// is a local scheme: a web page can't load it. Only a file: or content: page, or a WebView
        # that opens URLs other apps or the user choose, can reach the app's providers.
        local = bool(kinds & {"local", "asset", "tainted"}) or bool(_FILE_ACCESS_ON.search(blank))
        for m in sites:
            if local:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This WebView runs JavaScript and keeps content:// access on (the default), and it loads "
                           "local or outside URLs, so a page script can read content providers the app can open.")
            elif "inline" in kinds:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This WebView runs JavaScript and keeps content:// access on (the default). It shows HTML "
                           "loaded with a null base URL, whose scripts can't read content:// data, so turn it off as "
                           "hardening.", severity="low")
            else:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This WebView runs JavaScript and keeps content:// access on (the default). It loads only "
                           "web pages, which can't open content:// URLs, so turn it off as hardening.", severity="low")


@detector("android_webview_file_access")
def webview_file_access(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "llow"):
        sites = list(_FILE_ACCESS_ON.finditer(blank))
        if not sites:
            continue
        kinds = _origin_kinds(ctx, path, code, blank)
        for m in sites:
            line = ctx.line_of(blank, m.start())
            from_file = bool(_FILE_URL_ACCESS_ON.match(m.group(0)))
            if from_file and kinds & {"local", "inline", "tainted"}:
                yield _hit(ctx, path, line, "This WebView lets file:// pages read other local files, and it loads "
                                            "file:// pages or outside URLs, so such a page can read the app's private "
                                            "files.")
            elif kinds & {"local", "inline", "asset", "tainted"}:
                yield _hit(ctx, path, line, "This WebView setting lets page content read local files, and the WebView "
                                            "loads local pages.", severity="medium")
            else:
                yield _hit(ctx, path, line, "This WebView setting lets page content read local files. The WebView loads "
                                            "only web pages here, so turn it off as hardening.", severity="low")
    yield from _default_file_access(ctx)


_FILE_ACCESS_OFF = re.compile(r"\bsetAllowFileAccess\s*\(\s*false\s*\)|\ballowFileAccess\s*=\s*false\b")
_SHARED_DIR = re.compile(r"\bgetExternalStorage(?:Public)?Directory\s*\(|\bexternalStorageDirectory\b|"
                         r"\bgetExternalFilesDir\s*\(|\bexternalCacheDir\b|\bgetExternalCacheDir\s*\(|\"/sdcard/")


def _default_file_access(ctx: Context) -> Iterator[Hit]:
    """File access is on by default for apps targeting API 29 or lower. A WebView that runs JavaScript and loads a
    file:// page from shared storage (which other apps can write), or a URL the user types, can then read local
    files without any setAllowFileAccess(true) call."""
    target: Optional[int] = None
    checked = False
    for path, code, blank in _code_files(ctx, "loadUrl"):
        if not _JS_ON.search(blank) or _FILE_ACCESS_ON.search(blank) or _FILE_ACCESS_OFF.search(blank):
            continue
        if not checked:
            target, checked = _sdk_value(ctx, "targetSdk"), True
        if target is not None and target > 29:
            return
        for m in _sites(_LOAD_URL.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            first = code[spans[0][0]:spans[0][1]].strip()
            if first.startswith("\"file:") and _SHARED_DIR.search(first):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This WebView runs JavaScript on a file:// page in shared storage, which other apps can "
                           "write, and file access is on by default (targetSdk 29 or lower), so that page can read "
                           "the app's local files.")
            elif target is not None and _TYPED_TEXT.search(first) and \
                    re.fullmatch(r"[\w.]+(?:\s*\(\s*\))?\s*\.\s*toString\s*\(\s*\)", first):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This WebView runs JavaScript and loads whatever URL the user types, and file access is on "
                           f"by default (targetSdk {target}), so a file:// URL can open the app's private files.",
                           severity="medium")


# ---------------------------------------------------------------------------- intent: links

_PARSE_URI = re.compile(r"\bIntent\s*\.\s*parseUri\s*\(")
_START_ACTIVITY = re.compile(r"\bstartActivit(?:y|yForResult|yIfNeeded|ies)\s*\(|\.\s*launch\s*\(")
_STARTED_HERE = re.compile(r"(?:\bstartActivit(?:y|yForResult|yIfNeeded)|\.\s*launch)\s*\(\s*(?:\w+\s*,\s*)?$")
_ASSIGNED_TO = re.compile(r"(\w+)\s*(?::\s*Intent\??\s*)?=\s*(?:try\s*\{\s*)?$")
_BROWSABLE = re.compile(r"\bCATEGORY_BROWSABLE\b")
_NO_COMPONENT = re.compile(r"\bsetComponent\s*\(\s*null\s*\)|\bcomponent\s*=\s*null\b")
_NO_SELECTOR = re.compile(r"\bsetSelector\s*\(\s*null\s*\)|\bselector\s*=\s*null\b")
# The code picks the target itself: a sanitizer, a fixed or listed package, or a component it sets.
_TARGET_CHECKED = re.compile(r"\bIntentSanitizer\b|\b\w*(?:[sS]aniti[sz]e|[hH]arden|[aA]llowed|[aA]llow[lL]ist|[wW]hitelist"
                             r"|[tT]rusted)\w*|(?:`package`|\.\s*package\b|\bgetPackage\s*\(\s*\))\s*(?:[!=]=(?!\s*null)|!?in\b|\.\s*equals)"
                             r"|\b(?:equals|contains)\s*\(\s*\w+\s*\.\s*(?:getPackage\s*\(|`?package`?\s*\))"
                             r"|\bsetClass(?:Name)?\s*\(|\bsetComponent\s*\((?!\s*null)|\bcomponent\s*=(?![=\s]*null)")
# Where a web page's link reaches app code.
_WEB_LINK_CALLBACK = {"shouldOverrideUrlLoading", "onCreateWindow", "shouldInterceptRequest", "onPageStarted"}


@detector("android_webview_intent_uri")
def webview_intent_uri(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "parseUri", "Intent"):
        tainted = {m.group(1) for m in _STRING_ASSIGN.finditer(blank) if _URL_SOURCE.search(m.group(2))}
        for m in _sites(_PARSE_URI.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            lo, hi, fn = _function_at(blank, m.start())
            if hi - lo > _MAX_FUNCTION or not _starts_parsed(blank, m, lo, hi):
                continue
            missing = text_memo(blank, ("intent_uri_checks", lo), lambda b=blank[lo:hi]: _missing_checks(b))
            if not missing or _debug_only(ctx, blank, m.start()):
                continue
            first = blank[spans[0][0]:spans[0][1]]
            name = re.fullmatch(r"\s*(\w+)\s*(?:!!|\.\s*toString\s*\(\s*\))?\s*", first)
            if fn in _WEB_LINK_CALLBACK or (fn and _called_from_link(blank, fn)):
                source = "a link in the web page"
            elif _URL_SOURCE.search(first) or (name and name.group(1) in tainted):
                if not _exposed(ctx, path, blank, m.start(), "an Intent parsed from another app's text is started"):
                    continue
                source = "text another app sent"
            else:
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       f"The app starts an Intent that {source} describes, and {', '.join(missing)}, so the sender picks "
                       "which screen opens and with what data, including screens you don't export.")


_MAX_FUNCTION = 20_000


def _missing_checks(body: str) -> List[str]:
    """What the function leaves out before it starts a parsed Intent; nothing when it checks the target some other way."""
    if _TARGET_CHECKED.search(body):
        return []
    return [what for what, rx in (("CATEGORY_BROWSABLE isn't added", _BROWSABLE),
                                  ("the component isn't cleared", _NO_COMPONENT),
                                  ("the selector isn't cleared", _NO_SELECTOR)) if not rx.search(body)]


def _starts_parsed(blank: str, m: "re.Match[str]", lo: int, hi: int) -> bool:
    """The Intent parsed at `m` is started in this function: inside the call, chained, or through its variable."""
    if _STARTED_HERE.search(blank, max(lo, m.start() - 200), m.start()):
        return True
    held = _ASSIGNED_TO.search(blank, max(lo, m.start() - 200), m.start())
    close = _match(blank, m.end() - 1, "(", ")")
    if not held:                                  # Intent.parseUri(url, 0).also { startActivity(it) }
        chained = re.compile(r"\s*\??\.\s*(?:let|also|run|apply)\s*(\{)").match(blank, close + 1)
        return bool(chained and _START_ACTIVITY.search(
            blank, chained.end(), min(hi, _match(blank, chained.start(1), "{", "}"))))
    name = re.compile(r"\s*" + re.escape(held.group(1)) + r"\s*(?:!!)?\s*[,)]")
    return any(name.match(blank, s.end()) for s in _START_ACTIVITY.finditer(blank, close, hi))


def _called_from_link(blank: str, fn: str) -> bool:
    """shouldOverrideUrlLoading, in this file, calls the function that parses the link."""
    def callers() -> Set[str]:
        out: Set[str] = set()
        for o in _sites(_OVERRIDE_URL.finditer(blank)):
            brace = blank.find("{", o.end(), o.end() + 400)
            if brace >= 0:
                out |= set(re.findall(r"(\w+)\s*\(", blank[brace:min(_match(blank, brace, "{", "}"), brace + _MAX_FUNCTION)]))
        return out
    return fn in text_memo(blank, ("called_from_link",), callers)
