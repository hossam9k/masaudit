# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: untrusted input in paths, shell commands, SQL, markup, and native buffers, and what a web
page may use."""

from __future__ import annotations

import bisect
import re
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.android_project import _manifests
from masaudit.detectors.cross_code import (
    APPLE, CODE, DART, INTERP, JVM, NATIVE, _DDL_START, _NUMERIC_TOKENS, _VALUE_CTX, _args_of, _enclosing_function,
    _files_with, _hit_at, _in_value_list, _js_sources, _quote_open, _string_constant,
)
from masaudit.model import Rule
from masaudit.parsers import manifest
from masaudit.textscan import bracket_match, finditer_lit, holds_any, text_memo


# ---------------------------------------------------------------------------- XPL-020

_ZIP_MARKERS = re.compile(r"\bZipInputStream\b|\bZipFile\b|\bZipEntry\b|\bnextEntry\b|\bgetNextEntry\b")
_ZIP_GUARD = re.compile(r"canonicalPath|getCanonicalPath|canonicalFile|getCanonicalFile|toRealPath|normalize\s*\(")
_ZIP_ENTRY_VAR = re.compile(r"\b(\w+)\s*(?::\s*ZipEntry\??)?\s*=\s*[\w.]{0,80}(?:nextEntry|getNextEntry\s*\(\s*\)|"
                            r"entries\s*\(\s*\)\s*\.\s*nextElement\s*\(\s*\))|\bZipEntry\s+(\w+)\s*[=;:]|"
                            r"\bfor\s*\(\s*(?:val\s+|final\s+ZipEntry\s+|ZipEntry\s+)?(\w+)\s*(?::\s*ZipEntry)?\s*"
                            r"(?:in|:)\s*[\w.]{0,80}entries")


@detector("xpl_zip_slip")
def zip_slip(ctx: Context, rule: Rule) -> Iterable[Hit]:
    msg = "A zip entry's name becomes a file path with no check that it stays inside the target folder."
    for path, code, blank in _files_with(ctx, JVM, ("ZipEntry", "ZipInputStream", "ZipFile", "nextEntry")):
        if not _ZIP_MARKERS.search(blank):
            continue
        entries = {g for m in _ZIP_ENTRY_VAR.finditer(blank) for g in m.groups() if g}
        if not entries:
            continue
        first: Dict[int, int] = {}            # function -> its first use of an entry's name, the one reported
        guarded: dict = {}                    # (start, end) of a function -> it checks the path; once each
        for entry in entries:
            name_vars = {entry + r"\s*\.\s*(?:name|getName\s*\(\s*\))"}
            for m in re.finditer(r"\b(\w+)\s*(?::\s*String\??)?\s*=\s*" + re.escape(entry)
                                 + r"\s*\.\s*(?:name|getName\s*\(\s*\))", blank):
                name_vars.add(re.escape(m.group(1)) + r"\b(?!\s*\.)")
            for nv in name_vars:
                sink = re.compile(r"\b(?:File|Paths\s*\.\s*get|Path\s*\.\s*of)\s*\([^;\n]*?\b" + nv
                                  + r"|\bresolve\s*\(\s*" + nv)
                for m in sink.finditer(blank):
                    start, end, _head = _enclosing_function(blank, m.start(), path)
                    if (start, end) not in guarded:
                        body = blank[start:end]
                        guarded[(start, end)] = bool((_ZIP_GUARD.search(body) and "startsWith" in body) or re.search(
                            r"contains\s*\(\s*\"\.\.\"", code[start:end]))
                    if guarded[(start, end)]:
                        continue
                    first[start] = min(m.start(), first.get(start, m.start()))
        for at in sorted(first.values()):
            yield _hit_at(ctx, path, code, at, msg, blank)
    for path, code, blank in _files_with(ctx, DART, ("package:archive",)):
        for m in re.finditer(r"\bjoin\s*\([^;\n]*?\b(\w+)\s*\.\s*name\b|['\"][^'\"\n]*\$\{?\w+\}?/\$\{(\w+)\.name\}",
                             code):
            start, end, _head = _enclosing_function(blank, m.start(), path)
            if re.search(r"isWithin|canonicalize|normalize", code[start:end]):
                continue
            yield _hit_at(ctx, path, code, m.start(), msg, blank)
    for path, code, blank in _files_with(ctx, (".swift",), ("ZIPFoundation",)):
        for m in re.finditer(r"\bappendingPathComponent\s*\(\s*(\w+)\s*\.\s*path\s*\)", blank):
            start, end, _head = _enclosing_function(blank, m.start(), path)
            body = blank[start:end]
            if re.search(r"standardized|resolvingSymlinksInPath", body) and "hasPrefix" in body:
                continue
            if "extract" not in body:
                continue
            yield _hit_at(ctx, path, code, m.start(), msg, blank)


# ---------------------------------------------------------------------------- XPL-041

JACKSON_TYPING = re.compile(r"\benableDefaultTyping\s*\(|\bactivateDefaultTyping\s*\(|"
                            r"\bJsonTypeInfo\s*\.\s*Id\s*\.\s*(?:CLASS|MINIMAL_CLASS)\b")


@detector("xpl_jackson_typing")
def jackson_typing(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, JVM, ("DefaultTyping", "JsonTypeInfo")):
        for m in JACKSON_TYPING.finditer(blank):
            yield _hit_at(ctx, path, code, m.start(), "Jackson builds whatever class the JSON names, which lets "
                                                      "input pick a gadget class.", blank)


# ---------------------------------------------------------------------------- XPL-042

SHELL_EXEC = re.compile(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bProcessBuilder\s*\(|"
                        r"(?<![\w.])(?:system|popen)\s*\(|\bProcess\s*\.\s*(?:run|start)\s*\(")
_STRING_LIT = re.compile(r"^\s*(?:\"(?:[^\"\\\n$]|\\.)*\"|'(?:[^'\\\n$]|\\.)*'|@\"[^\"\n]*\")\s*$")
_LIST_LIT = re.compile(r"^\s*(?:(?:arrayOf|listOf|mutableListOf|Arrays\s*\.\s*asList|List\s*\.\s*of)\s*(\()|"
                       r"new\s+String\s*\[\s*\]\s*(\{)|(?:const\s+)?(\[))")
_SHELLS = {"sh", "bash", "zsh", "su", "/system/bin/sh", "/system/xbin/su", "/bin/sh", "/bin/bash"}


def _constant_piece(code: str, expr: str) -> bool:
    """A literal, an UPPER_CASE or file-level string constant, or a concatenation of those."""
    for piece in re.split(r"\+", expr):
        piece = piece.strip()
        if _STRING_LIT.match(piece) or re.fullmatch(r"(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]*", piece):
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", piece) and _named_constant(code, piece):
            continue
        return False
    return True


def _named_constant(code: str, name: str) -> bool:
    """`name` is a string constant or a list of string literals defined in this file."""
    return text_memo(code, ("named_constant", name), lambda: bool(_string_constant(code, name) or re.search(
        r"\b" + re.escape(name) + r"\s*=\s*(?:arrayOf|listOf)\s*\(\s*(?:\"[^\"\n]*\"\s*,?\s*)*\)", code)))


def _elements(code: str, blank: str, span: Tuple[int, int]) -> Optional[List[str]]:
    """Elements of a list or array literal argument, or None when the argument is something else."""
    m = _LIST_LIT.match(blank[span[0]:span[1]])
    if not m:
        return None
    open_at = span[0] + max(m.start(g) for g in (1, 2, 3) if m.group(g))
    closer = {"(": ")", "{": "}", "[": "]"}[blank[open_at]]
    close = bracket_match(blank, open_at, blank[open_at], closer)
    out: List[str] = []
    depth, start = 0, open_at + 1
    for i in range(open_at + 1, close):
        c = blank[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(code[start:i])
            start = i + 1
    if code[start:close].strip():
        out.append(code[start:close])
    return out


def _shell_risk(ctx_code: str, blank: str, path: str, call: str, idx: int, args: List[Tuple[int, int]]) -> bool:
    code = ctx_code
    texts = [code[s:e] for s, e in args]
    if path.endswith(NATIVE):
        return not _constant_piece(code, texts[0])           # system() and popen() always use a shell
    if path.endswith(".dart"):
        elements: Optional[List[str]] = [texts[0]] + ((_elements(code, blank, args[1]) or []) if len(args) > 1 else [])
        in_shell = bool(re.search(r"\brunInShell\s*:\s*true\b", code[args[0][0]:args[-1][1]]))
    else:
        elements = _elements(code, blank, args[0]) if (len(args) == 1 or not call.startswith("Process")) else texts
        in_shell = False
    if elements is not None:
        words = [e.strip().strip("\"'") for e in elements]
        shell = in_shell or (len(words) >= 2 and words[0] in _SHELLS and "-c" in words)
        return shell and not all(_constant_piece(code, e) for e in elements)
    # Runtime.exec(String) splits the string on spaces and runs the first word, with no shell: like the
    # argument array above, a value in it can add arguments but not commands, unless that program is a shell
    # (`su -c `, `sh -c `). A bare variable passed through from a parameter is judged at the caller.
    expr = texts[0]
    name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", expr)
    if name:
        return False
    program = re.match(r'\s*@?"\s*([^\s"$\\]+)', expr)
    if program and program.group(1) not in _SHELLS:
        return False
    return not _constant_piece(code, expr) and bool(re.search(r"\+|\$\{?[A-Za-z_]", expr))


@detector("xpl_shell_command")
def shell_command(ctx: Context, rule: Rule) -> Iterable[Hit]:
    msg = "A shell command is built from a variable; if any part comes from input, it can run other commands."
    for path, code, blank in _files_with(ctx, JVM + NATIVE + DART, ("exec", "ProcessBuilder", "system", "popen",
                                                                   "Process.")):
        if scope_of(path) == "build-script":
            continue                      # a developer's build tool: its input isn't the app's attacker's
        is_c, is_dart = path.endswith(NATIVE), path.endswith(".dart")
        for m in finditer_lit(SHELL_EXEC, blank, ("Runtime", "Process", "system", "popen")):
            call = m.group(0)
            if is_c != call.startswith(("system", "popen")) or is_dart != bool(re.match(r"Process\s*\.", call)):
                continue
            args = _args_of(blank, m.end() - 1)
            if args and _shell_risk(code, blank, path, call, m.start(), args):
                yield _hit_at(ctx, path, code, m.start(), msg, blank)


# ---------------------------------------------------------------------------- XPL-047

C_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
# Unbounded copies into a buffer: the destination is the first argument.
UNBOUNDED_COPY = re.compile(r"(?<![\w.>])(strcpy|strcat|sprintf|vsprintf|gets|wcscpy|wcscat)\s*\(")
# Java strings and arrays handed to native code through JNI.
_JNI_INPUT = re.compile(r"\b(\w+)\s*=\s*(?:\([^()]*\)\s*)?(?:\(\s*\*\s*env\s*\)\s*->|env\s*->)\s*"
                        r"(?:GetStringUTFChars|GetStringChars|GetByteArrayElements|GetStringCritical|"
                        r"GetPrimitiveArrayCritical)\s*\(")


@detector("xpl_native_buffer_overflow")
def native_buffer_overflow(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, C_SUFFIXES, ("strcpy", "strcat", "sprintf", "gets", "wcscpy",
                                                          "wcscat")):
        for m in UNBOUNDED_COPY.finditer(blank):
            args = _args_of(blank, m.end() - 1)
            if not args:
                continue
            start, end, _head = _enclosing_function(blank, m.start(), path)
            body = blank[start:end]
            dest = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", blank[args[0][0]:args[0][1]])
            arrays = text_memo(blank, ("char_arrays", start, end), lambda b=body: set(
                re.findall(r"\bchar\s+([A-Za-z_]\w*)\s*\[\s*[\w+*\s-]+\]", b)))
            if not dest or dest.group(1) not in arrays:
                continue                      # not a fixed-size array declared in this function
            fn = m.group(1)
            if fn == "gets":
                tainted = ["stdin"]
            else:
                inputs = text_memo(blank, ("jni_inputs", start, end), lambda b=body: set(_JNI_INPUT.findall(b)))
                sources = " ".join(blank[s:e] for s, e in args[1:])
                tainted = sorted(inputs & set(re.findall(r"[A-Za-z_]\w*", sources)))
            if tainted:
                yield _hit_at(ctx, path, code, m.start(), f"`{fn}` copies `{tainted[0]}`, a value of any length "
                                                          f"from Java or input, into the fixed buffer "
                                                          f"`{dest.group(1)}`.", blank)


# ---------------------------------------------------------------------------- XPL-046

# Page-controlled values: the URL's query and fragment, the referrer, the window name.
_JS_SOURCE = r"(?:location\s*\.\s*(?:search|hash|href)\b|\bURLSearchParams\b|document\s*\.\s*(?:URL|documentURI|referrer|" \
             r"baseURI)\b|window\s*\.\s*name\b)"
_JS_TAINT = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{0,300})")
# HTML sinks: assigning markup, writing the document, inserting markup.
_JS_SINK = re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*([^;\n]{1,300})|\bdocument\s*\.\s*write(?:ln)?\s*\("
                      r"([^;\n]{1,300})|\binsertAdjacentHTML\s*\(\s*[^,\n]{1,40},([^;\n]{1,300})")
_SAFE_JS = re.compile(r"\b(?:DOMPurify\s*\.\s*sanitize|escapeHtml|escapeHTML|encodeURIComponent|sanitize\w*)\s*\(")
_BUNDLED_WEB = (".html", ".htm", ".js")
_NOT_BUNDLED = re.compile(r"(?i)(?:^|/)(?:docs?|website|site|fastlane|scripts?|tools?|\.github|node_modules|"
                          r"benchmarks?|e2e|cypress|playwright|coverage|vendor|third[_-]?party)/")
# Native HTML loads: iOS `loadHTMLString("…\(name)…")`, Android `loadData`/`loadDataWithBaseURL(…, "…" + name, …)`.
NATIVE_HTML_LOAD = re.compile(r"\bloadHTMLString\s*\(|\bloadData(?:WithBaseURL)?\s*\(")


def _dom_xss(text: str, in_string: Callable[..., bool]) -> Iterator[Tuple[int, str]]:
    """(offset, source) of each HTML sink fed by the page URL, directly or through up to two variables."""
    source = re.compile(_JS_SOURCE)
    tainted: Dict[str, str] = {}
    for _ in range(2):                         # `params = new URLSearchParams(…)`, then `name = params.get(…)`
        for m in _JS_TAINT.finditer(text):
            rhs = m.group(2)
            if _SAFE_JS.search(rhs):
                continue                      # escaped or sanitized on the way in
            hit = source.search(rhs)
            if hit:
                tainted.setdefault(m.group(1), hit.group(0))
            else:
                for name in re.findall(r"[A-Za-z_$][\w$]*", rhs):
                    if name in tainted:
                        tainted.setdefault(m.group(1), tainted[name])
                        break
    for m in _JS_SINK.finditer(text):
        if not in_string(m.start()):
            continue
        rhs = next(g for g in m.groups() if g is not None)
        if _SAFE_JS.search(rhs):
            continue
        direct = source.search(rhs)
        if direct:
            yield m.start(), direct.group(0)
            continue
        names = [n for n in re.findall(r"[A-Za-z_$][\w$]*", rhs) if n in tainted]
        if names:
            yield m.start(), tainted[names[0]]


def _input_interpolated(code: str, blank: str, args_code: str, idx: int, path: str) -> str:
    """A value typed by the user (`field.text`, `getText()`) placed into an HTML string, or ""."""
    exprs = [next(x for x in g.groups() if x is not None) for g in INTERP.finditer(args_code)]
    exprs += re.findall(r"\+\s*([A-Za-z_][\w.()]*)", args_code)
    start, _end, _head = _enclosing_function(blank, idx, path)
    for expr in exprs:
        if re.search(r"\.\s*(?:text|getText\s*\(\s*\))\b", expr):
            return expr.strip()
        name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", expr)
        if name and re.search(r"\b" + re.escape(name.group(1)) + r"\s*(?::\s*[\w?]+)?\s*=\s*[\w.?]+\s*\.\s*"
                              r"(?:text|getText\s*\(\s*\))\b", code[max(start, idx - 3000):idx]):
            return name.group(1)
    return ""


@detector("xpl_dom_injection")
def dom_injection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*_BUNDLED_WEB):
        if _NOT_BUNDLED.search(path) or scope_of(path) == "test" or path.endswith(".min.js"):
            continue
        if not holds_any(ctx, path, ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML")):
            continue
        text = ctx.text(path) or ""
        for at, src in _dom_xss(text, lambda _i: True):
            line = ctx.line_of(text, at)
            yield Hit(path, line, ctx.snippet(path, line), f"Markup built from `{src}` is written into the page, so a "
                                                           "crafted link runs its own script.")
    for path, code, blank in _files_with(ctx, CODE, ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML")):
        # HTML and scripts kept in string literals of the app's code.
        for at, src in _dom_xss(code, lambda i, c=code, b=blank: c[i] != b[i]):
            yield _hit_at(ctx, path, code, at, f"A bundled page writes markup built from `{src}` into the DOM, so a "
                                               "crafted link runs its own script.", blank)
    for path, code, blank in _files_with(ctx, CODE, ("loadHTMLString", "loadData")):
        for m in NATIVE_HTML_LOAD.finditer(blank):
            args = _args_of(blank, m.end() - 1)
            if not args:
                continue
            html = args[0] if m.group(0).startswith("loadHTMLString") or "WithBaseURL" not in m.group(0) else \
                (args[1] if len(args) > 1 else args[0])
            value = _input_interpolated(code, blank, code[html[0]:html[1]], m.start(), path)
            if value:
                yield _hit_at(ctx, path, code, m.start(), f"Text the user typed (`{value}`) is placed into HTML "
                                                          "without escaping, so it can add its own script.", blank)
    yield from _js_dom_injection(ctx)


# ---------------------------------------------------------------------------- XPL-046 (JSX)

_SANITIZED = re.compile(r"(?i)sanitiz|purify|xss\s*\(|escape\w*\s*\(|encodeHTML|he\s*\.\s*encode")


def _js_dom_injection(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("dangerouslySetInnerHTML", "html")):
        for m in re.finditer(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*", blank):
            expr = code[m.end():m.end() + 300].split("}}", 1)[0]
            if rn.literal(expr) is not rn.UNKNOWN or _SANITIZED.search(expr) or not expr.strip():
                continue
            yield _hit_at(ctx, path, code, m.start(), "`dangerouslySetInnerHTML` inserts a value as markup; "
                                                      "sanitize it or render it as text.", blank)
        for el in rn.jsx_elements(code, blank, ["WebView"]):
            src = el.props.get("source")
            if src is None or src.kind != "expr":
                continue
            html = re.search(r"\bhtml\s*:\s*", blank[src.start:src.end])
            if not html:
                continue
            start = src.start + html.end()
            expr = code[start:src.end]
            dynamic = re.search(r"`[^`]*\$\{", expr) or re.match(r"\s*['\"`][^'\"`]*['\"`]\s*\+", expr)
            if dynamic and not _SANITIZED.search(expr):
                yield _hit_at(ctx, path, code, el.start, "The WebView's HTML is built from variables; a value that "
                                                         "holds markup or script runs in the page.", blank)


# ---------------------------------------------------------------------------- SQL in Swift, Objective-C, and Dart

_SQLITE3_CALL = re.compile(r"\bsqlite3_(?:exec|prepare(?:_v[23])?)\s*\(")
# The SQL starts where the match ends. A labelled first argument (`withFormat:`, `literal:`) binds its values.
_APPLE_SQL = re.compile(r"\bexecute(?:Query|Update|Statements)\s*(?::\s*|\(\s*(?!\w+\s*:))|[(,]\s*sql\s*:\s*|"
                        r"\.\s*(?P<short>run|execute|prepare|scalar)\s*\(\s*(?!\w+\s*:)")
_DART_SQL = re.compile(r"\.\s*(?:raw(?:Query|Insert|Update|Delete)|custom(?:Statement|Select|Update|Insert))\s*\(\s*|"
                       r"[(,]\s*(?P<where>where)\s*:\s*|\.\s*(?P<short>execute|select|prepare)\s*\(\s*")
_APPLE_SQL_NEEDLES = ("sqlite3_", "FMDB", "FMDatabase", "GRDB", "import SQLite", "executeQuery", "executeUpdate")
_DART_SQL_NEEDLES = ("sqflite", "sqlite", "drift", "rawQuery", "rawDelete", "rawUpdate", "rawInsert", "whereArgs")
_SQL_LIBRARY = re.compile(r"\bimport\s+SQLite\b|\bimport\s+['\"]package:(?:sqflite|sqlite|drift)")
_MAX_SQL_CALLS, _MAX_SQL_TEXT = 400, 4000
_ASSIGNMENT = re.compile(r"(?<![\w.$])(\w+)\s*(?::\s*String[?!]?\s*)?(\+?=)(?![=>])\s*")
_FORMATTED = re.compile(r"\[*\s*(?:NSString\s+(?:stringWithFormat|localizedStringWithFormat)\s*:|"
                        r"\bNSString\s+alloc\s*\]\s*initWithFormat\s*:|(?:NS)?String\s*\(\s*format\s*:)\s*")
_SQL_NAME = re.compile(r"\[*\s*(\w+)\s*(?:[?!]|\s+UTF8String\s*\]|\s*\.\s*(?:utf8String|UTF8String|cString\b.*))?\s*", re.S)
_OBJC_SPEC = re.compile(r"%(?:\d+\$)?[-+ 0#]*\d*(?:\.\d+)?(?:hh?|ll?|[qzjtL])?([@a-zA-Z%])")
_NUMBER_TYPES = (r"(?:U?Int(?:8|16|32|64)?|Double|Float|CGFloat|Bool|UUID|TimeInterval|NSInteger|NSUInteger|int(?:32_t|64_t)?|"
                 r"long(?:\s+long)?|double|float|num|bool|BOOL|NSNumber\s*\*)")
_TYPED = re.compile(r"(?<![\w.$])(?:(\w+)\s*:\s*(?:(" + _NUMBER_TYPES + r")\b|String\b)|"
                    r"\(?(?:(" + _NUMBER_TYPES + r")|(?:String|NSString\s*\*))\??\s*\)?\s*(\w+)\b)")
# A value that can't hold a quote, or whose quotes are doubled.
_SAFE_IN_SQL = re.compile(r"(?i)uuidString|\bUUID\s*\(|\buuid\s*\.\s*v\d|base64|hex(?:Encoded)?String|\.toHex|\bhex\s*\.\s*encode|"
                          r"\.\s*(?:rawValue|count|length|index|hashValue|hashCode|inMilliseconds|millisecondsSinceEpoch|"
                          r"microsecondsSinceEpoch|timeIntervalSince\w+|isEmpty|isNotEmpty)\b|toIso8601String|"
                          r"\b(?:Int|Int64|Int32|UInt|Double|int\.parse|int\.tryParse|double\.parse)\s*\(|"
                          r"escape|\bquote\w*\s*\(|quoted|sanitiz|placeholder|question_?marks?")
_DOUBLES_QUOTES = re.compile(r"(?:replacingOccurrences|replaceAll|stringByReplacingOccurrencesOfString)[\s\S]{0,20}(?:\"'\"|'\\''|r?\"'\")")
_CHOICE = re.compile(r"[^?]{1,200}\?\s*(?:\"[^\"\n]*\"|'[^'\n]*'|-?\d+)\s*:\s*(?:\"[^\"\n]*\"|'[^'\n]*'|-?\d+)\s*")
_ONE_TIME = re.compile(r"(?i)migrat|onUpgrade|onCreate|createTable|seed")


def _literal(code: str, i: int, b: int) -> Optional[Tuple[int, int, int, str]]:
    """(content start, content end, index after it, kind) of the string literal at i, or None. The kind is "raw",
    or the character that starts an interpolation: `\\\\` in Swift, `$` in Dart (the caller tells them apart)."""
    m = re.compile(r"(@|r|#+)?(\"\"\"|\'\'\'|\"|')").match(code, i, b)
    if not m:
        return None
    prefix, quote = m.group(1) or "", m.group(2)
    close = quote + (prefix if prefix.startswith("#") else "")
    raw = prefix == "r" or prefix.startswith("#")
    j = m.end()
    while j < b:
        if code.startswith(close, j):
            return m.end(), j, j + len(close), "raw" if raw else ""
        if code[j] == "\\" and not raw:
            if code.startswith("\\(", j):
                j = _skip_brackets(code, j + 1, b)
                continue
            j += 2
        elif code.startswith("${", j) and not raw:
            j = _skip_brackets(code, j + 1, b)
        elif code[j] == "\n" and len(quote) == 1:
            return None
        else:
            j += 1
    return None


def _skip_brackets(code: str, i: int, b: int) -> int:
    """The index after the bracket that closes the one at i, or b. A bracket inside quotes doesn't count."""
    depth, quote = 0, ""
    while i < b:
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return b


def _text_end(code: str, i: int) -> int:
    """Where the argument or value that starts at i ends: a comma, a bracket that closes the call, `;`, or a line end
    that isn't followed by more of the expression."""
    limit = min(len(code), i + _MAX_SQL_TEXT)
    while i < limit:
        c = code[i]
        lit = _literal(code, i, limit) if c in "\"'@r#" else None
        if lit:
            i = lit[2]
        elif c in "([{":
            i = _skip_brackets(code, i, limit)
        elif c in ",;)]}":
            return i
        elif c == "\n" and not re.compile(r"\s*(?:[+?:.\"']|@\")").match(code, i, limit) \
                and not re.search(r"[+=(?:]\s*$|^\s*$", code[max(0, i - 40):i]):
            return i
        else:
            i += 1
    return limit


def _sql_parts(code: str, a: int, b: int, dart: bool) -> List[Tuple[bool, str]]:
    """(is an expression, text) for each piece of the string built in code[a:b], in order."""
    m = _FORMATTED.match(code, a, b)
    if m:
        return _format_parts(code, m.end(), dart)
    out: List[Tuple[bool, str]] = []
    i = start = a
    while i < b and len(out) < 200:
        lit = _literal(code, i, b) if code[i] in "\"'@r#" and (i == a or not (code[i - 1].isalnum())) else None
        if lit or code[i] == "+":
            if code[start:i].strip():
                out.append((True, code[start:i].strip()))
            if lit:
                out.extend([(False, code[lit[0]:lit[1]])] if lit[3] == "raw" else
                           _interpolated(code[lit[0]:lit[1]], dart))
            i = start = lit[2] if lit else i + 1
        elif code[i] in "([{":
            i = _skip_brackets(code, i, b)
        else:
            i += 1
    if code[start:b].strip():
        out.append((True, code[start:b].strip()))
    return out


def _interpolated(text: str, dart: bool) -> List[Tuple[bool, str]]:
    out: List[Tuple[bool, str]] = []
    i = start = 0
    while i < len(text):
        end = 0
        if dart and text[i] == "$":
            name = re.compile(r"\$([A-Za-z_]\w*)").match(text, i)
            end = name.end() if name else _skip_brackets(text, i + 1, len(text)) if text.startswith("${", i) else 0
        elif not dart and text.startswith("\\(", i):
            end = _skip_brackets(text, i + 1, len(text))
        if end:
            out.append((False, text[start:i].replace('\\"', '"').replace("\\'", "'")))
            out.append((True, text[i:end].lstrip("$\\").strip("{}") if dart else text[i + 2:end - 1]))
            i = start = end
        else:
            i += 2 if text[i] == "\\" else 1
    out.append((False, text[start:].replace('\\"', '"').replace("\\'", "'")))
    return out


def _format_parts(code: str, at: int, dart: bool) -> List[Tuple[bool, str]]:
    """The pieces of `String(format: "… %@", a)` and `[NSString stringWithFormat:@"… %@", a]`."""
    pieces: List[str] = []
    while len(pieces) < 40:
        end = _text_end(code, at)
        pieces.append(code[at:end])
        if end >= len(code) or code[end] != ",":
            break
        at = end + 1
    text = "".join(t for is_expr, t in _sql_parts(pieces[0], 0, len(pieces[0]), dart) if not is_expr)
    out: List[Tuple[bool, str]] = []
    pos, values = 0, iter(pieces[1:])
    for spec in _OBJC_SPEC.finditer(text):
        if spec.group(1) == "%":
            continue
        out.append((False, text[pos:spec.start()]))
        value = next(values, "0")
        out.append((True, value.strip() if spec.group(1) in "@s" else "0"))
        pos = spec.end()
    return out + [(False, text[pos:])]


def _assignments(blank: str) -> Dict[str, List[Tuple[int, int, bool]]]:
    """name -> (where it is assigned, where the value starts, whether it appends), in order."""
    def build() -> Dict[str, List[Tuple[int, int, bool]]]:
        out: Dict[str, List[Tuple[int, int, bool]]] = {}
        for m in _ASSIGNMENT.finditer(blank):
            out.setdefault(m.group(1), []).append((m.start(), m.end(), m.group(2) == "+="))
        return out
    return text_memo(blank, ("assignments",), build)


def _values_before(blank: str, name: str, lo: int, at: int) -> List[int]:
    """Where the values `name` holds at `at` start: its last assignment in the function, and what is appended after."""
    out: List[int] = []
    assigned = _assignments(blank).get(name, [])
    k = bisect.bisect_left(assigned, (at,))
    while k > 0 and assigned[k - 1][0] >= lo and len(out) < 10:
        k -= 1
        out.append(assigned[k][1])
        if not assigned[k][2]:
            break
    return out[::-1]


def _types_named(blank: str) -> Tuple[Set[str], Set[str]]:
    """(names declared as a number, boolean, or UUID, names declared as text) in this text."""
    numbers: Set[str] = set()
    texts: Set[str] = set()
    for m in _TYPED.finditer(blank):
        (numbers if m.group(2) or m.group(3) else texts).add(m.group(1) or m.group(4))
    return numbers, texts


def _holds_no_quote(expr: str, code: str, blank: str, lo: int, at: int, hops: int = 2) -> bool:
    """The interpolated value can't change the query: a number, a constant, or text with its quotes doubled."""
    e = expr.strip().rstrip("!?").strip()
    if not e or re.fullmatch(r"-?[\d_.]+", e) or _SAFE_IN_SQL.search(e) or _DOUBLES_QUOTES.search(e) \
            or _CHOICE.fullmatch(e) or re.fullmatch(r"(?:\w+\.)*(?:k[A-Z]\w*|[A-Z][A-Z0-9_]*)", e) \
            or re.fullmatch(r"(?:Self|self\.dynamicType|[A-Z]\w*)(?:\.\w+)+", e) \
            or re.fullmatch(r"\"[^\"\n]*\"|'[^'\n]*'", e):
        return True
    if re.fullmatch(r"[\w\s.()*/%-]+", e) and re.search(r"[\w)]\s*[*/%-]\s*[\w(]", e):
        return True
    last = re.search(r"(\w+)(?:\s*\.\s*toString\s*\(\s*\))?$", e)
    if not last:
        return False
    name = last.group(1)
    numbers, texts = text_memo(blank, ("sql_types",), lambda: _types_named(blank))
    if name in texts and name in numbers:         # two functions disagree: ask the one around the query
        near_numbers, near_texts = _types_named(blank[max(0, lo - 400):lo] + blank[max(lo, at - 4000):at])
        numbers, texts = near_numbers or numbers, near_texts
    if name in numbers and name not in texts:
        return True
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)
    if name not in texts and words and words[-1].lower() in _NUMERIC_TOKENS:
        return True
    if hops and re.fullmatch(r"\w+", e):
        values = [code[v:_text_end(code, v)] for v in _values_before(blank, e, lo, at)]
        if values:
            return all(_holds_no_quote(v, code, blank, lo, at, hops - 1) for v in values)
        return bool(text_memo(code, ("sql_constant", e), lambda: re.search(
            r"\b(?:let|const|final|static)\b[^\n=;]{0,80}\b" + re.escape(e) + r"\s*(?::\s*String\s*)?=\s*@?(?:\"[^\"\n\\$]*\"|'[^'\n\\$]*')",
            code)))
    return False


def _joined_value(code: str, blank: str, a: int, lo: int, at: int, dart: bool, hops: int = 2) -> str:
    """The expression that the SQL text starting at `a` puts in a value position, or ""."""
    end = _text_end(code, a)
    held = _SQL_NAME.fullmatch(code, a, end)
    if held and hops:
        return next((found for v in _values_before(blank, held.group(1), lo, at)
                     if (found := _joined_value(code, blank, v, lo, at, dart, hops - 1))), "")
    sql = ""
    for is_expr, text in _sql_parts(code, a, end, dart):
        if not is_expr:
            sql += text
            continue
        if _DDL_START.match(sql) or re.match(r"\s*ATTACH\b", sql, re.I):
            return ""                             # a schema change, or a key: the app writes those itself
        in_value = _quote_open(sql) or _VALUE_CTX.search(sql) or (sql.rstrip().endswith(",") and _in_value_list(sql)) \
            or re.search(r"\b(?:VALUES|IN)\s*\(\s*$", sql, re.I) and _quote_open(sql)
        if in_value and not text.startswith(".") and not _holds_no_quote(text, code, blank, lo, at):
            return text
        sql += "X"
    return ""


@detector("xpl_sql_concat")
def sql_concat(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for suffixes, needles, call, dart in ((APPLE, _APPLE_SQL_NEEDLES, _APPLE_SQL, False),
                                          (DART, _DART_SQL_NEEDLES, _DART_SQL, True)):
        for path, code, blank in _files_with(ctx, suffixes, needles):
            library = bool(_SQL_LIBRARY.search(code))
            starts = []
            for m in call.finditer(blank):
                if m.group("short") and not library:
                    continue
                starts.append((m.start(), m.end()))
                if len(starts) >= _MAX_SQL_CALLS:
                    break
            if not dart:
                for m in list(_SQLITE3_CALL.finditer(blank))[:_MAX_SQL_CALLS]:
                    spans = _args_of(blank, m.end() - 1)
                    if len(spans) > 1:
                        starts.append((m.start(), spans[1][0]))
            for at, a in sorted(starts):
                lo, _hi, head = _enclosing_function(blank, at, path)
                a = re.compile(r"\s*").match(code, a).end()  # type: ignore[union-attr]
                value = _joined_value(code, blank, a, lo, at, dart)
                if not value or _ONE_TIME.search(head):
                    continue
                shown = re.sub(r"\s+", " ", value)[:60]
                yield _hit_at(ctx, path, code, at, f"This SQL puts `{shown}` into a value position by joining strings, "
                                                   "so input can change the query.", blank)


# ---------------------------------------------------------------------------- what a web page may use

_ANDROID_PROMPT = re.compile(r"\bonPermissionRequest\s*\(\s*(?:@\w+\s+)?(?:final\s+)?(?:PermissionRequest\s+\w+|\w+\s*:\s*PermissionRequest\b)|"
                             r"(?:\bfun|\bvoid)\s+(?P<place>onGeolocationPermissionsShowPrompt)\s*\(")
_ANDROID_GRANT = re.compile(r"\.\s*grant\s*\([^;\n]{0,200}|\binvoke\s*\(\s*\w+\s*,\s*(?:/\*.{0,40}\*/\s*)?(?:allow\s*=\s*)?true\b[^;\n]{0,80}|"
                            r"\b\w*[cC]allback\s*\(\s*\w+\s*,\s*true\b[^;\n]{0,80}")
_APPLE_PROMPT = re.compile(r"\brequestMediaCapturePermissionFor(?:Origin\s*:|\s+\w+\s*:\s*WKSecurityOrigin\b)")
_APPLE_GRANT = re.compile(r"\.\s*grant\b|\bWKPermissionDecisionGrant\b")
_DART_PROMPT = re.compile(r"\b(?:(?:androidO|o)nPermissionRequest\s*:|setOnPlatformPermissionRequest\s*\(|(?P<place>"
                          r"(?:androidO|o)nGeolocationPermissionsShowPrompt|onShowPrompt)\s*:)\s*")
_DART_GRANT = re.compile(r"\bPermission(?:Request)?ResponseAction\s*\.\s*GRANT\b|\.\s*grant\s*\(\s*\)|\ballow\s*:\s*true\b")
# The function looks at who asks, or shows its own question. Case matters: `resources` and `request` aren't sites.
_SITE_READ = re.compile(r"[oO]rigin|[hH]ost|\b(?:url|uri|URL|getUrl|domain)\b|[aA]llow(?:ed|List|list)|[tT]rusted|\bframe\b")
_ASKS_USER = re.compile(r"Dialog\b|\bDialog|AlertController|\bpresent(?:ViewController)?\s*[(:]|\bshow\w*\s*\(|[sS]nackbar|"
                        r"\b[sS]heet|\b\w*[cC]onfirm\w*\s*\(")
_ASKS_SYSTEM = re.compile(r"\brequestPermissions?\b|\b\w*[lL]auncher\s*\.\s*launch\s*\(|\brequestAccess\b|"
                          r"\bPermission\s*\.\s*\w+\s*\.\s*request\s*\(|\]\s*\.\s*request\s*\(")
_PRINTS = re.compile(r"\b(?:Log\s*\.\s*\w+|Timber\s*\.\s*\w+|println|print|debugPrint|NSLog|[lL]og(?:ger)?\s*\.\s*\w+)\s*\([^;\n]{0,300}")
_LOADS = {
    ".kt": (re.compile(r"\bloadUrl\s*\(\s*\"(?:file:///android_(?:asset|res)/|https://appassets\.androidplatform\.net/)|\bloadData"
                       r"(?:WithBaseURL)?\s*\("), re.compile(r"\.\s*(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(")),
    ".swift": (re.compile(r"\bloadFileURL\b|\bloadHTMLString\b"),
               re.compile(r"\bload(?:FileURL|HTMLString|Request)\b|\.\s*load\s*\(\s*(?:URLRequest|\w*[rR]equest)\b")),
    ".dart": (re.compile(r"\binitialFile\s*:|\bloadFlutterAsset\s*\(|\bloadFile\s*\(|\bloadHtmlString\s*\("),
              re.compile(r"\binitialFile\s*:|\binitialUrlRequest\s*:|\.\s*load(?:FlutterAsset|File|HtmlString|Request|Url)\s*\(")),
}


def _only_own_pages(ctx: Context, suffixes: Tuple[str, ...], platform: str) -> bool:
    """Every page the project's web views load is one the app ships."""
    def compute() -> bool:
        own, every = _LOADS[platform]
        seen = False
        for _path, code, _blank in _files_with(ctx, suffixes, ("load", "initial")):
            loads = sum(1 for _ in every.finditer(code))
            if loads and sum(1 for _ in own.finditer(code)) < loads:
                return False
            seen = seen or bool(loads)
        return seen
    return ctx.memo(("only_own_pages", platform), compute)


def _app_may(ctx: Context, place: bool) -> bool:
    """An Android manifest asks for location (place), or for the camera or microphone; also when there is none to read."""
    wanted = ("LOCATION",) if place else ("CAMERA", "RECORD_AUDIO")
    names = ctx.memo("web_permissions", lambda: [p.get("android:name") or "" for _path, root in _manifests(ctx)
                                                 for p in manifest.uses_permissions(root)] if _has_manifest(ctx) else None)
    return names is None or any(n.endswith(wanted) for n in names)


def _has_manifest(ctx: Context) -> bool:
    return any(True for _ in _manifests(ctx))


def _handler_body(blank: str, at: int) -> str:
    """The body of the function or closure whose parameters open at or after `at`, or ""."""
    head = re.compile(r"[^{};]{0,900}?(?:(=>)|(\{)|(?<![=!<>])(=)(?![=>])\s*)").match(blank, at)
    if not head:
        return ""
    if head.group(2):
        return blank[head.end():min(bracket_match(blank, head.start(2), "{", "}"), head.end() + 8000)]
    start = re.compile(r"\s*").match(blank, head.end()).end()  # type: ignore[union-attr]
    return blank[start:min(_text_end(blank, start), start + 2000)]


@detector("xpl_web_permission_grant")
def web_permission_grant(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for suffixes, needles, prompt, grant, platform in (
            (JVM, ("onPermissionRequest", "onGeolocationPermissionsShowPrompt"), _ANDROID_PROMPT, _ANDROID_GRANT, ".kt"),
            (APPLE, ("requestMediaCapturePermissionFor",), _APPLE_PROMPT, _APPLE_GRANT, ".swift"),
            (DART, ("ermissionRequest", "onGeolocationPermissionsShowPrompt", "onShowPrompt"), _DART_PROMPT, _DART_GRANT,
             ".dart")):
        for path, code, blank in _files_with(ctx, suffixes, needles):
            for m in list(prompt.finditer(blank))[:_MAX_SQL_CALLS]:
                body = _PRINTS.sub(" ", _handler_body(blank, m.end()))
                if not grant.search(body):
                    continue
                asked = re.sub(r"\borigin\s*:\s*[\w.]+", " ", grant.sub(" ", body))
                if _SITE_READ.search(asked) or _ASKS_USER.search(asked):
                    continue
                if "PROTECTED_MEDIA" in body and "_CAPTURE" not in body:
                    continue                      # plays protected video: no camera or microphone
                what = "the user's location" if platform != ".swift" and m.group("place") else "the camera and microphone"
                message = f"Any page this web view shows gets {what} without a check of which site is asking."
                severity = ""
                if _only_own_pages(ctx, suffixes, platform):
                    message, severity = f"{message} The app only loads its own pages today, so the risk is low.", "low"
                elif _ASKS_SYSTEM.search(asked):
                    message, severity = f"{message} The system asks the user once for the app, not for each site.", "low"
                elif platform == ".kt" and not _app_may(ctx, bool(m.group("place"))):
                    message, severity = f"{message} No manifest here asks for that permission, so the risk is low.", "low"
                hit = _hit_at(ctx, path, code, m.start(), message, blank)
                yield Hit(hit.path, hit.line, hit.snippet, hit.message, hit.scope, severity=severity)
