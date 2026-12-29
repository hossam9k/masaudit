# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: untrusted input in paths, shell commands, markup, and native buffers."""

from __future__ import annotations

import re
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    CODE, DART, INTERP, JVM, NATIVE, _args_of, _enclosing_function, _files_with, _hit_at, _js_sources,
    _string_constant,
)
from masaudit.model import Rule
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
