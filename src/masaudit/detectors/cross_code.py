# SPDX-License-Identifier: Apache-2.0
"""What the cross-platform rules share: functions, calls, and literals in Kotlin, Java, Swift, Dart, and JavaScript."""

from __future__ import annotations

import bisect
import re
from typing import Callable, Dict, Iterable, Iterator, List, Match, Optional, Pattern, Sequence, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.guards import debug_guarded
from masaudit.textscan import _raw_index, bracket_match, finditer_lit, holds_any, match_end, matches_in, text_memo


CODE = (".kt", ".java", ".swift", ".m", ".mm", ".h", ".dart")
JVM = (".kt", ".java")
APPLE = (".swift", ".m", ".mm", ".h")
DART = (".dart",)
JS = rn.JS                              # React Native JavaScript and TypeScript, read only in RN projects


# ---------------------------------------------------------------------------- scope and structure

# A file that imports a test framework is test code, wherever it lives (FooTests.swift next to the
# code it tests, a JVM test helper in a main source set).
_TEST_IMPORT = re.compile(
    r"^[ \t]*(?:@testable[ \t]+import\b|import[ \t]+(?:XCTest|Quick|Nimble|Testing)\b"
    r"|import[ \t]+(?:static[ \t]+)?(?:org\.junit|junit\.framework|kotlin\.test|io\.mockk|org\.mockito|"
    r"io\.kotest|androidx\.test)\b|import[ \t]+['\"]package:(?:flutter_test|test|mockito|mocktail)/"
    r"|import\b[^\n]{0,200}?\bfrom[ \t]+['\"](?:@testing-library/[\w-]+|@jest/globals|vitest|detox|react-test-renderer)['\"])",
    re.MULTILINE,
)


def _has_test_import(text: str) -> bool:
    """bool(_TEST_IMPORT.search(text)), without trying the pattern at every offset: a match starts at the
    start of a line holding `import` (every alternative contains it, on the same line), so only those
    line starts are tried."""
    seen = -1                                  # offset of the previous `import`; -1 before the first
    i = text.find("import")
    while i >= 0:
        nl = text.rfind("\n", max(seen, 0), i)   # only the text since the previous `import`: linear overall
        if nl >= 0 or seen < 0:                  # a line not tried yet
            if _TEST_IMPORT.match(text, nl + 1):
                return True
        seen = i
        i = text.find("import", i + 1)
    return False


def _test_file(ctx: Context, path: str) -> bool:
    """_has_test_import on the file's raw text, once per file (it was asked again for every hit)."""
    return ctx.memo(("xpl:test-file", path), lambda: _has_test_import(ctx.text(path) or ""))


# Gradle source sets of internal, QA, or staging flavors don't ship to users.
_NON_RELEASE_SOURCE_SET = re.compile(r"/src/(?:internal|qa|staging|dev|develop|uat)(?:Debug|Release)?/")


def _hit_scope(ctx: Context, path: str, idx: int, blank: Optional[str] = None) -> str:
    """'test' for a test-framework file, 'debug' under a debug-only guard, else '' (path decides)."""
    if _test_file(ctx, path):
        return "test"
    if blank is None:
        blank = ctx.code(path, keep_strings=False) or ""
    if debug_guarded(path, blank, idx) or _NON_RELEASE_SOURCE_SET.search("/" + path):
        return "debug"
    if path.endswith(JS) and js_dev_guarded(ctx.code(path) or "", blank, idx):
        return "debug"
    return ""


# ---------------------------------------------------------------------------- React Native: __DEV__

def js_dev_guarded(code: str, blank: str, idx: int) -> bool:
    """Whether offset idx of a JavaScript/TypeScript file runs only in development builds (reactnative.DevGuard:
    `if (__DEV__)`, NODE_ENV checks, `__DEV__ &&`, the first branch of `__DEV__ ?`, early returns)."""
    return rn.in_dev(code, blank, idx)


_NOT_FUNCTIONS = {
    "if", "for", "while", "switch", "catch", "synchronized", "when", "try", "guard", "else", "do", "return",
    "foreach", "with", "using", "lock", "autoreleasepool", "super", "this", "new", "throw", "in", "is", "as",
}
# Java `throws X, Y` or Dart `async`/`sync*` between the parameter list and the body.
_TRAILER = re.compile(r"\s(?:throws\s+[\w.]+(?:\s*,\s*[\w.]+)*|async\*?|sync\*)\s*$")


def _is_function_head(head: str, path: str) -> bool:
    h = head.rstrip()
    if path.endswith((".kt", ".kts")):
        return bool(re.search(r"\bfun\b[^=]*\)|\binit\s*$|\bconstructor\s*\(|\b(?:get|set)\s*\([^)]*\)", h))
    if path.endswith(".swift"):
        return bool(re.search(r"\b(?:func|init|deinit|subscript)\b|\b(?:get|set|willSet|didSet)\s*$", h))
    if path.endswith((".m", ".mm", ".h")) and re.match(r"\s*[-+]\s*\(", h):
        return True
    m = _TRAILER.search(h)
    h = h[:m.start()].rstrip() if m else h        # `throws` may sit on its own line
    if not h.endswith(")"):
        return path.endswith(".dart") and bool(re.search(r"\b(?:get|set)\s+\w+\s*$", h))
    depth = 0
    for i in range(len(h) - 1, -1, -1):
        if h[i] == ")":
            depth += 1
        elif h[i] == "(":
            depth -= 1
            if depth == 0:
                before = h[:i].rstrip()
                name = re.search(r"([A-Za-z_]\w*)\s*(?:<[^<>]*>)?$", before)
                if not name or name.group(1) in _NOT_FUNCTIONS:
                    return False
                prev = before[:name.start()].rstrip()
                if prev.endswith((".", "new", "?", "!")):
                    return False
                return path.endswith(".dart") or bool(re.search(r"[\w>\]?*]$", prev))
    return False


# [text, {question: answer}] for the last few texts: a whole-file search that a rule repeats for every hit
# (is this name a constant, where is it declared) is answered once per file.
def _enclosing_function(blank: str, idx: int, path: str) -> Tuple[int, int, str]:
    """(body start, body end, head text) of the innermost function around `idx`, or the whole file."""
    blocks = _blocks_of(blank, path)
    if blocks is not None:
        return blocks.enclosing_function(idx)
    return _enclosing_function_scan(blank, idx, path)


class _Blocks:
    """The `{ }` blocks of one text, for answering _enclosing_function about many offsets in it: the walk
    back from each offset was a pass over the file per hit. A `{` the backward walk finds unmatched is
    exactly a `{` still open at `idx` when braces are paired forwards (a `}` with nothing open is
    ignored), so the open blocks at each brace, innermost first, give the same answer."""

    def __init__(self, blank: str, path: str):
        self.blank, self.path = blank, path
        self.events: List[int] = []           # offsets of every { and }
        self.tops: List[int] = []             # the innermost open { after each event, or -1
        self.parent: dict = {}                # { -> the { open around it, or -1
        stack: List[int] = []
        for m in re.finditer(r"[{}]", blank):
            i = m.start()
            if blank[i] == "{":
                self.parent[i] = stack[-1] if stack else -1
                stack.append(i)
            elif stack:
                stack.pop()
            self.events.append(i)
            self.tops.append(stack[-1] if stack else -1)
        self.owner: dict = {}                 # { -> the innermost function { at or around it, or -1
        self.answer: dict = {}                # function { -> (start, end, head)

    def _head(self, i: int) -> str:
        head = self.blank[max(0, i - 400):i]
        cut = max(head.rfind(";"), head.rfind("}"), head.rfind("{"))
        return head[cut + 1:]

    def enclosing_function(self, idx: int) -> Tuple[int, int, str]:
        k = bisect.bisect_left(self.events, idx) - 1     # events before idx
        brace = self.tops[k] if k >= 0 else -1
        chain = []
        while brace >= 0 and brace not in self.owner:
            chain.append(brace)
            if _is_function_head(self._head(brace), self.path):
                self.owner[brace] = brace
                break
            brace = self.parent[brace]
        found = self.owner.get(brace, -1) if brace >= 0 else -1
        for b in chain:
            self.owner[b] = found
        if found < 0:
            return 0, len(self.blank), ""
        if found not in self.answer:
            self.answer[found] = (found, bracket_match(self.blank, found, "{", "}"), self._head(found))
        return self.answer[found]


# The texts _enclosing_function was last asked about: (text, path, _Blocks or None until a second question).
_BLOCKS: List[list] = []


def _blocks_of(blank: str, path: str) -> Optional[_Blocks]:
    for entry in _BLOCKS:
        if entry[0] is blank and entry[1] == path:
            if entry[2] is None:
                entry[2] = _Blocks(blank, path)
            return entry[2]
    _BLOCKS.insert(0, [blank, path, None])
    del _BLOCKS[4:]
    return None


def _enclosing_function_scan(blank: str, idx: int, path: str) -> Tuple[int, int, str]:
    depth = 0
    i = idx
    while i > 0:
        i -= 1
        c = blank[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth:
                depth -= 1
                continue
            head = blank[max(0, i - 400):i]
            cut = max(head.rfind(";"), head.rfind("}"), head.rfind("{"))
            head = head[cut + 1:]
            if _is_function_head(head, path):
                return i, bracket_match(blank, i, "{", "}"), head
    return 0, len(blank), ""


# An annotation or attribute with arguments (`@Throws(X::class)`, `@objc(name:)`, `@available(iOS 13, *)`).
_ANNOTATION_ARGS = re.compile(r"[@#][\w.]+\s*\((?:[^()]|\([^()]*\))*\)")


def _function_name(head: str) -> str:
    # An annotation's `(` before the declaration isn't the parameter list: `@Throws(…) fun f(` is f.
    head = _ANNOTATION_ARGS.sub(lambda a: " " * len(a.group()), head)
    m = re.search(r"([A-Za-z_]\w*)\s*(?:<[^<>]*>)?\s*\([^{]*$", head)
    return m.group(1) if m else ""


def _declaration(head: str, keep_params: bool = False) -> str:
    """The function's own declaration from a head: its annotations, modifiers, and name, without the
    parameter list or the unrelated declarations that came before it."""
    lines = [ln for ln in head.split("\n") if ln.strip()]
    out: List[str] = []
    while lines:
        line = lines.pop()
        out.append(line)
        if re.search(r"\b(?:fun|func|init|void|static|public|private|protected|internal|override)\b"
                     r"|^\s*[-+]\s*\(|\w[\w<>\[\]?]*\s+\w+\s*\(", line):
            break
    while lines and lines[-1].lstrip().startswith("@"):
        out.append(lines.pop())
    text = " ".join(reversed(out))
    for _ in range(0 if keep_params else 3):
        text = re.sub(r"\([^()]*\)", "()", text)
    return text


def _identifier_words(code: str) -> Set[str]:
    words: Set[str] = set()
    for ident in set(re.findall(r"[A-Za-z_]\w*", code)):
        for part in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", ident):
            words.add(part.lower())
    return words


def _line_span(code: str, idx: int) -> Tuple[int, int]:
    if len(code) < 8192:
        start = code.rfind("\n", 0, idx) + 1
        end = code.find("\n", idx)
        return start, (len(code) if end < 0 else end)
    # A long text: its newline offsets once, then a binary search per call (rfind from each call on a long
    # line walked back to the line's start every time).
    newlines = text_memo(code, ("newlines",), lambda: [m.start() for m in re.finditer("\n", code)])
    k = bisect.bisect_left(newlines, idx)
    return (newlines[k - 1] + 1 if k else 0), (newlines[k] if k < len(newlines) else len(code))


# Patterns whose every match starts with one of the listed literals (checked alternative by alternative),
# so _finditer can jump between occurrences of those literals instead of trying every offset.
_STARTS: Dict[Pattern[str], Tuple[str, ...]] = {}


def _finditer(rx: Pattern[str], text: str) -> Iterator[re.Match[str]]:
    """rx.finditer(text), sped up for patterns listed in _STARTS."""
    starts = _STARTS.get(rx)
    return finditer_lit(rx, text, starts) if starts else rx.finditer(text)


def _scan(ctx: Context, rule_patterns: Sequence[Tuple[Pattern[str], str]], suffixes: Tuple[str, ...] = CODE,
          keep_strings: bool = True, prefilter: Sequence[str] = (),
          mask_group: Optional[int] = None) -> Iterable[Hit]:
    """Run (regex, message) pairs over code; at most one hit per line."""
    for path in ctx.files(*suffixes):
        if prefilter:
            if not holds_any(ctx, path, prefilter):
                continue
        elif ctx.text(path) is None:
            continue
        code = ctx.code(path, keep_strings=keep_strings)
        if code is None:
            continue
        seen: Set[int] = set()
        for regex, message in rule_patterns:
            for m in _finditer(regex, code):
                line = ctx.line_of(code, m.start())
                if line in seen:
                    continue
                seen.add(line)
                snippet = ctx.snippet(path, line)
                if mask_group is not None:
                    snippet = safety.mask_value(snippet, m.group(mask_group) or "")
                yield Hit(path, line, snippet, message, _hit_scope(ctx, path, m.start()))


# ---------------------------------------------------------------------------- shared by several rules

_LITERAL_BYTES = (
    r"(?:ByteArray\(\s*\d+\s*\)"                       # Kotlin zero-filled array
    r"|byteArrayOf\([^)]*\)"
    r"|new\s+byte\s*\[\s*\d+\s*\]"                     # Java zero-filled array
    r"|new\s+byte\s*\[\s*\]\s*\{"
    r"|\"[^\"\n]*\"\s*\.\s*(?:toByteArray|getBytes|encodeToByteArray)\s*\()"
)
# package:encrypt and PointyCastle. IV.fromLength is random in current package:encrypt, so it's not here.
_DART_LITERAL_BYTES = r"Uint8List\s*(?:\(\s*\d|\.fromList\s*\(\s*(?:const\s*)?\[)"


def _filled(text: str, name: str) -> bool:
    """Does `text` write into the buffer `name` (random bytes, a copy, a read, or element stores)?"""
    n = re.escape(name)
    return bool(re.search(
        r"nextBytes\(\s*" + n + r"\s*\)|arraycopy\([^;]*?,\s*" + n + r"\s*,|\b" + n + r"\s*\.\s*copyInto\b"
        r"|\.copyInto\(\s*(?:destination\s*=\s*)?" + n + r"\b|\bread(?:Fully|NBytes)?\(\s*" + n + r"\b"
        r"|\breadFully\([^;\n]*\b" + n + r"\b|\bdoFinal\([^;\n]*\b" + n + r"\b|\b" + n + r"\s*\[[^\]]+\]\s*="
        r"|\bget\(\s*" + n + r"\s*[,)]|\b" + n + r"\s*=(?!=)\s*(?!ByteArray\(|new\s+byte)",
        text))


_BYTES_DECL = re.compile(r"\b([A-Za-z_]\w*)\b(?:\s*:\s*ByteArray)?\s*=\s*(" + _LITERAL_BYTES + r"|\{)")
_JAVA_BYTES_DECL = re.compile(r"byte\s*\[\s*\]\s*([A-Za-z_]\w*)\s*=\s*(\{|" + _LITERAL_BYTES + ")")


def _by_name(regex: Pattern[str], code: str) -> Dict[str, List[Match[str]]]:
    """Every match, by the name its first group holds: one pass for all names, not one per name."""
    out: Dict[str, List[Match[str]]] = {}
    for m in regex.finditer(code):
        out.setdefault(m.group(1), []).append(m)
    return out


def _var_is_literal(code: str, name: str, idx: int = -1, path: str = ".kt", blank: Optional[str] = None) -> bool:
    """Is `name`, used at `idx`, a literal byte array or string in its function (or a class constant)?

    A sized zero buffer counts only when nothing in the function fills it."""
    blank = blank if blank is not None else code
    start, end, _head = _enclosing_function(blank, idx, path) if idx >= 0 else (0, len(code), "")
    for pat in (_BYTES_DECL, _JAVA_BYTES_DECL):
        for decl in text_memo(code, ("decls", pat.pattern), lambda pat=pat: _by_name(pat, code)).get(name, ()):
            in_function = start <= decl.start() < end
            if not in_function:
                if idx < 0:
                    in_function = True
                elif _enclosing_function(blank, decl.start(), path)[2]:
                    continue                 # declared inside another function
            local = in_function and idx >= 0          # the function is the scope; else the whole file
            init = decl.group(2)
            if re.match(r"ByteArray\(|new\s+byte\s*\[\s*\d", init):
                stmt_end = code.find("\n", decl.end())
                stmt = code[decl.end():stmt_end if stmt_end >= 0 else len(code)]
                if re.match(r"\s*\)?\s*\.\s*(?:also|apply)\s*\{[^}]*nextBytes", stmt):
                    return False
                # Once per declaration and scope: at file level the scope is the whole file.
                key = ("filled", name, decl.start(), decl.end(), local, start, end)
                if text_memo(code, key, lambda d=decl, local=local: _filled_in_scope(
                        code[start:end] if local else code, code[d.start():d.end()], name)):
                    return False
            return True
    return False


def _filled_in_scope(scope_text: str, decl_text: str, name: str) -> bool:
    """The buffer declared by `decl_text` is filled (or a secure source is used) elsewhere in its scope."""
    return bool(_filled(scope_text.replace(decl_text, "", 1), name)
                or re.search(r"getSecretBytes|SecureRandom", scope_text))
INTERP = re.compile(r"\$\{([^}]*)\}|\$([A-Za-z_]\w*)|\\\(([^)]*)\)")
# A name containing one of these words is about the token, not the token itself.
_NON_SECRET_ANYWHERE = re.compile(
    r"(?i)error|exception|throwable|failure|negativeresponse|keepalive|autocomplet|search|tokeni[sz]|"
    r"cancellation|continuation|expir|tokenid|tokentype|fcm|apns|devicetoken|pushtoken|hashtag|mention"
)


def _mask_literals(snippet: str) -> str:
    """Hide key material in quoted literals: the report must not repeat the key."""
    return re.sub(r"([\"'])([^\"'\n]{4,})\1", lambda m: m.group(1) + m.group(2)[:2] + "…[masked]" + m.group(1),
                  snippet)


_STRING_DECL = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*String)?\s*=\s*\"[^\"\n]+\"")


def _string_constant(code: str, name: str, *_args) -> bool:
    return name in text_memo(code, ("string_constants",), lambda: {m.group(1) for m in _STRING_DECL.finditer(code)})


def _param_index(head: str, name: str) -> int:
    """Position of parameter `name` in a Java or Kotlin function head, or -1."""
    open_paren = head.rfind("(", 0, head.rfind(")") + 1) if ")" in head else -1
    if open_paren < 0:
        return -1
    params = head[open_paren + 1:head.rfind(")")]
    for i, p in enumerate(params.split(",")):
        if re.search(r"(?:^|\s)" + re.escape(name) + r"\s*(?::|$)", p.strip()):
            return i
    return -1


_CALL_SITE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")
# A declaration, not a call: `fun f(`, `func f<T>(`, `fun Type.f(`; or Java's `Type f(…) {` / `throws`, with the
# type on the same line (a word before a call on the same line is a keyword such as `return`).
_KEYWORD_LAST = re.compile(r"(?<![\w$])(?:fun|func|def|function)$")
_DECLARED_BY_KEYWORD = re.compile(r"\b(?:fun|func|def|function)\s+(?:<[^<>{}]{0,200}>\s*)?(?:[\w.?<>]{1,200}\.)?$")
_NOT_A_TYPE = {"return", "new", "else", "throw", "case", "await", "yield", "in", "is", "as", "try", "do", "not", "and",
               "or", "typeof", "delete", "void", "of"}
_JAVA_BODY = re.compile(r"\((?:[^()]|\([^()]{0,400}\)){0,400}\)\s*(?:throws\b|\{)")


def _declares(blank: str, start: int, paren: int) -> bool:
    before = blank[max(0, start - 300):start]
    tail = before.rstrip()
    if not tail or not (tail[-1].isalnum() or tail[-1] in "_$>]"):
        return False                          # `(f(`, `= f(`, `, f(`: most calls stop here
    if _KEYWORD_LAST.search(tail[-9:]) or (tail[-1] == ">" and _DECLARED_BY_KEYWORD.search(tail[-250:] + " ")):
        return True
    gap = before[len(tail):]
    if not gap or "\n" in gap:
        return False                          # the type, if any, is on the same line, one space or more before
    word = re.search(r"(\w+)$", tail[-60:])
    return not (word and word.group(1) in _NOT_A_TYPE) and bool(_JAVA_BODY.match(blank, paren))


def _call_sites(blank: str) -> Dict[str, List[Tuple[int, int, bool]]]:
    """name -> [(start, offset of its `(`, called on a receiver)] for every call in the text, built once per text:
    a regex per helper over the whole file is quadratic when a file declares thousands of helpers. Declarations
    of a function (`fun f(`, Java's `int f(…) {`) are left out."""
    def build() -> Dict[str, List[Tuple[int, int, bool]]]:
        sites: Dict[str, List[Tuple[int, int, bool]]] = {}
        for m in _CALL_SITE.finditer(blank):
            dotted = m.start() > 0 and blank[m.start() - 1] == "."
            if not dotted and _declares(blank, m.start(), m.end() - 1):
                continue
            sites.setdefault(m.group(1), []).append((m.start(), m.end() - 1, dotted))
        return sites
    return text_memo(blank, ("call_sites",), build)


def _literal_arg_callers(code: str, blank: str, name: str, idx: int, path: str) -> List[int]:
    """`SecretKeySpec(keyBytes, …)` or `IvParameterSpec(ivBytes)` where the argument is a parameter of the
    enclosing function: the offsets of the calls in the same file that pass a literal there, directly or
    as `keyString.getBytes()` of a string constant."""
    start, _end, head = _enclosing_function(blank, idx, path)
    pos = _param_index(head, name)
    fn = _function_name(head)
    if pos < 0 or not fn:
        return []
    return text_memo(code, ("key_callers", fn, pos, start),
                     lambda: _literal_arg_calls(code, blank, fn, pos, start - len(head), start, path))


def _literal_arg_calls(code: str, blank: str, fn: str, pos: int, decl_start: int, decl_end: int,
                       path: str) -> List[int]:
    out = []
    for call_start, paren, _dotted in _call_sites(blank).get(fn, []):
        if decl_start <= call_start < decl_end:
            continue                          # the declaration itself
        args = _args_of(blank, paren)
        if len(args) <= pos:
            continue
        arg = code[args[pos][0]:args[pos][1]].strip()
        lit = re.match(r"\"[^\"\n]+\"\s*\.\s*(?:getBytes|toByteArray|encodeToByteArray)\s*\(", arg)
        var = re.fullmatch(r"([A-Za-z_]\w*)", arg)
        if not lit and var:
            n = re.escape(var.group(1))
            if _var_is_literal(code, var.group(1), call_start, path, blank) or re.search(
                    r"(?:byte\s*\[\s*\]\s*" + n + r"|\b(?:val|var)\s+" + n + r"(?:\s*:\s*ByteArray)?)\s*=\s*"
                    r"(?:\{|byteArrayOf\()", code[max(0, call_start - 3000):call_start]):
                # (the second test: a literal in the enclosing function of an inner listener or lambda)
                lit = var
            else:
                c_start, _c_end, _c_head = _enclosing_function(blank, call_start, path)
                src = re.search(r"\b" + re.escape(var.group(1)) + r"\s*=\s*(?:this\.)?([A-Za-z_]\w*)\s*\.\s*"
                                r"(?:getBytes|toByteArray|encodeToByteArray)\s*\(", code[c_start:call_start])
                lit = src if src and _string_constant(code, src.group(1)) else None
        if lit:
            out.append(call_start)
    return out


# ============================================================================ shared helpers (XPL-012+)

NATIVE = (".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".h", ".hpp")


def _args_of(blank: str, open_paren: int) -> List[Tuple[int, int]]:
    """(start, end) of each top-level argument of the call whose `(` is at `open_paren`."""
    close = bracket_match(blank, open_paren, "(", ")")
    out: List[Tuple[int, int]] = []
    depth = 0
    start = open_paren + 1
    for i in range(open_paren + 1, min(close, open_paren + 4000)):
        c = blank[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    if blank[start:close].strip():
        out.append((start, close))
    return out


def _words_of(text: str) -> Set[str]:
    """Lower-case words of identifiers, plus the identifiers themselves joined (`cardNumber` gives
    card, number, and cardnumber)."""
    words = _identifier_words(text)
    words |= {i.lower() for i in re.findall(r"[A-Za-z_]\w*", text)}
    return words


def _hit_at(ctx: Context, path: str, code: str, idx: int, message: str, blank: Optional[str] = None,
            mask: bool = False) -> Hit:
    line = ctx.line_of(code, idx)
    snippet = ctx.snippet(path, line)
    return Hit(path, line, _mask_literals(snippet) if mask else snippet, message, _hit_scope(ctx, path, idx, blank))


def _files_with(ctx: Context, suffixes: Tuple[str, ...], needles: Sequence[str]) -> Iterable[Tuple[str, str, str]]:
    """(path, code, blank) for files whose raw text contains any needle."""
    for path in ctx.files(*suffixes):
        if needles:
            if not holds_any(ctx, path, needles):
                continue
        elif ctx.text(path) is None:
            continue
        yield path, ctx.code(path, keep_strings=True) or "", ctx.code(path, keep_strings=False) or ""
# CI-006 already reports these extensions anywhere in the repository.
_CI006_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".p8")


# ---------------------------------------------------------------------------- absence rules: shared

_EVIDENCE_SUFFIXES = CODE + NATIVE + (".kts", ".gradle", ".toml", ".pbxproj", ".pro", ".resolved")
_EVIDENCE_NAMES = ("pubspec.yaml", "Podfile", "Package.swift", "Cartfile")


def _evidence_files(ctx: Context) -> List[Tuple[str, str]]:
    """(path, text with comments blanked) of every non-test file that can carry evidence; cached."""
    return ctx.memo("xpl:evidence-files", lambda: _find_evidence_files(ctx))


def _find_evidence_files(ctx: Context) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for path in ctx.files():
        base = path.rsplit("/", 1)[-1]
        if not (path.endswith(_EVIDENCE_SUFFIXES) or base in _EVIDENCE_NAMES):
            continue
        if scope_of(path) == "test":
            continue
        text = ctx.code(path, keep_strings=True) if path.endswith(CODE + (".kts", ".gradle")) else ctx.text(path)
        if text:
            if base == "pubspec.yaml" or path.endswith(".toml"):
                text = re.sub(r"#[^\n]*", "", text)
            out.append((path, text))
    return out


_RASP_NEEDLES = ("talsec", "freerasp", "promon", "shieldsdk", "dexguard", "ixguard", "appdome", "approov",
                 "zimperium", "zdefend", "verimatrix", "onespan", "build38", "guardsquare")
# Lower-case substrings at least one of which each evidence pattern needs. Set below, next to each pattern.
_NEEDLES: dict = {}


def _found(ctx: Context, pattern: Pattern[str], platform: str = "",
           accept: Optional[Callable[[str, str, re.Match[str]], bool]] = None) -> Optional[str]:
    """First file holding evidence. `platform` limits it to android, ios, or shared (Dart, deps) files.
    `accept(path, text, match)` can reject a match that isn't real evidence."""
    files = _evidence_files(ctx)
    needles = _NEEDLES.get(pattern.pattern)
    if needles is None:
        candidates: Iterable[int] = range(len(files))
    else:
        # Only files whose lower-cased text holds a needle can match.
        hit_set: Set[int] = set()
        for n in needles:
            hit_set.update(_evidence_holding(ctx, n))
        candidates = sorted(hit_set)
    suffixes = _PLATFORM_SUFFIXES.get(platform)
    for i in candidates:
        path, text = files[i]
        if suffixes is not None and not path.endswith(suffixes):
            continue
        if accept is None:
            if pattern.search(text):
                return path
        elif any(accept(path, text, m) for m in pattern.finditer(text)):
            return path
    return None


_PLATFORM_SUFFIXES = {
    "android": (".kt", ".java", ".kts", ".gradle", ".toml", ".pro") + NATIVE,
    "ios": APPLE + NATIVE + (".pbxproj", ".resolved", "Podfile", "Package.swift", "Cartfile"),
}


def _evidence_holding(ctx: Context, needle: str) -> List[int]:
    """Indices into _evidence_files of the files whose text, lower-cased, contains `needle`; cached.
    Candidates come from the raw-text index (an evidence text is its file's raw text with comments
    blanked, so a needle without spaces in it lies in the raw text too); files outside that index are
    always candidates. Each candidate is then tested directly."""
    def build() -> Tuple[Dict[str, List[int]], Dict[int, str], Dict[int, int], List[int]]:
        files = _evidence_files(ctx)
        _index, pos = _raw_index(ctx)
        of_raw: Dict[int, int] = {}
        unindexed: List[int] = []
        for i, (path, _text) in enumerate(files):
            k = pos.get(path)
            if k is None:
                unindexed.append(i)
            else:
                of_raw[k] = i
        return {}, {}, of_raw, unindexed
    answers, lowered, of_raw, unindexed = ctx.memo("xpl:evidence-index", build)
    if needle not in answers:
        files = _evidence_files(ctx)
        index, _pos = _raw_index(ctx)
        if " " in needle:
            candidates: Iterable[int] = range(len(files))
        else:
            candidates = sorted({of_raw[k] for k in index.candidates_lower(needle) if k in of_raw}
                                | set(unindexed))
        out = []
        for i in candidates:
            low = lowered.get(i)
            if low is None:
                low = lowered[i] = files[i][1].lower()
            if needle in low:
                out.append(i)
        answers[needle] = out
    return answers[needle]


# ---------------------------------------------------------------------------- shared by several rules

# ============================================================================ React Native (JavaScript, TypeScript)
#
# The XPL rules read an RN app's JavaScript and TypeScript only when the project is a React Native app,
# so native projects that carry stray .js files (WebView assets, build scripts) scan as before.

def _last_match(rx: Pattern[str], text: str, start: int, end: int) -> Optional[re.Match[str]]:
    """The last match of rx in text[start:end] (the nearest one before `end`)."""
    last = None
    for last in rx.finditer(text, start, end):  # noqa: B007
        pass
    return last


def _minified(code: str) -> bool:
    """A bundled or minified file (vendored into the app): few, very long lines."""
    return len(code) > 20_000 and code.count("\n") * 400 < len(code)


# Test files that detect.scope_of doesn't name: url/test.ts, isMarketingURL.tests.ts.
_JS_TEST_NAME = re.compile(r"(?:^|[./])tests?\.[cm]?[jt]sx?$")


def _js_test_path(path: str) -> bool:
    return scope_of(path) == "test" or bool(_JS_TEST_NAME.search(path.rsplit("/", 1)[-1]))


def _rn_js_set(ctx: Context) -> Set[str]:
    """The RN app's JS/TS files that aren't type declarations or minified bundles."""
    def build() -> Set[str]:
        out = set()
        for path in rn.js_files(ctx):
            if path.endswith(".d.ts") or ".min." in path.rsplit("/", 1)[-1] or scope_of(path) == "ci":
                continue                      # GitHub Actions bundles are CI code, not the app
            text = ctx.text(path)
            if text is not None and not _minified(text):
                out.add(path)
        return out
    return ctx.memo("xpl:jsset", build) if rn.is_react_native(ctx) else set()


#                                                                              013/014/015/016/045)
#
# crypto-js, node-forge, react-native-quick-crypto (and other Node `crypto` shims), and react-native-mmkv.

_JS_CRYPTO_NEEDLES = ("CryptoJS", "crypto-js", "forge", "createCipher", "createDecipher", "createHash", "pbkdf2",
                      "PBKDF2", "MMKV", "generateKeyPair", "generateKeys", "Math.random", "Date.now", "getTime")
_JS_ENC_PARSE = r"(?:[A-Za-z_$][\w$]*\s*\.\s*)*enc\s*\.\s*(?:Utf8|Hex|Latin1|Base64|Utf16)\s*\.\s*parse\s*\(\s*"
# A JS function head: `function name(`, `name = (…) =>`, `name: function`, a method `name(…) {`.
_JS_FUNC_HEAD = re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?"
                           r"(?:function\b|\([^()\n]{0,200}\)\s*(?::\s*[\w<>\[\]| ]{1,60})?\s*=>|[A-Za-z_$][\w$]*\s*=>)|"
                           r"^[ \t]*(?:async\s+|static\s+|public\s+|private\s+)*([A-Za-z_$][\w$]*)\s*\([^()\n]{0,200}\)"
                           r"\s*(?::\s*[\w<>\[\]| ]{1,60})?\s*\{", re.MULTILINE)


def _js_crypto_sources(ctx: Context) -> List[Tuple[str, str, str]]:
    """(path, code, blank) of the RN app's non-test JS files that may use crypto; computed once."""
    def build() -> List[Tuple[str, str, str]]:
        out = []
        for path in sorted(_rn_js_set(ctx)):
            if _js_test_path(path) or scope_of(path) == "build-script" or not holds_any(ctx, path, _JS_CRYPTO_NEEDLES):
                continue
            if _test_file(ctx, path):
                continue
            out.append((path, ctx.code(path) or "", ctx.code(path, keep_strings=False) or ""))
        return out
    return ctx.memo("xpl:jscrypto", build) if rn.is_react_native(ctx) else []


def _js_hits(ctx: Context, items: Iterable[Tuple[str, str, str, int, str]], mask: bool = False) -> Iterable[Hit]:
    """One hit per line from (path, code, blank, offset, message)."""
    seen: Set[Tuple[str, int]] = set()
    for path, code, blank, at, msg in items:
        if blank[at:at + 1] == " " and code[at:at + 1] != " ":
            continue                          # inside a string literal
        line = ctx.line_of(code, at)
        if (path, line) not in seen:
            seen.add((path, line))
            yield _hit_at(ctx, path, code, at, msg, blank, mask=mask)


def _js_sources(ctx: Context, needles: Sequence[str]) -> Iterable[Tuple[str, str, str]]:
    """(path, code, blank) of the RN app's non-test, non-tooling JS files holding a needle."""
    for path in sorted(_rn_js_set(ctx)):
        if _js_test_path(path) or scope_of(path) == "build-script" or not holds_any(ctx, path, needles) \
                or _test_file(ctx, path):
            continue
        yield path, ctx.code(path) or "", ctx.code(path, keep_strings=False) or ""


def _js_module_file(ctx: Context, path: str, module: str) -> Optional[str]:
    """The project file that `path` imports as `module`, a relative path."""
    if not module.startswith("."):
        return None
    folder = path.rsplit("/", 1)[0] if "/" in path else ""
    parts = [p for p in (folder + "/" + module).split("/") if p and p != "."]
    norm: List[str] = []
    for p in parts:
        if p == "..":
            if norm:
                norm.pop()
        else:
            norm.append(p)
    base = "/".join(norm)
    for cand in [base + ext for ext in rn.JS] + [base + "/index" + ext for ext in rn.JS]:
        if cand in _rn_js_set(ctx):
            return cand
    return None


# ---------------------------------------------------------------------------- SQL text

_DDL_START = re.compile(r"^\s*(?:CREATE|DROP|ALTER|PRAGMA|ANALYZE|REINDEX|VACUUM)\b", re.IGNORECASE)
_VALUE_CTX = re.compile(r"(?:[=<>]|\bLIKE|\bGLOB|\bMATCH|\bIS|\bDEFAULT|\bLIMIT|\bOFFSET|\bBETWEEN)\s*$", re.IGNORECASE)
_NUMERIC_TOKENS = {"id", "ids", "index", "count", "size", "limit", "offset", "timestamp", "time", "millis", "ms",
                   "version", "position", "year", "month", "day", "days", "length", "rank", "num", "number", "total",
                   "max", "min", "age", "hours", "seconds", "minutes", "pos", "idx", "level", "type", "flags", "code",
                   "date", "sent", "received", "expiration", "expires", "duration", "ttl", "timeout", "delay", "i",
                   "j", "k", "n"}


def _quote_open(sql: str) -> bool:
    """Does the SQL text so far end inside a quoted string?"""
    q = ""
    for ch in sql:
        if q:
            if ch == q:
                q = ""
        elif ch in ("'", '"'):
            q = ch
    return bool(q)


def _in_value_list(sql: str) -> bool:
    depth_stack = []
    for m in re.finditer(r"\(|\)", sql):
        if m.group(0) == "(":
            depth_stack.append(m.start())
        elif depth_stack:
            depth_stack.pop()
    if not depth_stack:
        return False
    before = sql[:depth_stack[-1]]
    return bool(re.search(r"\b(?:VALUES|IN)\s*$", before, re.IGNORECASE))


# ---------------------------------------------------------------------------- host checks that look-alike domains pass

_DOMAIN = r"(?:[A-Za-z0-9-]{1,63}\.){1,6}[A-Za-z]{2,24}"
# `host.endsWith("bank.com")`, `host.contains("bank.com")`, `[host hasSuffix:@"bank.com"]`.
_DOMAIN_TEST = re.compile(r"(?:\.\s*(?P<call>endsWith|hasSuffix|contains|includes|indexOf)\s*\(\s*|"
                          r"\b(?P<message>hasSuffix|containsString)\s*:\s*@)(?P<q>[\"'])(?P<domain>" + _DOMAIN + r")(?P=q)")
_SUFFIX_TESTS = ("endsWith", "hasSuffix")
# What is tested: a host or a whole URL, through the calls that only change its case or its nullability.
_TESTED = re.compile(r"(?<![\w$])(?:\w*(?:[hH]ost(?:[nN]ame)?|HOST|[aA]uthority|[dD]omain)|(?P<url>\w*(?:[uU]r[il]|URL|URI|[lL]ink)"
                     r"|absoluteString|dataString))(?:\s*\(\s*\))?(?:\s*(?:\?:|\?\?|\|\|)\s*[\"'][^\"'\n]{0,40}[\"']\s*\))?"
                     r"(?:\s*(?:\?|!!|!)?\s*\.\s*(?:orEmpty|lowercase|toLowerCase|lowercased|toString|trim)\s*"
                     r"\([^()]{0,40}\)|\s*(?:\?|!!|!)?\s*\.\s*(?:absoluteString|lowercaseString)){0,4}\s*(?:\?|!!|!)?\s*\]?\s*$")
# The objects the tested value is read from: `request.url?.`, `new URL(link).`.
_RECEIVER = re.compile(r"(?<![\w$])(?:new\s+)?(?:[\w$]+(?:\([^()]{0,60}\))?(?:\?|!!|!)?\s*\.\s*)*$")
_FILE_ENDING = re.compile(r"\.(?:php|html?|js|css|png|jpe?g|gif|svg|webp|pdf|json|xml|txt|mp[34]|apk|zip|aspx?|jsp|do)$", re.I)
_SHARED_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "gob", "or", "ne", "go"}
_DOTTED_DOMAIN = re.compile(r"[\"']\.(" + _DOMAIN + r")[\"']")
_MAX_DOMAIN_TESTS = 2000
# A function whose name says it decides whether an address is allowed.
_CHECK_HELPER = re.compile(r"(?:\b(?:fun|func|function|boolean|Boolean|Bool|bool)\s+(?:\w+\.)?|\b(?:const|let|val|var)\s+|\(\s*BOOL\s*\)\s*)"
                           r"(\w*(?:[aA]llow|[tT]rust|[vV]alid|[sS]afe|[wW]hitelist|[iI]nternal|[oO]wn(?=[A-Z_])|[kK]nown)\w*)\s*[(:=]")
# A list of hosts, a lookup of the host in one, or a helper that decides.
_LISTED_HOST = re.compile(r"\b(\w*(?:[aA]llow(?:ed|[lL]ist|_)|[sS]houldAllow|ALLOW(?:ED|_)|[tT]rusted|isTrust|TRUSTED|"
                          r"[wW]hitelist|WHITELIST|[pP]ermitted|[iI]sValid|[vV]alidat|[iI]sSafe)\w*)|\bin\s+\w*(?:[hH]osts|HOSTS|[dD]omains|DOMAINS|[oO]rigins|ORIGINS)\b|"
                          r"\.\s*(?:contains|has|includes|some|any)\s*\(\s*[\w.?!()]{0,60}(?:[hH]ost(?:[nN]ame)?|[aA]uthority)\b|"
                          r"\.\s*(?:any|some|none|firstOrNull|contains|first)\s*\{[^{}]{0,200}?[hH]ost\b|"
                          r"\bcontainsObject\s*:\s*[\w.\[\] ]{0,60}[hH]ost\b|"
                          r"\b(?:when|switch)\s*\(?[^(){}\n]{0,80}[hH]ost(?:[nN]ame)?\b")


class WeakHostTest:
    """One test that a domain the attacker registers passes: where the test (or a call to the helper that holds it)
    starts and ends, and the domain it names."""
    __slots__ = ("start", "end", "domain", "suffix")

    def __init__(self, start: int, end: int, domain: str, suffix: bool):
        self.start, self.end, self.domain, self.suffix = start, end, domain, suffix

    @property
    def example(self) -> str:
        return "evil" + self.domain if self.suffix else self.domain + ".evil.example"


def _registrable(domain: str) -> bool:
    """Someone else can register a name that ends in `domain`: bank.com (evilbank.com) and bank.co.uk, but not
    www.bank.com, whose look-alikes are all inside bank.com."""
    labels = domain.lower().split(".")
    return len(labels) == 2 or (len(labels) == 3 and len(labels[2]) == 2 and labels[1] in _SHARED_SECOND_LEVEL)


def _weak_tests(code: str, blank: str) -> Tuple[List[int], List[WeakHostTest], Set[str]]:
    """Every weak host test in the file and every call to a helper that holds one, in order (with where each
    starts), and the names of those helpers."""
    def build() -> Tuple[List[int], List[WeakHostTest], Set[str]]:
        dotted = {d.lower() for d in _DOTTED_DOMAIN.findall(code)}
        out: List[WeakHostTest] = []
        for m in _DOMAIN_TEST.finditer(code):
            call, domain = m.group("call") or m.group("message"), m.group("domain")
            named = m.start("call") if m.group("call") else m.start("message")
            if blank[named] != code[named] or domain.lower() in dotted:
                continue                          # text in a string, or a check that also names `.bank.com`
            suffix = call in _SUFFIX_TESTS
            if suffix and not _registrable(domain):
                continue
            before = code[max(0, m.start() - 160):m.start()]
            tested = _TESTED.search(before)
            if not tested or (tested.group("url") and _FILE_ENDING.search(domain)):
                continue
            head = _RECEIVER.search(before, 0, tested.start())
            start = m.start() - len(before) + (head.start() if head else tested.start())
            close = code.find(")" if m.group("call") else "]", m.end(), m.end() + 60)
            out.append(WeakHostTest(start, close + 1 if close >= 0 else m.end(), domain, suffix))
            if len(out) >= _MAX_DOMAIN_TESTS:
                break
        helpers = _check_helpers(blank, out) if out else {}
        out = sorted(out + _helper_calls(blank, helpers), key=lambda w: w.start)
        return [w.start for w in out], out, set(helpers)
    return text_memo(code, ("weak_host_tests",), build)


def _check_helpers(blank: str, tests: List[WeakHostTest]) -> Dict[str, WeakHostTest]:
    """The functions and variables of this file, named as a check, that hold one of the tests."""
    declared = [(m.start(1), m.group(1)) for m in _CHECK_HELPER.finditer(blank)]
    starts = [at for at, _name in declared]
    helpers: Dict[str, WeakHostTest] = {}
    for w in tests:
        k = bisect.bisect_right(starts, w.start) - 1
        if k < 0 or w.start - starts[k] > 600 or re.search(r"\b(?:fun|func|function)\b", blank[starts[k]:w.start]):
            continue
        brace = blank.find("{", starts[k], w.start)
        if brace < 0 or bracket_match(blank, brace, "{", "}") > w.start:
            helpers.setdefault(declared[k][1], w)
    return helpers


def _helper_calls(blank: str, helpers: Dict[str, WeakHostTest]) -> List[WeakHostTest]:
    out: List[WeakHostTest] = []
    if not helpers:
        return out
    declared = {m.start(1) for m in _CHECK_HELPER.finditer(blank)}
    for c in re.finditer(r"(?<![\w$])(\w+)\s*[(:]", blank):
        held = helpers.get(c.group(1))
        if held is not None and c.start() not in declared and len(out) < _MAX_DOMAIN_TESTS:
            close = bracket_match(blank, c.end() - 1, "(", ")") if blank[c.end() - 1] == "(" else c.end()
            out.append(WeakHostTest(c.start(), min(close + 1, len(blank)), held.domain, held.suffix))
    return out


def weak_host_tests(code: str, blank: str, start: int, end: int) -> List[WeakHostTest]:
    """The weak host tests between start and end, when nothing there compares the host with a list of exact hosts."""
    starts, tests, helpers = _weak_tests(code, blank)
    found = tests[bisect.bisect_left(starts, start):bisect.bisect_left(starts, end)][:20]
    if found and any(m.group(1) not in helpers for m in matches_in(blank, _LISTED_HOST, start, end)):
        return []
    return found


_NEGATED = re.compile(r"!\s*(?:[(\[]\s*)*$")
_COMPARED_TO = re.compile(r"\s*\)*\s*(==|!=)=?\s*(true|false|YES|NO)\b")
_UNWRAPPED = re.compile(r"(?:\s*\)|\s*(?:\?:|\?\?)\s*false|\s*==\s*(?:true|YES)|\s*!=\s*(?:false|NO))*")
_TERNARY = re.compile(r"\s*\?(?![?.:])\s*([^:;\n{}]{1,120}?)\s*:\s*([^;\n{}]{1,120})")
_BRANCH = re.compile(r"\b(if|guard)\b")
_MAX_BRANCH = 4000


def lets_matching_host_through(blank: str, w: WeakHostTest, start: int, end: int, allow: Pattern[str],
                               deny: Pattern[str]) -> bool:
    """The function body in blank[start:end] allows an address because the test passes, and refuses one that fails
    it: `test ? .allow : .cancel`, `if (test) return false; … return true`, `guard test else { cancel }`."""
    head = blank[max(start, w.start - 400):w.start]
    negated = bool(_NEGATED.search(head))
    compared = _COMPARED_TO.match(blank, w.end)
    if compared and (compared.group(1) == "==") != (compared.group(2) in ("true", "YES")):
        negated = not negated
    choice = _TERNARY.match(blank, match_end(_UNWRAPPED, blank, w.end), min(end, w.end + 400))
    if choice:
        passed, failed = choice.groups()
    else:
        branch = _last_match(_BRANCH, blank, max(start, w.start - 400), w.start)
        if branch is None or re.search(r"[{};]", blank[branch.end():w.start]):
            return False
        limit = min(end, w.end + 600)
        brace = blank.find("{", w.end, limit)
        semicolon = blank.find(";", w.end, limit)
        if brace >= 0 and (semicolon < 0 or brace < semicolon):
            after = min(bracket_match(blank, brace, "{", "}"), end)
            passed, failed = blank[brace:min(after, brace + _MAX_BRANCH)], blank[after:min(end, after + _MAX_BRANCH)]
        elif semicolon >= 0:                      # `if (test) return false;`
            passed, failed = blank[w.end:semicolon + 1], blank[semicolon + 1:min(end, semicolon + _MAX_BRANCH)]
        else:
            line = blank.find("\n", w.end, limit)
            line = limit if line < 0 else line
            passed, failed = blank[w.end:line], blank[line:min(end, line + _MAX_BRANCH)]
        if branch.group(1) == "guard":
            negated = not negated
    if negated:
        passed, failed = failed, passed
        # What follows a refusal may refuse other addresses too; it only has to allow some.
        return bool(allow.search(passed) and deny.search(failed) and not allow.search(failed))
    return bool(allow.search(passed) and not deny.search(passed) and deny.search(failed))
