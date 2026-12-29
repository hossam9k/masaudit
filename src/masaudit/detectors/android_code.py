# SPDX-License-Identifier: Apache-2.0
"""Reading Kotlin, Java, and XML text: calls and their arguments, the function or class around a line, conditions."""

from __future__ import annotations

import bisect
import itertools
import re
from typing import Dict, List, Tuple

from masaudit.context import Context
from masaudit.parsers import gradle, xmlsafe
from masaudit.textscan import bracket_match, finditer_lit, text_memo


CODE_SUFFIXES = (".kt", ".java")
BUILD_FILES = ("build.gradle", "build.gradle.kts")


# ---------------------------------------------------------------------------- helpers

def _xml(ctx: Context, path: str):
    def parse():
        text = ctx.text(path)
        return None if text is None else xmlsafe.parse(text)
    root = ctx.memo("xml:" + path, parse)
    if root is None and ctx.text(path) is not None:
        ctx.note_unknown(f"Couldn't parse {path} (invalid XML or it declares entities).")
    return root


# Per-file cap on call sites a detector examines: each site costs a scan of its function, and a generated or
# hostile file with thousands of them must not stall the scan.
_MAX_SITES = 400


def _sites(matches):
    return itertools.islice(matches, _MAX_SITES)


# `create(BuildTypes.LEAK_CANARY) {`, `getByName(Flavors.QA) {`: a build type or flavor named by a constant.
_CONST_NAMED = re.compile(r"\b(?P<fn>getByName|named|create|maybeCreate|register)\s*\(\s*"
                          r"(?P<ref>(?:[A-Z]\w*\.)?[A-Z][A-Z0-9_]*)\s*\)")


def _named_by_constant(ctx: Context, code: str) -> str:
    """`code` with each constant that names a block replaced by its string literal, padded with spaces to the
    same length (so offsets still line up). A constant masaudit can't resolve, or whose literal is longer, stays."""
    if not _CONST_NAMED.search(code):
        return code
    consts = _string_constants(ctx)
    out, last = [], 0
    for m in _CONST_NAMED.finditer(code):
        value = consts.get(m.group("ref").rsplit(".", 1)[-1])
        ref = m.group("ref")
        if value is None or not re.fullmatch(r"[\w.-]+", value) or len(value) + 2 > len(ref):
            continue
        out += [code[last:m.start("ref")], ('"' + value + '"').ljust(len(ref))]
        last = m.end("ref")
    return "".join(out) + code[last:] if out else code


def _match(text: str, i: int, opener: str, closer: str) -> int:
    """Index of the bracket closing the one at `i` (text must have strings blanked)."""
    return bracket_match(text, i, opener, closer)


_MAX_ARGS_SPAN = 4000         # as cross._args_of: a longer argument list is crafted, so only this much is read


def _args(blank: str, open_paren: int) -> List[Tuple[int, int]]:
    """Top-level argument spans of the call whose "(" is at open_paren ([] when it never closes: valid code
    always closes its calls, and walking to the end of the file for each unclosed one was quadratic)."""
    close = _match(blank, open_paren, "(", ")")
    if close >= len(blank):
        return []
    close = min(close, open_paren + _MAX_ARGS_SPAN)
    # A comma separates this call's arguments when the bracket level there (openers minus closers so far,
    # every kind) is one above the level at the "(": the same as counting depth from the "(", but worked
    # out once per file, so thousands of nested calls don't each walk their whole span.
    level_at, commas = text_memo(blank, ("arg_levels",), lambda: _bracket_levels(blank))
    spans, start = [], open_paren + 1
    if open_paren in level_at:
        row = commas.get(level_at[open_paren] + 1, [])
        for j in row[bisect.bisect_right(row, open_paren):bisect.bisect_left(row, close)]:
            spans.append((start, j))
            start = j + 1
    else:                                   # not a "(" of this text: count depth from it, as before
        depth = 0
        for j in range(open_paren + 1, close):
            c = blank[j]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                spans.append((start, j))
                start = j + 1
    if blank[start:close].strip() or spans:
        spans.append((start, close))
    return spans


_BRACKET_OR_COMMA = re.compile(r"[()\[\]{},]")


def _bracket_levels(blank: str) -> Tuple[Dict[int, int], Dict[int, List[int]]]:
    """({offset of each "(": the level before it}, {level: offsets of commas at that level}), in one pass."""
    level_at: Dict[int, int] = {}
    commas: Dict[int, List[int]] = {}
    level = 0
    for m in _BRACKET_OR_COMMA.finditer(blank):
        c = m.group()
        if c == ",":
            commas.setdefault(level, []).append(m.start())
        elif c in "([{":
            if c == "(":
                level_at[m.start()] = level
            level += 1
        else:
            level -= 1
    return level_at, commas


def _is_import(blank: str, idx: int) -> bool:
    line_start = blank.rfind("\n", 0, idx) + 1
    return blank[line_start:idx].lstrip().startswith(("import", "package"))


_FUN_HEAD = re.compile(r"\bfun\s+(?:<[^>{}]*>\s*)?(?:[\w.]+\.)?(?P<name>\w+)\s*\(")
_JAVA_HEAD = re.compile(r"(?P<name>\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?$")
_NOT_METHODS = {"if", "for", "while", "switch", "catch", "synchronized", "when", "return", "new", "else", "try",
                "super", "this"}


def _open_braces(blank: str) -> Tuple[List[int], List[int], Dict[int, int]]:
    """The offsets of every brace, the innermost `{` still open after each (-1 for none), and the `{` around each `{`."""
    offsets: List[int] = []
    innermost: List[int] = []
    parent: Dict[int, int] = {}
    stack: List[int] = []
    for m in re.finditer(r"[{}]", blank):
        if m.group() == "{":
            parent[m.start()] = stack[-1] if stack else -1
            stack.append(m.start())
        elif stack:
            stack.pop()
        offsets.append(m.start())
        innermost.append(stack[-1] if stack else -1)
    return offsets, innermost, parent


def _function_opened_at(blank: str, brace: int) -> str:
    """The name of the function or method whose body the `{` at `brace` opens, or ""."""
    window = max(0, brace - 400)
    head = blank[window:brace].rstrip()
    if ")" not in head:
        return ""
    heads = list(_FUN_HEAD.finditer(head))
    if heads:
        close = _match(blank, window + heads[-1].end() - 1, "(", ")")
        if close < brace and re.fullmatch(r"\s*(?::\s*[\w.<>?,\s*]+)?\s*", blank[close + 1:brace]):
            return heads[-1].group("name")
    head_line = head[head.rfind("\n", 0, max(0, len(head) - 1)) + 1:]
    jm = _JAVA_HEAD.search(head_line)
    if jm and jm.group("name") not in _NOT_METHODS and not re.search(r"\b(?:new|class|interface)\s+\w*\s*$",
                                                                     head_line[:jm.start()]):
        return jm.group("name")
    return ""


def _function_at(blank: str, idx: int) -> Tuple[int, int, str]:
    """(body start, body end, name) of the innermost function or method around idx.

    Falls back to the whole file when no function encloses it. `blank` must have strings blanked.
    """
    offsets, innermost, parent = text_memo(blank, ("open_braces",), lambda: _open_braces(blank))
    names: Dict[int, str] = text_memo(blank, ("function_names",), dict)
    k = bisect.bisect_left(offsets, idx) - 1
    brace = innermost[k] if k >= 0 else -1
    while brace >= 0:
        if brace not in names:
            names[brace] = _function_opened_at(blank, brace)
        if names[brace]:
            return brace + 1, _match(blank, brace, "{", "}"), names[brace]
        brace = parent[brace]
    return 0, len(blank), ""


_CLASS_HEAD = re.compile(r"\b(?:class|object|interface)\s+(?P<name>[A-Z]\w*)")


def _class_starts(blank: str) -> Tuple[List[int], List[str]]:
    """Offsets where the innermost class changes, and its name from there on ("" outside any class)."""
    spans, brace, semi = [], -1, -1
    for m in _CLASS_HEAD.finditer(blank):
        if brace < m.end():
            brace = blank.find("{", m.end())
            if brace == -1:
                break
        if semi < m.end():
            semi = blank.find(";", m.end())
            semi = len(blank) if semi == -1 else semi
        if semi < brace and "(" not in blank[m.end():semi]:
            continue
        spans.append((brace, _match(blank, brace, "{", "}"), m.group("name")))
    starts, names = [0], [""]
    still_open: List[Tuple[int, str]] = []
    for start, end, name in spans + [(len(blank) + 1, 0, "")]:
        while still_open and still_open[-1][0] <= start:
            starts.append(still_open.pop()[0])
            names.append(still_open[-1][1] if still_open else "")
        still_open.append((end, name))
        starts.append(start)
        names.append(name)
    return starts, names


def _class_at(blank: str, idx: int) -> str:
    """Name of the innermost class or object declared around idx (blank = strings blanked)."""
    starts, names = text_memo(blank, ("class_starts",), lambda: _class_starts(blank))
    return names[bisect.bisect_right(starts, idx) - 1]


# ---------------------------------------------------------------------------- project model: variants

def _camel(name: str) -> List[str]:
    return [t.lower() for t in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)]


def _norm(path: str) -> str:
    return re.sub(r"[-_.]", "", path).lower()


# ---------------------------------------------------------------------------- project model: identity, SDK

def _string_constants(ctx: Context) -> Dict[str, str]:
    """`const val NAME = "literal"` and `static final String NAME = "literal"` across Kotlin and Java."""
    def compute() -> Dict[str, str]:
        out: Dict[str, str] = {}
        rx = re.compile(r"\b(?:const\s+val|val|static\s+final\s+String|final\s+static\s+String|final\s+String)\s+"
                        r"(?P<name>[A-Za-z_]\w*)\s*(?::\s*String)?\s*=\s*\"(?P<val>[^\"\\\n]{1,200})\"")
        for path in ctx.files(*CODE_SUFFIXES):
            raw = ctx.text(path) or ""
            if "\"" not in raw:
                continue
            code = ctx.code(path, True) or ""
            for m in finditer_lit(rx, code, ("const", "val", "static", "final")):
                out.setdefault(m.group("name"), m.group("val"))
        return out
    return ctx.memo("string_constants", compute)


# ---------------------------------------------------------------------------- network security config

_IF = re.compile(r"\bif\s*\(")
_ELSE = re.compile(r"\belse\s*\{")
_WHEN = re.compile(r"\bwhen\s*(?:\([^(){}]*(?:\([^(){}]*\)[^(){}]*)*\))?\s*\{")


def _conditions(blank: str, lo: int, idx: int) -> List[str]:
    """Conditions of the if/else/when blocks between lo and idx that idx sits inside."""
    out: List[str] = []
    for m in _IF.finditer(blank, lo, idx):
        open_paren = m.end() - 1
        close = _match(blank, open_paren, "(", ")")
        if close >= idx:
            continue
        j = close + 1
        while j < len(blank) and blank[j] in " \t\r\n":
            j += 1
        cond = re.sub(r"\s+", "", blank[open_paren + 1:close])
        if j < len(blank) and blank[j] == "{":
            if j < idx < _match(blank, j, "{", "}"):
                out.append(cond)
        else:
            between = blank[close + 1:idx]
            if ";" not in between and between.count("\n") <= 1 and "}" not in between:
                out.append(cond)
    for m in _ELSE.finditer(blank, lo, idx):
        if _match(blank, m.end() - 1, "{", "}") > idx:
            out.append("else")
    for m in _WHEN.finditer(blank, lo, idx):
        if _match(blank, m.end() - 1, "{", "}") > idx:
            out.append("when" + re.sub(r"\s+", "", m.group(0)))
    line_start = blank.rfind("\n", lo, idx) + 1
    stmt = blank[max(lo, line_start):idx]
    if re.search(r"\?:|->|\?\s+\w", stmt):
        out.append("inline")
    return out


# ---------------------------------------------------------------------------- shared by several rules

_IDENT_CTX = re.compile(r"(?:\bFROM|\bINTO|\bUPDATE|\bTABLE(?:\s+IF\s+(?:NOT\s+)?EXISTS)?|\bINDEX(?:\s+IF\s+(?:NOT\s+)?"
                        r"EXISTS)?|\bTRIGGER(?:\s+IF\s+(?:NOT\s+)?EXISTS)?|\bVIEW|\bJOIN|\bON|\bANALYZE|\bRENAME\s+TO"
                        r"|\bCOLUMN|\bSET|\bBY|\bSELECT|\bWHERE|\bAND|\bOR|\bNOT|\bEXISTS|\bDISTINCT|\bAS|\bWHEN|\bCASE"
                        r"|\bTHEN|\bELSE|[.(*`])\s*$", re.IGNORECASE)
_FRAGMENT_NAME = re.compile(r"(?i)where|clause|selection|select|query|sql|placeholder|columns|projection|fragment"
                            r"|subquery|condition|filter|order|join|statement|types$|set$")


# Text the user typed, stored as it is.
_TYPED_TEXT = re.compile(r"\.\s*getText\s*\(\s*\)|\.\s*text\s*\.\s*toString\s*\(\s*\)")


class _Spans:
    """gradle.inside(index, blocks) for many indexes: the union of the blocks' bodies, merged once."""

    def __init__(self, blocks: List[gradle.Block]):
        self.starts: List[int] = []
        self.ends: List[int] = []
        for b in sorted(blocks, key=lambda b: b.body_start):
            if b.body_start >= b.body_end:
                continue                       # an empty body holds nothing
            if self.ends and b.body_start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], b.body_end)
            else:
                self.starts.append(b.body_start)
                self.ends.append(b.body_end)

    def holds(self, index: int) -> bool:
        k = bisect.bisect_right(self.starts, index) - 1
        return k >= 0 and index < self.ends[k]
