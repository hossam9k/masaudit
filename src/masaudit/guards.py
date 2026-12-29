# SPDX-License-Identifier: Apache-2.0
"""Is this spot in code that only runs in debug builds?

The one place that answers it, for every detector. A hit in debug-only code is lowered or left out, so a wrong
"yes" hides a real problem: `if (BuildConfig.DEBUG || force)` runs in release builds too. Conditions are therefore
evaluated, not searched for a name (`implies`), and what isn't understood counts as code that ships.

Every function takes code with comments and strings blanked, and an index into it. The debug-only spans of a text
are worked out once per text, so a question about one hit is a binary search.
"""

from __future__ import annotations

import bisect
import re
from typing import Callable, List, Optional, Tuple

from masaudit.textscan import bracket_match, text_memo

# What an atom of a condition says when it is true: DEBUG, a debug build; RELEASE, a release build; or neither.
DEBUG, RELEASE, UNKNOWN = 1, -1, 0
Classifier = Callable[[str], int]
Span = Tuple[int, int]

_MAX_CONDITION = 2000          # a longer condition is generated or crafted: not understood
_MAX_DEPTH = 40
_MAX_STATEMENT = 2000          # the same for a statement without braces


# ---------------------------------------------------------------------------- conditions


def _split(cond: str, operator: str) -> List[str]:
    """`cond` cut at a two-character operator outside every bracket."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(cond):
        c = cond[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and cond.startswith(operator, i):
            parts.append(cond[start:i])
            i += 2
            start = i
            continue
        i += 1
    parts.append(cond[start:])
    return parts


def _unwrap(cond: str) -> str:
    """`cond` without the parentheses around all of it."""
    while cond.startswith("(") and bracket_match(cond, 0, "(", ")") == len(cond) - 1:
        cond = cond[1:-1]
    return cond


_COMPARED = re.compile(r"(?P<left>.+?)(?P<op>[!=]==?)(?P<right>[\w.]+)")
_LITERAL_FIRST = re.compile(r"(?P<right>true|false|0)(?P<op>[!=]==?)(?P<left>.+)")
_FALSY = {"false", "0"}


def implies(cond: str, classify: Classifier, _depth: int = 0) -> Tuple[bool, bool]:
    """(a true `cond` means a debug build, a false `cond` means a debug build), for a condition without spaces.

    `A && DEBUG` true means debug; `A || DEBUG` true doesn't, but `!DEBUG || A` false does. So code after
    `if (!(A && DEBUG)) return` is debug-only, and code after `if (!(A || DEBUG)) return` ships."""
    cond = _unwrap(cond)
    if not cond or len(cond) > _MAX_CONDITION or _depth > _MAX_DEPTH:
        return False, False
    for operator in ("||", "&&"):
        parts = _split(cond, operator)
        if len(parts) > 1:
            sides = [implies(p, classify, _depth + 1) for p in parts]
            if operator == "||":
                return all(t for t, _ in sides), any(f for _, f in sides)
            return any(t for t, _ in sides), all(f for _, f in sides)
    if cond.startswith("!") and not cond.startswith("!="):
        when_true, when_false = implies(cond[1:], classify, _depth + 1)
        return when_false, when_true
    compared = _LITERAL_FIRST.fullmatch(cond) or _COMPARED.fullmatch(cond)
    if compared:
        when_true, when_false = implies(compared.group("left"), classify, _depth + 1)
        if compared.group("op").startswith("!") != (compared.group("right") in _FALSY):
            when_true, when_false = when_false, when_true
        return when_true, when_false
    says = classify(cond)
    return says == DEBUG, says == RELEASE


def alternatives(cond: str) -> List[str]:
    """The conditions an `||` joins, or `cond` itself: any one of them being true is enough."""
    return _split(_unwrap(cond), "||")


_JVM_FLAG = re.compile(r"(?:[\w.]+\.)?BuildConfig\.DEBUG")


def jvm_atom(atom: str) -> int:
    """`BuildConfig.DEBUG`, or a test of the manifest's FLAG_DEBUGGABLE (Kotlin, Java)."""
    return DEBUG if _JVM_FLAG.fullmatch(atom) or "FLAG_DEBUGGABLE" in atom else UNKNOWN


_DEBUG_DECL = re.compile(
    r"\b(?:val|var|fun|boolean|Boolean)\s+(?P<name>\w+)\s*(?:\(\s*\))?\s*(?::\s*Boolean\??\s*)?"
    r"(?:=|\bget\s*\(\s*\)\s*=|\{\s*return\b)\s*(?P<rhs>[^\n;}]{0,200})")


def named_flags(blank: str, atom: Classifier = jvm_atom) -> Classifier:
    """`atom`, plus the names this Kotlin or Java file gives the flag: `val isDebug = BuildConfig.DEBUG`,
    `fun isRelease() = !BuildConfig.DEBUG`. A name declared twice with different meanings says nothing."""
    def build() -> dict:
        found: dict = {}
        if "BuildConfig.DEBUG" not in blank and "FLAG_DEBUGGABLE" not in blank:
            return found
        for m in _DEBUG_DECL.finditer(blank):
            when_true, when_false = implies(re.sub(r"\s+", "", m.group("rhs")), atom)
            says = DEBUG if when_true else RELEASE if when_false else UNKNOWN
            name = m.group("name")
            found[name] = says if found.get(name, says) == says else UNKNOWN
        return found
    names: dict = text_memo(blank, ("debug_flag_names",), build)  # type: ignore[assignment]
    if not any(names.values()):
        return atom

    def classify(cond: str) -> int:
        m = re.fullmatch(r"(?:\w+\.)?(\w+)(?:\(\))?", cond)
        return atom(cond) or (names.get(m.group(1), UNKNOWN) if m else UNKNOWN)
    return classify


def dart_atom(atom: str) -> int:
    """Flutter's build-mode constants. Profile builds never reach users, so they count as debug."""
    name = atom.rsplit(".", 1)[-1]
    return DEBUG if name in ("kDebugMode", "kProfileMode") else RELEASE if name == "kReleaseMode" else UNKNOWN


def preprocessor_atom(atom: str) -> int:
    """`DEBUG`, `defined(DEBUG)`, and NDEBUG, which a release build defines."""
    name = re.sub(r"^defined\(?(\w+)\)?$", r"\1", atom)
    return DEBUG if name == "DEBUG" else RELEASE if name == "NDEBUG" else UNKNOWN


# ---------------------------------------------------------------------------- spans

_TOKEN = re.compile(r"[{}]|\bif\s*\(")
_SPACE = re.compile(r"\s*")
_ELSE = re.compile(r"\s*;?\s*else\b\s*")
_STATEMENT_MARK = re.compile(r"[({\[;})\]\n]")
_CLOSER = {"(": ")", "{": "}", "[": "]"}
_LEAVES = re.compile(r"(?:return|throw|break|continue)\b")
_CONTINUED = re.compile(r"\s*(?:\?\.|\.|\?:|\+)")
_IF_OPEN = re.compile(r"if\s*\(")


def _statement_end(blank: str, start: int) -> int:
    """Where the statement at `start` ends: past its block, or its line when it has no braces."""
    if blank[start:start + 1] == "{":
        return min(len(blank), bracket_match(blank, start, "{", "}") + 1)
    limit = min(len(blank), start + _MAX_STATEMENT)
    i = start
    while i < limit:
        m = _STATEMENT_MARK.search(blank, i, limit)
        if m is None:
            break
        i, c = m.start(), m.group()
        if c in _CLOSER:
            i = bracket_match(blank, i, c, _CLOSER[c])
        elif c != "\n" or not _CONTINUED.match(blank, i):
            return i
        i += 1
    return min(max(i, limit), len(blank))


def _chain_end(blank: str, start: int) -> int:
    """_statement_end, following a whole `if … else if … else …` chain."""
    for _ in range(_MAX_DEPTH):
        m = _IF_OPEN.match(blank, start)
        if not m:
            return _statement_end(blank, start)
        body = _SPACE.match(blank, min(len(blank), bracket_match(blank, m.end() - 1, "(", ")") + 1)).end()  # type: ignore[union-attr]
        end = _statement_end(blank, body)
        other = _ELSE.match(blank, end)
        if not other:
            return end
        start = other.end()
    return start                    # a longer chain is generated or crafted: the rest of it counts as shipped


def _always_leaves(blank: str, start: int, end: int) -> bool:
    """The statement returns or throws on every path: `return`, or a block whose last statement does."""
    if blank[start:start + 1] != "{":
        return bool(_LEAVES.match(blank, start))
    if end - start > _MAX_CONDITION:
        return False
    last = -1
    for m in _LEAVES.finditer(blank, start + 1, end):
        last = m.start()
    if last < 0:
        return False
    before = blank[start + 1:last]
    if before.count("{") != before.count("}") or _statement_end(blank, last) < len(blank[:end - 1].rstrip().rstrip(";")):
        return False                       # inside a nested block, or not the last statement
    # `if (x) return` or `else return` as the last statement leaves on one path only
    held_by = start + 1 + len(before.rstrip()) - 1
    return not (re.search(r"\belse\s*$", before) or any(
        bracket_match(blank, m.end() - 1, "(", ")") == held_by for m in _IF_OPEN.finditer(blank, start + 1, last)))


def _brace_spans(blank: str, classify: Classifier) -> List[Span]:
    """The debug-only parts of Kotlin, Java, or Dart code: the branch of an `if` that only a debug build takes, and
    the rest of a block after an `if` that a release build leaves (`if (!BuildConfig.DEBUG) return`)."""
    spans: List[Span] = []
    open_braces: List[int] = []
    for m in _TOKEN.finditer(blank):
        if m.group() == "{":
            open_braces.append(m.start())
            continue
        if m.group() == "}":
            if open_braces:
                open_braces.pop()
            continue
        close = bracket_match(blank, m.end() - 1, "(", ")")
        if close >= len(blank) or close - m.end() > _MAX_CONDITION:
            continue
        when_true, when_false = implies(re.sub(r"\s+", "", blank[m.end():close]), classify)
        if not (when_true or when_false):
            continue
        body = _SPACE.match(blank, close + 1).end()  # type: ignore[union-attr]
        end = _statement_end(blank, body)
        if when_true:
            spans.append((body, end))
            continue
        other = _ELSE.match(blank, end)
        if other:
            spans.append((other.end(), _chain_end(blank, other.end())))
        if open_braces and _always_leaves(blank, body, end):
            spans.append((end, bracket_match(blank, open_braces[-1], "{", "}")))
    return spans


_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(ifdef|ifndef|if|elif|elseif|else|endif)\b([^\n]*)$", re.MULTILINE)


def _directive_spans(blank: str) -> List[Span]:
    """The debug-only branches of `#if DEBUG … #else … #endif` (Swift, Objective-C, C)."""
    spans: List[Span] = []
    stack: List[List] = []                      # [the open branch is debug-only, an earlier one was false in it, start]
    for m in _DIRECTIVE.finditer(blank):
        directive, cond = m.group(1), re.sub(r"\s+", "", m.group(2))
        if directive in ("if", "ifdef", "ifndef"):
            when_true, when_false = implies(cond, preprocessor_atom)
            if directive == "ifndef":
                when_true, when_false = when_false, when_true
            stack.append([when_true, when_false, m.end()])
            continue
        if not stack:
            continue
        only_debug, ruled_out, start = stack[-1]
        if only_debug:
            spans.append((start, m.start()))
        if directive == "endif":
            stack.pop()
        elif directive == "else":
            stack[-1] = [ruled_out, ruled_out, m.end()]
        else:
            when_true, when_false = implies(cond, preprocessor_atom)
            stack[-1] = [ruled_out or when_true, ruled_out or when_false, m.end()]
    spans += [(start, len(blank)) for only_debug, _, start in stack if only_debug]
    return spans


def _merged(spans: List[Span]) -> Tuple[List[int], List[int]]:
    """The spans as sorted, separate (starts, ends)."""
    starts: List[int] = []
    ends: List[int] = []
    for start, end in sorted(spans):
        if ends and start <= ends[-1]:
            ends[-1] = max(ends[-1], end)
        else:
            starts.append(start)
            ends.append(end)
    return starts, ends


def _within(blank: str, idx: int, key: tuple, build: Callable[[], List[Span]]) -> bool:
    starts, ends = text_memo(blank, ("debug_spans",) + key, lambda: _merged(build()))  # type: ignore[misc]
    k = bisect.bisect_right(starts, idx) - 1
    return k >= 0 and idx < ends[k]


# ---------------------------------------------------------------------------- questions


def guarded_by(blank: str, idx: int, classify: Classifier, key: str) -> bool:
    """Whether `idx` runs only when `classify`'s flags say it's a debug build. `key` names the classifier: the
    answers for a text are remembered under it."""
    return _within(blank, idx, (key,), lambda: _brace_spans(blank, classify))


def jvm_debug_guarded(blank: str, idx: int) -> bool:
    """Under `if (BuildConfig.DEBUG)`, a FLAG_DEBUGGABLE check, or a name for either (Kotlin, Java)."""
    return guarded_by(blank, idx, named_flags(blank), "jvm")


def dart_debug_guarded(blank: str, idx: int) -> bool:
    """Under `if (kDebugMode)`, `if (kProfileMode)`, or `if (!kReleaseMode)` (Flutter)."""
    return guarded_by(blank, idx, dart_atom, "dart")


def preprocessor_debug_guarded(blank: str, idx: int) -> bool:
    """Inside a branch of `#if` that only a debug build compiles (Swift, Objective-C, C)."""
    return _within(blank, idx, ("#if",), lambda: _directive_spans(blank))


def debug_guarded(path: str, blank: str, idx: int) -> bool:
    """The question for the language of `path`. False for a language with no known debug flag."""
    check: Optional[Callable[[str, int], bool]] = None
    if path.endswith((".kt", ".kts", ".java")):
        check = jvm_debug_guarded
    elif path.endswith((".swift", ".m", ".mm", ".h")):
        check = preprocessor_debug_guarded
    elif path.endswith(".dart"):
        check = dart_debug_guarded
    return check is not None and check(blank, idx)
