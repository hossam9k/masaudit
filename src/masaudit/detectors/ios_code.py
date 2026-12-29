# SPDX-License-Identifier: Apache-2.0
"""Reading Swift and Objective-C text as the release build compiles it: `#if` conditions, functions, calls."""

from __future__ import annotations

import bisect
import posixpath
import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit
from masaudit.detect import scope_of
from masaudit.detectors.ios_project import (
    CODE_SUFFIXES, PlistDoc, _cache, _demo_project, _effective, _is_shipping, _is_test_path, _layers, _load_plists,
    _primary_app, _primary_configs, _projects,
)
from masaudit.parsers import pbxproj, xcconfig
from masaudit.textscan import bracket_match, holds_any, text_memo


# ---------------------------------------------------------------------------- compilation conditions

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_COND_KEYS = ("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "OTHER_SWIFT_FLAGS", "GCC_PREPROCESSOR_DEFINITIONS")


def _cond_tokens(base: str, value: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    toks = value.replace('"', " ").replace("'", " ").replace("\\", " ").split()
    if base == "SWIFT_ACTIVE_COMPILATION_CONDITIONS":
        for t in toks:
            if _IDENT.fullmatch(t):
                out[t] = "1"
        return out
    if base == "OTHER_SWIFT_FLAGS":
        names = [toks[i + 1] for i, t in enumerate(toks[:-1]) if t == "-D"]
        names += [t[2:] for t in toks if t.startswith("-D") and len(t) > 2]
    else:
        names = toks
    for n in names:
        sym, _, val = n.partition("=")
        if _IDENT.fullmatch(sym):
            out[sym] = val or "1"
    return out


def _config_symbols(ctx: Context, proj: pbxproj.Project, target: pbxproj.Target, cfg_name: str) -> Dict[str, str]:
    """Compilation conditions of a target in one configuration; `$(inherited)` merges lower layers."""
    per_key: Dict[str, Dict[str, str]] = {}
    for layer in _layers(ctx, proj, target, cfg_name):
        for key, (value, _p, _l) in layer.items():
            base = key.split("[", 1)[0]
            if base not in _COND_KEYS or value is None or "sdk=iphonesimulator" in key:
                continue
            toks = _cond_tokens(base, value)
            if "$(inherited)" in value or "${inherited}" in value:
                merged = dict(per_key.get(key, {}))
                if "[" in key:
                    merged.update(per_key.get(base, {}))
                merged.update(toks)
                per_key[key] = merged
            else:
                per_key[key] = toks
    out: Dict[str, str] = {}
    for toks in per_key.values():
        out.update(toks)
    return out


@dataclass
class CondEnv:
    defined: Dict[str, str] = field(default_factory=dict)   # set by the primary app target: true
    partial: Set[str] = field(default_factory=set)          # set only by extensions or frameworks: unknown
    known: Set[str] = field(default_factory=set)            # set in some configuration of some target
    targets: Dict[str, List[str]] = field(default_factory=dict)   # symbol -> shipping targets setting it


def _cond_env(ctx: Context) -> CondEnv:
    """Which #if symbols the shipping product defines. Set by the primary app target in a configuration
    its scheme archives: true. Set only by an extension or framework that ships with it (EXTENSION):
    unknown, since both branches compile into some binary. Set only by another app target (an Alpha
    flavor) or a Debug configuration: false. Never seen in any configuration: unknown."""
    cache = _cache(ctx)
    if "cond_env" in cache:
        return cache["cond_env"]
    env = CondEnv()
    targets_of: Dict[str, Set[str]] = {}
    for proj in _projects(ctx):
        if _demo_project(ctx, proj):
            continue
        primary = _primary_app(proj)
        main_configs = _primary_configs(ctx, proj, primary)
        configs = set(proj.project_configs())
        for target in proj.targets():
            if target.is_test:
                continue
            for name in sorted(set(target.configs) | configs):
                syms = _config_symbols(ctx, proj, target, name)
                env.known.update(syms)
                if name not in main_configs:
                    continue
                for s in syms:
                    targets_of.setdefault(s, set()).add(target.name)
                if target.is_app and primary is not None and target.id != primary.id:
                    continue
                if primary is not None and target.id == primary.id:
                    env.defined.update(syms)
                else:
                    env.partial.update(syms)
    env.partial -= set(env.defined)
    env.targets = {s: sorted(t) for s, t in targets_of.items()}
    cache["cond_env"] = env
    return env


Truth = Optional[bool]


def _lookup(env: CondEnv, sym: str) -> Tuple[Truth, Optional[str]]:
    if sym in env.defined:
        return True, env.defined[sym]
    if sym in env.partial:
        return None, None
    if sym in env.known or sym == "DEBUG":
        return False, "0"
    return None, None


_COND_TOKEN = re.compile(r"\s*(\|\||&&|==|!=|>=|<=|[!()<>,]|[A-Za-z_][A-Za-z0-9_.]*|\d+(?:\.\d+)*)")


def _eval_cond(expr: str, env: CondEnv) -> Truth:
    """Three-valued evaluation of a #if condition: True, False, or None (can't tell)."""
    toks: List[str] = []
    pos = 0
    expr = expr.strip()
    while pos < len(expr):
        m = _COND_TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            return None
        toks.append(m.group(1))
        pos = m.end()
        if len(toks) > 200:
            return None
    state = {"i": 0}

    def peek() -> str:
        return toks[state["i"]] if state["i"] < len(toks) else ""

    def take() -> str:
        t = peek()
        state["i"] += 1
        return t

    def ternary_and(a: Truth, b: Truth) -> Truth:
        if a is False or b is False:
            return False
        return True if a is True and b is True else None

    def ternary_or(a: Truth, b: Truth) -> Truth:
        if a is True or b is True:
            return True
        return False if a is False and b is False else None

    def p_or(depth: int) -> Truth:
        v = p_and(depth)
        while peek() == "||":
            take()
            v = ternary_or(v, p_and(depth))
        return v

    def p_and(depth: int) -> Truth:
        v = p_unary(depth)
        while peek() == "&&":
            take()
            v = ternary_and(v, p_unary(depth))
        return v

    def p_unary(depth: int) -> Truth:
        if depth > 40:
            raise ValueError("too deep")
        if peek() == "!":
            take()
            v = p_unary(depth + 1)
            return None if v is None else not v
        return p_primary(depth + 1)

    def p_primary(depth: int) -> Truth:
        t = take()
        if t == "(":
            v = p_or(depth)
            if take() != ")":
                raise ValueError("unbalanced")
            return v
        if t in ("true", "false"):
            return t == "true"
        if t and t[0].isdigit():
            return t.strip("0.") != ""
        if not t or not _IDENT.match(t):
            raise ValueError("unexpected token")
        if t == "defined":
            paren = peek() == "("
            if paren:
                take()
            name = take()
            if paren and take() != ")":
                raise ValueError("unbalanced")
            return _lookup(env, name)[0]
        if peek() == "(":                      # os(iOS), canImport(X), swift(>=5.9), targetEnvironment(...)
            take()
            args: List[str] = []
            level = 1
            while level:
                a = take()
                if not a:
                    raise ValueError("unbalanced")
                level += (a == "(") - (a == ")")
                if level:
                    args.append(a)
            if t == "targetEnvironment" and args == ["simulator"]:
                return False
            return None
        truth, value = _lookup(env, t)
        if peek() in ("==", "!=", ">=", "<=", ">", "<"):
            op = take()
            num = take()
            if not num or not num[0].isdigit():
                return None
            if truth is None:
                return None
            try:
                left = float(value) if value and value.replace(".", "", 1).isdigit() else (1.0 if truth else 0.0)
                right = float(num)
            except ValueError:
                return None
            return {"==": left == right, "!=": left != right, ">=": left >= right, "<=": left <= right,
                    ">": left > right, "<": left < right}[op]
        return truth

    try:
        v = p_or(0)
    except (ValueError, IndexError, RecursionError):
        return None
    return v if state["i"] == len(toks) else None


_PP = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elseif|elif|else|endif)\b([^\n]*)", re.MULTILINE)


def _directive_cond(directive: str, rest: str) -> str:
    c = rest.split("//", 1)[0].split("/*", 1)[0].strip()
    if directive == "ifdef":
        return f"defined({c})"
    if directive == "ifndef":
        return f"!defined({c})"
    return c


def _blank_inactive(code: str, env: CondEnv) -> str:
    """Blank every line of an #if branch that can't be compiled into the shipping product."""
    if "#" not in code:
        return code
    lines = code.split("\n")
    stack: List[List[bool]] = []          # [parent_dead, any_branch_true, this_dead]
    out = []
    for line in lines:
        m = _PP.match(line) if "#" in line else None
        if m:
            d = m.group(1)
            if d in ("if", "ifdef", "ifndef"):
                parent_dead = bool(stack) and stack[-1][2]
                v = _eval_cond(_directive_cond(d, m.group(2)), env)
                stack.append([parent_dead, v is True, parent_dead or v is False])
            elif d in ("elseif", "elif") and stack:
                top = stack[-1]
                v = _eval_cond(_directive_cond("if", m.group(2)), env)
                top[2] = top[0] or top[1] or v is False
                top[1] = top[1] or v is True
            elif d == "else" and stack:
                top = stack[-1]
                top[2] = top[0] or top[1]
            elif d == "endif" and stack:
                stack.pop()
            out.append(line)
            continue
        out.append(" " * len(line) if stack and stack[-1][2] else line)
    return "\n".join(out)


def _blank_debug(code: str) -> str:
    """Blank DEBUG-only code with no project information (DEBUG is assumed off in release)."""
    return _blank_inactive(code, CondEnv())


def _release_code(ctx: Context, path: str, keep_strings: bool = True) -> Optional[str]:
    """Code with comments blanked and inactive #if branches blanked. Offsets match the raw file."""
    cache = _cache(ctx).setdefault("release_code", {})
    key = (path, keep_strings)
    if key not in cache:
        code = ctx.code(path, keep_strings=keep_strings)
        cache[key] = _blank_inactive(code, _cond_env(ctx)) if code is not None else None
    return cache[key]


def _body(code: str, start: int, max_gap: int = 800) -> Optional[Tuple[int, int]]:
    """Span of the brace-balanced block that starts after `start` (code must have strings blanked)."""
    i = code.find("{", start, start + max_gap + 1)
    if i == -1 or i - start > max_gap:
        return None
    j = bracket_match(code, i, "{", "}")        # the same depth count, answered from a cached pairing
    return (i, j + 1) if j < len(code) else None


def _paren_end(code: str, open_idx: int, limit: int = 2000) -> int:
    """Index just past the parenthesis or bracket that closes the one at open_idx (or -1)."""
    pairs = {"(": ")", "[": "]"}
    opener = code[open_idx]
    closer = pairs.get(opener)
    if closer is None:
        return -1
    depth = 0
    for j in range(open_idx, min(len(code), open_idx + limit)):
        ch = code[j]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


_FUNC_START = re.compile(r"\bfunc\s+\w+|^[ \t]*[-+]\s*\(", re.MULTILINE)


def _last_func_start(code: str, index: int) -> int:
    """Start of the last function declaration that ends before `index` (-1: none). The declarations are
    found once per text, so asking about every hit in a file stays linear."""
    starts, ends = text_memo(code, ("ios_func_starts",), lambda: tuple(
        list(x) for x in zip(*[(m.start(), m.end()) for m in _FUNC_START.finditer(code)])) or ([], []))
    i = bisect.bisect_right(ends, index) - 1
    return starts[i] if i >= 0 else -1


def _enclosing_function(code: str, index: int) -> Tuple[int, int]:
    """Best-effort span of the function around `index` (from the last `func` before it)."""
    start = max(0, _last_func_start(code, index))
    span = _body(code, start, max_gap=4000)
    if span and span[0] <= index <= span[1]:
        return start, span[1]
    return max(0, index - 1500), min(len(code), index + 1500)


def _in_function(code: str, index: int) -> bool:
    """True if `index` sits inside the body of the last function declared before it."""
    start = _last_func_start(code, index)
    if start < 0:
        return False
    span = _body(code, start, max_gap=4000)
    return bool(span and span[0] <= index <= span[1])


def _functions(ctx: Context, signature: re.Pattern[str], files: Optional[List[str]] = None,
               literals: Tuple[str, ...] = ()) -> Iterator[Tuple[str, int, str, str, re.Match[str], int]]:
    """(path, line, body, whole_file, match, body_start) for each function whose signature matches,
    in shipping code (strings blanked). `literals`: cheap substrings a matching file must contain."""
    for path in files if files is not None else ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or (literals and not any(lit in raw for lit in literals)) or not signature.search(raw):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        if code is None:
            continue
        for m in signature.finditer(code):
            span = _body(code, m.end())
            if span is None:
                continue
            yield path, ctx.line_of(code, m.start()), code[span[0]:span[1]], code, m, span[0]


def _code_hits(ctx: Context, regex: re.Pattern[str], prefilter: str, message: str,
               keep_strings: bool = False) -> Iterator[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        raw = ctx.text(path)
        if raw is None or prefilter not in raw:
            continue
        code = _release_code(ctx, path, keep_strings=keep_strings)
        if code is None:
            continue
        for m in regex.finditer(code):
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line), message)


def _search_code(ctx: Context, regex: re.Pattern[str], suffixes: Tuple[str, ...] = CODE_SUFFIXES,
                 keep_strings: bool = False, include_tests: bool = True,
                 literals: Tuple[str, ...] = ()) -> bool:
    """True if any code file matches. `literals`: cheap substrings, one of which a match must contain."""
    for path in ctx.files(*suffixes):
        if not include_tests and _is_test_path(path):
            continue
        if literals and not holds_any(ctx, path, literals):
            continue
        code = ctx.code(path, keep_strings=keep_strings)
        if code and regex.search(code):
            return True
    return False


def _deps_text(ctx: Context) -> str:
    """Podfile, Cartfile, Package.swift and pubspec.yaml contents, comments removed."""
    cache = _cache(ctx)
    if "deps" not in cache:
        parts = []
        for name in ("Podfile", "Cartfile", "Package.swift", "pubspec.yaml"):
            for path in ctx.files(name=name):
                text = ctx.code(path) or ""
                if name != "Package.swift":
                    text = re.sub(r"#[^\n]*", "", text)
                parts.append(text)
        cache["deps"] = "\n".join(parts)
    return cache["deps"]


# ---------------------------------------------------------------------------- shared by several rules

# The assigned expression, with chained calls continued on following lines (`\n    .first!.appending...`).
_ASSIGNED = r"([^\n;]+(?:\n[ \t]*\.[^\n;]*)*)"


_DECLARATION = re.compile(r"\b(?:let|var)\s+(\w+)\s*(?::\s*[\w.?!]+\s*)?=\s*" + _ASSIGNED)


def _stored_properties(code: str) -> Dict[str, str]:
    """name -> assigned expression, for declarations outside any function body (type-level let/var;
    the last declaration of a name wins)."""
    def compute() -> Dict[str, str]:
        out: Dict[str, str] = {}
        for d in _DECLARATION.finditer(code):
            if not _in_function(code, d.start()):
                out[d.group(1)] = d.group(2)
        return out
    return text_memo(code, ("ios_stored_properties",), compute)


def _paren_balance_cut(arg: str) -> str:
    """Cut an argument at the parenthesis that closes the call it belongs to."""
    depth = 0
    for i, ch in enumerate(arg):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            if depth == 0:
                return arg[:i].strip()
            depth -= 1
        elif ch == "," and depth == 0:
            return arg[:i].strip()
    return arg.strip()


# ============================================================================ authentication


_EVAL_POLICY = re.compile(
    r"\.evaluatePolicy\s*\(\s*[^()]{0,300}?(?:\([^()]{0,300}\)[^()]{0,300}?){0,6},\s*localizedReason\s*:"
    r"|\bevaluatePolicy\s*:\s*[^\]]{0,300}?\blocalizedReason\s*:"
)


def _entitlements(ctx: Context) -> List[Tuple[PlistDoc, bool]]:
    """(entitlements file, ships in a release build)."""
    cache = _cache(ctx)
    if "entitlements" in cache:
        return cache["entitlements"]
    kinds: Dict[str, Set[bool]] = {}
    projects = _projects(ctx)
    for proj in projects:
        configs = set(proj.project_configs())
        demo = _demo_project(ctx, proj)
        for target in proj.targets():
            for name in sorted(set(target.configs) | configs):
                value = _effective(ctx, proj, target, name).get("CODE_SIGN_ENTITLEMENTS", (None, "", 0))[0]
                if not value or xcconfig.is_unresolved(value):
                    continue
                path = proj.settings_path(value)
                if path is not None:
                    shipping = not target.is_test and not demo and _is_shipping(ctx, proj, name)
                    kinds.setdefault(path, set()).add(shipping)
    out = []
    for doc in _load_plists(ctx, ".entitlements", "entitlement_docs"):
        if doc.path in kinds:
            shipping = True in kinds[doc.path]
        else:
            stem = posixpath.splitext(posixpath.basename(doc.path))[0]
            shipping = not pbxproj.is_debug_config(stem) and scope_of(doc.path) == "main"
        out.append((doc, shipping))
    cache["entitlements"] = out
    return out
_NON_TRACKING_PATH = re.compile(r"privacy|terms|legal|policy|help|support|docs|blog|about|opt-?out", re.IGNORECASE)
