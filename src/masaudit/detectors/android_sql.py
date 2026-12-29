# SPDX-License-Identifier: Apache-2.0
"""Android rule: SQL built by joining strings (AND-020)."""

from __future__ import annotations

import bisect
import itertools
import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors.android_code import (
    _FUN_HEAD, _MAX_ARGS_SPAN, _args, _camel, _class_at, _function_at, _match, _sites,
)
from masaudit.detectors.android_project import (
    _class_index, _code_files_any, _declared_permissions, _hit, _manifests, _permission_strength, _simple,
)
from masaudit.model import Rule
from masaudit.parsers import manifest, xmlsafe
from masaudit.textscan import text_memo


# ---------------------------------------------------------------------------- SQL

_SQL_CALL = re.compile(r"\b(?:rawQuery|execSQL)\s*\(")
_DDL_START = re.compile(r"^\s*(?:CREATE|DROP|ALTER|PRAGMA|ANALYZE|REINDEX|VACUUM)\b", re.IGNORECASE)
_VALUE_CTX = re.compile(r"(?:[=<>]|\bLIKE|\bGLOB|\bMATCH|\bIS|\bDEFAULT|\bLIMIT|\bOFFSET|\bBETWEEN)\s*$", re.IGNORECASE)
_NUMERIC_TOKENS = {"id", "ids", "index", "count", "size", "limit", "offset", "timestamp", "time", "millis", "ms",
                   "version", "position", "year", "month", "day", "days", "length", "rank", "num", "number", "total",
                   "max", "min", "age", "hours", "seconds", "minutes", "pos", "idx", "level", "type", "flags", "code",
                   "date", "sent", "received", "expiration", "expires", "duration", "ttl", "timeout", "delay", "i",
                   "j", "k", "n"}
_CONST_TERM = r"(?:\"[^\"\n]*\"|(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]*)"
# The `+` between terms is required: an optional one splits a long name in exponentially many ways.
_CONST_SUM = re.compile(r"\s*" + _CONST_TERM + r"(?:\s*\+\s*" + _CONST_TERM + r")*\s*(?:\+\s*)?")
# Output that can't contain a quote: Base64, hex, UUIDs.
_QUOTE_FREE = re.compile(r"Base64\s*\.\s*encode\w*\s*\(|encodeToString\s*\(|toHexString\s*\(|\.toHex\w*\(|randomUUID\(\)")


def _sql_is_constant(expr: str, code: str, blank: str = "", idx: int = -1) -> bool:
    e = expr.strip().rstrip("!").strip()
    if re.fullmatch(r"0[xX][0-9A-Fa-f_]+L?|\d[\d_]*L?|\"[^\"\n]*\"|true|false|null", e):
        return True
    if _QUOTE_FREE.search(e):
        return True
    # (flag) ? "1" : "0"   /   if (flag) "1" else "0"
    if len(e) < 300 and re.fullmatch(r"\(*.*?(?:\?|\bif\b[^\"]*\))\s*" + _CONST_TERM + r"\s*(?::|\belse\b)\s*" + _CONST_TERM + r"\s*\)*",
                    e, re.DOTALL):
        return True
    bare = re.sub(r"\(\)$", "", e)
    if not re.fullmatch(r"(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:\(\))?", e):
        return False
    segs = bare.split(".")
    if any(re.fullmatch(r"[A-Z][A-Z0-9_]*(?:_v\d+)?", s) for s in segs):
        return True                           # CONST, Enum.CONST.code, X.TABLE_NAME
    if len(segs) >= 2 and segs[-1] in ("name", "code", "id", "value", "ordinal", "serialize", "tableName", "TABLE") \
            and re.fullmatch(r"[A-Z]\w*", segs[0]):
        return True
    m = re.search(r"\b(?:const\s+val|val|var|String|final\s+String)\s+" + re.escape(segs[-1]) +
                  r"\s*(?::\s*String\s*)?=\s*((?:\"[^\"\n]*\"|[^;\n\"]|\+[ \t]*\n)+)", code)
    if m and _CONST_SUM.fullmatch(m.group(1)):
        return True
    if m and len(segs) == 1:
        # val prefix = uidPrefixProvider.get(): a value an injected configuration object supplies
        pm = re.fullmatch(r"\s*(\w+)\s*\.\s*get\w*\(\s*\)\s*", m.group(1))
        if pm and re.search(r"\b" + re.escape(pm.group(1)) + r"\s*:\s*\w*Provider\b|\b\w*Provider(?:<[^>]{0,200}>)?\s+"
                            + re.escape(pm.group(1)) + r"\b", code):
            return True
    if len(segs) == 1 and blank and idx >= 0:
        return _param_constant(segs[0], code, blank, idx)
    return False


def _param_constant(name: str, code: str, blank: str, idx: int) -> bool:
    """`name` is a parameter of the function around idx, and every call in this file passes a constant."""
    lo, _hi, fn = _function_at(blank, idx)
    # an expression-bodied Kotlin function (`fun f(x: String) = db.rawQuery(...)`) has no braces of its own
    expr_fun = None
    for fm in _FUN_HEAD.finditer(blank, lo, idx):
        expr_fun = fm
    if expr_fun is not None:
        close = _match(blank, expr_fun.end() - 1, "(", ")")
        if close < idx and re.match(r"\s*(?::\s*[\w.<>?, ]+)?\s*=", blank[close + 1:idx]):
            fn, head_open = expr_fun.group("name"), expr_fun.end() - 1
            lo = close + 1
    if not fn:
        return False
    heads = list(re.finditer(r"\b" + re.escape(fn) + r"\s*\(", blank[:lo]))
    if not heads:
        return False
    head_open = heads[-1].end() - 1
    params = [code[s:e].strip() for s, e in _args(blank, head_open)]
    pos = next((i for i, p in enumerate(params) if re.match(r"(?:\w+\s+)*" + re.escape(name) + r"\s*:|"
                                                           r"(?:final\s+)?\w[\w<>\[\]]*\s+" + re.escape(name) + r"$",
                                                           p)), None)
    if pos is None:
        return False
    calls = 0
    for m in re.finditer(r"(?<![\w.])" + re.escape(fn) + r"\s*\(", blank):
        if m.end() - 1 == head_open:
            continue
        args = [code[s:e].strip() for s, e in _args(blank, m.end() - 1)]
        named = [a.split("=", 1)[1].strip() for a in args if re.match(re.escape(name) + r"\s*=", a)]
        value = named[0] if named else (args[pos] if pos < len(args) else None)
        if value is None or not re.fullmatch(_CONST_TERM, value):
            return False
        calls += 1
    return calls > 0


# SqlUtils.boolToSql(seen), booleanToInt(on): a boolean turned into SQL can only be one of two constants.
_BOOL_TO_SQL = re.compile(r"(?:\w+\.)*bool(?:ean)?(?:To|As|2)[A-Z]\w*\([^()\"]*(?:\(\))?\)")


_ENUM_OR_CONST = re.compile(r"(?:\w+\.)*[A-Z][A-Z0-9_]*(?:\.\w+)*(?:\(\))?")


def _holds_no_text(name: str, code: str) -> bool:
    """Every `val name = …` in the file is a constant (`Capability.SUPPORTED.serialize()`), or a multiplication
    or shift, which can't give text."""
    values = [v.strip() for v in re.findall(r"\b(?:val|var)\s+" + re.escape(name) + r"\s*=\s*([^\n;]+)", code)]
    return bool(values) and all(
        _ENUM_OR_CONST.fullmatch(v)
        or (re.fullmatch(r"[\w\s.()*-]+", v) and re.search(r"\w\)?\s*\*\s*\(?\w|\bsh[lr]\b", v)) for v in values)


def _sql_is_numeric(expr: str, code: str = "") -> bool:
    e = expr.strip().rstrip("!").strip()
    if _BOOL_TO_SQL.fullmatch(e):
        return True
    if code and re.fullmatch(r"\w+", e):
        if re.search(r"\b" + re.escape(e) + r"\s*:\s*(?:String|CharSequence)\b|\b(?:String|CharSequence)\s+"
                     + re.escape(e) + r"\b", code):
            return False                      # declared as text, whatever its name says
        if re.search(r"\b(?:val|var)\s+" + re.escape(e) + r"\s*=\s*[^\n;]*(?:lastPathSegment|getLastPathSegment\s*\(|"
                     r"pathSegments|getQueryParameter\s*\(|getStringExtra\s*\()", code):
            return False                      # assigned text from a URI or an intent
        if re.search(r"\b" + re.escape(e) + r"\s*:\s*(?:Int|Long|Short|Byte|Double|Float|Boolean)\b|\b(?:int|long|short|"
                     r"byte|double|float|boolean|Integer|Long)\s+" + re.escape(e) + r"\b", code):
            return True
        if _holds_no_text(e, code):
            return True
    if re.fullmatch(r"-?\d[\d_]*L?|0[xX][0-9A-Fa-f_]+L?", e):
        return True
    if re.search(r"[-+*/%]", re.sub(r"\([^()]*\)", "", e)) and '"' not in e:
        return True
    if re.search(r"\.(?:size|length|count|ordinal)\b(?:\(\))?$|\.to(?:Int|Long|Short|Byte)\(\)$|currentTimeMillis|"
                 r"nanoTime|\b(?:Long|Integer|Int)\.(?:toString|valueOf)\(|randomUUID\(\)|\.year\b|getTime\(\)$|"
                 r"\.time\b|\.inWholeMilliseconds|epochSecond|toEpochMilli|\.hashCode\(\)", e):
        return True
    wrapped = re.fullmatch(r"(?:[A-Z]\w*\()?([\w.]+)\)?\.(?:serialize|toString|toLong|toInt)\(\)", e)
    if wrapped and wrapped.group(1) != e:
        return _sql_is_numeric(wrapped.group(1), code)
    if "\"" in e:
        return False
    last = re.split(r"[.(]", e.rstrip(")"))[-1] if e else ""
    tokens = _camel(re.sub(r"[^\w]", "", last))
    return bool(tokens) and tokens[-1] in _NUMERIC_TOKENS


def _sql_pieces(code: str, a: int, b: int, kotlin: bool) -> List[Tuple[str, str]]:
    """Split a SQL argument into literal text and interpolated expressions, in order."""
    out: List[Tuple[str, str]] = []

    def literal_end(i: int) -> Tuple[int, int, int]:
        """(content start, content end, index after the literal) for the string literal at i."""
        if code.startswith('"""', i):
            end = code.find('"""', i + 3)
            end = b if end == -1 or end > b else end
            return i + 3, end, end + 3
        j = i + 1
        while j < b and code[j] != '"' and code[j] != "\n":
            j += 2 if code[j] == "\\" else 1
        return i + 1, j, j + 1

    def flush(start: int, end: int) -> None:
        """Split code[start:end] (between top-level literals) into `+` operands."""
        depth, k, part = 0, start, start
        while k < end:
            ch = code[k]
            if ch == '"':
                k = literal_end(k)[2]
                continue
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "+" and depth == 0:
                p = code[part:k].strip()
                if p and p not in (")", "("):
                    out.append(("expr", p))
                part = k + 1
            k += 1
        p = code[part:end].strip()
        if p and p not in (")", "("):
            out.append(("expr", p))

    i, depth, expr_start = a, 0, a
    while i < b:
        c = code[i]
        if c == '"':
            s, e, after = literal_end(i)
            if depth == 0:            # a literal inside a call or a ternary belongs to that expression
                flush(expr_start, i)
                out.extend(_template_pieces(code[s:e], kotlin))
                expr_start = after
            i = after
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        i += 1
    flush(expr_start, b)
    return out


def _template_pieces(lit: str, kotlin: bool) -> List[Tuple[str, str]]:
    if not kotlin:
        return [("lit", lit.replace('\\"', '"'))]
    out: List[Tuple[str, str]] = []
    i, start = 0, 0
    while i < len(lit):
        if lit[i] == "\\":
            i += 2
            continue
        if lit[i] == "$" and i + 1 < len(lit):
            if lit[i + 1] == "{":
                end = _match(lit, i + 1, "{", "}")
                out.append(("lit", lit[start:i].replace('\\"', '"')))
                out.append(("expr", lit[i + 2:end]))
                i = start = end + 1
                continue
            m = re.match(r"[A-Za-z_]\w*", lit[i + 1:])
            if m:
                out.append(("lit", lit[start:i].replace('\\"', '"')))
                out.append(("expr", m.group(0)))
                i = start = i + 1 + m.end()
                continue
        i += 1
    out.append(("lit", lit[start:].replace('\\"', '"')))
    return out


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


_FORMAT_SPEC = re.compile(r"%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?([sdfxXcb])")
_MIGRATION_FUN = {"migrate", "onUpgrade", "onDowngrade"}
_MIGRATION_PATH = re.compile(r"(?i)(?:^|/)(?:migrations?|DBUpgrader)[^/]*(?:/|\.(?:kt|java)$)")
# Values a migration reads back out of the database: they can hold a quote whatever the app meant.
_DB_READ = re.compile(r"\.\s*(?:getString|requireString|requireNonNullString|getStringOrNull|optString)\s*\(|"
                      r"\b[Cc]ursor\b")


def _in_migration(path: str, blank: str, idx: int, lo: int, fn: str) -> bool:
    """A one-time schema migration: Room's Migration.migrate(), SQLiteOpenHelper.onUpgrade(), or a
    migration class or file. It runs once, over data the app wrote."""
    if fn in _MIGRATION_FUN or _MIGRATION_PATH.search(path):
        return True
    if re.search(r"\bMigration\s*\(\s*\d+\s*,\s*\d+\s*\)", blank[max(0, lo - 300):lo]):
        return True
    return "Migration" in _class_at(blank, idx)


def _from_database(expr: str, code: str, lo: int, idx: int) -> bool:
    """`expr` (or the variable it starts with) is read from a cursor in this function."""
    if _DB_READ.search(expr):
        return True
    name = re.match(r"\s*(\w+)", expr)
    if not name:
        return False
    for m in re.finditer(r"\b(?:val|var|final\s+String|String)\s+" + re.escape(name.group(1))
                         + r"\b[^=;\n]*=\s*([^;\n]+)", code[lo:idx]):
        if _DB_READ.search(m.group(1)):
            return True
    return False


def _enum_typed(ctx: Context, expr: str, code: str) -> bool:
    """`x` or `a.x` whose declared type is an enum class of this project (it prints a constant name)."""
    last = re.fullmatch(r"(?:\w+\??\.)*(\w+)", expr.strip().rstrip("!"))
    if not last:
        return False
    tm = re.search(r"\b" + re.escape(last.group(1)) + r"\s*:\s*([A-Z]\w*)\b(?!\s*[<(.])", code)
    if not tm:
        return False
    _subs, _sup, files = _class_index(ctx)
    rx = re.compile(r"\benum\s+(?:class\s+)?" + re.escape(tm.group(1)) + r"\b")
    return any(rx.search(ctx.code(f, False) or "") for f in files.get(tm.group(1), []))


_JAVA_NUMBER = r"(?:int|long|short|byte|double|float|boolean|Integer|Long|Short|Byte|Double|Float|Boolean)"
_KOTLIN_NUMBER = r"(?:Int|Long|Short|Byte|Double|Float|Boolean)"


def _numeric_here(expr: str, blank: str, idx: int) -> bool:
    """`expr` is declared as a number or boolean in the function around idx, whatever another function in the
    file calls by the same name."""
    name = expr.strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", name):
        return False
    lo, _hi, fn = _function_at(blank, idx)
    if not fn:
        return False
    head = blank[max(0, lo - 400):lo]
    scope = head[head.rfind(fn):] + blank[lo:idx]
    if re.search(rf"\b(?:String|CharSequence)\s+{name}\b|\b{name}\s*:\s*(?:String|CharSequence)\b", scope):
        return False
    return bool(re.search(rf"\b{_JAVA_NUMBER}\s+{name}\b|\b{name}\s*:\s*{_KOTLIN_NUMBER}\b", scope))


_CONSTRUCTOR = re.compile(r"\s*(?:<[^<>(){}]*>\s*)?(?:(?:(?:private|protected|internal|public)\s+)?constructor\s*)?\(")
_NO_CLASS_BODY = re.compile(r"[;}=]|\b(?:class|interface|object|enum|fun|val|var|typealias)\b")
_MAX_SAME_NAME = 8            # more classes or types of one name than this is crafted code


def _own_members(blank: str, name: str) -> List[str]:
    """_members_after for each class `name` declared in the text."""
    classes = re.finditer(rf"\b(?:class|object|interface)\s+{re.escape(name)}\b", blank)
    return [_members_after(blank, m.end()) for m in itertools.islice(classes, _MAX_SAME_NAME + 1)]


def _members_after(blank: str, at: int) -> str:
    """What the class whose name ends at `at` declares: its constructor and the top level of its body, without the
    code of its methods or nested classes."""
    parts = []
    ctor = _CONSTRUCTOR.match(blank, at)
    if ctor:
        at = _match(blank, ctor.end() - 1, "(", ")") + 1
        parts.append(blank[ctor.end():at - 1])
    brace = blank.find("{", at, at + _MAX_ARGS_SPAN)
    if brace != -1 and not _NO_CLASS_BODY.search(blank, at, brace):
        depth, start = 1, brace + 1
        for b in re.compile(r"[{}]").finditer(blank, brace + 1):
            if b.group() == "{":
                if depth == 1:
                    parts.append(blank[start:b.start()])
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    parts.append(blank[start:b.start()])
                    break
                if depth == 1:
                    start = b.end()
    return "\n".join(parts)


# A block where a call with no receiver can reach another object: an anonymous class, `with(x) {`, `x.apply {`.
_OTHER_RECEIVER = re.compile(r"\bobject\s*(?::[^{}]*)?$|\bnew\s+[\w.]+[^{};]*\)\s*$|\b(?:with\s*\([^{}]*\)|apply|run)\s*$")
_NAMED_CLASS = re.compile(r"\b(?:class|object|interface|enum)\s+(\w+)")
_MAX_BLOCK_HEAD, _MAX_BLOCK_DEPTH = 2000, 40


def _open_blocks(blank: str) -> Tuple[List[int], List[int], List[int]]:
    """For each `{` in the text: its offset, where it closes, and the index of the one around it (-1 for none)."""
    def build() -> Tuple[List[int], List[int], List[int]]:
        opens: List[int] = []
        closes: List[int] = []
        around: List[int] = []
        stack: List[int] = []
        for b in re.finditer(r"[{}]", blank):
            if b.group() == "{":
                around.append(stack[-1] if stack else -1)
                stack.append(len(opens))
                opens.append(b.start())
                closes.append(len(blank))
            elif stack:
                closes[stack.pop()] = b.start()
        return opens, closes, around
    return text_memo(blank, ("open_blocks",), build)


def _class_around(blank: str, idx: int) -> int:
    """The offset after the name of the class whose own method a call at idx with no receiver reaches first, or -1."""
    opens, closes, around = _open_blocks(blank)
    i = bisect.bisect_left(opens, idx) - 1
    while i >= 0 and closes[i] < idx:
        i = around[i]
    for _ in range(_MAX_BLOCK_DEPTH):
        if i < 0:
            return -1
        start = max(0, opens[i] - _MAX_BLOCK_HEAD)
        start = max(start, *(blank.rfind(c, start, opens[i]) + 1 for c in ";{}"))
        if _OTHER_RECEIVER.search(blank, start, opens[i]):
            return -1
        for cls in reversed(list(_NAMED_CLASS.finditer(blank, start, opens[i]))):
            ctor = _CONSTRUCTOR.match(blank, cls.end(), opens[i])
            at = _match(blank, ctor.end() - 1, "(", ")") + 1 if ctor else cls.end()
            if at <= opens[i] and not _NO_CLASS_BODY.search(blank, at, opens[i]):
                return cls.end()
        i = around[i]
    return -1


def _own_numeric_getter(expr: str, blank: str, idx: int) -> bool:
    """`getId()` or `this.getId()` where the class around idx declares it to return a number."""
    m = re.fullmatch(r"(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*\(\s*\)", expr.strip())
    if not m:
        return False
    at = _class_around(blank, idx)
    if at < 0:
        return False
    name = m.group(1)
    return text_memo(blank, ("own_numeric_getter", at, name), lambda: re.search(
        rf"\b{_JAVA_NUMBER}\s+{name}\s*\(\s*\)|\bfun\s+{name}\s*\(\s*\)\s*:\s*{_KOTLIN_NUMBER}\b",
        _members_after(blank, at)) is not None)


def _numeric_getter(ctx: Context, expr: str, code: str) -> bool:
    """`feed.getId()` where every class `feed` is declared as in this file is in the project and returns a number."""
    m = re.fullmatch(r"(\w+)\.(get([A-Z])(\w*))\(\)", expr.strip())
    if not m:
        return False
    var, getter = re.escape(m.group(1)), m.group(2)
    declared_as = re.compile(rf"\b([A-Z]\w*)(?:<[^<>;(){{}}]*>)?\s+{var}\b|\b{var}\s*:\s*([A-Z]\w*)")
    types = text_memo(code, ("declared_types", var), lambda: {a or b for a, b in declared_as.findall(code)})
    if not types or len(types) > _MAX_SAME_NAME:
        return False
    prop = m.group(3).lower() + m.group(4)
    number = re.compile(rf"\b{_JAVA_NUMBER}\s+{getter}\s*\(\s*\)|\bva[lr]\s+{prop}\s*:\s*{_KOTLIN_NUMBER}\b|"
                        rf"\bfun\s+{getter}\s*\(\s*\)\s*:\s*{_KOTLIN_NUMBER}\b")
    _subs, _sup, files = _class_index(ctx)

    def returns_number(cls: str) -> bool:
        paths = sorted(set(files.get(cls, [])))
        if not paths or len(paths) > _MAX_SAME_NAME:
            return False
        declared = [own for f in paths for own in _own_members(ctx.code(f, False) or "", cls)]
        return 0 < len(declared) <= _MAX_SAME_NAME and all(number.search(own) for own in declared)

    return all(ctx.memo(("numeric_getter", t, getter), lambda t=t: returns_number(t)) for t in sorted(types))


_SQL_VAR = re.compile(r"\s*([A-Za-z_]\w*)\s*$")


def _sql_variable(argument: str) -> str:
    """The name, when the query argument is a plain variable: `db.rawQuery(sql, null)`."""
    m = _SQL_VAR.fullmatch(argument)
    return m.group(1) if m else ""


def _statement_end(blank: str, start: int, kotlin: bool) -> int:
    """Where an assignment's value ends, at depth 0: the `;`, or in Kotlin also the line break. Java often
    starts the next line with the `+`."""
    depth, i, n = 0, start, min(len(blank), start + _MAX_ARGS_SPAN)
    while i < n:
        ch = blank[i]
        if ch == '"':
            i += 1
            while i < n and blank[i] != '"':
                i += 2 if blank[i] == "\\" else 1
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and ch == ";":
            return i
        elif kotlin and depth == 0 and ch == "\n":
            tail = blank[start:i].rstrip()
            if tail and tail[-1] not in "+,":
                return i
        i += 1
    return n


def _sql_initializer(blank: str, name: str, at: int, kotlin: bool) -> Optional[Tuple[int, int]]:
    """Span of the value the last assignment to `name` before `at` gives it, in the same function.

    A query built into a variable is the same query as one built inside the call:
    `String sql = "SELECT … '" + user + "'";` then `db.rawQuery(sql, null)`. Only an assignment is
    followed, never a value that arrives some other way.
    """
    lo, _hi, _fn = _function_at(blank, at)
    last = None
    for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*=(?!=)", blank[lo:at]):
        last = m
    if last is None:
        return None
    start = lo + last.end()
    return start, _statement_end(blank, start, kotlin)


@detector("android_sql_concat")
def sql_concat(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files_any(ctx, ("rawQuery", "execSQL")):
        if "rawQuery" not in blank and "execSQL" not in blank:
            continue
        kotlin = path.endswith(".kt")
        for m in _sites(_SQL_CALL.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            a, b = spans[0]
            var = _sql_variable(blank[a:b])
            if var:
                init = _sql_initializer(blank, var, m.start(), kotlin)
                if init is not None:
                    a, b = init              # analyse what the variable holds, not the bare name
            fm = re.search(r"\bformat\s*\(", blank[a:b])
            pieces: List[Tuple[str, str]]
            if fm:
                fopen = a + fm.end() - 1
                fargs = _args(blank, fopen)
                receiver = blank[a:a + fm.start()].strip()
                if receiver.endswith('".'):          # "...".format(x) in Kotlin
                    lit_span = (a, a + fm.start() - 1)
                    values = fargs
                else:                                 # String.format("...", x)
                    if not fargs:
                        continue
                    lit_span, values = fargs[0], fargs[1:]
                lit_pieces = _sql_pieces(code, lit_span[0], lit_span[1], kotlin)
                pieces = []
                vi = 0
                for kind, text in lit_pieces:
                    if kind != "lit":
                        pieces.append((kind, text))
                        continue
                    pos = 0
                    for sm in _FORMAT_SPEC.finditer(text):
                        pieces.append(("lit", text[pos:sm.start()]))
                        if vi < len(values):
                            v = code[values[vi][0]:values[vi][1]]
                            pieces.append(("expr", "0" if sm.group(1) in "dfxXc" else v))
                        vi += 1
                        pos = sm.end()
                    pieces.append(("lit", text[pos:]))
            else:
                pieces = _sql_pieces(code, a, b, kotlin)
            sql = ""
            bad = None
            ddl = None
            for kind, text in pieces[:400]:
                if kind == "lit":
                    sql += text
                    continue
                if ddl is None:
                    ddl = bool(_DDL_START.match(sql or "x"))
                expr = text.strip()
                if expr.startswith(".") or expr.startswith("?."):
                    continue          # a call on the literal before it, such as .trimIndent()
                quoted = _quote_open(sql)
                sql_before = sql
                sql += "X"
                if _sql_is_constant(expr, code, blank, m.start()) or _sql_is_numeric(expr, code) \
                        or _enum_typed(ctx, expr, code) or _numeric_here(expr, blank, m.start()) \
                        or _numeric_getter(ctx, expr, code) or _own_numeric_getter(expr, blank, m.start()):
                    continue
                if quoted:
                    bad = expr
                    break
                tail = sql_before.rstrip()
                if _VALUE_CTX.search(sql_before) or (tail.endswith(",") and _in_value_list(sql_before)):
                    bad = expr
                    break
                # anything else is an identifier position, a SQL fragment, or text the bind arguments complete
            if bad is not None:
                line = ctx.line_of(blank, m.start())
                shown = re.sub(r"\s+", " ", bad)[:60]
                lo, _hi, fn = _function_at(blank, m.start())
                if _in_migration(path, blank, m.start(), lo, fn):
                    if not _from_database(bad, code, lo, m.start()):
                        ctx.note_unknown(f"{path}:{line}: a one-time migration joins `{shown}` into SQL; it looks "
                                         "app-owned (an ID, enum or default), so it wasn't reported.")
                        continue
                    yield _hit(ctx, path, line,
                               f"This one-time migration puts `{shown}`, read back from the database, into a value "
                               "position by joining strings. A stored quote breaks the statement; bind it instead.",
                               severity="low")
                    continue
                yield _hit(ctx, path, line,
                           f"This SQL puts `{shown}` into a value position by joining strings, so input can change "
                           "the query.")
    yield from _query_builder(ctx)


_APPEND_WHERE = re.compile(r"\.\s*appendWhere(?:Standalone)?\s*\(")
_QB_NEW = re.compile(r"(?:\b(?:val|var)\s+(\w+)\s*(?::\s*SQLiteQueryBuilder\??)?|\bSQLiteQueryBuilder\s+(\w+))\s*=\s*"
                     r"(?:new\s+)?(?<![\w.])SQLiteQueryBuilder\s*\(\s*\)")
_QB_STRICT = re.compile(r"\bsetStrict\s*\(\s*true\s*\)|\b(?:isStrict|strict)\s*=\s*true\b|\bsetStrictGrammar\s*\(\s*true"
                        r"|\bstrictGrammar\s*=\s*true\b")
_PROVIDER_QUERY = re.compile(r"(?:\boverride\s+fun|\bpublic\s+(?:final\s+)?(?:@\w+\s+)?Cursor)\s+query\s*\(")


def _open_providers(ctx: Context) -> Set[str]:
    """Simple class names of content providers any app can query: exported, with no read permission (or only
    one any app can request) and no path permissions."""
    def compute() -> Set[str]:
        declared = _declared_permissions(ctx)
        out: Set[str] = set()
        for path, root in _manifests(ctx):
            if scope_of(path) == "test":
                continue
            for c in manifest.components(root, ("provider",)):
                if not xmlsafe.is_true(c.get("android:exported")) or \
                        any(ch.tag == "path-permission" for ch in c.children):
                    continue
                perms = [c.get(a) for a in ("android:readPermission", "android:permission") if c.get(a)]
                if any(manifest.is_placeholder(p) or _permission_strength((p or "").strip(), declared) != "weak"
                       for p in perms):
                    continue
                out.add(_simple(c.get("android:name") or ""))
        return out
    return ctx.memo("open_providers", compute)


def _query_builder(ctx: Context) -> Iterator[Hit]:
    """SQLiteQueryBuilder in a content provider: a WHERE fragment built from input (appendWhere), and a caller's
    selection passed to query() by a provider any app can call, with the builder not in strict mode."""
    for path, code, blank in _code_files_any(ctx, ("appendWhere", "SQLiteQueryBuilder")):
        kotlin = path.endswith(".kt")
        safe: Dict[str, bool] = {}          # expression -> constant or numeric, once per file
        for m in _sites(_APPEND_WHERE.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if len(spans) != 1:
                continue
            for kind, text in _sql_pieces(code, spans[0][0], spans[0][1], kotlin)[:400]:
                expr = text.strip()
                if kind == "lit" or expr.startswith((".", "?.")):
                    continue
                if expr not in safe:
                    safe[expr] = _sql_is_constant(expr, code, blank, m.start()) or _sql_is_numeric(expr, code) \
                        or _enum_typed(ctx, expr, code)
                if safe[expr]:
                    continue
                shown = re.sub(r"\s+", " ", expr)[:60]
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"appendWhere() adds `{shown}` to the WHERE clause as raw SQL, so input can change the "
                           "query.")
                break
        if "SQLiteQueryBuilder" not in blank or _QB_STRICT.search(blank):
            continue
        builders = {b.group(1) or b.group(2) for b in _QB_NEW.finditer(blank)}
        if not builders:
            continue
        for pm in _sites(_PROVIDER_QUERY.finditer(blank)):
            params = _args(blank, pm.end() - 1)
            if len(params) != 5:
                continue
            # The parameter's name is at its end; a declaration is short, so a crafted 40 KB one is cut first.
            sel = re.search(r"(\w+)\s*(?::\s*String\??\s*)?$", blank[params[2][0]:params[2][1]].strip()[-200:])
            if not sel:
                continue
            close = _match(blank, pm.end() - 1, "(", ")")
            body_open = blank.find("{", close)
            if body_open == -1:
                continue
            body_close = _match(blank, body_open, "{", "}")
            for qm in re.finditer(r"\b(\w+)\s*\.\s*query\s*\(", blank[body_open:body_close]):
                if qm.group(1) not in builders:
                    continue
                q_open = body_open + qm.end() - 1
                args = [blank[s:e].strip() for s, e in _args(blank, q_open)]
                if sel.group(1) not in args[1:4]:
                    continue
                cls = _class_at(blank, pm.start())
                if not cls or cls not in _open_providers(ctx):
                    continue
                yield _hit(ctx, path, ctx.line_of(blank, q_open),
                           f"The exported provider {cls} passes the caller's selection to SQLiteQueryBuilder.query() "
                           "without setStrict(true), so another app can add SQL that reads other tables.")
                break
