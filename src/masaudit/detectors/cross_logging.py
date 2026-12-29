# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: secrets and personal data sent to logs and analytics."""

from __future__ import annotations

import itertools
import re
from typing import Iterable, Iterator, List, Optional, Set, Tuple

from masaudit import carddata
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    CODE, INTERP, JVM, _NON_SECRET_ANYWHERE, _STARTS, _args_of, _enclosing_function, _files_with, _finditer, _hit_at,
    _hit_scope, _js_module_file, _js_sources, _js_test_path, _rn_js_set, _test_file, _words_of, js_dev_guarded,
)
from masaudit.guards import debug_guarded
from masaudit.model import Rule
from masaudit.textscan import bracket_match, holds_any


# ---------------------------------------------------------------------------- XPL-010

LOG_CALL = re.compile(
    r"(?<![\w.])(?:android\.util\.)?(?:Log\.(?:v|d|i|w|e|wtf)|"
    r"Timber\.(?:tag\s*\([^()\n]{0,80}\)\s*\.\s*)?(?:v|d|i|w|e|wtf)|Napier\.(?:v|d|i|w|e|wtf)|"
    r"System\.(?:out|err)\.print(?:ln|f)?|println|print|debugPrint|NSLog|os_log|"
    r"DDLog(?:Verbose|Debug|Info|Warn|Error)|SwiftyBeaver\.(?:verbose|debug|info|warning|error))\s*\("
)
# Kotlin only: the message is the trailing lambda, `Napier.e { "..." }`.
NAPIER_LAMBDA = re.compile(r"(?<![\w.])Napier\.(?:v|d|i|w|e|wtf)\s*\{")
DART_LOG_CALL = re.compile(r"(?<![\w.])(?:print|debugPrint|debugPrintSynchronously|log|developer\.log)\s*\(")
# An app's own logger: `LogUtil.e(`, `PosLogger.d(`, `AppLog.w(`, `logger.info(`. Read for card data and passwords
# only: most of the tokens real apps pass to these are push tokens, which aren't secrets.
_WRAPPED_HEAD = (r"(?:Log(?:ger|Utils?)?|(?<![A-Za-z0-9])(?:logger|log|LOG|LOGGER))(?:\(\s?\))?"
                 r"(?:\s{0,4}\.\s{0,4}withTag\s?\([^()\n]{0,80}\))?\s{0,4}\.\s{0,4}(?:[vdiwe]Tag|"
                 r"v|d|i|w|e|wtf|verbose|debug|info|warn|warning|error|trace)\s{0,4}")
WRAPPED_LOG = re.compile(_WRAPPED_HEAD + r"\(")
# Kotlin only: `Logger.e { "..." }`, `logger.info { "..." }`.
WRAPPED_LAMBDA = re.compile(_WRAPPED_HEAD + r"\{")
# The literals each log-call match starts with (`print` also starts `println`, `debugPrint` also starts
# `debugPrintSynchronously`); every match therefore contains one of them.
_STARTS[LOG_CALL] = ("android.util.Log.", "Log.", "Timber.", "Napier.", "System.", "print", "debugPrint", "NSLog",
                        "os_log", "DDLog", "SwiftyBeaver.")
_STARTS[NAPIER_LAMBDA] = ("Napier.",)
_STARTS[DART_LOG_CALL] = ("print", "debugPrint", "log", "developer.")
_STARTS[WRAPPED_LOG] = _STARTS[WRAPPED_LAMBDA] = ("Log", "log", "LOG")
# A Kotlin declaration, `fun Logger.e(message: String) {`, up to the name a log pattern matched.
_FUN_HEAD = re.compile(r"\bfun\s+(?:<[^>\n]*>\s*)?[\w.]*$")
SENSITIVE_WORD = re.compile(r"(?i)token|passw(?:or)?d|passwd|secret|authorization|bearer|card_?number|credit_?card|"
                            r"(?<![a-z])cvv|(?<![a-z])cvc(?![a-z])")
_PASSWORD = re.compile(r"(?i)passw(?:or)?d")
_OTHER_SECRET = re.compile(r"(?i)token|passw|secret|authorization|bearer")
# A log call inside another's arguments is read again on its own, down to this depth.
_MAX_NESTED_LOGS = 3
SENSITIVE_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
# Derived values that reveal nothing: a length, a null check, a masked tail, an expiry date.
_SAFE_SUFFIX = re.compile(
    r"\.(?:length|size|count|isEmpty|isNotEmpty|isBlank|isNotBlank|isNullOrEmpty|isNullOrBlank|hashCode|"
    r"expirationDate|expiresAt|expiry|expiration|type|id|ID)\b\s*(?:\(\s*\))?|\.takeLast\(\s*[1-4]\s*\)"
    r"|\.suffix\(\s*[1-4]\s*\)|[!=]==?\s*(?:null|nil)\b|\.get\(\)\.length\(\)|\bis\s+\w+"
)
_BOOL_PREFIX = re.compile(r"^(?:is|has|should|can|supports|use|uses|needs|did|was|show|enable|enabled)[A-Z_]")
_NON_SECRET_SUFFIX = re.compile(
    r"(?:Count|Length|Size|Type|Changed|Updated|Received|Refreshed|Missing|Invalid|Expired|Required|Request|"
    r"Event|State|Status|Listener|Callback|Provider|Manager|Service|Repository|Store|Url|Uri|Endpoint|Label|"
    r"Title|Hint|Field|Format|Pattern|Regex|Key|Name|Prefix|Suffix|Policy|Id|Ids|Index|Enabled|Available)$"
)
# Files where a bare `token` means a word in text, a keep-alive counter, or a push registration.
_LEXICAL_TOKEN_FILE = re.compile(r"(?i)autocomplet|tokeni[sz]er|\btokenize|hashtag|keepalive|devicetoken|"
                                 r"didRegisterForRemoteNotifications|onNewToken|lexer|\bparser\b")
_WRAPPED = re.compile(r"(?:isEmpty|isNullOrEmpty|isNullOrBlank|isNotEmpty|TextUtils\.isEmpty|Objects\.isNull|"
                      r"isNull|nonNull|Strings\.isNullOrEmpty|hasText)\s*\(\s*$")


def _close_bracket(code: str, start: int, limit: int = 600) -> int:
    """Where the `(` or `{` at `start` closes, or the end of the window."""
    opener = code[start:start + 1]
    closer = "}" if opener == "{" else ")"
    depth = 0
    end = min(len(code), start + limit)
    for i in range(start, end):
        if code[i] == opener:
            depth += 1
        elif code[i] == closer:
            depth -= 1
            if depth == 0:
                return i
    return end


def _secret_expr(expr: str, before: str) -> bool:
    """Is `expr` (a name or an interpolated expression) the secret itself, not something derived?"""
    e = expr.strip()
    head = re.split(r"[.(\[?!]", e.lstrip("!$ {"), maxsplit=1)[0]
    last = re.findall(r"[A-Za-z_]\w*", e)
    tail_ident = last[-1] if last else head
    if not head or _BOOL_PREFIX.match(head) or _BOOL_PREFIX.match(tail_ident):
        return False
    secret_part = next((w for w in last if SENSITIVE_WORD.search(w)), head)
    if _NON_SECRET_ANYWHERE.search(secret_part) or _NON_SECRET_SUFFIX.search(secret_part) or secret_part.isupper():
        return False
    if re.match(r"k[A-Z]|(?i:option)", secret_part):
        return False                  # a constant naming an option (`$kOptionAllowDeepLinkPassword`), not its value
    if _SAFE_SUFFIX.search(e) or _WRAPPED.search(before):
        return False
    if not _OTHER_SECRET.search(secret_part) and carddata.is_masked(e):
        return False
    if re.search(r"\bR\.string\.\w*$|getString\s*\(\s*R\.string\.\s*$", before + head):
        return False                  # an Android string resource ID, not a value
    if re.search(r"(?:\.\s*|\b)(?:get|Get)[A-Z]\w*Id\s*\(\s*\)$", e):
        return False
    return True


# `user["password"] = …` or `user.password = …`: the object now holds a secret. The member is captured once and
# checked in Python; a pattern per logged name with `\w*password\w*` inside backtracks over the whole window.
_MEMBER_ASSIGN = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[\s*\"([^\"\n]*)\"\s*\]|\.\s*(\w+))\s*=(?!=)")
_SECRET_KEY = re.compile(r"password|passwd|token|secret")
_SECRET_MEMBER = re.compile(r"[Pp]assword|[Tt]oken|[Ss]ecret")


# `val message = "password=$password"`, then `Log.d(TAG, message)`: a string built around a secret. A call that takes
# the secret (`hash("$password")`) isn't one.
_BUILT_STRING = re.compile(r"\b(?:val|var|let|final|String|const)\s{1,8}(?:String\s{1,8})?([A-Za-z_]\w{0,60})\s{0,8}"
                           r"(?::\s{0,8}String\??\s{0,8})?=\s{0,8}(\"[^\n]{0,300})")
_JOINED = re.compile(r"\"\s{0,8}\+\s{0,8}([A-Za-z_][\w.]{0,80})")


def _strings_holding_secrets(full: str, start: int, end: int) -> Iterator[str]:
    for m in _BUILT_STRING.finditer(full, start, end):
        value = m.group(2)
        parts = [next(x for x in g.groups() if x is not None) for g in INTERP.finditer(value)]
        parts += _JOINED.findall(value)
        if any(SENSITIVE_WORD.search(p) and _secret_expr(p, "") for p in parts):
            yield m.group(1)


def _objects_holding_secrets(full: str, bare: str, open_at: int, close: int, path: str) -> List[str]:
    """Whole objects logged (`\\(user)`, `user.description`, `"$user"`) after the same function stored a
    password or token in them, or strings it built around one."""
    exprs = [next(x for x in g.groups() if x is not None) for g in INTERP.finditer(full[open_at:close])]
    exprs += re.findall(r"(?<![\w.\"])([A-Za-z_]\w*(?:\.(?:description|debugDescription|toString\(\s*\)))?)\s*[,)]",
                        bare[open_at:close + 1])
    out = []
    holders: Optional[Set[str]] = None
    for expr in exprs:
        m = re.fullmatch(r"\s*([A-Za-z_]\w*)(?:\s*\.\s*(?:description|debugDescription|toString\(\s*\)))?\s*", expr)
        if not m or SENSITIVE_WORD.search(m.group(1)):
            continue                          # a sensitive name is the other check's job
        if holders is None:                   # the function, at most the 4,000 characters before the call
            start = max(_enclosing_function(bare, open_at, path)[0], open_at - 4000)
            holders = {a.group(1) for a in _MEMBER_ASSIGN.finditer(full, start, open_at)
                       if (a.group(2) is not None and _SECRET_KEY.search(a.group(2)))
                       or (a.group(3) is not None and _SECRET_MEMBER.search(a.group(3)))}
            holders.update(_strings_holding_secrets(full, start, open_at))
        if m.group(1) in holders:
            out.append(m.group(1))
    return out


def _logged_message(names: List[str], card: List[Tuple[str, str]], where: str = ".") -> str:
    if card:
        return f"{card[0][1]} (`{card[0][0]}`) is written to the log{where}"
    return f"`{names[0]}` is written to the log{where}"


# An app's logger type, by the names WRAPPED_LOG reads: `AppLog`, `PosLogger`, `LogUtil`.
_LOGGER_TYPE = re.compile(r"(?<![\w.])(?:object|class)\s+(\w*Log(?:ger|Utils?)?)\b")
_ANY_TYPE = re.compile(r"(?<![\w.])(?:object|class|interface)\s+[A-Za-z_]\w*")
_KOTLIN_FUN = re.compile(r"\bfun\s+(?:<[^>\n]*>\s*)?([A-Za-z_]\w*)\s*\(")
_JAVA_STATIC = re.compile(r"\bstatic\b[^;{}()=\n]*?\b([A-Za-z_]\w*)\s*\(")
_BODY_OPENS = re.compile(r"\s*(?::\s*[\w.<>?, ]+?|throws\s+[\w., ]+?)?\s*([{=])")
_PLATFORM_LOG = re.compile(r"(?<![\w.])(?:android\.util\.)?Log\.(?:v|d|i|w|e|wtf|println)\s*\(|"
                           r"(?<![\w.])(?:System\.(?:out|err)\.print(?:ln|f)?|println|print)\s*\(")
# A logger is a small file of short functions; a larger one is not read, so its calls keep their scope.
_LOGGER_FUNCTIONS, _LOGGER_BODY = 100, 4000
_STATIC_CALL = re.compile(r"([A-Z]\w*)\s{0,4}\.\s{0,4}(\w+)\s{0,4}[({]")


def _debug_only_functions(path: str, bare: str) -> Set[str]:
    """The functions of a logger file that reach the platform log only in a debug build: every log call in the
    body sits under `if (BuildConfig.DEBUG)` or after `if (!BuildConfig.DEBUG) return`, or the body is one call
    to such a function. A name declared twice counts only when every declaration does."""
    bodies: List[Tuple[str, int, int]] = []
    declared = list(itertools.islice((_KOTLIN_FUN if path.endswith(".kt") else _JAVA_STATIC).finditer(bare),
                                     _LOGGER_FUNCTIONS + 1))
    if len(declared) > _LOGGER_FUNCTIONS:
        return set()
    for m in declared:
        params_end = bracket_match(bare, m.end() - 1, "(", ")")
        opens = _BODY_OPENS.match(bare, params_end + 1, params_end + 200)
        if not opens:
            continue                                        # abstract, or a call that reads like a declaration
        start = opens.end() - 1
        if bare[start] == "{":
            bodies.append((m.group(1), start, bracket_match(bare, start, "{", "}")))
        else:
            line_end = bare.find("\n", start)
            bodies.append((m.group(1), start, len(bare) if line_end < 0 else line_end))
    gated: Set[str] = set()
    open_: Set[str] = set()
    forwarding: List[Tuple[str, str]] = []
    for name, start, end in bodies:
        if end - start > _LOGGER_BODY:
            open_.add(name)
            continue
        logs = [c.start() for c in _PLATFORM_LOG.finditer(bare, start, end)]
        if logs:
            if all(debug_guarded(path, bare, at) for at in logs):
                gated.add(name)
            else:
                open_.add(name)
        else:
            forwarding.append((name, bare[start + 1:end].strip().rstrip(";")))
    gated -= open_
    for name, body in forwarding:
        callee = re.fullmatch(r"(?:return\s+)?([A-Za-z_]\w*)\s*\([^;\n{}]*\)", body)
        if callee and callee.group(1) in gated and callee.group(1) != name:
            continue
        open_.add(name)
    return (gated | {name for name, _ in forwarding}) - open_


def _debug_only_loggers(ctx: Context) -> dict:
    """{type name: its debug-only functions} for the app's own loggers. A file that declares one type, and a
    name the project declares once: with two `AppLog`s a call can't be told apart."""
    return ctx.memo("xpl:debug-only-loggers", lambda: _find_debug_only_loggers(ctx))


def _find_debug_only_loggers(ctx: Context) -> dict:
    found: dict = {}
    for path in ctx.files(*JVM):
        text = ctx.text(path)
        if not text or "BuildConfig.DEBUG" not in text or "Log" not in text:
            continue
        bare = ctx.code(path, keep_strings=False) or ""
        types = _LOGGER_TYPE.findall(bare)
        if len(types) != 1 or len(_ANY_TYPE.findall(bare)) != 1:
            continue
        functions = _debug_only_functions(path, bare)
        if functions:
            found.setdefault(types[0], []).append((path, functions))
    out: dict = {}
    if found:
        declares = re.compile(r"(?<![\w.])(?:object|class|interface)\s+(" + "|".join(sorted(found)) + r")\b")
        count: dict = {}
        for path in ctx.files(*JVM):
            text = ctx.text(path)
            if text and any(name in text for name in found):
                for name in set(declares.findall(ctx.code(path, keep_strings=False) or "")):
                    count[name] = count.get(name, 0) + 1
        out = {name: files[0][1] for name, files in found.items() if count.get(name) == 1}
    return out


def _debug_only_logger_call(ctx: Context, bare: str, m: re.Match[str]) -> bool:
    """Whether the logger call `m` is `AppLog.d(...)` on an app logger whose `d` writes only in a debug build."""
    start = m.start()
    while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] == "_"):
        start -= 1
    call = _STATIC_CALL.fullmatch(bare, start, m.end())
    if not call or bare[start - 1:start] == ".":
        return False
    return call.group(2) in _debug_only_loggers(ctx).get(call.group(1), ())


# A call on Swift's os.Logger, whatever holds it. It hides every value the call doesn't mark `privacy: .public`.
_OS_LOGGER = re.compile(r"\.\s?(?:log|trace|debug|info|notice|warning|error|critical|fault)\s?\(")
_PUBLIC = re.compile(r",\s*privacy\s*:\s*\.public\b")
_SWIFT_LOGGER_TYPE = re.compile(r"\b(?:class|struct|enum|actor|extension)\s+(\w*Log(?:ger|Utils?)?)\b")
# What writes a message as it is, unlike os.Logger.
_SWIFT_WRITES = re.compile(r"(?<![\w.])(?:print|debugPrint|NSLog|DDLog\w{1,10})\s*\(|\bSwiftyBeaver\b|"
                           r"\bprivacy\s*:\s*\.public\b|%\{public")
_LOGGER_WRITES = 100


def _public_values(text: str) -> str:
    """A Swift log call's arguments, same length, with only the interpolated values marked public left in."""
    out: List[str] = []
    at = 0
    while True:
        start = text.find("\\(", at)
        if start < 0:
            return "".join(out) + text[at:]
        end = _close_bracket(text, start + 1)
        inner = text[start + 2:end]
        public = _PUBLIC.search(inner)
        kept = inner[:public.start()] if public else ""
        out += [text[at:start + 2], kept.ljust(len(inner))]
        at = end


def _swift_loggers(ctx: Context) -> dict:
    """{type name: whether it writes only in a debug build} for the project's own Swift loggers that write a
    message as it is. One that hands it to os.Logger, which hides it, is left out."""
    return ctx.memo("xpl:swift-loggers", lambda: _find_swift_loggers(ctx))


def _find_swift_loggers(ctx: Context) -> dict:
    out: dict = {}
    for path in ctx.files(".swift"):
        text = ctx.text(path)
        if not text or "Log" not in text or not _SWIFT_WRITES.search(text):
            continue
        bare = ctx.code(path, keep_strings=False) or ""
        names = set(_SWIFT_LOGGER_TYPE.findall(bare)) - {"Logger"}
        if not names:
            continue
        writes = [w.start() for w in itertools.islice(_SWIFT_WRITES.finditer(ctx.code(path) or ""), _LOGGER_WRITES + 1)]
        if writes:
            debug = len(writes) <= _LOGGER_WRITES and all(debug_guarded(path, bare, at) for at in writes)
            for name in names:
                out[name] = out.get(name, True) and debug
    return out


def _receiver(bare: str, m: re.Match[str]) -> str:
    """The name a logger call is made on: `AppLog` in `AppLog.d(`, although the match starts at `Log`."""
    start = m.start()
    while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] in "_$"):
        start -= 1
    end = m.start()
    while end < len(bare) and (bare[end].isalnum() or bare[end] in "_$"):
        end += 1
    return bare[start:end]


def _swift_logger_calls(ctx: Context, bare: str) -> List[re.Match[str]]:
    """Calls on a logger that writes the message as it is. `logger.info(` may be os.Logger, so a lower-case name
    counts only in a file that imports SwiftyBeaver."""
    beaver = re.search(r"\bimport\s+SwiftyBeaver\b", bare) is not None
    out = []
    for m in _finditer(WRAPPED_LOG, bare):
        name = _receiver(bare, m)
        if name in _swift_loggers(ctx) or beaver and name[:1].islower():
            out.append(m)
    return out


@detector("xpl_sensitive_log")
def sensitive_log(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE):
        log_call = DART_LOG_CALL if path.endswith(".dart") else LOG_CALL
        swift = path.endswith(".swift")
        if not holds_any(ctx, path, _STARTS[log_call] + _STARTS[WRAPPED_LOG] + (("privacy",) if swift else ())):
            continue                                        # no log call in the file
        low = ctx.lower(path)
        context = carddata.has_context(ctx.text(path) or "", low or "")
        # Every SENSITIVE_WORD match contains one of these (passw covers passw(or)d and passwd).
        if low is None or not (context or any(w in low for w in ("token", "passw", "secret", "authorization", "bearer",
                                                                 "card", "cvv", "cvc"))):
            continue
        bare = ctx.code(path, keep_strings=False) or ""     # string contents blanked
        full = ctx.code(path, keep_strings=True) or ""      # same offsets, strings kept
        seen: Set[int] = set()
        lexical: Optional[bool] = None          # _LEXICAL_TOKEN_FILE.search(bare), once per file
        kotlin = path.endswith(".kt")
        direct = list(_finditer(log_call, bare)) + (list(_finditer(NAPIER_LAMBDA, bare)) if kotlin else [])
        opened = {m.end() for m in direct}
        # os.Logger: `logger.info("\\(token, privacy: .public)")`.
        public = {}
        if swift and _PUBLIC.search(full):
            for m in _OS_LOGGER.finditer(bare):
                if m.end() not in opened and _PUBLIC.search(full, m.end(), _close_bracket(bare, m.end() - 1)):
                    public[m.end()] = m
        opened |= set(public)
        direct += public.values()
        wrapped = [m for m in (_swift_logger_calls(ctx, bare) if swift else _finditer(WRAPPED_LOG, bare))
                   if m.end() not in opened]
        if kotlin:
            wrapped += [m for m in _finditer(WRAPPED_LAMBDA, bare) if m.end() not in opened]
        calls = sorted(direct + wrapped, key=lambda m: m.start())
        around: List[int] = []                  # where each log call around this one ends
        for k, m in enumerate(calls):
            line = ctx.line_of(bare, m.start())
            if line in seen:
                continue                                    # this line is already reported
            while around and around[-1] <= m.start():
                around.pop()
            if len(around) >= _MAX_NESTED_LOGS:
                continue
            head_from = max(0, m.start() - 200)             # a bounded look back: a file can be one long line
            if kotlin and _FUN_HEAD.search(bare, bare.rfind("\n", head_from, m.start()) + 1 or head_from, m.start()):
                continue                                    # declares a logger function, doesn't call one
            open_at = m.end() - 1
            close = _close_bracket(bare, open_at)
            if kotlin and bare[open_at] == "(" and bare[close:close + 1] == ")":
                block = close + 1 + len(bare[close + 1:close + 9]) - len(bare[close + 1:close + 9].lstrip(" \t"))
                if bare[block:block + 1] == "{":
                    close = _close_bracket(bare, block)     # the message is the trailing lambda
            if bare[close:close + 1] not in (")", "}") and k + 1 < len(calls):
                close = min(close, calls[k + 1].start())    # unclosed: its arguments end where the next call starts
            around.append(close)
            args_code = bare[open_at:close]
            args_text = full[open_at:close]
            if m.end() in public or swift and m.group(0).startswith("os_log") and "{public}" not in args_text:
                args_text = _public_values(args_text)       # the other values are hidden
                if m.end() not in public and not _PUBLIC.search(full, open_at, close):
                    continue
            elif m.group(0).startswith("os_log") and "{public}" not in args_text:
                continue                                    # os_log redacts dynamic values by default
            masked = carddata.masked_ranges(args_code)
            names: List[str] = []
            # Sensitive names used as values (outside string literals).
            for w in SENSITIVE_IDENT.finditer(args_code):
                if not SENSITIVE_WORD.search(w.group(0)) or w.group(0) == "TAG" \
                        or not _OTHER_SECRET.search(w.group(0)) and carddata.is_masked("", w.start(), masked):
                    continue
                # Take the whole expression the name heads: `token.get().length()`, `x != null`.
                rest = args_code[w.start():]
                expr = re.match(r"[\w.]+(?:\(\s*\))?(?:\.[\w]+(?:\(\s*\d*\s*\))?)*(?:\s*[!=]==?\s*\w+)?", rest)
                text = expr.group(0) if expr else w.group(0)
                if _secret_expr(text, args_code[:w.start()]):
                    names.append(w.group(0))
            for g in INTERP.finditer(args_text):
                part = next(x for x in g.groups() if x is not None)
                if SENSITIVE_WORD.search(part) and _secret_expr(part, ""):
                    names.append(part.strip())
            if m.end() not in opened:
                names = [n for n in names if _PASSWORD.search(n)]
            card = carddata.logged(args_text, args_code, context)
            if m.end() in opened:
                names += _objects_holding_secrets(full, bare, open_at, close, path)
            if names and all(n in ("token", "tokens") for n in names):
                if lexical is None:
                    lexical = bool(_LEXICAL_TOKEN_FILE.search(bare))
                if lexical:
                    names = []
            if not names and not card:
                continue
            seen.add(line)
            scope = _hit_scope(ctx, path, m.start(), bare)
            if not scope and m.end() not in opened and path.endswith(JVM) and _debug_only_logger_call(ctx, bare, m):
                scope = "debug"
            elif not scope and swift and m.end() not in opened and _swift_loggers(ctx).get(_receiver(bare, m)):
                scope = "debug"
            yield Hit(path, line, ctx.snippet(path, line), _logged_message(names, card), scope)
    yield from _js_sensitive_log(ctx)


# ---------------------------------------------------------------------------- XPL-034

_PII_WORDS = {"email", "phone", "msisdn", "username", "fullname", "nationalid", "ssn", "iban", "phonenumber",
              "emailaddress", "mobilenumber", "displayname", "dob", "birthdate", "address",
              # Health data (MASWE-0108): a bare "health" is left out, it names server health checks too.
              "blood", "bloodtype", "diagnosis", "medication", "medical", "pregnancy", "disease", "symptom",
              "symptoms"}
# Event calls whose parameters reach the analytics vendor: Firebase `logEvent("e") { param("k", v) }`,
# `logEvent("e", bundle)`, and Mixpanel/Segment/Amplitude `track("e", properties)`.
ANALYTICS_EVENT = re.compile(r"\b(?:logEvent|trackEvent|track|logCustomEvent|recordEvent)\s*\(")
_EVENT_KEY = re.compile(r"\b(?:param|put\w*|setProperty)\s*\(\s*(?:key\s*=\s*)?[\"']([^\"'\n]{1,60})[\"']|"
                        r"[\"']([^\"'\n]{1,60})[\"']\s*(?:\bto\b|:)")
ANALYTICS_ID = re.compile(r"\b(?:setUserId|setUserID|identify|setUserIdentifier|setCustomerUserId)\s*\(")
ANALYTICS_KEYED = re.compile(r"\b(?:setUserProperty|setCustomKey|setCustomValue|setUserProperties|setAttribute)\s*\(\s*"
                             r"(?:forName\s*:\s*|key\s*:\s*|name\s*:\s*)?[\"']\$?(email|phone|msisdn|name|full_?name|"
                             r"user_?name|phone_?number|address|dob|birthday|national_?id|ssn|iban)[\"']",
                             re.IGNORECASE)
_ANALYTICS_FILE = re.compile(r"Analytics|Crashlytics|Amplitude|Mixpanel|Segment|AppsFlyer|Adjust|Braze|Sentry|"
                             r"Bugsnag|Datadog|PostHog|Countly")


_EVENT_CONSTANT = re.compile(r"(?<=[:(,=\s])\.[a-z]\w*\b(?!\s*\()|\b\w+\s*\.\s*[A-Z][A-Z0-9_]+\b(?!\s*\()")
# `fun track(...) {` declares the call; its body is the wrapper's own code, not an event's data.
_DECLARES = re.compile(r"\b(?:fun|func|void|function)\s+(?:[\w<>]+\.)*$")
# Names that say what they are, not whose data they hold: `AddressMapper`, `invalidEmailError`, `isEmailVerified`,
# a website's or a wallet's address.
_ABOUT_DATA = re.compile(r"\b(?:[A-Z][a-z]\w*|(?:is|has|should|can|did)[A-Z]\w*|\w+(?:Exceptions?|Errors?|Count|Type|Status|"
                         r"Repository|ViewModel)|(?:\w*(?:[sS]ite|[wW]eb|[sS]erver|[wW]allet|[cC]ontract|[mM]ac|[iI]p|[hH]ost))Address\w*)\b")
_PLACE_VALUE = re.compile(r"\s*,?\s*(?:value\s*=\s*)?(?:\w+\s*\.\s*)?\w*"
                          r"(?:[sS]ite|[wW]eb|[sS]erver|[wW]allet|[cC]ontract|[mM]ac|[iI]p|[hH]ost)Address")
_CALLEE = re.compile(r"\b([a-z]\w*)(?=\s*\()")


def _callee_words(m: re.Match[str]) -> str:
    """A called function's name when what it returns is the data (`getEmail()`), else nothing (`emailFlow(x)`)."""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", m.group(1))
    return m.group(1) if parts and parts[-1].lower() in _PII_WORDS else " "


def _event_pii(code: str, blank: str, open_paren: int, path: str) -> List[str]:
    """PII words in an analytics event's parameter keys and values: the call's arguments, a trailing
    `{ param(...) }` block, and the `put…("key", …)` calls on a bundle or map variable it passes."""
    close = bracket_match(blank, open_paren, "(", ")")
    if close - open_paren > 1500:
        return []
    end = close + 1
    after = re.match(r"\s*\{", blank[end:end + 40])
    if after:
        brace = end + after.end() - 1
        end = min(bracket_match(blank, brace, "{", "}"), brace + 1500)
    args = _args_of(blank, open_paren)
    if len(args) < 2 and not after:
        return []                             # an event name alone carries no user data
    region_code, region_blank = code[open_paren:end], blank[open_paren:end]
    # `"entered_address" to siteAddress`: the value says whose address it is.
    keys = [m.group(1) or m.group(2) for m in _EVENT_KEY.finditer(region_code)
            if not _PLACE_VALUE.match(region_code, m.end())]
    var = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", blank[args[-1][0]:args[-1][1]]) if len(args) >= 2 else None
    if var:
        start = max(_enclosing_function(blank, open_paren, path)[0], open_paren - 4000)
        put = re.compile(r"\b" + re.escape(var.group(1)) + r"\s*(?:\.\s*put\w*\s*\(|\[)\s*[\"']([^\"'\n]{1,60})[\"']")
        keys += put.findall(code, start, open_paren)
    # Enum cases and constants name the event (`object: .addressAutofillPromptShown`, `Events.EMAIL_OPENED`);
    # they carry no user data, so their words don't count.
    region_blank = _CALLEE.sub(_callee_words, _ABOUT_DATA.sub(" ", _EVENT_CONSTANT.sub(" ", region_blank)))
    words = _words_of(" ".join(keys)) | _words_of(region_blank)
    return sorted(words & _PII_WORDS)


@detector("xpl_analytics_pii")
def analytics_pii(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("setUserId", "setUserID", "identify", "setUserProperty",
                                                    "setCustomKey", "setCustomValue", "setAttribute",
                                                    "setUserIdentifier", "setCustomerUserId", "logEvent",
                                                    "trackEvent", "track(", "logCustomEvent", "recordEvent")):
        if not _ANALYTICS_FILE.search(code):
            continue
        seen: Set[int] = set()
        for m in ANALYTICS_ID.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            found = sorted(_words_of(blank[m.end():close]) & _PII_WORDS)
            line = ctx.line_of(code, m.start())
            if found and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"An analytics or crash SDK receives the user's "
                                                          f"`{found[0]}` as their identity.", blank)
        for m in ANALYTICS_KEYED.finditer(code):
            line = ctx.line_of(code, m.start())
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"An analytics or crash SDK receives the user's "
                                                          f"`{m.group(1)}`.", blank)
        for m in ANALYTICS_EVENT.finditer(blank):
            if _DECLARES.search(blank, max(0, m.start() - 80), m.start()):
                continue
            line = ctx.line_of(code, m.start())
            found = _event_pii(code, blank, m.end() - 1, path)
            if found and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"An analytics event sends the user's `{found[0]}`.", blank)
    yield from _js_analytics_pii(ctx)


# ---------------------------------------------------------------------------- XPL-010 (JS)

JS_CONSOLE = re.compile(r"(?<![\w$.])console\s*\.\s*(log|info|debug|warn|error|trace)\s*\(")
# A logger other than console: `logger.info(`, `AppLog.d(`, `this.log.warn(`. Read for card data and passwords only.
JS_LOGGER = re.compile(r"(?:Log(?:ger|Utils?)?|(?<![\w$])_?(?:logger|log|LOG|LOGGER))\s{0,4}\.\s{0,4}(?:v|d|i|w|e|log|"
                       r"verbose|debug|info|warn|warning|error|fatal|trace)\s{0,4}\(")
_STARTS[JS_LOGGER] = ("Log", "log", "LOG", "_log", "_LOG")
# A string argument that labels the next argument as a secret: console.log('auth token =', t).
JS_LABEL_THEN_VALUE = re.compile(r"(['\"`])([^'\"`\n]{0,80})\1\s*,\s*([A-Za-z_$][\w$.]*)")
_JS_LABEL_SECRET = re.compile(r"(?i)\b(?:token|password|passwd|secret|bearer|authorization|api[ _-]?key)\s*[:=]?\s*$")
_JS_DERIVED_BEFORE = re.compile(r"(?:!|\btypeof\s+|\bBoolean\s*\(\s*)(?:[A-Za-z_$][\w$]*\s*(?:\?\.|\.)\s*){0,6}$")
_BABEL_FILES = re.compile(r"^(?:babel\.config\.[cm]?js|\.babelrc(?:\.js)?|babel\.config\.json)$")


def _console_stripped(ctx: Context) -> Set[str]:
    """console methods the release bundle removes: babel-plugin-transform-remove-console (minus its
    `exclude` list) or metro's `drop_console`. Empty when nothing strips them."""
    def build() -> Set[str]:
        methods = {"log", "info", "debug", "warn", "error", "trace"}
        for path in ctx.files():
            base = path.rsplit("/", 1)[-1]
            if "/node_modules/" in "/" + path or scope_of(path) == "test":
                continue
            if _BABEL_FILES.match(base) or base == "package.json":
                text = (ctx.code(path) if base.endswith("js") else ctx.text(path)) or ""
                if base == "package.json" and '"babel"' not in text:
                    continue
                # One entry per babel env; the strictest one (fewest exclusions) is taken as production's.
                stripped: Set[str] = set()
                for at in (m.start() for m in re.finditer("transform-remove-console", text)):
                    options = text[at:at + 300].split("]", 1)[0]
                    kept = set(re.findall(r"['\"](error|warn|info|log|debug|trace)['\"]", options)) \
                        if "exclude" in options else set()
                    stripped |= methods - kept
                if stripped:
                    return stripped
            elif re.match(r"metro\.config\.[cm]?js$", base):
                if re.search(r"\bdrop_console\s*:\s*true", ctx.code(path) or ""):
                    return methods
        return set()
    return ctx.memo("xpl:console-stripped", build) if rn.is_react_native(ctx) else set()


def _js_debug_only_logger(ctx: Context, path: str, code: str, name: str) -> bool:
    """Whether `name` is imported from a project file whose console calls all run only in development."""
    module = rn.imports(code).get(name, ("", ""))[0]
    source = _js_module_file(ctx, path, module)
    if source is None:
        return False

    def build() -> bool:
        blank = ctx.code(source, keep_strings=False) or ""
        writes = [m.start() for m in itertools.islice(JS_CONSOLE.finditer(blank), _LOGGER_WRITES + 1)]
        return 0 < len(writes) <= _LOGGER_WRITES and all(js_dev_guarded(ctx.code(source) or "", blank, at)
                                                         for at in writes)
    return bool(ctx.memo("xpl:dev-logger:" + source, build))


def _js_sensitive_log(ctx: Context) -> Iterable[Hit]:
    stripped = _console_stripped(ctx)
    for path in sorted(_rn_js_set(ctx)):
        if _js_test_path(path) or scope_of(path) == "build-script" or not holds_any(ctx, path, ("console",) + _STARTS[JS_LOGGER]):
            continue
        low = ctx.lower(path) or ""
        context = carddata.has_context(ctx.text(path) or "", low)
        if not (context or any(w in low for w in ("token", "passw", "secret", "authorization", "bearer", "card", "cvv",
                                                  "cvc", "api_key", "apikey", "api key"))) or _test_file(ctx, path):
            continue
        bare = ctx.code(path, keep_strings=False) or ""
        full = ctx.code(path) or ""
        seen: Set[int] = set()
        lexical: Optional[bool] = None
        calls = sorted([*JS_CONSOLE.finditer(bare), *_finditer(JS_LOGGER, bare)], key=lambda m: m.start())
        around: List[int] = []
        for k, m in enumerate(calls):
            console = m.group(1) if m.re is JS_CONSOLE else ""
            if console in stripped:
                continue                      # the release bundle drops this call
            line = ctx.line_of(bare, m.start())
            if line in seen:
                continue                      # this line is already reported
            while around and around[-1] <= m.start():
                around.pop()
            if len(around) >= _MAX_NESTED_LOGS:
                continue
            open_at = m.end() - 1
            close = _close_bracket(bare, open_at)
            if bare[close:close + 1] != ")" and k + 1 < len(calls):
                close = min(close, calls[k + 1].start())    # unclosed: its arguments end where the next call starts
            around.append(close)
            args_code, args_text = bare[open_at:close], full[open_at:close]
            masked = carddata.masked_ranges(args_code)
            names: List[str] = []
            for w in re.finditer(r"[A-Za-z_$][\w$]*", args_code):
                if not SENSITIVE_WORD.search(w.group(0)) \
                        or not _OTHER_SECRET.search(w.group(0)) and carddata.is_masked("", w.start(), masked):
                    continue
                rest = args_code[w.start():]
                expr = re.match(r"[\w$.]+(?:\(\s*\))?(?:\.[\w$]+(?:\(\s*\d*\s*\))?)*(?:\s*[!=]==?\s*\w+)?", rest)
                text = expr.group(0) if expr else w.group(0)
                if _JS_DERIVED_BEFORE.search(args_code[max(0, w.start() - 80):w.start()]):
                    continue                  # !!token, typeof token, Boolean(token): not the value
                if _secret_expr(text, args_code[:w.start()]):
                    names.append(w.group(0))
            for g in INTERP.finditer(args_text):
                part = next(x for x in g.groups() if x is not None)
                if SENSITIVE_WORD.search(part) and _secret_expr(part, "") \
                        and not part.strip().startswith(("!", "typeof", "Boolean")):
                    names.append(part.strip())
            if not console:
                names = [n for n in names if _PASSWORD.search(n)]
            for lab in JS_LABEL_THEN_VALUE.finditer(args_text):
                value = lab.group(3)
                if not console and not _PASSWORD.search(lab.group(2)):
                    continue
                if _JS_LABEL_SECRET.search(lab.group(2)) and not _SAFE_SUFFIX.search(value) \
                        and not _NON_SECRET_ANYWHERE.search(value) and value not in ("undefined", "null"):
                    names.append(value)
            if names and all(n in ("token", "tokens") for n in names):
                if lexical is None:
                    lexical = bool(_LEXICAL_TOKEN_FILE.search(bare))
                if lexical:
                    names = []
            card = carddata.logged(args_text, args_code, context)
            if not names and not card:
                continue
            seen.add(line)
            where = f" with `console.{console}`, which release builds keep." if console else "."
            scope = _hit_scope(ctx, path, m.start(), bare)
            if not scope and not console and _js_debug_only_logger(ctx, path, full, _receiver(bare, m)):
                scope = "debug"
            yield Hit(path, line, ctx.snippet(path, line), _logged_message(names, card, where), scope)


# ---------------------------------------------------------------------------- XPL-034 (JS)

_JS_ANALYTICS_CALL = re.compile(r"\b(?:setUserId|setUserID|setUserProperties|setUserProperty|identify|setUser|"
                                r"setAttributes?|setCustomKey|setPeople|registerSuperProperties)\s*\(")
_JS_ANALYTICS_SDK = ("@react-native-firebase/analytics", "@react-native-firebase/crashlytics", "@segment/analytics-react-native",
                     "@sentry/react-native", "mixpanel-react-native", "@amplitude/analytics-react-native",
                     "@amplitude/react-native", "react-native-appsflyer", "@bugsnag/react-native", "@datadog/mobile-react-native",
                     "posthog-react-native", "@braze/react-native-sdk", "react-native-clevertap", "@intercom/intercom-react-native",
                     "@microsoft/react-native-clarity", "@react-native-firebase/app")


def _js_analytics_pii(ctx: Context) -> Iterable[Hit]:
    for path, code, blank in _js_sources(ctx, ("setUser", "identify", "setAttribute", "setCustomKey", "setPeople",
                                               "registerSuperProperties")):
        if not any(mod in code for mod in _JS_ANALYTICS_SDK):
            continue                          # the call must belong to an analytics or crash SDK
        for m in _JS_ANALYTICS_CALL.finditer(blank):
            close = bracket_match(blank, m.end() - 1, "(", ")")
            if close - m.end() > 1500:
                continue
            args_blank = blank[m.end():close]
            keys = re.findall(r"([A-Za-z_$][\w$]*)\s*[:,}]", args_blank) + re.findall(
                r"['\"]([^'\"\n]{1,40})['\"]\s*[:,]", code[m.end():close])
            words = (_words_of(args_blank) | _words_of(" ".join(keys))) & _PII_WORDS
            if words and not re.search(r"(?i)hash|sha\d*|digest|anonymi|pseudonym", args_blank):
                yield _hit_at(ctx, path, code, m.start(), f"The analytics SDK receives `{sorted(words)[0]}`, which "
                                                          "identifies the user.", blank)
