# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: random numbers and tokens that can be guessed."""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Pattern, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors.cross_code import (
    APPLE, CODE, DART, JVM, _JS_FUNC_HEAD, _declaration, _enclosing_function, _files_with, _hit_at, _hit_scope,
    _identifier_words, _js_crypto_sources, _js_hits, _last_match, _line_span, _test_file, _words_of,
)
from masaudit.model import Rule
from masaudit.textscan import bracket_match, finditer_lit, text_memo


# ---------------------------------------------------------------------------- React Native: __DEV__

def _enclosing_call(blank: str, idx: int) -> str:
    """Name of the call whose argument list holds `idx`, e.g. `getActivity` for a request code."""
    depth = 0
    for i in range(idx - 1, max(0, idx - 400) - 1, -1):
        c = blank[i]
        if c == ")":
            depth += 1
        elif c == "(":
            if depth:
                depth -= 1
                continue
            m = re.search(r"([A-Za-z_]\w*)\s*$", blank[max(0, i - 80):i])
            return m.group(1) if m else ""
        elif c in "{};" and depth == 0:
            return ""
    return ""


# ---------------------------------------------------------------------------- XPL-008

RNG_JVM: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bjava\.util\.Random\s*[.(]"), "`java.util.Random` is predictable from a few outputs."),
    (re.compile(r"\bkotlin\.random\.Random\s*[.(]"), "`kotlin.random.Random` is not a secure generator."),
    (re.compile(r"\bMath\.random\s*\("), "`Math.random()` is predictable."),
    (re.compile(r"\bsetSeed\s*\("), "A generator seeded by the caller."),
]
# Kotlin's `(100000..999999).random()` and `alphabet.random()`: with no argument they draw from Random.Default.
RNG_KOTLIN_PICK = re.compile(r"\.random\s*\(\s*\)")
# SecureRandom seeded by the caller is wrong whatever the value is used for.
RNG_SEEDED_SECURE = re.compile(r"\bSecureRandom\s*\(\s*[A-Za-z_\"]")
# Uses of an imported `Random` (an unused import is not a finding).
RNG_IMPORTED_USE = re.compile(r"(?<![\w.])Random\s*(?:\.\s*(?:next\w*|Default)\b|\()|\bnew\s+Random\s*\(")
RNG_IMPORTS = (
    (re.compile(r"^[ \t]*import\s+java\.util\.(?:Random|\*)\b", re.MULTILINE),
     "`java.util.Random` is predictable from a few outputs."),
    (re.compile(r"^[ \t]*import\s+kotlin\.random\.(?:Random|\*)\b", re.MULTILINE),
     "`kotlin.random.Random` is not a secure generator."),
)
RNG_APPLE: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"(?<![\w.])(?:rand|random|drand48|lrand48)\s*\(\s*\)"),
     "`rand()`/`random()` are predictable C generators."),
    (re.compile(r"(?<![\w.])(?:srand|srandom|srand48)\s*\("), "A C generator seeded by the caller."),
]
# dart:math `Random()`; `Random.secure()` is the safe one.
DART_RANDOM = re.compile(r"(?<![\w.])Random\s*\(")
# The literals each generator pattern's matches start with, for finditer_lit ("rand" also starts "random").
_RNG_STARTS = {
    RNG_JVM[0][0]: ("java.util.Random",), RNG_JVM[1][0]: ("kotlin.random.Random",), RNG_JVM[2][0]: ("Math.random",),
    RNG_JVM[3][0]: ("setSeed",), RNG_KOTLIN_PICK: (".random",), RNG_IMPORTED_USE: ("Random", "new"), RNG_SEEDED_SECURE: ("SecureRandom",),
    RNG_APPLE[0][0]: ("rand", "drand48", "lrand48"), RNG_APPLE[1][0]: ("srand",), DART_RANDOM: ("Random",),
}
# A literal every match of each RNG_IMPORTS pattern contains.
_RNG_IMPORT_NEEDLES = ("java.util.", "kotlin.random.")
# Words that say the value protects something. Strong words count on their own; weak words count only
# when nothing in the context says the value is an ID, a delay, or decoration.
RNG_STRONG = {"token", "nonce", "salt", "secret", "password", "passcode", "passphrase", "otp", "totp", "hotp",
              "iv", "cipher", "encrypt", "encryption", "csrf", "xsrf", "verifier", "jwt", "credential",
              "credentials", "mnemonic", "sessiontoken", "sessionkey", "oauthstate", "apikey"}
RNG_WEAK = {"key", "auth", "oauth", "pin", "uuid", "recovery", "entropy", "secure", "crypto",
            "sessionid"}
RNG_NON_SECURITY = {"request", "notification", "notify", "jitter", "delay", "backoff", "color", "colour",
                    "animation", "animate", "particle", "confetti", "shuffle", "shuffled", "sample", "sampling",
                    "cohort", "preview", "previews", "position", "badge", "index", "download", "snackbar",
                    "selection", "item", "items", "list", "remember", "saveable", "vm", "cache", "lazy",
                    "compose", "composable", "view", "schedule", "backup", "placeholder", "fake", "mock",
                    "demo", "game", "move", "file", "filename", "temp", "tmp", "pixel", "experiment",
                    "group", "campaign", "survey", "bucket", "retry", "interval", "spoiler", "bubble",
                    "pending", "intent", "activity", "broadcast", "alarm", "analytics", "metrics", "telemetry",
                    "event", "events", "url", "urls", "host", "server", "migration", "hour", "minute"}
# Calls whose argument is an ID, a delay, or a pick, whatever the surrounding code handles.
_RNG_ID_SINKS = {"getActivity", "getActivities", "getBroadcast", "getService", "getForegroundService", "notify",
                 "delay", "sleep", "postDelayed", "sendEmptyMessageDelayed", "startActivityForResult",
                 "requestPermissions", "shuffle", "shuffled", "setRequestCode", "Notification"}
# Module or package folders whose randomness is about measurement, not protection.
_RNG_NON_SECURITY_PATH = re.compile(r"(?i)/(?:analytics|metrics|telemetry|tracking|experiments?|abtest\w*)/")


def _rng_security_words(blank: str, idx: int, path: str) -> List[str]:
    """Security words in the statement, its assignment target, and the enclosing function's name and
    annotations. Checked per use, never per file."""
    s, e = _line_span(blank, idx)
    call = _enclosing_call(blank, idx)
    if call in _RNG_ID_SINKS:
        return []
    _start, _end, head = _enclosing_function(blank, idx, path)
    # The line's own words are the same for every call on it: worked out once per line, so a one-line file
    # with thousands of calls isn't rescanned per call.
    line_words, line_idents = text_memo(blank, ("rng_line", s), lambda: (
        _identifier_words(blank[s:e]), {i.lower() for i in re.findall(r"[A-Za-z_]\w*", blank[s:e])}))
    rest = _declaration(head) + " " + call
    words = set(line_words) | _identifier_words(rest)
    if _RNG_NON_SECURITY_PATH.search("/" + path):
        words.add("analytics")
    idents = set(line_idents) | {i.lower() for i in re.findall(r"[A-Za-z_]\w*", rest)}
    for ident in idents:
        for compound in ("sessionid", "sessiontoken", "sessionkey", "oauthstate", "apikey"):
            if compound in ident:
                words.add(compound)
    if "preview" in words or "previews" in words:
        return []
    strong = words & RNG_STRONG
    if strong:
        return sorted(strong)
    weak = words & RNG_WEAK
    if weak and not words & RNG_NON_SECURITY:
        return sorted(weak)
    return []


_RNG_ASSIGNED = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*[\w.]+\??)?\s*=\s*(?:java\.util\.|kotlin\.random\.)?$")


def _rng_variable_uses(code: str, line_start: int, idx: int, path: str, followed: Set[tuple]) -> List[int]:
    """When the generator made at `idx` is assigned to a variable (`val random = Random()`), the offsets
    of each `random.next…(` in its function, or in the file for a field."""
    m = _RNG_ASSIGNED.search(code[line_start:idx])
    if not m:
        return []
    start, end, _head = _enclosing_function(code, idx, path)

    def uses_by_name() -> Dict[str, List[int]]:     # one pass per scope, however many generators it makes
        found: Dict[str, List[int]] = {}
        for u in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*next\w*\s*\(", code[start:end]):
            found.setdefault(u.group(1), []).append(start + u.start())
        return found
    if (m.group(1), start, end) in followed:
        return []                             # this name in this scope was followed already
    followed.add((m.group(1), start, end))
    return text_memo(code, ("rng_uses", start, end), uses_by_name).get(m.group(1), [])


@detector("xpl_insecure_random")
def insecure_random(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*JVM):
        raw = ctx.text(path) or ""
        if "Random" not in raw and "random" not in raw and "setSeed" not in raw:
            continue
        code = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        for m in finditer_lit(RNG_SEEDED_SECURE, code, _RNG_STARTS[RNG_SEEDED_SECURE]):
            line = ctx.line_of(code, m.start())
            seen.add(line)
            yield Hit(path, line, ctx.snippet(path, line), "A SecureRandom seeded by the caller.",
                      _hit_scope(ctx, path, m.start(), code))
        pats = list(RNG_JVM)
        if path.endswith(".kt"):
            pats.append((RNG_KOTLIN_PICK, "`.random()` uses `kotlin.random.Random`, which is not a secure generator."))
        followed: Set[tuple] = set()      # (variable, scope) pairs whose uses were judged
        for (imp, message), needle in zip(RNG_IMPORTS, _RNG_IMPORT_NEEDLES):
            if needle in code and imp.search(code):
                pats.append((RNG_IMPORTED_USE, message))
                break
        for regex, message in pats:
            for m in finditer_lit(regex, code, _RNG_STARTS[regex]):
                if regex is RNG_KOTLIN_PICK and code.endswith(("Math", "Uuid"), 0, m.start()):
                    continue                   # Math has its own pattern; Kotlin's Uuid.random() is a secure one
                if regex.pattern.startswith(r"\bsetSeed") and "Random" not in code:
                    continue
                s, _e = _line_span(code, m.start())
                if re.match(r"\s*import\b", code[s:m.start()]):
                    continue                   # `import kotlin.random.Random.Default.nextInt`
                line = ctx.line_of(code, m.start())
                if line in seen:
                    continue
                words = _rng_security_words(code, m.start(), path)
                # Tests seed a plain generator for repeatable data; their uses are not followed.
                uses = [] if words or regex is RNG_JVM[2][0] or scope_of(path) == "test" or \
                    _test_file(ctx, path) else _rng_variable_uses(code, s, m.start(), path, followed)
                for use in uses:               # `val random = Random()`, then `random.nextInt(...)` per use
                    use_line = ctx.line_of(code, use)
                    use_words = [] if use_line in seen else _rng_security_words(code, use, path)
                    if use_words:
                        seen.add(use_line)
                        yield Hit(path, use_line, ctx.snippet(path, use_line),
                                  f"{message[:-1]}, and it produces a `{use_words[0]}`.", _hit_scope(ctx, path, use, code))
                if not words:
                    continue
                seen.add(line)
                yield Hit(path, line, ctx.snippet(path, line), f"{message[:-1]}, and it produces a `{words[0]}`.",
                          _hit_scope(ctx, path, m.start(), code))
    for path in ctx.files(*APPLE):
        raw = ctx.text(path) or ""
        if "rand" not in raw:
            continue
        code = ctx.code(path, keep_strings=False) or ""
        seen = set()
        for regex, message in RNG_APPLE:
            for m in finditer_lit(regex, code, _RNG_STARTS[regex]):
                s, _e = _line_span(code, m.start())
                if re.search(r"\bfunc\s+$", code[s:m.start()]):
                    continue                   # `static func random() -> UInt32` declares a function
                line = ctx.line_of(code, m.start())
                words = _rng_security_words(code, m.start(), path)
                if line in seen or not words:
                    continue
                seen.add(line)
                yield Hit(path, line, ctx.snippet(path, line), f"{message[:-1]}, and it produces a `{words[0]}`.",
                          _hit_scope(ctx, path, m.start(), code))
    for path in ctx.files(*DART):
        raw = ctx.text(path) or ""
        if "Random" not in raw:
            continue
        code = ctx.code(path, keep_strings=False) or ""
        seen = set()
        for m in finditer_lit(DART_RANDOM, code, _RNG_STARTS[DART_RANDOM]):
            line = ctx.line_of(code, m.start())
            words = _rng_security_words(code, m.start(), path)
            if line in seen or not words:
                continue
            seen.add(line)
            yield Hit(path, line, ctx.snippet(path, line),
                      f"dart:math `Random()` is predictable, and it produces a `{words[0]}`.",
                      _hit_scope(ctx, path, m.start(), code))
    yield from _js_insecure_random(ctx)


# ---------------------------------------------------------------------------- XPL-027

SECRANDOM_IGNORED = re.compile(r"\b_\s*=\s*SecRandomCopyBytes\s*\(|^[ \t]*(?:\(void\)\s*)?SecRandomCopyBytes\s*\(",
                               re.MULTILINE)


# A call at the start of a line is still checked when the line before ends an expression that goes on
# (`guard`, `if`, `return`, `=`, `&&`), or when the status is compared right after the call.
_STATUS_USED_BEFORE = re.compile(r"(?:\b(?:guard|if|while|return|let|var)|[=(,?:]|&&|\|\|)\s*$")
_STATUS_USED_AFTER = re.compile(r"\s*(?:[=!]=|[<>?]|\.|&&|\|\|)")
# The call alone in a closure: `{ SecRandomCopyBytes(…) }` or `{ ptr in SecRandomCopyBytes(…) }`.
_CLOSURE_START = re.compile(r"\{\s*(?:\(?\s*[\w\s,:]{0,120}\)?\s*in)?\s*$")
# What the closure's value goes to, on the line that opens it: a binding, a return, a condition, a comparison.
_CLOSURE_VALUE_USED = re.compile(r"(?:\b(?:let|var)\s+\w+[^=\n]*=(?!=)|\breturn\b|\bguard\b|\bif\b|[=!]=|(?<![=!<>])=(?!=))")


def _secrandom_status_used(blank: str, at: int) -> bool:
    """Is the status of the `SecRandomCopyBytes(` call at `at` (first on its line) used after all?"""
    before = blank[max(0, at - 300):at].rstrip()
    close = bracket_match(blank, blank.index("(", at), "(", ")")
    if _STATUS_USED_AFTER.match(blank, close + 1):
        return True
    if _STATUS_USED_BEFORE.search(before) and not re.search(r"(?<![\w$])_\s*=$", before):
        return True                               # (`_ =` on the line before discards it)
    opened = _CLOSURE_START.search(before)
    if opened and re.match(r"\s*\}", blank[close + 1:close + 200]):
        # Swift returns a one-expression closure's value: the status is the closure's, so ask what the
        # code does with the closure's result (`let status = data.withUnsafeMutableBytes {`).
        line = before[:opened.start()].rsplit("\n", 1)[-1]
        return bool(_CLOSURE_VALUE_USED.search(line)) and not re.match(r"\s*_\s*=", line)
    return False


@detector("xpl_secrandom_unchecked")
def secrandom_unchecked(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, APPLE, ("SecRandomCopyBytes",)):
        for m in SECRANDOM_IGNORED.finditer(blank):
            at = m.start() + len(m.group(0)) - len(m.group(0).lstrip())
            if m.group(0).lstrip().startswith("SecRandomCopyBytes") and _secrandom_status_used(blank, at):
                continue
            yield _hit_at(ctx, path, code, at,
                          "`SecRandomCopyBytes` can fail, and its status is ignored, so the buffer may stay zero.",
                          blank)


# ---------------------------------------------------------------------------- XPL-045

# Readings of the clock. Each one starts with one of _CLOCK_STARTS.
CLOCK = re.compile(r"\bSystem\s*\.\s*(?:currentTimeMillis|nanoTime)\s*\(\s*\)|\bSystemClock\s*\.\s*\w+\s*\(\s*\)|"
                   r"\b(?:new\s+)?Date\s*\(\s*\)\s*\.\s*(?:time\b|getTime\s*\(\s*\)|timeIntervalSince1970\b)|"
                   r"\bNSDate\s*\(\s*\)\s*\.\s*timeIntervalSince1970\b|\[\s*(?:\[\s*NSDate\s+date\s*\]|NSDate\s+date)\s+"
                   r"timeIntervalSince1970\s*\]|\bCalendar\s*\.\s*(?:getInstance\s*\(\s*\)\s*\.\s*(?:timeInMillis|"
                   r"getTimeInMillis\s*\(\s*\))|MILLISECOND\b)|\bInstant\s*\.\s*now\s*\(\s*\)\s*\.\s*(?:toEpochMilli|"
                   r"epochSecond|getEpochSecond)\b|\bDateTime\s*\.\s*now\s*\(\s*\)\s*\.\s*(?:millisecondsSinceEpoch|"
                   r"microsecondsSinceEpoch)\b|\bCFAbsoluteTimeGetCurrent\s*\(\s*\)")
_CLOCK_STARTS = ("System", "SystemClock", "Date", "new", "NSDate", "[", "Calendar", "Instant", "DateTime",
                 "CFAbsoluteTimeGetCurrent")
# The assigned name says the value must be unguessable.
_UNGUESSABLE = {"token", "nonce", "otp", "secret", "salt", "iv", "csrf", "xsrf", "verifier", "password", "passcode",
                "sessionid", "sessiontoken", "sessionkey", "random", "rand", "rnd", "challenge", "pin"}
# ...unless it names a time: an expiry, a creation date, a cache stamp.
_TIME_NAME = {"expiry", "expires", "expiration", "expire", "expired", "time", "timestamp", "ts", "date", "created",
              "updated", "issued", "ttl", "age", "last", "at", "since", "until", "duration", "elapsed", "start", "end",
              "deadline", "millis", "ms", "seconds", "valid", "validity", "lifetime", "now", "seed", "refreshed",
              "fetched", "saved", "stored", "request", "requested", "sent", "received"}
# `pushTokenLatestFetch`: the time something was done with the token.
_EVENT_TIME = re.compile(r"(?:[a-z\d](?:Fetch|Refresh|Sync|Check|Update|Upload)|_(?:fetch|refresh|sync|check|update|upload))$")
_ASSIGNED_NAME = re.compile(r"(?:\b(?:val|var|let|final|String|long|Long|int|Int|double|NSString\s*\*|NSTimeInterval|"
                            r"TimeInterval)\s+)?\b([A-Za-z_]\w*)\s*(?::\s*[\w.?]+)?\s*=(?!=)[^=;\n]*$")


def _named_enclosing_call(blank: str, idx: int) -> str:
    """_enclosing_call, stepping out of grouping parentheses: `getOtp((now / 1000) + offset)` -> getOtp."""
    for _ in range(8):
        depth, i = 0, idx - 1
        while i >= max(0, idx - 400):
            c = blank[i]
            if c == ")":
                depth += 1
            elif c == "(":
                if not depth:
                    break
                depth -= 1
            elif c in "{};" and depth == 0:
                return ""
            i -= 1
        else:
            return ""
        if i < max(0, idx - 400):
            return ""
        name = re.search(r"([A-Za-z_]\w*)\s*$", blank[max(0, i - 80):i])
        if name:
            return name.group(1)
        idx = i                                   # a grouping parenthesis: look further out
    return ""


# Calls that pass the time through unchanged as text or a number: `String.valueOf(now)` is still the clock.
_TIME_AS_TEXT = re.compile(r"(?:get|valueOf|toString|format|String|Long|Integer|Int|toHexString|toLong|toInt|abs|floor"
                           r"|round|div|times|plus|minus|parse\w*|encode\w*"
                           # A hash of the time is as guessable as the time: md5(now), sha256(now), hash(now).
                           r"|(?i:\w*(?:hash|md5|sha1|sha256|sha512|sha|digest|base64)\w*))$")


@detector("xpl_time_based_token")
def time_based_token(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("currentTimeMillis", "nanoTime", "SystemClock", "Date", "Calendar",
                                                    "Instant", "CFAbsoluteTimeGetCurrent")):
        if scope_of(path) == "test" or _test_file(ctx, path):
            continue
        seen: Set[int] = set()
        for m in finditer_lit(CLOCK, blank, _CLOCK_STARTS):
            s, e = _line_span(blank, m.start())
            target = _ASSIGNED_NAME.search(blank[max(s, m.start() - 200):m.start()])
            if not target:
                continue
            words = _words_of(target.group(1))
            found = sorted(words & _UNGUESSABLE)
            rhs = blank[m.start():e]          # other entropy mixed in (`time + random`) is not this rule's case
            if not found or words & _TIME_NAME or _EVENT_TIME.search(target.group(1)) or re.search(r"(?i)random|uuid", rhs):
                continue
            call = _named_enclosing_call(blank, m.start())
            if re.search(r"(?i)random|seed|srand", call):
                continue                      # a generator seeded with the time: XPL-008's case
            if call and not _TIME_AS_TEXT.match(call):
                continue                      # the time goes into a function (getOtp(now), hmac(key, now)), not out as-is
            line = ctx.line_of(code, m.start())
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"`{target.group(1)}` comes from the clock, so anyone who "
                                                          "knows roughly when it was made can guess it.", blank)
    yield from _js_time_based_token(ctx)


# ---------------------------------------------------------------------------- JS crypto (XPL-004/006/007/008/011/

JS_MATH_RANDOM = re.compile(r"\bMath\s*\.\s*random\s*\(\s*\)")
JS_CLOCK = re.compile(r"\bDate\s*\.\s*now\s*\(\s*\)|\bnew\s+Date\s*\(\s*\)\s*\.\s*getTime\s*\(\s*\)")
# Calls that pass a value through: `Math.floor(Math.random() * n)` is still the random value.
_JS_PASS_THROUGH = re.compile(r"(?:\bMath\s*\.\s*(?:floor|round|ceil|trunc|abs)|\bString|\bNumber|\bparseInt|\bBigInt|"
                              r"\bencodeURIComponent)\s*$")


def _js_target(blank: str, idx: int) -> Optional[str]:
    """Where the expression at idx goes: the variable or object key it's assigned to (`const nonce = …`,
    `{ createdAt: … }`), "<return>" when a function returns it, None for a call argument or anything else."""
    depth, i, lo = 0, idx - 1, max(0, idx - 300)
    while i >= lo:
        ch = blank[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth > 0:
                depth -= 1
            elif ch == "(" and (_JS_PASS_THROUGH.search(blank, max(0, i - 40), i) or not re.search(
                    r"[\w$\]).]\s*$", blank[max(0, i - 40):i])):
                pass                          # a pass-through call or a parenthesised expression
            else:
                return None                   # an argument or an element, not an assignment
        elif depth == 0 and ch in ";,\n":
            return None
        elif depth == 0 and ch in ":=":
            prev, nxt = blank[i - 1:i], blank[i + 1:i + 2]
            if ch == "=" and nxt == ">":
                return "<return>"             # an arrow function's expression body
            if not (ch == "=" and (nxt == "=" or prev in ("=", "!", "<", ">"))) and not (ch == ":" and nxt == ":"):
                m = re.search(r"([A-Za-z_$][\w$]*)['\"]?\s*(?::\s*[\w<>\[\]| ]{1,40})?\s*$", blank[max(0, i - 100):i])
                return m.group(1) if m else None
        elif depth == 0 and blank.startswith("return", i) and not re.match(r"[\w$]", blank[i + 6:i + 7]) \
                and not re.match(r"[\w$]", blank[i - 1:i]):
            return "<return>"
        i -= 1
    return None


def _js_random_words(blank: str, idx: int) -> Tuple[Set[str], str]:
    """(security-relevant words, the name) of where a random or clock value goes: its variable or key,
    else the function that returns it."""
    s, e = _line_span(blank, idx)
    name = _js_target(blank, idx)
    if name == "<return>" and re.search(r"[<>]|==|!=|&&|\|\|", blank[s:e].replace("=>", "")):
        return set(), ""                      # the function returns a comparison, not the value
    if name == "<return>":
        head = _last_match(_JS_FUNC_HEAD, blank, max(0, idx - 1500), idx)
        name = next(g for g in head.groups() if g) if head is not None else None
    if not name:
        return set(), ""
    return _identifier_words(name) | {name.lower()}, name


def _js_insecure_random(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for m in JS_MATH_RANDOM.finditer(b):
                words, name = _js_random_words(b, m.start())
                strong = sorted(words & RNG_STRONG)
                if strong and not words & RNG_NON_SECURITY:
                    yield p, c, b, m.start(), (f"`Math.random()` makes `{name}`, a {strong[0]}; it's predictable. "
                                               "Use crypto.getRandomValues or expo-crypto.")
    yield from _js_hits(ctx, items())


def _js_time_based_token(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for m in JS_CLOCK.finditer(b):
                words, name = _js_random_words(b, m.start())
                if words & _UNGUESSABLE and not words & _TIME_NAME:
                    yield p, c, b, m.start(), f"`{name}` is taken from the clock, which an attacker can guess."
    yield from _js_hits(ctx, items())
