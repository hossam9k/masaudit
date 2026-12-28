# SPDX-License-Identifier: Apache-2.0
"""What counts as payment-card data in code: names (`cardNo`, `track2`), labels (`"PIN block: "`), and the
values that only look like it (a masked number, a song's track 1, a map's pan gesture)."""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Set, Tuple

# The start of a finding's message: "A card number (`pan`) is written to the log."
CARD_NUMBER, SECURITY_CODE, TRACK, PIN_BLOCK = ("A card number", "A card security code", "Magnetic-stripe data",
                                                "A PIN block")

# `pan` and `track 1` mean a gesture and a song in most apps. They count only in a file that also has one of these.
_CONTEXT = re.compile(
    r"(?<![A-Za-z])emv|(?<![A-Z])EMV|(?<![A-Za-z])Emv|(?<=[a-z])Emv[A-Z]|(?i:pin[_ ]?block|mag_?stripe|"
    r"mag_?card|(?<![a-z])cvv|card_?(?:no|number)\b|iso_?8583|poslink)")
# Every match of _CONTEXT contains one of these, in lower case.
_CONTEXT_HINTS = ("emv", "pinblock", "pin_block", "pin block", "magstripe", "mag_stripe", "magcard", "mag_card", "cvv",
                  "cardno", "card_no", "cardnumber", "card_number", "iso8583", "iso_8583", "poslink")
_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_TAIL = {"str", "string", "value", "text", "data", "hex", "plain", "raw", "bytes", "input", "clear", "equivalent"}
_OTHER_CARD = {"loyalty", "gift", "member", "membership", "library", "sim", "business", "student", "transit",
               "reward", "rewards", "punch", "id", "identity", "health", "insurance", "access", "rfid", "nfc", "sd",
               "vip", "bus", "metro", "travel", "staff", "employee", "report", "flash", "key"}
_ABOUT = {"is", "has", "should", "can", "show", "use", "needs", "valid", "validate", "supports", "enable", "enabled",
            "layout", "hint", "label", "error", "invalid", "require", "requires", "required", "ask", "asks", "collect",
            "collects", "skip", "need", "verify", "prompt", "hide", "remember"}
# Words that say a value is no longer the card data. Compared as whole words: `unmasked`, `decrypted`, and a
# `HashMap` are the opposite, or nothing to do with it.
_MASK = {"mask", "masked", "masking", "masker", "redact", "redacted", "redactor", "truncate", "truncated", "obfuscate",
         "obfuscated", "obscure", "obscured", "asterisk"}
_PROTECT = _MASK | {"hash", "hashed", "sha", "encrypt", "encrypted", "encrypting", "cipher", "ciphertext", "tokenized"}
_PROTECT_HINT = re.compile(r"(?i)mask|redact|truncat|obfuscat|obscur|asterisk|hash|sha|crypt|cipher|last|tokeni")
# What follows a value and leaves nothing to steal: its length, a comparison, a cut or rewritten copy.
_DERIVED = re.compile(
    r"\.\s*(?:length|size|count|is[A-Z]\w*|hashCode|type|replace\w*|substring\w*|sub[Ss]equence|take\w*|drop\w*|"
    r"suffix|prefix|slice|last|first|starts[Ww]ith|ends[Ww]ith|contains|matches|equals|indexOf|title|name|id)\b"
    r"|^\s*[!=]==?")
# `.replace(" ", "")` takes out the spaces: every digit is still there.
_SPACES_OUT = re.compile(r"\.\s*replace(?:All)?\s*\(\s*(?:[\"'](?:[\s-]|\\{1,2}s\+?|\[[\s\\-]*s?\]\+?)*[\"']|/[^/\n]{1,12}/g?)"
                         r"\s*,\s*(?:\"\"|'')\s*\)")
_KEEPS = re.compile(r"^(?:\s*(?:\?|!!)?\s*\.\s*(?:toString|trim|text|value|orEmpty|getText|string|toByteArray|getBytes|"
                    r"encodeToByteArray|data|utf8|"
                    r"contentToString|decodeToString|joinToString|to(?:Upper|Lower)Case|to\w{0,12}Hex\w{0,12}|hexEncodedString|toBase64\w{0,8})\b"
                    r"|\s*\(\s*\)|\s*\[[^\]\n]{0,40}\]|\s*!!?)*")
_FILLER = r"(?:\s+(?:is|was|entered|typed|scanned|read|input|value|details?|data|info|for|from|by|the|user|raw|full))"
_LABEL = re.compile(
    r"(?i)(?:(?P<number>\bcard[\s_]*(?:number|num|no)\b|\b(?:credit|debit)[\s_]*card\b)"
    r"|(?P<pan>(?<![a-z])pan\b)|(?P<track>\btrack[\s_]*[123](?:[\s_]*data)?\b)"
    r"|(?P<pin>pin[\s_]*block\b)|(?P<cvv>\bcv[vc]2?\b))" + _FILLER + r"{0,4}[^\w\"'`%]{0,6}$")
_EXPR = r"[A-Za-z_$][\w$]*(?:\??\.[\w$]+|\([^()\n]{0,120}\)|\[[^\]\n]{0,40}\]|!!)*"
_LITERAL_PLUS = re.compile(r"([\"'`])([^\"'`\n]{0,160})\1\s*\+\s*(" + _EXPR + ")")
# `"card no: %s cvv: %s", number, code` or `'card number:', value`: each value belongs to its own label. Without a
# placeholder, a colon, or `=`, the literal is a log tag (`Log.d("CreditCard", message)`).
_LITERAL_ARGS = re.compile(r"([\"'`])([^\"'`\n]{0,160})\1((?:\s*,\s*" + _EXPR + r"){1,4})")
_ARG = re.compile(r",\s*(" + _EXPR + ")")
_PLACEHOLDER = re.compile(r"%(?:\d+\$)?[-+0-9.l]{0,6}[@a-zA-Z]|\{\}")
_ENDS_AS_LABEL = re.compile(r"[:=]\s*$")
_INTERPOLATED = re.compile(r"\$\{([^}]*)\}|\$([A-Za-z_]\w*)|\\\(([^)]*)\)")
_NOT_A_VALUE = re.compile(r"(?i)message|stacktrace|getenv|error|exception|resource|\bR\.\w+\.")
_NOT_CARD_DATA = {"index", "position", "status", "state", "count", "total", "size", "length", "len", "enabled", "disabled",
                  "required", "valid", "visible", "ret", "result", "response", "res", "resp", "props", "ok", "success",
                  "type", "brand", "id", "err", "msg", "time", "expiry", "row", "amount", "e", "ex", "undefined", "null", "nil", "true", "false"}
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_CARD_WORD = re.compile(r"(?i)card|cv[vcn]|track|pan|block|account|security")       # in every name that kind() accepts
_CALL_TOKENS = re.compile(r"[A-Za-z_$][\w$.]*|[()]")
# A name used only as a resource ID, or handed to a check that answers yes or no.
_NOT_THE_VALUE = re.compile(r"\bR\s*\.\s*\w+\s*\.\s*$|[!=]==?\s*$|!\s*$|\b(?:typeof|void)\s+$|"
                            r"\b(?:is|has|check|valid|validate|verify|nonNull|Boolean)(?:[A-Z]\w*)?\s*\(\s*$")


def _words(name: str) -> List[str]:
    return [w.lower() for w in _WORDS.findall(name)]


def has_context(text: str, low: str) -> bool:
    """Is this file about payment cards, so that a bare `pan` or `track 1` means card data? `low` is the file in lower
    case (Context.lower): looking for plain words in it first is much faster than the pattern."""
    return any(hint in low for hint in _CONTEXT_HINTS) and _CONTEXT.search(text) is not None


def _protected(name: str, which: Set[str] = _PROTECT) -> bool:
    """Does the name say that its value is masked, cut, hashed, or encrypted?"""
    if not _PROTECT_HINT.search(name):
        return False
    words = _words(name)
    for i, w in enumerate(words):
        after = words[i + 1] if i + 1 < len(words) else ""
        if w == "last" and after in ("4", "four", "digits"):
            return True
        if w in which and not (w == "hash" and after in ("map", "set", "table", "code")) \
                and not (i and words[i - 1] in ("not", "un", "non", "no", "before", "pre")):
            return True
    return False


def kind(name: str, context: bool) -> Optional[str]:
    """The card data an identifier names, or None: `cardNo`, `track2Data`, `pinBlock`, `getCvv`."""
    words = _words(name)
    if not words or words[0] in _ABOUT or name.isupper() or _protected(name) or _OTHER_CARD & set(words):
        return None
    if context and words[-2:] == ["track", "data"]:
        return TRACK
    if words[-2:] in (["cvv", "code"], ["cvc", "code"]) or words[-3:-1] in (["card", "security"], ["card", "verification"]) \
            and words[-1] in ("code", "value") or context and words[-2:] == ["security", "code"]:
        return SECURITY_CODE
    while len(words) > 1 and words[-1] in _TAIL:
        words.pop()
    last, pair = words[-1], tuple(words[-2:])
    if pair in (("card", "no"), ("card", "number")) or context and pair == ("card", "num"):
        return CARD_NUMBER
    if pair == ("account", "number") and "primary" in words:
        return CARD_NUMBER
    if last in ("cvv", "cvc") or context and last == "cvn" or pair in (("cvv", "2"), ("cvc", "2")):
        return SECURITY_CODE
    if pair == ("pin", "block") or last == "pinblock":
        return PIN_BLOCK
    if last in ("cardno", "cardnumber"):
        return CARD_NUMBER
    if context and last == "pan":
        return CARD_NUMBER
    if context and len(pair) == 2 and pair[0] == "track" and pair[1] in ("1", "2", "3"):
        return TRACK
    return None


def _masks(chain: str, which: Set[str] = _PROTECT) -> bool:
    """Does a call to `chain` return a masked or protected copy? Its own name decides (`mask(…)`, `aes.encrypt(…)`),
    or what it belongs to (`CardMask.apply(…)`), unless it undoes one (`encryptor.decrypt(…)`)."""
    names = chain.strip(".").split(".")
    if _protected(names[-1], which):
        return True
    return len(names) > 1 and _protected(names[-2], _MASK) and "un" not in names[-1].lower()[:2]


def masked_ranges(code: str, which: Set[str] = _PROTECT) -> List[Tuple[int, int]]:
    """The arguments of each masking call in `code` (`maskCardNo(…)`, `CardMask.apply(…)`), as (start, end)."""
    if not _PROTECT_HINT.search(code):
        return []
    out, opened, chain, chain_end = [], [], "", -1
    for m in _CALL_TOKENS.finditer(code):
        token = m.group(0)
        if token == "(":
            opened.append((m.end(), chain_end == m.start() and _masks(chain, which)))
        elif token == ")":
            if opened:
                start, masks = opened.pop()
                if masks:
                    out.append((start, m.start()))
        else:
            chain, chain_end = token, m.end()
    return out + [(start, len(code)) for start, masks in opened if masks]


def is_masked(expr: str, at: int = 0, ranges: Sequence[Tuple[int, int]] = ()) -> bool:
    """Is the value masked, by a name in it or by a call around it? `at` is where it starts."""
    return any(start <= at < end for start, end in ranges) or \
        _PROTECT_HINT.search(expr) is not None and any(_protected(w) for w in _IDENT.findall(expr))


def _label(text: str, context: bool) -> Optional[str]:
    """The card data that `text`, the literal right before a value, says the value is."""
    m = _LABEL.search(text[-90:])
    if not m:
        return None
    before = _words(text[-90:][:m.start()])
    if before and before[-1] in _OTHER_CARD and not re.match(r"(?i)credit|debit", m.group(0)):
        return None
    if m.group("pan") or m.group("track"):
        return (CARD_NUMBER if m.group("pan") else TRACK) if context else None
    return CARD_NUMBER if m.group("number") else PIN_BLOCK if m.group("pin") else SECURITY_CODE


def _derived(rest: str) -> bool:
    return _DERIVED.search(_SPACES_OUT.sub("", rest)) is not None


def is_cut(expr: str) -> bool:
    """Does the code keep only a part of the value, or a fact about it: `pan.takeLast(4)`, `pan.length`?"""
    return _derived(expr)


def _labelled(expr: str) -> bool:
    """Can this value be what the label before it says, not a flag, a count, or a response?"""
    names = _IDENT.findall(re.sub(r"\([^()]*\)", "", expr))
    words = _words(names[-1]) if names else []
    return bool(words) and words[0] not in _ABOUT and words[-1] not in _NOT_CARD_DATA and not expr.isupper() \
        and not is_masked(expr) and not _derived(expr) and not _NOT_A_VALUE.search(expr) \
        and not re.match(r"!|(?:res|resp|response|result|error)\b", expr) and not re.search(r"\.[xy]$", expr)


def _named(code: str, full: str, context: bool, ranges: Sequence[Tuple[int, int]]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if not _CARD_WORD.search(code):
        return out
    for w in _IDENT.finditer(code):
        what = kind(w.group(0), context) if _CARD_WORD.search(w.group(0)) else None
        if not what or is_masked("", w.start(), ranges):
            continue
        after = _SPACES_OUT.sub("", full[w.end():w.end() + 160])
        if after.lstrip().startswith("(") and not w.group(0).startswith("get"):
            continue                                  # a method that is about the card, not its number
        rest = after[_KEEPS.match(after).end():]      # type: ignore[union-attr]  # it can match nothing
        if re.match(r"\s*\??\.\s*\w", rest) or _DERIVED.search(after[:40].split(",")[0].split("+")[0]):
            continue
        if _NOT_THE_VALUE.search(code[max(0, w.start() - 60):w.start()]):
            continue
        out.append((w.group(0), what))
    return out


def logged(full: str, bare: str, context: bool, encrypted: bool = False) -> List[Tuple[str, str]]:
    """Card data in a log call's arguments, as (value, what it is). `full` starts at the call's opening
    parenthesis; `bare` is the same text with string contents blanked. With `encrypted`, a value that the code
    encrypts or hashes there counts too."""
    ranges = masked_ranges(bare, _MASK if encrypted else _PROTECT)
    out = _named(bare, full, context, ranges)
    for m in _INTERPOLATED.finditer(full):
        expr = next(g for g in m.groups() if g is not None).strip()
        if is_masked("", m.start(), ranges):
            continue
        what = _label(full[max(0, m.start() - 90):m.start()], context)
        if what and expr and _labelled(expr):
            out.append((expr, what))
        elif _CARD_WORD.search(expr):
            out += _named(" " + expr, " " + expr, context, masked_ranges(expr))
    for m in _LITERAL_PLUS.finditer(full):
        what = _label(m.group(2), context)
        if what and not is_masked("", m.start(3), ranges) and _labelled(m.group(3) + _tail(full, m.end())):
            out.append((m.group(3), what))
    for m in _LITERAL_ARGS.finditer(full):
        text, values = m.group(2), _ARG.findall(m.group(3))
        ends = [p.start() for p in _PLACEHOLDER.finditer(text)] or ([len(text)] if _ENDS_AS_LABEL.search(text) else [])
        for end, value in zip(ends, values):
            what = _label(text[:end], context)
            if what and not is_masked("", m.start(3), ranges) and _labelled(value):
                out.append((value, what))
    return out


def _tail(full: str, at: int) -> str:
    """The rest of a value the simple pattern stopped in: a comparison, or a call with nested parentheses."""
    m = re.match(r"\s*[!=]==?|\s*\??\.\s*\w+", full[at:at + 40])
    return m.group(0) if m else ""
