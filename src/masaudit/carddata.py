# SPDX-License-Identifier: Apache-2.0
"""What counts as payment-card data in code: names (`cardNo`, `track2`), labels (`"PIN block: "`), and the
values that only look like it (a masked number, a song's track 1, a map's pan gesture)."""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

# The start of a finding's message: "A card number (`pan`) is written to the log."
CARD_NUMBER, SECURITY_CODE, TRACK, PIN_BLOCK = ("A card number", "A card security code", "Magnetic-stripe data",
                                                "A PIN block")

# `pan` and `track 1` mean a gesture and a song in most apps. They count only in a file that also has one of these.
_CONTEXT = re.compile(
    r"(?<![A-Za-z])emv|(?<![A-Z])EMV|(?<![A-Za-z])Emv|(?<=[a-z])Emv[A-Z]|[Pp]in_?[Pp]ad|(?i:pin[_ ]?block|mag_?stripe|"
    r"mag_?card|(?<![a-z])cvv|card_?(?:no|num|number)\b|card_?holder|iso_?8583|poslink)")
_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_TAIL = {"str", "string", "value", "text", "data", "hex", "plain", "raw", "bytes", "input", "clear"}
_OTHER_CARD = {"loyalty", "gift", "member", "membership", "library", "sim", "business", "student", "transit",
               "reward", "rewards", "punch"}
_BOOLEAN = {"is", "has", "should", "can", "show", "use", "needs", "valid", "validate"}
_MASKED = re.compile(r"(?i)mask|redact|truncat|obfuscat|obscur|hash|encrypt|cipher|last_?(?:4|four|digits)|token")
# What follows a value and leaves nothing to steal: its length, a comparison, a cut or rewritten copy.
_DERIVED = re.compile(
    r"\.\s*(?:length|size|count|is[A-Z]\w*|hashCode|type|replace\w*|substring\w*|sub[Ss]equence|take\w*|drop\w*|"
    r"suffix|prefix|slice|last|first|starts[Ww]ith|ends[Ww]ith|contains|matches|equals|indexOf|title|name|id)\b"
    r"|^\s*[!=]==?")
_KEEPS = re.compile(r"^(?:\s*(?:\?|!!)?\s*\.\s*(?:toString|trim|text|value|orEmpty|getText|string|toByteArray|"
                    r"contentToString|decodeToString)\b|\s*\(\s*\)|\s*\[[^\]\n]{0,40}\]|\s*!!?)*")
_LABEL = re.compile(
    r"(?i)(?:(?P<number>\bcard[\s_]*(?:number|num|no)\b|\b(?:credit|debit)[\s_]*card\b)"
    r"|(?P<pan>(?<![a-z])pan\b)|(?P<track>\btrack[\s_]*[123](?:[\s_]*data)?\b)"
    r"|(?P<pin>pin[\s_]*block\b)|(?P<cvv>\bcv[vc]2?\b))[^\w\"'`]{0,6}(?:%\d*\$?[@sSd])?$")
_EXPR = r"[A-Za-z_$][\w$]*(?:\??\.[\w$]+|\([^()\n]{0,120}\)|\[[^\]\n]{0,40}\]|!!)*"
_LITERAL_THEN = re.compile(r"([\"'`])([^\"'`\n]{0,160})\1\s*[+,]\s*(" + _EXPR + ")")
_INTERPOLATED = re.compile(r"\$\{([^}]*)\}|\$([A-Za-z_]\w*)|\\\(([^)]*)\)")
_NOT_A_VALUE = re.compile(r"(?i)message|stacktrace|getenv|error|exception|index|position|status|resource|\bR\.string")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_CARD_WORD = re.compile(r"(?i)card|cv[vc]|track|pan|block|account")       # in every name that kind() accepts
_CALL_TOKENS = re.compile(r"[A-Za-z_$][\w$.]*|[()]")


def has_context(text: str) -> bool:
    """Is this file about payment cards, so that a bare `pan` or `track 1` means card data?"""
    return _CONTEXT.search(text) is not None


def kind(name: str, context: bool) -> Optional[str]:
    """The card data an identifier names, or None: `cardNo`, `track2Data`, `pinBlock`, `getCvv`."""
    words = [w.lower() for w in _WORDS.findall(name)]
    if not words or words[0] in _BOOLEAN or name.isupper() or _MASKED.search(name) or _OTHER_CARD & set(words):
        return None
    if context and words[-2:] == ["track", "data"]:
        return TRACK
    while len(words) > 1 and words[-1] in _TAIL:
        words.pop()
    last, pair = words[-1], tuple(words[-2:])
    if pair in (("card", "no"), ("card", "num"), ("card", "number"), ("account", "number")):
        return CARD_NUMBER if pair[0] == "card" or "primary" in words else None
    if last in ("cvv", "cvc") or pair in (("cvv", "2"), ("cvc", "2")):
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


def masked_ranges(code: str) -> List[Tuple[int, int]]:
    """The arguments of each masking call in `code` (`maskCardNo(…)`, `CardMask.apply(…)`), as (start, end)."""
    if not _MASKED.search(code):
        return []
    out, opened, chain, chain_end = [], [], "", -1
    for m in _CALL_TOKENS.finditer(code):
        token = m.group(0)
        if token == "(":
            opened.append((m.end(), chain_end == m.start() and _MASKED.search(chain) is not None))
        elif token == ")":
            if opened:
                start, masks = opened.pop()
                if masks:
                    out.append((start, m.start()))
        else:
            chain, chain_end = token, m.end()
    return out + [(start, len(code)) for start, masks in opened if masks]


def is_masked(expr: str, at: int = 0, ranges: Sequence[Tuple[int, int]] = ()) -> bool:
    """Is the value masked, by its own name or by a call around it? `at` is where it starts."""
    return _MASKED.search(expr) is not None or any(start <= at < end for start, end in ranges)


def _label(text: str, context: bool) -> Optional[str]:
    """The card data that `text`, the literal right before a value, says the value is."""
    m = _LABEL.search(text[-80:])
    if not m or _OTHER_CARD & {w.lower() for w in _WORDS.findall(text)}:
        return None
    if m.group("pan") or m.group("track"):
        return (CARD_NUMBER if m.group("pan") else TRACK) if context else None
    return CARD_NUMBER if m.group("number") else PIN_BLOCK if m.group("pin") else SECURITY_CODE


def _named(code: str, context: bool) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if not _CARD_WORD.search(code):
        return out
    masked = masked_ranges(code)
    for w in _IDENT.finditer(code):
        what = kind(w.group(0), context) if _CARD_WORD.search(w.group(0)) else None
        if not what:
            continue
        after = code[w.end():w.end() + 160]
        if after.lstrip().startswith("(") and not w.group(0).startswith("get"):
            continue                                  # a method that is about the card, not its number
        rest = after[_KEEPS.match(after).end():]      # type: ignore[union-attr]  # it can match nothing
        if re.match(r"\s*\??\.\s*\w", rest) or _DERIVED.search(after[:40].split(",")[0].split("+")[0]):
            continue
        if re.search(r"!\s*$", code[:w.start()]) or is_masked(w.group(0), w.start(), masked):
            continue
        out.append((w.group(0), what))
    return out


def logged(full: str, bare: str, context: bool) -> List[Tuple[str, str]]:
    """Card data in a log call's arguments, as (value, what it is). `full` starts at the call's opening
    parenthesis; `bare` is the same text with string contents blanked."""
    out = _named(bare, context)
    for m in _INTERPOLATED.finditer(full):
        expr = next(g for g in m.groups() if g is not None).strip()
        what = _label(full[max(0, m.start() - 80):m.start()], context)
        if what and expr and not _MASKED.search(expr) and not _DERIVED.search(expr) and not _NOT_A_VALUE.search(expr):
            out.append((expr, what))
        else:
            out += _named(" " + expr, context)
    for m in _LITERAL_THEN.finditer(full):
        expr = m.group(3)
        what = _label(m.group(2), context)
        if what and not expr.isupper() and not _MASKED.search(expr) and not _DERIVED.search(expr) \
                and not _NOT_A_VALUE.search(expr) and expr not in ("undefined", "null", "nil", "true", "false"):
            out.append((expr, what))
    return out
