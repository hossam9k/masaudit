# SPDX-License-Identifier: Apache-2.0
"""Firebase Security Rules that open a whole database or file store (book §24.4).

Read here: Firestore and Storage rules (`*.rules`), and Realtime Database rules (`database.rules.json`, or the JSON file
firebase.json names). Only a grant that covers everything is reported: `match /{document=**}` for Firestore and
Storage, `.read` and `.write` at the root for the Realtime Database. A public collection is a normal choice.

Rules only ever add access: a stricter `match` elsewhere in the file doesn't take back what an open one gives.
"""

from __future__ import annotations

import datetime
import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit import lexer, safety
from masaudit.context import Context, Hit, detector
from masaudit.model import SEVERITY_RANK, Rule

# Rules for the emulator, tests, or a development project aren't the ones that protect users.
_NOT_SHIPPED = {"test", "tests", "testing", "emulator", "emulators", "local", "localhost", "dev", "develop",
                "development", "debug", "mock", "mocks", "sandbox", "example", "examples", "sample", "samples"}
_FIRESTORE, _STORAGE, _REALTIME = "Firestore database", "Cloud Storage bucket", "Realtime Database"
_EVERYONE, _SIGNED_IN = "everyone", "signed in"


def _not_shipped(path: str) -> bool:
    return not _NOT_SHIPPED.isdisjoint(re.split(r"[^a-z0-9]+", path.lower()))


# ---------------------------------------------------------------------------- who a condition lets in

_SIGNED_IN_TEST = re.compile(r"(?:request\.)?auth(?:\.uid)?!=null|null!=(?:request\.)?auth(?:\.uid)?")
_TRUE = {"true", "1==1", "true==true"}
# "Test mode" in the Firebase console: open to everyone until a date, then closed.
_UNTIL_DATE = re.compile(r"request\.time<=?timestamp\.date\((\d{4}),(\d{1,2}),(\d{1,2})\)")
_UNTIL_MILLIS = re.compile(r"now<=?(\d{12,14})")


def _open_until(condition: str) -> Optional[datetime.date]:
    m = _UNTIL_DATE.fullmatch(condition)
    try:
        if m:
            return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        m = _UNTIL_MILLIS.fullmatch(condition)
        return datetime.date(1970, 1, 1) + datetime.timedelta(milliseconds=int(m.group(1))) if m else None
    except (ValueError, OverflowError):
        return None


def _lets_in(condition: Optional[str], functions: Dict[str, str]) -> Tuple[str, str]:
    """(who, until) for a rule's condition: `who` is _EVERYONE, _SIGNED_IN, or "" when it checks something more."""
    if condition is None:
        return _EVERYONE, ""                  # `allow read;`
    text = re.sub(r"\s+", "", condition)
    if text.endswith("()"):                   # `if isSignedIn();`
        text = functions.get(text[:-2], text)
    while text.startswith("(") and text.endswith(")") and "(" not in text[1:-1]:
        text = text[1:-1]
    if text in _TRUE:
        return _EVERYONE, ""
    until = _open_until(text)
    if until is not None:                     # after the date the rule denies everyone
        return (_EVERYONE, f" until {until.isoformat()}") if until >= datetime.date.today() else ("", "")
    return (_SIGNED_IN, "") if all(map(_SIGNED_IN_TEST.fullmatch, text.split("&&"))) else ("", "")


# ---------------------------------------------------------------------------- what the finding says


def _hit(ctx: Context, path: str, line: int, store: str, who: str, until: str, reads: bool, writes: bool) -> Hit:
    can = " and ".join(word for word, on in (("read", reads), ("change", writes)) if on)
    if who == _SIGNED_IN:
        severity = "medium"
        message = (f"Anyone who signs in can {can} everything in the {store}. Signing in proves who a user is, not "
                   "that the record is theirs, and most apps let anyone create an account.")
    else:
        # A bucket of public files is sometimes meant; a database everyone reads almost never is.
        severity = "" if writes else "medium" if store == _STORAGE else "high"
        message = f"Everyone on the internet can {can} everything in the {store}{until}, without signing in."
    return Hit(path, line, ctx.snippet(path, line), message, severity=severity)


def _worst_first(hits: List[Hit], rule: Rule) -> List[Hit]:
    """By line, the most severe first: the engine keeps one finding per line."""
    return sorted(hits, key=lambda h: (h.line, SEVERITY_RANK[h.severity or rule.severity]))


# ---------------------------------------------------------------------------- Firestore and Storage

_TOKEN = re.compile(
    r"\bservice\s{1,40}(?P<service>cloud\.firestore|firebase\.storage)\b"
    r"|\bmatch\s{1,40}(?P<path>(?:/(?:\{\w{1,100}(?:\s?=\s?\*\*)?\}|[\w.%~@+:-]{1,200})){1,40})\s{0,40}\{"
    r"|\ballow\s{1,40}(?P<methods>[a-z]{3,6}(?:\s{0,40},\s{0,40}[a-z]{3,6}){0,8})\s{0,40}"
    r"(?::\s{0,40}if\b(?P<condition>[^;{}]{1,400}))?[;}]"
    r"|(?P<brace>[{}])")
_FUNCTION = re.compile(r"\bfunction\s{1,40}(\w{1,100})\s{0,40}\(\s{0,40}\)\s{0,40}\{\s{0,40}return\b([^;{}]{1,400});?\s{0,40}\}")
_WILDCARD = re.compile(r"\{\w+(\s?=\s?\*\*)?\}")
_READS, _WRITES = {"read", "get", "list"}, {"write", "create", "update", "delete"}


def _covers_everything(segments: List[str], store: str) -> bool:
    """Whether a full `match` path reaches every document or file: only wildcards after the fixed start, which is
    /databases/{database}/documents for Firestore and /b/{bucket}/o for Storage."""
    start = ("databases", "documents") if store == _FIRESTORE else ("b", "o")
    if len(segments) < 4 or segments[0] != start[0] or segments[2] != start[1]:
        return False
    wild = [_WILDCARD.fullmatch(s) for s in segments[3:]]
    if not all(wild):
        return False
    # `/{collection}/{document}` reaches every top-level document; one plain wildcard reaches none.
    return bool(wild[-1] and wild[-1].group(1)) or (store == _FIRESTORE and len(wild) == 2)


def _service_hits(ctx: Context, path: str, code: str) -> Iterator[Hit]:
    functions: Dict[str, str] = {}
    for m in _FUNCTION.finditer(code):
        functions.setdefault(m.group(1), re.sub(r"\s+", "", m.group(2)))
    store = ""
    everything = False                        # does the innermost open `match` reach everything?
    stack: List[Tuple[int, bool]] = []        # what each open brace goes back to: (segments, everything)
    segments: List[str] = []
    for m in _TOKEN.finditer(code):
        if m.group("service"):
            store = _FIRESTORE if m.group("service") == "cloud.firestore" else _STORAGE
        elif m.group("path"):
            stack.append((len(segments), everything))
            segments += m.group("path")[1:].split("/")
            everything = len(segments) < 60 and _covers_everything(segments, store)
        elif m.group("methods"):
            methods = set(re.split(r"\s*,\s*", m.group("methods")))
            reads, writes = bool(methods & _READS), bool(methods & _WRITES)
            if everything and (reads or writes):
                who, until = _lets_in(m.group("condition"), functions)
                if who:
                    yield _hit(ctx, path, ctx.line_of(code, m.start()), store, who, until, reads, writes)
        if m.group("brace") == "{":
            stack.append((len(segments), everything))
        elif (m.group("brace") or m.group(0)[-1]) == "}" and stack:
            kept, everything = stack.pop()
            del segments[kept:]


# ---------------------------------------------------------------------------- Realtime Database

_JSON_TOKEN = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"?|[{}:,]|[\w.+-]+")


def _realtime_hits(ctx: Context, path: str, code: str) -> Iterator[Hit]:
    """`.read` and `.write` at the root, or under a `$wildcard` directly below it. Read token by token, as these files
    may hold comments, which JSON doesn't allow."""
    keys: List[str] = []                      # the key that opened each object
    key, value = "", ""
    found: Dict[Tuple[str, str], List[Tuple[int, str]]] = {}
    for m in _JSON_TOKEN.finditer(code):
        token = m.group(0)
        if token == ":":
            key, value = value, ""
        elif token == "{":
            keys.append(key.strip('"'))
        elif token in ",}":
            if token == "}" and keys:
                keys.pop()
            key = value = ""
        else:
            value = token
            at_root = keys == ["", "rules"] or (len(keys) == 3 and keys[1] == "rules" and keys[2].startswith("$"))
            if at_root and key in ('".read"', '".write"'):
                who, until = _lets_in(token.strip('"'), {})
                if who:
                    found.setdefault((who, until), []).append((ctx.line_of(code, m.start()), key))
    for (who, until), grants in found.items():
        names = {name for _line, name in grants}
        yield _hit(ctx, path, grants[0][0], _REALTIME, who, until, '".read"' in names, '".write"' in names)


# ---------------------------------------------------------------------------- which files


def _named_in_config(ctx: Context) -> Tuple[Set[str], Set[str]]:
    """(Firestore and Storage rules files, Realtime Database rules files) that a firebase.json names."""
    services: Set[str] = set()
    realtime: Set[str] = set()
    for path in ctx.files(name="firebase.json"):
        folder = path.rpartition("/")[0]
        config = safety.as_dict(safety.parse_json(ctx.text(path)))
        for product, out in (("firestore", services), ("storage", services), ("database", realtime)):
            entries = config.get(product)
            for entry in entries if isinstance(entries, list) else [entries]:
                name = safety.as_dict(entry).get("rules")
                if isinstance(name, str):
                    out.add((folder + "/" if folder else "") + (name[2:] if name.startswith("./") else name))
    return services, realtime


@detector("xpl_firebase_open_rules")
def firebase_open_rules(ctx: Context, rule: Rule) -> Iterable[Hit]:
    services, realtime = _named_in_config(ctx)
    for path in ctx.files():
        is_realtime = path in realtime or path.rsplit("/", 1)[-1] == "database.rules.json"
        if not (is_realtime or path.endswith(".rules") or path in services) or _not_shipped(path):
            continue
        # Both formats write comments and strings the way Java does.
        code = lexer.strip(ctx.text(path) or "", "java")
        yield from _worst_first(list((_realtime_hits if is_realtime else _service_hits)(ctx, path, code)), rule)
