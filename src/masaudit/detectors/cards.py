# SPDX-License-Identifier: Apache-2.0
"""Card data that the app saves on the device (book §35.3).

XPL-050: a card security code, magnetic-stripe data, or a PIN block. PCI DSS 3.3.1 forbids keeping them after the
payment is authorized, even encrypted, so an encrypted database is reported too.
XPL-051: a full card number in preferences or a file. PCI DSS 3.5.1 allows keeping one that can't be read, so a value
or a store that is encrypted isn't reported. XPL-031 covers database columns.
The code can't show when the record is deleted or what a variable really holds, so every hit is a question for a person.
"""

from __future__ import annotations

import bisect
import re
from itertools import islice
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from masaudit import carddata
from masaudit.detect import scope_of
from masaudit.detectors.android import _is_prefs_editor
from masaudit.detectors.cross import (_FILE_PROTECTED, _NOT_A_FILE_WRITE, APPLE, DART, JVM, _current_core_data_models,
                                      _enclosing_function, _file_writes, _files_with, _hit_at, _js_file_writes,
                                      _js_sources, _line_span, _test_file)
from masaudit.context import Context, Hit, detector
from masaudit.model import Rule
from masaudit.textscan import bracket_match

_FORBIDDEN = (carddata.SECURITY_CODE, carddata.TRACK, carddata.PIN_BLOCK)
_NUMBER = (carddata.CARD_NUMBER,)
_NEEDLES = ("cvv", "Cvv", "CVV", "cvc", "Cvc", "CVC", "cvn", "Cvn", "CVN", "ecurityCode", "ecurity_code", "ECURITY_CODE",
            "erificationCode", "erification_code", "erificationValue", "erification_value",
            "pinBlock", "PinBlock", "PINBlock", "pin_block", "PIN_BLOCK", "pinblock", "Pinblock",
            # Not `track` alone: it is in every tracker and soundtrack.
            *(track + rest for track in ("track", "Track", "TRACK")
              for rest in ("1", "2", "3", "_1", "_2", "_3", "Data", "_data", "_Data", "_DATA")))
_NEEDLE = re.compile("|".join(_NEEDLES))
# Longer than any real class, table, or statement, so a crafted file can't make each one rescan the rest.
_CLASS_MAX, _TABLE_MAX, _STATEMENT_MAX, _FUNCTION_MAX, _VARIABLES_MAX = 60_000, 4000, 600, 3000, 2000

# ---------------------------------------------------------------------------- names

# How a constant or a column names what it holds: `KEY_CVV`, `kCvvKey`, `COL_CVV`.
_PREFIX = re.compile(r"^(?:(?:KEY|COLUMN|COL|PREFS?|key|column|col|prefs?)_|k(?=[A-Z]))")
_SUFFIX = re.compile(r"_(?:KEY|COLUMN|COL|key|column|col)$|(?<=[a-zA-Z])(?:Key|Column|Col)$")
# `pan` beside `track1` is a payment record. A mixer has both too, but its pan is a number.
_PAN = re.compile(r"\b[Pp]an\b")
_TRACK_N = re.compile(r"\b[Tt]rack_?[123]")
_PAN_IS_A_POSITION = re.compile(r"\bpan\s*:\s*(?:Float|Double|CGFloat|float|double|number)\b|\b(?:float|double|Float|Double)\s+pan\b|"
                                r"\bpan\s*=\s*-?\d")


def _forbidden(name: str, context: bool, kinds: Tuple[str, ...] = _FORBIDDEN) -> Optional[str]:
    name = _SUFFIX.sub("", _PREFIX.sub("", name))
    what = carddata.kind(name.lower() if name.isupper() else name, context)
    return what if what in kinds else None


def _forbidden_text(text: str, context: bool, kinds: Tuple[str, ...] = _FORBIDDEN) -> Optional[str]:
    """The same for a key or a file name: `"cvv"`, `"@card/cvv"`, `"cvv_$id"`, `"cvv.txt"`, `Keys.CVV`."""
    parts = (part.strip("_") for part in re.split(r"\W+", text))
    return next((what for what in (_forbidden(part, context, kinds) for part in parts) if what), None)


def _has_context(code: str, low: str) -> bool:
    if carddata.has_context(code, low):
        return True
    tracks = [m.start() for m in _TRACK_N.finditer(code)]
    if not tracks or _PAN_IS_A_POSITION.search(code):
        return False
    for m in _PAN.finditer(code):
        i = bisect.bisect_left(tracks, m.start() - 3000)
        if i < len(tracks) and tracks[i] <= m.start() + 3000:
            return True
    return False


def _message(what: str, name: str, where: str) -> str:
    return (f"{what} (`{name}`) is saved {where}. Encryption doesn't make this allowed: confirm that the app deletes it "
            "as soon as the payment is authorized, or stop saving it.")


# ---------------------------------------------------------------------------- classes the app saves

class _Language(NamedTuple):
    annotation: "re.Pattern[str]"         # above a saved class
    parent: "re.Pattern[str]"             # or what it extends
    field: "re.Pattern[str]"              # its last group is the name, or several names after one Java type


_JVM_MODELS = _Language(
    re.compile(r"@(?:Entity|DatabaseTable)\b"), re.compile(r"\b(?:Embedded)?RealmObject\b"),
    re.compile(r"\b(?:val|var)\s+(\w+)|\b(?:String|CharSequence|Integer|int|Long|long|Short|short|(?:byte|char|Byte)\s*\[\s*\])\s+"
               r"(\w+(?:\s*,\s*\w+){0,9})\s*(?=[;=])"))
_APPLE_MODELS = _Language(
    re.compile(r"@Model\b"), re.compile(r"\b(?:Embedded)?Object\b|\bRLM(?:Embedded)?Object\b|\b(?:Mutable)?PersistableRecord\b"),
    re.compile(r"\b(?:var|let)\s+(\w+)|@property\b[^;\n]{0,200}?(\w+)\s*(?=;)"))
_DART_MODELS = _Language(
    re.compile(r"@(?:HiveType|[cC]ollection|[eE]ntity|embedded)\b"), re.compile(r"\bTable\b"),
    re.compile(r"\b(?:String|Uint8List|List<int>|int|(?:Text|Int|Blob)Column)\??\s+(?:get\s+)?(\w+)\s*(?=[;=,)])"))
_JS_MODELS = _Language(re.compile(r"@Entity\b"), re.compile(r"(?!)"), re.compile(r"\b(\w+)[!?]?\s*:\s*(?=string|number|Buffer)"))

_CLASS = re.compile(r"(\bclass|\bstruct|@interface)\s+(\w+)")
_CONSTRUCTOR = re.compile(r"(?:\s*<[^<>(){}]{0,200}>)?\s*(?:(?:@[\w.]{1,60}|private|internal|public|protected)\s+){0,4}(?:constructor\s*)?\(")
_PARENT = re.compile(r"\s*[\w.]{1,100}(?:<[^(){}]{0,200}?>)?(?:\s*\([^(){}]{0,300}\))?(?:\s+by\s+[\w.]{1,100}(?:\([^(){}]{0,100}\))?)?\s*(,)?")
_HEADER = re.compile(r"[^{}();]{0,400}\{")
_BRACE = re.compile(r"\s*\{")
_NOT_SAVED = re.compile(r"@(?:\w+:)?(?:Ignore|Transient|Ephemeral|ignore|transient)\b|@Attribute\s*\([^()\n]*\.ephemeral|"
                        r"\b(?:transient|static|const)\b")
# These save only the fields that carry their own mark. In a Realm class, that is `@Persisted` or `dynamic`.
_OWN_MARK = (("@DatabaseTable", re.compile(r"@DatabaseField\b")), ("@HiveType", re.compile(r"@HiveField\b")))
_REALM_MARK, _COLUMN_MARK = re.compile(r"@Persisted\b|\bdynamic\b"), re.compile(r"@(?:Primary)?Column\b")
_IGNORED_LIST = re.compile(r"\bignored(?:Properties|Columns)\b[^\[{\n]{0,60}(?:\[String\]\s*\{[^\[}]{0,60})?[\[{]([^\]}]{0,500})")
_COLUMN_NAME = re.compile(r"\b(?:name|columnName|property)\s*[=:]\s*\"(\w+)\"")
# A flag, a drawing position, or a screen part, not card data. A computed property is not stored.
_NOT_CARD_TYPE = re.compile(r"(?:\s*\?)?\s*(?::\s*(?:Boolean|Bool|boolean|bool|Float|Double|CGFloat|\w*(?:Controller|View|Cell)\b)|"
                            r"=\s*(?:true|false)\b|(?::\s*[\w.<>\[\]?]{1,60}\s*)?(?:get\s*\(|\{(?!\s*(?:didSet|willSet)\b)))")
_BOUNDARY = re.compile(r"[;{}]|\bfunc?\b")
_EMBEDDED = re.compile(r"@(?:field:)?Embedded\b(?:\s*\([^()\n]{0,200}\))?\s*(?:(?:public|private|protected|internal|final|override|"
                       r"lateinit)\s+){0,4}(?:(?:val|var)\s+\w+\s*:\s*(\w+)|(\w+)\s+\w+\s*;)")


def _regions(blank: str, cls: "re.Match[str]", ends: List[int]) -> Tuple[List[Tuple[int, int]], str]:
    """Where a class declares its fields (a Kotlin constructor, the body), and the text that names its parents.
    `ends` is where each `@end` is."""
    limit = min(len(blank), cls.end() + _CLASS_MAX)
    if cls.group(1) == "@interface":
        end = ends[bisect.bisect_left(ends, cls.end())] if ends and ends[-1] > cls.end() else limit
        return [(cls.end(), min(end, limit))], blank[cls.end():cls.end() + 300].split("\n")[0]
    out, at, parents = [], cls.end(), ""
    constructor = _CONSTRUCTOR.match(blank, at)
    if constructor:
        close = min(bracket_match(blank, constructor.end() - 1, "(", ")"), limit)
        out.append((constructor.end(), close))
        at = close + 1
    colon = re.compile(r"(?:\s*<[^<>(){}]{0,200}>)?\s*:").match(blank, at)
    if colon:
        start = at = colon.end()
        for _ in range(12):
            parent = _PARENT.match(blank, at)
            if not parent:
                break
            at = parent.end()
            if not parent.group(1):
                break
        parents = blank[start:at]
    body = (_BRACE if colon or constructor else _HEADER).match(blank, at)
    if body:
        parents = parents or body.group(0)
        out.append((body.end(), min(bracket_match(blank, body.end() - 1, "{", "}"), limit)))
    return out, parents


def _saved_fields(code: str, blank: str, language: _Language, embedded: Set[str]) -> Iterator[Tuple[int, List[str]]]:
    """(offset, [name, column name]) of each saved field, in each class the app stores in a database."""
    classes = list(_CLASS.finditer(blank))
    starts, marks = [c.start() for c in classes], {}
    for mark in language.annotation.finditer(blank):
        i = bisect.bisect_right(starts, mark.start())
        if i < len(starts) and starts[i] - mark.start() < 3000:
            marks.setdefault(i, mark)
    ends = [m.start() for m in re.finditer("@end", blank)]
    realm = "Realm" in code or "RLM" in code
    budget = 4 * len(blank)                           # real classes nest one or two deep
    for i, cls in enumerate(classes):
        is_embedded = cls.group(2) in embedded
        regions, parents = _regions(blank, cls, ends)
        parent = language.parent.search(parents)
        if i not in marks and not is_embedded and not (parent and (realm or not parent.group(0).endswith("Object"))):
            continue
        mark = marks[i].group(0) if i in marks else ""
        own_mark = next((needed for theirs, needed in _OWN_MARK if theirs == mark), None)
        if language is _APPLE_MODELS and parent and parent.group(0) in ("Object", "EmbeddedObject"):
            own_mark = _REALM_MARK
        elif language is _JS_MODELS:
            own_mark = _COLUMN_MARK
        first = marks[i].start() if i in marks else cls.start()
        ignored = {name for start, end in [(first, cls.start())] + regions
                   for m in _IGNORED_LIST.finditer(code, start, end) for name in re.findall(r"\"(\w+)\"", m.group(1))}
        budget -= sum(end - start for start, end in regions)
        if budget < 0:
            return
        for start, end in regions:
            for at, names in _fields(code, blank, start, end, language.field, own_mark):
                if names[0] not in ignored:
                    yield at, names


def _fields(code: str, blank: str, start: int, end: int, field: "re.Pattern[str]",
            own_mark: "Optional[re.Pattern[str]]") -> Iterator[Tuple[int, List[str]]]:
    depth, counted, previous = 0, start, start
    for m in field.finditer(blank, start, end):
        group = m.lastindex or 1
        depth += sum(blank.count(c, counted, m.start()) for c in "({") - sum(blank.count(c, counted, m.start()) for c in ")}")
        counted = m.start()
        # Its annotations and modifiers: what stands between it and the field, method, or statement before it.
        own_start = max(previous, m.start(group) - 1000)
        for boundary in _BOUNDARY.finditer(blank, own_start, m.start(group)):
            own_start = boundary.end()
        own = blank[own_start:m.start(group)]
        previous = m.end(group)
        marked = own_mark is not None and own_mark.search(own) is not None
        if depth and not marked:
            continue                                  # a parameter, a local variable, or another class inside this one
        if own_mark is not None and not marked or _NOT_SAVED.search(own) or _NOT_CARD_TYPE.match(blank, m.end(group)):
            continue
        columns = _COLUMN_NAME.findall(code[own_start:m.start(group)]) if "@" in own else []
        for name in re.finditer(r"\w+", m.group(group)):
            yield m.start(group) + name.start(), [name.group(0)] + columns


def _embedded_types(ctx: Context) -> Set[str]:
    """Classes whose fields become columns of another class's table (Room's `@Embedded val card: Card`)."""
    return {m.group(1) or m.group(2) for _path, _code, blank in _files_with(ctx, JVM, ("Embedded",))
            for m in _EMBEDDED.finditer(blank)}


# ---------------------------------------------------------------------------- SQL

# The name can be a literal, a template (`$TABLE`), or joined from pieces (`"CREATE TABLE " + TABLE + " (…"`).
_CREATE_TABLE = re.compile(r"(?i)\bcreate\s+table\s{1,20}(?:if\s+not\s+exists\s{1,20})?([^(;]{0,120}?)\s{0,20}\(")
_ADD_COLUMN = re.compile(r"(?i)\balter\s+table\s([^(;]{1,120}?)\sadd\s(?=([^;]{1,200}))")
_COLUMN = re.compile(r"(?i)(?<!\w)[`\"\[]?(\w+)[`\"\]}]?\)?\s{0,4}(?:\+\s{0,4}[\"'])?\s{0,4}(?<=[\s\"'])"
                     r"(?:text|n?varchar2?|n?char|character|clob|blob|string|(?:big|small|tiny)?int|integer|numeric|number|any)\b")


# Strings are matched too, so that `'--'` in one doesn't start a comment.
_SQL_COMMENT = re.compile(r"(?s)'[^']*'|--[^\n]*|/\*.*?(?:\*/|\Z)")


def _blanked(m: "re.Match[str]") -> str:
    return m.group(0) if m.group(0)[0] == "'" else re.sub(r"[^\n]", " ", m.group(0))


def _columns(code: str) -> Iterator[Tuple[int, str, str]]:
    """(offset, column, where) for each column of a table that the app creates or changes."""
    tables = list(_CREATE_TABLE.finditer(code))
    for m, following in zip(tables, [t.start() for t in tables[1:]] + [len(code)]):
        opened, last = m.end() - 1, min(m.end() + _TABLE_MAX, following)
        end = bracket_match(code, opened, "(", ")")
        if end >= last:                               # built in pieces, or not closed: this statement only
            stop = code.find(";", opened, last)
            end = stop if stop > 0 else min(last, len(code))
        yield from _columns_in(code, m.group(1), m.end(), end)
    for m in _ADD_COLUMN.finditer(code):
        yield from _columns_in(code, m.group(1), m.start(2), m.end(2))


def _columns_in(code: str, table: str, start: int, end: int) -> Iterator[Tuple[int, str, str]]:
    name = re.fullmatch(r"[`\"'\[]?(\w+)[`\"'\]]?", table.strip())
    where = f"in the table `{name.group(1)}`" if name else "in an SQL table"
    for c in _COLUMN.finditer(code, start, end):
        yield c.start(1), c.group(1), where


# ---------------------------------------------------------------------------- key-value stores and files

# Up to the opening parenthesis or, in Objective-C, the first argument.
_JVM_STORE = re.compile(r"\bput(?:String(?:Set)?|Int|Long)?\s*\(|\b(?:string|int|byteArray)PreferencesKey\s*\(|"
                        r"\b(?:MMKV\s*\.\s*\w+\s*\([^()\n]{0,60}\)|mmkv|Hawk)\s*\.\s*(?:encode|put\w{0,12})\s*\(|"
                        r"\bPaper\s*\.\s*book\s*\([^()\n]{0,60}\)\s*\.\s*write\s*\(")
_APPLE_STORE = re.compile(r"\b\w{0,40}(?:[dD]efaults|[kK]eychain)\w{0,20}(?:(?:\s*[?!])?\s*\.\s*(?!set\b|setValue\b)\w{1,40}(?:\([^()\n]{0,80}\))?){0,3}"
                          r"(?:\s*[?!])?\s*\.\s*(?:set|setValue)\s*\(|@(?:AppStorage|SceneStorage)\s*\(|"
                          r"\b(?:NSUserDefaults\s+\w{1,40}\s*\]|\w{0,40}[dD]efaults)\s+set(?:Object|Value)\s*:")
_DART_STORE = re.compile(r"(?:\b\w{0,40}(?:[pP]refs?|[pP]references)|\bgetInstance\s*\(\s*\)\s*\))(?:\s*[!?])?\s*\.\s*set(?:String(?:List)?|Int)\s*\(|"
                         r"\b\w{0,40}[sS]torage\s*(?:\(\s*\)\s*)?\.\s*write\s*\(|\b\w{0,40}[bB]ox\s*(?:\([^()\n]{0,60}\)\s*)?\.\s*(?:put|write)\s*\(")
_JS_STORE = re.compile(r"\b(?!sessionStorage)(?:SecureStore|\w{0,40}[sS]torage|mmkv|MMKV)\s*\.\s*(?:setItem|setItemAsync|set|setString\w{0,10})\s*\(|"
                       r"\bKeychain\s*\.\s*set(?:Generic|Internet)Password\s*\(")
_LITERAL_KEY = re.compile(r"@?([\"'`])([^\"'`\n]{1,60})\1")
_NAME = re.compile(r"[A-Za-z_][\w.]*")
_FOR_KEY = re.compile(r"\b(?:forKey|key)\s*:\s*")
_NO_VALUE = re.compile(r"\s*(?:null|nil|true|false|@?\"\"|''|R\.\w+\.\w+)\s*(?:[,)\]]|$|forKey)")

# A key written next to its value: `"cvv": x`, `"cvv" to x`, `put("cvv", x)`, `d["cvv"] = x`, `forKey: "cvv"`.
_KEY_AND_VALUE = re.compile(r"([\"'])([^\"'\n]{1,60})\1(?:\s*:(?!:)|\s+to\b|\s*\]\s*=(?!=))(?!\s*(?:null\b|nil\b|\"\"|''))|"
                            r"\(\s*([\"'])([^\"'\n]{1,60})\3\s*,(?!\s*(?:null\b|nil\b|\"\"|''))|\bforKey\s*:\s*@?(\")([^\"\n]{1,60})\"")
_FILE_NAME = re.compile(r"\b(?:File|FileWriter|FileOutputStream|openFileOutput|appendingPathComponent|appending)\s*\([^;\n\"]{0,120}\"([^\"\n]{1,60})\"")

# A variable that is given card data: `val o = mapOf("cvv" to cvv)`, `o.put("cvv", cvv)`, `d["cvv"] = cvv`.
_GIVEN = re.compile(r"\b([A-Za-z_]\w*)(?:(?:\s*\?)?\s*:\s*[\w<\[][\w.<>\[\]?:, ]{0,60}?)?\s*=(?![=>])|"
                    r"\b([A-Za-z_]\w*)(?:\s*[?!])?\s*\.\s*(?:put\w{0,12}|set\w{0,12}|add\w{0,12}|append\w{0,12}|write)\s*(?=\()|"
                    r"\b([A-Za-z_]\w*)\s*(?=\[[^\]\n]{1,60}\]\s*=(?!=))|\[\s*([A-Za-z_]\w*)\s+set(?:Object|Value)(?=\s*:)")
# The right-hand side holds the value itself: a name, a literal, or a call that packs it. `api.pay(cvv)` doesn't.
_PACKS = re.compile(r"\s*(?!\([^()\n]{0,200}\)\s*(?::[^=\n]{0,60})?=>)(?:try(?:\s*[!?])?\s+|await\s+|new\s+|return\s+)*(?:[\[{(\"'`@]|(?:mutable|hash|linked)?[mM]apOf\b|(?:mutable|array)?[lL]istOf\b|"
                    r"arrayOf\b|build(?:String|JsonObject|Map|List)\b|JSON\w*\b|[jJ]son\w*\b|[gG]son\b|NS\w*(?:Dictionary|String|Data)\b|String\b|Data\b|"
                    r"utf8\b|\w+(?:(?:\s*[?!]{1,2})?\s*\.\s*\w+(?:\(\s*\))?){0,4}(?:\s*\.\s*(?:toByteArray|encodeToByteArray|getBytes|data)\s*\([^()\n]{0,60}\))?\s*"
                    r"(?:[;+\n]|$)|"
                    # Swift: `guard let d = cvv.data(using: .utf8) else {`
                    r"\w+(?:\s*\.\s*\w+){0,4}\s*\.\s*data\s*\([^()\n]{0,60}\)\s*(?:else\b|\{|,))")

_Found = List[Tuple[str, str]]


def _in_text(code: str, blank: str, start: int, end: int, context: bool, kinds: Tuple[str, ...] = _FORBIDDEN) -> _Found:
    """The forbidden data written in code[start:end], as (name, what it is)."""
    text, readable = code[start:end], kinds is _NUMBER
    out = [(name, what) for name, what in carddata.logged(text, blank[start:end], context, encrypted=not readable) if what in kinds]
    for m in _KEY_AND_VALUE.finditer(text):
        name = m.group(2) or m.group(4) or m.group(6)
        what = _forbidden_text(name, context, kinds)
        if what and not (readable and _unreadable(re.split(r"[,;\n]", text[m.end():m.end() + 160])[0])):
            out.append((name, what))
    return out


def _unreadable(value: str) -> bool:
    """Is it masked, cut, hashed, or encrypted right there: `mask(pan)`, `card.last4`, `pan.takeLast(4)`?"""
    return carddata.is_masked(value) or carddata.is_cut(value)


# A variable that is passed on whole (`o`, `o.toString()`), not one other thing in it (`order.id`).
_WHOLE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\b(?!(?:\s*[?!])?\s*\.\s*(?!(?:to[A-Z]\w*|write\w*|encode\w*|getBytes|bytes|data|trim\w*|"
                    r"orEmpty|description|joined|joinToString)\b)\w)")


class _Variables:
    """The variables of one file that hold forbidden data, one step away from the value."""

    def __init__(self, path: str, code: str, blank: str, context: bool, kinds: Tuple[str, ...] = _FORBIDDEN) -> None:
        self.path, self.blank = path, blank
        self.given: Dict[str, List[Tuple[int, _Found]]] = {}
        needles = [m.start() for m in (_NUMBER_NEEDLE if kinds is _NUMBER else _NEEDLE).finditer(code)]
        done = count = 0
        for m in _GIVEN.finditer(blank):
            start = m.end()
            if start < done:
                continue
            i = bisect.bisect_left(needles, start)
            if i == len(needles) or count > _VARIABLES_MAX:
                break
            if needles[i] > start + _STATEMENT_MAX:
                continue
            if m.group(1) and not _PACKS.match(blank, start, start + _STATEMENT_MAX):
                continue
            end = _statement_end(blank, start)
            if needles[i] >= end:
                continue
            done, count = end, count + 1
            # From the bracket on, so that `d["cvv"] = x` shows its key.
            found = _in_text(code, blank, start, end, context, kinds)
            if found:
                self.given.setdefault(next(g for g in m.groups() if g), []).append((m.start(), found))

    def read_in(self, start: int, end: int) -> _Found:
        """What the variables named in blank[start:end] were given earlier in the same function."""
        if not self.given:
            return []
        for name in dict.fromkeys(_WHOLE.findall(self.blank[start:end])):
            for at, found in self.given.get(name, ()):
                if start - _FUNCTION_MAX < at < start and at >= _enclosing_function(self.blank, start, self.path)[0]:
                    return found
        return []


def _statement_end(blank: str, start: int) -> int:
    """The end of the statement at `start`: its line, or the bracket it opens there and closes later."""
    last = min(len(blank), start + _STATEMENT_MAX)
    m = re.compile(r"[\n;]").search(blank, start, last)
    end = m.start() if m else last
    opened = re.compile(r"[(\[{]").search(blank, start, end)
    if opened and m and m.group(0) == "\n":
        closer = {"(": ")", "[": "]", "{": "}"}[opened.group(0)]
        end = max(end, min(bracket_match(blank, opened.start(), opened.group(0), closer) + 1, last))
    return end


def _stores(path: str, code: str, blank: str, js: bool) -> Iterator[Tuple[int, int, int]]:
    """(offset, start, end of the arguments) of each write to preferences, a keychain, or another key-value store."""
    has_rows = "ContentValues" in blank
    regex = _JS_STORE if js else _JVM_STORE if path.endswith(JVM) else _APPLE_STORE if path.endswith(APPLE) else _DART_STORE
    done = 0
    for m in regex.finditer(blank):
        if m.start() < done:
            continue
        last = m.group(0)[-1]
        end = min(bracket_match(blank, m.end() - 1, "(", ")"), m.end() + _STATEMENT_MAX) if last == "(" else \
            _statement_end(blank, m.end())
        if m.group(0).startswith("put") and not (_is_prefs_editor(blank, m.start()) or has_rows and _on_content_values(blank, m.start())):
            continue
        done = end
        yield m.start(), m.end(), end


def _on_content_values(blank: str, at: int) -> bool:
    """Is the `put(` at `at` called on a ContentValues, the row that Android writes to a database?"""
    receiver = re.search(r"(\w+)\s*\??\.\s*$", blank[max(0, at - 60):at])
    before = blank[max(0, at - _FUNCTION_MAX):at]
    if receiver is None:
        return re.search(r"\bContentValues\s*\(\s*\d*\s*\)\s*\.\s*apply\s*\{[^{}]*$", before) is not None
    name = re.escape(receiver.group(1))
    return re.search(r"\bContentValues\s+" + name + r"\b|\b" + name + r"\s*(?::\s*ContentValues\b|=\s*(?:new\s+)?ContentValues\b)",
                     before) is not None


def _key_of(code: str, start: int, end: int) -> Tuple[int, str, bool]:
    """(offset, key, does the call only clear it?) of a key-value write whose arguments are code[start:end]."""
    named = _FOR_KEY.search(code, start, end)
    at = named.end() if named else re.compile(r"\s*").match(code, start).end()   # type: ignore[union-attr]
    literal = _LITERAL_KEY.match(code, at, end)
    name = None if literal else _NAME.match(code, at, end)
    comma = code.find(",", at, end)
    value = re.sub(r"^\s*value\s*:", "", code[start:end + 1]) if named else code[comma + 1:end + 1] if comma > 0 else ""
    found = literal.group(2) if literal else name.group(0) if name else ""
    return at, found, bool(value) and _NO_VALUE.match(value) is not None


def _in_files(path: str, code: str, blank: str, js: bool, variables: _Variables, context: bool,
              kinds: Tuple[str, ...] = _FORBIDDEN) -> Iterator[Tuple[int, _Found]]:
    done = 0
    for at, end in _js_file_writes(code, blank) if js else _file_writes(path, blank):
        if at < done:
            continue
        line_start = _line_span(blank, at)[0]
        statement = max(done, at - 300, line_start, *(blank.rfind(c, line_start, at) + 1 for c in ";{"))
        if "(" not in blank[at:at + 40].split(":")[0] and path.endswith(APPLE):
            end = min(end, _statement_end(blank, at))         # `[cvv writeToFile:path atomically:YES]`
        done = end
        if _NOT_A_FILE_WRITE.search(blank, statement, end):
            continue
        found = _in_text(code, blank, statement, at, context, kinds) + _in_text(code, blank, at, end, context, kinds) \
            or variables.read_in(statement, end)
        if not found:
            start = max(_enclosing_function(blank, at, path)[0], at - _FUNCTION_MAX)
            names = [name for m in _FILE_NAME.finditer(code, start, at) for name in m.groups()]
            found = [(name, what) for name in names for what in [_forbidden_text(name, context, kinds)] if what]
        if found:
            yield at, found


# ---------------------------------------------------------------------------- the iOS keychain, called directly

_KEYCHAIN_CALL = re.compile(r"\bSecItem(?:Add|Update)\s*\(")
_KEYCHAIN_CALLS_MAX, _KEYCHAIN_NAMES_MAX = 200, 8
# What the item is called: `kSecAttrAccount as String: "cvv"`, `query[kSecAttrAccount] = Keys.cvv`, `(__bridge id)kSecAttrAccount: @"cvv"`.
_KEYCHAIN_LABEL = re.compile(r"\bkSecAttr(?:Account|Service|Label|Generic)\b[^\n,:=\]]{0,40}(?::|\]\s*=(?!=))\s*"
                             r"(?:@?\"([^\"\n]{1,60})\"|([A-Za-z_][\w.]{0,80}))")


def _in_keychain(path: str, code: str, blank: str, variables: _Variables, context: bool) -> Iterator[Tuple[int, _Found]]:
    """(offset, what is saved) of each SecItemAdd or SecItemUpdate. Its item is often a dictionary built above the
    call, from a `data` variable built above that."""
    for m in islice(_KEYCHAIN_CALL.finditer(blank), _KEYCHAIN_CALLS_MAX):
        end = min(bracket_match(blank, m.end() - 1, "(", ")"), m.end() + _STATEMENT_MAX)
        first = max(_enclosing_function(blank, m.start(), path)[0], m.start() - _FUNCTION_MAX)
        parts = [(m.end(), end)]
        for name in islice(dict.fromkeys(_WHOLE.findall(blank[m.end():end])), _KEYCHAIN_NAMES_MAX):
            given = re.compile(rf"(?<![\w.]){name}\b(?:\s*:[^=\n]{{1,80}})?\s*=(?!=)|(?<![\w.]){name}\s*(?=\[)|"
                               rf"\[\s*{name}\s+set(?:Object|Value)\s*:|"
                               rf"(?<![\w.]){name}\s*\.\s*(?:setValue|setObject|updateValue)\s*\(")
            parts += [(g.end(), _statement_end(blank, g.end())) for g in given.finditer(blank, first, m.start())]
        for start, stop in parts:
            found = _in_text(code, blank, start, stop, context) or variables.read_in(start, stop) or [
                (label, what) for item in _KEYCHAIN_LABEL.finditer(code, start, stop)
                for label in [item.group(1) or item.group(2)] for what in [_forbidden_text(label, context)] if what]
            if found:
                yield m.start(), found
                break


# ---------------------------------------------------------------------------- XPL-050

_JS_REALM = re.compile(r"\bproperties\s*:\s*\{")
_JS_REALM_PROPERTY = re.compile(r"\b([A-Za-z_$][\w$]*)\s*:\s*(?:['\"](?:string|data|int)\??['\"]|\{\s*type\s*:)")
_JS_WATERMELON_COLUMN = re.compile(r"\bname\s*:\s*['\"](\w+)['\"]\s*,\s*type\s*:\s*['\"](?:string|number)['\"]")
_ATTRIBUTE = re.compile(r"<attribute\b([^>]{0,2000})>")


@detector("xpl_card_auth_data_saved")
def card_auth_data_saved(ctx: Context, rule: Rule) -> Iterable[Hit]:
    embedded = _embedded_types(ctx)

    def file_hits(path: str, code: str, blank: str) -> Iterator[Hit]:
        context, seen = _has_context(code, ctx.lower(path) or ""), set()     # type: ignore[var-annotated]
        js = not path.endswith(JVM + APPLE + DART)

        def report(at: int, name: str, what: Optional[str], where: str) -> Iterator[Hit]:
            line = ctx.line_of(code, at)
            if what and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, at, _message(what, name, where), blank)

        language = _JS_MODELS if js else _JVM_MODELS if path.endswith(JVM) else _APPLE_MODELS if path.endswith(APPLE) else _DART_MODELS
        for at, names in _saved_fields(code, blank, language, embedded):
            for name in names:
                yield from report(at, name, _forbidden(name, context), "in the app's database")
        if js and "realm" in code:
            done = 0
            for m in _JS_REALM.finditer(blank):
                start, end = max(m.end(), done), min(bracket_match(blank, m.end() - 1, "{", "}"), m.end() + 3000)
                done = max(done, end)
                for p in _JS_REALM_PROPERTY.finditer(code, start, max(end, start)):
                    yield from report(p.start(1), p.group(1), _forbidden(p.group(1), context), "in the app's database")
        if js and "watermelondb" in code:
            for p in _JS_WATERMELON_COLUMN.finditer(code):
                yield from report(p.start(1), p.group(1), _forbidden(p.group(1), context), "in the app's database")
        for at, column, where in _columns(code):
            yield from report(at, column, _forbidden(column, context), where)

        variables = _Variables(path, code, blank, context)
        for at, start, end in _stores(path, code, blank, js):
            if ctx.line_of(code, at) in seen and ctx.line_of(code, end) in seen:
                continue
            key_at, key, clears = _key_of(code, start, end)
            if clears:
                continue
            what = _forbidden_text(key, context)
            if what:
                yield from report(key_at, key, what, "under a key in the app's storage")
                continue
            for name, kind in (_in_text(code, blank, start, end, context) or variables.read_in(start, end))[:1]:
                yield from report(at, name, kind, "in the app's storage")
        for at, found in _in_files(path, code, blank, js, variables, context):
            yield from report(at, found[0][0], found[0][1], "to a file")
        if path.endswith(APPLE):
            for at, found in _in_keychain(path, code, blank, variables, context):
                yield from report(at, found[0][0], found[0][1], "in the keychain")

    for path, code, blank in _files_with(ctx, JVM + APPLE + DART, _NEEDLES):
        if scope_of(path) != "test" and not _test_file(ctx, path):
            yield from file_hits(path, code, blank)
    for path, code, blank in _js_sources(ctx, _NEEDLES):
        yield from file_hits(path, code, blank)
    for path in ctx.files(".sq", ".sqm", ".sql"):
        if scope_of(path) == "test":
            continue
        text = _SQL_COMMENT.sub(_blanked, ctx.text(path) or "")
        for at, column, where in _columns(text):
            what = _forbidden(column, _has_context(text, ctx.lower(path) or ""))
            if what:
                line = ctx.line_of(text, at)
                yield Hit(path, line, ctx.snippet(path, line), _message(what, column, where))
    for path in _current_core_data_models(ctx):
        text = ctx.text(path) or ""
        context = carddata.has_context(text, ctx.lower(path) or "")
        for a in _ATTRIBUTE.finditer(text):
            name = re.search(r"\bname=\"([^\"]+)\"", a.group(1))
            what = _forbidden(name.group(1), context) if name else None
            if name and what:
                line = ctx.line_of(text, a.start())
                yield Hit(path, line, ctx.snippet(path, line), _message(what, name.group(1), "in the app's database"))


# ---------------------------------------------------------------------------- XPL-051

_NUMBER_NEEDLES = ("ardNo", "ardno", "ardNum", "ardnum", "ard_n", "ard_N", "ARD_N", "ARDN", "rimaryAccountN", "rimary_account_n",
                   "pan", "Pan", "PAN")
_NUMBER_NEEDLE = re.compile(r"(?i:card_?n(?:o|um)|primary_?account_?n)|(?<![A-Za-z])pan(?![a-z])|Pan(?![a-z])|PAN(?![A-Z])")
# `pan` held as text next to a payment card is the card's number, not a gesture or a mixer's position. In India, a
# PAN is also a tax number, printed on a "PAN card".
_PAN_IS_TEXT = re.compile(r"\bpan\s*:\s*String\b|\bString\??\s+pan\b|\bNSString\s*\*\s*pan\b|\bpan\s*:\s*string\b")
_PAYMENT_CARD = re.compile(r"(?i)(?:credit|debit|payment|bank)[_ ]?card|card_?holder|card_?(?:expiry|brand|scheme|token|details)|"
                           r"\bluhn|\"(?:[^\"\n]{0,60}[^a-z\"\n])?(?<!pan[ _-])card[^\"\n]{0,60}\"")
_TAX_NUMBER = re.compile(r"(?i)aadhaa?r|income.?tax|\bgst(?:in)?\b|pan[ _-]?card|\bkyc")
# A store that encrypts what it is given: by its own name, or because the file creates one with a key. Another kind of
# encryption in the file says nothing about this store, so elsewhere only the saving function counts.
_ENCRYPTED_STORE = re.compile(r"(?i)encrypt|secure|crypt|keychain|keystore|vault|\bhawk\b")
_CREATES_ENCRYPTED = re.compile(r"\bEncryptedSharedPreferences\b|\bcryptKey\b|\bencryption(?:Key|Cipher)\b|\bHiveAesCipher\b|"
                                r"\bAeadSerializer\b")
_ENCRYPTS = re.compile(r"(?i)(?<!un)encrypt|\baead\b|\bcipher\b|\bdoFinal\b")
_COUNTS = re.compile(r"(?:put|set|int)Int|int")


def _number_context(code: str, low: str) -> bool:
    return _has_context(code, low) or _PAN_IS_TEXT.search(code) is not None and _PAYMENT_CARD.search(code) is not None \
        and _TAX_NUMBER.search(code) is None


@detector("xpl_card_number_saved")
def card_number_saved(ctx: Context, rule: Rule) -> Iterable[Hit]:
    def file_hits(path: str, code: str, blank: str) -> Iterator[Hit]:
        if not _NUMBER_NEEDLE.search(code):
            return
        context, seen = _number_context(code, ctx.lower(path) or ""), set()     # type: ignore[var-annotated]
        js = not path.endswith(JVM + APPLE + DART)

        def report(at: int, name: str, where: str) -> Iterator[Hit]:
            line = ctx.line_of(code, at)
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, at, f"A full card number (`{name}`) is saved {where} without encryption. Confirm "
                              "what the value holds: keep only the last four digits, or the provider's token.", blank)

        variables = _Variables(path, code, blank, context, _NUMBER)
        for at, start, end in () if _CREATES_ENCRYPTED.search(blank) else _stores(path, code, blank, js):
            line_start = max(_line_span(blank, at)[0], at - 300)
            if _ENCRYPTED_STORE.search(blank, line_start, start) or _COUNTS.match(blank, at) \
                    or path.endswith(DART) and _is_secure_storage(blank, at, start) \
                    or path.endswith(JVM) and "ContentValues" in blank and _on_content_values(blank, at):
                continue
            key_at, key, clears = _key_of(code, start, end)
            if clears or _unreadable(blank[start:end]):
                continue
            first = max(_enclosing_function(blank, at, path)[0], at - _FUNCTION_MAX)
            if _ENCRYPTS.search(blank, first, end):
                continue
            if _forbidden_text(key, context, _NUMBER):
                yield from report(key_at, key, "in the app's storage")
                continue
            for name, _what in (_in_text(code, blank, start, end, context, _NUMBER) or variables.read_in(start, end))[:1]:
                yield from report(at, name, "in the app's storage")
        for at, found in _in_files(path, code, blank, js, variables, context, _NUMBER):
            first, last, _head = _enclosing_function(blank, at, path)
            if not _FILE_PROTECTED.search(blank, max(first, at - _FUNCTION_MAX), min(last, at + _STATEMENT_MAX)):
                yield from report(at, found[0][0], "to a file")

    for path, code, blank in _files_with(ctx, JVM + APPLE + DART, _NUMBER_NEEDLES):
        if scope_of(path) != "test" and not _test_file(ctx, path):
            yield from file_hits(path, code, blank)
    for path, code, blank in _js_sources(ctx, _NUMBER_NEEDLES):
        yield from file_hits(path, code, blank)


def _is_secure_storage(blank: str, at: int, end: int) -> bool:
    """`storage.write(` is flutter_secure_storage's, unless the file uses get_storage, which writes a plain file."""
    return re.search(r"[sS]torage\b[^\n]{0,20}\.\s*write", blank[at:end]) is not None and "GetStorage" not in blank
