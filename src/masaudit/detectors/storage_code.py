# SPDX-License-Identifier: Apache-2.0
"""What the storage rules share: finding writes to files, preferences editors, and Core Data models."""

from __future__ import annotations

import bisect
import re
from typing import Dict, Iterator, List, Tuple

from masaudit import safety
from masaudit.context import Context
from masaudit.detectors.cross_code import JVM, _enclosing_function
from masaudit.textscan import bracket_match, text_memo

_EDIT_BLOCK = re.compile(r"\bedit\s*(?:\([^(){}]*\))?\s*\{")
_BUNDLE_RECEIVER = re.compile(r"^(?:outState|savedInstanceState|arguments|args|bundle|extras|result|intent|data|b|"
                              r"options|values|contentValues|cv|state|out)$", re.IGNORECASE)


class _Statements:
    """Where _is_prefs_editor's statement starts, for many offsets in one text. Walking back to the last
    `;`, `{`, or `}` and over the lines of a chain, and copying the text before each line to strip it, cost
    a pass over the file per call; this indexes the same facts once."""

    def __init__(self, blank: str):
        self.marks = [m.start() for m in re.finditer(r"[;{}]", blank)]
        self.newlines = [m.start() for m in re.finditer(r"\n", blank)]
        # For newline k: the last non-whitespace character before it ends with `.`, `(`, or `,` (the
        # walk's `blank[:nl].rstrip().endswith(...)`), and the walk passes it from the line below.
        self.prev_ends: List[bool] = []
        self.passes: List[bool] = []
        last = ""
        for k, nl in enumerate(self.newlines):
            seg = blank[(self.newlines[k - 1] if k else 0):nl].rstrip()
            if seg:
                last = seg[-1]
            self.prev_ends.append(last in (".", "(", ","))
            line_end = self.newlines[k + 1] if k + 1 < len(self.newlines) else len(blank)
            self.passes.append(blank[nl:line_end].lstrip().startswith(".") or self.prev_ends[k])
        # For newline k: the last newline at or before it that the walk stops at, or -1.
        self.stop: List[int] = []
        for k, passes in enumerate(self.passes):
            self.stop.append(self.stop[k - 1] if passes and k else (-1 if passes else k))

    def start(self, blank: str, idx: int) -> int:
        k = bisect.bisect_left(self.marks, idx) - 1
        stmt_start = self.marks[k] if k >= 0 else -1
        k = bisect.bisect_left(self.newlines, idx) - 1             # the newline before idx
        if k < 0 or self.newlines[k] <= stmt_start:
            return stmt_start
        nl = self.newlines[k]
        if not (blank[nl:idx].lstrip().startswith(".") or self.prev_ends[k]):
            return max(stmt_start, nl)
        k = self.stop[k - 1] if k else -1                           # walk on over whole lines
        return max(stmt_start, self.newlines[k]) if k >= 0 else stmt_start


# Recent texts _is_prefs_editor was asked about: [text, _Statements once asked twice].
_STATEMENTS: List[list] = []


_HARD = re.compile(r"[^\w\s?.!]")


def _chain_facts(blank: str, start: int, idx: int) -> Tuple[bool, str, bool]:
    """For the call chain blank[start:idx] before a `.putString(`: (it calls `.edit()`, the receiver's name,
    the chain is empty or `this`/`it` once a trailing `?.` is dropped). A chain of thousands of
    continuation lines made each of these a pass over the whole chain per call. For a long chain they
    are read from its tail after the last character no receiver can contain (so the receiver and the
    dropped `?.` lie after it, and the chain isn't empty), and `.edit()` from the file's matches (the
    pattern has no anchors, and two matches can't overlap)."""
    if idx - start > 4096:
        hard = next((j for j in range(idx - 1, idx - 4097, -1) if _HARD.match(blank, j)), None)
        if hard is not None:
            edits = text_memo(blank, ("edit_calls",), lambda: [
                (e.start(), e.end()) for e in re.finditer(r"\.\s*edit\s*\(\s*\)", blank)])
            k = bisect.bisect_left(edits, (start, -1))
            tail = re.sub(r"\s*\??\s*\.\s*$", "", blank[hard:idx])
            recv = re.search(r"(\w+)\s*(?:!!)?\s*$", tail)
            return k < len(edits) and edits[k][1] <= idx, recv.group(1) if recv else "", False
    chain = blank[start:idx]
    has_edit = bool(re.search(r"\.\s*edit\s*\(\s*\)", chain))
    chain = re.sub(r"\s*\??\s*\.\s*$", "", chain)
    recv = re.search(r"(\w+)\s*(?:!!)?\s*$", chain)
    return has_edit, recv.group(1) if recv else "", not chain.strip() or chain.strip() in ("this", "it")


def _statement_start(blank: str, idx: int) -> int:
    """The offset before the statement holding the `.putString(` at idx (see _is_prefs_editor)."""
    if 0 <= idx <= len(blank):
        for entry in _STATEMENTS:
            if entry[0] is blank:
                if entry[1] is None:
                    entry[1] = _Statements(blank)
                return entry[1].start(blank, idx)
        _STATEMENTS.insert(0, [blank, None])
        del _STATEMENTS[4:]
    stmt_start = max(blank.rfind(";", 0, idx), blank.rfind("{", 0, idx), blank.rfind("}", 0, idx))
    j = idx
    while True:          # walk back over a chain split across lines (`prefs.edit()\n  .putString(`)
        nl = blank.rfind("\n", 0, j)
        if nl == -1 or nl <= stmt_start:
            break
        prev = blank[:nl].rstrip()
        if blank[nl:j].lstrip().startswith(".") or prev.endswith((".", "(", ",")):
            j = nl
            continue
        stmt_start = max(stmt_start, nl)
        break
    return stmt_start


def _is_prefs_editor(blank: str, idx: int) -> bool:
    """Is the `.putString(` at idx called on a SharedPreferences.Editor (not a Bundle or an Intent)?"""
    stmt_start = _statement_start(blank, idx)
    has_edit, name, bare = _chain_facts(blank, stmt_start + 1, idx)
    if has_edit:
        return True
    if name and _BUNDLE_RECEIVER.match(name):
        return False
    paren = blank.find("(", idx)
    if paren < 0:
        return False
    close = bracket_match(blank, paren, "(", ")")
    if re.match(r"\s*\.\s*(?:apply|commit)\s*\(\s*\)", blank[close + 1:close + 80]):
        return True
    if name:
        decl = text_memo(blank, ("editor", name), lambda: re.search(
            r"(?:\bEditor\s+" + re.escape(name) + r"\b|\b" + re.escape(name) +
            r"\s*(?::\s*(?:SharedPreferences\.)?Editor\??)?\s*=\s*[\w.()?!\s]*\.edit\s*\(\s*\))", blank))
        if decl:
            return True
    if bare:
        for m in _EDIT_BLOCK.finditer(blank, max(0, idx - 3000), idx):
            if bracket_match(blank, m.end() - 1, "{", "}") > idx:
                prefix = blank[max(0, m.start() - 120):m.start()]
                return not re.search(r"\b(?:Bundle|Intent|ContentValues)\s*\(", prefix)
    return False


def _current_core_data_models(ctx: Context) -> List[str]:
    """The `contents` file of each Core Data model, newest version only: `Model 10.xcdatamodel` over
    `Model 9.xcdatamodel` over `Model.xcdatamodel` (old versions stay in the bundle for migration)."""
    newest: Dict[str, Tuple[int, str]] = {}
    for path in ctx.files(name="contents"):
        parts = path.split("/")
        if len(parts) < 2 or not parts[-2].endswith(".xcdatamodel"):
            continue
        group = "/".join(parts[:-2])
        num = re.search(r"(\d+)\.xcdatamodel$", parts[-2])
        rank = (safety.small_int(num.group(1)) or 1) if num else 1
        if group not in newest or rank > newest[group][0]:
            newest[group] = (rank, path)
    return [p for _r, p in newest.values()]


# Opening a file for writing in the JVM; the writes that follow go to that file.
_JVM_FILE_OPEN = re.compile(r"\b(?:FileWriter|FileOutputStream|PrintWriter|BufferedWriter|OutputStreamWriter|"
                            r"RandomAccessFile)\s*\(|\bopenFileOutput\s*\(")
_JVM_FILE_WRITE = re.compile(r"\.\s*(?:write|append|print|println)\s*\(|\.\s*(?:writeText|writeBytes|appendText)\s*\(|"
                             r"\bFiles\s*\.\s*(?:write|writeString)\s*\(")
# Kotlin and java.nio writes that name their file themselves: `File(dir, "x").writeText(token)`.
_JVM_DIRECT_WRITE = re.compile(r"\.\s*(?:writeText|writeBytes|appendText)\s*\(|\bFiles\s*\.\s*(?:write|writeString)\s*\(")
# Apple: a plist, data, or string written to a path; Yap and Couchbase documents; cookies.
_APPLE_FILE_WRITE = re.compile(r"\.\s*write\s*\(\s*to(?:File)?\s*:|\bwriteToFile\s*:|\bwriteToURL\s*:|"
                               r"\bcreateFile\s*\(\s*atPath\s*:|\bputProperties\s*\(|\bHTTPCookie\s*\(\s*properties\s*:|"
                               r"\bsetObject\s*\([^;\n]{0,120}\binCollection\s*:")
_DART_FILE_WRITE = re.compile(r"\.\s*writeAs(?:String|Bytes)(?:Sync)?\s*\(")
# The value is protected first, or the "secret" is about it rather than it.
_FILE_PROTECTED = re.compile(r"(?i)encrypt|cipher|\bseal|aead|tink|EncryptedFile|keystore|keychain|hash|digest|sha\d|"
                             r"\bmac\b|wrap")
_NOT_A_FILE_WRITE = re.compile(r"UserDefaults|SharedPreferences|\bprefs?\b|\bLog\b|\bSystem\s*\.\s*out|\bresponse\b|"
                               r"\bsocket\b|\bhttp|\bconnection\b|\boutputStream\s*\(\s*\)|\bconsole\b")


def _file_writes(path: str, blank: str) -> Iterator[Tuple[int, int]]:
    """(start, end) of each call that writes to a file, at most 600 characters of it."""
    if path.endswith(JVM):
        if not (_JVM_FILE_OPEN.search(blank) or _JVM_DIRECT_WRITE.search(blank)):
            return
        regex = _JVM_FILE_WRITE
    else:
        regex = _DART_FILE_WRITE if path.endswith(".dart") else _APPLE_FILE_WRITE
    done = 0
    for m in regex.finditer(blank):
        if m.start() < done:
            continue                          # inside the arguments of the write before it
        if path.endswith(JVM) and not re.search(r"writeText|writeBytes|appendText|Files", m.group(0)):
            start = _enclosing_function(blank, m.start(), path)[0]
            if not _JVM_FILE_OPEN.search(blank, max(start, m.start() - 3000), m.start()):
                continue                      # a write to something other than a file opened here
        open_paren = blank.find("(", m.start())
        call_end = bracket_match(blank, open_paren, "(", ")") if open_paren >= 0 else m.end()
        done = min(call_end, m.start() + 600)
        yield m.start(), done


_JS_FILE_WRITE = re.compile(r"\b(?:RNFS|FileSystem|RNFetchBlob\s*\.\s*fs|ReactNativeBlobUtil\s*\.\s*fs|fs)\s*\.\s*"
                            r"(writeFile|appendFile|writeAsStringAsync|write)\s*\(|\bnew\s+File\s*\([^)]{0,200}\)\s*\.\s*"
                            r"(write)\s*\(")


def _js_file_writes(code: str, blank: str) -> Iterator[Tuple[int, int]]:
    """(opening parenthesis, end) of each call that writes to a file with an RN file library."""
    if not any(mod in code for mod in ("react-native-fs", "expo-file-system", "rn-fetch-blob",
                                       "react-native-blob-util")):
        return
    for m in _JS_FILE_WRITE.finditer(blank):
        paren = blank.find("(", m.end() - 1)
        end = bracket_match(blank, paren, "(", ")")
        if end - paren <= 2000:
            yield paren, end
