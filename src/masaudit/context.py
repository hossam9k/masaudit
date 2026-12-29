# SPDX-License-Identifier: Apache-2.0
"""What a detector works with: the project it reads (Context), what it reports (Hit), and how it registers.

Detectors import this and the text helpers, never the engine that runs them.
"""

from __future__ import annotations

import bisect
import hashlib
import os
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from masaudit import config, lexer, safety
from masaudit.model import Profile, Project, Rule


@dataclass
class Hit:
    path: str
    line: int = 0
    snippet: str = ""
    message: str = ""
    scope: str = ""          # set by a detector that knows better than the path (e.g. "debug" under #if DEBUG)
    acknowledged: str = ""   # how the source marks it intentional, e.g. "tools:ignore=AcceptsUserCertificates"
    severity: str = ""       # this hit's own severity when it differs from the rule's (e.g. a same-org action)


DetectorFn = Callable[["Context", Rule], Iterable[Hit]]
DETECTORS: Dict[str, DetectorFn] = {}


def detector(rule_id: str) -> Callable[[DetectorFn], DetectorFn]:
    def register(fn: DetectorFn) -> DetectorFn:
        if rule_id in DETECTORS:
            raise ValueError(f"detector for {rule_id} registered twice")
        DETECTORS[rule_id] = fn
        return fn

    return register


# Non-ASCII characters an IGNORECASE regex matches to an ASCII letter although str.lower() maps them elsewhere
# (checked over every code point on Python 3.9 and 3.14). Context.lower() folds them before lower-casing.
_FOLD_TO_ASCII = {0x130: "i", 0x131: "i", 0x17F: "s"}


class Context:
    """What a detector can see. Caches file reads; never touches files outside the root."""

    def __init__(self, project: Project, profile: Optional[Profile] = None):
        self.project = project
        self.root = project.root
        self.profile = profile
        self.current_rule: Optional[str] = None
        self._text: Dict[str, Optional[str]] = {}
        self._stripped: Dict[tuple, str] = {}
        self._previews: Dict[str, List[Tuple[int, int]]] = {}
        self._lower: Dict[str, str] = {}
        self._listing: Dict[tuple, List[str]] = {}
        self._all_names: Optional[tuple] = None
        self.names_complete = True          # set by all_names(): False when the name listing hit its cap
        self._listing_of: Optional[tuple] = None
        self._scanned_set: Set[str] = set()
        self._scanned_of: Optional[tuple] = None
        self._lines: Dict[str, List[str]] = {}
        # id(text) -> (text, offsets of its newlines once a second lookup asks for them); a few recent texts.
        self._newlines: "OrderedDict[int, tuple]" = OrderedDict()
        self._facts: Dict[object, Any] = {}

    def memo(self, key: object, make: Callable[..., Any]) -> Any:
        """make(), computed once per scan: several rules ask for the same fact about the project."""
        if key not in self._facts:
            self._facts[key] = make()
        return self._facts[key]

    def all_names(self, links: bool = False, excluded: bool = False) -> List[str]:
        """Every file in the project, not only the scanned types: names, never contents (safety.walk_names).
        Symbolic links are left out unless `links`. The config's `exclude` globs apply unless `excluded`:
        a rule that reports a file honors them; one that only asks whether a file exists (a lockfile, a
        privacy manifest) shouldn't report it missing because its folder isn't scanned."""
        if self._all_names is None:
            names, linked, complete = safety.walk_names(self.root)
            self.names_complete = complete
            if not complete:
                self.note_unknown(f"The file listing stopped after {safety.MAX_FILES:,} names, so rules that look "
                                  "for a file by name (keystores, keys, lockfiles, privacy manifests) saw only part "
                                  "of the project.")
            exclude = self.project.exclude
            kept = [n for n in names if not config.is_excluded(n, exclude)] if exclude else names
            self._all_names = (names, kept, linked)
        names, kept, linked = self._all_names
        out = names if excluded else kept
        return out if links else [n for n in out if n not in linked]

    def files(self, *suffixes: str, name: Optional[str] = None) -> List[str]:
        # Detectors ask for the same few listings hundreds of times; filter the project once per listing.
        # The cache is dropped if the project's file list is replaced or grows.
        files = self.project.files
        if self._listing_of != (id(files), len(files)):
            self._listing = {}
            self._listing_of = (id(files), len(files))
        key = (suffixes, name)
        cached = self._listing.get(key)
        if cached is None:
            cached = []
            for f in files:
                base = f.rsplit("/", 1)[-1]
                if name is not None and base != name:
                    continue
                if suffixes and not f.endswith(suffixes):
                    continue
                cached.append(f)
            self._listing[key] = cached
        return list(cached)

    def _scanned(self) -> Set[str]:
        files = self.project.files
        if self._scanned_of != (id(files), len(files)):
            self._scanned_set = set(files)
            self._scanned_of = (id(files), len(files))
        return self._scanned_set

    def lower(self, path: str) -> Optional[str]:
        """The file text lower-cased for case-insensitive substring prefilters, with the three characters
        that a case-insensitive regex matches to an ASCII letter but str.lower() doesn't map to one
        (U+0130 and U+0131 match `i`, U+017F matches `s`) folded first. So a lower-case ASCII needle that
        an `(?i)` pattern's match must contain is always found in it."""
        if path not in self._lower:
            text = self.text(path)
            if text is None:
                return None
            if not text.isascii() and ("\u0130" in text or "\u0131" in text or "\u017f" in text):
                text = text.translate(_FOLD_TO_ASCII)
            self._lower[path] = text.lower()
        return self._lower[path]

    def text(self, path: str) -> Optional[str]:
        if path not in self._text:
            text, why = safety.read_text_why(self.root, path)
            # A scanned file that turns out unreadable (binary content under a source file's name) is listed
            # as not scanned. Files rules open by name (a keystore) aren't scanned types, so they don't count.
            if text is None and why and path in self._scanned():
                self.project.skipped.append((path, why))
            # Detectors see one line ending. Files committed with CRLF (common from Windows) would
            # otherwise leave a `\r` before every `$` in a pattern.
            if text is not None and "\r" in text:
                text = text.replace("\r\n", "\n").replace("\r", "\n")
            self._text[path] = text
        return self._text[path]

    def code(self, path: str, keep_strings: bool = True) -> Optional[str]:
        """File text with comments blanked (and optionally string contents blanked)."""
        key = (path, keep_strings)
        if key not in self._stripped:
            text = self.text(path)
            if text is None:
                return None
            lang = lexer.LANG_BY_SUFFIX.get(os.path.splitext(path)[1])
            self._stripped[key] = lexer.strip(text, lang, keep_strings) if lang else text
        return self._stripped[key]

    def line_of(self, text: str, index: int) -> int:
        # Counting newlines from the start is a pass over the text per call: a file with thousands of hits
        # made that quadratic. From the second call on the same long text, its newline offsets are kept
        # and a binary search gives the same count.
        if len(text) < 8192 or not 0 <= index <= len(text):
            return text.count("\n", 0, index) + 1
        key = id(text)
        entry = self._newlines.get(key)
        if entry is None or entry[0] is not text:
            self._newlines[key] = (text, None)
            if len(self._newlines) > 8:
                self._newlines.popitem(last=False)
            return text.count("\n", 0, index) + 1
        offsets = entry[1]
        if offsets is None:
            offsets = []
            i = text.find("\n")
            while i >= 0:
                offsets.append(i)
                i = text.find("\n", i + 1)
            self._newlines[key] = (text, offsets)
        self._newlines.move_to_end(key)
        return bisect.bisect_left(offsets, index) + 1

    def snippet(self, path: str, line: int) -> str:
        lines = self._lines.get(path)
        if lines is None:
            lines = self._lines[path] = safety.lines(self.text(path) or "")   # once per file, not per hit
        if 1 <= line <= len(lines):
            return safety.mask(lines[line - 1])
        return ""

    def hidden_part(self, path: str, line: int, snippet: str) -> str:
        """What a fingerprint needs to tell two lines apart when their snippets look the same because a secret is
        masked or the line is cut: 4 hex digits of the raw line's hash. That is enough to notice a change, and too
        little to confirm a guessed password from a published report."""
        if safety.MASKED not in snippet and len(snippet) < safety.SNIPPET_MAX:
            return ""
        lines = self._lines.get(path) or safety.lines(self.text(path) or "")
        if not 1 <= line <= len(lines):
            return ""
        return hashlib.sha256(lines[line - 1].strip().encode("utf-8", "surrogatepass")).hexdigest()[:4]

    def note_unknown(self, message: str) -> None:
        """Record something the scanner couldn't decide. The current rule is then never reported
        as "checked and held"; the report lists it under residual risk instead."""
        if message not in self.project.unknowns:
            self.project.unknowns.append(message)
        if self.current_rule and self.current_rule not in self.project.undecided:
            self.project.undecided[self.current_rule] = message
