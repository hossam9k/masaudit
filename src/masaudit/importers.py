# SPDX-License-Identifier: Apache-2.0
"""Import SARIF from other scanners (Android Lint, mobsfscan, Semgrep, zizmor, osv-scanner).

Known rule IDs map to the matching masaudit rule when one exists, so the advice, book link,
and calibration are masaudit's. Anything else becomes an "imported" finding whose severity
comes from the source tool's level; it is calibrated like every other finding. Text from the
SARIF file is untrusted: it is masked, shortened to one line, and never executed.
"""

from __future__ import annotations

import functools
import json
import os
import posixpath
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from masaudit import safety
from masaudit.detect import scope_of
from masaudit.model import Finding, Location, Rule

MAX_SARIF_BYTES = 50 * 1024 * 1024
MAX_RESULTS = 20000


class SarifImportError(Exception):
    pass


# external id (lowercase) -> (platform, masaudit id, title regex fallback)
# Every entry names its rule explicitly: a title regex alone once matched "backup" to the backup-pin
# rule. Tool checks with no masaudit equivalent (e.g. Lint's SetJavaScriptEnabled) stay unmapped and
# are imported as the tool's own finding.
MAPPING: Dict[str, Tuple[str, Optional[str], str]] = {
    # Android Lint
    "trustallx509trustmanager": ("android", "AND-005", r"trust ?manager"),
    "badhostnameverifier": ("android", "AND-005", r"hostname"),
    "hardcodeddebugmode": ("android", "AND-002", r"debuggable"),
    "mutableimplicitpendingintent": ("android", "AND-018", r"pending ?intent"),
    "exportedcontentprovider": ("android", "AND-015", r"exported component"),
    "exportedservice": ("android", "AND-015", r"exported component"),
    "allowbackup": ("android", "AND-021", r"^backup is on"),
    "insecurebaseconfiguration": ("android", "AND-001", r"cleartext|plain http"),
    "unsafeintentlaunch": ("android", "AND-017", r"intent it received"),
    # zizmor
    "unpinned-uses": ("ci", "CI-001", r"commit sha"),
    "excessive-permissions": ("ci", "CI-002", r"token permissions"),
    "artipacked": ("ci", "CI-005", r"token on disk"),
    "template-injection": ("ci", "CI-004", r"pasted into a run script"),
    "dangerous-triggers": ("ci", "CI-003", r"pull_request_target"),
}

LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}

TOOL_KEYS = [
    ("android lint", "android-lint", "android"),
    ("lint", "android-lint", "android"),
    ("mobsfscan", "mobsfscan", "cross"),
    ("semgrep", "semgrep", "cross"),
    ("zizmor", "zizmor", "ci"),
    ("osv-scanner", "osv-scanner", "cross"),
]

# Advice for a tool whose results never map to a masaudit rule: the book section, why it matters, and a fix
# when the tool's own help text has none. osv-scanner reports known vulnerabilities in the versions a lockfile
# pins, which masaudit doesn't look up itself: it never uses the network.
TOOL_ADVICE: Dict[str, Tuple[str, str, str]] = {
    "osv-scanner": ("§15.4",
                    "A dependency at the version this lockfile pins has a published vulnerability. Attackers "
                    "search apps for libraries with known flaws, because the exploit is already written.",
                    "Upgrade the package to a version the advisory lists as fixed, regenerate the lockfile, and "
                    "rebuild the app."),
}

_MD_LINK = re.compile(r"!?\[([^\]\n]{0,200})\]\(([^)\s]{0,300})\)")


def _plain(markdown: str) -> str:
    """Markdown help text as plain words: `[text](url)` becomes `text (url)`, and emphasis, headings, and code
    marks go. The report still escapes the result; this only keeps it readable."""
    s = _MD_LINK.sub(lambda m: f"{m.group(1)} ({m.group(2)})" if m.group(2) else m.group(1), markdown)
    s = re.sub(r"(?m)^\s{0,3}#{1,6}\s+", "", s)
    s = re.sub(r"(\*\*|__|`+)", "", s)
    return s


def _one_line(text: object, limit: int = 240) -> str:
    s = safety.clean_text(str(text or ""))
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return safety.mask(s)[:limit]


def _driver(run: dict) -> dict:
    """run.tool.driver, or {} when the imported file has something else there."""
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    return driver if isinstance(driver, dict) else {}


def _tool_of(run: dict) -> Tuple[str, str, str]:
    driver = _driver(run)
    name = _one_line(driver.get("name"), 80) or "unknown"
    low = name.lower()
    for needle, key, platform in TOOL_KEYS:
        if needle in low:
            return name, key, platform
    key = re.sub(r"[^a-z0-9]+", "-", low).strip("-") or "unknown"
    return name, key, "cross"


def _normalize_id(rule_id: str) -> str:
    rid = rule_id.strip()
    if rid.lower().startswith("zizmor/"):
        rid = rid[len("zizmor/"):]
    return rid.lower()


def _find_rule(ext_id: str, rules: List[Rule]) -> Optional[Rule]:
    entry = MAPPING.get(_normalize_id(ext_id))
    if entry is None:
        return None
    platform, explicit, title_re = entry
    live = [r for r in rules if not r.retired and r.platform == platform]
    if explicit:
        for r in live:
            if r.id == explicit:
                return r
    pattern = re.compile(title_re, re.IGNORECASE)
    for r in live:
        if pattern.search(r.title):
            return r
    return None


def _book() -> Tuple[str, str]:
    try:
        from masaudit.engine import rules_data

        sections = json.loads(rules_data("_book_sections.json").decode("utf-8"))
        return "Chapter 23", sections.get("Chapter 23", "")
    except Exception:  # pragma: no cover - packaging problem; fall back to the book root
        from masaudit import BOOK_URL

        return "Chapter 23", BOOK_URL


@functools.lru_cache(maxsize=32)
def _book_section(section: str) -> str:
    """The book link for a section such as "§15.4", or "" when the shipped section list doesn't have it."""
    try:
        from masaudit.engine import rules_data

        return str(json.loads(rules_data("_book_sections.json").decode("utf-8")).get(section, ""))
    except Exception:  # pragma: no cover - packaging problem
        return ""


@functools.lru_cache(maxsize=8)
def _root_forms(root: str) -> Tuple[str, ...]:
    """The scanned folder as given and with its links resolved (macOS /tmp is /private/tmp)."""
    return tuple(dict.fromkeys((os.path.normpath(os.path.abspath(root)), os.path.realpath(root))))


def _rel_path(uri: str, base: Optional[str], root: str) -> Optional[str]:
    """The result's file, relative to `root`; None when it lies outside `root` (another checkout, a build
    machine's absolute path), which would otherwise be reported as if it were part of this project. A
    relative URI under a base outside `root` (%SRCROOT% on the machine that ran the tool) is read as
    relative to `root`."""
    if base and not urlparse(uri).scheme:
        joined = _rel_path(base.rstrip("/") + "/" + uri, None, root)
        return joined if joined is not None else _rel_path(uri, None, root)
    parsed = urlparse(uri)
    drive = len(parsed.scheme) == 1                        # C:/src/a.kt or C:\\src\\a.kt
    if parsed.scheme == "file" or (not parsed.scheme and uri.startswith("/")) or drive:
        if drive and os.name != "nt":
            return None
        local = unquote(uri if drive else parsed.path)
        if os.name == "nt" and re.match(r"^/[A-Za-z]:", local):
            local = local[1:]
        # By name first: a path that isn't under the folder (as given, or with its links resolved) is outside,
        # with no file-system lookup. Resolving every result's path cost a lookup per result, which is slow
        # for another machine's paths (`/home/runner/...` is an automount on macOS).
        local_abs = os.path.normpath(os.path.abspath(local))
        if not any(local_abs == r or local_abs.startswith(r + os.sep) for r in _root_forms(root)):
            return None
        root_real = os.path.realpath(root)
        local_real = os.path.realpath(local_abs)    # inside by name: its links must not lead out
        if local_real == root_real or local_real.startswith(root_real + os.sep):
            return os.path.relpath(local_real, root_real).replace(os.sep, "/")
        return None
    if parsed.scheme:
        return _one_line(uri, 300)
    path = unquote(uri).replace("\\", "/")
    path = posixpath.normpath(path) if path else path
    while path.startswith("./"):
        path = path[2:]
    if path == ".." or path.startswith("../"):
        return None                              # above the root
    return _one_line(path, 300)


def _severity_from(level: str, rule_meta: dict) -> str:
    props = rule_meta.get("properties") if isinstance(rule_meta.get("properties"), dict) else {}
    sev = props.get("security-severity") if props else None
    try:
        score = float(sev) if sev is not None else None
    except (TypeError, ValueError):
        score = None
    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
        return "info"
    severity = LEVEL_SEVERITY.get(level, "medium")
    tags = props.get("tags") if props else None
    if isinstance(tags, list) and tags and not any("secur" in str(t).lower() for t in tags):
        return "info"      # e.g. Android Lint performance/usability checks: keep them out of the way
    return severity


def import_sarif(path: str, root: str, rules: List[Rule]) -> Tuple[List[Finding], List[str]]:
    """Read one SARIF file. Returns (findings, notes). Raises SarifImportError on bad input."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise SarifImportError(f"can't read {path}: {exc}") from exc
    if size > MAX_SARIF_BYTES:
        raise SarifImportError(f"{path} is larger than {MAX_SARIF_BYTES // (1024 * 1024)} MiB")
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SarifImportError(f"{path} is not valid SARIF JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise SarifImportError(f"{path} is not SARIF (no 'runs' list)")

    book, book_url = _book()
    findings: List[Finding] = []
    notes: List[str] = []
    synthetic: Dict[str, Rule] = {}
    state = _Import(root)
    skipped = 0
    for run in data["runs"]:
        if not isinstance(run, dict):
            skipped += 1
            continue
        tool_name, tool_key, tool_platform = _tool_of(run)
        driver = _driver(run)
        listed = driver.get("rules")
        meta_list: list = listed if isinstance(listed, list) else []
        meta_by_id = {str(m.get("id")): m for m in meta_list if isinstance(m, dict) and m.get("id")}
        bases = {}
        if isinstance(run.get("originalUriBaseIds"), dict):
            for k, v in run["originalUriBaseIds"].items():
                if isinstance(v, dict) and isinstance(v.get("uri"), str):
                    bases[k] = v["uri"]
        found = run.get("results")
        results: list = found if isinstance(found, list) else []
        for res in results:
            if state.results >= MAX_RESULTS:   # across all runs: a file of many runs is no way around it
                state.capped = True
                break
            state.results += 1
            try:
                finding = _one_result(res, root, rules, tool_name, tool_key, tool_platform,
                                      meta_list, meta_by_id, bases, synthetic, book, book_url, state)
            except (KeyError, TypeError, ValueError, AttributeError, IndexError):
                finding = None
            if finding is None:
                skipped += 1
                continue
            findings.append(finding)
    base = os.path.basename(path)
    skipped -= state.outside
    if skipped:
        notes.append(f"Skipped {skipped} unreadable or suppressed result(s) in {base}.")
    if state.outside:
        notes.append(f"Skipped {state.outside} result(s) in {base} for files outside the scanned folder.")
    if state.capped:
        notes.append(f"Read only the first {MAX_RESULTS:,} results in {base}.")
    notes.append(f"Imported {len(findings)} result(s) from {base}.")
    return findings, notes


class _Import:
    """Per-file import state: results read so far, source lines read once per file, and results skipped
    because their file is outside the scanned folder."""

    def __init__(self, root: str):
        self.root = root
        self.results = 0
        self.capped = False
        self.outside = 0
        self._lines: Dict[str, Optional[List[str]]] = {}

    def lines(self, rel: str) -> Optional[List[str]]:
        if rel not in self._lines:
            text = safety.read_text(self.root, rel)
            self._lines[rel] = safety.lines(text) if text is not None else None
        return self._lines[rel]


def _one_result(res, root, rules, tool_name, tool_key, tool_platform, meta_list, meta_by_id,
                bases, synthetic, book, book_url, state: _Import) -> Optional[Finding]:
    if not isinstance(res, dict):
        return None
    if res.get("suppressions"):
        return None            # already accepted in the source tool
    ext_id = res.get("ruleId")
    if not ext_id and isinstance(res.get("rule"), dict):
        ext_id = res["rule"].get("id")
    idx = res.get("ruleIndex")
    if not ext_id and isinstance(idx, int) and 0 <= idx < len(meta_list):
        ext_id = meta_list[idx].get("id")
    if not ext_id:
        return None
    ext_id = _one_line(ext_id, 120)
    meta = meta_by_id.get(ext_id) or {}
    level = res.get("level")
    if not level:
        dc = meta.get("defaultConfiguration") if isinstance(meta, dict) else None
        level = (dc or {}).get("level") if isinstance(dc, dict) else None
    level = str(level or "warning").lower()
    if level == "none" and res.get("kind") in ("pass", "notApplicable"):
        return None

    rel, line, region_snippet = "", 0, ""
    locs = res.get("locations")
    if isinstance(locs, list) and locs and isinstance(locs[0], dict):
        phys = locs[0].get("physicalLocation") or {}
        art = phys.get("artifactLocation") or {}
        uri = art.get("uri")
        if isinstance(uri, str) and uri:
            base_id = art.get("uriBaseId")
            found = _rel_path(uri, bases.get(base_id) if base_id else None, root)
            if found is None:
                state.outside += 1
                return None
            rel = found
        region = phys.get("region") or {}
        start = region.get("startLine")
        if isinstance(start, int) and start > 0:
            line = start
        snip = region.get("snippet")
        if isinstance(snip, dict) and isinstance(snip.get("text"), str):
            region_snippet = snip["text"].splitlines()[0] if snip["text"] else ""

    snippet = ""
    if rel and line:
        lines = state.lines(rel)
        if lines is not None and 1 <= line <= len(lines):
            snippet = safety.mask(lines[line - 1])
    if not snippet and region_snippet:
        snippet = _one_line(region_snippet, 160)

    msg = res.get("message")
    msg_text = _one_line(msg.get("text") if isinstance(msg, dict) else msg, 240)
    detail = f"Reported by {tool_name} ({ext_id})" + (f": {msg_text}" if msg_text else ".")

    rule = _find_rule(ext_id, rules)
    if rule is None:
        key = f"{tool_key}:{ext_id}"
        rule = synthetic.get(key)
        if rule is None:
            short = meta.get("shortDescription") if isinstance(meta, dict) else None
            title = _one_line((short or {}).get("text") if isinstance(short, dict) else "", 120) or ext_id
            help_obj = meta.get("help") if isinstance(meta, dict) else None
            help_text = _one_line(_plain(str((help_obj or {}).get("text") or "")) if isinstance(help_obj, dict)
                                  else "", 300)
            advice = TOOL_ADVICE.get(tool_key)
            rule_book, rule_book_url = book, book_url
            if advice is not None and _book_section(advice[0]):
                rule_book, rule_book_url = advice[0], _book_section(advice[0])
            why = (advice[1] if advice else f"{tool_name} reported this with level '{level}'.") + (
                " masaudit has no matching rule, so it keeps the source tool's severity.")
            rule = Rule(
                id=key,
                title=f"{title} (from {tool_name})",
                platform=tool_platform,
                severity=_severity_from(level, meta if isinstance(meta, dict) else {}),
                profiles=["L1"],
                why=why,
                fix=help_text or (advice[2] if advice else f"See the {tool_name} documentation for {ext_id}."),
                verify=f"Run {tool_name} again and confirm the result is gone.",
                effort="hours",
                book=rule_book,
                book_url=rule_book_url,
                confidence="medium",
                imported=True,
            )
            synthetic[key] = rule
    return Finding(rule=rule, location=Location(path=rel, line=line, snippet=safety.mask_names(snippet),
                                                fingerprint_text=snippet),
                   message=detail, scope=scope_of(rel) if rel else "main")


def is_imported(finding: Finding) -> bool:
    return finding.rule.imported
