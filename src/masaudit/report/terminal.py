# SPDX-License-Identifier: Apache-2.0
"""Terminal summary. ASCII only (no emoji or box drawing), so it works in any console and CI log."""

from __future__ import annotations

import os
import re
import shutil
import sys
import textwrap
from typing import List, Optional, Tuple

from masaudit import __version__, fix, safety
from masaudit import profile as profile_mod
from masaudit.model import Rule, a_type
from masaudit.report.jsonout import counts, excluded_count, project_name, top_fixes

_ASCII = {
    "§": "Section ", "—": "-", "–": "-", "…": "...", "‘": "'", "’": "'", "“": '"', "”": '"',
    "→": "->", "←": "<-", "·": "-", "×": "x", "≥": ">=", "≤": "<=", "•": "*", " ": " ",
}
_RESET = "\033[0m"
_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
           "info": "\033[37m", "bold": "\033[1m", "dim": "\033[2m", "ok": "\033[32m"}


def asciify(value: str) -> str:
    # A hidden character becomes a visible marker such as <U+202E>, not a "?" that hides what it was.
    s = "".join(_ASCII.get(ch, ch) for ch in safety.show_invisible(str(value)))
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", s)
    return s.encode("ascii", "replace").decode("ascii")


def use_color(no_color: bool, stream=None) -> bool:
    stream = stream or sys.stdout
    if no_color or os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(stream.isatty()) and os.environ.get("TERM") != "dumb"
    except (AttributeError, ValueError):
        return False


def paint(color: bool, key: str, s: str) -> str:
    return f"{_COLORS[key]}{s}{_RESET}" if color and key in _COLORS else s


def window_width(stream) -> Optional[int]:
    """How wide to wrap for a person at a terminal. None for a pipe or a file: a log keeps whole lines."""
    try:
        return max(30, min(shutil.get_terminal_size((80, 24)).columns, 100)) - 1 if stream.isatty() else None
    except (AttributeError, ValueError):
        return None


def wrap(text: str, width: Optional[int], indent: int = 0) -> List[str]:
    """`text` in lines of at most `width`, later lines indented. A path is never cut."""
    if not width or len(text) <= width:
        return [text]
    start = text[:len(text) - len(text.lstrip())]
    return textwrap.wrap(text.strip(), width, initial_indent=start, subsequent_indent=" " * indent,
                         break_long_words=False, break_on_hyphens=False)


def _verdict(result, c) -> Tuple[str, str]:
    """(color, the one line that answers "can I release this?")."""
    first, soon = c["fix-before-release"], c["fix-soon"]
    if not result.project.platforms:
        return "high", "Nothing was scanned: no supported platform was found, so this is not a clean result."
    if first:
        return "critical", f"Not ready to release: fix {first} issue{'s' if first != 1 else ''} first."
    if soon:
        return "medium", f"No release blockers found. Fix {soon} issue{'s' if soon != 1 else ''} soon."
    if result.profile.warnings:
        return "medium", "No open findings to fix. Check your app type first (see the warning above)."
    if c["check-by-hand"]:
        return "medium", f"No open findings to fix. Check {c['check-by-hand']} by hand."
    return "ok", "No open findings to fix. Read Residual risk in the report for what a scanner can't see."


def _shorter(path: str) -> str:
    """The path from the current folder when it's inside it, else as it is."""
    try:
        near = os.path.relpath(path)
    except ValueError:              # Windows: another drive
        return path
    return path if near.startswith("..") else near


def render(result, report_path: Optional[str] = None, color: bool = False,
           width: Optional[int] = None) -> str:
    # Clean every piece of text first, then add colors: cleaning the finished text would also strip
    # the escape character the colors use.
    a = asciify
    c = counts(result.findings)
    prof = result.profile
    lines: List[str] = [
        paint(color, "bold", a(f"masaudit {__version__} - {project_name(result)}")),
        a(f"App type:   {prof.app_type} ({profile_mod.source_text(prof)})"),
        a(f"Platforms:  {', '.join(result.project.platforms) or 'none detected'}"),
        *wrap(a(f"Rules:      {result.rules_version}, for OWASP MAS profiles {profile_mod.profiles_text(prof)}"), width, 12),
    ]
    for s in prof.suggestions:
        if s not in prof.shown_clues:
            lines += wrap(a(f"Clue:       {s}"), width, 12)
    if prof.source == "default":
        lines.append("Assumed a general app (MAS-L1+P). Set --app-type for accurate results.")
    for w in prof.warnings:
        first, *rest = w.lines()
        lines += ["", paint(color, "medium", a(f"WARNING: {first}"))]
        for x in rest:
            lines += wrap(a(f"  {x}"), width, 14)
    tone, verdict = _verdict(result, c)
    lines += ["", *(paint(color, tone, x) for x in wrap(verdict, width))]
    if result.project.platforms:
        accepted = c["suppressed"] + c["baselined"]
        rows = [("Fix before release:", c["fix-before-release"], "critical", ""),
                ("Fix soon:", c["fix-soon"], "medium", ""),
                ("Check by hand:", c["check-by-hand"], "", "confirm each one before you fix it"),
                ("Hardening:", c["hardening"], "", "protections to plan, not bugs"),
                ("Notes:", c["notes"], "", ""),
                ("Not needed:", c["not-needed"], "", a(f"for {a_type(prof.app_type)} app")),
                ("Accepted:", accepted, "", "by your team")]
        lines.append("")
        for i, (label, n, tone, hint) in enumerate(rows):
            if n or i < 2:                            # an empty bucket says nothing, except the two that block
                count = paint(color and bool(n), tone, f"{n:>4}")
                lines.append(f"  {label:<19} {count}" + (paint(color, "dim", f"   {hint}") if hint else ""))
    top = top_fixes(result.findings)
    if top:
        lines += ["", paint(color, "bold", "Top fixes:")]
        for i, f in enumerate(top, 1):
            loc = f"{f.location.path}:{f.location.line}" if f.location.line else (f.location.path or "project")
            tag = a(f"[{f.effective_severity}]")
            first, *rest = wrap(f"  {i}. {tag} {a(f.rule.title)}", width, 5)
            lines += [first.replace(tag, paint(color, f.effective_severity, tag), 1), *rest,
                      f"     {paint(color, 'low', a(loc))} ({a(f.rule.id)})"]
    failed = sorted(result.project.failed)
    if failed:
        lines += ["", paint(color, "high", a(f"INCOMPLETE: a bug in masaudit stopped {', '.join(failed)}. The other "
                                             "checks ran."))]
    extra = [a(f"Note: {n}") for n in getattr(result, "notes", [])]
    if result.project.unknowns:
        n = len(result.project.unknowns)
        extra.append(f"Couldn't decide {n} {'thing' if n == 1 else 'things'}; see Residual risk in the report.")
    skipped, excluded = len(getattr(result.project, "skipped", [])), excluded_count(result.project)
    if skipped or excluded:
        parts = ([f"{skipped} file{'s' if skipped != 1 else ''} not read"] if skipped else []) + \
                ([f"{excluded} excluded by .masaudit.ini"] if excluded else [])
        extra.append(f"Not scanned: {', '.join(parts)}.")
    lines += ["", *(x for e in extra for x in wrap(e, width, 2))] if extra else []
    lines.append("")
    if report_path:
        lines.append(a(f"Report: {_shorter(report_path)}"))
    lines += wrap(a(_next_step(result, report_path)), width, 6)
    return "\n".join(lines) + "\n"


PYTHON = "py" if os.name == "nt" else "python3"      # the launcher Python's Windows installer adds


def invocation() -> str:
    """The command that runs masaudit again the way the user just did (uvx, pipx, a .pyz, or installed)."""
    argv0 = sys.argv[0] if sys.argv else ""
    base = os.path.basename(argv0)
    if base.endswith(".pyz"):
        return f'{PYTHON} "{argv0}"' if " " in argv0 else f"{PYTHON} {argv0}"
    if base == "__main__.py":
        return f"{PYTHON} -m masaudit"
    # uvx and `pipx run` run from a throwaway environment that they also put on PATH, so check for
    # those first. `uv tool install` and `pipx install` leave a real `masaudit` command.
    where = argv0.replace("\\", "/").lower()
    if "/archive-v0/" in where:
        return "uvx masaudit"
    if "pipx" in where and "cache" in where and "/venvs/" not in where:   # ~/.cache/pipx, Library/Caches/pipx
        return "pipx run masaudit"
    on_path = shutil.which("masaudit")
    if on_path and argv0 and os.path.realpath(on_path) == os.path.realpath(argv0):
        return "masaudit"
    return "masaudit"


def _start_with(result) -> str:
    if top_fixes(result.findings):
        return "start with Top fixes"
    c = counts(result.findings)
    if c["check-by-hand"]:
        return "start with Check by hand"
    if c["hardening"]:
        return "start with the Hardening checklist"
    return "read Residual risk"


def _next_step(result, report_path: Optional[str]) -> str:
    cmd = invocation()
    root = getattr(result, "root", None) or "."
    try:
        root = os.path.relpath(root)
    except ValueError:              # Windows: the scan root is on another drive
        pass
    target = "" if root == "." else (f' "{root}"' if " " in root else f" {root}")
    # Offer --fix-safe only when it would change something (a debuggable flag in a Gradle file, for
    # example, is a suggestion, not a fix).
    candidates = [f for f in result.findings if f.rule.safe_fix and f.bucket in ("fix-before-release", "fix-soon")]
    safe = bool(candidates) and bool(fix.plan(result.root, candidates).fixes)
    preview = f"`{cmd}{target} --fix-safe` previews the safe fixes (changes nothing)" if safe else ""
    if report_path:
        start = _start_with(result)
        return f"Next: open {os.path.basename(report_path)} and {start}." + (f" {preview[0].upper()}{preview[1:]}." if preview else "")
    return f"Next: run `{cmd}{target}` to write SECURITY-AUDIT.md." + (f" {preview[0].upper()}{preview[1:]}." if preview else "")


def explain(rule: Rule) -> str:
    lines = [
        f"{rule.id}: {rule.title}",
        f"Platform: {rule.platform}   Severity: {rule.severity_text()}   Profiles: {', '.join('MAS-' + p for p in rule.profiles)}"
        f"   Confidence: {rule.confidence}   Effort: {rule.effort}",
    ]
    if rule.kind == "hardening":
        lines.append("Reported in the Hardening checklist: a protection the app has nowhere, not a flaw in a line of code.")
    if rule.app_types is not None:
        lines.append(f"Only needed for: {', '.join(rule.app_types)}")
        if rule.not_needed_reason:
            lines.append(f"Why others don't need it: {rule.not_needed_reason}")
    lines += ["", f"Why it matters: {rule.why}", "", f"Fix: {rule.fix}"]
    if rule.fix_code and rule.fix_code.get("code"):
        lines += ["", "    " + rule.fix_code["code"].replace("\n", "\n    ")]
    lines += ["", f"How to verify: {rule.verify}", ""]
    ids = [i for i in (rule.maswe, rule.masvs) if i] + list(rule.mastg)
    if ids:
        lines.append(f"IDs: {', '.join(ids)}")
    lines.append(f"Book: {rule.book} {rule.book_url}".rstrip())
    if rule.safe_fix:
        # AND-002 is the only safe-fix rule; its fix edits manifests, never Gradle files.
        lines.append(f"Safe fix: in AndroidManifest.xml only ({invocation()} --fix-safe). "
                     "Gradle files get a suggestion to apply by hand.")
    if rule.retired:
        lines.append("This rule is retired.")
    return asciify("\n".join(lines)) + "\n"


def list_rules(rules: List[Rule]) -> str:
    lines = []
    for r in sorted(rules, key=lambda x: x.id):
        if r.retired:
            continue
        lines.append(f"{r.id:<8} {r.platform:<8} {r.severity:<9} {r.title}")
    return asciify("\n".join(lines)) + "\n"
