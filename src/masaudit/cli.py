# SPDX-License-Identifier: Apache-2.0
"""masaudit command line.

Exit codes: 0 ok, 1 open findings at or above --fail-on (or, with --fail-on-incomplete, files that weren't
read), 2 tool error.
"""

from __future__ import annotations

import argparse
import difflib
import os
import re
import shlex
import shutil
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from masaudit import REPO_URL, __version__, config, detect, engine, fix, importers, lexer, safety, suppress
from masaudit import profile as profile_mod
from masaudit.model import SEVERITY_RANK, AppTypeWarning, Finding, Profile, Project, Rule

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
DEFAULT_REPORT = "SECURITY-AUDIT.md"
DEFAULT_PATCH = "masaudit-fixes.patch"
DEFAULT_BASELINE = ".masaudit-baseline.json"
SPONSOR_LINE = "masaudit is free. If it helped, you can sponsor it: https://github.com/sponsors/hossam9k"
ASSUMED_LINE = "Assumed a general app (MAS-L1+P). Set --app-type for accurate results."

CLUE_SUFFIXES = (".gradle", ".kts", ".kt", ".java", ".swift", ".m", ".mm", ".dart", ".js", ".ts",
                 ".tsx", ".toml", ".plist", ".entitlements")
CLUE_NAMES = {"Podfile", "Package.swift", "pubspec.yaml", "package.json", "Cartfile"}
MAX_CLUE_FILES = 3000


class ToolError(Exception):
    pass


@dataclass
class ScanResult:
    root: str
    project: Project
    profile: Profile
    findings: List[Finding]
    rules: List[Rule]
    rules_version: str
    notes: List[str] = field(default_factory=list)
    baseline: Optional[suppress.BaselineOutcome] = None     # set when a baseline file was used


# ---------------------------------------------------------------------------- arguments


EPILOG = f"""\
examples:
  masaudit                          scan the current folder, write SECURITY-AUDIT.md
  masaudit app --app-type banking   scan ./app as a banking app
  masaudit --format sarif --output masaudit.sarif --fail-on high
  masaudit --fix-safe               preview safe fixes as a diff (changes nothing)
  masaudit --explain AND-001        read about one rule (offline)

app types: {", ".join(profile_mod.APP_TYPES)}

{SPONSOR_LINE}"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="masaudit",
        description="Mobile security scanner that scales its advice to your app's risk profile.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("path", nargs="?", default=".", metavar="PATH", help="project to scan (default: .)")
    p.add_argument("--app-type", metavar="TYPE", help="what kind of app this is (see 'app types' below)")
    p.add_argument("--format", choices=["md", "json", "sarif", "text"],
                   help="output format (default: summary on screen + SECURITY-AUDIT.md)")
    p.add_argument("--output", metavar="FILE", help="write the report here instead of the default")
    p.add_argument("--fail-on", choices=list(config.FAIL_ON) + ["none"],
                   help="exit 1 if an open finding to fix is at or above this severity (none: never, even when "
                        ".masaudit.ini sets fail_on)")
    p.add_argument("--fail-on-incomplete", action=argparse.BooleanOptionalAction, default=None,
                   help="exit 1 if a file of a scanned type wasn't read (too large, binary, a link, ...); "
                        "files your exclude setting leaves out don't count (default: fail_on_incomplete in "
                        ".masaudit.ini, else off)")
    p.add_argument("--baseline", metavar="FILE", help="accept findings listed in this baseline file (still listed, not counted)")
    p.add_argument("--update-baseline", action="store_true",
                   help=f"write current findings to the baseline (default file: {DEFAULT_BASELINE})")
    p.add_argument("--prune-baseline", action="store_true",
                   help="remove baseline entries that match no finding any more; accepts nothing new")
    p.add_argument("--baseline-reason", metavar="TEXT", default="",
                   help="with --update-baseline: why the new entries are accepted (shown in every report)")
    p.add_argument("--baseline-expires", metavar="YYYY-MM-DD", default="",
                   help="with --update-baseline: after this date the new entries' findings count again")
    p.add_argument("--fix-safe", action="store_true",
                   help="print a diff of vetted safe fixes (changes nothing)")
    p.add_argument("--write-patch", nargs="?", const=DEFAULT_PATCH, metavar="FILE",
                   help=f"with --fix-safe: also save the diff (default: {DEFAULT_PATCH})")
    p.add_argument("--yes", action="store_true",
                   help="with --fix-safe: apply the fixes in place (needs a clean git tree)")
    p.add_argument("--import-sarif", nargs="+", metavar="FILE", default=[],
                   help="add results from Android Lint, mobsfscan, Semgrep, zizmor, osv-scanner, or other SARIF files")
    p.add_argument("--sarif-include-not-needed", action="store_true",
                   help="include 'not needed for your app' findings in SARIF as notes")
    p.add_argument("--explain", metavar="RULE-ID", help="print what a rule checks and how to fix it")
    p.add_argument("--list-rules", action="store_true", help="list every rule")
    p.add_argument("--no-color", action="store_true", help="no colors in terminal output")
    p.add_argument("--version", action="version",
                   version=f"masaudit {__version__} (rules {_safe_rules_version()})")
    return p


def _safe_rules_version() -> str:
    try:
        return engine.rules_version()
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------- profile


def _is_interactive() -> bool:
    if os.environ.get("CI"):
        return False
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _shows_progress() -> bool:
    try:
        return sys.stderr.isatty() and not os.environ.get("CI")
    except (AttributeError, ValueError):
        return False


def _ask(prompt: str) -> Optional[str]:
    sys.stderr.write(prompt)
    sys.stderr.flush()
    try:
        return input()
    except EOFError:
        sys.stderr.write("\n")                    # Ctrl-D leaves the cursor on the question's line
        return None


def _menu(clues: Sequence[profile_mod.Clue], color: bool, width: int) -> str:
    """The app types in groups, wrapped to the window, with a star on the ones the code points to."""
    from masaudit.report.terminal import paint

    clues = profile_mod.distinct(clues)
    number = {key: i for i, key in enumerate(profile_mod.APP_TYPES, 1)}
    hinted = {c.app_type for c in clues}
    names = max(len(key) for key in number)
    indent = " " * (names + 8)
    lines = ["", paint(color, "bold", "What kind of app is this?"),
             *textwrap.wrap("Your answer decides which checks count. If two fit, pick the riskier one.", width)]
    for heading, keys in profile_mod.GROUPS:
        lines += ["", *(paint(color, "bold", x) for x in textwrap.wrap(heading, width))]
        for key in keys:
            text = profile_mod.APP_TYPES[key][1]
            star = paint(color, "medium", "*") if key in hinted else " "
            left = f"{star} {number[key]:>2}  " + paint(color, "low", f"{key:<{names}}")
            if width < len(indent) + 24:              # a narrow window: the description goes below the name
                lines += [left.rstrip(), *textwrap.wrap(text, width, initial_indent=" " * 6, subsequent_indent=" " * 6)]
            else:
                first, *rest = textwrap.wrap(text, width - len(indent)) or [""]
                lines += [f"{left}  {first}", *(indent + x for x in rest)]
    shown = [c for c in clues if c.app_type]
    if shown:
        lines.append("")
        for c in shown:
            lines += textwrap.wrap(asciify(f"* {c.app_type} may fit: your code has {c.label} ({c.path})"), width,
                                   subsequent_indent="  ", break_long_words=False, break_on_hyphens=False)
    return "\n".join(lines) + "\n\n"


def _match_type(answer: str) -> Tuple[Optional[str], str]:
    """(app type, "") for a number, a name, or the only type that starts with it; else (None, what to say)."""
    types = list(profile_mod.APP_TYPES)
    if answer.isascii() and answer.isdigit():
        number = answer.lstrip("0")
        if 1 <= len(number) <= 3 and int(number) <= len(types):
            return types[int(number) - 1], ""
        return None, f"Pick a number from 1 to {len(types)}, or type a name."
    try:
        return profile_mod.normalize(answer), ""
    except ValueError:
        pass
    key = answer.lower()[:40]
    close = [t for t in types if t.startswith(key)]
    if len(close) == 1:
        return close[0], ""
    if not close:
        near = difflib.get_close_matches(key, [*types, *profile_mod.ALIASES], n=3, cutoff=0.7)
        close = list(dict.fromkeys(profile_mod.normalize(n) for n in near))
    hint = f"Did you mean {' or '.join(close)}?" if close else f"Pick a number from 1 to {len(types)}, or type a name."
    return None, f"'{answer[:40]}' isn't on the list. {hint}"


def prompt_app_type(clues: Sequence[profile_mod.Clue] = (), color: bool = False) -> Optional[str]:
    """Ask the one question. Returns an app type, or None if the user gave no usable answer."""
    from masaudit.report.terminal import window_width

    sys.stderr.write(_menu(clues, color, window_width(sys.stderr) or 79))
    for _ in range(3):
        answer = _ask("Number or name (Enter = general): ")
        if answer is None:
            return None
        if not answer.strip():
            return "general"
        chosen, problem = _match_type(answer.strip())
        if chosen:
            return chosen
        sys.stderr.write(asciify(problem) + "\n")
    return None


def _confirm_against_clues(chosen: str, clues: Sequence[profile_mod.Clue], rules: Sequence[Rule],
                           platforms: Sequence[str] = ()) -> Tuple[str, List[str]]:
    """If the code suggests a riskier type than the answer, say so and offer to switch. Returns the type and
    the suggested types the user turned down, as reviewed (so they don't warn again). Turning one down can bring
    up another (not a till, but it does hold card numbers), so it asks up to twice, here and not in the results."""
    from masaudit.report.terminal import window_width, wrap

    width = window_width(sys.stderr)
    reviewed: List[str] = []
    for _ in range(2):
        warnings = profile_mod.check(profile_mod.make(chosen, "prompt"), list(clues), list(rules), reviewed=reviewed,
                                     applies=lambda r: engine.applies_to_platforms(r, platforms))
        if not warnings:
            break
        suggested = warnings[0].suggested
        headline, *facts = warnings[0].lines()[:4]  # the choice, the evidence, and the suggestion
        shown = [headline, *(x for fact in facts for x in wrap(asciify("  " + fact), width, 14))]
        sys.stderr.write(asciify("\n" + "\n".join(shown)) + "\n")
        answer = _ask(f"Switch to {suggested}? [y/N, or another type]: ")
        if answer is None:
            break
        if answer.strip().lower() in ("y", "yes"):
            return suggested, reviewed
        if answer.strip().lower() not in ("", "n", "no"):
            other, problem = _match_type(answer.strip())
            if other is None:
                sys.stderr.write(asciify(f"{problem} Keeping {chosen}.") + "\n")
            return other or chosen, reviewed
        reviewed.append(suggested)
    return chosen, reviewed


def _gh_escape(value: str, prop: bool = False) -> str:
    """GitHub workflow-command escaping; property values also escape ':' and ','. In a message, hidden
    characters (a reordering bidi control) are shown as markers; a property (a file path) keeps the real
    name, so the annotation still lands on the file."""
    value = (value if prop else safety.show_invisible(value)).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def _annotate_github(warnings: Sequence[AppTypeWarning], root: str = ".") -> None:
    """On GitHub Actions, show app-type warnings as annotations on the evidence file.

    Written to stderr: the runner reads both streams, and stdout may be a JSON or SARIF report.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    # Annotation paths are relative to the checkout, not to the scanned folder.
    try:
        prefix = os.path.relpath(os.path.abspath(root), os.environ.get("GITHUB_WORKSPACE") or os.getcwd())
    except ValueError:      # Windows: a different drive
        prefix = ".."
    prefix = "" if prefix == "." or prefix.startswith("..") else prefix.replace(os.sep, "/") + "/"
    for w in warnings:
        sys.stderr.write(f"::warning file={_gh_escape(prefix + w.path, True)},title=masaudit - check your app type::"
                         f"{_gh_escape(w.summary())}\n")


def _offer_save(root: str, app_type: str, reviewed: Sequence[str] = ()) -> None:
    answer = _ask(f"Save {app_type} in {config.FILE_NAME}, so you aren't asked again? [Y/n]: ")
    if answer is None or answer.strip().lower() not in ("", "y", "yes"):
        return
    try:
        config.save_app_type(root, app_type, reviewed)
        sys.stderr.write(f"Saved. To change it later, edit {config.FILE_NAME} or use --app-type.\n")
    except OSError as exc:
        sys.stderr.write(f"Couldn't save {config.FILE_NAME}: {exc}\n")


def resolve_profile(cli_type: Optional[str], cfg: Dict[str, object], root: str,
                    suggestions: List[str], allow_prompt: bool = True,
                    clues: Sequence[profile_mod.Clue] = (), rules: Sequence[Rule] = (),
                    platforms: Sequence[str] = (), color: bool = False) -> Profile:
    if cli_type:
        try:
            prof = profile_mod.make(cli_type, "flag")
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
    elif cfg.get("app_type"):
        prof = profile_mod.make(str(cfg["app_type"]), "config")
    else:
        chosen = prompt_app_type(clues, color) if allow_prompt and _is_interactive() else None
        if chosen:
            chosen, reviewed = _confirm_against_clues(chosen, clues, rules, platforms)
            prof = profile_mod.make(chosen, "prompt")
            if reviewed:              # kept on purpose: this run doesn't warn about it again either
                cfg["app_type_reviewed"] = list(cfg.get("app_type_reviewed") or []) + reviewed  # type: ignore
            prof.shown_clues = [c.describe() for c in clues]
            _offer_save(root, chosen, reviewed)
            sys.stderr.write("\n")
        else:
            prof = profile_mod.make("general", "default")
    prof.suggestions = list(suggestions)
    return prof


# ---------------------------------------------------------------------------- scanning


def collect_clues(root: str, files: List[str]) -> List[profile_mod.Clue]:
    """Evidence about the app's type from code that ships: tests, demos, and comments don't count."""
    texts: Dict[str, str] = {}
    for rel in files:
        base = rel.rsplit("/", 1)[-1]
        if not (rel.endswith(CLUE_SUFFIXES) or base in CLUE_NAMES):
            continue
        if _not_shipping(rel):
            continue
        text = safety.read_text(root, rel)
        if text is None:
            continue
        texts[rel] = text
        if len(texts) >= MAX_CLUE_FILES:
            break
    return profile_mod.find_clues(texts, strip=_without_comments)


_DEMO_DIRS = {"sample", "samples", "example", "examples", "demo", "demos"}


def _not_shipping(rel: str) -> bool:
    """Tests, debug and mock source sets, and sample apps: evidence there says nothing about the app.
    (Other "debug" folders, such as an iOS Catalog or Internal folder, often ship.)"""
    if detect.scope_of(rel) == "test":
        return True
    low = "/" + rel.lower()
    if "/src/debug/" in low or "/src/mock/" in low:
        return True
    module = low.split("/src/", 1)[0] if "/src/" in low else low.rsplit("/", 1)[0]
    return any(seg in _DEMO_DIRS for seg in module.split("/"))


def _without_comments(rel: str, text: str) -> str:
    """Comments out, strings (dependency names) kept."""
    lang = lexer.LANG_BY_SUFFIX.get(os.path.splitext(rel)[1])
    if lang:
        return lexer.strip(text, lang)
    if rel.rsplit("/", 1)[-1] in ("Podfile", "Cartfile") or rel.endswith((".yaml", ".yml", ".toml")):
        return re.sub(r"(?m)^[ \t]*#.*$", "", text)       # [ \t], not \s: \s spans blank lines (quadratic)
    return text


def _skipped_messages(skipped: Sequence[Tuple[str, str]]) -> List[str]:
    """One line per reason: what wasn't scanned, with the first few paths."""
    by_reason: Dict[str, List[str]] = {}
    for path, reason in skipped:
        by_reason.setdefault(reason, []).append(path)
    out = []
    for reason, paths in by_reason.items():
        if reason.startswith("the scan stops"):
            out.append(f"Not scanned: some files, because {reason}. Scan each app's folder separately.")
            continue
        shown = ", ".join(paths[:3]) + (f", and {len(paths) - 3} more" if len(paths) > 3 else "")
        out.append(f"Not scanned ({reason}): {shown}.")
    return out


def _failed_line(project: Project) -> str:
    rules = ", ".join(f"{rid} ({why})" for rid, why in sorted(project.failed.items()))
    return f"a bug in masaudit stopped {rules}. Please report it: {REPO_URL}/issues"


def scan(root: str, cli_type: Optional[str] = None, cfg: Optional[Dict[str, object]] = None,
         rules: Optional[List[Rule]] = None, import_sarif: Sequence[str] = (),
         baseline: Optional[str] = None, update_baseline: bool = False,
         allow_prompt: bool = True, baseline_reason: str = "", baseline_expires: str = "", prune_baseline: bool = False,
         color: bool = False, progress: bool = False) -> ScanResult:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise ToolError(f"not a directory: {root}")
    cfg = cfg if cfg is not None else config.load(root)
    skipped: List[Tuple[str, str]] = []
    links: List[Tuple[str, str]] = []
    files = safety.walk(root, skipped, links)
    excludes = list(cfg.get("exclude") or [])  # type: ignore[call-overload]
    excluded: Dict[str, int] = {g: 0 for g in excludes}   # every glob, so one that matches nothing shows as 0
    if excludes:
        kept = []
        for f in files:
            glob = config.matching_glob(f, excludes)
            if glob is None:
                kept.append(f)
            else:
                excluded[glob] += 1
        files = kept
        skipped = [(p, why) for p, why in skipped if not config.is_excluded(p, excludes)]
        links = [(p, why) for p, why in links if not config.is_excluded(p, excludes)]
    platforms = detect.platforms(files, root)
    clues = collect_clues(root, files)
    all_rules = rules if rules is not None else engine.load_rules()
    already_reviewed = set(cfg.get("app_type_reviewed") or [])  # type: ignore[call-overload]
    prof = resolve_profile(cli_type, cfg, root, [c.describe() for c in clues], allow_prompt, clues, all_rules,
                           platforms, color)

    project = Project(root=root, platforms=platforms, files=files, exclude=excludes, skipped=skipped,
                      excluded=excluded, links=links)
    busy = f"Scanning {len(files):,} files..." if progress and platforms else ""
    sys.stderr.write(busy)
    sys.stderr.flush()
    try:
        findings = engine.run(project, all_rules, prof, keep_going=True)   # adds files a rule found it couldn't read
    finally:
        sys.stderr.write("\r" + " " * len(busy) + "\r" if busy else "")
    if (update_baseline or prune_baseline) and project.failed:
        # The failed rule's accepted findings aren't in this scan, so rewriting the file would forget them.
        raise ToolError(f"The baseline wasn't changed: {_failed_line(project)}")
    project.unknowns += _skipped_messages(project.skipped)
    notes: List[str] = []
    for ignored in config.nested(root, files)[:5]:
        notes.append(f"{ignored} wasn't used: masaudit reads only the {config.FILE_NAME} of the folder it scans. Scan "
                     f"{ignored.rsplit('/', 1)[0]} on its own to use it.")
    for sarif_path in import_sarif:
        try:
            extra, extra_notes = importers.import_sarif(sarif_path, root, all_rules)
        except importers.SarifImportError as exc:
            raise ToolError(str(exc)) from exc
        listed = [f for f in extra if not config.is_excluded(f.location.path, excludes)]
        if len(listed) < len(extra):
            extra_notes.append(f"{len(extra) - len(listed)} imported finding(s) are in files your exclude setting leaves "
                               "out, so they aren't listed.")
        findings += listed
        notes += extra_notes
    findings = engine.dedupe(findings)
    _number_occurrences(findings)
    engine.calibrate(findings, prof)
    notes += suppress.apply_inline(findings, root)
    outcome: Optional[suppress.BaselineOutcome] = None
    default_path = os.path.join(root, DEFAULT_BASELINE)
    baseline = baseline or cfg.get("baseline")  # type: ignore[assignment]
    if not (baseline or update_baseline or prune_baseline) and os.path.isfile(default_path):
        notes.append(f"{DEFAULT_BASELINE} is in this folder but wasn't used. Pass it with --baseline, or set baseline = "
                     f"{DEFAULT_BASELINE} in {config.FILE_NAME}.")
    if baseline or update_baseline or prune_baseline:
        from masaudit.report.jsonout import report_date

        path = baseline or default_path
        if update_baseline or prune_baseline:
            previous = None
            # A link in the scanned folder is replaced, never read.
            planted = os.path.islink(path) and safety.is_within(root, os.path.dirname(os.path.abspath(path)))
            if planted and prune_baseline:
                raise ToolError(f"{os.path.basename(path)} is a link, so there is nothing to remove from it")
            if not planted and (prune_baseline or os.path.isfile(path)):
                try:
                    previous = suppress.load_baseline(path)     # keeps each entry's reason and expires date
                except suppress.BaselineError as exc:
                    # Never written over: it may hold reasons and dates that exist nowhere else.
                    raise ToolError(f"The baseline wasn't changed: {exc}. Fix the file, or delete it to start a new "
                                    "one.") from exc
            try:
                change = suppress.write_baseline(path, findings, root, previous, baseline_reason, baseline_expires,
                                                 prune=prune_baseline)
            except suppress.BaselineError as exc:
                raise ToolError(str(exc)) from exc
            except OSError as exc:
                raise ToolError(f"Couldn't write the baseline {path}: {exc.strerror or exc}") from exc
            notes.append(change.line(os.path.basename(path)))
        try:
            fps = suppress.load_baseline(path)
        except suppress.BaselineError as exc:
            raise ToolError(str(exc)) from exc
        outcome = suppress.apply(findings, fps, today=report_date())
        notes += outcome.notes(os.path.basename(path))
    reviewed = list(cfg.get("app_type_reviewed") or [])  # type: ignore[call-overload]
    prof.warnings = profile_mod.check(prof, clues, all_rules, findings, reviewed=reviewed,
                                      applies=lambda r: engine.applies_to_platforms(r, platforms))
    warned = {(w.evidence, w.path) for w in prof.warnings}
    prof.suggestions = [c.describe(prof.app_type) for c in profile_mod.distinct(clues, prof.app_type)
                        if (c.label, c.path) not in warned]
    for t in reviewed:
        if any(c.app_type == t for c in clues):
            why = f"and {config.FILE_NAME} marks that as reviewed (app_type_reviewed)" if t in already_reviewed \
                else "and you kept your answer"
            notes.append(f"App type {prof.app_type} kept on purpose: the code suggests {t}, {why}.")
    return ScanResult(root=root, project=project, profile=prof, findings=findings, rules=all_rules,
                      rules_version=engine.rules_version(), notes=notes, baseline=outcome)


def _number_occurrences(findings: List[Finding]) -> None:
    """Number findings of one rule on identical lines of one file, top to bottom, so each has its own
    fingerprint."""
    counts: Dict[Tuple[str, str, str], int] = {}
    for f in sorted(findings, key=lambda f: (f.location.path, f.location.line)):
        key = (f.rule.id, f.location.path, (f.location.fingerprint_text or f.location.snippet).strip())
        counts[key] = counts.get(key, 0) + 1
        f.occurrence = counts[key]


NO_PLATFORM_EXIT = ("Exit 1: nothing was scanned: no Android, iOS, Kotlin Multiplatform, React Native, Flutter, "
                     "or CI files were found, so a clean report here would say nothing about the app. Point masaudit "
                     "at an app's source folder.\n")


def incomplete(project: Project) -> bool:
    """Files of a scanned type weren't read (a safety limit, binary content, a link), or nothing was scanned at
    all because no supported platform was found. Files the user's exclude globs leave out are a choice, not a
    gap, and so are symbolic links to files this checkout doesn't have."""
    return bool(project.skipped) or bool(project.failed) or not project.platforms


def fails(findings: List[Finding], fail_on: Optional[str]) -> bool:
    if not fail_on or fail_on == "none":
        return False
    limit = SEVERITY_RANK[fail_on]
    return any(f.status == "open" and f.bucket in ("fix-before-release", "fix-soon")
               and SEVERITY_RANK.get(f.effective_severity, 9) <= limit for f in findings)


# ---------------------------------------------------------------------------- output helpers


def asciify(s: str) -> str:
    from masaudit.report.terminal import asciify as _a

    return _a(s)


def _write_stdout(text: str) -> None:
    text = safety.clean_text(text)
    data = text.encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        sys.stdout.flush()
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(text)


def _write_file(path: str, text: str, root: Optional[str] = None) -> None:
    try:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        safety.write_text(path, text, root)
    except OSError as exc:
        raise ToolError(f"can't write {path}: {exc}") from exc


def _find_rule(rules: List[Rule], rule_id: str) -> Optional[Rule]:
    want = rule_id.strip().upper()
    return next((r for r in rules if r.id.upper() == want), None)


# ---------------------------------------------------------------------------- fix-safe


_GIT_COMMAND_KEY = re.compile(r"^(filter\..*\.(clean|smudge|process)|diff\..*\.(textconv|command)|diff\.external)=",
                              re.I)


def _git_clean(root: str) -> Optional[str]:
    """None if the git tree at root is clean; otherwise the reason it isn't usable."""
    git = shutil.which("git")
    if not git:
        return "git is not installed, so masaudit can't confirm your changes are safe to overwrite."
    try:
        # Content filters and diff drivers in the repo's own config would run on `git status`.
        # Reading the config runs nothing; refuse instead of overriding every driver name.
        conf = subprocess.run([git, "config", "--local", "--list", "--includes"],
                              cwd=root, capture_output=True, text=True, timeout=60)
        for line in conf.stdout.splitlines():
            if _GIT_COMMAND_KEY.match(line):
                return (f"this repository's .git/config runs a command ({line.split('=', 1)[0]}), so masaudit "
                        "won't run git here. Apply the fix by hand, or remove that setting first.")
        # A hostile repo config must not run a command on `git status`: no fsmonitor, no hooks
        # (post-index-change), and no optional index writes that would trigger them.
        env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
        # --ignore-submodules=all: a submodule's own config could hold a filter, which `git status` would run.
        proc = subprocess.run([git, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
                               "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=all"],
                              cwd=root, capture_output=True, text=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"couldn't run git status: {exc}"
    if proc.returncode != 0:
        return "this folder isn't a git repository, so there is no way to undo the change."
    # masaudit's own files (the report, a patch, the baseline, the config) are never changed by a fix.
    own = {DEFAULT_REPORT, DEFAULT_PATCH, DEFAULT_BASELINE, config.FILE_NAME}
    changed = [line[3:].strip().strip('"') for line in proc.stdout.splitlines() if line.strip()]
    changed = [p for p in changed if p.rsplit("/", 1)[-1] not in own]
    if changed:
        listed = ", ".join(asciify(p) for p in changed[:3]) + (f", and {len(changed) - 3} more" if len(changed) > 3 else "")
        return f"the git working tree has uncommitted changes ({listed}). Commit or stash them first."
    return None


def _apply_command(root: str, patch: str) -> str:
    """The `git apply` that works from the current folder: the patch's paths are relative to the scanned one."""
    if os.path.realpath(root) == os.path.realpath(os.getcwd()):
        return f"git apply {shlex.quote(patch)}"
    return f"git -C {shlex.quote(root)} apply {shlex.quote(os.path.abspath(patch))}"


def run_fix_safe(result: ScanResult, args) -> int:
    for w in result.profile.warnings:
        sys.stderr.write(asciify("WARNING: " + "\n  ".join(w.lines())) + "\n")
    plan = fix.plan(result.root, result.findings)
    diff = fix.unified_diff(plan.fixes)
    if diff:
        _write_stdout(diff)
    else:
        sys.stderr.write("No safe fixes to apply.\n")
    for s in plan.suggestions:
        sys.stderr.write(asciify(f"Suggestion (not changed): {s}") + "\n")
    for s in plan.skipped:
        sys.stderr.write(asciify(f"Skipped: {s}") + "\n")
    if args.write_patch and diff:
        _write_file(args.write_patch, diff, result.root)
        sys.stderr.write(f"Wrote {args.write_patch}. Apply it with: "
                         f"{_apply_command(result.root, args.write_patch)}\n")
    if args.yes and plan.fixes:
        reason = _git_clean(result.root)
        if reason:
            sys.stderr.write(f"masaudit: not applying fixes: {reason}\n")
            return EXIT_ERROR
        written = fix.apply(result.root, plan.fixes)
        sys.stderr.write(f"Applied {len(written)} fix(es): {', '.join(written)}\n")
    return EXIT_OK


# ---------------------------------------------------------------------------- main


def main(argv: Optional[Sequence[str]] = None) -> int:
    # Text from the scanned project reaches the terminal: a character the console can't encode (a lone
    # surrogate, or anything outside a legacy code page) is replaced, never an error that stops the scan.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and getattr(stream, "errors", "") == "strict":
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    # `--import-sarif a.sarif PATH` puts PATH into the list; take a trailing directory back as PATH.
    if args.path == "." and len(args.import_sarif) > 1 and os.path.isdir(args.import_sarif[-1]):
        args.path = args.import_sarif.pop()
    try:
        return _main(args)
    except (ToolError, config.ConfigError) as exc:
        sys.stderr.write(asciify(f"masaudit: error: {exc}") + "\n")
        return EXIT_ERROR
    except KeyboardInterrupt:
        sys.stderr.write("masaudit: interrupted\n")
        return EXIT_ERROR
    except Exception as exc:  # a bug or a broken rule: never a silent pass
        sys.stderr.write(asciify(f"masaudit: internal error: {exc.__class__.__name__}: {exc}") + "\n")
        return EXIT_ERROR


def _main(args) -> int:
    from masaudit.report import jsonout, markdown, sarif, terminal

    if args.explain or args.list_rules:
        rules = engine.load_rules()
        if args.list_rules:
            sys.stdout.write(terminal.list_rules(rules))
        if args.explain:
            rule = _find_rule(rules, args.explain)
            if rule is None:
                raise ToolError(f"no rule with id {args.explain} (try --list-rules)")
            sys.stdout.write(terminal.explain(rule))
        return EXIT_OK
    if (args.yes or args.write_patch) and not args.fix_safe:
        raise ToolError("--yes and --write-patch only work together with --fix-safe")
    if (args.baseline_reason or args.baseline_expires) and not args.update_baseline:
        raise ToolError("--baseline-reason and --baseline-expires only work together with --update-baseline")
    if args.prune_baseline and args.update_baseline:
        raise ToolError("--prune-baseline only removes entries and --update-baseline also accepts new findings: use one")
    if args.format is None and args.output:
        args.format = {".sarif": "sarif", ".json": "json"}.get(os.path.splitext(args.output)[1].lower())

    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        raise ToolError(f"not a directory: {args.path}")
    cfg = config.load(root)
    fail_on = config.resolve_fail_on(args.fail_on, cfg)
    result = scan(root, cli_type=args.app_type, cfg=cfg, import_sarif=args.import_sarif,
                  baseline=args.baseline, update_baseline=args.update_baseline, prune_baseline=args.prune_baseline,
                  baseline_reason=args.baseline_reason, baseline_expires=args.baseline_expires,
                  color=terminal.use_color(args.no_color, sys.stderr), progress=_shows_progress())

    if args.fix_safe:
        if not result.project.platforms:
            sys.stderr.write(NO_PLATFORM_EXIT)
            return EXIT_FINDINGS
        return run_fix_safe(result, args)

    color = terminal.use_color(args.no_color)
    if args.format is None:
        out_path = os.path.abspath(args.output) if args.output else os.path.join(root, DEFAULT_REPORT)
        _write_file(out_path, markdown.render(result), root)
        sys.stdout.write(terminal.render(result, report_path=out_path, color=color,
                                         width=terminal.window_width(sys.stdout)))
    else:
        if args.format == "md":
            text = markdown.render(result)
        elif args.format == "json":
            text = jsonout.render(result)
        elif args.format == "sarif":
            text = sarif.render(result, include_not_needed=args.sarif_include_not_needed)
        else:
            text = terminal.render(result, report_path=None, color=color and not args.output,
                                   width=terminal.window_width(sys.stdout) if not args.output else None)
        if args.output:
            _write_file(args.output, text, root)
            sys.stderr.write(f"Wrote {args.output}\n")
        else:
            _write_stdout(text)
        if result.profile.source == "default" and args.format != "text":
            sys.stderr.write(ASSUMED_LINE + "\n")
        if args.format != "text":
            for w in result.profile.warnings:
                lines = w.lines()
                sys.stderr.write(asciify("WARNING: " + "\n  ".join(lines)) + "\n")
    _annotate_github(result.profile.warnings, result.root)
    code = EXIT_OK
    if fail_on and fails(result.findings, fail_on):
        n = sum(1 for f in result.findings if f.status == "open" and f.bucket in ("fix-before-release", "fix-soon")
                and SEVERITY_RANK.get(f.effective_severity, 9) <= SEVERITY_RANK[fail_on])
        sys.stderr.write(f"Exit 1: {n} open finding(s) at {fail_on} severity or above (--fail-on {fail_on}).\n")
        code = EXIT_FINDINGS
    gate = args.fail_on_incomplete if args.fail_on_incomplete is not None else cfg.get("fail_on_incomplete")
    if not result.project.platforms:
        # Nothing was scanned, so there is nothing to pass. --fail-on and --fail-on-incomplete both
        # treat this as an incomplete scan; the exit code is the same either way.
        sys.stderr.write(NO_PLATFORM_EXIT)
        code = EXIT_FINDINGS
    elif gate and result.project.skipped:
        n = len(result.project.skipped)
        sys.stderr.write(f"Exit 1: {n} file(s) of a scanned type weren't read, so the scan is incomplete "
                         "(--fail-on-incomplete). See Residual risk in the report.\n")
        code = EXIT_FINDINGS
    if result.project.failed:              # never a pass, whatever the options: part of the app went unchecked
        sys.stderr.write(asciify(f"Exit 2: the report is incomplete: {_failed_line(result.project)}") + "\n")
        code = EXIT_ERROR
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
