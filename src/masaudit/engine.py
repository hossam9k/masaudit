# SPDX-License-Identifier: Apache-2.0
"""Run rules against a project and calibrate the results to the app's profile.

Two kinds of rule:
  * detector rules: a Python function registered by name, e.g. @detector("android_cleartext"); used for
    structured files (manifest, plist, pbxproj, workflows) and anything needing logic.
  * pattern rules: a declarative regex in rules/*.json, run on code after comments are
    blanked by the lexer, with a cheap literal prefilter.
"""

from __future__ import annotations

import importlib
import json
import os
import re
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from masaudit import REPO_URL, detectors, safety, unused
from masaudit.context import DETECTORS, Context, Hit
from masaudit.detect import scope_of
from masaudit.detectors import android_modules, ios_project
from masaudit.model import SEVERITIES, SEVERITY_RANK, Finding, Location, Profile, Project, Rule, a_type
from masaudit.textscan import bracket_match


# ---------------------------------------------------------------------------- rules


def rules_data(name: str) -> bytes:
    """Read a file shipped in masaudit/rules/. pkgutil works inside a zipapp on every supported
    Python; importlib.resources can't list a zip's contents on Windows before Python 3.10."""
    import pkgutil

    data = pkgutil.get_data("masaudit.rules", name)
    if data is None:
        raise FileNotFoundError(f"masaudit/rules/{name} is missing from this installation")
    return data


def load_rules() -> List[Rule]:
    """Load every rule file listed in _meta.json (works from a zipapp too)."""
    rules: List[Rule] = []
    seen = set()
    meta = json.loads(rules_data("_meta.json").decode("utf-8"))
    for name in meta["rule_files"]:
        data = json.loads(rules_data(name).decode("utf-8"))
        for raw in data.get("rules", []):
            rule = Rule(**raw)
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id} in {name}")
            if rule.severity not in SEVERITIES:
                raise ValueError(f"{rule.id}: unknown severity {rule.severity}")
            if rule.severity_l1 is not None and rule.severity_l1 not in SEVERITIES:
                raise ValueError(f"{rule.id}: unknown severity_l1 {rule.severity_l1}")
            seen.add(rule.id)
            rules.append(rule)
    return rules


def rules_version() -> str:
    return json.loads(rules_data("_meta.json").decode("utf-8"))["rules_version"]


# ---------------------------------------------------------------------------- running

PLATFORM_OF_RULE = {"android": "android", "ios": "ios", "kmp": "kmp", "ci": "ci", "flutter": "flutter",
                    "react-native": "react-native"}
# Platforms whose source code the cross-platform rules read.
CODE_PLATFORMS = {"android", "ios", "kmp", "flutter", "react-native"}


def applies_to_platforms(rule: Rule, platforms) -> bool:
    """Whether a rule can run on a project with these platforms."""
    platforms = set(platforms)
    if rule.platform == "ci":
        # Workflow rules find nothing without workflows; repo-hygiene CI rules (committed
        # signing keys, wrapper checksum, lockfiles) matter in any mobile repository.
        return bool(platforms & ({"ci"} | CODE_PLATFORMS))
    needed = PLATFORM_OF_RULE.get(rule.platform)
    if needed and needed not in platforms:
        return False
    return not (rule.platform == "cross" and not platforms & CODE_PLATFORMS)


MAX_HITS_PER_FILE = 50


def _where(exc: Exception) -> str:
    """`IndexError in ios_web.py line 120`: enough to report a crash. The message is left out, as it can quote the
    scanned project."""
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    at = f" in {os.path.basename(tb.tb_frame.f_code.co_filename)} line {tb.tb_lineno}" if tb is not None else ""
    return exc.__class__.__name__ + at


def _rule_findings(ctx: Context, rule: Rule) -> Iterator[Finding]:
    """What one rule reports, capped per file."""
    if rule.detector:
        hits = DETECTORS[rule.detector](ctx, rule)
    elif rule.pattern:
        hits = run_pattern(ctx, rule)
    else:
        return
    per_file: Dict[str, int] = {}
    for h in hits:
        # A crafted or generated file can repeat one weakness thousands of times; list the first
        # few so the report and the SARIF upload stay usable, and say how many there were.
        per_file[h.path] = per_file.get(h.path, 0) + 1
        if per_file[h.path] > MAX_HITS_PER_FILE:
            continue
        yield Finding(
            rule=rule,
            location=Location(path=h.path, line=h.line,
                              snippet=safety.clean_text(safety.mask_names(h.snippet)),
                              fingerprint_text=h.snippet, hidden=ctx.hidden_part(h.path, h.line, h.snippet)),
            message=safety.clean_text(h.message),
            scope=_shipped(ctx, h.path, h.scope or (_scope_at(ctx, h.path, h.line) if h.path else "main")),
            acknowledged=h.acknowledged,
            severity=h.severity,
        )
    for path, n in per_file.items():
        if n > MAX_HITS_PER_FILE:
            ctx.note_unknown(f"{rule.id} matched {n:,} times in {path}; the report lists the first "
                             f"{MAX_HITS_PER_FILE}.")


def run(project: Project, rules: List[Rule], profile: Optional[Profile] = None,
        keep_going: bool = False) -> List[Finding]:
    """Every rule's findings. A rule that crashes raises, which is what a test wants; with `keep_going` (a user's
    scan) it is recorded in project.failed instead, and the other rules still run."""
    _import_detectors()
    ctx = Context(project, profile)
    findings: List[Finding] = []
    for rule in rules:
        if rule.retired:
            continue
        if not applies_to_platforms(rule, project.platforms):
            continue
        ctx.current_rule = rule.id
        if rule.detector and rule.detector not in DETECTORS:
            raise ValueError(f"{rule.id}: detector '{rule.detector}' is not registered")
        try:
            for finding in _rule_findings(ctx, rule):
                findings.append(finding)               # one at a time: what it found before a crash is kept
        except Exception as exc:  # a bug in one rule must not take the other rules' findings with it
            if not keep_going:
                raise
            project.failed[rule.id] = _where(exc)
            ctx.note_unknown(f"{rule.id} ({rule.title}) stopped because of a bug in masaudit, so this check is "
                             f"incomplete: {project.failed[rule.id]}. Please report it: {REPO_URL}/issues")
    unused.lower(ctx, findings)
    return dedupe(findings)


# Code that only runs in the IDE's preview pane: a Jetpack Compose function annotated @Preview (or a
# multi-preview annotation such as @PreviewLightDark, @ThemePreviews), a SwiftUI #Preview block, or a
# PreviewProvider. It compiles into the app but nothing calls it.
# Bounded throughout (annotations per function, spaces, argument length), so a file of thousands of
# annotations with no function after them costs a short attempt per annotation, not a pass to the end.
_KT_PREVIEW = re.compile(r"@\w{0,60}Preview\w{0,60}(?:\s{0,40}\((?:[^()]|\([^()]{0,200}\)){0,400}\))?"
                         r"(?:\s{0,40}@\w{1,60}(?:\s{0,40}\([^()]{0,300}\))?){0,8}\s{0,40}"
                         r"(?:(?:private|internal|public)\s{1,40})?fun\s{1,40}(?:<[^<>{}]{0,200}>\s{0,40})?\w{1,200}\s{0,40}\(")
_SWIFT_PREVIEW = re.compile(r"#Preview\b(?:\s*\([^()]*\))?\s*\{|\bstruct\s+\w+\s*:[^{]{0,300}?\bPreviewProvider\b[^{]{0,300}?\{")


def _preview_spans(blank: str, kotlin: bool) -> List[Tuple[int, int]]:
    """(start, end) offsets of the preview-only blocks in a Kotlin or Swift file (strings blanked)."""
    spans: List[Tuple[int, int]] = []
    for m in (_KT_PREVIEW if kotlin else _SWIFT_PREVIEW).finditer(blank):
        at = m.end() - 1
        if kotlin:                                   # past the parameters and the return type, to `{` or `=`
            close = bracket_match(blank, at, "(", ")")
            body = re.compile(r"\s*(?::[^{=\n]*)?\s*([{=])").match(blank, close + 1)
            if not body:
                continue
            at = body.start(1)
        if blank[at] == "{":
            end = bracket_match(blank, at, "{", "}")
        else:                                        # `fun X() = expr`: to the end of that line
            nl = blank.find("\n", at)
            end = len(blank) if nl == -1 else nl
        spans.append((m.start(), min(end, len(blank))))
    return spans


def _preview_lines(ctx: Context, path: str) -> List[Tuple[int, int]]:
    """(first, last) lines of the preview-only blocks in a Kotlin or Swift file, once per file."""
    if path not in ctx._previews:
        blank = ctx.code(path, keep_strings=False) or ""
        spans = _preview_spans(blank, path.endswith(".kt")) if "Preview" in blank else []
        ctx._previews[path] = [(ctx.line_of(blank, a), ctx.line_of(blank, max(a, b - 1))) for a, b in spans]
    return ctx._previews[path]


def _shipped(ctx: Context, path: str, scope: str) -> str:
    """`scope`, or "debug", "test", or "unshipped" when the project structure says `path` isn't release code
    in the shipped app: a Gradle module (a demo app, a test harness, a module nothing uses) or a file no
    shipped Xcode target uses."""
    if not path or scope not in ("main", "build-script"):
        return scope
    return android_modules.module_scope(ctx, path) or ios_project.target_scope(ctx, path) or scope


def _scope_at(ctx: Context, path: str, line: int) -> str:
    """scope_of(path), or "debug" for a line inside a preview-only block of production code."""
    scope = scope_of(path)
    if scope == "main" and line > 0 and path.endswith((".kt", ".swift")):
        if any(a <= line <= b for a, b in _preview_lines(ctx, path)):
            return "debug"
    return scope


def run_pattern(ctx: Context, rule: Rule) -> Iterable[Hit]:
    """Declarative pattern: {"suffixes": [...], "regex": "...", "prefilter": "...",
    "flags": "i", "strings": "keep" | "blank", "unless_file": "regex", "message": "..."}."""
    p = rule.pattern or {}
    flags = re.IGNORECASE if "i" in p.get("flags", "") else 0
    flags |= re.MULTILINE
    regex = re.compile(p["regex"], flags)
    unless = re.compile(p["unless_file"], flags) if p.get("unless_file") else None
    prefilter = p.get("prefilter")
    keep_strings = p.get("strings", "keep") == "keep"
    for path in ctx.files(*p.get("suffixes", [])):
        raw = ctx.text(path)
        if raw is None or (prefilter and prefilter not in raw):
            continue
        code = ctx.code(path, keep_strings=keep_strings)
        if code is None or (unless and unless.search(code)):
            continue
        for m in regex.finditer(code):
            line = ctx.line_of(code, m.start())
            yield Hit(path=path, line=line, snippet=ctx.snippet(path, line), message=p.get("message", ""))


def dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.rule.id, f.location.path, f.location.line)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _import_detectors() -> None:
    for name in detectors.MODULES:                    # a module already imported costs a dictionary lookup
        importlib.import_module(f"masaudit.detectors.{name}")


# ---------------------------------------------------------------------------- calibration

SCOPE_DOWNGRADE = {"main": 0, "build-script": 0, "ci": 0, "unknown": 0, "debug": 2, "test": 4, "unshipped": 4,
                   "unused": 4}


# Settings only a build for developers or testers reads. A secret there is still in the repository, so code and other
# files in the same folders keep the smaller step.
_TESTERS_ONLY = re.compile(r"/src/\w+/(?:AndroidManifest\.xml|res/xml[\w-]*/[^/]+)$|\.plist$")

_LOWERED = {
    "debug": "Lowered because it's in debug code. ",
    "test": "Lowered because it's in test code. ",
    "unshipped": "Lowered because no mobile app module that ships uses this code (a demo, test, or desktop "
                 "app, or an unused module). ",
    "unused": "Lowered because nothing in the project calls the function it's in; fix it before anything does. ",
}


def calibrate(findings: List[Finding], profile: Profile) -> List[Finding]:
    """Decide severity and report bucket for this app. Never drops a finding."""
    for f in findings:
        rule = f.rule
        if rule.app_types is not None and profile.app_type not in rule.app_types:
            f.effective_severity = "info"
            f.bucket = "not-needed"
            f.bucket_reason = rule.not_needed_reason or f"Not expected for {a_type(profile.app_type)} app."
            continue
        if not set(rule.profiles) & set(profile.mas_profiles):
            f.effective_severity = "info"
            f.bucket = "not-needed"
            wanted = "/".join(f"MAS-{p}" for p in rule.profiles)
            f.bucket_reason = rule.not_needed_reason or (
                f"This belongs to {wanted}, which {a_type(profile.app_type)} app doesn't need."
            )
            continue
        by_app = rule.severity_l1 if rule.severity_l1 and "L2" not in profile.mas_profiles else rule.severity
        base = f.severity if f.severity in SEVERITY_RANK else by_app
        testers_only = f.scope == "debug" and _TESTERS_ONLY.search("/" + f.location.path)
        lower = SCOPE_DOWNGRADE["test"] if testers_only else SCOPE_DOWNGRADE.get(f.scope, 0)
        rank = SEVERITY_RANK[base] + lower + (1 if f.acknowledged else 0)
        f.effective_severity = SEVERITIES[min(rank, len(SEVERITIES) - 1)]
        if f.effective_severity in ("critical", "high"):
            f.bucket = "fix-before-release"
        elif f.effective_severity in ("medium", "low"):
            f.bucket = "fix-soon"
        else:
            f.bucket = "notes"
        if rule.kind == "hardening" and f.scope not in ("debug", "test", "unshipped", "unused"):
            # A protection the app has nowhere (root detection, App Attest, a forced update): a checklist item
            # for this app type, not a flaw in a line of code. Benchmarks on unseen apps found these almost never
            # a vulnerability as described.
            f.bucket = "hardening"
            f.bucket_reason = f"A protection recommended for {a_type(profile.app_type)} app, not a flaw in your code."
            continue
        if rule.confidence == "manual" and f.bucket in ("fix-before-release", "fix-soon"):
            # A rule that often misreads code: listed to check, never a release blocker or a --fail-on failure.
            f.bucket = "check-by-hand"
            lowered = _LOWERED.get(f.scope, "")
            f.bucket_reason = lowered + "This rule often needs context a scanner can't see: confirm it before fixing."
            continue
        if f.scope in _LOWERED:
            f.bucket_reason = _LOWERED[f.scope].strip()
        elif f.acknowledged:
            f.bucket_reason = (f"Lowered one level: the source marks this as intentional ({f.acknowledged}). "
                               "Confirm the reason is written down.")
        elif f.severity not in SEVERITY_RANK and by_app != rule.severity:
            f.bucket_reason = (f"Rated {by_app} for {a_type(profile.app_type)} app ({rule.severity} for one that handles "
                               "sensitive data): an attack needs the user's unlocked phone or their help.")
        elif base != rule.severity:
            higher = SEVERITY_RANK[base] < SEVERITY_RANK[rule.severity]
            f.bucket_reason = (f"Rated {base} for this case ({'above' if higher else 'below'} the rule's usual "
                               f"{rule.severity}); the finding says why.")
    return findings
