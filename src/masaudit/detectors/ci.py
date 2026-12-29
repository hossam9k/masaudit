# SPDX-License-Identifier: Apache-2.0
"""CI and build-input detectors: GitHub Actions workflows, signing material, wrapper and lockfiles.

Workflows are read with the stdlib-only reader in parsers/workflows.py. Book: §15.3–15.6.

Severity is tiered per hit (Hit.severity) where the rule's own severity would overstate the
risk, for example a GitHub-owned action on a tag, or a debug keystore. A setting the repository
wrote down on purpose (a zizmor.yml policy, `persist-credentials: true`) sets Hit.acknowledged,
which lowers the finding one level but never hides it.
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit, detector
from masaudit.model import SEVERITY_RANK, Rule
from masaudit.parsers import gradle, workflows
from masaudit.parsers.workflows import Job, Scalar, Step, Workflow
from masaudit.textscan import enclosed

SHA40 = re.compile(r"^[0-9a-f]{40}$")


def _workflow_files(ctx: Context) -> List[str]:
    return [f for f in ctx.files(".yml", ".yaml") if f.startswith(".github/workflows/")]


def _workflows(ctx: Context) -> Iterable[Tuple[str, Workflow]]:
    for path in _workflow_files(ctx):
        text = ctx.text(path)
        if text is None:
            continue
        wf = workflows.parse_workflow(text)
        if wf is None:
            ctx.note_unknown(f"Couldn't read {path} as a GitHub workflow.")
            continue
        wf.jobs = [j for j in wf.jobs if not _never_runs(j)]
        yield path, wf


def _never_runs(job) -> bool:
    """A job switched off with `if: false` (or `${{ false }}`): GitHub never runs it."""
    cond = str(job.if_ or "").strip().lower().replace(" ", "")
    return cond in ("false", "${{false}}", "0", "${{0}}")


def _hit(ctx: Context, path: str, line: int, message: str, severity: str = "", acknowledged: str = "") -> Hit:
    return Hit(path, line, ctx.snippet(path, line), message, severity=severity, acknowledged=acknowledged)


# A public action reference: owner/repo[/path]@ref. It names code anyone can read, never a secret.
ACTION_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_./-]{1,200}(?:@[A-Za-z0-9_./+-]{1,200})?$")


def _uses_snippet(ctx: Context, path: str, uses: Scalar) -> str:
    """The `uses:` line, masked as usual except for the action reference itself: the secret masker
    otherwise hides a public name such as `someone/base64Secret-action`."""
    value = str(uses).strip()
    lines = (ctx.text(path) or "").split("\n")
    raw = lines[uses.line - 1] if 0 < uses.line <= len(lines) else ""
    if not ACTION_REF.match(value) or raw.count(value) != 1:
        return ctx.snippet(path, uses.line)
    masked = safety.mask(raw.replace(value, "ACTIONREF"))
    return masked.replace("ACTIONREF", value, 1)[:160] if "ACTIONREF" in masked else ctx.snippet(path, uses.line)


def _action_name(uses: Optional[Scalar]) -> str:
    return str(uses).split("@")[0].strip().lower() if uses else ""


def _read_head(ctx: Context, rel: str, limit: int, max_size: Optional[int] = None) -> Optional[str]:
    """First `limit` bytes of a regular file under the root (no symlinks, no hard links), as text."""
    root = os.path.abspath(ctx.root)
    full = os.path.join(root, rel)
    try:
        st = os.lstat(full)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or not safety.is_within(root, full)
                or (max_size is not None and st.st_size > max_size)):
            return None
        # O_NOFOLLOW and a second check on the open file close the gap between lstat and open.
        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            opened = os.fstat(fh.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                return None
            data = fh.read(limit)
    except OSError:
        return None
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------------------- repository identity


def _self_repo(ctx: Context) -> Optional[Tuple[str, str]]:
    """(owner, repo) of the scanned repository, lower-case, or None when it can't be told.

    Read from the `origin` remote in <root>/.git/config (plain text, never followed). On a GitHub
    runner, GITHUB_REPOSITORY is used only when the scan root is the workspace itself.
    """
    return ctx.memo("ci:self_repo", lambda: _find_self_repo(ctx))


def _find_self_repo(ctx: Context) -> Optional[Tuple[str, str]]:
    found = None
    root = os.path.abspath(ctx.root)
    git_dir = os.path.join(root, ".git")
    if os.path.isdir(git_dir) and not os.path.islink(git_dir):
        text = _read_head(ctx, ".git/config", 65536, max_size=65536)
        if text is not None:
            found = workflows.github_origin(text)
    workspace = os.environ.get("GITHUB_WORKSPACE", "")
    if found is None and workspace and os.path.realpath(workspace) == os.path.realpath(root):
        env = os.environ.get("GITHUB_REPOSITORY", "")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", env):
            owner, repo = env.lower().split("/", 1)
            found = (owner, repo)
    return found


# ---------------------------------------------------------------------------- CI-001

ZIZMOR_FILES = (".github/zizmor.yml", ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml", ".zizmor.yml")
GITHUB_OWNED = ("actions", "github")        # OpenSSF Scorecard's IsGitHubOwnedAction
VERSIONISH = re.compile(r"^v?\d{1,9}(?:\.\d{1,9}){0,3}(?:[-+][0-9A-Za-z.-]{1,64})?$")


def _zizmor_policies(ctx: Context) -> Dict[str, str]:
    return ctx.memo("ci:zizmor", lambda: _find_zizmor_policies(ctx))


def _find_zizmor_policies(ctx: Context) -> Dict[str, str]:
    policies: Dict[str, str] = {}
    for path in ZIZMOR_FILES:
        text = ctx.text(path)
        if text is not None:
            policies = workflows.unpinned_uses_policies(text)
            break
    return policies


def _policy_for(name: str, policies: Dict[str, str]) -> Optional[Tuple[str, str]]:
    """zizmor's order, most specific first: exact path or repo, then owner/repo/*, owner/*, *."""
    if not policies:
        return None
    parts = name.lower().split("/")
    owner, repo = parts[0], parts[1] if len(parts) > 1 else ""
    for pattern in (name.lower(), f"{owner}/{repo}/*", f"{owner}/*", "*"):
        if pattern in policies:
            return pattern, policies[pattern]
    return None


def _uses_hits(ctx: Context, path: str, refs: Sequence[Scalar], nothing_to_steal: bool = False) -> Iterable[Hit]:
    """`nothing_to_steal`: the job has a read-only token and no secret, so moved code gains a build machine, no more."""
    me = _self_repo(ctx)
    policies = _zizmor_policies(ctx)
    for uses in refs:
        value = str(uses).strip()
        if value.startswith(("./", "$/")) or "${{" in value:     # local, or $/ self-repository syntax
            continue
        if value.startswith("docker://"):
            if "@sha256:" not in value:
                yield _hit(ctx, path, uses.line,
                           f"`{value}` uses a container tag, which can be moved. Pin it with @sha256:<digest>.")
            continue
        name, _, ref = value.rpartition("@")
        if not name:
            name, ref = value, ""
        elif SHA40.match(ref):
            continue
        parts = name.lower().split("/")
        owner, repo = parts[0], parts[1] if len(parts) > 1 else ""
        kind = "tag" if VERSIONISH.match(ref) else "branch"
        if ref and me is not None and (owner, repo) == me:
            local = "./" + "/".join(parts[2:])
            yield _hit(ctx, path, uses.line,
                       f"`{name}` is this repository's own code, referenced by the {kind} `{ref}`. Whoever can "
                       f"move it can already edit this workflow, so it adds no new trust. Write it as `{local}` "
                       "(or `$/…`) so GitHub's SHA-pinning policy accepts it.", severity="info")
            continue
        severity = ""
        if not ref:
            message = f"`{value}` has no version at all, so it runs whatever is newest."
        elif me is not None and owner == me[0]:
            severity = "low" if nothing_to_steal else "medium"
            message = (f"`{name}` comes from your own organization but is pinned to the {kind} `{ref}`: whoever "
                       "can push there can change what this workflow runs.")
        elif owner in GITHUB_OWNED:
            severity = "low"
            message = (f"`{name}` is GitHub-owned but pinned to the {kind} `{ref}`, which GitHub can move. Lower "
                       "risk than a third-party action, but pin it too.")
        else:
            message = f"`{name}` is pinned to `{ref}`, a {kind} its owner can move to different code."
            if nothing_to_steal:
                severity = "medium"
                message += " This job has a read-only token and no secret, so there is less to steal."
        acknowledged = ""
        policy = _policy_for(name, policies)
        if policy and (policy[1] == "any" or (policy[1] == "ref-pin" and ref)):
            acknowledged = f"zizmor.yml unpinned-uses policy `{policy[0]}: {policy[1]}`"
        yield Hit(path, uses.line, _uses_snippet(ctx, path, uses), message, severity=severity,
                  acknowledged=acknowledged)


def _action_files(ctx: Context) -> List[str]:
    return [f for f in ctx.files(name="action.yml") + ctx.files(name="action.yaml")
            if not f.startswith(".github/workflows/")]


@detector("ci_unpinned_action")
def unpinned_action(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, wf in _workflows(ctx):
        known: Dict[int, bool] = {}
        for job in wf.jobs:
            refs = ([job.uses] if job.uses else []) + [s.uses for s in job.steps if s.uses]
            if refs:
                yield from _uses_hits(ctx, path, refs, nothing_to_steal=not _worth_stealing(wf, job, known))
    # Composite actions run their own `uses:` steps inside every workflow that calls them.
    for path in _action_files(ctx):
        text = ctx.text(path)
        action = workflows.parse_action(text) if text is not None else None
        if action is None:
            continue
        if action.using == "composite":
            yield from _uses_hits(ctx, path, [s.uses for s in action.steps if s.uses])
        elif action.using == "docker" and action.image and str(action.image).strip().startswith("docker://"):
            yield from _uses_hits(ctx, path, [action.image])


# ---------------------------------------------------------------------------- CI-002


def _is_write_all(node) -> bool:
    return isinstance(node, Scalar) and str(node).strip() == "write-all"


def _callee_sets_permissions(job: Job, by_path: Dict[str, Workflow]) -> bool:
    """A job that calls this repository's own reusable workflow, which limits the token itself."""
    called = by_path.get(str(job.uses).strip()[2:]) if job.uses and str(job.uses).strip().startswith("./") else None
    return called is not None and (called.permissions is not None
                                   or bool(called.jobs) and all(j.permissions is not None for j in called.jobs))


@detector("ci_token_permissions")
def token_permissions(ctx: Context, rule: Rule) -> Iterable[Hit]:
    by_path = dict(_workflows(ctx))
    for path, wf in _workflows(ctx):
        if _is_write_all(wf.permissions):
            yield _hit(ctx, path, wf.permissions_line,
                       "The workflow grants `write-all`: every job's token can write to the whole repository.")
        for job in wf.jobs:
            if _is_write_all(job.permissions):
                line = job.permissions.line if isinstance(job.permissions, Scalar) else job.line
                yield _hit(ctx, path, line, f"Job `{job.id}` grants `write-all` to its token.")
        if wf.permissions is None and wf.jobs:
            # Precision: if every job sets its own permissions, the token is already scoped.
            open_jobs = [j for j in wf.jobs if j.permissions is None and not _callee_sets_permissions(j, by_path)]
            if not open_jobs:
                continue
            line = wf.jobs_line or 1
            if set(wf.triggers) == {"workflow_call"}:
                yield _hit(ctx, path, line,
                           "This reusable workflow sets no `permissions:`, so it runs with whatever its callers "
                           "grant. Check the callers; `permissions: {}` here would cap it.", severity="info")
                continue
            if all(j.uses and not str(j.uses).strip().startswith("./") for j in open_jobs):
                yield _hit(ctx, path, line,
                           "No `permissions:` here, and the jobs call another repository's workflow. That workflow may "
                           "limit the token itself, which masaudit can't see; `permissions:` here sets the most it can "
                           "ever get.", severity="info")
                continue
            yield _hit(ctx, path, line,
                       "No top-level `permissions:`, so jobs get the repository's default token, "
                       "which is read-write on many older organizations.")


# ---------------------------------------------------------------------------- CI-003

PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref|repo\.full_name)|github\.head_ref|"
                     r"github\.event\.pull_request\.merge_commit_sha|refs/pull/")
# A job condition that keeps fork pull requests out.
SAME_REPO_GATE = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*(?:github\.repository\b|'[^']+')|"
    r"(?:github\.repository\b|'[^']+')\s*==\s*github\.event\.pull_request\.head\.repo\.full_name|"
    r"!\s*github\.event\.pull_request\.head\.repo\.fork\b|"
    r"github\.event\.pull_request\.head\.repo\.fork\s*==\s*false"
)
# A step condition that is true for forks (paired with `exit 1`, it stops the job for them).
FORK_TEST = re.compile(r"github\.event\.pull_request\.head\.repo\.full_name\s*!=\s*github\.repository\b|"
                       r"github\.event\.pull_request\.head\.repo\.fork\s*(?:==\s*true\s*)?(?:\}\}|$)")
FAILS_JOB = re.compile(r"\bexit\s+[1-9]")
GATED = (" The job only runs for branches of this repository, so outsiders can't reach it; a collaborator's "
         "branch still runs with the write token.")
GATED_IDLE = (" The job only runs for branches of this repository, and no later step runs the checked-out code, so "
              "the risk is a future step that does.")


# A step that runs code from the checkout: a repository script, a build tool that reads its build files,
# a package manager that runs install hooks, or a local action.
RUNS_CHECKOUT = re.compile(r"(?:^|[\s;&|(])(?:\./|bash\s+[\w./-]+\.sh|sh\s+[\w./-]+\.sh|python3?\s+[\w./-]+\.py)|"
                           r"\b(?:gradlew|gradle|npm|npx|yarn|pnpm|make|cmake|bundle|pod|fastlane|mvn|cargo|go\s+(?:run|build|"
                           r"test|generate)|pip3?\s+install|poetry|tox|nox|dotnet|swift\s+(?:build|test|run)|"
                           r"xcodebuild|flutter|dart|melos|rake|composer|node)\b")


def _runs_checkout(steps: Sequence[Step], folder: str = "") -> bool:
    """Whether a later step runs code from the checkout. `folder` is where the checkout went when it has a folder of
    its own: a command then counts only when it works in that folder or names it."""
    named = re.compile(r"(?<![\w.-])" + re.escape(folder) + r"(?![\w.-])") if folder else None
    for s in steps:
        if s.uses is not None and str(s.uses).strip().startswith("./"):
            if named is None or named.search(str(s.uses)):
                return True
        if s.run is None or not RUNS_CHECKOUT.search(str(s.run)):
            continue
        if named is None or named.search(str(s.run)) or named.search(str(s.working_directory or "")):
            return True
        # `cd "$PR_DIR"` with PR_DIR set to the folder in the step's env.
        if any(isinstance(value, Scalar) and named.search(str(value))
               and re.search(r"\$\{?" + re.escape(key) + r"\b", str(s.run)) for key, value in s.env.items()):
            return True
    return False


def _own_folder(step: Step) -> str:
    """The folder a checkout step writes to (`path: pr`), or "" for the workspace itself."""
    path = step.with_.get("path")
    folder = str(path).strip().rstrip("/") if isinstance(path, Scalar) else ""
    folder = folder[2:] if folder.startswith("./") else folder
    return folder if re.fullmatch(r"[\w-][\w./-]{0,200}", folder) else ""


def _stops_forks(step: Step) -> bool:
    return bool(step.if_ and FORK_TEST.search(step.if_) and step.run is not None and FAILS_JOB.search(step.run))


# `workflow_run` and `issue_comment` run on the default branch, with its secrets, whoever opened the pull request.
# What names the pull request's code there: a commit (a fork's too), or a branch, which is looked up in this repository.
RUN_COMMIT = re.compile(r"github\.event\.workflow_run\.(?:head_sha|head_commit\.id|head_repository\.)|refs/pull/")
RUN_BRANCH = re.compile(r"github\.event\.workflow_run\.(?:head_branch|pull_requests\b)")
COMMENT_COMMIT = re.compile(r"refs/pull/|\bsteps\.[\w-]{1,100}\.outputs\.(?:pr_)?head_(?:sha|ref)\b")
FETCHES_PR = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b[^\n]{0,300}?\bpull/[^/\n]{1,200}/(?:head|merge)\b")
RUN_REPO = r"github\.event\.workflow_run\.head_repository\."
RUN_SAME_REPO = re.compile(
    RUN_REPO + r"(?:full_name\s*==\s*(?:github\.repository\b|'[^'\n]+')|fork\s*==\s*false|"
    r"id\s*==\s*github\.repository_id|owner\.login\s*==\s*(?:github\.repository_owner|'[^'\n]+'))|"
    r"(?:github\.repository|'[^'\n]{1,200}')\s*==\s*" + RUN_REPO + r"full_name|!\s*" + RUN_REPO + r"fork\b")
RUN_EVENT = re.compile(r"github\.event\.workflow_run\.event\s*(==|!=)\s*'(\w+)'")
EVENT_NAME = re.compile(r"github\.event_name\s*==\s*'(\w+)'")
PR_EVENTS = {"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
# A check on who commented: the author's role, a named person, or a lookup of their permission or team.
PERSON = r"github\.(?:actor|triggering_actor|event\.(?:comment\.user|sender)\.login)"
CHECKS_PERSON = re.compile(
    PERSON + r"\s*==(?!\s*github\.event\.issue\b)|'\s*==\s*" + PERSON + r"|\bcontains\([^\n]{0,300}?,\s*" + PERSON + r"\s*\)|"
    r"getCollaboratorPermissionLevel|getMembershipForUserInOrg|checkMembershipForUser|checkCollaborator\b|"
    r"collaborators/[^\s]{1,200}/permission|(?:user|actor)s?-permissions?\b|(?:teams?|org)-member", re.IGNORECASE)
TRUSTED_ROLE = re.compile(r"\b(?:OWNER|MEMBER|COLLABORATOR)\b")
SECRET_USED = re.compile(r"\bsecrets\s*(?:\.\s*(?!GITHUB_TOKEN\b)\w|\[)|\(\s*secrets\s*\)", re.IGNORECASE)
REFUSED = " This version of `actions/checkout` refuses a fork's code here, so only a branch of this repository gets in."
MAX_LOOKUPS = 50                        # needed jobs followed, and folders told apart, for one job


def _checks_person(text: str) -> bool:
    return bool(CHECKS_PERSON.search(text) or ("author_association" in text and TRUSTED_ROLE.search(text)))


def _step_checks_person(step: Step) -> bool:
    script = step.with_.get("script")
    parts = (step.if_, step.uses, step.run, script if isinstance(script, Scalar) else None)
    return any(part is not None and _checks_person(str(part)) for part in parts)


def _checking_jobs(wf: Workflow) -> Dict[str, Tuple[Job, bool]]:
    """Job id -> the job, and whether its condition or a step checks who commented."""
    return {j.id: (j, bool(j.if_ and _checks_person(j.if_)) or any(map(_step_checks_person, j.steps))) for j in wf.jobs}


def _needed_job_checks_person(by_id: Dict[str, Tuple[Job, bool]], job: Job) -> bool:
    """A job this one waits for checks who commented."""
    todo = list(job.needs)
    seen: Set[str] = set()
    while todo and len(seen) < MAX_LOOKUPS:
        needed, checks = by_id.get(todo.pop(), (None, False))
        if needed is None or needed.id in seen:
            continue
        if checks:
            return True
        seen.add(needed.id)
        todo.extend(needed.needs)
    return False


def _uses_secret(node: object, known: Dict[int, bool]) -> bool:
    """Whether a value anywhere under `node` reads a secret other than the job token. `known` holds the answers for
    the nodes of one file, as aliases make many jobs share a node."""
    if id(node) not in known:
        if isinstance(node, Scalar):
            known[id(node)] = SECRET_USED.search(node) is not None
        else:
            inside = list(node.values()) if isinstance(node, dict) else node if isinstance(node, list) else []
            known[id(node)] = any([_uses_secret(child, known) for child in inside])
    return known[id(node)]


def _can_write(permissions: object) -> bool:
    """Whether `permissions:` leaves the job token a write scope. Absent, the repository's default may."""
    if isinstance(permissions, dict):
        return any(str(value).strip() == "write" for value in permissions.values())
    return str(permissions).strip() != "read-all"


def _worth_stealing(wf: Workflow, job: Job, known: Dict[int, bool]) -> bool:
    permissions = job.permissions if job.permissions is not None else wf.permissions
    return _can_write(permissions) or _uses_secret(job.body, known) or _uses_secret(wf.doc.get("env"), known)


def _never_after_pull_request(ctx: Context, wf: Workflow) -> bool:
    """Every workflow that starts this one is in the repository, and none of them runs for pull requests."""
    def by_name() -> Dict[str, List[Workflow]]:
        out: Dict[str, List[Workflow]] = {}
        for path, other in _workflows(ctx):
            name = other.doc.get("name")
            out.setdefault(str(name).strip() if isinstance(name, Scalar) and name.strip() else path, []).append(other)
        return out
    names = workflows.started_by(wf)
    known = ctx.memo("ci:workflows_by_name", by_name)
    return bool(names) and all(n in known and not any(PR_EVENTS & set(w.triggers) for w in known[n]) for n in names)


def _runs_for_pull_requests(condition: str, trigger: str) -> bool:
    """False when an `if:` limits the job or step to other events than a pull request's."""
    names = EVENT_NAME.findall(condition)
    if names and trigger not in names:
        return False
    if trigger != "workflow_run":
        return True
    events = RUN_EVENT.findall(condition)
    only = {event for op, event in events if op == "=="}
    return not (("!=", "pull_request") in events or (only and not only & PR_EVENTS))


def _refuses_forks(ctx: Context, path: str, step: Step) -> bool:
    """`actions/checkout` v7, and the floating tags of older versions since July 2026, stop at a fork's commit in a
    `pull_request_target`, or in a `workflow_run` that a pull request started, unless the step allows it."""
    allowed = step.with_.get("allow-unsafe-pr-checkout")
    if step.uses is None or (isinstance(allowed, Scalar) and allowed.strip().lower() != "false"):
        return False
    ref = str(step.uses).rpartition("@")[2].strip()
    return bool(re.match(r"^v\d{1,4}$", ref)) or (_checkout_major(ctx, path, step.uses) or 0) >= 7


def _pr_checkout(ctx: Context, path: str, step: Step, trigger: str) -> Optional[Tuple[int, str, str]]:
    """(line, the script left after the checkout, why no fork's code arrives or "") when a step gets the pull
    request's code."""
    if _action_name(step.uses) == "actions/checkout":
        for key in ("ref", "repository"):
            value = step.with_.get(key)
            if not isinstance(value, Scalar):
                continue
            line = step.with_.key_lines.get(key, step.line)
            if trigger == "issue_comment":
                if COMMENT_COMMIT.search(value):
                    return line, "", ""
            elif RUN_COMMIT.search(value) or RUN_COMMIT.search(str(step.with_.get("repository") or "")):
                return line, "", REFUSED if _refuses_forks(ctx, path, step) else ""
            elif RUN_BRANCH.search(value):
                return line, "", (" The branch is looked up in this repository, so a fork's code isn't fetched, but a "
                                  "collaborator's branch is.")
    if step.run is not None:
        script = str(step.run)
        m = FETCHES_PR.search(script)
        if m:
            index = script.count("\n", 0, m.start())
            return step.run.line_map[min(index, len(step.run.line_map) - 1)], script[m.end():], ""
    return None


def _privileged_checkouts(ctx: Context, path: str, wf: Workflow, trigger: str) -> Iterable[Hit]:
    """A `workflow_run` or `issue_comment` job that checks out a pull request's code and then runs it."""
    if trigger == "workflow_run" and _never_after_pull_request(ctx, wf):
        return
    known: Dict[int, bool] = {}
    by_id = _checking_jobs(wf) if trigger == "issue_comment" else {}
    for job in wf.jobs:
        condition = str(job.if_ or "")
        if not _runs_for_pull_requests(condition, trigger):
            continue
        checked: Optional[bool] = None        # who may start it: worked out at the first checkout
        last_run: Dict[str, int] = {}         # folder of the checkout -> the last step that runs code from it
        runners: Optional[List[int]] = None   # the steps that run code from any checkout, the last one first
        for i, step in enumerate(job.steps):
            found = _pr_checkout(ctx, path, step, trigger)
            if found is None or not _runs_for_pull_requests(str(step.if_ or ""), trigger):
                continue
            line, rest, own_code = found
            folder = "" if rest else _own_folder(step)
            if folder not in last_run:
                if len(last_run) >= MAX_LOOKUPS:
                    break
                if runners is None:
                    runners = [k for k in reversed(range(len(job.steps))) if _runs_checkout([job.steps[k]])]
                last_run[folder] = next((k for k in runners if k > i and _runs_checkout([job.steps[k]], folder)), -1)
            if last_run[folder] <= i and not _runs_checkout([Step(line, run=Scalar(rest))]):
                continue
            if checked is None:
                if not _worth_stealing(wf, job, known):
                    break                     # a read-only token and no secret: the code gains nothing
                checked = (bool(RUN_SAME_REPO.search(condition)) if trigger == "workflow_run" else
                           _checks_person(condition) or _needed_job_checks_person(by_id, job)
                           or any(map(_step_checks_person, job.steps[:i])))
            gate = str(step.if_ or "")
            extra = own_code
            if trigger == "workflow_run":
                if checked or RUN_SAME_REPO.search(gate):
                    extra = (" The job only runs for branches of this repository, so outsiders can't reach it; a "
                             "collaborator's branch still runs with the secrets.")
                message = ("This `workflow_run` job checks out the code of the pull request that started it, then runs "
                           "it with your secrets or a write token.")
            else:
                if checked or _checks_person(gate):
                    extra = (" The job checks who wrote the comment, so an outsider can't start it, but the code can "
                             "change between the review and the checkout. Check out the commit that was reviewed.")
                message = ("This `issue_comment` job checks out a pull request's code when somebody comments on it, "
                           "then runs it with your secrets or a write token.")
            yield _hit(ctx, path, line, message + extra, severity="medium" if extra else "")


@detector("ci_prt_checkout")
def prt_checkout(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, wf in _workflows(ctx):
        for trigger in ("workflow_run", "issue_comment"):
            if trigger in wf.triggers:
                yield from _privileged_checkouts(ctx, path, wf, trigger)
        if "pull_request_target" not in wf.triggers:
            continue
        for job in wf.jobs:
            gated = bool(job.if_ and SAME_REPO_GATE.search(job.if_))
            for i, step in enumerate(job.steps):
                gated = gated or _stops_forks(step)
                severity, extra = ("high", GATED) if gated else ("", "")
                then_runs = ", which then runs with your secrets and a write token"
                folder = _own_folder(step)
                if gated and not _runs_checkout(job.steps[i + 1:], folder):
                    severity, extra, then_runs = "medium", GATED_IDLE, ""
                    if folder and str(step.with_.get("persist-credentials") or "").strip() == "false":
                        severity = "info"
                if _action_name(step.uses) == "actions/checkout":
                    for key in ("ref", "repository"):
                        val = step.with_.get(key)
                        if isinstance(val, Scalar) and PR_HEAD.search(val):
                            line = step.with_.key_lines.get(key, step.line)
                            if not gated and _refuses_forks(ctx, path, step):
                                severity, extra = "medium", REFUSED
                            yield _hit(ctx, path, line,
                                       f"This `pull_request_target` job checks out the pull request's own code{then_runs}."
                                       + extra,
                                       severity=severity)
                            break
                if step.run is not None:
                    for idx, text in enumerate(str(step.run).split("\n")):
                        if FETCHES_PR.search(text) or (
                                re.search(r"\bgit\s+(?:fetch|checkout|switch)\b", text) and PR_HEAD.search(text)):
                            line = step.run.line_map[min(idx, len(step.run.line_map) - 1)]
                            yield _hit(ctx, path, line,
                                       "This `pull_request_target` job fetches the pull request's code in a script."
                                       + extra, severity=severity)


# ---------------------------------------------------------------------------- CI-004

UNTRUSTED = re.compile(r"github\.event\.[A-Za-z0-9_.\-*\[\]'\"]+|github\.head_ref")
# Fields an outsider can't fill with text: numbers, IDs, SHAs, timestamps, booleans, GitHub-built URLs.
SAFE_TAIL = re.compile(
    r"\.(?:number|id|node_id|sha|[a-z_]+_sha|before|after|run_id|run_number|run_attempt|size|additions|"
    r"deletions|changed_files|commits|comments|draft|merged|locked|forced|created|deleted|[a-z_]+_at|"
    r"[a-z_]+_count|html_url)$"
)
# Values GitHub picks from a fixed set, or that only repository admins can set.
SAFE_EXACT = {"github.event.action", "github.event.repository.default_branch"}
SAFE_LINK = re.compile(r"\._links\.[a-z_]+\.href$")
# GitHub limits logins to [A-Za-z0-9-] and repository names to [A-Za-z0-9._-]: no shell syntax fits.
STRUCTURED = re.compile(r"\.(?:full_name|login)$|\.repo\.name$")
DISPATCH_INPUT = re.compile(r"^github\.event\.inputs(?:\.([A-Za-z0-9_-]+)|\[['\"]([A-Za-z0-9_-]+)['\"]\])$")
FIXED_INPUT_TYPES = {"choice", "boolean", "number", "environment"}


def _expressions(text: str) -> Iterator[Tuple[int, str]]:
    """(offset, contents) of each `${{ ... }}`."""
    for start, end in enclosed(text, "${{", "}}"):
        yield start, text[start + 3:end - 2]


def _classify(wf: Workflow, expr: str) -> Optional[Tuple[str, str]]:
    """None when the value can't carry shell syntax; else (severity, reason). "" = the rule's severity."""
    if expr in SAFE_EXACT or SAFE_TAIL.search(expr) or SAFE_LINK.search(expr):
        return None
    m = DISPATCH_INPUT.match(expr)
    if m:
        types = wf.input_types.get(m.group(1) or m.group(2), [])
        if types and all(t in FIXED_INPUT_TYPES for t in types):
            return None
        return ("medium", "only people with write access can start this workflow, but any of them (or a stolen "
                          "token) can turn this input into commands that run with its secrets")
    if STRUCTURED.search(expr):
        return ("info", "GitHub restricts this value to letters, digits, `-`, `_` and `.`, so it can't carry "
                        "shell syntax; pass it through `env:` anyway")
    return ("", "text an outsider controls can become shell commands")


# `toJSON(...)` on its own is a complete JavaScript value; inside quotes or a template it isn't.
AS_JSON = re.compile(r"\s*toJSON\(\s*[\w.*\[\]'-]+\s*\)\s*", re.IGNORECASE)
INPUT = re.compile(r"(?<![\w.-])inputs(?:\.([A-Za-z0-9_-]+)|\[['\"]([A-Za-z0-9_-]+)['\"]\])")
Tainted = Dict[str, Tuple[str, str]]              # an action's input -> (severity, the event text a workflow puts in it)


def _worst(wf: Workflow, rule: Rule, expr: str) -> Optional[Tuple[int, str, str, str]]:
    """(rank, severity, value, reason) of the most dangerous event text in one `${{ }}` expression."""
    worst: Optional[Tuple[int, str, str, str]] = None
    for m in UNTRUSTED.finditer(expr):
        found = _classify(wf, m.group(0))
        if found is not None:
            rank = SEVERITY_RANK[found[0] or rule.severity]
            if worst is None or rank < worst[0]:
                worst = (rank, found[0], m.group(0), found[1])
    return worst


def _step_scripts(step: Step) -> Iterable[Tuple[Scalar, bool]]:
    """(text, is JavaScript) of each script a step runs."""
    if step.run is not None:
        yield step.run, False
    script = step.with_.get("script")
    if _action_name(step.uses) == "actions/github-script" and isinstance(script, Scalar):
        yield script, True


def _injections(ctx: Context, rule: Rule, path: str, wf: Workflow, steps: Sequence[Step],
                tainted: Optional[Tainted] = None) -> Iterable[Hit]:
    for step in steps:
        for script, js in _step_scripts(step):
            for idx, text in enumerate(str(script).split("\n")):
                worst: Optional[Tuple[int, str, str, str]] = None
                for at, expr in _expressions(text):
                    if js and AS_JSON.fullmatch(expr) and not _in_quotes(text, at):
                        continue
                    found = [_worst(wf, rule, expr)]
                    for m in INPUT.finditer(expr) if tainted else ():
                        source = tainted.get(m.group(1) or m.group(2)) if tainted else None
                        if source:
                            found.append((SEVERITY_RANK[source[0] or rule.severity], source[0], m.group(0),
                                          f"a workflow in this repository fills it from `{source[1]}`"))
                    for one in found:
                        if one is not None and (worst is None or one[0] < worst[0]):
                            worst = one
                if worst:
                    line = script.line_map[min(idx, len(script.line_map) - 1)]
                    yield _hit(ctx, path, line, f"`{worst[2]}` is pasted into the script before it runs: "
                                                f"{worst[3]}.", severity=worst[1])


def _in_quotes(line: str, at: int) -> bool:
    """Whether a quote or a template opened earlier on the line is still open at `at`."""
    before = line[max(0, at - MAX_SCRIPT_LINE):at]
    return any(before.count(quote) % 2 for quote in "'\"`")


def _tainted_inputs(ctx: Context, rule: Rule) -> Dict[str, Tainted]:
    """Folder of a local action -> its inputs that a workflow step fills with text an outsider writes."""
    out: Dict[str, Tainted] = {}
    for _path, wf in _workflows(ctx):
        for job in wf.jobs:
            for step in job.steps:
                uses = str(step.uses or "").strip()
                if not uses.startswith("./"):
                    continue
                for name, value in step.with_.items():
                    exprs = _expressions(value) if isinstance(value, Scalar) else ()
                    for worst in (_worst(wf, rule, expr) for _at, expr in exprs):
                        if worst and worst[1] != "info":
                            out.setdefault(uses[2:].rstrip("/"), {}).setdefault(name, (worst[1], worst[2]))
    return out


@detector("ci_script_injection")
def script_injection(ctx: Context, rule: Rule) -> Iterable[Hit]:
    input_types: Dict[str, List[str]] = {}
    for path, wf in _workflows(ctx):
        for name, types in wf.input_types.items():
            input_types.setdefault(name, []).extend(types)
        for job in wf.jobs:
            yield from _injections(ctx, rule, path, wf, job.steps)
    # A composite action's scripts run inside the workflow that calls it, with that workflow's event and token.
    actions = [(path, workflows.parse_action(ctx.text(path) or "")) for path in _action_files(ctx)]
    composite = [(path, action) for path, action in actions if action is not None and action.using == "composite"]
    if composite:
        tainted = _tainted_inputs(ctx, rule)
        caller = Workflow(workflows.Map(), {}, None, 0, [], 0, input_types)
        for path, action in composite:
            yield from _injections(ctx, rule, path, caller, action.steps, tainted.get(path.rpartition("/")[0]))


# ---------------------------------------------------------------------------- CI-005

# A Gradle task that pushes git refs: reckon's `reckonTagPush`, gradle-git's `gitPush`, `pushTag`.
GRADLE_PUSH = re.compile(r"\bgradlew?\b[^\n]*?\s:?(?:[\w-]+:)*\w*(?:[a-z]Push|pushTags?|[Pp]ushTag)\b")
PUSHING_ACTIONS = {
    "stefanzweifel/git-auto-commit-action", "endbug/add-and-commit", "ad-m/github-push-action",
    "korthout/backport-action", "tibdex/backport", "sqren/backport-github-action",
    "devops-infra/action-commit-push", "peter-evans/create-pull-request",
}
# `git push`, with global options such as `-c key=value` or `-C dir` before the subcommand.
GIT_PUSH = re.compile(r"\bgit(?:\s+-{1,2}[\w.=/:-]+(?:\s+[^\s-]\S*)?)*\s+push\b")
GIT_TAG = re.compile(r"\bgit\s+tag\b")
PUSH_WORD = re.compile(r"\bpush\b")
DEFAULT_TOKEN = re.compile(r"^\$\{\{\s*(?:github\.token|secrets\.GITHUB_TOKEN)\s*\}\}$")
# zizmor's artipacked "dangerous" upload paths: the workspace itself.
WORKSPACE_UPLOAD = re.compile(r"^(?:\.|\./|\.\.|\.\./)$|github\.workspace")
VERSION_COMMENT = re.compile(r"#\s*v?(\d{1,4})(?:\.\d{1,9}){0,3}\b")
MAX_SCRIPT_LINE = 8192


# A fastlane lane named for a push, a tag or a git-flow finish runs git with the checkout's credentials.
# (The gh CLI merges and creates releases through the API with GH_TOKEN, so it doesn't count.)
FASTLANE_LANE = re.compile(r"\bfastlane\s+(?:(?:android|ios|mac)\s+)?(?P<lane>[A-Za-z][\w-]{0,100})")
FASTLANE_PUSH_WORDS = {"push", "tag", "hotfix", "finish"}


def _fastlane_pushes(line: str) -> bool:
    """`fastlane tag_and_push_release`, `fastlane android hotfix-finish`: a lane named for pushing."""
    m = FASTLANE_LANE.search(line)
    return m is not None and bool(set(re.split(r"[_-]", m.group("lane").lower())) & FASTLANE_PUSH_WORDS)


# `git remote set-url origin https://${{ secrets.X }}@github.com/...`: the token goes into .git/config.
TOKEN_REMOTE = re.compile(r"\bgit\s+remote\s+(?:set-url|add)\b[^\n]{0,200}?https://[^\s@]{0,100}\$\{\{\s*"
                          r"(secrets\.\w+|github\.token)\s*\}\}[^@\s]{0,100}@")


def _token_remote(steps: Sequence[Step]) -> Optional[str]:
    """The secret a step writes into the remote URL, if any."""
    for s in steps:
        if s.run is None:
            continue
        for line in str(s.run).split("\n"):
            if len(line) <= MAX_SCRIPT_LINE:
                m = TOKEN_REMOTE.search(line)
                if m:
                    return m.group(1)
    return None


def _pushes(text: str) -> bool:
    for line in text.split("\n"):
        if len(line) > MAX_SCRIPT_LINE:
            continue
        if GIT_PUSH.search(line) or _fastlane_pushes(line) or TOKEN_REMOTE.search(line) or GRADLE_PUSH.search(line):
            return True
        tag = GIT_TAG.search(line)
        rest = line[tag.end():] if tag else ""
        if "&&" in rest and PUSH_WORD.search(rest, rest.index("&&")):
            return True
    return False


def _job_pushes(steps: Sequence[Step]) -> bool:
    return any(_action_name(s.uses) in PUSHING_ACTIONS or (s.run is not None and _pushes(s.run)) for s in steps)


def _uploads_workspace(steps: Sequence[Step]) -> bool:
    for s in steps:
        if _action_name(s.uses) == "actions/upload-artifact":
            p = s.with_.get("path")
            if isinstance(p, Scalar) and any(WORKSPACE_UPLOAD.search(x.strip()) for x in p.split("\n")):
                return True
    return False


def _checkout_major(ctx: Context, path: str, uses: Scalar) -> Optional[int]:
    """The checkout's major version: from the tag, or from a SHA pin's `# vN` comment (unverified)."""
    ref = str(uses).rpartition("@")[2].strip()
    if SHA40.match(ref):
        lines = ctx.memo(("ci:lines", path), lambda: (ctx.text(path) or "").split("\n"))   # once per file, not per step
        raw = lines[uses.line - 1] if 0 < uses.line <= len(lines) else ""
        m = VERSION_COMMENT.search(raw)
    else:
        m = re.match(r"^v?(\d{1,4})(?:\.|$)", ref)
    return int(m.group(1)) if m else None


@detector("ci_persist_credentials")
def persist_credentials(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, wf in _workflows(ctx):
        for job in wf.jobs:
            for i, step in enumerate(job.steps):
                if step.uses is None or _action_name(step.uses) != "actions/checkout":
                    continue
                val = step.with_.get("persist-credentials")
                setting = str(val).strip().lower() if isinstance(val, Scalar) else None
                if setting == "false":
                    continue
                if isinstance(val, Scalar) and "${{" in val:
                    ctx.note_unknown(f"{path}:{val.line}: persist-credentials is set by an expression.")
                    continue
                later = job.steps[i + 1:]
                pushes = _job_pushes(later)
                token = step.with_.get("token")
                custom = isinstance(token, Scalar) and bool(token.strip()) and not DEFAULT_TOKEN.match(token.strip())
                line = step.uses.line
                if setting == "true" and pushes:
                    yield _hit(ctx, path, line, "`persist-credentials: true` is set on purpose and this job pushes. "
                                                "Every later step can still read the token.", severity="info")
                elif setting == "true":
                    yield _hit(ctx, path, line,
                               "`persist-credentials: true` keeps the token on disk, but nothing in this job pushes. "
                               "Set it to false unless a later step needs git credentials.",
                               severity="high" if custom else "", acknowledged="persist-credentials: true")
                elif pushes and _token_remote(later):
                    yield _hit(ctx, path, line,
                               f"This job pushes, and a step writes `{_token_remote(later)}` into the remote URL, so the "
                               "token stays in .git/config whatever `persist-credentials` says, and every later step "
                               "(third-party actions included) can read it. Pass the token only to the push, for "
                               "example in an `http.extraheader` for that one command.",
                               severity="high" if custom else "")
                elif pushes:
                    yield _hit(ctx, path, line, "This job pushes, so it needs the token: say so with "
                                                "`persist-credentials: true`, or set it to false and pass the token "
                                                "only to the push.", severity="low")
                elif custom:
                    yield _hit(ctx, path, line,
                               "`actions/checkout` stores the `token:` you passed (a PAT or app token, usually broader "
                               "than GITHUB_TOKEN) on disk for every later step, and nothing in this job pushes.",
                               severity="high")
                elif (_checkout_major(ctx, path, step.uses) or 0) >= 6 and not _uploads_workspace(later):
                    yield _hit(ctx, path, line, "`actions/checkout` v6+ keeps the job token in a file under "
                                                "$RUNNER_TEMP that every later step can read.", severity="low")
                elif not _can_write(job.permissions if job.permissions is not None else wf.permissions):
                    yield _hit(ctx, path, line, "`actions/checkout` leaves the job token in .git/config for every later "
                                                "step. `permissions:` makes that token read-only, so it gives little.",
                               severity="low")
                else:
                    yield _hit(ctx, path, line,
                               "`actions/checkout` leaves the job token in .git/config for every later step.")


# ---------------------------------------------------------------------------- tree inventory

# safety.walk only lists text files worth reading. Signing material and lockfiles have other
# extensions, so these rules list names (never contents): Context.all_names.
def _all_names(ctx: Context) -> List[str]:
    return ctx.all_names()


# ---------------------------------------------------------------------------- CI-006

KEY_FILE_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".p8")
# Android's debug keystore is generated by the SDK and signs nothing that ships.
HARMLESS_KEYS = {"debug.keystore"}
PASSWORD_LINE = re.compile(
    r"^[ \t]*(storePassword|keyPassword|[A-Z_]*(?:KEYSTORE|STORE|KEY)_PASSWORD)[ \t]*[=:][ \t]*(\S.*)$", re.MULTILINE
)
TEST_DIR = re.compile(r"^(?:tests?|testing|testdata|test-data|test-resources|fixtures|testfixtures|androidtest|"
                      r"unittests?|[a-z0-9_-]*tests)$", re.IGNORECASE)
DEBUG_WORD = re.compile(r"(?:^|[^a-z])debug(?:[^a-z]|$)", re.IGNORECASE)
NON_RELEASE_WORD = re.compile(r"(?:^|[^a-z])(?:nightly|qa|alpha|beta|staging|dev|internal|ci)(?:[^a-z]|$)",
                              re.IGNORECASE)
TEST_WORD = re.compile(r"(?:^|[^a-z])(?:test|example|sample|dummy)(?:[^a-z]|$)", re.IGNORECASE)
RELEASE_WORD = re.compile(r"release|upload|prod|store|distribution", re.IGNORECASE)
# The nearest enclosing signing block: getByName("debug") / create("release") / debug { ... }.
SIGNING_BLOCK = re.compile(r"""(?:getByName|create|register|maybeCreate)\(\s*["'](\w+)["']\s*\)|^[ \t]*(\w+)[ \t]*\{""")
# Android's public debug password, in a .properties file that names the keystore.
ANDROID_PASSWORD = re.compile(r"^[ \t]*[\w.]*(?:store|key)[._]?pass(?:word)?[ \t]*[=:][ \t]*[\"']?android[\"']?[ \t]*$",
                              re.IGNORECASE | re.MULTILINE)
BLOCK_LOOKBACK = 15


def _in_debug_signing_block(text: str, base: str) -> bool:
    lines = text.split("\n")
    for n, line in enumerate(lines):
        if base not in line:
            continue
        for back in range(n, max(-1, n - BLOCK_LOOKBACK), -1):
            m = SIGNING_BLOCK.search(lines[back])
            if m:
                if (m.group(1) or m.group(2)).lower() == "debug":
                    return True
                break
    return False


# Where a build or workflow says what unlocks a keystore.
KEYSTORE_PASSWORD = re.compile(
    r"\b(?:storePassword|keyPassword|store_?pass\w*|key_?pass\w*)\b[\"']?\s*(?:=|:|\(|\s)\s*(?P<v1>[^\n,)]+)"
    r"|--(?:ks|key)-pass\s+(?P<v2>\S+)|-(?:storepass|keypass)\s+(?P<v3>\S+)", re.IGNORECASE)
EXTERNAL_VALUE = re.compile(r"getenv|System\.env|secrets\.|\benv\.|environmentOrGradleValue|findProperty|"
                            r"getProperty|properties\s*\[|providers\.|project\.property|\$|^\s*(?:env|file):", re.IGNORECASE)
LITERAL_VALUE = re.compile(r"""^\s*(?:pass:)?(?:"[^"$\n]+"|'[^'$\n]+'|[^\s"'$(){}]+)\s*$""")
PASSWORD_WINDOW = 15


def _same_block(lines: List[str], n: int) -> List[str]:
    """Lines near line n that belong to its Gradle signing block: the window stops at another block's
    header or a closing brace, so the debug config's password never speaks for the release keystore."""
    out = [lines[n]]
    for k in range(n - 1, max(-1, n - PASSWORD_WINDOW - 1), -1):
        if SIGNING_BLOCK.search(lines[k]) or lines[k].strip().startswith("}"):
            break
        out.append(lines[k])
    for k in range(n + 1, min(len(lines), n + PASSWORD_WINDOW + 1)):
        if SIGNING_BLOCK.search(lines[k]) or lines[k].strip().startswith("}"):
            break
        out.append(lines[k])
    return out


def _keystore_password(ctx: Context, base: str) -> str:
    """"literal" when a build file or workflow that names the keystore holds its password in the clear,
    "external" when the password comes from the environment or CI secrets, "" when masaudit can't tell or finds
    only a template's placeholder or a comment."""
    found = set()
    for p in ctx.files(".gradle", ".kts", ".yml", ".yaml", ".sh", ".properties"):
        text = ctx.text(p) or ""
        if base not in text:
            continue
        lines = text.split("\n")
        for n, line in enumerate(lines):
            if base not in line:
                continue
            for near in _same_block(lines, n):
                if len(near) > MAX_SCRIPT_LINE:
                    continue
                for m in KEYSTORE_PASSWORD.finditer(near):
                    value = (m.group("v1") or m.group("v2") or m.group("v3") or "").strip()
                    if not value:
                        continue
                    if EXTERNAL_VALUE.search(value):
                        found.add("external")
                    elif LITERAL_VALUE.match(value) and value.strip("\"'").lower() not in ("null", "none", ""):
                        text_value = value.strip("\"'")
                        template = NOT_A_PASSWORD.fullmatch(text_value) and text_value != "android"
                        in_comment = near.lstrip().startswith(("#", "//", "*"))
                        found.add("unclear" if template or in_comment else "literal")
    if "literal" in found:
        return "literal"
    return "external" if found == {"external"} else ""


def _debug_keystore(ctx: Context, base: str) -> bool:
    if DEBUG_WORD.search(base):
        return True
    for p in ctx.files(".gradle", ".gradle.kts"):
        text = ctx.text(p) or ""
        if base in text and _in_debug_signing_block(text, base):
            return True
    for p in ctx.files(".properties"):
        text = ctx.text(p) or ""
        if base in text and ANDROID_PASSWORD.search(text):
            return True
    return False


# `storePassword = "x"`, `storePassword "x"`, `setStorePassword("x")`: the whole value is one literal.
GRADLE_PASSWORD = re.compile(
    r"(?<!\w)(?P<key>(?:set)?[sS]torePassword|(?:set)?[kK]eyPassword)(?:[ \t]*=\s{0,40}|[ \t]*\([ \t]*|[ \t]+)"
    r"(?P<q>[\"'])(?P<value>[^\"'\n]{1,200})(?P=q)[ \t]*\)?[ \t]*(?=[;}\n]|$)")
# `signingConfigs.release.` or `signingConfigs.getByName("release").` before the setting.
CONFIG_PATH = re.compile(r"\bsigningConfigs\s?(?:\.\s?(\w{1,60})|\.\s?\w{1,30}\(\s?[\"'](\w{1,60})[\"']\s?\)|"
                         r"\[\s?[\"'](\w{1,60})[\"']\s?\])\s?\.\s?$")
# Android's public debug password, and what templates write where the password goes.
NOT_A_PASSWORD = re.compile(r"(?:android|password|secret|change.?(?:me|it)|(?:your|my|the|enter|insert|replace|add)[\W_].*|"
                            r"your\w*|my(?:store|key|pass)\w*|<.*|x+|\*+|\.+|todo.*|fixme.*|none|null|empty|dummy.*|example.*|"
                            r"sample.*|fake.*|placeholder.*|(?:store|key)_?pass(?:word)?)", re.IGNORECASE)
STORE_FILE = re.compile(r"\bstoreFile\b[^\n]{0,100}?[\"']([^\"'\n]{1,200})[\"']")
SIGNING_BODY = 4000


def _signing_config_of(code: str, blank: str, at: Sequence[int]) -> Iterator[Optional[Tuple[str, int, int]]]:
    """(name, body start, body end) of the signing config that holds each offset, in one pass over the blocks."""
    stack: List[Tuple[gradle.Block, Optional[gradle.Block]]] = []     # open blocks, each with the config it is in
    blocks = gradle.blocks(code, blank)
    k = 0
    for offset in at:
        while k < len(blocks) and blocks[k].start < offset:
            block = blocks[k]
            while stack and stack[-1][0].body_end <= block.start:
                stack.pop()
            parent, config = stack[-1] if stack else (None, None)
            stack.append((block, config or (block if parent is not None and parent.name == "signingConfigs" else None)))
            k += 1
        while stack and stack[-1][0].body_end <= offset:
            stack.pop()
        inside = stack[-1][1] if stack else None
        if inside is not None:
            yield inside.name, inside.body_start, inside.body_end
            continue
        path = CONFIG_PATH.search(code, max(0, offset - 160), offset)
        yield (path.group(1) or path.group(2) or path.group(3), offset, offset) if path else None


def _gradle_passwords(ctx: Context) -> Iterable[Hit]:
    """A signing password written as text in a Gradle file, one level below the rule's severity as the keystore isn't
    there: one finding per signing config."""
    committed = {name.rsplit("/", 1)[-1] for name in _all_names(ctx) if name.lower().endswith(KEY_FILE_SUFFIXES)}
    for path in ctx.files(".gradle", ".kts"):
        if "Password" not in (ctx.text(path) or ""):
            continue
        code, blank = ctx.code(path) or "", ctx.code(path, keep_strings=False) or ""
        found = [m for m in GRADLE_PASSWORD.finditer(code)
                 if blank.startswith(m.group("key"), m.start())             # not inside a string
                 and not (m.group("q") == '"' and "$" in m.group("value"))    # not "$variable"
                 and not NOT_A_PASSWORD.fullmatch(m.group("value").strip())]
        reported = set()
        for m, config in zip(found, _signing_config_of(code, blank, [m.start() for m in found])):
            if config is None or DEBUG_WORD.search(config[0]) or config[:2] in reported:
                continue
            name, start, end = config
            reported.add((name, start) if start < end else (name, m.start()))
            store = STORE_FILE.search(code, start, min(end, start + SIGNING_BODY))
            if store is not None and store.group(1).rsplit("/", 1)[-1] in committed:
                continue                      # the finding for the keystore covers both
            testers = NON_RELEASE_WORD.search(name) or TEST_WORD.search(name)
            yield Hit(path, ctx.line_of(code, m.start()), f"{m.group('key')} …[masked]",
                      f"The `{name}` signing config has its password written in the build file, so everyone who can read "
                      "the repository has it. masaudit found no keystore for it in the repository, so a thief still "
                      "needs that file." + (" By its name, it signs builds for testers." if testers else ""),
                      severity="medium" if testers else "high")


_ENCRYPTING_FILTER = re.compile(r"\sfilter=(?:git-crypt(?:-[\w.-]+)?|crypt)(?:\s|$)")      # git-crypt, transcrypt


def _git_crypted(ctx: Context, path: str) -> bool:
    """.gitattributes sends the file through git-crypt or transcrypt, so the repository holds it encrypted."""
    rules = ctx.memo("git_crypt", lambda: [
        (line.split()[0], bool(_ENCRYPTING_FILTER.search(line)))
        for line in (ctx.text(".gitattributes") or "").splitlines()[:2000]
        if len(line.split()) > 1 and not line.startswith("#") and "filter" in line])
    encrypted = False
    for pattern, on in rules:                         # the last matching line wins
        if _attribute_matches(pattern, path):
            encrypted = on
    return encrypted


def _attribute_matches(pattern: str, path: str) -> bool:
    """A .gitattributes pattern: with a slash it is matched from the root, folder by folder; without one, on the name."""
    if "/" not in pattern.rstrip("/"):
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)
    want, have = pattern.strip("/").split("/"), path.split("/")
    if want[-1] == "**":
        want, have = want[:-1], have[:len(want) - 1]
    elif want[0] == "**":
        want, have = want[1:], have[-len(want) + 1:]
    return len(want) == len(have) and all(map(fnmatch.fnmatchcase, have, want))


@detector("ci_signing_material")
def signing_material(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in _all_names(ctx):
        base = path.rsplit("/", 1)[-1]
        if not base.lower().endswith(KEY_FILE_SUFFIXES) or base.lower() in HARMLESS_KEYS:
            continue
        if any(TEST_DIR.match(seg) for seg in path.split("/")[:-1]):
            continue
        if _debug_keystore(ctx, base):
            yield Hit(path, 0, base, f"`{base}` is a debug keystore (a debug signing config or Android's public "
                                     "`android` password). It signs nothing that ships.", severity="info")
            continue
        if _git_crypted(ctx, path):
            continue
        stem = base.rsplit(".", 1)[0]
        if TEST_WORD.search(stem) and not RELEASE_WORD.search(stem):
            yield Hit(path, 0, base, f"`{base}` is a test certificate or key by its name. Confirm that no real server "
                                     "or build accepts it.", severity="info")
            continue
        password = _keystore_password(ctx, base)
        kept_out = (" Its password is kept out of the repository (environment or CI secrets), but the keystore can "
                    "still be brute-forced offline.")
        in_clear = " Its password is in the repository too." if password == "literal" else ""
        if NON_RELEASE_WORD.search(base.rsplit(".", 1)[0]):
            yield Hit(path, 0, base, f"`{base}` looks like a signing key for a non-release build (nightly, QA, "
                                     "beta). Anyone who has it can sign builds your testers install as you."
                                     + (kept_out if password == "external" else in_clear),
                      severity="medium" if password == "external" else "high")
            continue
        if password == "external":
            yield Hit(path, 0, base, f"`{base}` looks like a signing key or certificate with its private key."
                                     + kept_out, severity="high")
            continue
        yield Hit(path, 0, base, f"`{base}` looks like a signing key or certificate with its private key." + in_clear)
    for path in ctx.files(".properties"):
        base = path.rsplit("/", 1)[-1]
        if base not in ("key.properties", "keystore.properties", "signing.properties", "gradle.properties"):
            continue
        text = ctx.text(path) or ""
        for m in PASSWORD_LINE.finditer(text):
            value = m.group(2).strip()
            if not value or value.startswith(("$", "<")) or value.lower() in ("changeme", "none", "null"):
                continue
            line = ctx.line_of(text, m.start(1))
            # Short passwords escape the generic masker, so build the snippet ourselves.
            yield Hit(path, line, f"{m.group(1)}=…[masked]",
                      f"`{base}` holds a signing password in source control.")
    yield from _gradle_passwords(ctx)


# ---------------------------------------------------------------------------- CI-007


@detector("ci_wrapper_checksum")
def wrapper_checksum(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(name="gradle-wrapper.properties"):
        text = ctx.text(path)
        if text is None:
            continue
        if re.search(r"^[ \t]*distributionSha256Sum[ \t]*=[ \t]*[0-9a-fA-F]{64}[ \t]*$", text, re.MULTILINE):
            continue
        m = re.search(r"^[ \t]*distributionUrl[ \t]*=", text, re.MULTILINE)
        line = ctx.line_of(text, m.start()) if m else 1
        yield _hit(ctx, path, line, "The Gradle download isn't checked against a known SHA-256.")


# ---------------------------------------------------------------------------- CI-008

VERIFY_METADATA = re.compile(r"<verify-metadata>\s{0,64}true\s{0,64}</verify-metadata>")


def _is_gradle_root(path: str) -> bool:
    return path.rsplit("/", 1)[-1] in ("settings.gradle", "settings.gradle.kts")


def _gradle_verified(ctx: Context) -> bool:
    """Gradle dependency verification with `<verify-metadata>true`: an unlisted version fails the build.

    The file is often over safety.MAX_FILE_BYTES, so it is found by name and only its first 16 KiB,
    where <configuration> sits, are read.
    """
    for p in ctx.all_names(excluded=True):
        if p == "gradle/verification-metadata.xml" or p.endswith("/gradle/verification-metadata.xml"):
            head = _read_head(ctx, p, 16384)
            if head and VERIFY_METADATA.search(head):
                return True
    return False


@detector("ci_missing_lockfile")
def missing_lockfile(ctx: Context, rule: Rule) -> Iterable[Hit]:
    names = ctx.all_names(excluded=True)        # a lockfile in an excluded folder still exists
    bases = {p.rsplit("/", 1)[-1] for p in names}
    gradle_roots = [p for p in ctx.files() if _is_gradle_root(p)]
    if not ctx.names_complete:
        return                                   # a lockfile may sit past the cap: all_names noted it
    if gradle_roots and not any(b.endswith(".lockfile") for b in bases):
        uses_locking = any("dependencyLocking" in (ctx.text(p) or "")
                           for p in ctx.files(".gradle", ".gradle.kts"))
        if not uses_locking and not _gradle_verified(ctx):
            yield Hit(gradle_roots[0], 0, "", "No `gradle.lockfile` was found, so builds can resolve "
                                              "different dependency versions over time.")
    spm = [p for p in ctx.files(name="Package.swift")]
    spm += [p for p in ctx.files(".pbxproj") if "XCRemoteSwiftPackageReference" in (ctx.text(p) or "")]
    if spm and "Package.resolved" not in bases:
        yield Hit(spm[0], 0, "", "No `Package.resolved` was found, so Swift packages can resolve "
                                 "different versions over time.")
