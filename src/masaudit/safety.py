# SPDX-License-Identifier: Apache-2.0
"""Reading untrusted repositories safely.

masaudit scans code it didn't write. It never follows a symlink outside the scan root,
never reads huge or binary files, never executes anything, and masks secrets in output.
"""

from __future__ import annotations

import json
import os
import re
import stat
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

MAX_FILE_BYTES = 2 * 1024 * 1024        # 2 MiB: source and config files are far smaller
# Large apps have big Xcode project files (Signal's is 2.5 MB); every project-level iOS check needs it.
MAX_PBXPROJ_BYTES = 16 * 1024 * 1024


def max_bytes(rel: str) -> int:
    """Size limit for one file: Xcode project files get more room than everything else."""
    return MAX_PBXPROJ_BYTES if rel.endswith("project.pbxproj") else MAX_FILE_BYTES
MAX_FILES = 200_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".gradle", ".idea", ".vscode", ".cxx", ".externalNativeBuild",
    "build", "out", "DerivedData", "Pods", "Carthage", "node_modules", ".dart_tool",
    "__pycache__", ".venv", "venv", ".tox", "xcuserdata", ".build", ".swiftpm",
    "intermediates", "generated", ".expo", ".expo-shared", "coverage", "dist", "web-build",
}

# Of those, the names that are also ordinary package names (`port/out`, an insurance app's `coverage`). Inside a source
# root, where build tools don't write, such a folder is the app's own code.
_PACKAGE_NAMES = {"build", "out", "intermediates", "generated", "coverage", "dist"}
_SOURCE_ROOT = re.compile(r"(?:^|/)(?:src/[^/]+/(?:java|kotlin)|Sources)(?:/|$)")
# The folder beside a project file that holds the sources, and the names that are still output there: TypeScript
# is often compiled into `src/dist`.
_SOURCES_BESIDE = {"pubspec.yaml": ("lib", set()), "package.json": ("src", {"dist", "out"})}
# A folder with one of these is a module of its own, so its `build` is build output wherever the module sits.
_MODULE_FILES = {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "pom.xml", "package.json", "pubspec.yaml", "Package.swift",
                 "CMakeLists.txt", "Android.mk"}

SCANNED_SUFFIXES = {
    ".kt", ".kts", ".java", ".swift", ".m", ".mm", ".h", ".xml", ".plist", ".pbxproj",
    ".xcconfig", ".entitlements", ".gradle", ".toml", ".properties", ".yml", ".yaml",
    ".json", ".pro", ".cfg", ".txt", ".strings", ".dart", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".xcprivacy",
    ".sq", ".sqm",    # SQLDelight tables and migrations
    ".c", ".cc", ".cpp", ".mk", ".podspec", ".storyboard", ".xib", ".sh",
    ".rules",         # Firebase Security Rules (firestore.rules, storage.rules)
    ".html", ".htm",  # pages bundled with the app and shown in a WebView
}
SCANNED_NAMES = {"Podfile", "Package.swift", "Cartfile", "gradlew", "CODEOWNERS", "Fastfile",
                 "contents", ".npmrc", ".yarnrc", ".yarnrc.yml", ".env"}
# AI coding-agent instructions (detectors/agents.py): Markdown an agent loads, by name or by folder. Other
# Markdown is never read, so documentation can't add findings.
AGENT_INSTRUCTION_NAMES = {"AGENTS.md", "AGENT.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                           ".clinerules", "copilot-instructions.md"}
AGENT_INSTRUCTION_DIR = re.compile(
    r"(?:^|/)(?:\.cursor/(?:rules|commands|agents)|\.windsurf/rules|\.clinerules|"
    r"\.github/(?:instructions|prompts|agents)|\.claude/(?:rules|commands|agents)|\.gemini/commands|"
    r"\.(?:claude|agents|github|gemini|cursor)/skills)(?:/|$)")
AGENT_INSTRUCTION_SUFFIXES = (".md", ".mdc")
# Scripts an agent runs: a skill's own, and those its hooks call. Python, Ruby, and PowerShell files are read only
# here; anywhere else they're a project's tooling, not its app.
AGENT_SKILL_DIR = re.compile(r"(?:^|/)\.(?:claude|agents|github|gemini|cursor)/skills/")
AGENT_HOOK_DIR = re.compile(r"(?:^|/)\.(?:claude|codex|github|gemini|cursor)/hooks/")
AGENT_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".ps1", ".py", ".rb", ".js", ".mjs", ".cjs", ".ts")
# A folder walk skips, except for these files in it: VS Code's list of MCP servers.
SKIP_DIR_EXCEPTIONS = {".vscode": {"mcp.json"}}


# A .sql file that ships with the app: an Android or Flutter asset, a raw resource, or an iOS or Compose resource.
# Any other one is most often a server's, kept in the same repository.
_BUNDLED_SQL = re.compile(r"(?:^|/)(?:assets|res/raw[\w-]*|Resources|composeResources|ios)/(?:.*/)?[^/]*\.sql$")


def is_bundled_sql(rel: str) -> bool:
    return rel.endswith(".sql") and _BUNDLED_SQL.search(rel) is not None


def is_agent_instructions(rel: str) -> bool:
    """A repo-relative path an AI coding agent reads as instructions."""
    folder, _, name = rel.rpartition("/")
    return name in AGENT_INSTRUCTION_NAMES or (
        name.endswith(AGENT_INSTRUCTION_SUFFIXES) and bool(AGENT_INSTRUCTION_DIR.search(folder + "/")))


def is_agent_script(rel: str) -> bool:
    """A repo-relative path of a script in an agent's skill or hooks folder."""
    return rel.endswith(AGENT_SCRIPT_SUFFIXES) and bool(AGENT_SKILL_DIR.search(rel) or AGENT_HOOK_DIR.search(rel))


# Environment files that React Native tooling bundles into the app: .env.production, .env.staging...
_ENV_FILE = re.compile(r"^\.env\.[\w.-]{1,40}$")  # "contents": a Core Data model (Model.xcdatamodel/contents)


MAX_INT_DIGITS = 18      # no real version, size, or duration needs more


def small_int(text: str) -> Optional[int]:
    """The number in `text` when it is a plausible run of ASCII digits, else None. A crafted file can hold a
    5,000-digit number, which Python 3.11+ refuses to convert (ValueError), or a Unicode digit such as "²",
    which isdigit() accepts and int() rejects."""
    t = text.strip()
    if not t or len(t) > MAX_INT_DIGITS or not t.isascii() or not t.isdigit():
        return None
    return int(t)


def _plain(path: str) -> str:
    r"""A Windows path without its long-path prefix: `\\?\C:\app` and `C:\app` are the same place. realpath
    can leave the prefix on a link whose target is missing."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\") and path[5:7] == ":\\":
        return path[4:]
    return path


def is_within(root: str, path: str) -> bool:
    root_real = _plain(os.path.realpath(root))
    path_real = _plain(os.path.realpath(path))
    return path_real == root_real or path_real.startswith(root_real + os.sep)


class _Folders:
    """Which folders a walk from the root down enters."""

    def __init__(self) -> None:
        self._roots: Dict[str, Set[str]] = {}          # a folder of sources, and the names that are output in it

    def enter(self, folder: str, dirnames: List[str], filenames: List[str]) -> List[str]:
        """The folders in `folder` (repo-relative, "." for the root) to go into, sorted."""
        for project_file, (name, output) in _SOURCES_BESIDE.items():
            if project_file in filenames and name in dirnames:
                self._roots[name if folder == "." else f"{folder}/{name}"] = output
        packages: Set[str] = set()
        if not _PACKAGE_NAMES.isdisjoint(dirnames) and _MODULE_FILES.isdisjoint(filenames) \
                and not any(d.endswith((".xcodeproj", ".xcworkspace")) for d in dirnames):
            packages = self._packages(folder)
        return sorted(d for d in dirnames if d not in SKIP_DIRS or d in packages)

    def _packages(self, folder: str) -> Set[str]:
        if _SOURCE_ROOT.search(folder):
            return _PACKAGE_NAMES
        at = folder
        while at:
            if at in self._roots:
                return _PACKAGE_NAMES - self._roots[at]
            at = at.rpartition("/")[0]
        return set()


def walk(root: str, skipped: Optional[List[Tuple[str, str]]] = None,
         links: Optional[List[Tuple[str, str]]] = None) -> List[str]:
    """Return repo-relative paths (forward slashes) of files worth scanning.

    Files of a scanned type that are left out for safety go to `skipped` as (path, reason), so the
    report can say what wasn't checked instead of looking clean. Symbolic links whose target isn't in
    this checkout go to `links` instead: they are links, not files that couldn't be read, so they
    don't make the scan incomplete, but the report still names them.
    """
    out: List[str] = []
    root = os.path.abspath(root)
    root_real = os.path.realpath(root)

    def skip(full: str, reason: str) -> None:
        if skipped is not None:
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            skipped.append((clean_text(re.sub(r"[\x00-\x1f\x7f]", "?", rel)), reason))

    def note_link(full: str, reason: str) -> None:
        if links is not None:
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            links.append((clean_text(re.sub(r"[\x00-\x1f\x7f]", "?", rel)), reason))

    def unreadable(err: OSError) -> None:
        # A folder that can't be listed (no permission, a path too long) would otherwise vanish silently.
        skip(err.filename or root, f"folder not readable ({err.strerror or err.__class__.__name__})")

    folders = _Folders()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=unreadable):
        folder = os.path.relpath(dirpath, root).replace(os.sep, "/")
        # Prune in place: skipped dirs are never entered (a few are entered for the files they're kept for).
        only = SKIP_DIR_EXCEPTIONS.get(os.path.basename(dirpath)) if dirpath != root else None
        kept = [d for d in dirnames if d in SKIP_DIR_EXCEPTIONS]
        dirnames[:] = [] if only is not None else sorted(
            d for d in folders.enter(folder, dirnames, filenames) + kept if not os.path.islink(os.path.join(dirpath, d))
        )
        for name in sorted(filenames):
            if only is not None and name not in only:
                continue
            suffix = os.path.splitext(name)[1]
            if (suffix not in SCANNED_SUFFIXES and name not in SCANNED_NAMES and not _ENV_FILE.match(name)
                    and not is_agent_instructions(f"{folder}/{name}") and not is_agent_script(f"{folder}/{name}")
                    and not is_bundled_sql(f"{folder}/{name}")):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if has_control(rel):
                skip(full, "control characters in the name")    # in a file or folder name, they could forge lines
                continue
            if clean_text(rel) != rel:
                skip(full, "name isn't valid UTF-8")    # it couldn't be written to a report
                continue
            if os.path.islink(full):
                # From the resolved root: on Windows, a link whose target is missing resolves to the spelling
                # of the path it was reached by, such as a short name (RUNNER~1), and would look outside.
                if not is_within(root_real, os.path.join(root_real, rel)):
                    skip(full, "symbolic link to a file outside the folder")
                    continue
                if not os.path.exists(full):
                    # The link points at something this checkout doesn't have: a generated folder, or
                    # another repository beside this one. Nothing of this project's was skipped.
                    note_link(full, "symbolic link to a file that isn't in this checkout")
                    continue
            if _is_hard_link(full):
                skip(full, "hard link")       # a hard link can point at any file on the same disk
                continue
            if not _is_regular(full):
                skip(full, "not a regular file")    # a FIFO or device would hang the scan
                continue
            try:
                if os.path.getsize(full) > max_bytes(full):
                    skip(full, f"larger than {max_bytes(full) // (1024 * 1024)} MiB")
                    continue
            except OSError:
                skip(full, "unreadable")
                continue
            out.append(os.path.relpath(full, root).replace(os.sep, "/"))
            if len(out) >= MAX_FILES:
                skip(dirpath, f"the scan stops after {MAX_FILES:,} files")
                return out
    return out


def walk_names(root: str) -> Tuple[List[str], Set[str], bool]:
    """Every file under `root`, of any type, as repo-relative names (forward slashes), the subset that are
    symbolic links, and whether the listing is complete. Names only: nothing is opened. Pruned like walk
    (SKIP_DIRS, linked folders, control characters) and capped at MAX_FILES names. For rules about files walk
    leaves out (keystores, keys, lockfiles)."""
    root = os.path.abspath(root)
    names: List[str] = []
    links: Set[str] = set()
    folders = _Folders()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        folder = os.path.relpath(dirpath, root).replace(os.sep, "/")
        dirnames[:] = [d for d in folders.enter(folder, dirnames, filenames) if not os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if has_control(rel) or clean_text(rel) != rel:
                continue
            rel = rel.replace(os.sep, "/")
            names.append(rel)
            if os.path.islink(full):
                links.add(rel)
            if len(names) >= MAX_FILES:
                return names, links, False
    return names, links, True


def _is_hard_link(full: str) -> bool:
    """The file this name reaches has more than one name, so it, or the file a symlink points to, can be
    any file on the disk. A symbolic link is judged by the file it names, not by itself."""
    try:
        st = os.stat(full)
    except OSError:
        return False                      # a link whose target isn't here: named as a link, never read
    return stat.S_ISREG(st.st_mode) and st.st_nlink > 1


def _is_regular(full: str) -> bool:
    """A regular file (after following a symlink). A FIFO or device would block or never end a read."""
    try:
        return stat.S_ISREG(os.stat(full).st_mode)
    except OSError:
        return False


def read_text(root: str, rel: str) -> Optional[str]:
    """Read a text file, tolerating BOMs and UTF-16 (.strings files). None if binary/unreadable."""
    return read_text_why(root, rel)[0]


def read_text_why(root: str, rel: str) -> Tuple[Optional[str], str]:
    """read_text, plus why a file couldn't be read ("" when it was read, or when the file is a compiled plist,
    which the plist parser reads). The reason goes into the report, so a binary file with a source file's name
    is listed as not scanned instead of passing as clean."""
    full = os.path.join(root, rel)
    if not is_within(root, full) or _is_hard_link(full) or not _is_regular(full):
        return None, "link or not a regular file"
    try:
        with open(full, "rb") as fh:
            data = fh.read(max_bytes(rel) + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > max_bytes(rel):
        return None, f"larger than {max_bytes(rel) // (1024 * 1024)} MiB"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), ""
        except UnicodeDecodeError:
            return None, "invalid UTF-16 text"
    if b"\x00" in data[:8192]:
        # Binary. A compiled plist (bplist00) is read separately by the plist parser, so it isn't a gap.
        return None, "" if data.startswith(b"bplist") else "binary content in a file of a scanned type"
    for enc in ("utf-8-sig", "latin-1"):
        try:
            return data.decode(enc), ""
        except UnicodeDecodeError:
            continue
    return None, "unreadable"                   # latin-1 decodes any bytes; kept for safety


def read_bytes(root: str, rel: str) -> Optional[bytes]:
    full = os.path.join(root, rel)
    if not is_within(root, full) or _is_hard_link(full) or not _is_regular(full):
        return None
    try:
        if os.path.getsize(full) > max_bytes(full):
            return None
        with open(full, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def read_head(root: str, rel: str, size: int) -> Optional[bytes]:
    """The first `size` bytes of a file, with the same link and file-type checks as read_bytes."""
    full = os.path.join(root, rel)
    if not is_within(root, full) or _is_hard_link(full) or not _is_regular(full):
        return None
    try:
        with open(full, "rb") as fh:
            return fh.read(size)
    except OSError:
        return None


# Secret-looking values are masked in every output (reports, SARIF, terminal).
# Two passes: known token formats first, then any long base64/hex-like run that contains a digit.
_MASK_WINDOW = 400
MASKED = "…[masked]"
SNIPPET_MAX = 160
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def has_control(path: str) -> bool:
    """Control characters (newlines included) in a file or folder name: printed, they could forge report
    lines or GitHub workflow commands, so no walker accepts such a path."""
    return bool(_CONTROL.search(path)) or "\n" in path or "\r" in path
_KNOWN_TOKEN = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|sk-[A-Za-z0-9_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sandbox-)?sq0cs[pb]-[0-9A-Za-z_\-]{20,}"
)
_LONG_VALUE = re.compile(r"[A-Za-z0-9+/_\-]{32,}={0,2}")
# Values next to a name that says they are secret, whatever detector matched the line: a quoted value
# assigned to a secret-named key (`clientSecret = "..."`, `password: '...'`), `password=...` inside a
# string (a value with letters and digits, so `password = getPassword()` stays readable), and a key-value
# call (`setItem('password', '...')`).
_NOT_A_SECRET = {"true", "false", "null", "nil", "none", "undefined", "yes", "no", "bearer", "basic"}
_SECRET_NAME = r"(?:secret|passw(?:or)?d|pwd|passphrase|token|api[_-]?key|private[_-]?key|credential)"
_NAME_NOT_SECRET = ("url", "uri", "endpoint", "type", "name", "label", "hint", "header", "path", "field", "key_name",
                    "keyname", "length", "count", "expiry", "expires", "expiration", "storage")
_NAMED_SECRET = re.compile(
    r"(?P<key>" + _SECRET_NAME + r"[\w$-]{0,40})[\"']?\s{0,5}(?:[:=]|=>)\s{0,5}@?[\"'`](?P<v1>[^\"'`\n]{4,200})"
    r"|(?:password|passwd|pwd|secret|token|api[_-]?key)\s{0,5}=\s{0,5}"
    r"(?P<v2>(?=[^\s\"'`&,;<>)]{0,200}\d)(?=[^\s\"'`&,;<>)]{0,200}[a-z])[^\s\"'`&,;<>)]{4,200})"
    r"|[\"'][\w.-]{0,40}" + _SECRET_NAME + r"[\w.-]{0,40}[\"']\s{0,5},\s{0,5}[\"'](?P<v3>[^\"'\n]{4,200})",
    re.IGNORECASE)


def _hide(val: str) -> str:
    shown = val[:4] if len(val) > 8 else ""
    return shown + MASKED


def mask(text: str) -> str:
    # Cut first: the output keeps 160 characters anyway, and a bounded input keeps every regex
    # fast on crafted lines of any length.
    line = text.strip()[:_MASK_WINDOW].replace("\t", " ")
    line = _CONTROL.sub(" ", line)
    line = _KNOWN_TOKEN.sub(lambda m: _hide(m.group(0)), line)

    def long_value(m: "re.Match[str]") -> str:
        val = m.group(0)
        # Long runs without a digit are identifiers (NSAllowsArbitraryLoadsInWebContent), not secrets.
        if MASKED in val or not any(ch.isdigit() for ch in val):
            return val
        return _hide(val)

    line = _LONG_VALUE.sub(long_value, line)
    return line[:SNIPPET_MAX]


def mask_names(snippet: str) -> str:
    """mask() plus values that a secret-like name labels (`clientSecret = "..."`, `password=...` in a
    string, `setItem('token', '...')`), for every snippet a report shows. Kept apart from mask(): a
    baseline fingerprint is built from mask()'s text, so a finding keeps its fingerprint across versions."""
    def named(m: "re.Match[str]") -> str:
        g = next(name for name in ("v1", "v2", "v3") if m.group(name) is not None)
        val = m.group(g)
        key = (m.group("key") or "").lower() if g == "v1" else ""
        if (MASKED in val or val.strip().lower() in _NOT_A_SECRET or "://" in val or " " in val.strip()
                or key.endswith(_NAME_NOT_SECRET)):
            return m.group(0)               # a URL, a sentence, or a name like tokenEndpoint or passwordHint
        start, end = m.start(g) - m.start(), m.end(g) - m.start()
        return m.group(0)[:start] + _hide(val) + m.group(0)[end:]

    return _NAMED_SECRET.sub(named, snippet[:_MASK_WINDOW])


def _inside(path: str, root: str) -> bool:
    try:
        rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    except ValueError:                  # Windows: another drive
        return False
    return rel != ".." and not rel.startswith(".." + os.sep)


def clean_text(text: str) -> str:
    r"""`text` with UTF-16 surrogate pairs joined and lone surrogates replaced by U+FFFD: a lone surrogate
    (from a `\UD800` escape in a project file, or `"\ud800"` in JSON) can't be written as UTF-8 and would
    stop every report."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


# Characters that change how text reads without being seen: bidirectional overrides, embeddings and isolates
# (Trojan Source, CVE-2021-42574), Unicode tag characters and ideographic variation selectors (which can carry
# a hidden message an AI model reads), zero-width and invisible-operator characters, Hangul fillers (invisible
# identifiers), soft hyphens, line and paragraph separators, and C1 controls. Left alone: the bidi marks
# LRM, RLM and ALM (U+200E, U+200F, U+061C), ZWNJ and ZWJ (U+200C, U+200D), and the emoji variation selectors
# (U+FE00-U+FE0F). Arabic, Persian, Hebrew and emoji text use them, and none of them can reorder text or
# hide a message on its own.
INVISIBLE = re.compile(
    r"[\u0080-\u009f\u00ad\u115f\u1160\u180e\u200b\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069"
    r"\u3164\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
# Bidirectional formatting characters: the ones that reorder what a reader sees.
BIDI_OVERRIDES = "\u202d\u202e"                    # LRO, RLO: reverse everything up to their end
BIDI_OPENERS = "\u202a\u202b\u202d\u202e"          # LRE, RLE, LRO, RLO: closed by PDF (U+202C)
BIDI_ISOLATES = "\u2066\u2067\u2068"               # LRI, RLI, FSI: closed by PDI (U+2069)


def show_invisible(text: str) -> str:
    """`text` with every INVISIBLE character replaced by a visible marker such as `<U+202E>`. Used on text from
    the scanned project when a report is written: a reviewer (or an AI assistant reading the report) then sees
    that the line holds a hidden character, instead of a reordered line or a hidden message. Fingerprints are
    built from the text before this, so baselines keep matching."""
    if text.isascii():
        return text
    return INVISIBLE.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text)


def write_text(path: str, text: str, root: Optional[str] = None, newline: Optional[str] = "\n") -> None:
    """Write a file masaudit owns (a report, baseline, patch, or .masaudit.ini). Inside the scanned folder
    the repository decides what already sits at `path`, so a symlink or hard link there is replaced, never
    followed, and a FIFO or device is refused: the text goes to a new file that takes the old name. Outside
    it (`--output /dev/null`, a path the user typed) the file is written as usual."""
    text = clean_text(text)
    if root is None or not _inside(path, root):
        with open(path, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
        return
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
        raise OSError(f"{path} is not a regular file")
    import tempfile
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".masaudit-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
        if st is not None and stat.S_ISREG(st.st_mode):
            os.chmod(tmp, stat.S_IMODE(st.st_mode) & 0o777)  # an existing file keeps its mode (no setuid)
        else:
            mask = os.umask(0)
            os.umask(mask)
            os.chmod(tmp, 0o666 & ~mask)    # the permissions a plain open() would give
        os.replace(tmp, path)               # replaces the directory entry: a link's target is untouched
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def lines(text: str) -> List[str]:
    """The lines of `text`, numbered the way findings count them: split at "\n" only (a trailing "\r" removed).
    str.splitlines also splits at form feeds, U+0085, and U+2028, which would shift every later line."""
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def iter_lines(text: str) -> Iterator[tuple]:
    for i, line in enumerate(lines(text), start=1):
        yield i, line


def reject_xml_entities(text: str) -> bool:
    """True if the XML declares a DTD or entities anywhere: masaudit refuses to parse those."""
    upper = text.upper()
    return "<!DOCTYPE" in upper or "<!ENTITY" in upper


def parse_json(text: Optional[str]) -> Any:
    """The parsed JSON, or None when there is none, it is too big, or it isn't valid."""
    if not text or len(text) > MAX_FILE_BYTES:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def as_dict(value: Any) -> Dict[str, Any]:
    """`value` when it is a JSON object, else {}."""
    return value if isinstance(value, dict) else {}


def mask_value(snippet: str, value: str) -> str:
    """Mask `value` in a snippet even when it is too short for the generic masker."""
    if value and value in snippet:
        return snippet.replace(value, (value[:4] if len(value) > 8 else "") + MASKED)
    return snippet
