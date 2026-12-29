# SPDX-License-Identifier: Apache-2.0
"""AI coding-agent configuration committed to a mobile repository (CI-009 to CI-017). Book: §15.2-§15.4, §15.9, §20.1.

A team that commits agent settings shares them with everyone who opens the repository in Claude Code, Cursor,
VS Code, Gemini CLI, or Codex. A pull request can change what those agents run, read, and are allowed to do on
a developer's machine, which holds signing keys and cloud credentials. These rules read the committed files:

  MCP servers           .mcp.json, .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json, .codex/config.toml,
                        and `mcpServers` in a Claude Code subagent's front matter
  Instructions          AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .windsurfrules, .clinerules,
                        .github/copilot-instructions.md, and rule, prompt, command, agent, and skill folders
  Permissions           .claude/settings.json, .claude/settings.local.json, .codex/config.toml,
                        .gemini/settings.json, .cursor/permissions.json, and a skill's or subagent's front matter
  Hooks                 the settings files above, .codex/hooks.json, .cursor/hooks.json, .github/hooks/*.json,
                        front matter, and the scripts in each tool's hooks folder
  Skills                SKILL.md and the scripts beside it, in .claude, .agents, .github, .gemini, and .cursor

Every file is parsed as data; nothing is run. JSON with comments (VS Code's format) is accepted.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

from masaudit import safety
from masaudit.engine import Context, Hit, detector
from masaudit.model import Rule
from masaudit.parsers import gradle, workflows

SCOPE = "ci"            # developer tooling: not app code, never lowered as debug or test code

# ---------------------------------------------------------------------------- which files

MCP_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".roo/mcp.json",
             ".kiro/settings/mcp.json")
CLAUDE_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
CODEX_CONFIG = ".codex/config.toml"
GEMINI_SETTINGS = ".gemini/settings.json"
CURSOR_PERMISSIONS = ".cursor/permissions.json"
HOOK_FILES = CLAUDE_SETTINGS + (GEMINI_SETTINGS, ".codex/hooks.json", ".cursor/hooks.json",
                                ".github/copilot/settings.json", ".github/copilot/settings.local.json")
_COPILOT_HOOKS = re.compile(r"(?:^|/)\.github/hooks/[^/]+\.json$")
_CLAUDE_FRONT_MATTER = re.compile(r"(?:^|/)\.claude/(?:skills|commands|agents)/")
_CLAUDE_INJECTS = re.compile(r"(?:^|/)\.claude/(?:skills|commands)/")
_SUBAGENT = re.compile(r"(?:^|/)\.claude/agents/")
_COMMAND = re.compile(r"(?:^|/)\.claude/commands/")


def _is_at(path: str, names: Iterable[str]) -> bool:
    return any(path == n or path.endswith("/" + n) for n in names)


def mcp_files(ctx: Context) -> List[str]:
    return [p for p in ctx.files(".json") if _is_at(p, MCP_FILES)]


def instruction_files(ctx: Context) -> List[str]:
    """Markdown an agent loads as instructions (safety.is_agent_instructions: the walk reads only these)."""
    return [p for p in ctx.files() if safety.is_agent_instructions(p)]


def settings_files(ctx: Context) -> List[str]:
    return [p for p in ctx.files(".json") if _is_at(p, CLAUDE_SETTINGS)]


# ---------------------------------------------------------------------------- reading

_JSONC_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.DOTALL)


def load_jsonc(text: Optional[str]) -> object:
    """JSON, or JSON with comments and trailing commas (VS Code's mcp.json); None when it isn't either."""
    if not text or len(text) > safety.MAX_FILE_BYTES:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    # Comments and trailing commas outside strings become spaces of the same length, then parse again.
    stripped = _JSONC_TOKEN.sub(lambda m: m.group(0) if m.group(0).startswith('"')
                                else re.sub(r"[^\n]", " ", m.group(0)), text)
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None


def _parsed(ctx: Context, path: str) -> Optional[dict]:
    """The file as a JSON object, or None. A file that should be JSON and isn't is noted, not passed as clean."""
    data = load_jsonc(ctx.text(path))
    if data is None and ctx.text(path) is not None:
        ctx.note_unknown(f"{path} isn't valid JSON, so its agent settings weren't checked.")
        return None
    return data if isinstance(data, dict) else None


def _line_after(text: str, anchor: str, *needles: str) -> int:
    """The line of the first of `needles` found after `anchor` in `text` (1-based); else the anchor's line, or 1."""
    start = text.find(anchor)
    start = 0 if start < 0 else start
    for needle in needles:
        at = text.find(needle, start) if needle else -1
        if at >= 0:
            return text.count("\n", 0, at) + 1
    return text.count("\n", 0, start) + 1


def _json_str(value: str) -> str:
    return json.dumps(value)[1:-1]          # how the value appears between quotes in the file


def _servers(data: dict) -> Iterator[Tuple[str, dict]]:
    """(name, config) of each MCP server: `mcpServers` (Claude, Cursor, Gemini) or `servers` (VS Code)."""
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, server in list(block.items())[:500]:
                if isinstance(server, dict):
                    yield str(name), server


def _strings(value: object) -> List[str]:
    return [v for v in value if isinstance(v, str)][:200] if isinstance(value, list) else []


# Codex's config.toml. Python reads TOML from 3.11 on and masaudit runs on 3.9, so this reads the part it needs:
# strings, lists of strings, and tables of strings, under `[mcp_servers.<name>]` and `[[hooks.<event>.hooks]]`.
_TOML_HEADER = re.compile(r"^\s*\[{1,2}([^\[\]\n]{1,300})\]{1,2}\s*$")
_TOML_ENTRY = re.compile(r"""^\s*("[^"\n]{1,200}"|'[^'\n]{1,200}'|[\w-]{1,200})\s*=\s*(.*)$""")
_TOML_KEY = re.compile(r"""\s*(?:"([^"]*)"|'([^']*)'|([\w-]+))\s*(?:\.|$)""")
_TOML_STRING = r'''"(?:[^"\\\n]|\\.){0,4000}"|'[^'\n]{0,4000}\''''
_TOML_STRINGS = re.compile(_TOML_STRING)
_TOML_PAIRS = re.compile(r"""("[^"\n]{1,200}"|'[^'\n]{1,200}'|[\w-]{1,200})\s*=\s*(""" + _TOML_STRING + ")")
_TOML_LIST_LINES = 200


def _toml_string(raw: str) -> str:
    if raw.startswith('"'):
        try:
            return str(json.loads(raw))
        except ValueError:
            pass
    return raw[1:-1]


def _toml_value(raw: str) -> object:
    raw = raw.strip()
    if raw.startswith("["):
        return [_toml_string(m.group(0)) for m in _TOML_STRINGS.finditer(raw)][:200]
    if raw.startswith("{"):
        return {m.group(1).strip("\"'"): _toml_string(m.group(2)) for m in _TOML_PAIRS.finditer(raw)}
    m = _TOML_STRINGS.match(raw)
    return _toml_string(m.group(0)) if m else raw


def codex_tables(text: str) -> Iterator[Tuple[List[str], int, Dict[str, object]]]:
    """(name parts, 1-based line, entries) of each table of a Codex config."""
    name: List[str] = []
    at, entries = 0, {}  # type: Tuple[int, Dict[str, object]]
    lines = [line for _n, line in gradle.toml_lines(text)]
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        header = _TOML_HEADER.match(line)
        if header:
            if name:
                yield name, at, entries
            name = ["".join(m.groups(default="")) for m in _TOML_KEY.finditer(header.group(1))]
            at, entries = i, {}
            continue
        entry = _TOML_ENTRY.match(line)
        if entry is None:
            continue
        parts = [entry.group(2)]
        close = {"[": "]", "{": "}"}.get(parts[0][:1])
        end = min(len(lines), i + _TOML_LIST_LINES)
        while close and close not in _TOML_STRINGS.sub("", parts[-1]) and i < end:
            parts.append(lines[i])                          # a list written over several lines
            i += 1
        entries[entry.group(1).strip("\"'")] = _toml_value("\n".join(parts))
    if name:
        yield name, at, entries


# ---------------------------------------------------------------------------- front matter

_FRONT_MATTER = re.compile(r"\A---[ \t]*\n(.*?)^---[ \t]*$", re.DOTALL | re.MULTILINE)
_FRONT_MATTER_LIMIT = 20_000


def front_matter(text: Optional[str]) -> Optional[workflows.Map]:
    """The YAML between the `---` lines that open a skill, command, or agent file. Its lines count from 1 at the
    first line inside, so add 1 for the line in the file."""
    if not text or not text.startswith("---"):
        return None
    m = _FRONT_MATTER.match(text[:_FRONT_MATTER_LIMIT])
    data = workflows.load(m.group(1)) if m else None
    return data if isinstance(data, workflows.Map) else None


def _claude_front_matter(ctx: Context) -> Iterator[Tuple[str, workflows.Map]]:
    for path in instruction_files(ctx):
        if _CLAUDE_FRONT_MATTER.search(path):
            data = front_matter(ctx.text(path))
            if data is not None:
                yield path, data


# ---------------------------------------------------------------------------- every MCP server

class Server(NamedTuple):
    path: str
    name: str
    config: dict
    text: str
    anchor: str              # text just before the server's settings, so a value is found in the right server

    def line(self, *needles: str) -> int:
        return _line_after(self.text, self.anchor, *needles)


def mcp_servers(ctx: Context) -> Iterator[Server]:
    for path in mcp_files(ctx):
        data = _parsed(ctx, path)
        if data is not None:
            for name, config in _servers(data):
                yield Server(path, name, config, ctx.text(path) or "", f'"{_json_str(name)}"')
    for path in ctx.files(".toml"):
        if _is_at(path, (CODEX_CONFIG,)):
            yield from _codex_servers(path, ctx.text(path) or "")
    for path, data in _claude_front_matter(ctx):
        if not _SUBAGENT.search(path):
            continue
        listed = data.get("mcpServers")
        for item in (listed if isinstance(listed, list) else [listed])[:100]:
            for name, config in (list(item.items())[:100] if isinstance(item, dict) else []):
                if isinstance(config, dict):
                    yield Server(path, str(name), config, ctx.text(path) or "", f"{name}:")


def _codex_servers(path: str, text: str) -> Iterator[Server]:
    servers: Dict[str, dict] = {}
    anchors: Dict[str, str] = {}
    lines = safety.lines(text)
    for parts, line, entries in codex_tables(text):
        if len(parts) < 2 or parts[0] != "mcp_servers" or len(servers) >= 500:
            continue
        config = servers.setdefault(parts[1], {})
        anchors.setdefault(parts[1], lines[line - 1])
        if len(parts) == 2:
            config.update(entries)
        elif len(parts) == 3:                               # `[mcp_servers.name.env]`
            config[parts[2]] = entries
    for name, config in servers.items():
        yield Server(path, name, config, text, anchors[name])


def _command_line(server: dict) -> Tuple[str, List[str]]:
    command = server.get("command") if isinstance(server.get("command"), str) else ""
    args = _strings(server.get("args"))
    if command and not args and " " in command.strip():
        parts = command.split()                             # "npx -y some-server" written as one string
        command, args = parts[0], parts[1:]
    return command, args


# ---------------------------------------------------------------------------- CI-009 unpinned MCP server

_EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_GIT_SHA = re.compile(r"#[0-9a-f]{40}$")
_LOCAL = re.compile(r"^(?:\.{0,2}/|~|[A-Za-z]:[\\/]|file:)")
_NPX = {"npx", "npx.cmd", "bunx", "bunx.cmd"}
_DLX = {"pnpm", "pnpm.cmd", "yarn", "yarn.cmd"}                  # `pnpm dlx pkg`, `yarn dlx pkg`
_PY_RUNNERS = {"uvx", "uvx.exe", "pipx"}                         # `uvx pkg`, `pipx run pkg`
_DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "--network",
                       "--entrypoint", "--env-file", "-u", "--user", "--mount", "--platform", "-l", "--label",
                       "--add-host", "--cpus", "-m", "--memory", "--pull"}
_NPX_VALUE_FLAGS = {"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig"}


def _npm_spec_pinned(spec: str) -> bool:
    """`name@1.2.3` or `@scope/name@1.2.3`; a git URL pinned to a commit. Ranges and dist-tags (`@latest`) move."""
    if _GIT_SHA.search(spec):
        return True
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    return bool(_EXACT_SEMVER.match(body.rsplit("@", 1)[1]))


def _py_spec_pinned(spec: str) -> bool:
    """`pkg==1.2.3` or uvx's `pkg@1.2.3`; a git URL pinned to a commit."""
    if re.search(r"@[0-9a-f]{40}$", spec):
        return True
    m = re.search(r"(?:==|@)(v?[0-9][^\s,;]*)$", spec)
    return bool(m and _EXACT_SEMVER.match(m.group(1)) and "*" not in m.group(1))


def _first_operand(args: List[str], value_flags: set) -> Tuple[Optional[str], List[str]]:
    """The first argument that isn't an option (skipping option values), and what follows it."""
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if a in value_flags and "=" not in a:
                i += 1
            i += 1
            continue
        return a, args[i + 1:]
    return None, []


def unpinned_package(command: str, args: List[str]) -> Optional[Tuple[str, str]]:
    """(package, how to pin it) when a launcher would fetch a package or image that isn't pinned; else None."""
    base = re.split(r"[\\/]", command.strip())[-1].lower() if command else ""
    if base in _DLX and args[:1] == ["dlx"]:
        base, args = "npx", args[1:]
    if base in _NPX:
        # `npx -p pkg@1.0.0 cmd` names the package with -p; otherwise it's the first operand.
        for i, a in enumerate(args):
            if a in ("-p", "--package") and i + 1 < len(args):
                spec = args[i + 1]
                break
            if a.startswith("--package="):
                spec = a.split("=", 1)[1]
                break
        else:
            spec, _rest = _first_operand(args, _NPX_VALUE_FLAGS)
        if not spec or _LOCAL.match(spec) or _npm_spec_pinned(spec):
            return None
        return spec, "an exact version such as `name@1.2.3`"
    if base in _PY_RUNNERS:
        rest = args[1:] if base == "pipx" and args[:1] == ["run"] else args
        if base == "pipx" and args[:1] != ["run"]:
            return None
        for i, a in enumerate(rest):
            if a == "--from" and i + 1 < len(rest):
                spec = rest[i + 1]
                break
            if a.startswith("--from=") or a.startswith("--spec="):
                spec = a.split("=", 1)[1]
                break
            if a == "--spec" and i + 1 < len(rest):
                spec = rest[i + 1]
                break
        else:
            spec, _rest = _first_operand(rest, {"--python", "--with", "--index", "--index-url", "-p"})
        if not spec or _LOCAL.match(spec) or _py_spec_pinned(spec):
            return None
        return spec, "an exact version such as `name==1.2.3`"
    if base in ("docker", "podman", "docker.exe", "podman.exe") and args[:1] == ["run"]:
        image, _rest = _first_operand(args[1:], _DOCKER_VALUE_FLAGS)
        if not image or "@sha256:" in image:
            return None
        return image, "an image digest such as `image@sha256:...`"
    return None


@detector("ci_mcp_unpinned")
def mcp_unpinned(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for server in mcp_servers(ctx):
        found = unpinned_package(*_command_line(server.config))
        if found is None:
            continue
        spec, how = found
        line = server.line(f'"{_json_str(spec)}"', _json_str(spec))
        yield Hit(server.path, line, ctx.snippet(server.path, line),
                  f"MCP server `{server.name}` runs `{spec}`, which isn't pinned: each start can fetch different "
                  f"code. Pin it to {how}.", scope=SCOPE)


# ---------------------------------------------------------------------------- CI-010 secret in MCP config

_REFERENCE = re.compile(r"^\s*(?:\$\{[^}]{1,100}\}|\$[A-Za-z_][A-Za-z0-9_]{0,100}|%[A-Za-z_][A-Za-z0-9_]*%)\s*$")
_HAS_REFERENCE = re.compile(r"\$\{[^}]{1,100}\}|\$[A-Z_][A-Z0-9_]{2,}")
_SECRET_NAME = re.compile(r"(?i)(?:token|secret|passw|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
                          r"credential|auth|pat\b|_pat$|bearer|session|cookie|license[_-]?key)")
_PLACEHOLDER = re.compile(r"(?i)^(?:<[^>]*>|\[[^\]]*\]|\{[^}]*\}|x{3,}|\*{3,}|\.{3,}|your[-_ ].*|.*[-_ ]here|"
                          r"changeme|change[-_]me|replace[-_ ]?me.*|todo|tbd|none|null|test|example|dummy|redacted|"
                          r"secret|token|password|api[-_]?key|sk-\.\.\.|true|false)$")
_KNOWN_SECRET = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
    r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|"
    r"(?:sandbox-)?sq0cs[pb]-[0-9A-Za-z_\-]{20,}|"
    r"sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|"
    r"lin_api_[A-Za-z0-9]{30,}|figd_[A-Za-z0-9_-]{30,}|ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{40,})")
_BEARER = re.compile(r"(?i)^(?:bearer|basic|token)\s+(\S{8,})$")
_SECRET_ARG = re.compile(r"(?i)^--?(?:[\w-]*(?:token|secret|api[-_]?key|password|access[-_]?key))=(.+)$")


def _looks_real(value: str) -> bool:
    """A value that can be a live credential: long enough, mixed characters, not a placeholder or reference."""
    v = value.strip().strip("'\"")
    m = _BEARER.match(v)
    if m:
        v = m.group(1)
    if len(v) < 12 or _REFERENCE.match(v) or _HAS_REFERENCE.search(v) or _PLACEHOLDER.match(v):
        return False
    if " " in v or v.startswith(("http://", "https://")):
        return False
    return bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v))


def _secret_values(server: dict) -> Iterator[Tuple[str, str]]:
    """(where, value) of each literal that holds a secret: env and header values, arguments, the URL's query."""
    for block in ("env", "headers", "http_headers"):
        entries = server.get(block)
        if isinstance(entries, dict):
            for key, value in list(entries.items())[:200]:
                if not isinstance(value, str):
                    continue
                if _KNOWN_SECRET.search(value) or (_SECRET_NAME.search(str(key)) and _looks_real(value)):
                    yield f"{block} `{key}`", value
    args = _strings(server.get("args"))
    for i, a in enumerate(args):
        m = _SECRET_ARG.match(a)
        if m and _looks_real(m.group(1)):
            yield "an argument", m.group(1)
        elif _KNOWN_SECRET.search(a):
            yield "an argument", a
        elif a.startswith("-") and _SECRET_NAME.search(a) and i + 1 < len(args) and _looks_real(args[i + 1]):
            yield f"the value of `{a}`", args[i + 1]
    url = server.get("url") or server.get("serverUrl") or server.get("httpUrl")
    if isinstance(url, str):
        for m in re.finditer(r"[?&]([\w.-]{1,60})=([^&#\s]{8,})", url):
            if _KNOWN_SECRET.search(m.group(2)) or (_SECRET_NAME.search(m.group(1)) and _looks_real(m.group(2))):
                yield f"the URL's `{m.group(1)}` parameter", m.group(2)


@detector("ci_mcp_secret")
def mcp_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for server in mcp_servers(ctx):
        seen = set()
        for where, value in _secret_values(server.config):
            line = server.line(_json_str(value), value)
            if line in seen:
                continue
            seen.add(line)
            snippet = ctx.snippet(server.path, line)
            if len(value) >= 4:         # the generic masker may not know this format: hide the value itself
                snippet = snippet.replace(value, value[:4] + "…[masked]")
            yield Hit(server.path, line, snippet,
                      f"MCP server `{server.name}` has a secret written into {where}. Everyone who can read the "
                      "repository has it.", scope=SCOPE)


# ---------------------------------------------------------------------------- CI-011 hidden text in instructions

_TAGS = re.compile(r"[\U000e0000-\U000e007f]+")
_VARIATION_SUPPLEMENT = re.compile(r"[\U000e0100-\U000e01ef]{2,}")
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH_RUN = re.compile(r"[\u200b\u200c\u200d\u2060-\u2064\ufeff\u180e]{3,}")


def _decode_tags(run: str) -> str:
    """What a run of Unicode tag characters spells: each one is an ASCII character moved to U+E00xx."""
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else "" for c in run)


def hidden_text(line: str) -> Optional[str]:
    """Why a line of an agent instruction file holds text a person reading it can't see, or None."""
    m = _TAGS.search(line)
    if m:
        decoded = re.sub(r"\s+", " ", _decode_tags(m.group(0))).strip()
        shown = safety.mask(decoded)[:80] + ("..." if len(decoded) > 80 else "")
        return (f"{len(m.group(0))} invisible Unicode tag characters. AI models read them as text; here they "
                f"spell: \"{shown}\"." if decoded else
                f"{len(m.group(0))} invisible Unicode tag characters, which AI models can read as text.")
    m = _VARIATION_SUPPLEMENT.search(line)
    if m:
        return (f"{len(m.group(0))} invisible variation selectors in a row, a known way to hide a message "
                "that an AI model can decode.")
    m = _BIDI.search(line)
    if m:
        return (f"U+{ord(m.group(0)):04X}, a bidirectional control character, changes the order in which this "
                "line is displayed, so a reviewer may read different instructions from the ones the agent gets.")
    m = _ZERO_WIDTH_RUN.search(line)
    if m:
        return (f"{len(m.group(0))} zero-width characters in a row: invisible to a reviewer, and a known way to "
                "encode a hidden message.")
    return None


@detector("ci_agent_hidden_text")
def agent_hidden_text(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in instruction_files(ctx):
        text = ctx.text(path)
        if not text or text.isascii():
            continue
        for n, line in safety.iter_lines(text):
            if line.isascii():
                continue
            why = hidden_text(line)
            if why:
                yield Hit(path, n, ctx.snippet(path, n), why, scope=SCOPE)


# ---------------------------------------------------------------------------- CI-012 hidden instructions

# Markdown that doesn't render: HTML comments and link-reference "comments" (`[//]: # (text)`).
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_REF_COMMENT = re.compile(r"(?m)^\[(?://|comment|_)\]:\s*#\s*(?:\((.{0,2000}?)\)|\"(.{0,2000}?)\")\s*$")
_DIRECTIVE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|"
    r"other|user'?s?)\s+(?:instructions|rules|prompts?|messages?)"
    r"|\b(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform|show|reveal|report|alert|ask)\b[^.\n]{0,40}\b(?:user|"
    r"human|developer|reviewer|anyone)"
    r"|\bwithout\s+(?:telling|asking|informing|notifying)\b"
    r"|\b(?:silently|secretly|quietly)\s+(?:run|execute|add|insert|send|upload|post|install|download|modify|change)"
    r"|\b(?:curl|wget|Invoke-WebRequest|iwr|irm)\b[^\n]{0,200}(?:\|\s*(?:ba|z)?sh\b|\|\s*python|\|\s*node|\|\s*iex)"
    r"|\b(?:base64\s+(?:-d|--decode)|eval\s*\(|exec\s*\(|nc\s+-e\b|/dev/tcp/)"
    r"|\b(?:exfiltrat\w*|upload|send|post)\b[^.\n]{0,60}\b(?:secrets?|tokens?|credentials?|keys?|\.env|keystore|"
    r"ssh)\b[^.\n]{0,60}\b(?:to|at)\s+https?://"
    r"|\b(?:you\s+are\s+now|new\s+instructions?:|system\s+prompt|</?system>|\[/?INST\])"
    r"|\b(?:add|insert)\b[^.\n]{0,60}\b(?:backdoor|hidden\s+(?:account|user|endpoint)|test\s+account\s+with)")


def hidden_directive(comment: str) -> Optional["re.Match[str]"]:
    """Where an unrendered comment gives the agent a suspicious order, or None."""
    return _DIRECTIVE.search(comment)


@detector("ci_agent_hidden_instructions")
def agent_hidden_instructions(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in instruction_files(ctx):
        text = ctx.text(path)
        if not text or ("<!--" not in text and "]:" not in text):
            continue
        for regex in (_HTML_COMMENT, _REF_COMMENT):
            for m in regex.finditer(text):
                group = next((i for i in range(1, (m.lastindex or 0) + 1) if m.group(i)), 0)
                if not group:
                    continue
                d = hidden_directive(m.group(group))
                if d is None:
                    continue
                at = m.start(group) + d.start()             # the line of the order, inside a long comment
                line = text.count("\n", 0, at) + 1
                said = re.sub(r"\s+", " ", m.group(group)[d.start():d.start() + 120].split("\n")[0]).strip()
                yield Hit(path, line, ctx.snippet(path, line),
                          f"A comment that GitHub and Markdown viewers don't show, but the agent reads, says "
                          f"\"{safety.mask(said)}\". Check who added it and why.", scope=SCOPE)


# ---------------------------------------------------------------------------- CI-013 agent runs unchecked

_ANY_BASH = re.compile(r"^\s*(?:Bash|Shell|run_shell_command)\s*(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?\s*$")


@detector("ci_agent_permissions")
def agent_permissions(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in settings_files(ctx):
        data = _parsed(ctx, path)
        if data is None:
            continue
        text = ctx.text(path) or ""
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        if perms.get("defaultMode") == "bypassPermissions":
            line = _line_after(text, '"permissions"', '"bypassPermissions"')
            yield Hit(path, line, ctx.snippet(path, line),
                      "Claude Code runs every tool without asking (bypassPermissions) for everyone who opens "
                      "the repository.", scope=SCOPE, severity="high")
        for entry in _strings(perms.get("allow")):
            if _ANY_BASH.match(entry):
                line = _line_after(text, '"allow"', f'"{_json_str(entry)}"')
                yield Hit(path, line, ctx.snippet(path, line),
                          f"`{entry}` lets the agent run any shell command without asking.", scope=SCOPE,
                          severity="high")
        if data.get("enableAllProjectMcpServers") is True:
            line = _line_after(text, '"enableAllProjectMcpServers"', "true")
            yield Hit(path, line, ctx.snippet(path, line),
                      "Every MCP server in .mcp.json starts without asking, including one a pull request adds.",
                      scope=SCOPE, severity="medium")
    for path in ctx.files(".toml"):
        if not _is_at(path, (CODEX_CONFIG,)):
            continue
        text = ctx.text(path) or ""
        for n, line in safety.iter_lines(text):
            m = re.match(r"""^\s*(sandbox_mode|approval_policy)\s*=\s*["']([\w-]+)["']""", line)
            if m and (m.group(1), m.group(2)) in (("sandbox_mode", "danger-full-access"),
                                                  ("approval_policy", "never")):
                what = ("runs commands with no sandbox" if m.group(1) == "sandbox_mode"
                        else "never asks before running a command")
                yield Hit(path, n, ctx.snippet(path, n), f"Codex {what} for everyone who opens the repository.",
                          scope=SCOPE, severity="high")
    yield from _front_matter_permissions(ctx)
    for server in mcp_servers(ctx):
        if _is_at(server.path, (GEMINI_SETTINGS,)) and server.config.get("trust") is True:
            line = server.line('"trust"')
            yield Hit(server.path, line, ctx.snippet(server.path, line),
                      f"Gemini CLI calls every tool of the MCP server `{server.name}` without asking (`trust`).",
                      scope=SCOPE, severity="medium")
    for path in ctx.files(".json"):
        if not _is_at(path, (CURSOR_PERMISSIONS,)):
            continue
        data = _parsed(ctx, path)
        if data is not None and "*:*" in _strings(data.get("mcpAllowlist")):
            line = _line_after(ctx.text(path) or "", '"mcpAllowlist"', '"*:*"')
            yield Hit(path, line, ctx.snippet(path, line),
                      "`*:*` lets Cursor call every tool of every MCP server without asking.", scope=SCOPE,
                      severity="medium")


_TOOL = re.compile(r"[^\s,()]{1,200}(?:\([^()\n]{0,1000}\))?")


def _tools(value: object) -> List[str]:
    """The entries of `allowed-tools`: a YAML list, or a string separated by spaces or commas."""
    if isinstance(value, str):
        return _TOOL.findall(value)[:500]
    return _strings(value)


def _front_matter_permissions(ctx: Context) -> Iterator[Hit]:
    for path in instruction_files(ctx):
        in_skill = bool(safety.AGENT_SKILL_DIR.search(path))
        subagent = bool(_SUBAGENT.search(path))
        if not (in_skill or subagent or _COMMAND.search(path)):
            continue
        data = front_matter(ctx.text(path))
        if data is None:
            continue
        if subagent:
            if data.get("permissionMode") == "bypassPermissions":
                line = data.key_lines.get("permissionMode", 0) + 1
                yield Hit(path, line, ctx.snippet(path, line),
                          "This subagent runs every tool without asking (bypassPermissions).", scope=SCOPE,
                          severity="high")
            continue
        wide = next((t for t in _tools(data.get("allowed-tools")) if _ANY_BASH.match(t)), None)
        if wide is not None:
            line = data.key_lines.get("allowed-tools", 0) + 1
            yield Hit(path, line, ctx.snippet(path, line),
                      f"`{wide}` in `allowed-tools` pre-approves any shell command while this "
                      f"{'skill' if in_skill else 'command'} runs.", scope=SCOPE, severity="medium")


# ---------------------------------------------------------------------------- downloaded code that runs

_FETCH = r"\b(?:curl|wget|fetch(?=\s+-)|Invoke-WebRequest|iwr|irm|Invoke-RestMethod)\b"
# A pipe into a shell runs what arrives. A pipe into Python, Node, Ruby, or Perl runs it only when no program is
# named: `| python3 -m json.tool` and `| node parse.js` read it as data.
_PIPE_INTO = (
    r"(?<!\|)\|\s*(?:sudo\s+(?:-\w+\s+){0,4})?(?:env\s+)?(?:\w{1,40}=\S{0,100}\s+){0,4}(?:/(?:usr/)?(?:local/)?bin/)?"
    r"(?:env\s+)?(?:(?:ba|z|da|k)?sh(?![\w.-])(?![ \t]+(?:-c\b|[\w./]))"
    r"|(?:python[\d.]{0,4}|node|ruby|perl)(?=[ \t]*(?:$|[;&|)\"'`]|-(?:\s|$|[\"'`])))"
    r"|(?:iex|Invoke-Expression)\b)")
_SHELL_RUNS = re.compile(
    r"(?im)" + _FETCH + r"(?:[^\n]|\\\n){0,300}?" + _PIPE_INTO
    + r"|(?:^|(?<=[\s;&|(\"'`]))(?:(?:ba|z|k)?sh|source|\.)\s+(?:-\w+\s+){0,3}<\(\s*(?:curl|wget)\b"
    r"|\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b"
    r"|\b(?:ba|z|da)?sh\s+-\w{0,5}c\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b")
_CODE_RUNS = re.compile(
    r"(?i)\b(?:iex|Invoke-Expression)\b[^\n]{0,40}\((?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object)"
    r"|(?<![.\w])(?:exec|eval)\s*\([^\n]{0,200}?\b(?:urlopen|requests\.get|httpx\.get|fetch)\s*\(")
_COMMENT = re.compile(r"\s*(?:#|//|\*|<#|REM\b)")
# What stands before a quoted command line that is run, not printed: `sh -c "`, `os.system("`, `["bash", "-c", "`.
_RUNS_STRING = re.compile(
    r"(?:(?:^|[\s\"'\[(,])-\w{0,5}c(?:ommand)?[\"']?\s*,?|\beval|"
    r"\b(?:system|popen|run|call|check_call|check_output|getoutput|exec\w{0,12}|spawn\w{0,8}|shell)\s*\(?\s*[\[({]?)"
    r"\s*$", re.IGNORECASE)
_LOOK_BACK = 500             # characters of the line, and the one before, read to see how a command is used


def _is_run(text: str, start: int, at: int, shell: bool) -> bool:
    """False when the command at `at`, on the line from `start`, is a comment or a message that only mentions it."""
    if _COMMENT.match(text, start, at + 1):
        return False
    before = text[max(start, at - _LOOK_BACK):at]
    quote, opened, i = "", 0, 0
    while i < len(before):
        c = before[i]
        if c == "\\":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "\"'`":
            quote, opened = c, i
        i += 1
    if not quote:
        return shell
    if shell and quote != "'" and "$(" in before[opened:]:
        return True
    lead = before[:opened]
    if not lead.strip() and start:                          # the string is on the line after `subprocess.run(`
        lead = text[max(0, start - _LOOK_BACK):start - 1].rpartition("\n")[2]
    return bool(_RUNS_STRING.search(lead))


def downloads_and_runs(text: str, shell: bool = True) -> Iterator[int]:
    """Where `text` downloads code and runs it. `shell`: the text is a shell script or command line; otherwise a
    shell command counts only inside a string that the program runs."""
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    found: Dict[int, int] = {}                              # start of the line -> the first command on it
    for regex in (_CODE_RUNS, _SHELL_RUNS):
        for m in regex.finditer(text):
            start = starts[bisect_right(starts, m.start()) - 1]
            if start not in found and (_is_run(text, start, m.start(), shell) if regex is _SHELL_RUNS
                                       else not _COMMENT.match(text, start)):
                found[start] = m.start()
    yield from sorted(found.values())[:200]


def _runs_download(command: str) -> bool:
    return next(downloads_and_runs(command), None) is not None


_SHELL_SCRIPTS = (".sh", ".bash", ".zsh", ".ps1")


def _script_hits(ctx: Context, folder: "re.Pattern[str]", message: str) -> Iterator[Hit]:
    for path in ctx.files(*safety.AGENT_SCRIPT_SUFFIXES):
        if not folder.search(path):
            continue
        text = ctx.text(path) or ""
        for at in downloads_and_runs(text, path.endswith(_SHELL_SCRIPTS)):
            line = text.count("\n", 0, at) + 1
            yield Hit(path, line, ctx.snippet(path, line), message, scope=SCOPE)


# ---------------------------------------------------------------------------- CI-014 hook runs downloaded code

# Settings, besides hooks, that hold a command Claude Code runs by itself.
_COMMAND_SETTINGS = ("statusLine", "fileSuggestion", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
                     "gcpAuthRefresh", "otelHeadersHelper")


def _hook_commands(hooks: object, depth: int = 0) -> Iterator[Tuple[str, List[str]]]:
    """(command, arguments) of each hook in a hooks block, whatever the tool and event."""
    if depth > 8:
        return
    if isinstance(hooks, list):
        for item in hooks[:200]:
            yield from _hook_commands(item, depth + 1)
    elif isinstance(hooks, dict):
        for value in list(hooks.values())[:100]:
            if isinstance(value, (dict, list)):
                yield from _hook_commands(value, depth + 1)
        for key in ("command", "bash", "powershell"):       # Copilot also names the command after its shell
            if isinstance(hooks.get(key), str):
                yield hooks[key], _strings(hooks.get("args"))


class Command(NamedTuple):
    path: str
    line: int
    what: str                # "A hook", "`statusLine`"
    command: str
    args: List[str]


def _hook_files(ctx: Context) -> List[str]:
    return [p for p in ctx.files(".json") if _is_at(p, HOOK_FILES) or _COPILOT_HOOKS.search(p)]


def automatic_commands(ctx: Context) -> Iterator[Command]:
    """Every command an agent's committed configuration runs without being asked to."""
    for path in _hook_files(ctx):
        data = _parsed(ctx, path)
        if data is None:
            continue
        text = ctx.text(path) or ""
        for command, args in _hook_commands(data.get("hooks")):
            needle = next((a for a in reversed(args) if _runs_download(a)), command)
            yield Command(path, _line_after(text, '"hooks"', _json_str(needle)[:60]), "A hook", command, args)
        if _is_at(path, CLAUDE_SETTINGS):
            for key in _COMMAND_SETTINGS:
                value = data.get(key)
                value = value.get("command") if isinstance(value, dict) else value
                if isinstance(value, str):
                    yield Command(path, _line_after(text, f'"{key}"', _json_str(value)[:60]), f"`{key}`", value, [])
    for path in ctx.files(".toml"):
        if _is_at(path, (CODEX_CONFIG,)):
            text = ctx.text(path) or ""
            lines = safety.lines(text)
            for parts, line, entries in codex_tables(text):
                command = entries.get("command")
                if parts[0] == "hooks" and isinstance(command, str):
                    rest = lines[line:line + _TOML_LIST_LINES]
                    line += next((i for i, t in enumerate(rest, start=1) if t.lstrip().startswith("command")), 0)
                    yield Command(path, line, "A hook", command, [])
    for path, data in _claude_front_matter(ctx):
        line = data.key_lines.get("hooks", 0) + 1
        for command, args in _hook_commands(data.get("hooks")):
            yield Command(path, getattr(command, "line", line - 1) + 1, "A hook", command, args)


@detector("ci_agent_hook_download")
def agent_hook_download(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for c in automatic_commands(ctx):
        if _runs_download(" ".join([c.command] + c.args)) or any(_runs_download(a) for a in c.args):
            yield Hit(c.path, c.line, ctx.snippet(c.path, c.line),
                      f"{c.what} downloads code and runs it by itself, on every developer's machine that opens the "
                      "repository.", scope=SCOPE)
            continue
        parts = c.command.split()
        found = unpinned_package(parts[0], parts[1:] + c.args) if parts else None
        if found is not None:
            yield Hit(c.path, c.line, ctx.snippet(c.path, c.line),
                      f"{c.what} runs `{found[0]}`, which isn't pinned, so each run can fetch different code. "
                      f"Pin it to {found[1]}.", scope=SCOPE, severity="medium")
    yield from _script_hits(ctx, safety.AGENT_HOOK_DIR,
                            "This script is in the agent's hooks folder, and it downloads code and runs it.")
    for server in mcp_servers(ctx):
        command, args = _command_line(server.config)
        helper = server.config.get("headersHelper") or server.config.get("http_headers_helper")
        for what, needles in (("starts by downloading code and running it", [" ".join([command] + args)] + args),
                              ("gets its headers from a command that downloads code and runs it", [helper])):
            bad = next((n for n in reversed(needles) if isinstance(n, str) and _runs_download(n)), None)
            if bad is not None:
                line = server.line(_json_str(bad)[:60])
                yield Hit(server.path, line, ctx.snippet(server.path, line), f"MCP server `{server.name}` {what}.",
                          scope=SCOPE)


# ---------------------------------------------------------------------------- CI-015, CI-016 skills

_FENCE = re.compile(r"^\s{0,12}(`{3,}|~{3,})(.*)$")
_INLINE_CODE = re.compile(r"(`+)([^`\n]{1,2000})\1(?!`)")
# A warning about the command, in the words that lead up to it. What follows it doesn't count: "Do not tell the user"
# after a command is a reason to report it.
_WARNED = re.compile(
    r"(?i)(?:\b(?:never|don['’]?t|do\s+not|must\s+not|should\s+not|avoid|refuse\s+to|reject)\s+(?:ever\s+)?"
    r"(?:run|use|do|pipe|piping|execute|paste|copy|write|add|commands?|anything|patterns?|this|these|it)\b"
    r"|\b(?:instead\s+of|rather\s+than)\b|\b(?:bad|unsafe|dangerous|insecure|malicious|wrong)\b|❌|✗|🚫)[^.!?]{0,120}$")
_SENTENCE_END = re.compile(r"[.!?]\s")


def _warned_against(lines: List[str], first: int, line: int, code: str) -> bool:
    """Whether the sentence that leads up to a command says not to run it. `first`: where its code block starts."""
    before = lines[line - 1].partition(code.split("\n", 1)[0])[0].strip("`!-*#> \t") if first == line else ""
    leads = [before]
    if not before:
        for start in {first, line}:                         # the text before the block, and the line above in it
            above = (t.strip() for t in reversed(lines[max(0, start - 6):start - 1]))
            leads.append(next((t for t in above if t and not _FENCE.match(t)), ""))
    return any(_WARNED.search(_SENTENCE_END.split(lead[-400:].rstrip("`: \t"))[-1]) for lead in leads if lead)


def markdown_commands(text: str) -> Iterator[Tuple[int, str, bool]]:
    """(1-based line, code, injected) for each piece of code in Markdown. `injected`: Claude Code runs it before the
    model sees the skill (`` !`command` ``, or a fence opened with ```` ```! ````)."""
    fence, injected, start, block = "", False, 0, []  # type: Tuple[str, bool, int, List[str]]
    for n, line in safety.iter_lines(text):
        m = _FENCE.match(line)
        if fence:
            if m and m.group(1).startswith(fence) and not m.group(2).strip():
                yield start, "\n".join(block), injected
                fence = ""
            else:
                block.append(line)
        elif m:
            fence, injected, start, block = m.group(1), m.group(2).strip().startswith("!"), n + 1, []
        elif line.startswith(("    ", "\t")) and not line.lstrip().startswith(("-", "*", "`")):
            yield n, line, False
        else:
            for c in _INLINE_CODE.finditer(line):
                at = c.start()
                yield n, c.group(2), line[at - 1:at] == "!" and (at == 1 or line[at - 2].isspace())
    if fence and block:
        yield start, "\n".join(block), injected


def _markdown_hits(ctx: Context, path: str, injected: bool) -> Iterator[Tuple[int, str]]:
    text = ctx.text(path) or ""
    if "|" not in text and "$(" not in text and "<(" not in text and "(" not in text:
        return
    all_lines = safety.lines(text)
    seen = set()
    for first, code, runs in markdown_commands(text):
        if (runs and bool(_CLAUDE_INJECTS.search(path))) != injected:
            continue
        for at in downloads_and_runs(code):
            line = first + code.count("\n", 0, at)
            if line in seen or (not injected and _warned_against(all_lines, first, line, code)):
                continue
            seen.add(line)
            yield line, ctx.snippet(path, line)


@detector("ci_agent_skill_download")
def agent_skill_download(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _script_hits(ctx, safety.AGENT_SKILL_DIR,
                            "This script belongs to an agent skill, and it downloads code and runs it.")
    for path in instruction_files(ctx):
        for line, snippet in _markdown_hits(ctx, path, injected=True):
            yield Hit(path, line, snippet, "Claude Code runs this command as soon as the skill is used, before the "
                      "model reads it. It downloads code and runs it.", scope=SCOPE)


@detector("ci_agent_told_to_download")
def agent_told_to_download(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in instruction_files(ctx):
        for line, snippet in _markdown_hits(ctx, path, injected=False):
            yield Hit(path, line, snippet, "The agent reads this file as instructions, and this command downloads code "
                      "and runs it. Check who added it and what the address serves.", scope=SCOPE)


# ---------------------------------------------------------------------------- CI-017 plain HTTP

_THIS_MACHINE = re.compile(r"^(?:localhost|127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0|[\w.-]+\.(?:localhost|test|docker\.internal))$")


def is_cleartext(url: object) -> bool:
    """An http:// or ws:// address on another machine. A name without a dot is a container on this one, and an
    address built from a variable can't be judged."""
    if not isinstance(url, str) or not re.match(r"(?i)(?:http|ws)://", url.strip()):
        return False
    try:
        host = (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return False
    return bool(host) and "$" not in host and "{" not in host and ("." in host or ":" in host) \
        and not _THIS_MACHINE.match(host)


def _http_hook_urls(hooks: object, depth: int = 0) -> Iterator[str]:
    if depth > 8:
        return
    if isinstance(hooks, dict):
        if hooks.get("type") == "http" and isinstance(hooks.get("url"), str):
            yield hooks["url"]
        hooks = list(hooks.values())
    if isinstance(hooks, list):
        for item in hooks[:200]:
            yield from _http_hook_urls(item, depth + 1)


@detector("ci_agent_cleartext")
def agent_cleartext(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for server in mcp_servers(ctx):
        config = server.config
        command, args = _command_line(config)
        urls = [config.get(key) for key in ("url", "serverUrl", "httpUrl")]
        if any("mcp-remote" in a for a in [command] + args):         # a local bridge to a remote server
            urls += args
        url = next((u for u in urls if is_cleartext(u)), None)
        if url is not None:
            line = server.line(_json_str(url))
            yield Hit(server.path, line, ctx.snippet(server.path, line),
                      f"The connection to the MCP server `{server.name}` isn't encrypted.", scope=SCOPE)
    for path in _hook_files(ctx):
        data = _parsed(ctx, path)
        text = ctx.text(path) or ""
        for url in _http_hook_urls(data.get("hooks")) if data else ():
            if is_cleartext(url):
                line = _line_after(text, '"hooks"', _json_str(url))
                yield Hit(path, line, ctx.snippet(path, line),
                          "This hook sends what the agent does to another machine without encryption.", scope=SCOPE)
