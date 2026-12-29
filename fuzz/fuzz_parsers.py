# SPDX-License-Identifier: Apache-2.0
"""Fuzz every parser that reads untrusted repository files.

masaudit scans code it doesn't trust, so each parser must return a value or None for any input,
quickly. An exception or a slow input is a bug.

With atheris (Linux, CPython 3.12+), seeded with the test fixtures and fuzz/seeds (a SARIF file):
    python fuzz/fuzz_parsers.py -max_total_time=300 -timeout=5 tests/fixtures fuzz/seeds
Without it, a stdlib mutation run that works anywhere:
    python fuzz/fuzz_parsers.py --smoke 20000
"""

import json
import os
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from masaudit import context, engine, importers, lexer, safety, suppress, textscan  # noqa: E402
from masaudit.detectors import agents, cross_secrets, flutter, ios_code, kmp, reactnative, rn_platform  # noqa: E402
from masaudit.model import Project  # noqa: E402
from masaudit.parsers import (  # noqa: E402
    gradle, manifest, pbxproj, plist, proguard, workflows, xcconfig, xcscheme, xmlsafe,
)

LANGS = sorted(set(lexer.LANG_BY_SUFFIX.values()))
RULES = engine.load_rules()
_TMP = tempfile.mkdtemp(prefix="masaudit-fuzz-")
# Flutter and KMP detectors read files from a project on disk: one Dart file and one shared Kotlin file.
_DART, _KOTLIN = "lib/a.dart", "shared/src/commonMain/kotlin/a/A.kt"
_PROJECT_FILES = {"pubspec.yaml": "name: a\ndependencies:\n  flutter:\n    sdk: flutter\n",
                  "settings.gradle.kts": 'include(":shared")\n',
                  "shared/build.gradle.kts": 'plugins { kotlin("multiplatform") }\n'}
_DETECTORS = [getattr(mod, name) for mod, names in (
    (flutter, ("trust_all", "prefs_token", "dio_logger", "webview_file_access", "webview_trust_all",
               "webview_debugging", "biometric_boolean", "obfuscation")),
    (kmp, ("mechanism_expect", "native_in_common", "ktor_pinning", "ktor_logging", "darwin_trust_all",
           "settings_token"))) for name in names]


def _write(rel: str, text: str) -> None:
    path = os.path.join(_TMP, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)


for _rel, _text in _PROJECT_FILES.items():
    _write(_rel, _text)


def check_project(text: str) -> None:
    """Flutter and KMP detectors, the SARIF importer, and xcconfig includes on one input."""
    _write(_DART, text)
    _write(_KOTLIN, text)
    files = sorted(_PROJECT_FILES) + [_DART, _KOTLIN]
    ctx = context.Context(Project(root=_TMP, platforms=["flutter", "kmp", "android", "ios"], files=files))
    for detect in _DETECTORS:
        list(detect(ctx, None))
    # Every include of every file resolves to this same text: cycles and fan-out on any input.
    xcconfig.resolve(_TMP, "a.xcconfig", read=lambda _root, _rel: text, unknowns=[])
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return
    if isinstance(doc, dict) and isinstance(doc.get("findings"), dict):
        _write("baseline.json", text)            # a baseline file is the repository's, so it's untrusted too
        try:
            suppress.apply([], suppress.load_baseline(os.path.join(_TMP, "baseline.json")), today="2026-01-01")
        except suppress.BaselineError:
            pass
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        _write("in.sarif", text)
        try:
            importers.import_sarif(os.path.join(_TMP, "in.sarif"), _TMP, RULES)
        except importers.SarifImportError:
            pass


def check(data: bytes) -> None:
    """Run one input through every parser. Raises only if a parser has a bug."""
    plist.loads(data)
    text = data.decode("utf-8", "replace")
    root = xmlsafe.parse(text)
    if root is not None:
        for el in list(root.iter())[:200]:
            xmlsafe.ack_text(el, "AcceptsUserCertificates", "ExportedService")
    manifest.parse(text)
    pbxproj.parse(text)
    xcconfig.parse(text)
    xcscheme.parse(text)
    if len(ios_code._blank_debug(text)) != len(text):
        raise AssertionError("#if blanking changed the length of the text")
    for line in text.splitlines()[:20]:
        ios_code._eval_cond(line[:300], ios_code.CondEnv(known={"A", "DEBUG"}, defined={"B": "1"}))
    workflows.parse_workflow(text)
    workflows.parse_action(text)
    workflows.unpinned_uses_policies(text)
    workflows.github_origin(text)
    gradle.toml_versions(text)
    gradle.toml_libraries(text)
    proguard.parse(text)
    for lang in LANGS:
        code = lexer.strip(text, lang)
        blank = lexer.strip(text, lang, keep_strings=False)
        if len(code) != len(text) or len(blank) != len(text):
            raise AssertionError(f"lexer changed the length of the text for {lang}")
    kt_code, kt_blank = lexer.strip(text, "kotlin"), lexer.strip(text, "kotlin", keep_strings=False)
    gradle.blocks(kt_code, kt_blank)
    gradle.build_types(kt_code, kt_blank)
    gradle.product_flavors(kt_code, kt_blank)
    gradle.dependencies(kt_code)
    # React Native: imports, JSX tags and their props, call arguments, function heads, __DEV__ guards, JSON.
    js_code, js_blank = lexer.strip(text, "js"), lexer.strip(text, "js", keep_strings=False)
    reactnative._parse_imports(js_code)
    for k, el in enumerate(reactnative.jsx_elements(js_code, js_blank, ["WebView", "View", "Web.View"])):
        for p in el.props.values():
            reactnative.literal(p.text(js_code))
        if k >= 50:
            break
    opens = [i for i, ch in enumerate(js_blank[:20_000]) if ch == "("][:50]
    for i in opens:
        reactnative.call_args(js_blank, i)
        rn_platform._parse_fn(js_blank, i, i + 2000)
    reactnative.DevGuard(js_code, js_blank)
    safety.parse_json(text)
    # AI-agent configs (MCP servers, settings, instruction files) and hidden Unicode.
    list(agents.codex_tables(text))
    agents.front_matter("---\n" + text)
    agents.is_cleartext(text)
    list(agents.downloads_and_runs(text))
    list(agents.downloads_and_runs(text, shell=False))
    list(agents.markdown_commands(text))
    agents._tools(text)
    config = agents.load_jsonc(text)
    if isinstance(config, dict):
        for _name, server in agents._servers(config):
            command = server.get("command") if isinstance(server.get("command"), str) else ""
            agents.unpinned_package(command, agents._strings(server.get("args")))
            list(agents._secret_values(server))
        list(agents._hook_commands(config.get("hooks")))
        list(agents._http_hook_urls(config.get("hooks")))
    words = text.split()[:40]
    if words:
        agents.unpinned_package(words[0], words[1:])
    for start, end in textscan.markup_comments(text):
        agents.hidden_directive(text[start:end])
    safety.show_invisible(text)
    kt_lines, kt_blanks = safety.lines(text), safety.lines(lexer.strip(text, "kotlin", keep_strings=False))
    for line, blank in list(zip(kt_lines, kt_blanks))[:200]:
        agents.hidden_text(line)
        cross_secrets._bidi_problem(line, blank if len(blank) == len(line) else None, True)
        cross_secrets._bidi_problem(line, None, False)
    safety.mask(text)
    safety.reject_xml_entities(text)
    for line in text.splitlines()[:50]:
        suppress.parse_line(line)
    check_project(text)


def _seeds(root: str):
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()          # the order decides what a seed generates, and it differs between file systems
        for name in sorted(files):
            with open(os.path.join(dirpath, name), "rb") as fh:
                yield fh.read()


def _mutate(rng: random.Random, data: bytes, pool) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(5)
        i = rng.randrange(len(b) + 1)
        if op == 0 and b:
            del b[i:i + rng.randint(1, 16)]
        elif op == 1:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif op == 2:
            b[i:i] = rng.choice((b"{", b"}", b"(", b"\"", b"'", b"/*", b"*/", b"//", b"<", b">", b"<!",
                                 b"\n", b"\r", b"\\", b"${", b"=", b":", b"- ", b"  ", b"\xef\xbb\xbf",
                                 b'"""', b"#", b";", b"@", b"&", b"\x00",
                                 b"\xe2\x80\xae", b"\xe2\x81\xa6", b"\xe2\x81\xa9", b"\xe2\x80\xac",  # bidi controls
                                 b"\xf3\xa0\x81\x81", b"\xe2\x80\x8b", b"<!--", b"-->", b"npx -y "))
        elif op == 3 and pool:
            other = rng.choice(pool)
            j = rng.randrange(len(other) + 1)
            b[i:i] = other[j:j + rng.randint(1, 256)]
        elif b:
            k = rng.randrange(len(b))
            b[i:i] = b[k:k + rng.randint(1, 64)] * rng.randint(1, 50)
    return bytes(b[:200_000])


_ODD_VALUES = (None, 0, -1, 10 ** 30, 1.5, True, "", "x" * 300, "file:///", "../a", "/abs", "C:/x", "%SRCROOT%",
               "\ud800", [], {}, [{}], {"uri": 5})


def _mutate_json(rng: random.Random, node):
    """The same document with a few values swapped for wrong types and odd strings: still valid JSON, so
    the SARIF importer's handling of each field is reached (byte mutations rarely leave JSON parseable)."""
    if rng.random() < 0.08:
        return rng.choice(_ODD_VALUES)
    if isinstance(node, dict):
        return {k: _mutate_json(rng, v) for k, v in node.items()}
    if isinstance(node, list):
        return [_mutate_json(rng, v) for v in node] * rng.choice((1, 1, 1, 3))
    return node


def smoke(runs: int, seed: int = 0, quiet: bool = False) -> int:
    """Mutate the test fixtures `runs` times. Returns 1 on the first failing input."""
    rng = random.Random(seed)
    here = os.path.dirname(os.path.abspath(__file__))
    pool = list(_seeds(os.path.join(here, "..", "tests", "fixtures"))) + list(_seeds(os.path.join(here, "seeds")))
    with open(os.path.join(here, "seeds", "sample.sarif"), encoding="utf-8") as fh:
        sarif = json.load(fh)
    for n in range(runs):
        if n % 10 == 0:
            data = json.dumps(_mutate_json(rng, sarif)).encode("utf-8", "surrogatepass")
        else:
            data = _mutate(rng, rng.choice(pool), pool)
        start = time.process_time()          # CPU time: a stalled CI machine is not a slow input
        try:
            check(data)
        except Exception:  # noqa: BLE001
            path = f"fuzz-crash-{n}.bin"
            with open(path, "wb") as fh:
                fh.write(data)
            print(f"Crash on input {n}, saved to {path}", file=sys.stderr)
            raise
        if time.process_time() - start > 2:
            print(f"Slow input {n} ({len(data)} bytes)", file=sys.stderr)
            return 1
    if not quiet:
        print(f"{runs} inputs, no crashes")
    return 0


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "--smoke":
        sys.exit(smoke(int(sys.argv[2]) if len(sys.argv) > 2 else 20000))
    import atheris  # Linux only; see fuzz/requirements.txt

    atheris.instrument_all()
    atheris.Setup(sys.argv, check)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
