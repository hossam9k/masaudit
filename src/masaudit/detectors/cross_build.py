# SPDX-License-Identifier: Apache-2.0
"""Dependencies a build downloads without encryption (book §15.4): Gradle, CocoaPods, Swift packages, Carthage, pub.
npm has its own rule, RN-019."""

from __future__ import annotations

import re
from typing import Iterable, Iterator, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.model import Rule

_HOST = r"(?P<scheme>http|git)://(?P<host>[^\s\"'/:?#$]{1,253})"
# An address on this computer or a private network never crosses a network an outsider is on.
_NEARBY = re.compile(r"localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
                     r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[\w-]+|.*\.(?:local|localhost|test|internal|invalid|example)|"
                     r"(?:.*\.)?example\.(?:com|org|net)", re.IGNORECASE)
_URI = r"(?:uri\s{0,20}\(\s{0,20}|URI\s{0,20}\.\s{0,20}create\s{0,20}\(\s{0,20}|URI\s{0,20}\(\s{0,20})?[\"']"
# Only a repository's address: a published library's license and project page are `url` too.
_GRADLE = re.compile(r"\b(?:maven|ivy)\s{0,20}(?:\([^()\n]{0,200}\)\s{0,20})?\{[^{}]{0,400}?\b(?:url\s{0,20}[=(]?|setUrl\s{0,20}\()\s{0,20}"
                     + _URI + _HOST + r"|\b(?:maven|ivy)\s{0,20}\(\s{0,20}(?:url\s{0,20}[=:]\s{0,20})?" + _URI
                     + _HOST.replace("?P<scheme>", "?P<scheme2>").replace("?P<host>", "?P<host2>"))
_COMMENT = re.compile(r"(?m)(?:^|(?<=\s))#[^\n]*")
_WRAPPER = re.compile(r"(?m)^\s{0,20}distributionUrl\s{0,20}[=:]\s{0,20}(?P<scheme>http)\\?://(?P<host>[^\s/:]{1,253})")
_POD = re.compile(r"(?:^[ \t]{0,40}source\s{1,20}|:(?:git|http|podspec|source)\s{0,20}=>\s{0,20}|"
                  r"\b(?:git|http|podspec|source):\s{0,20})[\"']" + _HOST, re.MULTILINE)
_SWIFT = re.compile(r"\.package\s{0,20}\((?:[^()\"]{0,200}|\"[^\"\n]{0,200}\"){0,6}?\burl\s{0,20}:\s{0,20}\"" + _HOST)
_CARTFILE = re.compile(r"^[ \t]{0,40}(?:git|binary)\s{1,20}\"" + _HOST, re.MULTILINE)
_PUBSPEC = re.compile(r"^[ \t]{1,40}(?:url|hosted|git)\s{0,20}:\s{0,20}[\"']?" + _HOST, re.MULTILINE)


def _build_texts(ctx: Context) -> Iterator[Tuple[str, str, "re.Pattern[str]"]]:
    """(path, text without comments, pattern) for each file that names where dependencies come from."""
    for path in ctx.files(".gradle", ".kts"):
        yield path, ctx.code(path) or "", _GRADLE
    for path in ctx.files(name="gradle-wrapper.properties"):
        yield path, ctx.text(path) or "", _WRAPPER
    for path in ctx.files(name="Package.swift"):
        yield path, ctx.code(path) or "", _SWIFT
    for name, pattern in (("Podfile", _POD), ("Cartfile", _CARTFILE), ("pubspec.yaml", _PUBSPEC)):
        for path in ctx.files(name=name):
            yield path, _COMMENT.sub("", ctx.text(path) or ""), pattern


@detector("xpl_insecure_dependency_source")
def insecure_dependency_source(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, text, pattern in _build_texts(ctx):
        if "://" not in text or scope_of(path) == "test":
            continue
        for m in pattern.finditer(text):
            second = "2" if pattern is _GRADLE and m.group("host2") else ""
            host, scheme = m.group("host" + second), m.group("scheme" + second)
            if _NEARBY.fullmatch(host):
                continue
            line = ctx.line_of(text, m.start("host" + second))
            what = "downloads Gradle itself" if pattern is _WRAPPER else "gets a dependency"
            yield Hit(path, line, ctx.snippet(path, line),
                      f"The build {what} from {host} over `{scheme}://`, which has no encryption.")
