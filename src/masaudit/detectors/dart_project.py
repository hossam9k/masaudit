# SPDX-License-Identifier: Apache-2.0
"""What a Flutter project declares: its packages, its HTTP clients, and its certificate pinning."""

from __future__ import annotations

import re

from masaudit.context import Context
from masaudit.detect import scope_of

DART = (".dart",)


def is_flutter(ctx: Context) -> bool:
    return bool(ctx.files(name="pubspec.yaml"))


def _pubspec_deps(ctx: Context) -> str:
    """Every pubspec.yaml in the project, with YAML comments removed."""
    return "\n".join(re.sub(r"#[^\n]*", "", ctx.text(p) or "") for p in ctx.files(name="pubspec.yaml"))


_PATH_DEP = re.compile(r"^[ \t]+([\w-]+)[ \t]*:[ \t]*\n[ \t]+path[ \t]*:[ \t]*['\"]?([^'\"\n#]+?)['\"]?[ \t]*$", re.MULTILINE)


def outside_packages(ctx: Context) -> list:
    """Local packages a pubspec.yaml takes from outside the scanned folder (`path: ../../packages/x`).
    masaudit never reads outside the folder, so a protection set there can't be seen."""
    import posixpath
    out = []
    for p in ctx.files(name="pubspec.yaml"):
        folder = p.rsplit("/", 1)[0] if "/" in p else ""
        text = re.sub(r"#[^\n]*", "", ctx.text(p) or "")
        for m in _PATH_DEP.finditer(text):
            target = posixpath.normpath(posixpath.join(folder, m.group(2).strip()))
            if target == ".." or target.startswith("../") or target.startswith("/"):
                out.append(m.group(1))
    return sorted(set(out))


# Identifiers only (strings and comments blanked), so a TODO that mentions pinning doesn't count.
_DART_PIN_CODE = re.compile(
    r"\bsetTrustedCertificates(?:Bytes)?\s*\(|\bwithTrustedRoots\s*:\s*false\b"
    r"|\bvalidateCertificate\s*:(?!\s*\([^()]*\)\s*(?:=>\s*true\b|\{\s*return\s+true\s*;))"
    r"|\bHttpCertificatePinning\b|\bSslPinningPlugin\b|\bCertificatePinningInterceptor\b|\b\w*Pinning\w*\b"
)
_DART_PIN_DEPS = re.compile(r"^[ \t]+[\w]*(?:pinning|pinner)[\w]*[ \t]*:", re.MULTILINE | re.IGNORECASE)
# HTTP clients that use the platform's networking, so native pinning configuration covers them.
_NATIVE_HTTP_DEPS = re.compile(r"^[ \t]+(?:cronet_http|cupertino_http|native_dio_adapter)[ \t]*:", re.MULTILINE)


def dart_pinning_evidence(ctx: Context) -> bool:
    if _DART_PIN_DEPS.search(_pubspec_deps(ctx)):
        return True
    for path in ctx.files(*DART):
        if scope_of(path) == "test":
            continue
        if _DART_PIN_CODE.search(ctx.code(path, keep_strings=False) or ""):
            return True
    return False


def uses_native_http(ctx: Context) -> bool:
    return bool(_NATIVE_HTTP_DEPS.search(_pubspec_deps(ctx)))
