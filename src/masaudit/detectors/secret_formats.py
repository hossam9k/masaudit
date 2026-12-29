# SPDX-License-Identifier: Apache-2.0
"""How a secret looks: the formats providers use, and the names and values that give one away."""

from __future__ import annotations

import re
from typing import List


_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def words(name: str) -> List[str]:
    """`accessToken`, `ACCESS_TOKEN`, `@auth-token` -> ['access', 'token']."""
    return [w.lower() for w in _WORD.findall(name[:200])]


# Names that say the value is a secret wherever it appears.
_SECRET_NAME_WORDS = {"secret", "secrets", "password", "passwd", "passphrase", "pwd"}
_SECRET_NAME_PAIRS = {("private", "key"), ("service", "role"), ("service", "account"), ("master", "key"),
                      ("signing", "key"), ("access", "secret")}
# Names that mark a public identifier or a setting, not a secret.
_PUBLIC_NAME_WORDS = {"public", "publishable", "pub", "anon", "anonymous", "dsn", "url", "uri", "host", "hostname",
                      "endpoint", "domain", "env", "environment", "name", "version", "min", "max", "length",
                      "policy", "regex", "pattern", "reset", "field", "label", "hint", "placeholder", "enabled",
                      "required", "path", "file", "dir", "header", "id", "site", "measurement", "example", "sample"}
# Known formats of restricted or server-only credentials (book §15.2). Public ones are left out on purpose:
# Google `AIza…` keys (Firebase and Maps keys ship by design, XPL-002), Stripe `pk_…`, Sentry DSNs, Mapbox `pk.…`.
KNOWN_SECRET = re.compile(
    r"^(?:[sr]k_live_[0-9A-Za-z]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:sandbox-)?sq0cs[pb]-[0-9A-Za-z_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_\-]{20,}"
    r"|sntry[su]_[A-Za-z0-9+/=_\-]{20,}|npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"
    r"|shp(?:at|ss|ca)_[a-fA-F0-9]{32}|-----BEGIN [A-Z ]*PRIVATE KEY-----.*)$"
)
_PLACEHOLDER = re.compile(r"(?i)^(?:your|my|fake|dummy|test|mock|sample|example|changeme|change_me|replace|todo|"
                          r"insert|placeholder|xxx|none|null|undefined|redacted|secret$|password$|<)|example|xxxx")


def looks_secret(value: str) -> bool:
    """A value that could be a real credential: not empty, a placeholder, a word, a number, or a URL."""
    v = value.strip().strip("'\"")
    if KNOWN_SECRET.match(v):
        return True
    if len(v) < 8 or len(v) > 4000 or any(s in v for s in ("${", "$(", "{{", "%(", "<", " ")):
        return False
    if _PLACEHOLDER.search(v) or re.search(r"(.)\1{7,}", v):
        return False
    if re.fullmatch(r"[A-Za-z_.\-]+", v) or re.fullmatch(r"[\d.]+", v):
        return False                    # a word, a key name, or a number
    if "://" in v or v.startswith(("/", "./", "~")):
        return False
    return True


def secret_name(name: str) -> bool:
    ws = words(name)
    if ws[:2] == ["expo", "public"]:
        ws = ws[2:]
    s = set(ws)
    if not ws or s & _PUBLIC_NAME_WORDS:
        return False
    return bool(s & _SECRET_NAME_WORDS) or any((a, b) in _SECRET_NAME_PAIRS for a, b in zip(ws, ws[1:]))


def secret_entry(name: str, value: str) -> bool:
    """A name-value pair from configuration that holds a real secret."""
    v = value.strip().strip("'\"")
    if KNOWN_SECRET.match(v):
        return True
    return secret_name(name) and looks_secret(v)
