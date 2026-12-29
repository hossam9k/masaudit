# SPDX-License-Identifier: Apache-2.0
"""iOS rules: App Transport Security, TLS, server trust, pinning, and XML entities."""

from __future__ import annotations

import itertools
import re
from collections import Counter
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import dart_project, rn_expo
from masaudit.detectors.ios_code import (
    _IDENT, _NON_TRACKING_PATH, _PP, CondEnv, _code_hits, _cond_env, _directive_cond, _enclosing_function, _eval_cond,
    _functions, _paren_balance_cut, _paren_end, _release_code, _search_code,
)
from masaudit.detectors.ios_project import (
    CODE_SUFFIXES, Origin, PlistDoc, Value, _anchor_hits, _cache, _is_test_path, _managed_expo, _plist_hit,
    _setting_hits, _shipping_plists,
)
from masaudit.model import Rule
from masaudit.parsers import plist, xcconfig
from masaudit.textscan import bracket_match, holds_any

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def _ats_docs(ctx: Context) -> Iterator[Tuple[PlistDoc, Dict[str, Any]]]:
    for doc in _shipping_plists(ctx):
        ats = plist.get(doc.data, "NSAppTransportSecurity")
        if isinstance(ats, dict):
            yield doc, ats


def _branch_variants(body: str, env: CondEnv, limit: int = 16) -> List[Tuple[str, List[str]]]:
    """The body once per combination of its top-level #if branches (other branches blanked), so a
    check can tell an #if EXTENSION trust-all branch from the #else that validates. Branches the
    shipping product can't compile are left out. Returns [(text, conditions of the chosen branches)]."""
    if "#" not in body:
        return [(body, [])]
    lines = body.split("\n")
    chains: List[List[List[Any]]] = []         # chain -> [cond, line indices, truth]
    directive_lines: Set[int] = set()
    depth = 0
    cur: Optional[List[List[Any]]] = None
    for i, line in enumerate(lines):
        m = _PP.match(line) if "#" in line else None
        if m:
            d = m.group(1)
            if d in ("if", "ifdef", "ifndef"):
                depth += 1
                if depth == 1:
                    cond = _directive_cond(d, m.group(2))
                    cur = [[cond, [], _eval_cond(cond, env)]]
                    chains.append(cur)
                    directive_lines.add(i)
                    continue
            elif d in ("elseif", "elif", "else") and depth == 1 and cur is not None:
                if d == "else":
                    cur.append(["else", [], None])
                else:
                    cond = _directive_cond("if", m.group(2))
                    cur.append([cond, [], _eval_cond(cond, env)])
                directive_lines.add(i)
                continue
            elif d == "endif":
                if depth == 1 and cur is not None:
                    directive_lines.add(i)
                    if all(b[0] != "else" for b in cur):
                        cur.append(["else", [], None])
                    cur = None
                    depth = 0
                    continue
                depth = max(0, depth - 1)
        if depth >= 1 and cur is not None:
            cur[-1][1].append(i)
    if cur is not None or not chains:
        return [(body, [])]
    options: List[List[int]] = []
    for chain in chains:
        live: List[int] = []
        earlier_true = False
        for bi, (_cond, _idx, truth) in enumerate(chain):
            if not earlier_true and truth is not False:
                live.append(bi)
            earlier_true = earlier_true or truth is True
        options.append(live or [len(chain) - 1])
    total = 1
    for o in options:
        total *= len(o)
    if total > limit:
        return [(body, [])]
    variants = []
    for choice in itertools.product(*options):
        blank = set(directive_lines)
        conds: List[str] = []
        for chain, k in zip(chains, choice):
            for bi, branch in enumerate(chain):
                if bi != k:
                    blank.update(branch[1])
            if chain[k][0] != "else":
                conds.append(chain[k][0])
        text = "\n".join(" " * len(ln) if i in blank else ln for i, ln in enumerate(lines))
        variants.append((text, conds))
    return variants


def _variant_note(env: CondEnv, conds: List[str]) -> str:
    """' (compiled when EXTENSION is set: Share, Widget)' for branches only some targets compile."""
    notes = []
    for cond in conds:
        for sym in _IDENT.findall(cond):
            if sym in env.partial and env.targets.get(sym):
                names = env.targets[sym]
                shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
                notes.append(f"the #if {sym} branch, compiled into {shown}")
    return f" (In {'; '.join(dict.fromkeys(notes))}.)" if notes else ""


# ============================================================================ network


def _is_local(domain: str) -> bool:
    d = domain.strip().lower()
    return d in LOCAL_HOSTS or d.endswith((".local", ".localhost", ".test"))


def _is_onion(domain: str) -> bool:
    d = domain.strip().lower().lstrip("*.")
    return d == "onion" or d.endswith(".onion")


_ATS_KEY = re.compile(
    r"^INFOPLIST_KEY_(?:NSAppTransportSecurity_)?(NSAllowsArbitraryLoads|NSAllowsArbitraryLoadsInWebContent)$"
)


# XcodeGen's project.yml and Tuist's Project.swift write the Info.plist, which then often isn't committed.
_GENERATED_ATS = re.compile(r"[\"']?\bNSAllowsArbitraryLoads(InWebContent)?[\"']?\s*:\s*(?:\.boolean\s*\(\s*)?(?:true|YES|yes)\b")


def _generator_ats(ctx: Context) -> Iterator[Hit]:
    paths = [p for name in ("project.yml", "project.yaml", "Project.swift") for p in ctx.files(name=name)]
    for path in paths:
        code = ctx.code(path) or ""
        if _is_test_path(path) or "NSAppTransportSecurity" not in code:
            continue
        narrower = re.search(r"NSAllowsArbitraryLoadsInWebContent|NSAllowsArbitraryLoadsForMedia|NSAllowsLocalNetworking", code)
        for m in _GENERATED_ATS.finditer(code):
            if m.group(1) or not narrower:
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          "The Info.plist written from this file lets every web view load plain HTTP." if m.group(1) else
                          "The Info.plist written from this file turns off App Transport Security for every host.")


@detector("ios_ats_arbitrary_loads")
def ats_arbitrary_loads(ctx: Context, rule: Rule) -> Iterable[Hit]:
    if not any(True for _ in _ats_docs(ctx)):
        yield from _generator_ats(ctx)
    for doc, ats in _ats_docs(ctx):
        web = plist.truthy(ats.get("NSAllowsArbitraryLoadsInWebContent"))
        # On iOS 10+, NSAllowsArbitraryLoads is ignored when any of the narrower keys is present.
        overridden = any(k in ats for k in ("NSAllowsArbitraryLoadsInWebContent",
                                            "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"))
        if plist.truthy(ats.get("NSAllowsArbitraryLoads")) and not overridden:
            yield _plist_hit(ctx, doc, ("NSAppTransportSecurity", "NSAllowsArbitraryLoads"),
                             "NSAllowsArbitraryLoads turns off App Transport Security for every host.")
        if web:
            yield _plist_hit(ctx, doc, ("NSAppTransportSecurity", "NSAllowsArbitraryLoadsInWebContent"),
                             "NSAllowsArbitraryLoadsInWebContent lets every web view load plain HTTP.")

    def check(key: str, value: str, settings: Dict[str, Value], _o: Optional[Origin]) -> Optional[str]:
        generated = settings.get("GENERATE_INFOPLIST_FILE", (None, "", 0))[0]
        if not xcconfig.is_yes(value) or not xcconfig.is_yes(generated):
            return None
        return f"Build setting {key} = YES adds an ATS exception to the generated Info.plist."

    yield from _setting_hits(ctx, check, lambda k: bool(_ATS_KEY.match(k)))
    expo = _managed_expo(ctx)
    if expo is None:
        return
    # A managed Expo app: prebuild merges ios.infoPlist into the generated Info.plist.
    ats = expo.get("ios", "infoPlist", "NSAppTransportSecurity")
    if isinstance(ats, dict):
        overridden = any(k in ats for k in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia",
                                            "NSAllowsLocalNetworking"))
        if ats.get("NSAllowsArbitraryLoads") is True and not overridden:
            line = expo.line("ios", "infoPlist", "NSAppTransportSecurity", "NSAllowsArbitraryLoads")
            yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                      "ios.infoPlist sets NSAllowsArbitraryLoads, which turns off App Transport Security for every "
                      "host.")
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            line = expo.line("ios", "infoPlist", "NSAppTransportSecurity", "NSAllowsArbitraryLoadsInWebContent")
            yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                      "ios.infoPlist sets NSAllowsArbitraryLoadsInWebContent, which lets every web view load plain "
                      "HTTP.")
    elif expo.dynamic and not isinstance(expo.get("ios", "infoPlist"), dict):
        flag = expo.js_flag("NSAllowsArbitraryLoads")
        if flag is not None and flag[0] and not re.search(
                r"NSAllowsArbitraryLoadsInWebContent|NSAllowsArbitraryLoadsForMedia|NSAllowsLocalNetworking", expo.dynamic):
            path = rn_expo.dynamic_path(ctx, expo)
            yield Hit(path, flag[1], ctx.snippet(path, flag[1]),
                      "The app config sets NSAllowsArbitraryLoads, which turns off App Transport Security for every "
                      "host.")


def _anchor_pinned_code(ctx: Context) -> bool:
    """Code installs its own trust anchors (custom CA pinned in code)."""
    cache = _cache(ctx)
    if "anchor_pinned" not in cache:
        cache["anchor_pinned"] = _search_code(ctx, re.compile(r"SecTrustSetAnchorCertificates(?:Only)?\b"),
                                              literals=("SecTrustSetAnchorCertificates",))
    return cache["anchor_pinned"]


@detector("ios_ats_exception_http")
def ats_exception_http(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for doc, ats in _ats_docs(ctx):
        domains = ats.get("NSExceptionDomains")
        if not isinstance(domains, dict):
            continue
        for domain, conf in domains.items():
            # Onion services are encrypted and authenticated end to end by the onion address itself.
            if not isinstance(conf, dict) or _is_local(domain) or _is_onion(domain):
                continue
            for key in ("NSExceptionAllowsInsecureHTTPLoads", "NSTemporaryExceptionAllowsInsecureHTTPLoads"):
                if plist.truthy(conf.get(key)):
                    sub = " and its subdomains" if plist.truthy(conf.get("NSIncludesSubdomains")) else ""
                    note = ""
                    if _anchor_pinned_code(ctx):
                        note = (" The app sets its own trust anchors in code (SecTrustSetAnchorCertificates); if "
                                "that is why this exception exists, confirm every request to this host is HTTPS.")
                    yield _plist_hit(ctx, doc, ("NSAppTransportSecurity", "NSExceptionDomains", domain, key),
                                     f"Plain HTTP is allowed for {domain}{sub}.{note}")


_WEAK_TLS = {"TLSV1.0", "TLSV1.1"}
# Swift spells the URLSessionConfiguration properties `tlsMinimumSupportedProtocol(Version)`, Objective-C
# `TLSMinimumSupportedProtocol(Version)`; a maximum below 1.2 caps every connection there too.
_WEAK_TLS_CODE = re.compile(
    r"\b(?:tls|TLS)(?:Minimum|Maximum)SupportedProtocol(?:Version)?\s*=\s*[\w.]*?"
    r"(?:TLSv10|TLSv11|tlsProtocol1|tlsProtocol11|kTLSProtocol1|kTLSProtocol11)\b"
)


@detector("ios_weak_tls")
def weak_tls(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for doc, ats in _ats_docs(ctx):
        domains = ats.get("NSExceptionDomains")
        if not isinstance(domains, dict):
            continue
        for domain, conf in domains.items():
            if not isinstance(conf, dict):
                continue
            for key in ("NSExceptionMinimumTLSVersion", "NSTemporaryExceptionMinimumTLSVersion"):
                value = conf.get(key)
                if isinstance(value, str) and value.strip().upper() in _WEAK_TLS:
                    yield _plist_hit(ctx, doc, ("NSAppTransportSecurity", "NSExceptionDomains", domain, key),
                                     f"{domain} accepts {value.strip()}, below the TLS 1.2 floor ATS enforces.")
    yield from _code_hits(ctx, _WEAK_TLS_CODE, "SupportedProtocol",
                          "The session accepts TLS 1.0 or 1.1, below the TLS 1.2 floor ATS enforces.")


# The arguments may span lines; the match stays inside the call (no `;`, at most one nested pair of
# parentheses) and is bounded, so the scan stays linear.
_CALL_ARGS = r"(?:[^;()]|\([^;()]{0,80}\)){0,200}?"
_NW_WEAK_TLS = re.compile(
    r"\bsec_protocol_options_set_(?:min|max)_tls_protocol_version\s*\(" + _CALL_ARGS +
    r"(?:\.TLSv1[01]\b|tls_protocol_version_TLSv1[01]\b|\.DTLSv10\b|tls_protocol_version_DTLSv10\b)"
    r"|\bsec_protocol_options_set_tls_(?:min|max)_version\s*\(" + _CALL_ARGS +          # deprecated SSLProtocol form
    r"(?:\.tlsProtocol1|\.tlsProtocol11|\.dtlsProtocol1|\bkTLSProtocol1|\bkTLSProtocol11|\bkDTLSProtocol1)\b"
    r"|\bSSLSetProtocolVersion(?:Min|Max)\s*\(" + _CALL_ARGS +
    r"\b(?:kTLSProtocol1|kTLSProtocol11|kSSLProtocol3|kSSLProtocol2|kDTLSProtocol1)\b"
)


@detector("ios_network_framework_tls")
def network_framework_tls(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _code_hits(ctx, _NW_WEAK_TLS, "rotocol",          # Protocol in Swift, protocol in the C API
                          "This connection accepts TLS 1.0 or 1.1. Network.framework and Secure Transport "
                          "connections are outside ATS, so nothing else raises the floor.")


_SOCKET_CALL = re.compile(r"\bNWConnection\s*\(|\bgetaddrinfo\s*\(|\bCFStreamCreatePairWithSocketToHost\s*\("
                          r"|\bgetStreamsToHost\s*\(\s*withName\s*:|\bstreamTask\s*\(\s*withHostName\s*:")
_PLAIN_TCP = re.compile(r"^\s*(?:NWParameters\s*)?\.tcp\s*$|^\s*NWParameters\s*\(\s*tls\s*:\s*nil\b")
_CLEARTEXT_PORT = re.compile(r"^\s*(?:\"?(?:80|8080)\"?|\"http\"|\.http|NWEndpoint\s*\.\s*Port\s*\.\s*http"
                             r"|NWEndpoint\s*\.\s*Port\s*\(\s*(?:integerLiteral|rawValue)\s*:\s*(?:80|8080)\s*\)\s*!?"
                             r"|String\s*\(\s*(?:80|8080)\s*\))\s*$")
_STREAM_TLS = re.compile(r"startSecureConnection|SocketSecurityLevel|kCFStreamPropertySSLSettings|NWProtocolTLS")
_LITERAL_HOST = re.compile(r"\"([A-Za-z0-9.\-:\[\]]{1,253})\"")


def _resolve_local(fn: str, expr: str, depth: int = 0) -> str:
    """The expression a local name stands for (one assignment in the function), else the expression."""
    expr = expr.strip()
    inner = re.fullmatch(r"(?:String|NWEndpoint\s*\.\s*Host|NWEndpoint\s*\.\s*Port)\s*\(\s*(?:integerLiteral\s*:\s*)?"
                         r"([A-Za-z_]\w*)\s*\)\s*!?", expr)
    name = inner.group(1) if inner else expr
    if depth > 2 or not re.fullmatch(r"[A-Za-z_]\w*", name):
        return expr
    values = re.findall(rf"\b(?:let|var)\s+{re.escape(name)}\s*(?::\s*[\w.]+\s*)?=\s*([^\n;]+)", fn)
    if len(values) != 1:
        return expr
    return _resolve_local(fn, values[0], depth + 1)


def _non_local_host(expr: str) -> Optional[str]:
    m = _LITERAL_HOST.search(expr)
    if not m:
        return None
    host = m.group(1).strip("[]").lower()
    if _is_local(host) or re.match(r"(?:10|127|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01]))\.", host) \
            or "." not in host and ":" not in host:
        return None
    return host


def _named_arg(args: str, name: str) -> Optional[str]:
    m = re.search(rf"\b{name}\s*:\s*", args)
    if not m:
        return None
    rest = args[m.end():]
    return _paren_balance_cut(re.split(r",\s*\w+\s*:", rest, maxsplit=1)[0])


_NW_C_PLAIN_TCP = re.compile(r"\bnw_parameters_create_secure_tcp\s*\(\s*NW_PARAMETERS_DISABLE_PROTOCOL\b")
_NW_C_ENDPOINT = re.compile(r"\bnw_endpoint_create_host\s*\(\s*([^,;\n]{1,200}),")


@detector("ios_cleartext_socket")
def cleartext_socket(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, ("NWConnection", "getaddrinfo", "SocketToHost",
                                                            "getStreamsToHost", "withHostName",
                                                            "nw_parameters_create_secure_tcp")):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None:
            continue
        connects = bool(re.search(r"(?<![\w.])connect\s*\(", code))
        stream_tls = bool(_STREAM_TLS.search(code))
        # The C Network.framework API: TCP parameters with TLS turned off, for a connection in this file.
        for m in _NW_C_PLAIN_TCP.finditer(code):
            if "nw_connection_create" not in code:
                break
            fstart, fend = _enclosing_function(code, m.start())
            endpoint = _NW_C_ENDPOINT.search(code, fstart, fend)
            host_value = endpoint.group(1) if endpoint else ""
            host = _non_local_host(host_value)
            if host is None and _LITERAL_HOST.search(host_value):
                continue                         # localhost or a loopback address
            where = f" to {host}" if host else ""
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"This connection{where} uses plain TCP with no TLS. Socket and Network.framework "
                      "connections are outside App Transport Security, so the data travels in cleartext.")
        for m in _SOCKET_CALL.finditer(code):
            open_idx = code.find("(", m.start())
            end = _paren_end(code, open_idx, limit=800)
            if end == -1:
                continue
            args = code[open_idx + 1:end - 1]
            fstart, _fend = _enclosing_function(code, m.start())
            fn = code[max(fstart, m.start() - 3000):m.start()]     # the names it uses are set just before it
            call = m.group(0)
            if call.startswith("NWConnection"):
                using = _named_arg(args, "using")
                if using is None or not _PLAIN_TCP.search(_resolve_local(fn, using)):
                    continue
                host_expr = _named_arg(args, "host") or ""
                port_expr = _named_arg(args, "port") or ""
            elif call.startswith("getaddrinfo"):
                parts = [p.strip() for p in args.split(",")]
                if len(parts) < 2 or not connects:
                    continue
                host_expr, port_expr = parts[0], parts[1]
            else:
                if stream_tls:
                    continue
                parts = [p.strip() for p in args.split(",")]
                host_expr = _named_arg(args, "withName") or _named_arg(args, "withHostName") \
                    or (parts[1] if len(parts) > 2 else "")
                port_expr = _named_arg(args, "port") or (parts[2] if len(parts) > 2 else "")
            host_value = _resolve_local(fn, host_expr)
            host = _non_local_host(host_value)
            local = host is None and bool(_LITERAL_HOST.search(host_value))
            port = _resolve_local(fn, port_expr)
            if local or re.search(r"\b443\b|\.https\b|\"https\"", port):
                continue
            # Plain TCP to a public host on any port, or to an unknown host on a cleartext port (80, http).
            if not (_CLEARTEXT_PORT.match(port) or (host and call.startswith("NWConnection"))):
                continue
            where = f" to {host}" if host else ""
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      f"This connection{where} uses plain TCP with no TLS. Socket and Network.framework "
                      "connections are outside App Transport Security, so the data travels in cleartext.")


_CHALLENGE = re.compile(
    r"didReceive\s+\w+\s*:\s*URLAuthenticationChallenge"
    r"|didReceive(?:Authentication)?Challenge\s*:\s*\(\s*NSURLAuthenticationChallenge"
)
_TRUST_CREDENTIAL = re.compile(r"URLCredential\s*(?:\.init)?\s*\(\s*trust\s*:|credentialForTrust\s*:|initWithTrust\s*:")
_USE_CREDENTIAL = re.compile(r"\.useCredential\b|NSURLSessionAuthChallengeUseCredential")
_EVALUATES = re.compile(r"SecTrustEvaluate\w*|TSKPinningValidator|\bevaluate\s*\(")
_REJECTS = re.compile(r"[cC]ancelAuthenticationChallenge|[rR]ejectProtectionSpace")
# Words that only pinning code uses. Chain-access APIs alone (SecTrustCopyCertificateChain,
# SecCertificateCopyData) also serve trust-on-first-use dialogs, so they need a constant to compare with.
_STRONG_PIN = re.compile(r"(?i:\bpin(?:s|ned\w*|set|ning\w*)?\b)|\bspki\w*|SPKI\w*|\bpublicKeyHash\w*")
_CHAIN_API = re.compile(r"SecTrustCopyCertificateChain|SecTrustGetCertificateAtIndex|SecCertificateCopyKey|SecCertificateCopyData"
                        r"|SecTrustCopyPublicKey|SecTrustCopyKey")
_PIN_CONST = re.compile(r"\bforResource\s*:|\bSHA256\b|\bsha256\b|CC_SHA256|\bSHA256Digest\b")
_DEFAULT_HANDLING = re.compile(r"\.performDefaultHandling\b|NSURLSessionAuthChallengePerformDefaultHandling")


# `if NCCertificate.shared.checkTrustedChallenge(challenge)`: the decision is made in another function. The condition
# may have a clause on each line.
_ASKS_HELPER = re.compile(r"\b(?:if|guard)\b[^{}]{0,400}?\b([A-Za-z_]\w{0,80})\s{0,9}\(\s{0,9}(?:\w{1,80}\s{0,9}:\s{0,9})?"
                          r"(?:challenge|\w{0,80}[tT]rust)\b")
_COMPARES_CERT = re.compile(r"SecCertificateCopyData|SecTrustCopyCertificateChain|SecTrustGetCertificateAtIndex")


def _helper_checks(ctx: Context, handler: str) -> bool:
    """The handler accepts the server only when a function in this project says so, and that function evaluates the
    trust or compares the certificate with one it holds (a certificate the user accepted for that host)."""
    if not (_DEFAULT_HANDLING.search(handler) or _REJECTS.search(handler)):
        return False
    for name in sorted({m.group(1) for m in _ASKS_HELPER.finditer(handler)})[:5]:
        head = re.compile(rf"\bfunc\s+{re.escape(name)}\s*\(")
        for _path, _line, body, _code, _m, _s in _functions(ctx, head, literals=(name,)):
            if _EVALUATES.search(_without_ignored_evaluations(body)) or _COMPARES_CERT.search(body) and "==" in body:
                return True
            # The certificate is read by a small helper of its own: `leafCertificateData(of: trust)`.
            readers = sorted(set(re.findall(r"\b(\w{0,80}[cC]ert\w{0,80})\s{0,9}\(", body)))[:5]
            if "==" in body and re.search(r"\breturn\s+false\b", body) and any(
                    _COMPARES_CERT.search(inner) for called in readers
                    for _p, _l, inner, _c, _im, _is in _functions(
                        ctx, re.compile(rf"\bfunc\s+{re.escape(called)}\s*\("), [_path])):
                return True
    return False


def _pin_markers(body: str) -> bool:
    return bool(_STRONG_PIN.search(body) or (_CHAIN_API.search(body) and _PIN_CONST.search(body)))


# A guard (or if) that only unwraps the server trust or checks the authentication method: its else
# branch rejects a challenge that has no trust object to judge, not a certificate the code judged bad.
_UNWRAP_CLAUSE = re.compile(
    r"\s*(?:let|var)\s+\w+\s*(?::\s*SecTrust\s*)?=\s*(?:\w+(?:\s*[?!])?\s*\.\s*)*serverTrust\s*"
    r"|\s*(?:\w+\s*\.\s*)*authenticationMethod\s*==\s*(?:\w+\s*\.\s*)*\w*ServerTrust\s*"
)
_UNWRAP_HEAD = re.compile(r"\bguard\b([^{}\n]{0,300}(?:\n[^{}\n]{0,300}){0,3}?)\belse\s*\{"
                          r"|\bif\s+((?:let|var)\b[^{}\n]{1,200})\{")
_NO_TRUST_IF = re.compile(
    r"\bif\s*\(?\s*(?:!\s*\w*[tT]rust|\w*[tT]rust\s*==\s*(?:nil|NULL)"
    r"|(?:\w+\s*\.\s*|\[\s*\w+\s+)*authenticationMethod\s*\]*\s*!=\s*\w*ServerTrust"
    r"|!\s*\[\s*\w+\s*\.\s*\w+\s*\.\s*authenticationMethod\s+isEqualToString\s*:\s*\w*ServerTrust\s*\])\s*\)?\s*\{"
)


def _without_unwrap_rejects(code: str) -> str:
    """Blank the branches that run only when there is no server trust to evaluate (the guard-let
    unwrap's else, an `if let trust` else, `if (!serverTrust)`), so a cancel there doesn't count as
    the handler rejecting a certificate."""
    spans: List[Tuple[int, int]] = []
    for m in _UNWRAP_HEAD.finditer(code):
        cond = m.group(1) if m.group(1) is not None else m.group(2)
        if not all(_UNWRAP_CLAUSE.fullmatch(c) for c in cond.split(",")):
            continue
        brace = m.end() - 1
        end = bracket_match(code, brace, "{", "}")
        if end >= len(code):
            continue
        if m.group(1) is not None:
            spans.append((brace, end))
            continue
        tail = re.match(r"\s*else\s*\{", code[end + 1:end + 200])
        if tail:
            other = end + tail.end()
            spans.append((other, bracket_match(code, other, "{", "}")))
    for m in _NO_TRUST_IF.finditer(code):
        brace = m.end() - 1
        spans.append((brace, bracket_match(code, brace, "{", "}")))
    if not spans:
        return code
    parts, pos = [], 0
    for a, b in sorted(spans):
        a, b = max(a + 1, pos), min(b, len(code))
        if a >= b:
            continue
        parts += [code[pos:a], re.sub(r"[^\n]", " ", code[a:b])]
        pos = b
    return "".join(parts) + code[pos:]


# `SecTrustEvaluateWithError(trust, &error)` as a statement of its own: its answer is dropped, unless the variable
# it fills in is read afterwards.
_BARE_EVALUATE = re.compile(r"(?m)^[ \t]*(?:_[ \t]*=[ \t]*|\([ \t]*void[ \t]*\)[ \t]*)?SecTrustEvaluate(?:WithError)?[ \t]*"
                            r"\(([^(){};]{0,200})\)[ \t]*;?[ \t]*$")


def _without_ignored_evaluations(code: str) -> str:
    """Blank each call to SecTrustEvaluate… whose result nothing reads."""
    parts, pos = [], 0
    names = Counter(_IDENT.findall(code)) if _BARE_EVALUATE.search(code) else Counter()
    for m in _BARE_EVALUATE.finditer(code):
        out = re.search(r"&\s*(\w+)", m.group(1))
        # Declared, then filled in: a third mention is where the code looks at it.
        if out and names[out.group(1)] > 2:
            continue
        parts += [code[pos:m.start()], re.sub(r"[^\n]", " ", m.group(0))]
        pos = m.end()
    return "".join(parts) + code[pos:]


# Settings of the common networking libraries, and of Network.framework, that turn certificate checks off.
_LIBRARY_TRUST_ALL: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bDisabled(?:Trust)?Evaluator\s*\(|\bServerTrustPolicy\s*\.\s*disableEvaluation\b"),
     "Alamofire doesn't check this host's certificate at all."),
    (re.compile(r"\ballowInvalidCertificates\s*=\s*(?:YES|true)\b|\bsetAllowInvalidCertificates\s*:\s*YES\b"),
     "AFNetworking accepts any certificate, even a self-signed one, because allowInvalidCertificates is on."),
    (re.compile(r"\bvalidatesDomainName\s*=\s*(?:NO|false)\b|\bsetValidatesDomainName\s*:\s*NO\b"),
     "AFNetworking doesn't check the host name, so a valid certificate for any other site is accepted."),
    (re.compile(r"\bFoundationSecurity\s*\(\s*allowSelfSigned\s*:\s*true\b|\bdisableSSLCertValidation\s*=\s*true\b"
                r"|(?<=\.)selfSigned\s*\(\s*true\s*\)"),
     "The WebSocket client accepts self-signed certificates, so anyone on the network can read the connection."),
    (re.compile(r"\bcertificateVerification\s*[=:]\s*\.none\b"),
     "SwiftNIO doesn't check the server's certificate at all."),
    (re.compile(r"\bkCFStreamSSLValidatesCertificateChain\b[^,;\n]{0,40}?[:,=]\s*"
                r"(?:false\b|kCFBooleanFalse\b|@NO\b|@\(NO\)|NSNumber\s*\(\s*value\s*:\s*false)"),
     "The stream doesn't check the server's certificate chain."),
    (re.compile(r"\bsetAllowsAnyHTTPSCertificate\s*:\s*YES\b"),
     "This private setting accepts any certificate for the host."),
    (re.compile(r"\bSecTrustSetExceptions\s*\(\s*\w+\s*,\s*SecTrustCopyExceptions\s*\("),
     "The trust's own errors are recorded as exceptions, so any certificate passes the check that follows."),
]
_LIBRARY_WORDS = ("Disabled", "disableEvaluation", "nvalidCertificates", "alidatesDomainName", "allowSelfSigned",
                  "disableSSLCertValidation", "selfSigned", "certificateVerification", "kCFStreamSSLValidates",
                  "AllowsAnyHTTPSCertificate", "SecTrustSetExceptions", "sec_protocol_options_set_verify_block")
# AFNetworking with pins still compares the certificate; a SwiftNIO server has no server certificate to check.
_STILL_CHECKED = re.compile(r"\bAFSSLPinningMode(?:Certificate|PublicKey)\b|\bpinningMode\s*:\s*\.(?:certificate|publicKey)\b"
                            r"|\bpinnedCertificates\b|\bmakeServerConfiguration\b|\bforServer\s*\(|\bNIOSSLServerHandler\b")
_HOST_KEY = re.compile(r"\"([^\"\\\n]{1,253})\"\s*:\s*$")
_VERIFY_BLOCK = re.compile(r"\bsec_protocol_options_set_verify_block\s*\(")
_VERIFY_NAME = re.compile(r"\s*(?:\[[^\]\n]{0,80}\]\s*)?\(?[^{}()\n]{0,160}?\b(\w+)\s*\)?\s*in\b")
_VERIFY_OBJC = re.compile(r"\^\s*\([^(){}]{0,300}?\b(\w+)\s*\)\s*\{")
_DECIDES = re.compile(r"\b(?:if|guard|switch|SecTrust\w*|sec_trust\w*|sec_certificate\w*)\b|\?")


def _verify_block_accepts_all(code: str, open_paren: int) -> bool:
    """The block given to sec_protocol_options_set_verify_block answers true and looks at nothing."""
    close = bracket_match(code, open_paren, "(", ")")
    if close - open_paren > 4000:
        return False
    objc = _VERIFY_OBJC.search(code, open_paren, close)
    if objc:
        name, start = objc.group(1), objc.end() - 1
    else:
        start = code.find("{", open_paren, close + 40)
        head = _VERIFY_NAME.match(code, start + 1) if start >= 0 else None
        if head is None:
            return False
        name = head.group(1)
    body = code[start:min(bracket_match(code, start, "{", "}"), start + 4000)]
    answers = re.findall(rf"(?<![\w.]){re.escape(name)}\s*\(\s*(\w*)", body)
    return bool(answers) and set(answers) <= {"true", "YES"} and not _DECIDES.search(body)


def _library_trust_all(ctx: Context) -> Iterator[Hit]:
    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, _LIBRARY_WORDS):
            continue
        code = _release_code(ctx, path, keep_strings=False)
        full = _release_code(ctx, path, keep_strings=True)
        if code is None or full is None:
            continue
        seen: Set[Tuple[int, int]] = set()
        for regex, message in _LIBRARY_TRUST_ALL:
            for m in regex.finditer(code):
                span = _enclosing_function(code, m.start())
                host = _HOST_KEY.search(full, max(0, m.start() - 300), m.start())
                if span in seen or host and _non_local_host(f'"{host.group(1)}"') is None:
                    continue                     # one finding per function; localhost and the office network are fine
                if _STILL_CHECKED.search(code, span[0], min(span[1], span[0] + 20000)):
                    continue
                if span[1] - span[0] < len(code):
                    seen.add(span)
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line), message)
        for m in _VERIFY_BLOCK.finditer(code):
            if _verify_block_accepts_all(code, m.end() - 1):
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          "This verify block answers true for every certificate, so the connection has no server check.")


@detector("ios_trust_all")
def trust_all(ctx: Context, rule: Rule) -> Iterable[Hit]:
    yield from _library_trust_all(ctx)
    env = _cond_env(ctx)
    for path, line, body, _code, _m, _s in _functions(ctx, _CHALLENGE):
        for text, conds in _branch_variants(body, env):
            if not (_TRUST_CREDENTIAL.search(text) and _USE_CREDENTIAL.search(text)):
                continue
            read = _without_ignored_evaluations(text)
            if _EVALUATES.search(read) or _REJECTS.search(_without_unwrap_rejects(read)):
                continue
            if _helper_checks(ctx, text):
                continue
            if read != text:
                msg = ("This handler calls SecTrustEvaluate but never looks at the result, and returns .useCredential "
                       "for any server trust.")
            elif _pin_markers(text):
                msg = ("This handler compares pins but never validates the chain (no SecTrustEvaluateWithError), "
                       "so an expired or self-signed certificate carrying a pinned key is accepted.")
            else:
                msg = "This handler returns .useCredential for any server trust without evaluating it."
            yield Hit(path, line, ctx.snippet(path, line), msg + _variant_note(env, conds))
            break


@detector("ios_pin_fallback")
def pin_fallback(ctx: Context, rule: Rule) -> Iterable[Hit]:
    env = _cond_env(ctx)
    for path, line, body, _code, _m, _s in _functions(ctx, _CHALLENGE):
        for text, conds in _branch_variants(body, env):
            if not (_pin_markers(text) and _DEFAULT_HANDLING.search(text)) or _REJECTS.search(text):
                continue
            yield Hit(path, line, ctx.snippet(path, line),
                      "This pinning handler never cancels the challenge: when no pin matches it falls back to "
                      ".performDefaultHandling, which accepts any publicly trusted certificate."
                      + _variant_note(env, conds))
            break


@detector("ios_pins_no_backup")
def pins_no_backup(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for doc, ats in _ats_docs(ctx):
        pinned = ats.get("NSPinnedDomains")
        if not isinstance(pinned, dict):
            continue
        for domain, conf in pinned.items():
            if not isinstance(conf, dict):
                continue
            for key in ("NSPinnedCAIdentities", "NSPinnedLeafIdentities"):
                ids = conf.get(key)
                if isinstance(ids, list) and len(ids) < 2:
                    yield _plist_hit(ctx, doc, ("NSAppTransportSecurity", "NSPinnedDomains", domain, key),
                                     f"{domain} has {len(ids)} pin under {key}: no backup pin.")
    if rn_expo.is_rn_app(ctx):
        # react-native-ssl-public-key-pinning pins through TrustKit on iOS: initializeSslPinning({ host: {...} })
        for js in rn_expo.js_pin_sets(ctx):
            if 0 <= js.pins < 2:
                yield Hit(js.path, js.line, ctx.snippet(js.path, js.line),
                          f"{js.host} has {js.pins} public key hash{'es' if js.pins != 1 else ''} in initializeSslPinning: "
                          "no backup pin, and TrustKit refuses a domain with fewer than two.")
        expo = rn_expo.managed_ios(ctx)
        pinned = expo.get("ios", "infoPlist", "NSAppTransportSecurity", "NSPinnedDomains") if expo else None
        if isinstance(pinned, dict):
            for domain, conf in pinned.items():
                for key in ("NSPinnedCAIdentities", "NSPinnedLeafIdentities"):
                    ids = conf.get(key) if isinstance(conf, dict) else None
                    if expo is not None and isinstance(ids, list) and len(ids) < 2:
                        line = expo.line("ios", "infoPlist", "NSPinnedDomains", domain, key)
                        yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                                  f"{domain} has {len(ids)} pin under {key} in ios.infoPlist: no backup pin.")


_PIN_EVIDENCE_CODE = re.compile(
    r"\bTrustKit\b|TSKPinningValidator|kTSKPinnedDomains|PinnedCertificatesTrustEvaluator"
    r"|PublicKeysTrustEvaluator|\bCertificatePinner\b|WultraSSLPinning|SecTrustSetAnchorCertificates(?:Only)?\b"
    r"|\bpinnedCertificates\b|\bpinnedPublicKeys\b|\bspkiHashes\b"
)
# A literal from each _PIN_EVIDENCE_CODE alternative ("TSKPinn" for both TSK names, "TrustEvaluator" for both
# evaluators).
_PIN_EVIDENCE_NEEDLES = ("TrustKit", "TSKPinn", "TrustEvaluator", "CertificatePinner", "WultraSSLPinning",
                         "SecTrustSetAnchorCertificates", "pinnedCertificates", "pinnedPublicKeys", "spkiHashes")
_PIN_EVIDENCE_DEPS = re.compile(r"TrustKit|ssl-pinning-ios|WultraSSLPinning", re.IGNORECASE)
# Pinning evidence also counts in the older NSURLConnection delegate (willSendRequestFor challenge:).
_ANY_CHALLENGE = re.compile(
    _CHALLENGE.pattern
    + r"|willSendRequestFor\s+challenge\s*:\s*URLAuthenticationChallenge"
    + r"|willSendRequestForAuthenticationChallenge\s*:\s*\(\s*NSURLAuthenticationChallenge"
)


def _native_pinning_evidence(ctx: Context, code_files: List[str]) -> bool:
    for _doc, ats in _ats_docs(ctx):
        if isinstance(ats.get("NSPinnedDomains"), dict) and ats["NSPinnedDomains"]:
            return True
    for path in code_files + [p for p in ctx.files(".kt") if re.search(r"/(ios|apple|darwin)Main/", "/" + p)]:
        if not holds_any(ctx, path, _PIN_EVIDENCE_NEEDLES):
            continue
        code = ctx.code(path, keep_strings=False)
        if code and _PIN_EVIDENCE_CODE.search(code):
            return True
    for _path, _line, body, _code, _m, _s in _functions(ctx, _ANY_CHALLENGE, code_files):
        if _pin_markers(body) and not _is_test_path(_path):
            return True
    for name in ("Podfile", "Package.swift", "Cartfile"):
        for path in ctx.files(name=name):
            text = ctx.code(path) or ""
            if name != "Package.swift":        # Ruby-style comments in Podfile and Cartfile
                text = re.sub(r"#[^\n]*", "", text)
            if _PIN_EVIDENCE_DEPS.search(text):
                return True
    return False


@detector("ios_pinning_missing")
def pinning_missing(ctx: Context, rule: Rule) -> Iterable[Hit]:
    is_flutter = dart_project.is_flutter(ctx)
    is_rn = not is_flutter and rn_expo.is_rn_app(ctx)
    if not is_flutter and not is_rn and ctx.files(name="package.json"):
        ctx.note_unknown("React Native project: iOS pinning may live in JavaScript; IOS pinning check skipped.")
        return
    if is_rn and rn_expo.pinning_call(ctx):
        return                     # react-native-ssl-public-key-pinning or react-native-ssl-pinning is called
    code_files = ctx.files(*CODE_SUFFIXES)
    expo = rn_expo.managed_ios(ctx) if is_rn else None
    if expo is not None:
        # A managed Expo app: prebuild writes the Xcode project from the app config. Swift in Expo modules or
        # app extensions can still pin.
        if not rn_expo.config_pins(expo) and not (code_files and _native_pinning_evidence(ctx, code_files)):
            line = expo.line("ios") if expo.get("ios") is not None else expo.line("expo")
            yield Hit(expo.path, line, ctx.snippet(expo.path, line),
                      "No certificate pinning found for this Expo app: no pinning library is called "
                      "(initializeSslPinning or an sslPinning option) and no config plugin adds NSPinnedDomains.")
        return
    if not code_files:
        return
    if is_flutter and dart_project.dart_pinning_evidence(ctx):
        return
    if _native_pinning_evidence(ctx, code_files):
        if is_flutter and not dart_project.uses_native_http(ctx):
            ctx.note_unknown("iOS pinning is configured natively, but Flutter's Dart HttpClient has its own "
                             "TLS stack and ignores it; confirm the Dart side pins too.")
        return
    missing = "no NSPinnedDomains, TrustKit, or pin-checking URLSession delegate"
    if is_rn:
        missing = ("no NSPinnedDomains, TrustKit, or pin-checking URLSession delegate, and no JavaScript pinning "
                   "(initializeSslPinning or an sslPinning option)")
    if is_flutter:
        missing = "no NSPinnedDomains, TrustKit, pin-checking URLSession delegate, or Dart-side pinning"
    yield from _anchor_hits(ctx, lambda name: f"No certificate pinning found for app {name}: {missing}.")


_HTTPS_LITERAL = re.compile(r"\"https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?(/[^\"\s]*)?\"")
_CALLS_NETWORK = re.compile(r"\b(?:URLSession|NSURLSession|URLRequest|NSURLRequest|dataTask|AF\s*\.\s*request|Alamofire"
                            r"|MoyaProvider)\b")
# Hosts an app opens for the user (store, docs, legal pages) rather than calls with its own session.
_NOT_API_HOST = re.compile(r"(?:^|\.)(?:apple\.com|icloud\.com|itunes\.com|github\.com|google\.com|youtube\.com"
                           r"|twitter\.com|x\.com|facebook\.com|instagram\.com|linkedin\.com|w3\.org)$")


def _pinned_hosts(ctx: Context) -> Dict[str, bool]:
    """NSPinnedDomains of shipping plists: domain -> NSIncludesSubdomains."""
    out: Dict[str, bool] = {}
    for _doc, ats in _ats_docs(ctx):
        pinned = ats.get("NSPinnedDomains")
        if isinstance(pinned, dict):
            for domain, conf in pinned.items():
                if isinstance(domain, str):
                    out[domain.strip().lower().rstrip(".")] = isinstance(conf, dict) and plist.truthy(
                        conf.get("NSIncludesSubdomains"))
    return out


def _pin_covers(host: str, pinned: Dict[str, bool]) -> bool:
    """NSIncludesSubdomains covers one level of subdomain only (book §8.10)."""
    if host in pinned:
        return True
    label, _, parent = host.partition(".")
    return bool(label) and pinned.get(parent, False)


@detector("ios_unpinned_host")
def unpinned_host(ctx: Context, rule: Rule) -> Iterable[Hit]:
    pinned = _pinned_hosts(ctx)
    if not pinned:
        return
    reported: Set[str] = set()

    def missing(host: str, path_part: str) -> bool:
        host = host.lower()
        return not (host in reported or _pin_covers(host, pinned) or _is_local(host) or _NOT_API_HOST.search(host)
                    or _NON_TRACKING_PATH.search(path_part or ""))

    for path in ctx.files(*CODE_SUFFIXES):
        if _is_test_path(path) or not holds_any(ctx, path, ("https://",)):
            continue
        code = _release_code(ctx, path, keep_strings=True)
        if code is None or not _CALLS_NETWORK.search(code):
            continue
        for m in _HTTPS_LITERAL.finditer(code):
            if missing(m.group(1), m.group(2)):
                reported.add(m.group(1).lower())
                line = ctx.line_of(code, m.start())
                yield Hit(path, line, ctx.snippet(path, line),
                          f"The app pins {', '.join(sorted(pinned)[:3])}{' and more' if len(pinned) > 3 else ''} "
                          f"in NSPinnedDomains, but {m.group(1).lower()} isn't covered, so requests to it accept "
                          "any publicly trusted certificate.")


# ============================================================================ code


_XXE = re.compile(
    r"\bshouldResolveExternalEntities\s*=\s*(?:true|YES)\b|\bsetShouldResolveExternalEntities\s*:\s*YES\b"
    r"|\bXML_PARSE_NOENT\b|\bXML_PARSE_DTDLOAD\b|\bxmlSubstituteEntitiesDefault\s*\(\s*1\s*\)")


# A `~` before the flag in the same expression: the flag is being masked out, not set.
_CLEARED_FLAG = re.compile(r"~\s*\(?[^;=~\n]*$")


@detector("ios_xml_external_entities")
def xml_external_entities(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path in ctx.files(*CODE_SUFFIXES + (".c", ".cc", ".cpp")):
        raw = ctx.text(path)
        if raw is None or ("ExternalEntities" not in raw and "XML_PARSE_" not in raw and "SubstituteEntities" not in raw):
            continue
        code = _release_code(ctx, path, keep_strings=False) or ""
        for m in _XXE.finditer(code):
            if m.group().startswith("XML_PARSE_") and _CLEARED_FLAG.search(code, max(0, m.start() - 200), m.start()):
                continue                         # `options &= ~(XML_PARSE_NOENT | XML_PARSE_DTDLOAD)` turns them off
            line = ctx.line_of(code, m.start())
            yield Hit(path, line, ctx.snippet(path, line),
                      "This XML parser resolves external entities or loads DTDs, so a crafted document can read "
                      "local files or make network requests (XXE).")
