# SPDX-License-Identifier: Apache-2.0
"""Android rules: cleartext traffic, TLS trust, and certificate pinning."""

from __future__ import annotations

import bisect
import datetime
import posixpath
import re
from typing import Iterable, List, Optional, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import dart_project, rn_expo
from masaudit.detectors.android_code import _conditions, _function_at, _is_import, _match, _sites
from masaudit.detectors.android_modules import _module_kinds, _module_of, _source_set
from masaudit.detectors.android_project import (
    _ack, _code_files, _code_files_any, _debug_only, _hit, _main_application, _managed_expo, _manifests, _nsc_files,
    _nsc_names, _release_path, _sdk_entries, _sdk_value,
)
from masaudit.model import Rule
from masaudit.parsers import manifest, xmlsafe
from masaudit.parsers.xmlsafe import Element
from masaudit.textscan import holds_any, without_comments


# ---------------------------------------------------------------------------- helpers

def _under(el: Element, tag: str) -> bool:
    p = el.parent
    while p is not None:
        if p.tag == tag:
            return True
        p = p.parent
    return False


# ---------------------------------------------------------------------------- network security config


# ---------------------------------------------------------------------------- network

def _default_cleartext(ctx: Context, path: str, app: Element) -> Optional[Hit]:
    """An app manifest with no usesCleartextTraffic: apps targeting API 27 or lower allow plain HTTP by
    default, unless a network security config's base-config turns it off."""
    module = _module_of(path)
    if _module_kinds(ctx).get(module, "unknown") == "lib":
        return None
    # this module's own targetSdk when its build file sets one (a repository can hold several apps)
    own = [e[2] for e in _sdk_entries(ctx, "targetSdk") if e[2] is not None and posixpath.dirname(e[0]) == module]
    target = max(own) if own else _sdk_value(ctx, "targetSdk")
    if target is None or target > 27:
        return None           # unknown, or Android 9's default (no cleartext) applies
    if _nsc_names(ctx):
        files = list(_nsc_files(ctx))
        if not files:
            ctx.note_unknown(f"{path}: the network security config it names wasn't found; check that it turns "
                             "off cleartext traffic.")
            return None
        if any(b.get("cleartextTrafficPermitted") is not None for _p, root in files for b in root.iter("base-config")):
            return None       # turned off, or turned on and reported on the base-config itself
    return _hit(ctx, path, app.line, f"targetSdk is {target}, so Android allows plain HTTP by default, and nothing "
                                     "(usesCleartextTraffic=\"false\" or a network security config) turns it off.")


@detector("android_cleartext")
def cleartext(ctx: Context, rule: Rule) -> Iterable[Hit]:
    # Network security config: cleartext allowed in the base config.
    for path, root in _nsc_files(ctx):
        for base in root.iter("base-config"):
            if xmlsafe.is_true(base.get("cleartextTrafficPermitted")):
                yield _hit(ctx, path, base.line, "The base config allows plain HTTP for every host.",
                           ack=_ack(ctx, path, base, "InsecureBaseConfiguration"))
    # Manifest: usesCleartextTraffic="true" on <application>. Android 7+ ignores it when the app has a
    # network security config, so it only matters there for minSdk 23 and lower.
    nsc_in_use = bool(_nsc_names(ctx))
    min_sdk = _sdk_value(ctx, "minSdk") if nsc_in_use else None
    for path, root in _manifests(ctx):
        for app in manifest.applications(root):
            value = app.get("android:usesCleartextTraffic")
            if manifest.is_placeholder(value):
                ctx.note_unknown(f"{path}: android:usesCleartextTraffic comes from a placeholder.")
                continue
            if value is None and _release_path(ctx, path) and _source_set(path) == "main":
                hit = _default_cleartext(ctx, path, app)
                if hit is not None:
                    yield hit
                continue
            if not xmlsafe.is_true(value):
                continue
            if nsc_in_use:
                if min_sdk is None or min_sdk >= 24:
                    continue
                msg = (f"usesCleartextTraffic=\"true\" allows plain HTTP on Android 6 and lower (minSdk {min_sdk}), "
                       "where the network security config doesn't apply.")
            else:
                msg = "The manifest allows plain HTTP for the whole app."
            yield _hit(ctx, path, app.line, msg)
    expo = _managed_expo(ctx)
    if expo is not None:
        # expo-build-properties writes android:usesCleartextTraffic into the generated manifest.
        props = expo.plugin("expo-build-properties") or {}
        android = safety.as_dict(props.get("android"))
        flag = expo.js_flag("usesCleartextTraffic")
        if android.get("usesCleartextTraffic") is True:
            line = expo.line("expo-build-properties", "usesCleartextTraffic")
            yield _hit(ctx, expo.path, line, "expo-build-properties sets android.usesCleartextTraffic to true, so the "
                                             "generated manifest allows plain HTTP for the whole app.")
        elif flag is not None and flag[0] and expo.dynamic is not None:
            dyn = rn_expo.dynamic_path(ctx, expo)
            yield _hit(ctx, dyn, flag[1], "The app config sets usesCleartextTraffic to true, so the generated manifest "
                                          "allows plain HTTP for the whole app.")


# Loopback, private ranges, and special-use names that never resolve on the public internet (RFC 6761,
# home.arpa, mDNS .local, Tor .onion, whose transport is end-to-end encrypted by Tor itself).
_LOCAL_HOST = re.compile(
    r"^(?:(?:.*\.)?(?:localhost|local|localdomain|test|invalid|example|home\.arpa|lan|home|internal|intranet|corp"
    r"|onion)|127(?:\.\d{1,3}){3}|10\.0\.[23]\.2|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|\[?::1\]?)$")
# Certificate revocation endpoints: CRLs and OCSP responses are signed, so HTTP is their normal transport.
_REVOCATION_HOST = re.compile(r"^(?:ocsp\d*|crls?\d*|cacerts|aia)\.|(?:^|\.)(?:ocsp|crl)\d*\.|^(?:c|o|x\d|r\d+|e\d+|crt)"
                              r"\.(?:lencr|pki|digicert|sectigo|globalsign|entrust|certainly|amazontrust|godaddy"
                              r"|usertrust|comodoca|identrust|buypass|ss)\.")


def _domain_config_domains(dc: Element) -> List[Element]:
    """<domain> entries a domain-config's own cleartext setting covers (nested configs that don't
    override it inherit it)."""
    out = [c for c in dc.children if c.tag == "domain"]
    for child in dc.children:
        if child.tag == "domain-config" and child.get("cleartextTrafficPermitted") is None:
            out += _domain_config_domains(child)
    return out


@detector("android_nsc_domain_cleartext")
def nsc_domain_cleartext(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _nsc_files(ctx):
        for dc in root.iter("domain-config"):
            if not xmlsafe.is_true(dc.get("cleartextTrafficPermitted")):
                continue
            hosts, revocation = [], []
            domains = _domain_config_domains(dc)
            last = max([d.line for d in domains] + [dc.line])
            # a comment in the block saying the hosts after it serve CRLs or OCSP
            crl_from = min([first for first, _end, text, _alone in root.comments
                            if dc.line - 3 <= first <= last and re.search(r"(?i)\b(?:crls?|ocsp|revocation)\b", text)]
                           + [last + 1])
            for d in domains:
                host = (d.text or "").strip().lower()
                if not host or _LOCAL_HOST.match(host):
                    continue
                if d.line > crl_from or _REVOCATION_HOST.search(host):
                    revocation.append(host)
                    continue
                hosts.append(host + (" and its subdomains" if xmlsafe.is_true(d.get("includeSubdomains")) else ""))
            if revocation and not hosts:
                ctx.note_unknown(f"{path}:{dc.line}: plain HTTP is allowed only for certificate revocation hosts "
                                 f"({', '.join(revocation[:3])}); CRL and OCSP responses are signed.")
            if hosts:
                yield _hit(ctx, path, dc.line, f"Plain HTTP is allowed for {', '.join(hosts)}.")


def _system_only_domains(root: Element) -> List[str]:
    out = []
    for dc in root.iter("domain-config"):
        certs = [c for ta in dc.children if ta.tag == "trust-anchors" for c in ta.children if c.tag == "certificates"]
        if certs and not any((c.get("src") or "").strip() == "user" for c in certs):
            out += [(d.text or "").strip() for d in dc.children if d.tag == "domain" and (d.text or "").strip()]
    return out


@detector("android_user_certs")
def user_certs(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _nsc_files(ctx):
        protected = _system_only_domains(root)
        for cert in root.iter("certificates"):
            if (cert.get("src") or "").strip() != "user" or _under(cert, "debug-overrides"):
                continue
            if _under(cert, "base-config"):
                msg = "User-installed CAs are trusted in the base config, so a proxy CA can read release traffic"
                if protected:
                    shown = ", ".join(protected[:4]) + (", ..." if len(protected) > 4 else "")
                    msg += f" (except {shown}, which trust only system CAs)"
                msg += "."
            else:
                dc = cert.parent
                while dc is not None and dc.tag != "domain-config":
                    dc = dc.parent
                hosts = [(d.text or "").strip() for d in (dc.children if dc else []) if d.tag == "domain"]
                where = f"the domain config for {', '.join(h for h in hosts if h)}" if any(hosts) else "a domain config"
                msg = f"User-installed CAs are trusted in {where}, so a proxy CA can read release traffic."
            yield _hit(ctx, path, cert.line, msg, ack=_ack(ctx, path, cert, "AcceptsUserCertificates"))


_SSL_ERROR = re.compile(r"\bonReceivedSslError\s*\(")
_PROCEED = re.compile(r"\??\.proceed\s*\(\s*\)")
_PROCEEDS = re.compile(r"\s*(?::\s*Unit\s*)?=\s*\w+\s*\??\.\s*proceed\s*\(\s*\)")
_BAD_PROCEED_COND = re.compile(r"getBoolean\(|[Pp]refs?\b|[Pp]references?\b|[Ss]ettings\.|primaryError|SSL_UNTRUSTED"
                               r"|SSL_IDMISMATCH|SSL_EXPIRED|SSL_DATE_INVALID|hasError\(")


@detector("android_webview_ssl_proceed")
def webview_ssl_proceed(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "onReceivedSslError", "proceed"):
        for m in _sites(_SSL_ERROR.finditer(blank)):
            close = _match(blank, m.end() - 1, "(", ")")
            direct = _PROCEEDS.match(blank, close + 1)
            if direct:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "The WebView continues past a TLS certificate error, so any certificate is accepted.")
                continue
            brace = blank.find("{", close, close + 200)
            if brace == -1 or not re.fullmatch(r"\s*(?::\s*Unit\s*)?", blank[close + 1:brace]):
                continue
            end = _match(blank, brace, "{", "}")
            for p in _PROCEED.finditer(blank, brace, end):
                line = ctx.line_of(blank, p.start())
                conds = _conditions(blank, brace + 1, p.start())
                if _debug_only(ctx, blank, p.start()):
                    yield _hit(ctx, path, line, "Debug builds continue past TLS certificate errors in the WebView.",
                               scope="debug")
                elif not conds or any("BuildConfig.DEBUG" in c for c in conds):
                    yield _hit(ctx, path, line,
                               "The WebView continues past a TLS certificate error, so any certificate is accepted.")
                elif any(_BAD_PROCEED_COND.search(c) for c in conds):
                    yield _hit(ctx, path, line,
                               "The WebView continues past a TLS certificate error when a setting or the error "
                               "type allows it, which no chain validation backs.")
                else:
                    ctx.note_unknown(f"{path}:{line}: the WebView calls proceed() on a TLS error only under a "
                                     "condition; confirm the condition validates the certificate chain.")


_TRUST_EMPTY = re.compile(r"\bcheckServerTrusted\s*\(")
_VERIFY = re.compile(r"\bverify\s*\(")
# A call that only writes a log line or a stack trace: `Log.w(`, `Timber.tag("x").e(`, `logger.warn(`, `e.printStackTrace(`.
_LOG_CALL = re.compile(r"(?:(?:android\s*\.\s*util\s*\.\s*)?(?:Log|Timber|LOG|LOGGER|\w{0,40}[lL]og(?:ger)?|System\s*\.\s*(?:out|err))"
                       r"\s*\.\s*\w+|println|print|\w{1,40}\s*\??\.\s*printStackTrace)\s*(?=\()")
_CHAINED = re.compile(r"\s*\??\.\s*\w+\s*(?=\()")
_SEPARATORS = re.compile(r"[\s;]*")
_TRY = re.compile(r"try\s*\{")
_CATCH = re.compile(r"\s*catch\s*\([^(){}]{0,300}\)\s*\{")
_DELEGATES = re.compile(r"\.\s*checkServerTrusted\s*\(")
_THROW = re.compile(r"\bthrow\b")
_LAMBDA_HEAD = re.compile(
    r"(?:\bHostnameVerifier|\bhostnameVerifier|\bsetDefaultHostnameVerifier)\s*(?:\(\s*)?"
    r"(?:(?P<kt>\{)\s*\w+\s*(?::\s*\w+\??\s*)?,\s*\w+\s*(?::\s*\w+\??\s*)?->|\(\s*\w+\s*,\s*\w+\s*\)\s*->)"
)
_BLOCK = re.compile(r"\s*\{")
_TRUE = re.compile(r"\s*true\b")
_BODY = re.compile(r"\s*(?::\s*(?:Unit|Boolean)\s*)?(?:throws\s+[\w.\s,]{1,200}?)?\s*\{")
_INSECURE_FACTORY = re.compile(r"\bInsecureTrustManagerFactory\s*\.\s*INSTANCE\b")
_ALLOW_ALL = re.compile(r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bAllowAllHostnameVerifier\b|\bNoopHostnameVerifier\b")
_GET_INSECURE = re.compile(r"\bSSLCertificateSocketFactory\s*\.\s*getInsecure\s*\(")


def _after_logging(blank: str, start: int, end: int) -> int:
    """The first offset in [start, end) that isn't a logging call, a separator, or a space; `end` when all of it is."""
    pos = start
    while True:
        space = _SEPARATORS.match(blank, pos, end)
        pos = space.end() if space else pos
        call = _LOG_CALL.match(blank, pos, end)
        while call:
            pos = min(_match(blank, call.end(), "(", ")") + 1, end)
            call = _CHAINED.match(blank, pos, end)
            if not call:
                break
        else:
            return pos


def _only(blank: str, start: int, end: int, last: str) -> bool:
    """Logging calls, then nothing but `last` (a pattern)."""
    return bool(re.compile(last + r"[\s;]*").fullmatch(blank, _after_logging(blank, start, end), end))


def _swallows_the_check(blank: str, start: int, end: int) -> bool:
    """The body is `try { system.checkServerTrusted(...) } catch (…) { log }`: a bad certificate changes nothing. A
    catch that asks another trust manager, sets a flag, or throws is a real decision."""
    pos = _after_logging(blank, start, end)
    head = _TRY.match(blank, pos, end)
    if not head:
        return False
    close = _match(blank, head.end() - 1, "{", "}")
    if not _DELEGATES.search(blank, head.end(), close) or _THROW.search(blank, head.end(), close):
        return False
    caught, pos = False, close + 1
    while True:
        clause = _CATCH.match(blank, pos, end)
        if not clause:
            return caught and _only(blank, pos, end, r"(?:return)?")
        close = _match(blank, clause.end() - 1, "{", "}")
        if not _only(blank, clause.end(), close, r"(?:return)?"):
            return False
        caught, pos = True, close + 1


@detector("android_trust_all")
def trust_all(ctx: Context, rule: Rule) -> Iterable[Hit]:
    gate = ("checkServerTrusted", "HostnameVerifier", "hostnameVerifier", "SSLSession", "getInsecure",
            "InsecureTrustManagerFactory")
    for path, _code, blank in _code_files_any(ctx, gate):
        if not any(n in blank for n in gate):
            continue
        for m in _sites(_TRUST_EMPTY.finditer(blank)):
            close = _match(blank, m.end() - 1, "(", ")")
            rest = blank[close + 1:close + 400]
            if re.match(r"\s*(?::\s*Unit\s*)?(?:throws\s+[\w.\s,]+?)?\s*(?:\{\s*(?:return\s*;?\s*)?\}|=\s*Unit\b)", rest):
                line = ctx.line_of(blank, m.start())
                yield _hit(ctx, path, line,
                           "checkServerTrusted() is empty, so this TrustManager accepts every certificate.")
                continue
            body = _BODY.match(blank, close + 1)
            if body is None:
                continue
            end = _match(blank, body.end() - 1, "{", "}")
            if _only(blank, body.end(), end, r"(?:return)?"):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "checkServerTrusted() only writes a log line, so this TrustManager accepts every certificate.")
            elif _swallows_the_check(blank, body.end(), end):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "checkServerTrusted() catches the certificate error and carries on, so this TrustManager "
                           "accepts every certificate.")
        for m in _sites(_VERIFY.finditer(blank)):
            close = _match(blank, m.end() - 1, "(", ")")
            if "SSLSession" not in blank[m.end():close]:
                continue
            rest = blank[close + 1:close + 200]
            body = _BODY.match(blank, close + 1)
            if re.match(r"\s*(?::\s*Boolean\s*)?=\s*true\b", rest) or body and _only(
                    blank, body.end(), _match(blank, body.end() - 1, "{", "}"), r"return\s+true"):
                line = ctx.line_of(blank, m.start())
                yield _hit(ctx, path, line, "This HostnameVerifier returns true for every host name.")
        for m in _LAMBDA_HEAD.finditer(blank):
            start, end, last = m.end(), 0, r"true"
            block = None if m.group("kt") else _BLOCK.match(blank, m.end())
            if m.group("kt"):
                end = _match(blank, m.start("kt"), "{", "}")
            elif block:
                start, end, last = block.end(), _match(blank, block.end() - 1, "{", "}"), r"return\s+true"
            if _only(blank, start, end, last) if end else _TRUE.match(blank, start):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This HostnameVerifier returns true for every host name.")
        for m in _INSECURE_FACTORY.finditer(blank):
            if not _is_import(blank, m.start()):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "Netty's InsecureTrustManagerFactory accepts every certificate.")
        for m in _ALLOW_ALL.finditer(blank):
            if _is_import(blank, m.start()):
                continue
            line = ctx.line_of(blank, m.start())
            yield _hit(ctx, path, line, "An allow-all HostnameVerifier accepts certificates for any host name.")
        for m in _GET_INSECURE.finditer(blank):
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "SSLCertificateSocketFactory.getInsecure() turns off certificate and host name checks.")


# Pinning evidence counts only in shipping code, and never in comments: a test or a comment that
# mentions "pinning" must not silence the finding.
_HANDSHAKE = re.compile(r"\.\s*startHandshake\s*\(\s*\)")
_CREATE_SOCKET = re.compile(r"\.\s*createSocket\s*\(")
# Any sign that the host name is checked: a HostnameVerifier, SSLParameters endpoint identification, or a helper.
_HOST_CHECK = re.compile(r"HostnameVerifier|\.\s*verify\s*\(|[Ee]ndpointIdentificationAlgorithm|[Hh]ostnameVerif")
# `verifyHost(`, `checkServerHost(`: the name is matched once, then searched for "Host" in Python (a nested
# `\w*Host\w*` backtracks inside one long word, which is quadratic on a crafted file).
_HOST_CALL = re.compile(r"\b(?:verify|check)(\w*)\s*\(")


def _has_host_check(blank: str) -> bool:
    return bool(_HOST_CHECK.search(blank)) or any("Host" in m.group(1) for m in _HOST_CALL.finditer(blank))


@detector("android_sslsocket_hostname")
def sslsocket_hostname(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "startHandshake", "createSocket", "SSL"):
        if _has_host_check(blank) or re.search(r"TrustManager\b", blank):
            # The file checks host names somewhere, or decides trust itself (a peer's self-signed certificate,
            # a pin): assume it covers this socket. A TrustManager that trusts everything is AND-005.
            continue
        seen: Set[int] = set()
        for m in _sites(_HANDSHAKE.finditer(blank)):
            lo, hi, _fn = _function_at(blank, m.start())
            if lo in seen or not _CREATE_SOCKET.search(blank, lo, m.start()) or \
                    re.search(r"\bsetUseClientMode\s*\(\s*false\s*\)|\buseClientMode\s*=\s*false\b", blank[lo:hi]):
                continue          # no socket made here, or the server side of the handshake
            seen.add(lo)
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "This SSLSocket completes the TLS handshake without checking the server's host name. SSLSocket "
                       "doesn't do that check itself, so a valid certificate for any other site is accepted.")


_PIN_CODE = re.compile(r"\bCertificatePinner\b|\bTrustKit\b|\w*[Pp]inning\w*|\w*Pinner\b")
_PIN_VALUE = re.compile(r"sha256/[A-Za-z0-9+/]{43}=")
_PIN_DEPS = re.compile(r"trustkit|ssl-?pinning", re.IGNORECASE)


def _has_pinning_evidence(ctx: Context) -> bool:
    for path in ctx.files(".xml", ".kt", ".java", ".kts", ".gradle", ".toml"):
        if scope_of(path) == "test":
            continue
        if path.endswith(".xml"):
            if "<pin-set" in without_comments(ctx.text(path) or ""):
                return True
        elif path.endswith(".toml"):
            if _PIN_DEPS.search(re.sub(r"#[^\n]*", "", ctx.text(path) or "")):
                return True
        else:
            code, blank = ctx.code(path, True) or "", ctx.code(path, False) or ""
            # Each _PIN_CODE alternative contains one of these needles; every _PIN_VALUE match "sha256/".
            if (holds_any(ctx, path, ("TrustKit", "inning", "Pinner")) and _PIN_CODE.search(blank)) \
                    or (holds_any(ctx, path, ("sha256/",)) and _PIN_VALUE.search(code)):
                return True
            if path.endswith((".kts", ".gradle")) and _PIN_DEPS.search(code):
                return True
    return False


_OKHTTP_FACTORY = re.compile(r"\bOkHttpClientProvider\s*\.\s*setOkHttpClientFactory\s*\(\s*(?:new\s+)?([A-Z]\w{0,80})\s*\(")


def _hidden_okhttp_factory(ctx: Context) -> Optional[str]:
    """The class React Native's OkHttp client comes from (`OkHttpClientProvider.setOkHttpClientFactory(X())`)
    when no Kotlin or Java file in the repository declares it, else None. A declared factory is scanned like
    any other code, so its pinning counts."""
    for _path, _code, blank in _code_files(ctx, "setOkHttpClientFactory"):
        m = _OKHTTP_FACTORY.search(blank)
        if not m:
            continue
        declared = re.compile(r"\b(?:class|object)\s+" + m.group(1) + r"\b")
        if not any(declared.search(b) for _p, _c, b in _code_files(ctx, m.group(1))):
            return m.group(1)
    return None


@detector("android_pinning_missing")
def pinning_missing(ctx: Context, rule: Rule) -> Iterable[Hit]:
    is_flutter = dart_project.is_flutter(ctx)
    is_rn = not is_flutter and rn_expo.is_rn_app(ctx)
    if is_rn and rn_expo.pinning_call(ctx):
        return                     # react-native-ssl-public-key-pinning or react-native-ssl-pinning is called
    expo = rn_expo.managed_android(ctx) if is_rn else None
    if expo is not None and not _main_application(ctx):
        # A managed Expo app: prebuild writes the manifest (INTERNET included) from app.json.
        if not rn_expo.config_pins(expo) and not _has_pinning_evidence(ctx):
            line = expo.line("android") if expo.get("android") is not None else expo.line("expo")
            yield _hit(ctx, expo.path, line,
                       "No certificate pinning found for this Expo app: no pinning library is called "
                       "(initializeSslPinning or an sslPinning option) and no config plugin adds a <pin-set>.")
        return
    internet = any(p.get("android:name") == "android.permission.INTERNET"
                   for _path, root in _manifests(ctx) for p in manifest.uses_permissions(root))
    anchor = _main_application(ctx)
    if anchor is None or not internet:
        return
    if not is_flutter and not is_rn and any(f.rsplit("/", 1)[-1] == "package.json" for f in ctx.project.files):
        ctx.note_unknown("Pinning check skipped: React Native code may pin outside the Android sources.")
        return
    if is_flutter and dart_project.dart_pinning_evidence(ctx):
        return
    if _has_pinning_evidence(ctx):
        if is_flutter and not dart_project.uses_native_http(ctx):
            ctx.note_unknown("Android pinning is configured natively, but Flutter's Dart HttpClient has its own "
                             "TLS stack and ignores it; confirm the Dart side pins too.")
        return
    for path, _code, blank in _code_files(ctx, "checkServerTrusted"):
        if "checkServerTrusted" in blank:
            ctx.note_unknown(f"Pinning check skipped: {path} has a custom TrustManager that may pin.")
            return
    if is_rn:
        hidden = _hidden_okhttp_factory(ctx)
        if hidden:
            ctx.note_unknown(f"Pinning check skipped: React Native's HTTP client comes from `{hidden}`, whose source "
                             "isn't in the repository (a private module added at build time), so it may pin.")
            return
    path, app = anchor
    if is_flutter:
        yield _hit(ctx, path, app.line,
                   "No certificate pinning found: no <pin-set>, no OkHttp CertificatePinner, no pinning library, "
                   "and no Dart-side pinning (SecurityContext or a pinning package).")
        return
    if is_rn:
        yield _hit(ctx, path, app.line,
                   "No certificate pinning found: no <pin-set>, no OkHttp CertificatePinner, and no JavaScript "
                   "pinning (initializeSslPinning or an sslPinning option of a pinning library).")
        return
    yield _hit(ctx, path, app.line,
               "No certificate pinning found: no <pin-set>, no OkHttp CertificatePinner, and no pinning library.")


@detector("android_pin_set")
def pin_set(ctx: Context, rule: Rule) -> Iterable[Hit]:
    today = datetime.date.today()
    for path, root in _nsc_files(ctx):
        for ps in root.iter("pin-set"):
            problems = []
            pins = [c for c in ps.children if c.tag == "pin"]
            if len(pins) < 2:
                problems.append("it has only one pin and no backup pin")
            exp = (ps.get("expiration") or "").strip()
            if not exp:
                problems.append("it has no expiration date")
            else:
                try:
                    when = datetime.date.fromisoformat(exp)
                except ValueError:
                    when = None
                if when is not None and when < today:
                    problems.append(f"its pins expired on {exp}, so Android no longer enforces them")
            if problems:
                # With a backup pin, no expiration date is a choice: a forgotten update breaks the app, not its security.
                yield _hit(ctx, path, ps.line, "This pin-set is risky: " + "; ".join(problems) + ".",
                           severity="low" if len(pins) > 1 and not exp else "")
    if rn_expo.is_rn_app(ctx):
        # react-native-ssl-public-key-pinning: initializeSslPinning({ host: { publicKeyHashes, expirationDate } })
        for js in rn_expo.js_pin_sets(ctx):
            problems = []
            if 0 <= js.pins < 2:
                problems.append(f"it has {js.pins} public key hash{'es' if js.pins != 1 else ''} and no backup pin")
            if not js.expiration:
                problems.append("it has no expirationDate")
            if problems:
                yield _hit(ctx, js.path, js.line,
                           f"The JavaScript pin set for {js.host} is risky: " + "; ".join(problems) + ".")


_GATED_TRUST = re.compile(r"certificatePinner\s*\(|CertificatePinner|sslSocketFactory\s*\(|hostnameVerifier\s*\("
                          r"|TrustManager|\btrustAll\w*")
_BUILDCONFIG_IF = re.compile(r"\bif\s*\(\s*!?\s*BuildConfig\.\w+")


def _gated_within(gated: List[Tuple[int, int]], start: int, end: int) -> bool:
    """`_GATED_TRUST.search(blank[start:end])`, from the file's matches (`gated`, in order). Searching each
    if's block again was quadratic in a file of nested or unclosed blocks. No _GATED_TRUST match contains a
    brace, and a region starts at `{` or after whitespace and ends at `}`, a newline, or the end of the file,
    so a match in the region is a whole-file match lying inside it, and the first file match starting in
    it has the earliest end."""
    k = bisect.bisect_left(gated, (start, -1))
    return k < len(gated) and gated[k][1] <= end


@detector("android_buildconfig_trust")
def buildconfig_trust(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "BuildConfig."):
        gated: Optional[List[Tuple[int, int]]] = None
        for m in _BUILDCONFIG_IF.finditer(blank):
            open_paren = blank.index("(", m.start())
            close = _match(blank, open_paren, "(", ")")
            j = close + 1
            while j < len(blank) and blank[j] in " \t\r\n":
                j += 1
            if gated is None:
                gated = [(g.start(), g.end()) for g in _GATED_TRUST.finditer(blank)]
            if j < len(blank) and blank[j] == "{":
                end = _match(blank, j, "{", "}")
                found = _gated_within(gated, j, end)
                em = re.compile(r"\s*else\s*\{").match(blank, end + 1)
                if em:
                    found = found or _gated_within(gated, em.end() - 1, _match(blank, em.end() - 1, "{", "}"))
            else:
                nl = blank.find("\n", j)
                found = _gated_within(gated, j, nl if nl != -1 else len(blank))
            if found:
                line = ctx.line_of(blank, m.start())
                yield _hit(ctx, path, line,
                           "Certificate pinning or trust checks depend on a BuildConfig flag that can be flipped.")
