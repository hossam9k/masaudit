# SPDX-License-Identifier: Apache-2.0
"""Android rules: biometric prompts and Keystore keys."""

from __future__ import annotations

import re
from typing import Iterable, Optional

from masaudit.context import Context, Hit, detector
from masaudit.detectors.android_code import _args, _sites
from masaudit.detectors.android_project import _code_files, _hit
from masaudit.model import Rule
from masaudit.safety import small_int


# ---------------------------------------------------------------------------- biometrics and keys

_AUTHENTICATE = re.compile(r"\.authenticate\s*\(")


# The call right after `?:` or `else`: `crypto?.let { p.authenticate(info, it) } ?: p.authenticate(info)`.
_FALLBACK = re.compile(r"(?:\?:|\belse\b\s*\{?)\s*(?:\w+\s*\??\s*)?$")


def _bound_call_before(blank: str, pos: int, args: int) -> bool:
    """A call with a CryptoObject (`args` arguments) in the few lines before `pos`."""
    return any(len(_args(blank, m.end() - 1)) == args for m in _AUTHENTICATE.finditer(blank, max(0, pos - 400), pos))


@detector("android_biometric_no_crypto")
def biometric_no_crypto(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "BiometricPrompt"):
        framework_only = "android.hardware.biometrics" in blank and "androidx.biometric" not in blank
        for m in _AUTHENTICATE.finditer(blank):
            n = len(_args(blank, m.end() - 1))
            if (framework_only and n == 3) or (not framework_only and n == 1):
                line = ctx.line_of(blank, m.start())
                if _FALLBACK.search(blank, max(0, m.start() - 80), m.start()) and _bound_call_before(
                        blank, m.start(), 4 if framework_only else 2):
                    yield _hit(ctx, path, line,
                               "This is the fallback for when there is no CryptoObject: the prompt then only returns a "
                               "boolean a hook can fake. Fail there instead, or confirm nothing protected opens after it.",
                               severity="medium")
                    continue
                yield _hit(ctx, path, line,
                           "BiometricPrompt.authenticate() is called without a CryptoObject, "
                           "so the result is a boolean a hook can fake.")


_INVALIDATED_FALSE = re.compile(r"\bsetInvalidatedByBiometricEnrollment\s*\(\s*false\s*\)")
_AUTH_PARAMS = re.compile(r"\bsetUserAuthenticationParameters\s*\(")
_VALIDITY = re.compile(r"\bsetUserAuthenticationValidityDurationSeconds\s*\(\s*(\d+)\s*\)")


@detector("android_biometric_enrollment")
def biometric_enrollment(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "KeyGenParameterSpec"):
        for m in _INVALIDATED_FALSE.finditer(blank):
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "setInvalidatedByBiometricEnrollment(false): the key keeps working after "
                       "someone adds a new fingerprint or face.")
        if not re.search(r"setUserAuthenticationRequired\s*\(\s*true\s*\)", blank):
            continue
        for m in _AUTH_PARAMS.finditer(blank):
            spans = _args(blank, m.end() - 1)
            if len(spans) != 2:
                continue
            timeout = blank[spans[0][0]:spans[0][1]].strip()
            kinds = blank[spans[1][0]:spans[1][1]]
            if "AUTH_DEVICE_CREDENTIAL" in kinds and "AUTH_BIOMETRIC_STRONG" in kinds:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "The key also accepts the device PIN, so Android doesn't invalidate it when "
                           "biometrics change.")
            elif (small_int(timeout) or 0) > 0:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"The key stays unlocked for {timeout} seconds after authentication, so it isn't "
                           "tied to each use or invalidated on new enrollment.")
        for m in _VALIDITY.finditer(blank):
            if (small_int(m.group(1)) or 0) > 0:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"The key stays unlocked for {m.group(1)} seconds after authentication, so it isn't "
                           "tied to each use or invalidated on new enrollment.")


_VALIDITY_CALL = re.compile(r"\b(?:setUserAuthenticationParameters|setUserAuthenticationValidityDurationSeconds)\s*\(")
_LONG_VALIDITY = 30          # seconds; a few seconds covers one unlock followed by its crypto operations


def _seconds(expr: str, code: str) -> Optional[int]:
    """The value of a duration argument: an integer literal, a product of literals (`60 * 60 * 24`), or a
    constant set to one in the same file. None when masaudit can't tell."""
    e = expr.strip()
    const = re.fullmatch(r"(?:[A-Za-z_]\w*\.)*([A-Z][A-Z0-9_]*)", e)
    if const:
        m = re.search(r"\b" + re.escape(const.group(1)) + r"\s*(?::\s*Int\s*)?=[ \t]*(-?[\d_ \t*L]+?)[ \t]*(?:;|$)", code,
                      re.MULTILINE)
        e = m.group(1).strip() if m else ""
    if not re.fullmatch(r"-?\d[\d_]*L?(?:\s*\*\s*\d[\d_]*L?)*", e):
        return None
    value = 1
    for part in e.split("*"):
        n = small_int(part.strip().rstrip("L").replace("_", ""))
        if n is None:
            return None                  # an absurd literal: no real duration needs 19 digits
        value *= n
    return value


@detector("android_auth_validity_long")
def auth_validity_long(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "KeyGenParameterSpec", "UserAuthentication"):
        for m in _sites(_VALIDITY_CALL.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            seconds = _seconds(code[spans[0][0]:spans[0][1]], code)
            if seconds is None or seconds <= _LONG_VALIDITY:
                continue          # 0 or -1: authentication for every use; a short window is accepted
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       f"After one authentication the key stays usable for {seconds} seconds, so anyone holding the "
                       "unlocked phone in that window can use it without the biometric prompt.")


_ALLOWED_AUTH = re.compile(r"\bsetAllowedAuthenticators\s*\(|\bcanAuthenticate\s*\(")


@detector("android_biometric_weak")
def biometric_weak(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "BIOMETRIC_WEAK"):
        for m in _ALLOWED_AUTH.finditer(blank):
            spans = _args(blank, m.end() - 1)
            arg = " ".join(code[s:e] for s, e in spans)
            if "canAuthenticate" in m.group(0) and "BIOMETRIC_STRONG" in blank:
                continue          # a capability check next to a Class 3 check, not the prompt's policy
            if "BIOMETRIC_WEAK" in arg and "BIOMETRIC_STRONG" not in arg:
                what = "accepts" if "setAllowed" in m.group(0) else "checks for"
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"The biometric prompt {what} Class 2 (weak) biometrics, which can't unlock a "
                           "Keystore key and are easier to spoof.")


_CONFIRM_FALSE = re.compile(r"\bsetConfirmationRequired\s*\(\s*false\s*\)|\bconfirmationRequired\s*=\s*false\b")


@detector("android_biometric_no_confirmation")
def biometric_no_confirmation(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "onfirmationRequired", "Biometric"):
        for m in _CONFIRM_FALSE.finditer(blank):
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "The biometric prompt doesn't ask for an explicit confirmation, so a passive face unlock "
                       "approves the action as soon as the face is seen.")


_RANDOM_IV_OFF = re.compile(r"\bsetRandomizedEncryptionRequired\s*\(\s*false\s*\)|\bisRandomizedEncryptionRequired\s*="
                            r"\s*false\b")


@detector("android_keystore_caller_iv")
def keystore_caller_iv(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "RandomizedEncryptionRequired"):
        for m in _RANDOM_IV_OFF.finditer(blank):
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "setRandomizedEncryptionRequired(false) lets callers choose the IV, so a repeated IV can "
                       "expose plaintext.")


_KGPS = re.compile(r"\bKeyGenParameterSpec\s*\.\s*Builder\s*\(")
_ENC_PURPOSE = re.compile(r"\bPURPOSE_(?:ENCRYPT|DECRYPT)\b")
_SIGN_PURPOSE = re.compile(r"\bPURPOSE_(?:SIGN|VERIFY|WRAP_KEY)\b")


@detector("android_key_multi_purpose")
def key_multi_purpose(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "KeyGenParameterSpec"):
        for m in _KGPS.finditer(blank):
            spans = _args(blank, m.end() - 1)
            if len(spans) < 2:
                continue
            purposes = code[spans[1][0]:spans[1][1]]
            mixed = _ENC_PURPOSE.search(purposes) and _SIGN_PURPOSE.search(purposes)
            lit = purposes.strip()
            odd = small_int(lit) is not None and small_int(lit) not in (1, 2, 3, 4, 8, 12, 32)
            if mixed or odd:
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           "This Keystore key is allowed to both encrypt and sign (or wrap keys), so a weakness in "
                           "one use can break the other.")


_PROVIDER_ARG = re.compile(r"\bgetInstance\s*\(")
_BAD_PROVIDER = re.compile(r"^\s*(?:\"(?:BC|SC|Crypto|BouncyCastle|SpongyCastle)\"|(?:new\s+)?BouncyCastleProvider\s*\(\s*\)"
                           r"|BouncyCastleProvider\.PROVIDER_NAME)\s*$")
_ADD_PROVIDER = re.compile(r"\bSecurity\s*\.\s*(?:addProvider|insertProviderAt)\s*\(")


@detector("android_crypto_provider")
def crypto_provider(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "getInstance"):
        for m in _PROVIDER_ARG.finditer(blank):
            spans = _args(blank, m.end() - 1)
            if len(spans) != 2:
                continue
            prov = code[spans[1][0]:spans[1][1]]
            if _BAD_PROVIDER.match(prov):
                yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                           f"This crypto call names the provider {prov.strip()}, which bypasses the platform's "
                           "maintained implementation.")
    for path, code, blank in _code_files(ctx, "Security"):
        for m in _ADD_PROVIDER.finditer(blank):
            spans = _args(blank, m.end() - 1)
            arg = code[spans[0][0]:spans[0][1]] if spans else ""
            if re.search(r"Conscrypt|AndroidOpenSSL|AndroidKeyStore", arg):
                continue
            # addProvider appends at the lowest priority: calls that name no provider still get the platform's.
            # Only insertProviderAt(p, 1) (or 2) puts it ahead of the platform's maintained provider.
            position = code[spans[1][0]:spans[1][1]].strip() if len(spans) > 1 else ""
            if "addProvider" in blank[m.start():m.end()] or small_int(position) not in (0, 1, 2):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       f"The app installs its own security provider ({arg.strip()[:40]}), which replaces the "
                       "platform's maintained implementation for later crypto calls.")
