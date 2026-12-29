# SPDX-License-Identifier: Apache-2.0
"""Cross-platform rules: ciphers, modes, hashes, signatures, and password hashing."""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Pattern, Set, Tuple

from masaudit import safety
from masaudit.context import Context, Hit, detector
from masaudit.detect import scope_of
from masaudit.detectors import reactnative as rn
from masaudit.detectors.cross_code import (
    APPLE, CODE, DART, JVM, NATIVE, _DART_LITERAL_BYTES, _JS_ENC_PARSE, _JS_FUNC_HEAD, _LITERAL_BYTES, _STARTS,
    _args_of, _call_sites, _declaration, _enclosing_function, _files_with, _finditer, _function_name, _hit_at,
    _hit_scope, _identifier_words, _js_crypto_sources, _js_hits, _last_match, _line_span, _literal_arg_callers,
    _mask_literals, _scan, _var_is_literal,
)
from masaudit.model import Rule
from masaudit.textscan import bracket_match, finditer_lit, holds_any, text_memo


# ---------------------------------------------------------------------------- XPL-004

ECB: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"Cipher\.getInstance\(\s*\"AES\"\s*[,)]"),
     "`Cipher.getInstance(\"AES\")` names no mode, and Android can silently pick ECB."),
    (re.compile(r"[\"']AES/ECB[^\"'\n]*[\"']"), "AES in ECB mode: identical blocks give identical ciphertext."),
    (re.compile(r"\bkCC(?:OptionECBMode|ModeECB)\b"), "CommonCrypto in ECB mode."),
    (re.compile(r"\bECB\(\)"), "A block cipher in ECB mode."),
]
ECB_DART: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bAESMode\.ecb\b"), "package:encrypt AES in ECB mode."),
    (re.compile(r"\bECBBlockCipher\s*\("), "PointyCastle's ECB block cipher."),
]
# `static let ecbMode = Options(rawValue: kCCOptionECBMode)` defines an option; its uses are what matter.
_OPTION_DEFINITION = re.compile(r"\b(?:static\s+)?(?:let|var)\s+\w+\s*=\s*\w*\(\s*rawValue:\s*(?:CCOptions\()?\s*$")


_LEGACY_NAME = re.compile(r"(?i)legacy|migrat")
_NSAE_CATCH = re.compile(r"\bcatch\s*\(\s*(?:\w+\s*:\s*)?(?:[\w.]*\.)?(?:NoSuchAlgorithmException|"
                         r"NoSuchPaddingException|GeneralSecurityException)(?:\s+\w+)?\s*\)\s*\{[^{}]*$")


def _line_offset(code: str, line: int) -> int:
    idx = 0
    for _ in range(line - 1):
        idx = code.find("\n", idx) + 1
        if idx == 0:
            return len(code)
    return idx


def _legacy_reason(ctx: Context, path: str, line: int) -> str:
    """Why this crypto looks like it only reads old data: legacy or migration code, or the fallback in a
    `catch (NoSuchAlgorithmException)` when the modern mode is missing. '' if neither."""
    blank = ctx.code(path, keep_strings=False) or ""
    idx = _line_offset(blank, line)
    owner = [m.group(1) for m in re.finditer(r"\b(?:class|object|struct|interface|enum)\s+(\w+)", blank[:idx])]
    fn = _function_name(_enclosing_function(blank, idx, path)[2]) if path.endswith(CODE) else ""
    if _LEGACY_NAME.search(path) or (owner and _LEGACY_NAME.search(owner[-1])) or _LEGACY_NAME.search(fn):
        return " This looks like legacy or migration code kept for data from older versions; remove it once migrated."
    line_end = blank.find("\n", idx)
    if _NSAE_CATCH.search(blank[max(0, idx - 300):line_end if line_end >= 0 else len(blank)]):
        return " It's only the fallback when the modern mode is missing on the device."
    return ""


def _lower_if_legacy(ctx: Context, hit: Hit) -> Hit:
    reason = _legacy_reason(ctx, hit.path, hit.line)
    if reason:
        hit.severity = "low"
        hit.message += reason
    return hit


@detector("xpl_ecb")
def ecb(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for hit in _scan(ctx, ECB, prefilter=("AES", "ECB")):
        before = hit.snippet.split("kCCOptionECBMode")[0] if "kCCOptionECBMode" in hit.snippet else ""
        if before and _OPTION_DEFINITION.search(before):
            continue
        yield _lower_if_legacy(ctx, hit)
    for hit in _scan(ctx, ECB_DART, suffixes=DART, keep_strings=False, prefilter=("AESMode", "ECBBlockCipher")):
        yield _lower_if_legacy(ctx, hit)
    # Keystore: ECB is a misnomer that RSA keys legitimately use, so flag it only for AES keys.
    for path in ctx.files(*JVM):
        raw = ctx.text(path) or ""
        if "BLOCK_MODE_ECB" not in raw or "KEY_ALGORITHM_AES" not in raw:
            continue
        code = ctx.code(path, keep_strings=False) or ""
        if re.search(r"KEY_ALGORITHM_(?:RSA|EC)\b", code) or "KEY_ALGORITHM_AES" not in code:
            continue
        for m in re.finditer(r"\bBLOCK_MODE_ECB\b", code):
            line = ctx.line_of(code, m.start())
            yield _lower_if_legacy(ctx, Hit(path, line, ctx.snippet(path, line),
                                            "A Keystore AES key that allows ECB mode.",
                                            _hit_scope(ctx, path, m.start(), code)))
    yield from _js_ecb(ctx)


# ---------------------------------------------------------------------------- XPL-005

CBC: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"[\"']AES/CBC[^\"'\n]*[\"']"), "AES-CBC encrypts but doesn't detect tampering."),
    (re.compile(r"\bBLOCK_MODE_CBC\b"), "A Keystore key that uses CBC mode."),
    (re.compile(r"\bkCCModeCBC\b"), "CommonCrypto in CBC mode."),
    (re.compile(r"\bCBC\(\s*iv:"), "A block cipher in CBC mode."),
]
CBC_DART: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bAESMode\.cbc\b"), "package:encrypt AES in CBC mode."),
    (re.compile(r"\bCBCBlockCipher\s*\("), "PointyCastle's CBC block cipher."),
]
# A file that also computes an HMAC is following the rule's own fix (encrypt-then-MAC).
_MAC_IN_FILE = re.compile(r"\bMac\.getInstance\s*\(|\bHMAC\s*<|\bCCHmac\w*\s*\(|\bHMac\s*\(|\bHmac\s*\(|"
                          r"\bHMAC\s*\(|\bKEY_ALGORITHM_HMAC_SHA\d+\b|\bHmacSHA\d+\b|"
                          r"\bMAC_SIZE\b|\bMacInputStream\b|\bverifyMac\w*\s*\(")
# A Keystore key that needs user authentication for every use never leaves the Keystore; CBC there only
# binds a biometric or credential prompt, so tampering with its output gains an attacker nothing.
_KEYSPEC_CHAIN = re.compile(r"\bKeyGenParameterSpec\s*\.\s*Builder\s*\(")


def _auth_bound_cbc_keys(blank: str) -> List[Tuple[int, int]]:
    """Spans of `KeyGenParameterSpec.Builder(...)...build()` chains that use CBC and require user auth."""
    out = []
    for m in _KEYSPEC_CHAIN.finditer(blank):
        b = re.compile(r"\.\s*build\s*\(\s*\)").search(blank, m.end(), m.end() + 1500)
        if not b:
            continue
        chain = blank[m.start():b.end()]
        if "BLOCK_MODE_CBC" in chain and re.search(r"setUserAuthenticationRequired\s*\(\s*true\s*\)", chain):
            out.append((m.start(), b.end()))
    return out


@detector("xpl_cbc")
def cbc(ctx: Context, rule: Rule) -> Iterable[Hit]:
    seen_files: Set[str] = set()
    for suffixes, pats, keep, pre in ((CODE, CBC, True, ("CBC",)),
                                      (DART, CBC_DART, False, ("AESMode", "CBCBlockCipher"))):
        for hit in _scan(ctx, pats, suffixes=suffixes, keep_strings=keep, prefilter=pre):
            if hit.path in seen_files:
                continue                     # one report per file: the key spec and the transformation
            if _MAC_IN_FILE.search(ctx.code(hit.path, keep_strings=True) or ""):
                continue
            seen_files.add(hit.path)
            blank = (ctx.code(hit.path, keep_strings=False) or "") if hit.path.endswith(JVM) else ""
            spans = _auth_bound_cbc_keys(blank)
            in_chain = any(ctx.line_of(blank, s) <= hit.line <= ctx.line_of(blank, e) for s, e in spans)
            # A transformation string pairs with the auth-bound key unless the file also builds a software key.
            if in_chain or (spans and not re.search(r"\bSecretKeySpec\s*\(|\bKeyGenerator\s*\.\s*getInstance\s*\("
                                                    r"\s*[\"']AES[\"']\s*\)", ctx.code(hit.path) or "")):
                hit.severity = "low"
                hit.message += (" The Keystore key requires user authentication for every use, so it only "
                                "binds the biometric or credential prompt; prefer GCM anyway.")
            yield hit


# ---------------------------------------------------------------------------- XPL-006

IV_INLINE = re.compile(
    r"\b(?:IvParameterSpec\(\s*|GCMParameterSpec\(\s*[^,()]+,\s*)" + _LITERAL_BYTES
)
IV_CALL_VAR = re.compile(r"\b(?:IvParameterSpec\(\s*|GCMParameterSpec\(\s*[^,()]+,\s*)([A-Za-z_]\w*)\s*[,)]")
SWIFT_NONCE = re.compile(
    r"\b(?:AES\.GCM|ChaChaPoly)\.Nonce\(\s*data:\s*(?:Data\(\s*\[|Data\(\s*\"|Data\(\s*repeating:"
    r"|\"[^\"\n]*\"\s*\.data\(|\[)"
    r"|\biv:\s*(?:\"[^\"\n]*\"|Array\(\s*\"|Array\(\s*repeating:|\[\s*(?:0x)?[0-9])"
)
DART_IV = re.compile(
    r"\bIV\s*\.\s*(?:allZerosOfLength\s*\(|from(?:Utf8|Base64|Base16)\s*\(\s*r?[\"'])"
    r"|\bIV\s*\(\s*" + _DART_LITERAL_BYTES
    + r"|\bParametersWithIV\s*(?:<[^>]*>)?\s*\((?:[^,()]|\((?:[^()]|\([^()]*\))*\))+,\s*" + _DART_LITERAL_BYTES
)


_FRESH_KEY = re.compile(r"doFinal\s*\(|hkdf|Hkdf|HKDF|derive\w*\s*\(|computeCipherKey|calculateAgreement|"
                        r"getSecretBytes|generateKey\s*\(")


def _per_message_key(code: str, blank: str, idx: int, path: str) -> bool:
    """The IV is fixed, but the key in the same `init` is derived fresh in this function (SIV-style,
    a key per file), or the function is itself a key-derivation step."""
    start, end, head = _enclosing_function(blank, idx, path)
    if re.search(r"(?i)derive|kdf", _function_name(head)):
        return True
    window = code[max(0, idx - 300):idx]
    at = window.rfind("init(")
    segment = window[at:] if at >= 0 else window[window.rfind("\n") + 1:]
    m = re.search(r"SecretKeySpec\(\s*([A-Za-z_]\w*)\s*[,)]|\binit\(\s*[^,()]+,\s*([A-Za-z_]\w*)\s*,", segment)
    if not m:
        return False
    key = m.group(1) or m.group(2)
    assign = re.search(r"\b" + re.escape(key) + r"\b(?:\s*:\s*[\w<>?]+)?\s*=\s*([^;\n]*)", code[start:idx])
    return bool(assign and _FRESH_KEY.search(assign.group(1)))


@detector("xpl_static_iv")
def static_iv(ctx: Context, rule: Rule) -> Iterable[Hit]:
    msg = "The IV or nonce is a fixed value, so it repeats for every message encrypted with this key."
    for path in ctx.files(*JVM):
        raw = ctx.text(path) or ""
        if "ParameterSpec" not in raw:
            continue
        code = ctx.code(path, keep_strings=True) or ""
        blank = ctx.code(path, keep_strings=False) or ""
        seen: Set[int] = set()
        for m in IV_INLINE.finditer(code):
            line = ctx.line_of(code, m.start())
            seen.add(line)
            if _per_message_key(code, blank, m.start(), path):
                continue
            yield Hit(path, line, ctx.snippet(path, line), msg, _hit_scope(ctx, path, m.start(), blank))
        for m in IV_CALL_VAR.finditer(code):
            line = ctx.line_of(code, m.start())
            if line in seen:
                continue
            if not _var_is_literal(code, m.group(1), m.start(), path, blank):
                for call in _literal_arg_callers(code, blank, m.group(1), m.start(), path):
                    call_line = ctx.line_of(code, call)  # a helper whose callers in this file pass a fixed IV
                    if call_line not in seen:
                        seen.add(call_line)
                        yield Hit(path, call_line, _mask_literals(ctx.snippet(path, call_line)),
                                  msg[:-1] + "; it reaches the cipher through a helper in this file.",
                                  _hit_scope(ctx, path, call, blank))
                continue
            seen.add(line)
            if _per_message_key(code, blank, m.start(), path):
                continue
            yield Hit(path, line, ctx.snippet(path, line), msg, _hit_scope(ctx, path, m.start(), blank))
    for hit in _scan(ctx, [(SWIFT_NONCE, msg)], suffixes=(".swift",), prefilter=("Nonce(", "iv:")):
        yield hit
    for hit in _scan(ctx, [(DART_IV, msg)], suffixes=DART, prefilter=("IV",)):
        yield hit
    yield from _js_static_iv(ctx)


# ---------------------------------------------------------------------------- XPL-007

WEAK_HASH: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\""), "MD5 or SHA-1 through MessageDigest"),
    (re.compile(r"(?<!HMAC<)\bInsecure\.(?:MD5|SHA1)\b(?!\s*>)"), "CryptoKit's `Insecure` MD5 or SHA-1"),
    (re.compile(r"\bCC_(?:MD5|SHA1)\s*\("), "CommonCrypto MD5 or SHA-1"),
    (re.compile(r"\bDigestUtils\.(?:md5|sha1)\w*\s*\("), "MD5 or SHA-1 through DigestUtils"),
    (re.compile(r"\bHashing\.(?:md5|sha1)\s*\("), "MD5 or SHA-1 through Guava"),
]
WEAK_HASH_DART: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"(?<![\w.])(?:md5|sha1)\s*\.\s*(?:convert|startChunkedConversion|bind)\s*\("),
     "MD5 or SHA-1 from package:crypto"),
    (re.compile(r"\b(?:MD5|SHA1)Digest\s*\(|\bDigest\s*\(\s*[\"'](?:MD5|SHA-1)[\"']"),
     "MD5 or SHA-1 through PointyCastle"),
]
_STARTS.update({
    WEAK_HASH[0][0]: ("MessageDigest",), WEAK_HASH[1][0]: ("Insecure",), WEAK_HASH[2][0]: ("CC_",),
    WEAK_HASH[3][0]: ("DigestUtils",), WEAK_HASH[4][0]: ("Hashing",),
    WEAK_HASH_DART[0][0]: ("md5", "sha1"), WEAK_HASH_DART[1][0]: ("MD5", "SHA1", "Digest"),
})
# The hash only matters when it protects something: a password, a signature, a token.
_HASH_SECURITY = {"password", "passwd", "passcode", "signature", "sign", "signed", "verify", "verification",
                  "integrity", "certificate", "cert", "pin", "pinning", "token", "auth", "authenticate",
                  "credential", "credentials", "otp", "license", "receipt", "secret", "tamper"}
# Protocols that mandate MD5 or SHA-1 (CRAM-MD5, APOP, HIBP's k-anonymity range API, Commons paths).
_HASH_PROTOCOL = {"cram", "apop", "pwned", "hibp", "breach", "breaches", "podcastindex", "etag", "commons",
                  "gravatar", "hmac", "totp", "hotp"}


def _hash_context(blank: str, idx: int, path: str) -> Set[str]:
    s, e = _line_span(blank, idx)
    _start, _end, head = _enclosing_function(blank, idx, path)
    return _identifier_words(blank[s:e]) | _identifier_words(_declaration(head, keep_params=True))


@detector("xpl_weak_hash")
def weak_hash(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for suffixes, pats in ((JVM + APPLE, WEAK_HASH), (DART, WEAK_HASH_DART)):
        for path in ctx.files(*suffixes):
            if not holds_any(ctx, path, ("MD5", "SHA1", "SHA-1", "md5", "sha1")):
                continue
            code = ctx.code(path, keep_strings=True) or ""
            blank = ctx.code(path, keep_strings=False) or ""
            seen: Set[int] = set()
            for regex, what in pats:
                for m in _finditer(regex, code):
                    line = ctx.line_of(code, m.start())
                    if line in seen:
                        continue
                    words = _hash_context(blank, m.start(), path)
                    hits = sorted(words & _HASH_SECURITY)
                    if not hits or words & _HASH_PROTOCOL:
                        continue
                    seen.add(line)
                    yield Hit(path, line, ctx.snippet(path, line),
                              f"{what}, in code that handles `{hits[0]}`.", _hit_scope(ctx, path, m.start(), blank))
    yield from _js_weak_hash(ctx)


# ---------------------------------------------------------------------------- XPL-011

def _local_body(code: str, blank: str, idx: int, path: str) -> str:
    """The enclosing function's body, or for an expression-bodied function, the text between the
    declarations before and after `idx`."""
    start, end, _head = _enclosing_function(blank, idx, path)
    if end - start < len(blank):
        return code[start:end]
    decl = re.compile(r"(?m)^[ \t]*(?:(?:private|public|internal|protected|override|static|final|suspend)\s+)*"
                      r"(?:fun|func|val|var|void|let)\b")
    before = [m.start() for m in decl.finditer(blank, max(0, idx - 2000), idx)]
    after = decl.search(blank, idx)
    return code[before[-1] if before else max(0, idx - 800):after.start() if after else min(len(code), idx + 300)]


def _int_literal(text: str) -> Optional[int]:
    return safety.small_int(text.strip().replace("_", "").rstrip("Ll"))


def _int_value(code: str, expr: str) -> Optional[int]:
    """An integer literal, or a constant assigned one in the same file."""
    v = _int_literal(expr)
    if v is not None:
        return v
    name = expr.strip().rsplit(".", 1)[-1]
    if not re.fullmatch(r"[A-Za-z_]\w*", name):
        return None
    value = _int_constants(code).get(name)
    return _int_literal(value) if value is not None else None


_INT_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*(?:Int|Long|UInt32|Int32))?\s*=\s*([\d_]+)[Ll]?\b")


def _int_constants(code: str) -> Dict[str, str]:
    """name -> the digits of its first `name = 123` in the text, built once per text (a search per lookup
    over the whole file is quadratic when a file has thousands of KDF calls)."""
    def build() -> Dict[str, str]:
        found: Dict[str, str] = {}
        for m in _INT_ASSIGN.finditer(code):
            found.setdefault(m.group(1), m.group(2))
        return found
    return text_memo(code, ("int_constants",), build)


# ---------------------------------------------------------------------------- XPL-013

BROKEN_CIPHER: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\b(?:Cipher|KeyGenerator|SecretKeyFactory)\s*\.\s*getInstance\s*\(\s*\""
                r"(DESede|DES|TripleDES|3DES|RC4|ARCFOUR|ARC4|RC2|Blowfish|PBEWith\w*(?:DES|RC2|RC4)\w*)(?=[/\"])"),
     "the JCA name"),
    (re.compile(r"\bKeyProperties\s*\.\s*KEY_ALGORITHM_3DES\b"), "a Keystore 3DES key"),
    (re.compile(r"\bkCCAlgorithm(DES|3DES|RC4|RC2|Blowfish|CAST)\b"), "CommonCrypto"),
    (re.compile(r"\b(Blowfish)\s*\(\s*key:"), "CryptoSwift"),
    (re.compile(r"\b(DESede|DES|RC4|RC2|Blowfish)Engine\s*\("), "PointyCastle"),
    (re.compile(r"\bEVP_(des_\w+|des_ede\w*|rc4\w*|bf_\w+|rc2_\w+)\s*\("), "OpenSSL"),
]
# The literals each BROKEN_CIPHER match starts with ("DES" also starts "DESede"), for finditer_lit.
_BROKEN_CIPHER_STARTS = [("Cipher", "KeyGenerator", "SecretKeyFactory"), ("KeyProperties",), ("kCCAlgorithm",),
                         ("Blowfish",), ("DES", "RC4", "RC2", "Blowfish"), ("EVP_",)]


_CIPHER_NEEDLES = ("DES", "RC4", "RC2", "ARC", "Blowfish", "3DES", "des_", "rc4", "bf_", "rc2_", "CAST")
_CIPHER_INIT = re.compile(r"\binit\s*\(\s*([^,()]*)")
_OTHER_MODE = re.compile(r"\b(?:ENCRYPT|WRAP)_MODE\b")


def _only_decrypts(blank: str, idx: int, path: str) -> bool:
    """The function around `idx` starts its ciphers in DECRYPT_MODE and in no other mode."""
    start, end, head = _enclosing_function(blank, idx, path)

    def check() -> bool:
        body = blank[start:end]
        modes = _CIPHER_INIT.findall(body)
        return (bool(modes) and all(mode.strip().endswith("DECRYPT_MODE") for mode in modes)
                and not _OTHER_MODE.search(body))
    return bool(head) and text_memo(blank, ("only_decrypts", str(start)), check)


def _old_data_only(ctx: Context) -> bool:
    """Every function in the app's Java and Kotlin code that uses a broken cipher only decrypts with it, so nothing new
    is written that way. Test code may encrypt, to make the old data it reads."""
    return all(_only_decrypts(blank, m.start(), path)
               for path, code, blank in _files_with(ctx, JVM, _CIPHER_NEEDLES) if scope_of(path) != "test"
               for (regex, _where), starts in zip(BROKEN_CIPHER, _BROKEN_CIPHER_STARTS)
               for m in finditer_lit(regex, code, starts))


@detector("xpl_broken_cipher")
def broken_cipher(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE + NATIVE, _CIPHER_NEEDLES):
        seen: Set[int] = set()
        for (regex, where), starts in zip(BROKEN_CIPHER, _BROKEN_CIPHER_STARTS):
            for m in finditer_lit(regex, code, starts):
                line = ctx.line_of(code, m.start())
                if line in seen:
                    continue
                seen.add(line)
                algo = m.group(1) if regex.groups else "3DES"
                hit = _hit_at(ctx, path, code, m.start(), f"{algo} ({where}) is a broken or retired cipher.", blank)
                if (path.endswith(JVM) and _only_decrypts(blank, m.start(), path)
                        and ctx.memo("old_data_only", lambda: _old_data_only(ctx))):
                    hit.severity = "medium"
                    hit.message += (" The app only decrypts with it, as when it reads data an old version saved. Save "
                                    "that data again with AES-GCM, then delete this code.")
                yield hit
    yield from _js_broken_cipher(ctx)


# ---------------------------------------------------------------------------- XPL-014

_RSA_IN = re.compile(r"\"(?:RSA|DSA|DH|DiffieHellman)\"|KEY_ALGORITHM_RSA\b|kSecAttrKeyTypeRSA\b")
_NOT_RSA_IN = re.compile(r"\"(?:EC|AES|HmacSHA\d+)\"|KEY_ALGORITHM_(?:EC|AES|HMAC_\w+)\b|kSecAttrKeyTypeEC\w*")
WEAK_CURVE = re.compile(r"\bECGenParameterSpec\s*\(\s*\"(secp112r[12]|secp128r[12]|secp160[rk][12]?|prime192v\d|"
                        r"secp192[rk]1|sect1[1-6]\d[rk]\d)\"")
KEY_SIZE_CALLS = re.compile(r"\b(?:initialize|setKeySize|RSAKeyGenParameterSpec)\s*\(\s*([\w.]+)")
KEYGEN_INIT = re.compile(r"\bKeyGenerator\s*\.\s*getInstance\s*\([^)]*\)\s*(?:\.\s*apply\s*\{\s*|\.\s*)?init\s*\(\s*(\d+)")
APPLE_KEY_SIZE = re.compile(r"\bkSecAttrKeySizeInBits\b[^\n,;\]]{0,40}?(\d{2,5})\b")
DART_RSA_SIZE = re.compile(r"\bRSAKeyGeneratorParameters\s*\(\s*[^,()]+(?:\([^()]*\))?\s*,\s*(\d+)")


def _keygen_algorithm(code: str, body: str, idx: int) -> Optional[str]:
    """The algorithm argument of the `KeyPairGenerator.getInstance(...)` that the receiver of the
    `initialize(...)` at `idx` was assigned, looked for in the function and then the file; None when the
    call has no receiver or its declaration isn't found."""
    recv = re.search(r"([A-Za-z_]\w*)\s*\.\s*$", code[max(0, idx - 120):idx])
    if not recv:
        return None
    decl = re.compile(r"\b" + re.escape(recv.group(1)) + r"\s*(?::\s*[\w.]+\??)?\s*=\s*(?:[\w.]+\.)?"
                      r"KeyPairGenerator\s*\.\s*getInstance\s*\(\s*([^,()]+)")
    m = decl.search(body) or text_memo(code, ("kpg_decl", recv.group(1)), lambda: decl.search(code))
    return m.group(1) if m else None


@detector("xpl_small_key")
def small_key(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, JVM, ("initialize", "setKeySize", "RSAKeyGenParameterSpec",
                                                   "ECGenParameterSpec", "KeyGenerator")):
        seen: Set[int] = set()
        for m in WEAK_CURVE.finditer(code):
            seen.add(ctx.line_of(code, m.start()))
            yield _hit_at(ctx, path, code, m.start(), f"`{m.group(1)}` is a curve below 224 bits.", blank)
        for m in KEY_SIZE_CALLS.finditer(code):
            n = _int_value(code, m.group(1))
            line = ctx.line_of(code, m.start())
            if n is None or n >= 2048 or line in seen:
                continue
            body = _local_body(code, blank, m.start(), path)
            algo = _keygen_algorithm(code, body, m.start())
            if algo is not None:
                if not _RSA_IN.search(algo) or _NOT_RSA_IN.search(algo):
                    continue
            elif not m.group(0).startswith("RSAKeyGen") and (not _RSA_IN.search(body) or _NOT_RSA_IN.search(body)):
                continue
            seen.add(line)
            yield _hit_at(ctx, path, code, m.start(), f"An RSA, DSA, or DH key of {n} bits; use at least 2048.", blank)
        for m in KEYGEN_INIT.finditer(code):
            n = safety.small_int(m.group(1))
            if n is None:
                continue
            line = ctx.line_of(code, m.start())
            if n < 128 and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"A symmetric key of {n} bits; use at least 128.", blank)
    for path, code, blank in _files_with(ctx, APPLE, ("kSecAttrKeySizeInBits", "kCCKeySizeDES", "kCCKeySize3DES")):
        seen = set()
        for m in APPLE_KEY_SIZE.finditer(code):
            n = safety.small_int(m.group(1))
            if n is None:
                continue
            window = code[max(0, m.start() - 400):m.end() + 400]
            line = ctx.line_of(code, m.start())
            if n < 2048 and "kSecAttrKeyTypeRSA" in window and "kSecAttrKeyTypeEC" not in window and line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), f"An RSA key of {n} bits; use at least 2048.", blank)
        for m in re.finditer(r"\bkCCKeySize(?:DES|3DES)\b", code):
            line = ctx.line_of(code, m.start())
            if line not in seen:
                seen.add(line)
                yield _hit_at(ctx, path, code, m.start(), "A DES or 3DES key size (56 or 112 effective bits).", blank)
    for path, code, blank in _files_with(ctx, DART, ("RSAKeyGeneratorParameters",)):
        for m in DART_RSA_SIZE.finditer(code):
            n = safety.small_int(m.group(1))
            if n is None:
                continue
            if n < 2048:
                yield _hit_at(ctx, path, code, m.start(), f"An RSA key of {n} bits; use at least 2048.", blank)
    yield from _js_small_key(ctx)


# ---------------------------------------------------------------------------- XPL-015 / XPL-016

# Accepted PBKDF2 minimums, by PRF. OWASP now asks for 1,400,000 (SHA-1) and 220,000 (SHA-512), and the rule
# text says so; code that meets OWASP's previous numbers is within 8% of them, so it isn't reported.
_PBKDF2_MIN = {"sha1": 1_300_000, "sha256": 600_000, "sha512": 210_000}
_PRF_IN = re.compile(r"(?i)(?:hmac[_\s]?|PRFHmacAlg|\.sha2\(\.|Hmac\.)(sha-?1|sha-?256|sha-?512)\b|"
                     r"PBKDF2WithHmac(SHA1|SHA256|SHA512)|\b(SHA1|SHA256|SHA512)Digest\b|\.(sha1|sha256|sha512)\b")
PBE_SPEC = re.compile(r"\bPBEKeySpec\s*\(")
_ARG_END = re.compile(r"[,)]")
CC_PBKDF = re.compile(r"\bCCKeyDerivationPBKDF\s*\(")
SWIFT_PBKDF2 = re.compile(r"\bPKCS5\s*\.\s*PBKDF2\s*\(")
DART_PBKDF2 = re.compile(r"\bPbkdf2\s*\(|\bPbkdf2Parameters\s*\(")


def _prf(text: str) -> str:
    m = _PRF_IN.search(text)
    if not m:
        return "sha256"
    return next(g for g in m.groups() if g).lower().replace("-", "")


def _named_arg(blank: str, code: str, args: List[Tuple[int, int]], name: str) -> Optional[Tuple[int, int]]:
    for s, e in args:
        if re.match(r"\s*" + name + r"\s*:", blank[s:e]):
            colon = blank.index(":", s)
            return colon + 1, e
    return None


def _params(head: str, path: str) -> List[Tuple[str, str]]:
    """(call label, name) of each parameter in a function head; the label is "" for a positional one.
    Swift `salt: Data` and `with salt: Data` and `_ salt: Data`, Kotlin `salt: ByteArray`, Java
    `byte[] salt`."""
    close = head.rfind(")")
    name_at = re.search(r"([A-Za-z_]\w*)\s*(?:<[^<>]*>)?\s*\(", head)
    if close < 0 or not name_at:
        return []
    inner = head[name_at.end():close]
    out: List[Tuple[str, str]] = []
    for p in inner.split(","):
        p = re.sub(r"@\w+(?:\([^)]*\))?|\b(?:final|vararg|inout)\b", " ", p).strip()
        if path.endswith(".swift"):
            m = re.match(r"(?:(\w+)\s+)?(\w+)\s*:", p)
            if m:
                label = m.group(1) if m.group(1) else m.group(2)
                out.append(("" if label == "_" else label, m.group(2)))
        elif path.endswith(".kt"):
            m = re.match(r"(?:va[lr]\s+)?(\w+)\s*:", p)
            if m:
                out.append(("", m.group(1)))
        else:
            m = re.search(r"(\w+)\s*$", p)
            if m:
                out.append(("", m.group(1)))
    return out


# Calls of one wrapper judged per file: the report lists only the first few hits in a file anyway, and a
# crafted file calling it tens of thousands of times made each KDF call a pass over all of them.
_MAX_FORWARDED = 200


def _forwarded(code: str, blank: str, path: str, span: Optional[Tuple[int, int]]) -> Optional[Dict[int, Tuple[int, int]]]:
    """When the KDF argument at `span` is a parameter of its function (through a cast such as
    `UInt32(rounds)` or a `salt.withUnsafeBytes { saltBytes in` alias), {call start: argument span} for
    each call of that function in the file. None when the argument is not a parameter."""
    if span is None:
        return None
    expr = code[span[0]:span[1]].strip()
    cast = re.fullmatch(r"(?:UInt32|Int32|UInt|Int|CUnsignedInt|UInt64|Int64)\s*\(\s*(\w+)\s*\)|&?\s*(\w+)", expr)
    if not cast:
        return None
    name = cast.group(1) or cast.group(2)
    start, _end, head = _enclosing_function(blank, span[0], path)
    if not head:
        return None                           # not inside a function: no parameters to forward
    alias = re.search(r"\b(\w+)\s*\.\s*withUnsafe(?:Mutable)?Bytes\s*\{\s*\(?\s*" + re.escape(name) + r"\b",
                      code[max(start, span[0] - 3000):span[0]])
    if alias:
        name = alias.group(1)
    params = _params(head, path)
    pos = next((i for i, (_label, n) in enumerate(params) if n == name), -1)
    fn = _function_name(head)
    if pos < 0 or not fn:
        return None
    label = params[pos][0]
    out: Dict[int, Tuple[int, int]] = {}
    for call_start, paren, dotted in _call_sites(blank).get(fn, [])[:_MAX_FORWARDED]:
        if dotted or start - len(head) <= call_start < start:
            continue                          # a method of another object, or the declaration itself
        args = _args_of(blank, paren)
        arg = _named_arg(blank, code, args, label) if label else (args[pos] if len(args) > pos else None)
        if arg is not None:
            out[call_start] = arg
    return out


def _kdf_calls(ctx: Context) -> Iterable[Tuple[str, str, str, int, Optional[Tuple[int, int]],
                                              Optional[Tuple[int, int]], str]]:
    """(path, code, blank, call start, iterations span, salt span, prf) for every password KDF call."""
    for path, code, blank in _files_with(ctx, CODE, ("PBEKeySpec", "CCKeyDerivationPBKDF", "PBKDF2", "Pbkdf2")):
        if re.search(r"(?i)/(?:server|backend)/", "/" + path):
            continue
        prf_file = _prf(code)
        for regex in (PBE_SPEC, CC_PBKDF, SWIFT_PBKDF2, DART_PBKDF2):
            for m in regex.finditer(blank):
                args = _args_of(blank, m.end() - 1)
                call_text = code[m.start():bracket_match(blank, m.end() - 1, "(", ")")]
                prf = _prf(call_text) if _PRF_IN.search(call_text) else prf_file
                it = salt = None
                if regex is PBE_SPEC and len(args) >= 3:
                    salt, it = args[1], args[2]
                elif regex is CC_PBKDF and len(args) >= 7:
                    salt, it = args[3], args[6]
                elif regex is SWIFT_PBKDF2 or not m.group(0).startswith("Pbkdf2Parameters"):
                    it = _named_arg(blank, code, args, "iterations")
                    salt = _named_arg(blank, code, args, "salt")
                    if salt is None:          # package:cryptography: deriveKey(secretKey:, nonce:)
                        tail = blank[m.end():m.end() + 600]
                        n = re.search(r"\bnonce\s*:", tail)
                        if n:
                            s0 = m.end() + n.end()
                            close = _ARG_END.search(blank, s0)
                            e0 = close.start() if close else len(blank)
                            salt = (s0, e0)
                elif len(args) >= 2:          # Pbkdf2Parameters(salt, iterations, length)
                    salt, it = args[0], args[1]
                fw_it, fw_salt = _forwarded(code, blank, path, it), _forwarded(code, blank, path, salt)
                if not fw_it and not fw_salt:     # not a parameter, or no caller in this file
                    yield path, code, blank, m.start(), it, salt, prf
                    continue
                # A same-file wrapper (`func pbkdf2(password:salt:rounds:)`) passes its parameters on: judge
                # each call of the wrapper by the arguments it gets.
                for call in sorted(set(fw_it or {}) | set(fw_salt or {})):
                    yield (path, code, blank, call, (fw_it or {}).get(call) if fw_it is not None else it,
                           (fw_salt or {}).get(call) if fw_salt is not None else salt, prf)


# A derivation timed to calibrate the real iteration count derives no key.
_KDF_BENCHMARK = re.compile(r"(?i)bench|calibrat")
_TIMER = re.compile(r"\bcurrentTimeMillis\b|\bnanoTime\b|\belapsedRealtime\w*\b|\buptimeMillis\b|"
                    r"\bCFAbsoluteTimeGetCurrent\b|\bCACurrentMediaTime\b|\bDispatchTime\s*\.\s*now\b|"
                    r"\bDate\s*\(\s*\)\s*\.\s*timeIntervalSince|\bStopwatch\s*\(")
_LEGACY_KDF = re.compile(r"(?i)\b(?:old|legacy|fallback|backward)\b")
# The "password" fed to the KDF is random bytes the app generated, not something a person chose.
_RANDOM_PASSWORD = re.compile(r"(?i)\b\w*(?:password|passphrase)\w*\s*=\s*[\w.]*?(?:generateBytes|randomBytes|"
                              r"nextBytes|generateRandom\w*|secureRandom\w*)\s*\(")


def _enum_counts(code: str, blank: str, prop: str) -> List[Tuple[int, int, str]]:
    """(entry start, count, entry text) of each Kotlin enum entry that passes an integer for the
    constructor property `prop` (`algorithm.iterationCount` with `SHA1("PBKDF2WithHmacSHA1", 1024)`)."""
    out: List[Tuple[int, int, str]] = []
    for m in re.finditer(r"\benum\s+class\s+\w+\s*\(", blank):
        params = _args_of(blank, m.end() - 1)
        idx = next((i for i, (s, e) in enumerate(params)
                    if re.search(r"\bva[lr]\s+" + re.escape(prop) + r"\s*:", blank[s:e])), None)
        if idx is None:
            continue
        open_body = blank.find("{", bracket_match(blank, m.end() - 1, "(", ")"))
        if open_body < 0:
            continue
        close_body = bracket_match(blank, open_body, "{", "}")
        for e in re.finditer(r"(?m)^[ \t]*([A-Z]\w*)\s*\(", blank[open_body:close_body]):
            paren = open_body + e.end() - 1
            args = _args_of(blank, paren)
            if len(args) > idx:
                n = _int_literal(code[args[idx][0]:args[idx][1]])
                if n is not None:
                    out.append((open_body + e.start(1), n, code[open_body + e.start():bracket_match(blank, paren, "(", ")")]))
    return out


def _random_password_input(ctx: Context, path: str, blank: str, idx: int) -> bool:
    """Is the function holding this KDF call fed a password the app generated at random? Callers are
    looked for in this file and its directory (one package)."""
    _s, _e, head = _enclosing_function(blank, idx, path)
    name = _function_name(head)
    if not name:
        return False
    folder = path.rsplit("/", 1)[0] if "/" in path else ""
    call = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    for other in ctx.files(*JVM):
        if (other.rsplit("/", 1)[0] if "/" in other else "") != folder:
            continue
        code = ctx.code(other, keep_strings=False) or ""
        if call.search(code) and _RANDOM_PASSWORD.search(code):
            return True
    return False


@detector("xpl_pbkdf2_iterations")
def pbkdf2_iterations(ctx: Context, rule: Rule) -> Iterable[Hit]:
    by_file: dict = {}
    for call in _kdf_calls(ctx):
        by_file.setdefault(call[0], []).append(call)
    for path, calls in by_file.items():
        code, blank = calls[0][1], calls[0][2]
        raw = ctx.text(path) or ""
        resolved = []                         # (call start, count, prf, iterations span)
        for _p, _c, _b, start, it, _salt, prf in calls:
            if it is None:
                continue
            expr = code[it[0]:it[1]]
            n = _int_value(code, expr)
            if n is not None:
                resolved.append((start, n, prf, it))
                continue
            prop = re.fullmatch(r"\s*\w+\s*[?!]?\s*\.\s*(\w+)\s*", expr)
            if prop and path.endswith(".kt"):
                # Report the enum's weakest entry once; the stronger ones still count as "strong".
                entries = [(s, n, _prf(t) if _PRF_IN.search(t) else prf, None)
                           for s, n, t in _enum_counts(code, blank, prop.group(1))]
                if entries:
                    weakest = min(entries, key=lambda e: e[1] / _PBKDF2_MIN.get(e[2], 600_000))
                    resolved.append(weakest)
                    resolved.extend((-1, n, p, None) for _s, n, p, _i in entries if (_s, n) != weakest[:2])
        strong = any(n >= _PBKDF2_MIN.get(prf, 600_000) for _s, n, prf, _it in resolved)
        seen: Set[int] = set()
        for start, n, prf, it in resolved:
            floor = _PBKDF2_MIN.get(prf, 600_000)
            if n >= floor or start < 0 or start in seen:
                continue
            seen.add(start)
            if n == 2048 and prf == "sha512" and re.search(r"(?i)mnemonic|bip-?39|seed", code):
                continue                      # BIP-39 fixes 2,048 rounds of PBKDF2-HMAC-SHA512
            if it is not None:
                call_end = bracket_match(blank, blank.find("(", start), "(", ")")
                fn_name = _function_name(_enclosing_function(blank, start, path)[2])
                if _KDF_BENCHMARK.search(code[it[0]:it[1]]) or _KDF_BENCHMARK.search(fn_name) \
                        or _TIMER.search(blank[call_end:call_end + 400]):
                    continue                  # a timing benchmark that calibrates the real count
                if path.endswith(JVM) and _random_password_input(ctx, path, blank, start):
                    continue                  # a random, high-entropy "password" needs no stretching
            msg = f"PBKDF2-HMAC-{prf.upper()} with {n:,} iterations; OWASP's minimum is {floor:,}."
            severity = ""
            if strong or _LEGACY_KDF.search(raw[max(0, start - 300):start]):
                severity = "low"
                msg += (" A stronger derivation exists in this file, so this" if strong else " This") + \
                    " looks like a legacy-decrypt fallback; drop it once old data is migrated."
            elif n >= 100_000:
                severity = "medium"
            hit = _hit_at(ctx, path, code, start, msg, blank)
            hit.severity = severity
            yield hit
    yield from _js_pbkdf2_iterations(ctx)


_DART_LITERAL_SALT = re.compile(r"^\s*(?:const\s+)?(?:utf8\.encode\s*\(\s*r?[\"']|" + _DART_LITERAL_BYTES
                                + r"|\[\s*\d|r?[\"']|SecretKey\s*\(\s*(?:utf8\.encode|const\s*\[|\[))")
_APPLE_LITERAL_SALT = re.compile(r"^\s*&?\s*(?:\"[^\"\n]*\"|Array\s*\(\s*\"|\[\s*(?:0x)?\d|Data\s*\(\s*(?:bytes\s*:\s*)?(?:\"|\[)|"
                                 r"\(\s*\"[^\"\n]*\"\s*as\s+NSString\)|@\")")


def _salt_is_literal(path: str, code: str, blank: str, span: Tuple[int, int]) -> bool:
    expr = code[span[0]:span[1]]
    if path.endswith(JVM):
        if re.match(r"\s*" + _LITERAL_BYTES, expr):
            return not re.match(r"\s*(?:ByteArray\(|new\s+byte\s*\[\s*\d)", expr)
        name = re.match(r"\s*([A-Za-z_]\w*)\s*$", expr)
        return bool(name and _var_is_literal(code, name.group(1), span[0], path, blank))
    if path.endswith(".dart"):
        if _DART_LITERAL_SALT.match(expr):
            return True
        name = re.match(r"\s*([A-Za-z_]\w*)\s*$", expr)
        return bool(name and re.search(r"\b" + re.escape(name.group(1)) + r"\s*=\s*(?:const\s+)?(?:utf8\.encode\s*"
                                       r"\(\s*r?[\"']|" + _DART_LITERAL_BYTES + r"|r?[\"'])", code))
    if _APPLE_LITERAL_SALT.match(expr) or re.match(r"\s*\"[^\"\n]*\"\s*\.\s*(?:bytes|utf8|data)", expr):
        return True
    name = re.match(r"\s*&?\s*([A-Za-z_]\w*)\s*(?:\.bytes|\.utf8)?\s*$", expr)
    return bool(name and re.search(r"\b(?:let|var)\s+" + re.escape(name.group(1)) + r"\s*(?::\s*[\w\[\]]+)?\s*=\s*"
                                   r"(?:\"|Array\s*\(\s*\"|\[\s*(?:0x)?\d|Data\s*\(\s*(?:\"|bytes\s*:\s*\[))", code))


@detector("xpl_fixed_salt")
def fixed_salt(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank, start, _it, salt, _prf in _kdf_calls(ctx):
        if salt is not None and _salt_is_literal(path, code, blank, salt):
            yield _hit_at(ctx, path, code, start, "The password-hashing salt is a fixed value in the code, so "
                                                  "every user's derived key can be attacked at once.", blank, mask=True)
    yield from _js_fixed_salt(ctx)


# ---------------------------------------------------------------------------- XPL-023

RSA_PKCS1: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bCipher\s*\.\s*getInstance\s*\(\s*\"RSA(?:/(?:ECB|NONE)/(?:PKCS1Padding|NoPadding))?\""),
     "RSA encryption with PKCS #1 v1.5 padding (the default for \"RSA\") or none."),
    (re.compile(r"\bENCRYPTION_PADDING_RSA_PKCS1\b"), "A Keystore RSA key that allows PKCS #1 v1.5 encryption."),
    (re.compile(r"\.rsaEncryptionPKCS1\b|\bkSecKeyAlgorithmRSAEncryptionPKCS1\b|\bkSecKeyAlgorithmRSAEncryptionRaw\b|"
                r"\.rsaEncryptionRaw\b"),
     "SecKey RSA encryption with PKCS #1 v1.5 padding or none."),
    (re.compile(r"\bSecKeyEncrypt\s*\([^;\n]*(?:kSecPaddingPKCS1\b|kSecPaddingNone\b|\.PKCS1\b|\.none\b)"),
     "SecKeyEncrypt with PKCS #1 v1.5 padding or none."),
    (re.compile(r"\bPKCS1Encoding\s*\(|\bRSAEncoding\s*\.\s*PKCS1\b"), "Dart RSA encryption with PKCS #1 v1.5 padding."),
]


@detector("xpl_rsa_pkcs1")
def rsa_pkcs1(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("RSA", "PKCS1", "SecKeyEncrypt")):
        seen: Set[int] = set()
        for regex, message in RSA_PKCS1:
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if line not in seen:
                    seen.add(line)
                    yield _lower_if_legacy(ctx, _hit_at(ctx, path, code, m.start(), message, blank))
        if path.endswith(".dart") and "package:encrypt" in code:
            for m in re.finditer(r"\bRSA\s*\(", blank):
                args = code[m.end():bracket_match(blank, m.end() - 1, "(", ")")]
                line = ctx.line_of(code, m.start())
                if "publicKey" in args and "encoding" not in args and line not in seen:
                    seen.add(line)
                    yield _lower_if_legacy(ctx, _hit_at(
                        ctx, path, code, m.start(),
                        "package:encrypt `RSA` defaults to PKCS #1 v1.5 padding; pass `encoding: RSAEncoding.OAEP`.",
                        blank))


# ---------------------------------------------------------------------------- XPL-024

WEAK_SIGNATURE: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\bSignature\s*\.\s*getInstance\s*\(\s*\"((?:SHA1|SHA-1|MD5|MD2|NONE)with\w+)\""), "JCA"),
    (re.compile(r"\.(rsaSignature(?:Message|Digest)(?:PKCS1v15|PSS)SHA1|ecdsaSignature(?:Message|Digest)X962SHA1)\b"),
     "SecKey"),
    (re.compile(r"\b(kSecKeyAlgorithm(?:RSASignature|ECDSASignature)\w*SHA1)\b"), "SecKey"),
    (re.compile(r"\bSigner\s*\(\s*[\"']((?:SHA-1|MD5)/(?:RSA|ECDSA|DET-ECDSA))[\"']|\b(RSASigner)\s*\(\s*SHA1Digest"),
     "PointyCastle"),
]


@detector("xpl_weak_signature")
def weak_signature(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("Signature", "SHA1", "Signer", "DIGEST_SHA1")):
        seen: Set[int] = set()
        for regex, where in WEAK_SIGNATURE:
            for m in regex.finditer(code):
                line = ctx.line_of(code, m.start())
                if line not in seen:
                    seen.add(line)
                    algo = next(g for g in m.groups() if g)
                    yield _hit_at(ctx, path, code, m.start(), f"`{algo}` ({where}) signs with SHA-1, MD5, or no hash.",
                                  blank)
        if path.endswith(JVM) and "PURPOSE_SIGN" in code:
            for m in re.finditer(r"\bDIGEST_SHA1\b", blank):
                window = blank[max(0, m.start() - 800):m.start()]
                window = window[window.rfind("KeyGenParameterSpec"):] if "KeyGenParameterSpec" in window else ""
                line = ctx.line_of(code, m.start())
                if "PURPOSE_SIGN" in window and line not in seen:
                    seen.add(line)
                    yield _hit_at(ctx, path, code, m.start(), "A Keystore signing key that allows SHA-1.", blank)


# ---------------------------------------------------------------------------- XPL-025

_MAC_API = re.compile(r"\bMac\s*\.\s*getInstance\b|\bHMAC\s*<|\bCCHmac\w*\b|\bHmac\s*\(|\bHMac\s*\(|\bhmacSha\w*\b")
_MAC_OPERAND = {"mac", "hmac", "tag", "signature", "sig", "digest", "checksum", "authtag"}
# An operand: a name with up to six member accesses and an optional empty call, starting at a token
# boundary (bounded, so long dotted runs can't make the search quadratic).
_MAC_SIDE = r"(?<![\w.])(\w+(?:\.\w+){0,6}(?:\(\s*\))?)"
MAC_COMPARE = re.compile(
    r"\bArrays\s*\.\s*equals\s*\(\s*" + _MAC_SIDE + r"\s*,\s*" + _MAC_SIDE + r"\s*\)"
    r"|" + _MAC_SIDE + r"\s*\.\s*(?:contentEquals|equals)\s*\(\s*" + _MAC_SIDE + r"\s*\)"
    r"|\blistEquals\s*\(\s*" + _MAC_SIDE + r"\s*,\s*" + _MAC_SIDE + r"\s*\)"
    r"|" + _MAC_SIDE + r"\s*[!=]==?\s*" + _MAC_SIDE
)


# Network or IPC input in the same file, where a remote caller could measure the comparison's timing.
_REMOTE_IO = re.compile(r"\bHttpURLConnection\b|\bHttpsURLConnection\b|\bOkHttp\w*\b|\bokhttp3\b|\bRetrofit\b|"
                        r"\bSocket\b|\bServerSocket\b|\bURLSession\b|\bNSURLConnection\b|\bNWConnection\b|"
                        r"\bIntent\b|\bBinder\b|\bIBinder\b|\bMessenger\b|\bContentProvider\b|\bBroadcastReceiver\b|"
                        r"\bWebSocket\w*\b|\bHttpClient\b|\bhttp\s*\.\s*(?:get|post)\s*\(|\bDio\s*\(|"
                        r"\bMethodChannel\b|\bXPCConnection\b|\bNSXPCConnection\b")


@detector("xpl_mac_compare")
def mac_compare(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("Mac", "HMAC", "Hmac", "hmac")):
        if not _MAC_API.search(blank):
            continue
        seen: Set[int] = set()
        for m in MAC_COMPARE.finditer(blank):
            a, b = [g for g in m.groups() if g][:2]
            if any(x in ("null", "nil", "true", "false", "0") or x.isdigit() for x in (a, b)):
                continue
            if any(re.fullmatch(r"[A-Z_][A-Z0-9_]*", x.rsplit(".", 1)[-1]) for x in (a, b)):
                continue                       # TAG, constants
            words = _identifier_words(a + " " + b)
            if not words & _MAC_OPERAND or words & {"view", "holder", "item", "length", "size", "count", "type",
                                                   "name", "algorithm", "id"}:
                continue
            line = ctx.line_of(code, m.start())
            if line in seen:
                continue
            seen.add(line)
            hit = _hit_at(ctx, path, code, m.start(), "A MAC or signature is compared with an ordinary equality "
                                                     "check, which stops at the first differing byte.", blank)
            if not _REMOTE_IO.search(blank):
                hit.severity = "low"
                hit.message += (" This file does no network or IPC I/O, so an attacker can't time the comparison "
                                "remotely; still use a constant-time compare.")
            yield hit


# ---------------------------------------------------------------------------- XPL-026

_GENERATED_KEY = re.compile(r"\bKeyGenerator\s*\.\s*getInstance\s*\(|\bSymmetricKey\s*\(\s*size\s*:|"
                            r"\bKey\s*\.\s*fromSecureRandom\s*\(|\bAesGcm\s*\.\s*\w+\s*\(\s*\)\s*\.\s*newSecretKey|"
                            r"\bnewSecretKey\s*\(")
_RAW_KEY = re.compile(r"\.\s*(?:encoded|getEncoded\s*\(\s*\))|\bwithUnsafeBytes\b|\bData\s*\(\s*\w*[Kk]ey\b|"
                      r"\bextractBytes\s*\(|\.\s*base64\b|\.\s*bytes\b")
_STORE_SINK = re.compile(r"\bputString\s*\(|\bputBytes\s*\(|\.\s*edit\s*\(|\bedit\s*\{|\bwriteBytes\s*\(|"
                         r"\bwriteText\s*\(|\bopenFileOutput\s*\(|\bdataStore\b|\bUserDefaults\b|"
                         r"\.\s*write\s*\(\s*to\s*:|\bsetString\s*\(|\bFileOutputStream\s*\(")
_KEY_WRAPPED = re.compile(r"AndroidKeyStore|WRAP_MODE|\bwrap\s*\(|SecItemAdd|FlutterSecureStorage|Keychain|"
                          r"\bencrypt\w*\s*\(|\baead\b|\bseal\s*\(")
# EncryptedSharedPreferences, or preferences injected with a qualifier that says so: `@Mode(Encrypted) … SharedPreferences`.
_ENCRYPTED_STORE = re.compile(r"\bEncryptedSharedPreferences\b|@\w+(?:\([^()\n]{0,60})?Encrypted\w*\)?[^;=\n]{0,80}"
                              r"\b(?:SharedPreferences|DataStore)\b")


@detector("xpl_key_beside_data")
def key_beside_data(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _files_with(ctx, CODE, ("KeyGenerator", "SymmetricKey", "fromSecureRandom",
                                                    "newSecretKey")):
        reported: Set[int] = set()
        for m in _GENERATED_KEY.finditer(blank):
            start, end, _head = _enclosing_function(blank, m.start(), path)
            if start in reported or end - start >= len(blank):
                continue
            body, body_code = blank[start:end], code[start:end]
            if (not _RAW_KEY.search(body) or not _STORE_SINK.search(body) or _KEY_WRAPPED.search(body_code)
                    or _ENCRYPTED_STORE.search(blank)):
                continue
            reported.add(start)
            yield _hit_at(ctx, path, code, m.start(), "A key generated in app memory is written to app storage as "
                                                      "raw bytes, next to the data it protects.", blank)


# ---------------------------------------------------------------------------- JS crypto (XPL-004/006/007/008/011/

def _js_context_words(blank: str, idx: int) -> Set[str]:
    """Words of the statement around idx and of the name of the nearest function declared before it."""
    s, e = _line_span(blank, idx)
    words = _identifier_words(blank[s:e])
    head = _last_match(_JS_FUNC_HEAD, blank, max(0, idx - 1500), s)
    if head is not None:
        words |= _identifier_words(next(g for g in head.groups() if g))
    return words


JS_ECB = re.compile(r"\bmode\s*\.\s*ECB\b|(['\"])(?i:aes-(?:128|192|256)-ecb|aes-ecb)\1|(['\"])crypto-js/mode-ecb\2")


def _js_ecb(ctx: Context) -> Iterable[Hit]:
    yield from _js_hits(ctx, ((p, c, b, m.start(), "AES in ECB mode: identical blocks give identical ciphertext.")
                              for p, c, b in _js_crypto_sources(ctx) for m in JS_ECB.finditer(c)))


JS_BROKEN_CIPHER = re.compile(
    r"\b(?:CryptoJS|crypto_?js)\s*\.\s*(DES|TripleDES|RC4|RC4Drop|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(|"
    r"\bcreate(?:De)?[Cc]ipher(?:iv)?\s*\(\s*['\"](des[\w-]*|rc4[\w-]*|rc2[\w-]*|bf[\w-]*|blowfish[\w-]*)['\"]|"
    r"\bcipher\s*\.\s*create(?:De)?[Cc]ipher\s*\(\s*['\"]((?:3DES|DES|RC2)-\w+)['\"]|"
    r"(['\"])crypto-js/(tripledes|rc4|blowfish)\4")


def _js_broken_cipher(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for m in JS_BROKEN_CIPHER.finditer(c):
                algo = next(g for g in (m.group(1), m.group(2), m.group(3), m.group(5)) if g)
                yield p, c, b, m.start(), f"{algo} is a broken or retired cipher."
    yield from _js_hits(ctx, items())


JS_IV_INLINE = re.compile(r"\biv\s*:\s*(?:" + _JS_ENC_PARSE + r"|Buffer\s*\.\s*from\s*\(\s*|forge\s*\.\s*util\s*\."
                          r"createBuffer\s*\(\s*)?(['\"`])[^'\"`\\\n$]{1,200}\1")
JS_IV_ZERO = re.compile(r"\biv\s*:\s*(?:Buffer\s*\.\s*alloc|new\s+Uint8Array)\s*\(\s*\d+\s*\)")
JS_IV_DECL = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$]*(?:iv|IV|Iv|nonce|Nonce|NONCE))\s*(?::\s*[\w.]+\s*)?=\s*"
                        r"(?:" + _JS_ENC_PARSE + r"(['\"`])|Buffer\s*\.\s*(?:from\s*\(\s*(['\"`])|alloc\s*\(\s*\d)|"
                        r"new\s+Uint8Array\s*\(\s*(?:\d|\[)|(['\"`])[^'\"`\n$]{4,})")
JS_CIPHERIV_LITERAL_IV = re.compile(r"\bcreate(?:De)?[Cc]ipheriv\s*\(\s*[^,()]+,\s*[^,]+,\s*(?:Buffer\s*\.\s*"
                                    r"(?:alloc\s*\(\s*\d|from\s*\(\s*['\"`])|['\"`])")


def _js_static_iv(ctx: Context) -> Iterable[Hit]:
    msg = "The IV is a fixed value, so equal messages encrypt to equal ciphertext."

    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for rx in (JS_IV_INLINE, JS_IV_ZERO, JS_CIPHERIV_LITERAL_IV):
                for m in rx.finditer(c):
                    yield p, c, b, m.start(), msg
            used: Optional[Set[str]] = None
            for m in JS_IV_DECL.finditer(c):
                if used is None:              # names passed as an IV anywhere in the file, found once
                    used = set(re.findall(r"\biv\s*:\s*([A-Za-z_$][\w$]*)", b))
                    used |= {a.group(1) for a in re.finditer(r"\bcreate(?:De)?[Cc]ipheriv\s*\([^;()]{0,200}?,[^;()]{0,200}?,"
                                                              r"\s*([A-Za-z_$][\w$]*)", b)}
                    if re.search(r"[{,]\s*iv\s*[,}]", b):
                        used.add("iv")
                if m.group(1) in used:
                    yield p, c, b, m.start(), msg
    yield from _js_hits(ctx, items())


JS_WEAK_HASH = re.compile(r"\b(?:CryptoJS\s*\.\s*)?(MD5|SHA1)\s*\(|\bcreateHash\s*\(\s*['\"](md5|sha1)['\"]|"
                          r"\bmd\s*\.\s*(md5|sha1)\s*\.\s*create\s*\(")


def _js_weak_hash(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            hashers = set(rn.names_from(c, "crypto-js/md5", "crypto-js/sha1")) | {"CryptoJS"}
            for m in JS_WEAK_HASH.finditer(c):
                if m.group(1):
                    recv = re.search(r"([A-Za-z_$][\w$]*)\s*\.\s*$", b[max(0, m.start(1) - 40):m.start(1)])
                    name = recv.group(1) if recv else m.group(1)
                    if name not in hashers and not (recv is None and m.group(1) in hashers):
                        continue
                words = _js_context_words(b, m.start())
                hits = sorted(words & _HASH_SECURITY)
                if hits and not words & _HASH_PROTOCOL:
                    algo = (m.group(1) or m.group(2) or m.group(3)).upper().replace("SHA1", "SHA-1")
                    yield p, c, b, m.start(), f"{algo}, in code that handles `{hits[0]}`."
    yield from _js_hits(ctx, items())


JS_RSA_BITS = re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*(?:\{[^}]{0,200}?\bbits\s*:\s*(\d+)|(\d+))|"
                         r"\bmodulusLength\s*:\s*(\d+)|\bRSA\s*\.\s*generateKeys?\s*\(\s*(\d+)")


def _js_small_key(ctx: Context) -> Iterable[Hit]:
    def items():
        for p, c, b in _js_crypto_sources(ctx):
            for m in JS_RSA_BITS.finditer(c):
                bits = safety.small_int(next(g for g in m.groups() if g))
                if bits is not None and bits < 2048:
                    yield p, c, b, m.start(), f"A {bits}-bit RSA key; use at least 2048 bits (3072 for new keys)."
    yield from _js_hits(ctx, items())


# CryptoJS.PBKDF2(password, salt, { keySize, iterations, hasher }); pbkdf2Sync(password, salt, n, len, digest);
# forge.pkcs5.pbkdf2(password, salt, n, len, md).
JS_PBKDF2 = re.compile(r"\b(?:CryptoJS\s*\.\s*)?PBKDF2\s*\(|\bpbkdf2(?:Sync)?\s*\(")


def _js_kdf_calls(ctx: Context) -> Iterable[Tuple[str, str, str, int, str, Optional[int], str, Optional[str]]]:
    """(path, code, blank, offset, salt text, iterations or None, prf, how the count was set)."""
    deps = rn.package_deps(ctx)
    old_cryptojs = not re.search(r"(?:^|[^\d.])(?:4\.(?:[2-9]|\d\d)|[5-9]\.)", deps.get("crypto-js", ""))
    for p, c, b in _js_crypto_sources(ctx):
        consts = None
        for m in JS_PBKDF2.finditer(b):
            if bracket_match(b, m.end() - 1, "(", ")") - m.end() > 2000:
                continue                      # unclosed, or too long to be one call
            args = rn.call_args(b, m.end() - 1)
            if len(args) < 2:
                continue
            salt = c[args[1][0]:args[1][1]]
            if "PBKDF2" in m.group(0):                        # crypto-js
                opts = c[args[2][0]:args[2][1]] if len(args) > 2 else ""
                it = re.search(r"\biterations\s*:\s*([\w$.]+)", opts)
                hasher = re.search(r"\bhasher\s*:\s*[\w$.]*?(SHA1|SHA256|SHA512|SHA224|SHA384|MD5)\b", opts)
                prf = hasher.group(1).lower() if hasher else ("sha1" if old_cryptojs else "sha256")
                if it is None:
                    yield p, c, b, m.start(), salt, (1 if old_cryptojs else 250_000), prf, "default"
                    continue
                expr = it.group(1)
            else:
                if len(args) < 3:
                    continue
                expr = c[args[2][0]:args[2][1]].strip()
                digest = c[args[4][0]:args[4][1]] if len(args) > 4 else ""
                d = re.search(r"(?i)sha-?(1|256|512)\b", digest)
                prf = "sha" + d.group(1) if d else "sha512"     # unknown: the most lenient floor
            n = safety.small_int(expr.replace("_", ""))
            if n is None and re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
                if consts is None:
                    consts = {d.group(1): d.group(2) for d in
                              re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?=\s*"
                                          r"([\d_]{1,12})\s*[;\n,]", c)}
                n = safety.small_int(consts.get(expr, "").replace("_", ""))
            yield p, c, b, m.start(), salt, n, prf, "explicit"


def _js_pbkdf2_iterations(ctx: Context) -> Iterable[Hit]:
    for p, c, b, at, _salt, n, prf, how in _js_kdf_calls(ctx):
        floor = _PBKDF2_MIN.get(prf, 600_000)
        if n is None or n >= floor:
            continue
        if how == "default" and n == 1:
            msg = ("CryptoJS.PBKDF2 without `iterations` runs a single iteration in crypto-js before 4.2 "
                   f"(CVE-2023-46233); set `iterations` to at least {floor:,}.")
        elif how == "default":
            msg = f"CryptoJS.PBKDF2 without `iterations` runs {n:,}; OWASP's minimum for {prf.upper()} is {floor:,}."
        else:
            msg = f"PBKDF2-HMAC-{prf.upper()} with {n:,} iterations; OWASP's minimum is {floor:,}."
        hit = _hit_at(ctx, p, c, at, msg, b)
        if n >= 100_000:
            hit.severity = "medium"
        yield hit


_JS_LITERAL_VALUE = r"(?:" + _JS_ENC_PARSE + r"|Buffer\s*\.\s*from\s*\(\s*)?['\"`][^'\"`$\n]*['\"`]"
_JS_LITERAL_DECL = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w.]+\s*)?=\s*" + _JS_LITERAL_VALUE)


def _js_fixed_salt(ctx: Context) -> Iterable[Hit]:
    literal_names: Dict[str, Set[str]] = {}       # path -> names declared as a literal, found once per file
    for p, c, b, at, salt, _n, _prf, _how in _js_kdf_calls(ctx):
        s = salt.strip()
        literal = bool(re.match(_JS_LITERAL_VALUE, s))
        if not literal and re.fullmatch(r"[A-Za-z_$][\w$]*", s):
            if p not in literal_names:
                literal_names[p] = {d.group(1) for d in _JS_LITERAL_DECL.finditer(c)}
            literal = s in literal_names[p]
        if literal:
            yield _hit_at(ctx, p, c, at, "The password-hashing salt is a fixed value in the code, so every user's "
                                         "derived key can be attacked at once.", b, mask=True)
