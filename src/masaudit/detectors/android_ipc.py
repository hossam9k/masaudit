# SPDX-License-Identifier: Apache-2.0
"""Android rules: exported components, intents, providers, deep links, and data from other apps."""

from __future__ import annotations

import bisect
import re
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from masaudit.context import Context, Hit, detector
from masaudit.detectors import rn_expo
from masaudit.detectors.android_code import (
    CODE_SUFFIXES, _NOT_METHODS, _args, _camel, _function_at, _is_import, _match, _sites, _string_constants,
)
from masaudit.detectors.android_modules import _modules
from masaudit.detectors.android_project import (
    _ack, _app_id_prefixes, _class_index, _code_files, _code_files_any, _declared_permissions, _exposed, _hit,
    _managed_expo, _manifests, _permission_strength, _res_xml, _sdk_value, _simple,
)
from masaudit.model import Rule
from masaudit.parsers import manifest, xmlsafe
from masaudit.parsers.xmlsafe import Element
from masaudit.textscan import text_memo


# ---------------------------------------------------------------------------- project model: identity, SDK

_GENERIC_LABELS = {"com", "org", "net", "io", "de", "app", "apps", "android", "mobile", "client", "www", "debug",
                   "release", "beta", "dev", "co", "uk", "us", "eu", "me", "ai", "main", "core"}


def _identity_tokens(ctx: Context) -> Set[str]:
    """Words that name the app's own domain: from applicationId, namespace and manifest package."""
    def compute() -> Set[str]:
        ids: List[str] = []
        for m in _modules(ctx).values():
            if m.kind == "app":
                ids += m.ids
        for _path, root in _manifests(ctx):
            if root.get("package") and not manifest.is_placeholder(root.get("package")):
                ids.append(root.get("package") or "")
        out: Set[str] = set()
        for i in ids:
            for tok in i.lower().split("."):
                if len(tok) >= 3 and tok not in _GENERIC_LABELS:
                    out.add(tok)
        return out
    return ctx.memo("identity", compute)


# ---------------------------------------------------------------------------- components and IPC

_FRAMEWORK_ACTION = re.compile(r"^(?:android\.|androidx\.|com\.google\.android\.gms\.|com\.google\.android\.c2dm\.)")
# Broadcasts only the system can send (frameworks/base core/res AndroidManifest <protected-broadcast>).
_PROTECTED_BROADCASTS = frozenset({f"android.intent.action.{a}" for a in (
    "BOOT_COMPLETED LOCKED_BOOT_COMPLETED MY_PACKAGE_REPLACED MY_PACKAGE_SUSPENDED MY_PACKAGE_UNSUSPENDED "
    "ACTION_POWER_CONNECTED ACTION_POWER_DISCONNECTED BATTERY_LOW BATTERY_OKAY BATTERY_CHANGED DEVICE_STORAGE_LOW "
    "DEVICE_STORAGE_OK TIMEZONE_CHANGED TIME_SET DATE_CHANGED LOCALE_CHANGED ACTION_SHUTDOWN REBOOT USER_PRESENT "
    "SCREEN_ON SCREEN_OFF PACKAGE_ADDED PACKAGE_REMOVED PACKAGE_REPLACED PACKAGE_FULLY_REMOVED PACKAGE_CHANGED "
    "PACKAGE_DATA_CLEARED PACKAGES_SUSPENDED PACKAGES_UNSUSPENDED DOWNLOAD_COMPLETE DOWNLOAD_NOTIFICATION_CLICKED "
    "AIRPLANE_MODE NEW_OUTGOING_CALL TIME_TICK UID_REMOVED USER_UNLOCKED CONFIGURATION_CHANGED "
    "APPLICATION_RESTRICTIONS_CHANGED DREAMING_STARTED DREAMING_STOPPED HEADSET_PLUG MEDIA_MOUNTED "
    "MEDIA_UNMOUNTED MEDIA_REMOVED MEDIA_EJECT MEDIA_SCANNER_FINISHED PHONE_STATE PROXY_CHANGE "
    "EXTERNAL_APPLICATIONS_AVAILABLE EXTERNAL_APPLICATIONS_UNAVAILABLE").split()} | {
    "android.net.conn.CONNECTIVITY_CHANGE", "android.net.wifi.STATE_CHANGE", "android.net.wifi.WIFI_STATE_CHANGED",
    "android.net.wifi.SCAN_RESULTS", "android.app.action.NOTIFICATION_CHANNEL_BLOCK_STATE_CHANGED",
    "android.app.action.NOTIFICATION_CHANNEL_GROUP_BLOCK_STATE_CHANGED", "android.app.action.APP_BLOCK_STATE_CHANGED",
    "android.app.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED", "android.app.action.DEVICE_ADMIN_ENABLED",
    "android.app.action.INTERRUPTION_FILTER_CHANGED", "android.app.action.NEXT_ALARM_CLOCK_CHANGED",
    "android.appwidget.action.APPWIDGET_ENABLED", "android.appwidget.action.APPWIDGET_DISABLED",
    "android.appwidget.action.APPWIDGET_DELETED", "android.appwidget.action.APPWIDGET_UPDATE_OPTIONS",
    "android.appwidget.action.APPWIDGET_RESTORED", "android.nfc.action.ADAPTER_STATE_CHANGED",
    "android.bluetooth.adapter.action.STATE_CHANGED",
    "android.bluetooth.device.action.ACL_CONNECTED", "android.bluetooth.device.action.ACL_DISCONNECTED",
    "android.media.AUDIO_BECOMING_NOISY", "android.os.action.POWER_SAVE_MODE_CHANGED",
    "android.os.action.DEVICE_IDLE_MODE_CHANGED", "android.hardware.usb.action.USB_STATE",
    "android.provider.action.DEFAULT_SMS_PACKAGE_CHANGED"})
# Receivers whose job is to take these from other apps (media buttons, launcher widgets), and vendor boot
# broadcasts that stand in for BOOT_COMPLETED on some devices.
_RECEIVER_PUBLIC = frozenset({"android.intent.action.MEDIA_BUTTON", "android.appwidget.action.APPWIDGET_UPDATE",
                              "android.intent.action.QUICKBOOT_POWERON", "com.htc.intent.action.QUICKBOOT_POWERON"})
# Cross-app protocols whose actions other apps are meant to send: Autocrypt, PanicKit, UnifiedPush (the
# distributor app delivers messages; the registration token authenticates them).
_PUBLIC_INTEROP = frozenset({"org.autocrypt.PEER_ACTION", "info.guardianproject.panic.action.TRIGGER"})
_PUBLIC_INTEROP_PREFIX = ("org.unifiedpush.android.connector.",)
# Custom receiver actions that only refresh what a widget, media session or poll shows.
_LOW_IMPACT_ACTION = re.compile(r"(?i)widget|media|playback|player|poll")
# A provider that checks who is calling, in code.
_CALLER_CHECK = re.compile(r"\bgetCallingPackage\s*\(|\bcallingPackage\b|\bBinder\s*\.\s*getCallingUid\s*\(|"
                           r"\bcheckCallingPermission\s*\(|\benforceCalling\w*Permission\s*\(|\bgetCallingActivity\s*\(|"
                           r"\bcheckCallingOrSelfPermission\s*\(")
_STD_SCHEMES = {"http", "https", "content", "file", "mailto", "tel", "sms", "smsto", "mms", "mmsto", "geo", "market",
                "data", "about", "rtsp", "ftp"}
_SMS_RECEIVED = "android.provider.Telephony.SMS_RECEIVED"


# Wear OS opens a complication's or watch face's settings screen through its own app-specific action; the
# category marks that contract, and the system needs the activity exported.
_SYSTEM_CONFIG_CATEGORIES = frozenset({
    "android.support.wearable.complications.category.PROVIDER_CONFIG",
    "androidx.wear.watchface.complications.category.PROVIDER_CONFIG",
    "com.google.android.wearable.watchface.category.WEARABLE_CONFIGURATION",
    "com.google.android.wearable.watchface.category.COMPANION_CONFIGURATION",
})


def _private_surface(c: Element) -> Tuple[List[str], bool]:
    """Why an exported component exposes something app-specific, or [] if it only serves public
    platform contracts (share target, widget, media session, launcher shortcut, sync adapter ...).
    The flag is True when the only reason is a custom action of lower impact: one next to public
    intent filters, or a receiver's widget, media or poll action."""
    filters = manifest.intent_filters(c)
    if not filters:
        return ["it has no intent filter, so any app can start it by its class name"], False
    out: List[str] = []
    public = False
    for f in filters:
        acts, cats = manifest.names(f, "action"), manifest.names(f, "category")
        if c.tag == "receiver":
            custom = [a for a in acts if a and a not in _PROTECTED_BROADCASTS and a not in _RECEIVER_PUBLIC
                      and not a.startswith("android.appwidget.action.")]
        else:
            custom = [a for a in acts if a and not _FRAMEWORK_ACTION.match(a)]
        custom = [a for a in custom if a not in _PUBLIC_INTEROP and not a.startswith(_PUBLIC_INTEROP_PREFIX)]
        if _SYSTEM_CONFIG_CATEGORIES.intersection(cats):
            custom = []                       # the watch's system UI opens it by this filter, by design
        if len(custom) < len([a for a in acts if a]):
            public = True
        out += custom
        if c.tag in ("activity", "activity-alias") and "android.intent.action.VIEW" in acts \
                and "android.intent.category.BROWSABLE" not in cats:
            data = manifest.data_attrs(f)
            schemes = {(d.get("android:scheme") or "").lower() for d in data} - {""}
            private = sorted(s for s in schemes if s not in _STD_SCHEMES and not s.startswith(("@", "$")))
            if private and not any(d.get("android:mimeType") for d in data):
                out.append(f"VIEW intents for the private scheme {', '.join(p + ':' for p in private)}")
    if c.tag == "service" and public:
        # A service serving a public contract (MediaBrowserService, MediaSessionService ...) is already
        # reachable by its component name; an extra custom action adds no surface.
        return [], False
    reasons = []
    actions = [a for a in out if not a.startswith("VIEW intents")]
    if actions:
        shown = ", ".join(sorted(set(actions))[:3]) + (", ..." if len(set(actions)) > 3 else "")
        reasons.append(f"accepts the app-specific action{'s' if len(set(actions)) > 1 else ''} {shown}"
                       + (" next to its public intent filters" if public else ""))
    views = [a for a in out if a.startswith("VIEW intents")]
    reasons += views
    low = bool(actions) and not views and (
        public or (c.tag == "receiver" and all(_LOW_IMPACT_ACTION.search(a) for a in actions)))
    return reasons, low


def _launcher_targets(root: Element) -> Set[str]:
    out: Set[str] = set()
    for a in manifest.components(root, ("activity-alias",)):
        if manifest.is_launcher(a) and a.get("android:targetActivity"):
            out.add(_simple(a.get("android:targetActivity") or ""))
    return out


_LINT_EXPORTED = {"service": "ExportedService", "receiver": "ExportedReceiver", "provider": "ExportedContentProvider",
                  "activity": "ExportedActivity", "activity-alias": "ExportedActivity"}


def _never_declared(ctx: Context, perm: str, declared: Dict[str, str]) -> bool:
    """A permission in the app's own namespace that no manifest declares, such as one with a typo: another app can
    declare it and hold it. One from a library or another company may be declared there."""
    own = next((i for i in ["${applicationId}", "${packageName}"] + _app_id_prefixes(ctx) if perm.startswith(i + ".")), "")
    name = perm[len(own):]
    return bool(own) and "${" not in name and name != ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" \
        and not any(d.endswith(name) for d in declared)


@detector("android_exported")
def exported_components(ctx: Context, rule: Rule) -> Iterable[Hit]:
    declared = _declared_permissions(ctx)
    _subs, sup_of, _files = _class_index(ctx)
    for path, root in _manifests(ctx):
        launcher_targets = _launcher_targets(root)
        app_perm = next((a.get("android:permission") for a in manifest.applications(root)
                         if a.get("android:permission")), None)
        for c in manifest.components(root):
            name = c.get("android:name") or c.tag
            exported = c.get("android:exported")
            if name in _SYSTEM_EXPORTED:
                continue              # a library component the system has to reach (output switcher)
            if manifest.is_placeholder(exported):
                ctx.note_unknown(f"{path}: {name} sets android:exported from a placeholder.")
                continue
            sms = False
            severity = ""
            if c.tag == "provider":
                if not xmlsafe.is_true(exported):
                    continue
                if any(ch.tag == "path-permission" for ch in c.children):
                    continue
                chain: List[str] = []
                k = _simple(name)
                while k in sup_of and len(chain) < 6:
                    k = sup_of[k]
                    chain.append(k)
                if "SliceProvider" in chain:
                    continue          # the slice framework enforces its own grant checks
                perm_attrs = [c.get(a) for a in ("android:permission", "android:readPermission",
                                                 "android:writePermission") if c.get(a)]
                why = ["any app can read or change its data"]
                if any(_CALLER_CHECK.search(ctx.code(p, False) or "") for p in _files.get(_simple(name), [])):
                    why = ["its code checks the calling app, so verify that check covers every operation"]
                    severity = "low"
            else:
                filters = manifest.intent_filters(c)
                is_exported = xmlsafe.is_true(exported) if exported is not None else bool(filters)
                if not is_exported:
                    continue
                if c.tag in ("activity", "activity-alias") and (
                        manifest.is_launcher(c) or manifest.is_browsable_only(c)
                        or (c.tag == "activity" and _simple(name) in launcher_targets)):
                    continue
                perm_attrs = [c.get("android:permission")] if c.get("android:permission") else []
                sms = c.tag == "receiver" and any(_SMS_RECEIVED in manifest.names(f, "action") for f in filters)
                why, low = _private_surface(c)
                if not why:
                    continue          # it only serves public platform contracts
                if low and not sms:
                    severity = "medium"
            if not perm_attrs and app_perm:
                perm_attrs = [app_perm]
            ack = _ack(ctx, path, c, _LINT_EXPORTED[c.tag])
            if perm_attrs:
                strengths = set()
                for perm in perm_attrs:
                    if _never_declared(ctx, (perm or "").strip(), declared):
                        strengths.add("undeclared")
                    elif manifest.is_placeholder(perm):
                        strengths.add("unknown")
                    else:
                        strengths.add(_permission_strength((perm or "").strip(), declared))
                if not strengths <= {"weak", "undeclared"}:
                    continue
                msg = f"{name} is exported and protected only by a permission any app can request."
                if "undeclared" in strengths:
                    severity = "medium"       # the other app has to declare the permission first
                    msg = (f"{name} is exported, and no manifest declares the permission that protects it "
                           f"({perm_attrs[0]}). Another app can declare that name itself, and then use {name}.")
            elif sms:
                msg = (f"The receiver {name} handles SMS_RECEIVED without android:permission="
                       "\"android.permission.BROADCAST_SMS\", so any app can send it fake text messages.")
            else:
                how = "exported" if exported is not None else "exported (it has an intent filter)"
                msg = f"The {c.tag} {name} is {how} with no permission: " + "; ".join(why) + "."
            yield _hit(ctx, path, c.line, msg, ack=ack, severity=severity)


# Library components that must be exported for the system to reach them.
_SYSTEM_EXPORTED = frozenset({
    "androidx.mediarouter.media.MediaTransferReceiver",     # the system output switcher
})


def _referenced_xml(ctx: Context, meta_name: str) -> Set[str]:
    out: Set[str] = set()
    for _path, root in _manifests(ctx):
        for c in manifest.components(root, ("provider",)):
            for md in c.children:
                if md.tag == "meta-data" and md.get("android:name") == meta_name:
                    res = (md.get("android:resource") or "").strip()
                    if res.startswith("@xml/"):
                        out.add(res[5:])
    return out


_EXTERNAL_PATHS = {"external-path", "external-cache-path", "external-media-path", "external-files-path"}


@detector("android_file_provider_paths")
def file_provider_paths(ctx: Context, rule: Rule) -> Iterable[Hit]:
    referenced = _referenced_xml(ctx, "android.support.FILE_PROVIDER_PATHS")
    for path, root in _res_xml(ctx, "paths"):
        if referenced and path.rsplit("/", 1)[-1][:-4] not in referenced:
            continue
        for el in root.children:
            raw = el.get("path") or ""
            p = re.sub(r"^(?:\./?|/+)", "", raw.strip()).rstrip("/")
            p = "" if p == "." else p
            if el.tag == "root-path":
                if re.match(r"(?:storage|sdcard|mnt)(?:/|$)", p):
                    yield _hit(ctx, path, el.line, f"<root-path path=\"{raw}\"> shares /{p} and every file under it "
                                                   "(lower impact: shared storage isn't private to the app).",
                               severity="medium")
                elif p:
                    yield _hit(ctx, path, el.line, f"<root-path path=\"{raw}\"> shares /{p} and every file under it.")
                else:
                    yield _hit(ctx, path, el.line, "<root-path> shares the whole device filesystem.")
            elif p == "" and el.tag in _EXTERNAL_PATHS:
                yield _hit(ctx, path, el.line,
                           f"<{el.tag} path=\"{raw}\"> shares an entire external storage directory (lower impact: "
                           "files there aren't private to the app).", severity="low")
            elif p == "" and el.tag in ("files-path", "cache-path"):
                yield _hit(ctx, path, el.line,
                           f"<{el.tag} path=\"{raw}\"> shares the app's whole private {el.tag[:-5]} directory. "
                           "Another app reads a file there only with a link this app grants, so it takes a second "
                           "mistake to reach the wrong one.", severity="medium")


_START = re.compile(r"\b(?:startActivit(?:y|yForResult|ies)|startService|startForegroundService|sendBroadcast"
                    r"|bindService)\s*\(")
_PARCEL = re.compile(r"getParcelableExtra|getParcelable\s*\(")
_APP_BUNDLE = re.compile(r"requireArguments\s*\(|\bgetArguments\s*\(|\barguments\b|savedInstanceState")
_INTENT_ASSIGN = re.compile(
    r"(?P<decl>(?:\bval|\bvar|\bfinal\s+Intent|\bIntent)\s+(?P<name>\w+)\s*(?::\s*Intent\??)?)\s*=\s*(?P<rhs>[^;\n]*)")


@detector("android_intent_redirect")
def intent_redirect(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "getParcelable"):
        if "IntentSanitizer" in blank:
            continue
        installer = "EXTRA_STATUS" in blank and "PackageInstaller" in blank
        nested: Set[str] = set()
        for m in _INTENT_ASSIGN.finditer(blank):
            rhs = code[m.start("rhs"):m.end("rhs")]
            typed = "Intent" in m.group("decl") or re.search(r"Intent::class|<Intent>|\(Intent\)|as\??\s+Intent", rhs)
            if _PARCEL.search(rhs) and typed and not _APP_BUNDLE.search(rhs):
                if installer and "EXTRA_INTENT" in rhs:
                    continue      # PackageInstaller's STATUS_PENDING_USER_ACTION confirmation intent
                nested.add(m.group("name"))
        for m in _sites(_START.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if not spans:
                continue
            first = blank[spans[0][0]:spans[0][1]]
            first_code = code[spans[0][0]:spans[0][1]]
            name = re.fullmatch(r"\s*(\w+)\s*(?:!!)?\s*", first)
            direct = _PARCEL.search(first) and not _APP_BUNDLE.search(first_code) and not (
                installer and "EXTRA_INTENT" in first_code)
            if direct or (name and name.group(1) in nested):
                if not _exposed(ctx, path, blank, m.start(), "an Intent from another Intent's extras is started"):
                    continue
                line = ctx.line_of(blank, m.start())
                yield _hit(ctx, path, line, "An Intent taken from another Intent's extras is started as this app.")


_WEB_SCHEMES = {"http", "https"}
_TWO_LEVEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
                       "co.in", "co.za", "com.br", "com.mx", "com.tr", "com.sg", "com.cn", "com.hk", "com.tw",
                       "com.eg", "com.sa", "com.ar", "co.kr", "co.id", "com.my", "com.ng", "com.pk", "co.il",
                       "com.ua", "com.pl", "co.th", "com.vn", "com.ph", "co.ke", "com.co", "com.pe"}


def _registrable_label(host: str) -> str:
    labels = [x for x in host.lower().lstrip("*.").split(".") if x]
    if len(labels) < 2:
        return labels[0] if labels else ""
    if ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES and len(labels) >= 3:
        return labels[-3]
    return labels[-2]


def _own_host(host: str, tokens: Set[str]) -> bool:
    label = _registrable_label(host)
    if not label:
        return False
    return any(label == t or (len(t) >= 4 and (t in label or label in t)) for t in tokens)


@detector("android_app_links")
def app_links(ctx: Context, rule: Rule) -> Iterable[Hit]:
    tokens = _identity_tokens(ctx)
    for path, root in _manifests(ctx):
        for c in manifest.components(root, ("activity", "activity-alias")):
            for f in manifest.intent_filters(c):
                if ("android.intent.action.VIEW" not in manifest.names(f, "action")
                        or "android.intent.category.BROWSABLE" not in manifest.names(f, "category")):
                    continue
                data = manifest.data_attrs(f)
                values = [d.get(k) for d in data for k in ("android:scheme", "android:host")]
                auto = f.get("android:autoVerify")
                if any(manifest.is_placeholder(v) for v in values + [auto]):
                    ctx.note_unknown(f"{path}: an App Link intent filter uses a placeholder.")
                    continue
                schemes = {(d.get("android:scheme") or "").lower() for d in data}
                hosts = [d.get("android:host") or "" for d in data if d.get("android:host")]
                if not (schemes & _WEB_SCHEMES and hosts) or xmlsafe.is_true(auto):
                    continue
                own = [h for h in hosts if _own_host(h, tokens)] if tokens else hosts
                if not own:
                    ctx.note_unknown(f"{path}:{f.line}: {c.get('android:name')} handles web links for "
                                     f"{', '.join(hosts[:3])}{', ...' if len(hosts) > 3 else ''} without verification; "
                                     "that's expected if the app doesn't own these domains.")
                    continue
                yield _hit(ctx, path, f.line,
                           f"Web links for {', '.join(own)} open {c.get('android:name')} without "
                           "android:autoVerify, so another app can claim them.",
                           ack=_ack(ctx, path, f, "AppLinksAutoVerify", "AppLinkUrlError"))
    expo = _managed_expo(ctx)
    if expo is not None:
        yield from _expo_app_links(ctx, expo)


def _listed(value: object) -> list:
    """An intent filter field, which Expo takes as one value or a list of them."""
    return value if isinstance(value, list) else [value]


def _expo_app_links(ctx: Context, expo: rn_expo.ExpoApp) -> Iterator[Hit]:
    """expo.android.intentFilters: prebuild adds each one to the main activity."""
    filters = expo.get("android", "intentFilters")
    if not isinstance(filters, list):
        return
    package = expo.get("android", "package")
    tokens = {t for t in package.lower().split(".") if len(t) >= 3 and t not in _GENERIC_LABELS} \
        if isinstance(package, str) else set()
    for i, f in enumerate(filters):
        if not isinstance(f, dict):
            continue
        actions = _listed(f.get("action"))
        categories = _listed(f.get("category"))
        if not any(a in ("VIEW", "android.intent.action.VIEW") for a in actions) or \
                not any(c in ("BROWSABLE", "android.intent.category.BROWSABLE") for c in categories):
            continue
        data = [d for d in _listed(f.get("data")) if isinstance(d, dict)]
        schemes = {str(d.get("scheme", "")).lower() for d in data}
        hosts = [str(d["host"]) for d in data if isinstance(d.get("host"), str) and d.get("host")]
        if not (schemes & _WEB_SCHEMES and hosts) or f.get("autoVerify") is True:
            continue
        own = [h for h in hosts if _own_host(h, tokens)] if tokens else hosts
        if not own:
            ctx.note_unknown(f"{expo.path}: intent filter {i + 1} handles web links for {', '.join(hosts[:3])} "
                             "without verification; that's expected if the app doesn't own these domains.")
            continue
        line = expo.line("android", "intentFilters", "host")
        for h in own[:1]:
            m = re.search(r"[\"']host[\"']?\s*:\s*[\"']" + re.escape(h) + r"[\"']", expo.text)
            if m:
                line = expo.text.count("\n", 0, m.start()) + 1
        yield _hit(ctx, expo.path, line, f"Web links for {', '.join(own)} open the app without autoVerify in "
                                         "android.intentFilters, so another app can claim them.")


# ---------------------------------------------------------------------------- PendingIntent and intents

_PI_CALL = re.compile(r"\bPendingIntent(?:Compat)?\s*\.\s*get(?:Activity|Activities|Broadcast|Service|ForegroundService)"
                      r"\s*\(")
_FLAG_MUTABLE = re.compile(r"\bFLAG_MUTABLE\b|\bFLAG_ALLOW_UNSAFE_IMPLICIT_INTENT\b")
_NEW_INTENT = re.compile(r"(?:\bnew\s+)?(?<![\w.])Intent\s*\(")
_EXPLICIT_CALL = r"(?:setPackage|setComponent|setClass|setClassName|setSelector)\s*\(|(?:\bpackage|`package`|\bcomponent)\s*="


_CONTEXT_ARG = re.compile(r"this(?:@\w+)?|(?:\w+\.)?(?:\w*[cC]ontext|\w*[aA]ctivity)(?:\(\))?")


def _intent_kind(ctx: Context, code: str, blank: str, open_paren: int) -> Tuple[str, Optional[str]]:
    """("explicit" | "implicit" | "unknown", action) for the `Intent(` whose "(" is at open_paren."""
    spans = _args(blank, open_paren)
    if not spans:
        return "unknown", None          # Intent(): decided later by setAction / setComponent
    texts = [code[s:e].strip() for s, e in spans]
    if len(texts) >= 2 and re.search(r"::class\.java|\.class\b|::class\b|javaClass", " ".join(texts[1:])):
        return "explicit", None
    if len(texts) == 2 and _CONTEXT_ARG.fullmatch(texts[0]):
        return "explicit", None         # Intent(context, widgetClass): the only two-argument form with a Context
    first = texts[0]
    lit = re.fullmatch(r"\"([^\"\\\n]*)\"", first)
    if lit:
        return "implicit", lit.group(1)
    const = re.fullmatch(r"(?:[\w.]+\.)?([A-Z][A-Z0-9_]*)", first)
    if const:
        if re.match(r"(?:Intent|Settings|MediaStore|Telephony|DocumentsContract)\.", first) or \
                first.startswith(("android.", "Intent.")):
            return "implicit", "android." + const.group(1)
        return "implicit", _string_constants(ctx).get(const.group(1))
    return "unknown", None


def _intent_vars(ctx: Context, code: str, blank: str, lo: int, hi: int) -> Dict[str, Tuple[int, str, Optional[str]]]:
    """Intent variables built in [lo, hi): name -> (offset, kind, action), with setPackage/setComponent and
    setAction applied. Once per file and range: every send and PendingIntent in a function asks again."""
    return text_memo(blank, ("intent_vars", lo, hi), lambda: _intent_vars_in(ctx, code, blank, lo, hi))


def _explicit_use(blank: str, name: str, start: int, end: int) -> bool:
    """Does blank[start:end] (with `start` right after a `(`) hold a call that makes intent `name` explicit
    (the _EXPLICIT_CALL pattern after `name.`)? Answered from the file's matches: the pattern has no anchor
    at its end, its leading word boundary sees the same non-word `(` at `start` that a slice start would,
    and two matches can't overlap (inside one, only the call word starts a word, and no `.` follows it),
    so the slice holds a match exactly when a match of the whole text lies inside it."""
    spans = text_memo(blank, ("explicit_use", name), lambda: [
        (u.start(), u.end()) for u in re.finditer(r"\b" + re.escape(name) + r"\s*\.\s*(?:" + _EXPLICIT_CALL + ")",
                                                  blank)])
    k = bisect.bisect_left(spans, (start, -1))
    return k < len(spans) and spans[k][1] <= end


def _intent_vars_in(ctx: Context, code: str, blank: str, lo: int, hi: int) -> Dict[str, Tuple[int, str, Optional[str]]]:
    out: Dict[str, Tuple[int, str, Optional[str]]] = {}
    rx = re.compile(r"(?:\b(?:val|var)\s+(\w+)\s*(?::\s*Intent\??)?|\bIntent\s+(\w+))\s*=\s*(?:new\s+)?Intent\s*\(")
    for m in rx.finditer(blank, lo, hi):
        name = m.group(1) or m.group(2)
        kind, action = _intent_kind(ctx, code, blank, m.end() - 1)
        close = _match(blank, m.end() - 1, "(", ")")
        after = blank[close + 1:close + 400]
        am = re.match(r"\s*\.\s*(?:apply|also)\s*\{", after)
        body = ""
        if am:
            bstart = close + 1 + am.end() - 1
            body_c = code[bstart:_match(blank, bstart, "{", "}")]
            body = body_c
        else:
            # calls chained on the constructor: Intent("x").setPackage(packageName)
            chain = re.match(r"(?:\s*\.\s*\w+\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\))+", after)
            body = chain.group(0) if chain else ""
        if re.search(_EXPLICIT_CALL, body) or _explicit_use(blank, name, m.end(), hi):
            kind = "explicit"
        if kind == "unknown":
            action_rx = re.compile(r"(?:\b" + re.escape(name) + r"\s*\.\s*)?(?:setAction\s*\(\s*|\baction\s*=\s*)"
                                   r"(\"[^\"\n]*\"|[\w.]+)")
            if body:
                sa = action_rx.search(body)
            else:
                # Searching code[m.end():hi] in place (the `\b` at m.end() sees the `(` before it, a non-word
                # character as a slice start is); every match contains "setAction" or "action", so without one
                # in the range there is nothing to search.
                at = text_memo(code, ("action_at",), lambda: [(a.start(), a.end())
                                                              for a in re.finditer("setAction|action", code)])
                k = bisect.bisect_left(at, (m.end(), -1))
                sa = action_rx.search(code, m.end(), hi) if k < len(at) and at[k][1] <= hi else None
            if sa:
                v = sa.group(1)
                kind = "implicit"
                action = v.strip('"') if v.startswith('"') else _string_constants(ctx).get(v.rsplit(".", 1)[-1], v)
        out[name] = (m.start(), kind, action)
    return out


def _pi_intent_kind(ctx: Context, code: str, blank: str, spans: List[Tuple[int, int]], idx: int) -> str:
    """"explicit" | "implicit" | "unknown": the Intent a PendingIntent.get*( call (args `spans`) wraps."""
    arg = code[spans[2][0]:spans[2][1]].strip()
    arg_b = blank[spans[2][0]:spans[2][1]]
    im = _NEW_INTENT.search(arg_b)
    if im and im.start() < 4:
        kind, _a = _intent_kind(ctx, code, blank, spans[2][0] + im.end() - 1)
        return "explicit" if re.search(_EXPLICIT_CALL, arg) else kind
    nm = re.fullmatch(r"(\w+)(?:!!)?", arg)
    if nm:
        lo, hi, _fn = _function_at(blank, idx)
        return _intent_vars(ctx, code, blank, lo, hi).get(nm.group(1), (0, "unknown", None))[1]
    return "unknown"


# Flags written out as constants and numbers (`PendingIntent.FLAG_UPDATE_CURRENT or Intent.FLAG_X`, `0`), so
# masaudit can tell that neither FLAG_IMMUTABLE nor FLAG_MUTABLE is among them.
_LITERAL_FLAGS = re.compile(r"\s*(?:(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]*|\d+)(?:\s*(?:\bor\b|\|)\s*"
                            r"(?:(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]*|\d+))*\s*")


@detector("android_pending_intent_mutable")
def pending_intent_mutable(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "FLAG_"):
        if not _FLAG_MUTABLE.search(blank):
            continue
        for m in _sites(_FLAG_MUTABLE.finditer(blank)):
            if _is_import(blank, m.start()):
                continue
            call = None
            for c in _PI_CALL.finditer(blank, max(0, m.start() - 1500), m.start()):
                if _match(blank, c.end() - 1, "(", ")") > m.start():
                    call = c
            line = ctx.line_of(blank, m.start())
            if call is None:
                continue          # a flags helper; the PendingIntent that uses it is checked where it's built
            spans = _args(blank, call.end() - 1)
            if len(spans) < 3:
                continue
            kind = _pi_intent_kind(ctx, code, blank, spans, m.start())
            if kind == "implicit":
                yield _hit(ctx, path, line,
                           "A mutable PendingIntent wraps an implicit Intent, so the app that receives it can "
                           "redirect it and act with this app's identity.")
            elif kind == "unknown":
                ctx.note_unknown(f"{path}:{line}: a mutable PendingIntent wraps an Intent masaudit can't resolve; "
                                 "confirm it names a component or package.")
    # No mutability flag at all: before Android 12 (API 31) such a PendingIntent is mutable.
    min_sdk = None
    for path, code, blank in _code_files(ctx, "PendingIntent"):
        for c in _sites(_PI_CALL.finditer(blank)):
            spans = _args(blank, c.end() - 1)
            if len(spans) < 4 or "Compat" in c.group(0):
                continue          # PendingIntentCompat sets the mutability flag from its isMutable argument
            flags = blank[spans[3][0]:spans[3][1]]
            if re.fullmatch(r"\s*[A-Z]\w*\s*", flags):      # a constant of this file: judge what it holds
                held = re.search(r"\b" + flags.strip() + r"\s*(?::\s*Int\s*)?=\s*([^\n;]+)", blank)
                flags = held.group(1) if held else flags
            if not _LITERAL_FLAGS.fullmatch(flags) or "IMMUTABLE" in flags or _FLAG_MUTABLE.search(flags):
                continue          # a flags variable or helper, or a flag that sets mutability
            if _pi_intent_kind(ctx, code, blank, spans, c.start()) != "implicit":
                continue
            if min_sdk is None:
                min_sdk = _sdk_value(ctx, "minSdk") or 0
            if min_sdk >= 31:
                continue
            yield _hit(ctx, path, ctx.line_of(blank, c.start()),
                       "This PendingIntent wraps an implicit Intent and sets no FLAG_IMMUTABLE, so on Android 11 and "
                       "lower it is mutable: the app that receives it can redirect it and act with this app's "
                       "identity.")


_SEND = re.compile(r"\b(?:startActivit(?:y|yForResult)|startService|startForegroundService|sendBroadcast"
                   r"|sendOrderedBroadcast|sendBroadcastAsUser)\s*\(")
_SENSITIVE_EXTRA = re.compile(r"(?i)token|password|passwd|secret|session_?id|sessionid|\botp\b|jwt|credential"
                              r"|auth_?code|authorization|access_?key|\bpin\b|private_?key"
                              r"|(?<![a-z0-9])(?:new_?|old_?|user_?)?(?:pass|pwd)(?![a-z0-9])")
# An extra whose value is a boolean flag (`putExtra(KEY, true)`, a Boolean variable) carries no secret.
_BOOL_LITERAL = re.compile(r"\s*(?:true|false|Boolean\.(?:TRUE|FALSE))\s*")


def _sends(ctx: Context, code: str, blank: str, lo: int, hi: int) -> Iterator[Tuple[int, str, Optional[str], str]]:
    """Intents sent in [lo, hi): (offset, kind, action, intent text). Skips local broadcasts, choosers,
    and broadcasts that name a receiver permission."""
    variables = _intent_vars(ctx, code, blank, lo, hi)
    for m in _SEND.finditer(blank, lo, hi):
        before = blank[max(lo, m.start() - 80):m.start()]
        if re.search(r"(?i)LocalBroadcastManager|localBroadcast|\blbm\b|\bbroadcastManager\b", before):
            continue
        spans = _args(blank, m.end() - 1)
        if not spans:
            continue
        if "roadcast" in m.group(0) and len(spans) >= 2 and blank[spans[1][0]:spans[1][1]].strip() != "null":
            continue
        arg = code[spans[0][0]:spans[0][1]].strip()
        arg_b = blank[spans[0][0]:spans[0][1]]
        if "createChooser" in arg:
            continue
        im = _NEW_INTENT.search(arg_b)
        if im and im.start() < 6:
            kind, action = _intent_kind(ctx, code, blank, spans[0][0] + im.end() - 1)
            if re.search(_EXPLICIT_CALL, arg):
                kind = "explicit"
            yield m.start(), kind, action, arg
            continue
        nm = re.fullmatch(r"(\w+)(?:!!)?", arg)
        if nm and nm.group(1) in variables:
            off, kind, action = variables[nm.group(1)]
            body_text = code[off:m.start()]
            yield m.start(), kind, action, body_text


def _boolean_value(value: str, code: str) -> bool:
    """Is a putExtra value a boolean: a literal, or a variable declared Boolean or set from a check?"""
    if _BOOL_LITERAL.fullmatch(value):
        return True
    name = re.fullmatch(r"\s*(\w+)\s*", value)
    if not name:
        return False
    var = re.escape(name.group(1))
    return bool(text_memo(code, ("bool_var", var), lambda: re.search(r"\b(?:boolean|Boolean)\s+" + var + r"\b|\b" + var + r"\s*:\s*Boolean\b|\b(?:val|var)\s+" + var
                          + r"\s*=\s*(?:true|false|[^\n;=]*\.\s*(?:isChecked|isEnabled|isSelected)\b)", code)))


@detector("android_implicit_intent_secret")
def implicit_intent_secret(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "putExtra"):
        seen: Set[int] = set()
        for m in _sites(_SEND.finditer(blank)):
            lo, hi, _fn = _function_at(blank, m.start())
            if lo in seen:
                continue
            seen.add(lo)
            for off, kind, action, text in _sends(ctx, code, blank, lo, hi):
                if kind != "implicit" or (action or "").endswith(("ACTION_SEND", "ACTION_SEND_MULTIPLE",
                                                                    "action.SEND", "action.SEND_MULTIPLE")):
                    continue
                extras = re.findall(r"putExtra\s*\(\s*([^,]+),\s*([^)\n]*)", text)
                hit_key = None
                for key, value in extras:
                    k = key.strip()
                    if _boolean_value(value, code) or text_memo(code, ("bool_extra", k), lambda k=k, c=code: re.search(
                            r"getBooleanExtra\s*\(\s*" + re.escape(k), c)):
                        continue
                    kc = re.fullmatch(r"(?:[\w.]+\.)?([A-Z][A-Z0-9_]*)", k)
                    k_text = k + " " + (_string_constants(ctx).get(kc.group(1), "") if kc else "")
                    # the value counts when it's a variable or getter named for a secret (not getAuthTokenType())
                    vm = re.fullmatch(r"\s*(?:[\w.]+\.)?(?:get)?(\w+?)(?:\(\s*\))?\s*", value)
                    v_tokens = _camel(vm.group(1)) if vm else []
                    v_secret = bool(v_tokens) and v_tokens[-1] in {"token", "password", "passwd", "secret", "jwt",
                                                                   "otp", "pin", "credential", "credentials", "passcode"}
                    if _SENSITIVE_EXTRA.search(k_text) or v_secret:
                        hit_key = k.strip('"')
                        break
                if hit_key:
                    yield _hit(ctx, path, ctx.line_of(blank, off),
                               f"An implicit Intent ({action or 'action'}) carries `{hit_key}`, so any app with a "
                               "matching filter can receive it.")


@detector("android_implicit_internal_intent")
def implicit_internal_intent(ctx: Context, rule: Rule) -> Iterable[Hit]:
    prefixes = [p + "." for p in _app_id_prefixes(ctx)]
    own_actions: Set[str] = set()
    for _path, root in _manifests(ctx):
        for c in manifest.components(root):
            for f in manifest.intent_filters(c):
                own_actions.update(a for a in manifest.names(f, "action") if a and not _FRAMEWORK_ACTION.match(a))
    if not prefixes and not own_actions:
        return
    for path, code, blank in _code_files(ctx, "Intent"):
        if not _SEND.search(blank):
            continue
        seen: Set[int] = set()
        for m in _sites(_SEND.finditer(blank)):
            lo, hi, _fn = _function_at(blank, m.start())
            if lo in seen:
                continue
            seen.add(lo)
            for off, kind, action, _text in _sends(ctx, code, blank, lo, hi):
                if kind != "implicit" or not action:
                    continue
                if action in own_actions or any(action.startswith(p) for p in prefixes):
                    yield _hit(ctx, path, ctx.line_of(blank, off),
                               f"The app-internal action {action} is sent as an implicit Intent, so another app can "
                               "intercept it or answer it.")


_REGISTER = re.compile(r"\bregisterReceiver\s*\(")
_SYSTEM_ACTION_CONST = re.compile(r"\b(?:Intent|ConnectivityManager|AudioManager|BluetoothAdapter|BluetoothDevice"
                                  r"|TelephonyManager|WifiManager|DownloadManager|PowerManager|UsbManager|NfcAdapter"
                                  r"|LocationManager|NotificationManager|KeyChain|Settings|AppWidgetManager"
                                  r"|AlarmManager|DevicePolicyManager|BluetoothHeadset|AudioDeviceInfo)\.\w+")


def _filter_actions(ctx: Context, code: str, blank: str, expr: str, lo: int, hi: int) -> Optional[List[str]]:
    """Actions an IntentFilter argument matches: literal values, "system" for platform constants;
    None when masaudit can't tell."""
    texts: List[str] = []
    m = re.search(r"IntentFilter\s*\(([^)]*)\)", expr)
    if m:
        texts.append(m.group(1))
        texts += re.findall(r"addAction\s*\(([^)]*)\)", expr)
    else:
        nm = re.fullmatch(r"\s*(\w+)\s*", expr)
        member = re.fullmatch(r"\s*(\w+)\s*\.\s*(\w+)\s*", expr)
        if member:                            # `NfcStateReceiver.filter`, declared in that type in this file
            owner = re.search(r"\b(?:class|object)\s+" + member.group(1) + r"\b[^{}]*\{", blank)
            if owner is None:
                return None
            lo, hi = owner.start(), _match(blank, owner.end() - 1, "{", "}")
            nm = member
        if not nm:
            return None
        name = nm.group(nm.lastindex or 1)
        if name == "this":
            # IntentFilter().apply { addAction(..) }.run { register(receiver, this) }
            scoped = list(re.finditer(r"IntentFilter\s*\(\s*\)\s*\.\s*apply\s*\{([^{}]*)\}\s*\.\s*(?:run|let|also)\s*\{",
                                      code[lo:hi]))
            if not scoped:
                return None
            texts += re.findall(r"addAction\s*\(([^)]*)\)", scoped[-1].group(1))
            return _resolve_actions(ctx, texts)
        dm = re.search(r"\b(?:val|var|IntentFilter)\s+" + re.escape(name) + r"\s*(?::\s*IntentFilter\s*)?=\s*"
                       r"(?:new\s+)?IntentFilter\s*\(([^)]*)\)", code[lo:hi])
        if not dm:
            return None
        texts.append(dm.group(1))
        texts += re.findall(r"\b" + re.escape(name) + r"\s*\.\s*addAction\s*\(([^)]*)\)", code[lo:hi])
        after = code[lo + dm.end():lo + dm.end() + 600]
        am = re.match(r"\s*\.\s*apply\s*\{([^}]*)\}", after)
        if am:
            texts += re.findall(r"addAction\s*\(([^)]*)\)", am.group(1))
    return _resolve_actions(ctx, texts)


def _resolve_actions(ctx: Context, texts: List[str]) -> Optional[List[str]]:
    out: List[str] = []
    consts = _string_constants(ctx)
    for t in texts:
        t = t.strip()
        if not t:
            continue
        lit = re.fullmatch(r"\"([^\"\n]*)\"", t)
        if lit:
            out.append(lit.group(1))
        elif _SYSTEM_ACTION_CONST.fullmatch(t) or t.startswith("android."):
            out.append("system")
        else:
            c = re.fullmatch(r"(?:[\w.]+\.)?([A-Z][A-Z0-9_]*)", t)
            if c and c.group(1) in consts:
                out.append(consts[c.group(1)])
            else:
                return None
    return out


def _param_index(blank: str, code: str, lo: int, fn: str, name: str) -> Optional[int]:
    """Position of parameter `name` in the declaration of function `fn` whose body starts at lo."""
    if not fn:
        return None
    heads = list(re.finditer(r"\b" + re.escape(fn) + r"\s*\(", blank[:lo]))
    if not heads:
        return None
    params = [code[a:b].strip() for a, b in _args(blank, heads[-1].end() - 1)]
    return next((i for i, p in enumerate(params) if re.match(r"(?:\w+\s+)*" + re.escape(name) + r"\s*:|"
                                                             r"(?:final\s+)?[\w.<>\[\]]+\s+" + re.escape(name) + r"$",
                                                             p)), None)


def _exported_message(custom: Optional[List[str]], via: str = "") -> str:
    shown = f" for {', '.join(custom[:3])}" if custom else ""
    how = f" through {via}()" if via else ""
    return f"This receiver is registered as exported{shown}{how} with no permission, so any app can send it broadcasts."


def _custom_actions(actions: Optional[List[str]]) -> Optional[List[str]]:
    return None if actions is None else [a for a in actions if a != "system" and a not in _PROTECTED_BROADCASTS
                                         and not a.startswith("android.")]


def _wrapper_calls(ctx: Context, wrapper: str, pos: int) -> Iterator[Hit]:
    """Call sites of a helper such as `fun Context.registerExportedReceiver(r, filter)` that registers
    whatever filter it's given as exported: each caller decides what the receiver accepts."""
    call = re.compile(r"(?<![\w$])" + re.escape(wrapper) + r"\s*\(")
    for path, code, blank in _code_files(ctx, wrapper):
        for m in _sites(call.finditer(blank)):
            if _is_import(blank, m.start()) or re.search(r"\bfun\s+(?:<[^>{}]*>\s*)?(?:[\w.]+\.)?$",
                                                        blank[max(0, m.start() - 80):m.start()]):
                continue
            spans = _args(blank, m.end() - 1)
            if pos >= len(spans):
                continue
            lo, hi, _fn = _function_at(blank, m.start())
            custom = _custom_actions(_filter_actions(ctx, code, blank, code[spans[pos][0]:spans[pos][1]].strip(),
                                                     lo, hi))
            if custom == []:
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()), _exported_message(custom, wrapper))


@detector("android_receiver_registered_exported")
def receiver_registered_exported(ctx: Context, rule: Rule) -> Iterable[Hit]:
    target = None
    wrappers: Dict[str, int] = {}
    for path, code, blank in _code_files(ctx, "registerReceiver"):
        for m in _sites(_REGISTER.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            compat = bool(re.search(r"ContextCompat\s*\.\s*$", blank[max(0, m.start() - 40):m.start()]))
            args = [code[s:e].strip() for s, e in spans][1 if compat else 0:]
            if len(args) < 2:
                continue
            perm = flags = None
            if len(args) == 3:
                flags = args[2]
            elif len(args) == 4:
                perm = args[2]
            elif len(args) >= 5:
                perm, flags = args[2], args[4]
            if flags and "NOT_EXPORTED" in flags:
                continue
            if perm and perm not in ("null", "None"):
                continue
            lo, hi, fn = _function_at(blank, m.start())
            actions = _filter_actions(ctx, code, blank, args[1], lo, hi)
            custom = _custom_actions(actions)
            line = ctx.line_of(blank, m.start())
            if flags and re.search(r"\bRECEIVER_EXPORTED\b", flags):
                if custom == []:
                    continue
                pos = _param_index(blank, code, lo, fn, args[1]) if re.fullmatch(r"\w+", args[1]) else None
                if actions is None and pos is not None:
                    wrappers[fn] = pos        # a helper: report where it's called, with the caller's filter
                    continue
                yield _hit(ctx, path, line, _exported_message(custom))
            elif flags is None:
                if custom:
                    if target is None:
                        target = _sdk_value(ctx, "targetSdk") or 0
                    if 0 < target < 34:
                        yield _hit(ctx, path, line,
                                   f"This receiver for {', '.join(custom[:3])} is registered without a flag; below "
                                   "targetSdk 34 that makes it exported, so any app can send it broadcasts.")
    for wrapper, pos in sorted(wrappers.items()):
        yield from _wrapper_calls(ctx, wrapper, pos)


_GRANT_ALL = {"android:path": {"/"}, "android:pathPrefix": {"/", ""}, "android:pathPattern": {".*", "/.*"}}


@detector("android_grant_uri_all")
def grant_uri_all(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, root in _manifests(ctx):
        for c in manifest.components(root, ("provider",)):
            for g in c.children:
                if g.tag != "grant-uri-permission":
                    continue
                for attr, bad in _GRANT_ALL.items():
                    value = g.get(attr)
                    if value is not None and value.strip() in bad:
                        yield _hit(ctx, path, g.line,
                                   f"The provider {c.get('android:name')} lets URI grants reach every path "
                                   f"({attr.split(':')[1]}=\"{value}\").",
                                   ack=_ack(ctx, path, g, "GrantAllUris"))
                        break


_WRITE_METHOD = re.compile(r"\b(?:override\s+fun|public\s+(?:final\s+)?\w[\w<>\[\]?]*)\s+(insert|update|delete)\s*\(")


def _writes_data(blank: str) -> List[str]:
    out = []
    for m in _WRITE_METHOD.finditer(blank):
        close = _match(blank, blank.index("(", m.start()), "(", ")")
        rest = blank[close + 1:close + 300]
        em = re.match(r"\s*(?::\s*[\w.?<>]+\s*)?=\s*([^\n]*)", rest)
        if em:
            body = em.group(1)
        else:
            brace = blank.find("{", close)
            if brace == -1:
                continue
            body = blank[brace + 1:_match(blank, brace, "{", "}")]
        b = re.sub(r"\s+", " ", body).strip()
        if re.fullmatch(r"(?:return\s+)?(?:0|null|-1|0L)\s*;?|throw\s+\w+.*|TODO\(.*\)\s*;?|(?:return\s+)?"
                        r"super\.\w+\(.*\)\s*;?|", b):
            continue
        out.append(m.group(1))
    return out


@detector("android_provider_read_only_permission")
def provider_read_only_permission(ctx: Context, rule: Rule) -> Iterable[Hit]:
    _subs, _sup, files = _class_index(ctx)
    for path, root in _manifests(ctx):
        for c in manifest.components(root, ("provider",)):
            if not xmlsafe.is_true(c.get("android:exported")):
                continue
            if not c.get("android:readPermission") or c.get("android:writePermission") or c.get("android:permission"):
                continue
            cls = _simple(c.get("android:name") or "")
            srcs = files.get(cls, [])
            if not srcs:
                ctx.note_unknown(f"{path}: provider {c.get('android:name')} protects reads only; masaudit can't find "
                                 "its class to check whether it accepts writes.")
                continue
            methods = sorted({w for p in srcs for w in _writes_data(ctx.code(p, False) or "")})
            if methods:
                yield _hit(ctx, path, c.line,
                           f"The provider {c.get('android:name')} requires a permission to read but not to write, and "
                           f"it implements {', '.join(methods)}, so any app can change its data.",
                           ack=_ack(ctx, path, c, "ProviderReadPermissionOnly"))


_SERIALIZABLE = re.compile(r"\bgetSerializableExtra\s*\(|\bgetSerializable\s*\(")
_OIS = re.compile(r"\bObjectInputStream\s*\(")
_OUTSIDE_STREAM = re.compile(r"openInputStream|ParcelFileDescriptor|\bSocket\b|getInputStream|URLConnection|EXTRA_STREAM"
                             r"|\bInputStream\s+\w+\s*[,)]|\w+\s*:\s*InputStream\b")
_JAVA_METHOD_HEAD = re.compile(r"(?P<name>\w+)\s*\([^{};]*\)\s*(?:throws\s+[\w.,\s]+)?$")


def _method_name_at(blank: str, idx: int, java: bool) -> str:
    """Name of the method around idx; for Java also when its parameters or throws clause span lines."""
    _lo, _hi, fn = _function_at(blank, idx)
    if fn or not java:
        return fn
    depth, j = 0, idx - 1
    while j >= 0:
        c = blank[j]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                head = blank[max(0, j - 600):j].rstrip()
                m = _JAVA_METHOD_HEAD.search(head)
                if m and m.group("name") not in _NOT_METHODS and \
                        not re.search(r"\b(?:new|class|interface)\s+[\w.]*\s*$", head[:m.start()]):
                    return m.group("name")
            else:
                depth -= 1
        j -= 1
    return ""


def _never_called(ctx: Context, path: str, blank: str, idx: int) -> str:
    """The name of the method around idx when nothing in the project calls it (vendored dead code), else ""."""
    java = path.endswith(".java")
    name = _method_name_at(blank, idx, java)
    if not name or name in ("main", "readObject", "readExternal", "readResolve"):
        return ""
    decl = re.search(r"(?:@Override[^;{}]*|\boverride\s+(?:\w+\s+)*fun\s+)\b" + re.escape(name) + r"\s*\(",
                     blank[max(0, idx - 20000):idx])
    if decl:
        return ""             # the framework or a supertype calls it
    ref = re.compile(r"(?<![\w$])" + re.escape(name) + r"\s*\(|::\s*" + re.escape(name) + r"\b")
    for other in ctx.files(*CODE_SUFFIXES):
        if name not in (ctx.text(other) or ""):
            continue
        ob = ctx.code(other, False) or ""
        for m in ref.finditer(ob):
            if not m.group(0).startswith("::"):
                before = ob[max(0, m.start() - 80):m.start()]
                if re.search(r"\bfun\s+(?:<[^>{}]*>\s*)?(?:[\w.]+\.)?$", before):
                    continue          # a Kotlin declaration
                close = _match(ob, m.end() - 1, "(", ")")
                if re.match(r"\s*(?:throws\b[^{;]*)?\{", ob[close + 1:close + 200]) and \
                        not re.search(r"(?:\bnew\s+[\w.<>]*|[=(,]\s*)$", before):
                    continue          # a Java declaration
            if _method_name_at(ob, m.start(), other.endswith(".java")) == name:
                continue              # an overload or recursion of itself
            return ""
    return name


def _hardened_subclass(blank: str, m: re.Match[str]) -> bool:
    """`class X(..) : ObjectInputStream(s) { override fun resolveClass ... throw }` or the anonymous
    `new ObjectInputStream(s) { resolveClass ... throw }`: the class-allowlist mitigation itself."""
    close = _match(blank, m.end() - 1, "(", ")")
    rest = blank[close + 1:close + 400]
    om = re.match(r"\s*(?::\s*[\w.<>, ]+\s*)?\{", rest)
    if not om:
        return False
    brace = close + 1 + om.end() - 1
    body = blank[brace:_match(blank, brace, "{", "}") + 1]
    rm = re.search(r"\bresolveClass\s*\(", body)
    return rm is not None and bool(re.search(r"\bthrow\b", body[rm.end():]))


@detector("android_object_input_stream")
def object_input_stream(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, _code, blank in _code_files(ctx, "ObjectInputStream"):
        for m in _sites(_OIS.finditer(blank)):
            if _is_import(blank, m.start()):
                continue
            line = ctx.line_of(blank, m.start())
            if _hardened_subclass(blank, m):
                continue
            spans = _args(blank, m.end() - 1)
            arg = blank[spans[0][0]:spans[0][1]].strip() if spans else ""
            lo, hi, _fn = _function_at(blank, m.start())
            body = blank[lo:hi]
            clone = re.fullmatch(r"(?:new\s+)?(?:java\.io\.)?ByteArrayInputStream\s*\(\s*(\w+)\s*\.\s*toByteArray\s*"
                                 r"\(\s*\)\s*\)", arg)
            if clone and re.search(r"\bObjectOutputStream\s*\(\s*" + re.escape(clone.group(1)) + r"\s*\)", body):
                continue              # an in-memory deep copy of the app's own object
            dead = _never_called(ctx, path, blank, m.start())
            if dead:
                ctx.note_unknown(f"{path}:{line}: ObjectInputStream in {dead}(), which nothing in the project "
                                 "calls; not reported.")
                continue
            name = re.fullmatch(r"\w+", arg)
            from_file = "FileInputStream(" in re.sub(r"\s+", "", arg) or bool(name and re.search(
                r"\b" + re.escape(arg) + r"\s*(?::\s*\w+\s*)?=\s*(?:new\s+)?FileInputStream\s*\(", body))
            if from_file and not _OUTSIDE_STREAM.search(body):
                yield _hit(ctx, path, line, "ObjectInputStream deserializes arbitrary classes from a file the app "
                                            "reads. Whoever can write that file controls what gets built.",
                           severity="medium")
            else:
                yield _hit(ctx, path, line, "ObjectInputStream deserializes arbitrary classes. Check where the bytes "
                                            "come from.")


@detector("android_serializable_extra")
def serializable_extra(ctx: Context, rule: Rule) -> Iterable[Hit]:
    for path, code, blank in _code_files(ctx, "Serializable"):
        for m in _sites(_SERIALIZABLE.finditer(blank)):
            spans = _args(blank, m.end() - 1)
            if len(spans) >= 2 and re.search(r"::class\.java|\.class\b", code[spans[1][0]:spans[1][1]]):
                continue                          # typed overload: only the named class is accepted
            before = code[max(0, m.start() - 120):m.start()]
            stmt = before[before.rfind("\n") + 1:]
            if _APP_BUNDLE.search(stmt) or "BundleCompat" in stmt and _APP_BUNDLE.search(code[m.start():m.end() + 60]):
                continue                          # a Bundle this app wrote itself
            if _function_at(blank, m.start())[2] in ("onRestoreInstanceState", "onViewStateRestored"):
                continue
            recv = re.search(r"(\w+)\s*\??\s*\.\s*$", blank[max(0, m.start() - 60):m.start()])
            lo, _hi, fn = _function_at(blank, m.start())
            if recv and recv.group(1) in ("data", "result", "resultData") and (
                    fn == "onActivityResult" or re.search(r"ActivityResult|onResult", blank[max(0, lo - 300):lo])):
                continue                          # the result of an activity this app started
            if not _is_import(blank, m.start()) and blank[max(0, m.start() - 4):m.start()].endswith("fun "):
                continue
            if not _exposed(ctx, path, blank, m.start(), "a Serializable extra is read"):
                continue
            yield _hit(ctx, path, ctx.line_of(blank, m.start()),
                       "A Serializable object is read from an Intent another app can send, so it can deliver "
                       "any serializable class.")


# ---------------------------------------------------------------------------- input from other apps

_DISPLAY_NAME = re.compile(r"\bOpenableColumns\s*\.\s*DISPLAY_NAME\b|\"_display_name\"|\.\s*lastPathSegment\b|"
                           r"\bgetLastPathSegment\s*\(\s*\)|\bDocumentFile\b[^\n;]*\.\s*(?:name\b|getName\s*\(\s*\))")
_FOREIGN_URI = re.compile(r"EXTRA_STREAM|clipData|ACTION_SEND|ACTION_VIEW|getIntent\(\)\s*\.\s*getData|\bintent\??\.data\b"
                          r"|GetContent|OpenDocument|ACTION_GET_CONTENT|ACTION_OPEN_DOCUMENT")
_FILE_SINK = re.compile(r"\b(?:File|FileOutputStream|openFileOutput)\s*\(")
_SANITIZED = re.compile(r"canonical(?:Path|File)|getCanonical|normalize\s*\(|toRealPath|\.name\b(?!\s*\()|\bgetName\s*\(\s*"
                        r"\)|replace\s*\(\s*Regex|replaceAll\s*\(|\bsanitiz|\bUUID\b|\.substringAfterLast\s*\(\s*['\"/]")


@detector("android_dirty_stream")
def dirty_stream(ctx: Context, rule: Rule) -> Iterable[Hit]:
    # Every _DISPLAY_NAME alternative contains one of these ("astPathSegment" covers both spellings).
    for path, code, blank in _code_files_any(ctx, ("OpenableColumns", "_display_name", "astPathSegment",
                                                   "DocumentFile")):
        if not _DISPLAY_NAME.search(code):
            continue
        seen: Set[int] = set()
        for m in _sites(_DISPLAY_NAME.finditer(code)):
            lo, hi, _fn = _function_at(blank, m.start())
            if lo in seen:
                continue
            seen.add(lo)
            body = code[lo:hi]
            # A URI's last path segment only counts when the file handles URIs from incoming intents; the
            # display name a provider reports is always the other app's choice.
            foreign = bool(_FOREIGN_URI.search(code))
            # variables that hold the provided name
            names: Set[str] = set()
            # declarations, and bare reassignments of a variable declared earlier (`fileName = it.getString(i)`)
            for am in re.finditer(r"(?:\b(?:val|var|String)\s+|^[ \t]*)(\w+)\s*(?::\s*String\??)?\s*=(?!=)\s*([^\n;]*)",
                                  body, re.MULTILINE):
                rhs = am.group(2)
                src = _DISPLAY_NAME.search(rhs)
                if src and "display" not in src.group(0).lower() and not foreign:
                    continue
                if (src or re.search(r"getString\s*\(\s*\w*[Ii]ndex|getString\s*\(\s*"
                                     r"(?:cursor|it|c)\.getColumnIndex", rhs)) and not _SANITIZED.search(rhs):
                    names.add(am.group(1))
            if not names:
                continue
            # a path check in code counts (a canonical path shown inside a string template is not a check)
            if re.search(r"canonical(?:Path|File)|getCanonical|normalize\s*\(|toRealPath", blank[lo:hi]):
                continue
            for sm in _FILE_SINK.finditer(blank, lo, hi):
                close = _match(blank, sm.end() - 1, "(", ")")
                if re.match(r"\s*\.\s*(?:name\b|getName\s*\()", blank[close + 1:close + 20]):
                    continue                  # File(name).name keeps only the last segment
                spans = _args(blank, sm.end() - 1)
                args = " ".join(code[s:e] for s, e in spans)
                used = [n for n in names if re.search(r"(?<![\w.])" + re.escape(n) + r"\b(?!\s*\()", args)]
                if used and not _SANITIZED.search(args):
                    yield _hit(ctx, path, ctx.line_of(blank, sm.start()),
                               f"A file name another app supplied ({used[0]}) is used as a path, so `../` in it can "
                               "overwrite this app's files.")
                    break
