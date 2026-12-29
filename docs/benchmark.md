[masaudit documentation](README.md) › Benchmark on unseen apps

# Benchmark on apps no rule was tuned on

[Accuracy and speed](precision.md) measures masaudit on the apps its rules were tuned on, after the false
alarms found there were fixed. That number is optimistic by design. This page measures what a new user
gets: open-source apps that no rule was written or fixed for, in eight rounds. In the first five, three other
free scanners ran on the same commits. Losses are included.

**Short version** (December 2026):

- **On code it hasn't seen, expect between 1 in 5 and 1 in 3 findings in masaudit's fix lists to be a false alarm.**
  Round 8 (18 new apps, version 0.13.0 as released): 19% (11–29%) of the app-code findings in *Fix before release* and
  *Fix soon*, the lowest since round 4, the first to measure those lists. It was 41% (31–53%) in round 7, 26% in round 6, 29% in round 5, and 33% in round 4, so
  one good round doesn't settle it. Counting every bucket, about 25% of app-code findings were false (37% in round 7, 26%
  in round 6, about 38% for 0.7.0, about 44% for 0.6.5, 40% for 0.6.4, 45% for 0.6.3, 26% for 0.6.2).
- **Many true findings matter less than they sound:** 53% of the fix lists in round 8 were *overrated*, such as a missing
  hardening control or a setting the app needs, against 34% in round 7, 37% in round 6, and 56% in round 5. A
  vulnerability as described was 29%, 24%, 37%, and 16%; the reviewers drew that line differently, so expect something in
  between.
- **CI findings hold up:** none of 30 false in rounds 8 and 7, 2 of 30 in round 6, 1 of 30 in round 5, none of 30 in
  round 4, 1 of 62 in round 3, none of 45 in round 2, 2 of 49 in round 1.
- **The other free scanners did worse in each of the five rounds they ran in.** Round 5: mobsfscan's sampled
  findings were false 90% of the time, rnsec's 80%, Semgrep's free rules 3 of 4.
- **18 of round 8's 22 false alarms are fixed in 0.13.1.** 0.14.0 lowers 11 of the ratings
  that reviewers called too high in rounds 6 to 8. Neither changes the numbers above: only new apps can. See
  [Round 8](#round-8-0130-as-released-on-18-more-apps).

## Method

1. **Apps:** 21 open-source apps, chosen for mixed platforms and real users, none used to write or tune
   a rule: Aegis, KeePassDX, Home Assistant (Android and iOS), Jellyfin, Mihon, Proton Mail, Kickstarter,
   NetNewsWire, Firefox for iOS, DuckDuckGo for iOS, Zulip, Valora, iNaturalist, Ente Auth, FluffyChat,
   AppFlowy, LocalSend, Bitkey, Droidcon, and Confetti. Commits and the folder scanned in each monorepo
   are in `scripts/benchmark_compare.py`.
2. **Tools, with their defaults:** masaudit 0.6.2; mobsfscan 1.0.1 (Android and iOS source); Semgrep
   Community Edition 1.182.1 with the free registry rulesets for each app's languages (`p/kotlin`,
   `p/java`, `p/swift`, `p/javascript`, `p/typescript`, `p/react`; the registry has none for Dart);
   rnsec 1.4.0 on the React Native apps. Android Lint was left out: it needs each app to build.
3. **Scope:** the same path rules drop test, sample, preview, and demo folders for every tool. masaudit's
   *notes* (findings it places in test, debug, or build code, listed apart from what to fix) are left
   out too, as a reader of its report would.
4. **masaudit twice:** once as a banking app, so every rule runs, and once with each app's own type
   (an authenticator is `identity`, a smart-home client `device-control`, a reader `content`; the table
   is in the script). The second is what a user who sets the app type gets.
5. **Judging:** a random sample of 248 findings (120 masaudit, 80 mobsfscan, 40 rnsec, all 8 Semgrep),
   shuffled across tools with the tool names removed. Each was opened in its real source file and
   labelled *real* (the weakness exists in shipped code, as described), *overrated* (real, but clearly
   less serious than stated), *false*, or *unclear*.
6. **Who judged:** AI reviewers (Claude agents) that wrote no rule, not independent human experts. Rule
   IDs still hint at the tool. Treat the numbers as a careful first measurement.
7. **What's published:** every verdict is in [benchmark-judgments.json](benchmark-judgments.json), in two
   lists. `judged` has the false alarms in full: the app, the line, and the reason. `withheld` has the
   rest, with only the tool, the rule, and the verdict, because those findings say that a real app has a
   weakness. They come from a sample judged by AI, and masaudit doesn't publish a list of where other
   people's apps are weak. The later rounds' files have the same two lists.

`python3 scripts/benchmark_compare.py fetch DIR`, then `scan DIR OUT`, `summary OUT DIR`, and
`sample OUT DIR N` repeat every step on your own machine. `scripts/review_kit.py` makes a blind review file
from a full judgments file, with a link to each line and no tool names or verdicts, and reports how the
reviewer's verdicts differ.

## Results

### Findings and time (shipping code, all 21 apps)

| Tool | Findings | Apps it can scan | Total time |
|---|---|---|---|
| masaudit, every rule (banking) | 1,037 (422 CI, 615 app code) | 21 | 31 s |
| masaudit, each app's own type | 789 (422 CI, 367 app code) | 21 | 32 s |
| mobsfscan | 869 | 18 (not React Native) | 65 min |
| Semgrep, free registry rules | 8 | 17 (not Flutter) | 49 s |
| rnsec | 84 | 3 (React Native) | 16 s |

Semgrep's free rulesets have few mobile rules, so this says little about Semgrep with mobile rules of
your own or Semgrep's paid rules.

### How many findings are real (judged sample, 95% intervals)

| Tool | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| masaudit app code, every rule | 68 | 5 (7%, 3–16%) | 47 | 16 | 76% (65–85%) |
| masaudit app code, own app type | 46 | 4 (9%, 3–20%) | 30 | 12 | 74% (60–84%) |
| masaudit CI | 49 | 17 (35%, 23–49%) | 30 | 2 | 96% (86–99%) |
| mobsfscan | 80 | 1 (1%, 0–7%) | 15 | 64 | 20% (13–30%) |
| rnsec | 40 | 1 (3%, 0–13%) | 6 | 32 | 18% (9–32%) |
| Semgrep, free registry rules | 8 | 0 | 0 | 8 | 0% (0–32%) |

### Where masaudit loses

- **Most app-code findings are hardening, not vulnerabilities.** Missing root, debugger, emulator, or
  hooking detection, forced update, R8, and App Attest made up most of the *overrated* findings. Setting
  the app type removed 22 of the 68 sampled findings (17 of them overrated), but 8 of the remaining 46
  are still resilience checks that a judge called optional for that app.
- **False alarms the tuned corpus never showed:**
  - Preview and sample code in shipping folders: Jetpack Compose `@Preview` functions, mock factories, a
    sample Xcode project (XPL-009, XPL-036, IOS-019).
  - Protections masaudit doesn't see: a Flutter plugin that sets `FLAG_SECURE` (AND-045), OAuth
    callbacks caught inside `ASWebAuthenticationSession` or a web view (IOS-017), a message origin
    checked by a broker object (IOS-015), a job switched off with `if: false` (CI-005).
  - Rules that misjudge context: BouncyCastle added at the lowest priority (AND-050), TOTP codes read
    as random numbers from the clock (XPL-045), Play Integrity expected for a self-hosted client
    (AND-048), permissions that match the app's purpose (AND-033), obfuscation expected for an
    open-source Flutter app (FLT-008).
- **Recall isn't measured here.** No one knows every weakness in these apps. Only the overlap is
  known: both sampled findings that another tool got right, masaudit also reported.

### What the others found that masaudit didn't

Among the sampled findings judged real or overrated, the ones masaudit didn't report were debug
logging of non-secret values (mobsfscan), `allowBackup` on apps whose targetSdk already blocks adb
backup (mobsfscan), missing tapjacking protection (mobsfscan), feed HTML loaded into a web view in a
feed reader (mobsfscan), and analytics SDKs in `package.json` (rnsec). Judges rated all of them low
impact, and masaudit leaves out most on purpose, but they are gaps if your threat model includes them.

## What to take from it

- Set your app type. It is the difference between a report about your app and a checklist for a bank.
- Read *Fix before release* first. The long tail of hardening findings is advice, not a list of bugs.
- Report false alarms. Each one in this benchmark became a fix with a test.

## Round 2: 0.6.3 on 18 more apps

Chosen after 0.6.3 was released, so no fix had seen them: Catima, Habitica, WireGuard, Material Files,
Seal, Nextcloud Notes, Pocket Casts (Android); Ice Cubes, Simplenote, WooCommerce, Wire (iOS); Ledger
Live and Blixt (React Native); Thunder, Aves, Hiddify, RustDesk (Flutter); Spotube (Kotlin
Multiplatform). Same tools, scope, and judging as round 1, with one change: masaudit's sample was drawn
from what a user sees, each app scanned with its own type (the types are in the script). Every verdict
is in [benchmark-judgments-2.json](benchmark-judgments-2.json).

| Tool | Findings | Total time |
|---|---|---|
| masaudit, each app's own type | 609 (318 CI, 291 app code) | 26 s |
| mobsfscan | 1,793 | 45 min |
| Semgrep, free registry rules | 3 | 52 s |
| rnsec | 536 | 21 s |

| Tool | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| masaudit app code | 55 | 5 (9%, 4–20%) | 25 | 25 (45%, 33–58%) | 55% (42–67%) |
| masaudit app code, without Aves' XMP file | 46 | 5 | 25 | 16 (35%) | 65% |
| masaudit CI | 45 | 11 (24%, 14–39%) | 34 | 0 (0–8%) | 100% (92–100%) |
| mobsfscan | 60 | 0 (0–6%) | 7 | 53 | 12% (6–22%) |
| rnsec | 40 | 0 (0–9%) | 3 | 37 | 8% (3–20%) |
| Semgrep, free registry rules | 3 | 0 | 0 | 3 | 0% |

**masaudit's false alarms in round 2,** the work list for the next release:

- XPL-009 reads XMP namespace URLs (`http://ns.google.com/photos/1.0/camera/`), a connectivity-check
  option, and a placeholder in a demo credentials file as plain-HTTP traffic; none is fetched with user
  data (11 of the 25).
- IOS-019 checks Xcode test-host apps (`WireDataModelTestHost`) and a Flutter app's macOS runner, which
  aren't iOS apps that ship.
- AND-015 reports exported components that read no input: a settings screen, AndroidX's
  `MediaTransferReceiver` (exported for the system's output switcher), a Wear OS main activity.
- One each: IOS-021 on a Release configuration the App Store archive doesn't use, RN-008 on a web view
  limited by `originWhitelist`, XPL-010 on a log of an option's name, XPL-017 on a loopback gRPC channel
  that switches to mTLS, XPL-040 when a forced-update screen exists under another name, AND-031 on native
  libraries unpacked from the app's own APK, AND-047 on R8 keep rules in a module that doesn't minify,
  and AND-048 for a self-custodial wallet with no backend.

**After the fixes** (on `main`, not yet released): 21 of the 25 are gone, each with a test, and nothing a
judge called real or overrated was lost. On the same sample, 4 of 34 app-code findings (12%) are still
false. As after round 1, that number is optimistic: these are the findings the fixes were written for.
Two are left on purpose:

- AND-015 still reports an exported screen that reads nothing from its intent (Material Files, Habitica's
  Wear OS app). DIVA's credential screen and InsecureBankv2's transfer screen read nothing either, yet
  opening them is the flaw, so taking no input doesn't make a screen safe.
- IOS-021 counts a Release configuration that a shared scheme archives, even when the App Store build uses
  another (Simplenote archives Release from its screenshot and intents schemes).

AND-048 for a wallet with no backend is the same judgment call as in round 1.

## Round 3: 0.6.4 on 16 more apps

Chosen after 0.6.4 was released: Feeder, Fossify Messages, Breezy Weather, Etar, bitchat (Android);
Pocket Casts, bitchat, Element, Proton VPN (iOS); Discourse and Jitsi Meet (React Native); Cake Wallet,
Saber, Openreads, AuthPass (Flutter); Keyguard (Kotlin Multiplatform). Same method as round 2. The first
draw held only 38 app-code findings, so 30 more were drawn at random from the rest (and 10 more mobsfscan
findings, so judges still saw tools mixed); the 68 together are a random sample of the 241. Every verdict
is in [benchmark-judgments-3.json](benchmark-judgments-3.json).

| Tool | Findings | Total time |
|---|---|---|
| masaudit, each app's own type | 659 (418 CI, 241 app code) | 24 s |
| mobsfscan | 2,591 | 35 min |
| Semgrep, free registry rules | 1 | 41 s |
| rnsec | 128 | 21 s |

| Tool | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| masaudit app code | 68 | 10 (15%, 8–25%) | 31 | 27 (40%, 29–52%) | 60% (48–71%) |
| masaudit CI | 62 | 14 (23%, 14–34%) | 47 | 1 (2%, 0–9%) | 98% (91–100%) |
| mobsfscan | 70 | 0 (0–5%) | 5 | 65 | 7% (3–16%) |
| rnsec | 40 | 0 (0–9%) | 19 | 21 | 48% (33–63%) |
| Semgrep, free registry rules | 1 | 0 | 0 | 1 | 0% |

**Why fixing round by round didn't help:** the 27 false alarms come from 22 rules, one to three each,
and fall into three groups:

- **Code that doesn't ship** (about a third): a Gradle build plugin, a `scripts/` tool, a `sampleapps/`
  app, a test client app, a macOS file in no project, a function nothing calls.
- **Android manifest merging:** a permission removed with `tools:node="remove"`, and `allowBackup="false"`
  set in a library module's manifest that the app inherits.
- **Context a pattern can't see:** `Random()` for a UI animation tag, an all-zero key used only to test
  for AES-256 support, logging behind a constant `false`, a PBKDF2 function nothing calls.

Matching patterns one file at a time, masaudit can't know which code ships or what a value is for. The
next releases aim at that rather than at single cases: reading the Gradle and Xcode project structure (which
modules and targets build the app, and the merged Android manifest) to decide what ships, and marking the
rules that keep misfiring *Check by hand* until they are reliable.

## Round 4: 0.6.5 on 16 more apps

Chosen after 0.6.5 was released, the first version with *Check by hand* and the *Hardening checklist*:
Termux, Delta Chat, Tasks.org, Proton Pass, Mullvad VPN (Android); Kickstarter, Kiwix, Session, Monal
(iOS); Zeus and Edge (React Native); BlueBubbles, wger, ProxyPin, Mangayomi (Flutter); Tivi (Kotlin
Multiplatform). Same tools, scope, and judging as round 2, with each app scanned as its own type. masaudit's
findings were drawn from three pools, so each could be measured: 70 from its fix lists in app code, 30
from *Check by hand* and the *Hardening checklist* in app code, and 30 from its fix lists in CI. Judges
didn't see which pool a finding came from: the text the two new buckets add to a message was removed.
Every verdict is in [benchmark-judgments-4.json](benchmark-judgments-4.json); `sample --buckets` and
`--where` repeat the draws.

| Tool | Findings | Total time |
|---|---|---|
| masaudit, each app's own type | 738 (388 CI; 350 app code: 188 in the fix lists, 162 in *Check by hand* or the *Hardening checklist*) | 25 s |
| mobsfscan | 1,214 | 32 min |
| Semgrep, free registry rules | 3 | 55 s |
| rnsec | 583 | 53 s |

| Tool | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| masaudit fix lists, app code | 70 | 12 (17%, 10–28%) | 35 | 23 (33%, 23–44%) | 67% (56–77%) |
| masaudit *Check by hand* and *Hardening checklist*, app code | 30 | 0 (0–11%) | 13 | 17 (57%, 39–73%) | 43% (27–61%) |
| masaudit CI | 30 | 16 (53%, 36–70%) | 14 | 0 (0–11%) | 100% (89–100%) |
| mobsfscan | 70 | 1 (1%, 0–8%) | 5 | 64 | 9% (4–17%) |
| rnsec | 40 | 0 (0–9%) | 11 | 29 | 28% (16–43%) |
| Semgrep, free registry rules | 3 | 0 | 0 | 3 | 0% |

**What the new buckets did:** they took 46% of the app-code findings (162 of 350) out of the fix lists,
and none of the 30 sampled was a real vulnerability as described. 14 of their 17 false alarms were
plain-HTTP URLs (XPL-009), the rest exported components and resilience checks. In the fix lists, 33% are
false against 40% in round 3; the intervals overlap, so treat that as a likely improvement, not a
measured one. Weighting the two app-code samples by the size of their pools, about 44% of all app-code
findings are false, close to round 3: the rules didn't get more accurate.

**The 23 false alarms left in the fix lists:**

- **Code that doesn't ship** (7): a demo app module, an end-to-end test app, a test module's network
  config, a QA-only flavor, a LeakCanary build type, a design-system demo screen behind internal tools.
- **Context a pattern can't see** (16): Swift symbols stripped at App Store export (IOS-021), password
  fields made secure in code rather than in the storyboard (IOS-043), a shell argument from the OS's own
  interface list, a public partner key, an NFC entitlement the app uses, a hidden PIN field.

The next release aims at the first group: reading the Gradle and Xcode project structure to decide which
modules, flavors, and targets build the shipped app.

## Round 5: 0.7.0 on 16 more apps

Chosen after 0.7.0 was released, the first version that reads which Gradle modules, Xcode files, and
functions ship: AnkiDroid, LibreTube, StreetComplete, openHAB, Muun (Android); Damus, Muun, ownCloud, Onion
Browser (iOS); Uniswap and Notesnook (React Native); Open Food Facts, Stack Wallet, KitchenOwl, Fladder
(Flutter); SimpleX Chat (Kotlin Multiplatform). Same tools, scope, draws, and judging as round 4, with each
app scanned as its own type. Every verdict is in [benchmark-judgments-5.json](benchmark-judgments-5.json).

| Tool | Findings | Total time |
|---|---|---|
| masaudit, each app's own type | 652 (394 CI; 258 app code: 174 in the fix lists, 84 in *Check by hand* or the *Hardening checklist*) | 19 s |
| mobsfscan | 1,391 | 18 min |
| Semgrep, free registry rules | 4 | 37 s |
| rnsec | 135 | 21 s |

| Tool | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| masaudit fix lists, app code | 70 | 11 (16%, 9–26%) | 39 | 20 (29%, 19–40%) | 71% (60–81%) |
| masaudit *Check by hand* and *Hardening checklist*, app code | 30 | 1 (3%, 1–17%) | 12 | 17 (57%, 39–73%) | 43% (27–61%) |
| masaudit CI | 30 | 12 (40%, 25–58%) | 17 | 1 (3%, 1–17%) | 97% (83–99%) |
| mobsfscan | 70 | 0 (0–5%) | 7 | 63 (90%, 81–95%) | 10% (5–19%) |
| rnsec | 40 | 2 (5%, 1–17%) | 6 | 32 (80%, 65–90%) | 20% (10–35%) |
| Semgrep, free registry rules | 4 | 1 | 0 | 3 | 25% |

**What 0.7.0 changed here: nothing measurable.** No finding on these 16 apps was in a module no shipped app
uses, a file no Xcode target builds, or a function nothing calls, so the new scopes lowered none. The
fix-list rate (29% against 33% in round 4) is within the noise. Weighting the two app-code samples by the
size of their pools, about 38% of all app-code findings are false, against about 44% in round 4.

**The 20 false alarms in the fix lists:**

- **A check the rule missed** (7): a random-bytes call whose result is checked (XPL-027, twice), a zip
  entry name already rejected for `..`, a user property set to null rather than sent, a URL used only as a
  CSS base, a common module whose only targets run on the JVM, and a line of a minified bundle that holds no such
  code.
- **Context a pattern can't see** (9): `Runtime.exec` with constant arguments or the app's own download
  path (XPL-042, three times), a third-party YouTube client that can't verify youtube.com, a file filter that
  isn't an App Link, the Electrum seed format's fixed salt, a WebView that blocks network loads, a
  user-started save to Pictures, and an app group a share extension uses through a library.
- **Code that doesn't ship in release** (4): a published library module, a developer build script, a
  debug-only logging branch, and a development host that the release lane replaces.

**The real one in the soft buckets:** a Bitcoin wallet with no overlay or tapjacking protection on
Android, reported in the *Hardening checklist*. It is the first real finding judged in those buckets.

## Round 6: 0.12.1 and its next changes, on 18 more apps

Chosen by what they do, before masaudit had scanned any of them: DAVx5, simplenote, OwnTracks, WooCommerce, FreeOTP, the
EU Digital Identity wallet (Android); BookPlayer, WordPress, Loop, the EU Digital Identity wallet (iOS); Chatwoot,
CoopCycle, Safe (React Native); Finamp, Yubico Authenticator, Zulip (Flutter); DroidKaigi, Mifos (Kotlin
Multiplatform). Scope, draws, and judging are the same as in round 5. **Only masaudit ran this round**, so it says nothing
new about the other tools. The code scanned was 0.12.1 plus the changes made for 0.13.0, before the
fixes listed below, which are in 0.13.0 too. Every verdict is in [benchmark-judgments-6.json](benchmark-judgments-6.json).

masaudit reported 623 findings in about 30 seconds: 372 CI, 150 in the app-code fix lists, and 101 in *Check by hand* or
the *Hardening checklist*.

| masaudit, each app's own type | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| Fix lists, app code | 70 | 26 (37%, 27–49%) | 26 | 18 (26%, 17–37%) | 74% (63–83%) |
| *Check by hand* and *Hardening checklist*, app code | 30 | 11 (37%, 22–54%) | 11 | 8 (27%, 14–44%) | 73% (56–86%) |
| CI | 30 | 12 (40%, 25–58%) | 16 | 2 (7%, 2–21%) | 93% (79–98%) |

**What it shows:**

- **The fix lists are no better than in round 5, as far as this can tell.** 26% against 29% is within the noise.
- **The two soft buckets have fewer false alarms**, 27% against 57%. Weighted by the size of the two pools, about 26% of
  all app-code findings are false, against about 38%.
- **Don't compare the *real* column between rounds.** These reviewers called more low-severity findings *real* where
  earlier ones said *overrated*. The *false* column depends less on that choice.

**The 28 false alarms, by cause:**

- **A name read as data** (7): `RECEIPT_EMAIL_FAILED`, `phoneRepository`, or a site's own address in an analytics call,
  read as the user's email, phone, or address (XPL-034).
- **Code that doesn't run in the released mobile app** (5): Reactotron loaded only under `__DEV__` (RN-018, twice), a
  `src/debug` file (AND-013), and a Flutter app's Mac project read as an iPhone app (twice).
- **A secure call read as an insecure one** (3): Kotlin's `Uuid.random()` (XPL-008), a mistake in a check that had not
  been released.
- **Something defined elsewhere in the file** (4): flags held in a constant (AND-018), a filter held in a property
  (AND-056), a folder next to Documents (IOS-034), and a constant of another function (XPL-043).
- **A fact the rule had wrong or didn't know** (3): Google Play's lower target for Wear OS (AND-028), a test certificate
  (CI-006), and `http://schema.org/` as a name (XPL-009).
- **Context a pattern can't see** (6): a biometric fallback the build turns off (AND-025), an unlock that depends on a
  protected keychain item (IOS-012), a search for old keychain items in order to move them (IOS-009), a URL constant nothing
  uses (XPL-009), permissions set in another repository's workflow (CI-002), and a pull request that is only read
  (CI-003).

**Fixed after the round:** all 28, each with a test. 10 of the 16 overrated CI findings were GitHub's own actions pinned to a tag; those are now rated low
instead of medium. These are the findings that guided the fixes, so masaudit's rate on new code is still the one in the
table until another round measures it. [Round 7](#round-7-0130-before-its-release-on-18-more-apps) did.

## Round 7: 0.13.0 before its release, on 18 more apps

Chosen by what they do, before masaudit had scanned any of them: GOV.UK One Login, Simple, ownCloud, ODK Collect,
Unstoppable Wallet, Jerboa (Android); GOV.UK One Login, Hedvig, Trio, Swiftfin (iOS); IO, Alby Go, Berty (React Native);
Invoice Ninja, GitJournal, Hacki (Flutter); Phoenix, Twine (Kotlin Multiplatform). Scope, draws, and judging are the same
as in round 6, and again only masaudit ran. The code scanned had all 228 rules of 0.13.0, nine of them new, and none of
the fixes listed below. Every verdict is in [benchmark-judgments-7.json](benchmark-judgments-7.json).

masaudit reported 728 findings: 397 CI, 201 in the app-code fix lists, and 130 in *Check by hand* or the *Hardening
checklist*.

| masaudit, each app's own type | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| Fix lists, app code | 70 | 17 (24%, 16–35%) | 24 | 29 (41%, 31–53%) | 59% (47–69%) |
| *Check by hand* and *Hardening checklist*, app code | 30 | 6 (20%, 10–37%) | 15 | 9 (30%, 17–48%) | 70% (52–83%) |
| CI | 30 | 18 (60%, 42–75%) | 12 | 0 (0%, 0–11%) | 100% (89–100%) |

**What it shows:**

- **The fix lists got worse, and one rule explains much of it.** AND-020 (SQL built by joining strings) had just been
  widened to more database calls. It made 16 of the 70 sampled findings, and 11 of those were false. The other 54 were
  false 33% of the time, which is where rounds 4 to 6 were.
- **A rule that is new or just widened needs unseen apps before a release.** The change had passed its tests and added
  no false alarm on the 18 apps of round 6. Two apps with many hand-written queries were enough to show the mistake.
- **CI findings were right in every case**, though 12 of the 30 mattered less than stated.

**The 38 false alarms, by cause:**

- **Safe SQL read as unsafe** (11, AND-020): lists of UUIDs, dates, and enum names, table names in quotes, and row
  numbers that a URI pattern had already limited to digits.
- **Files only developers or testers use** (9): manifests and network settings of debug, QA, and integration builds
  (AND-001, AND-008, AND-015 twice, IOS-006), a local test server (XPL-003, XPL-043), a code generator (XPL-036), and a
  logger that only prints in development (RN-003).
- **Encryption the rule didn't see** (4): signing keys encrypted with git-crypt (CI-006, three times) and a key saved in
  encrypted preferences (XPL-026).
- **A name read as something else** (4): XML namespaces and a link relation that look like addresses (XPL-009, three
  times), and an analytics label called a credential (XPL-043).
- **A retired copy of the app** (4, all in Berty): the folder scanned holds the old app, which its README says and the
  code doesn't. Choosing that folder was a mistake in this benchmark. They still count.
- **A protection written in another way** (3): a minimum app version (XPL-040, twice) and a screen lock check (XPL-028).
- **Context a pattern can't see** (3): state the app saved itself (AND-065), a library that the app module shrinks
  (AND-027), and old TLS versions tried only when TLS 1.2 is missing, which can't happen on the versions of Android the app
  supports (AND-006).

**Fixed after the round:** 33 of the 38, each with a test. The five left are Berty's four and AND-006. All 41 findings the
reviewers called *real* are still reported, and so are 47 of the 51 *overrated* ones; the other four were quoted table
names. As before, only another round on new apps can show whether the rate went down; round 8, next, measured it.

## Round 8: 0.13.0 as released, on 18 more apps

Chosen by what they do, before masaudit had scanned any of them: Bitcoin Wallet, Nextcloud Talk, DHIS2 Capture, Wikimedia
Commons, Money Manager Ex, Gotify (Android); Nextcloud Talk, KeePassium, Nightguard, Bitkit (iOS); AtB, Tlon, Jellyfin
(React Native); Blood Pressure Monitor, Cashew, Obtainium (Flutter); OONI Probe, Multipaz Identity Reader (Kotlin
Multiplatform). Scope, draws, and judging are the same as in rounds 6 and 7, and again only masaudit ran. This is the version
people install, with round 7's fixes in it. Every verdict is in
[benchmark-judgments-8.json](benchmark-judgments-8.json).

masaudit reported 774 findings: 452 CI, 138 in the app-code fix lists, and 184 in *Check by hand* or the *Hardening
checklist*.

| masaudit, each app's own type | Sample | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| Fix lists, app code | 70 | 20 (29%, 19–40%) | 37 | 13 (19%, 11–29%) | 81% (71–89%) |
| *Check by hand* and *Hardening checklist*, app code | 30 | 2 (7%, 2–21%) | 19 | 9 (30%, 17–48%) | 70% (52–83%) |
| CI | 30 | 20 (67%, 49–81%) | 10 | 0 (0%, 0–11%) | 100% (89–100%) |

**What it shows:**

- **The fewest false alarms in the fix lists since round 4, the first to measure them:** 19%, against 41% in round 7. The
  two ranges don't overlap, but the apps differ too, so not all of that is the fixes. *Check by hand* didn't improve: 30%
  in both rounds.
- **More findings that are true and matter little.** Over half of the fix lists were *overrated*, the most since round 5.
- **The list to fix first is the weakest one.** Of the 24 sampled findings in *Fix before release*, 9 were false and 4 were
  real. Five of the 9 are one app's handler, repeated in five files.
- **CI findings were right in every case again**, though 10 of the 30 mattered less than stated.

**The 22 false alarms, by cause:**

- **A server check made in another function** (5, IOS-004): Nextcloud Talk accepts a certificate only when it matches one
  the user approved for that server. The handler asks a function in another file, which the rule didn't read.
- **A feature or protection used under another name** (4): NFC through a YubiKey library and a shared library (IOS-039,
  twice), device attestation through a shared library (XPL-021), and a minimum supported build (XPL-040).
- **A name read as something else** (4): a chat room's identifier called a token (XPL-010, twice), the time a push token was
  fetched (XPL-045), and an old marker value that the app deletes from the passcode setting (XPL-043).
- **A web address nothing requests** (3, XPL-009): the value of the Referer header, twice, and an address that is only
  compared with text.
- **Release builds do something else** (3): logging that a release build leaves before (AND-030), a debug key that Expo's
  build server replaces (AND-077), and code of the desktop app (IOS-044).
- **Context a pattern can't see** (3): a WebView that never loads a page (AND-012), SQL built from the app's own database
  (AND-020), and MD5 in a request format another company chose (XPL-007).

**Fixed after the round, in 0.13.1:** 18 of the 22, each with a test that the real weakness is still found. The four left are the two
room identifiers (elsewhere a room token does let you in), AND-020, and XPL-007. All 42 findings the reviewers called *real*
are still reported.

**Five rules now rate lower.** Over rounds 4 to 8, reviewers judged 53 findings of these rules and called none of them real:
a FileProvider that shares a whole folder (AND-016), a secret copied without `localOnly` (IOS-020), symbols kept in a release
build (IOS-021), a passcode fallback (XPL-018), and a staging address in release code (XPL-036). IOS-021 and XPL-036 move to
*Notes*, so five *overrated* findings of this round leave the fix lists. The change came from these verdicts, so it can't be
judged by them: the next round will show if it was right.

## After the round 1 fixes

In 0.6.3, each false alarm in the sample was traced to its cause and fixed with a test,
and a check of the 29 tuned-corpus apps found no real finding lost. Of the 18 false alarms masaudit
asked you to fix (2 more were already notes), 13 are gone or moved to the notes, 2 (IOS-017) are now
rated low with a message that says what risk is left, and 3 are left on purpose:

- Preview-only code (Compose `@Preview`, SwiftUI `#Preview` and `PreviewProvider`) and `mock` or
  `fake` folders count as debug code, so their findings move to the report's notes.
- A sample or demo Xcode project next to the real app (SampleBrowser, ExampleApp) isn't checked for a
  privacy manifest.
- A job with `if: false` is skipped by every CI rule, and a Gradle task that pushes tags counts as a push.
- Sign-in callbacks received by `ASWebAuthenticationSession`, FlutterWebAuth2, or the app's own web view
  are rated low: no other app can catch the code, though one can still start a sign-in as yours.
- `FLAG_SECURE` set in a local Flutter package outside the scanned folder is reported as unknown, not
  missing; BouncyCastle appended with `addProvider` is no longer reported; TOTP codes, event-name
  constants, empty script handlers, and Wear OS settings screens are no longer false alarms.

| masaudit, own app type | Sample still reported | Real | Overrated | False | Real or overrated |
|---|---|---|---|---|---|
| App code | 36 | 4 | 30 | 2 | 94% (82–98%) |
| CI | 47 | 17 | 30 | 0 | 100% (92–100%) |

These are the same findings that guided the fixes, so they overstate what you'll see on new code;
[round 2](#round-2-063-on-18-more-apps) measured 0.6.3 on new apps. The
three left on purpose question what a rule should report rather than how it reads code: a passcode
fallback for a kiosk settings screen (XPL-018), Play Integrity for a self-hosted client (AND-048), and
obfuscation for an open-source app (FLT-008). A new set of unseen apps will measure the next release.
