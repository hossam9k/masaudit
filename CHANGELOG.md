# Changelog

All notable changes, newest first. Versions follow [SemVer](https://semver.org/); the rules have
their own version (`rules_version`), shown in every report.

## 0.14.1 — 2026-12-29

**Two fixes to the reports.** The rules are the same as in 0.14.0 (2.10.0), so the findings and ratings don't change.

- `--format text` wraps its lines to the terminal's width, as the default summary does. In a pipe or a file, lines stay
  whole.
- The *Fix plan for your AI assistant* no longer turns *Notes* into tasks. They're information, and have their own section.

## 0.14.0 — 2026-12-29

**Ratings that fit the app.** Rules 2.10.0, still 228 rules. In benchmark rounds 6 to 8, reviewers agreed with most
findings but called many rated too high. These now depend on the kind of app, or on what an attacker would gain:

- **User-installed CAs and web view debugging** (AND-003, AND-013, IOS-014) are high for an app that handles sensitive
  data and medium for one that doesn't. An attack needs the user's unlocked phone, or a certificate the user installs.
- **An action pinned to a tag or branch** (CI-001) rates one level lower in a job with a read-only token and no secret.
- **The job token that checkout leaves on disk** (CI-005) is low when `permissions:` makes the token read-only.
- **A broken cipher such as DES** (XPL-013) is medium when the app's Java and Kotlin code only decrypts with it, to read
  data an old version saved.
- **JavaScript with content access on** (AND-059) is low for HTML loaded with a null base URL.

If your build uses `--fail-on high`, it can now pass where one of these used to stop it. A baseline from 0.13.1 keeps
matching: checked on 247 projects, 1,988 findings.

**Fewer false alarms**

- A certificate handler that asks another function in the project is read when the condition spans several lines too
  (IOS-004).
- A deep link that goes through a function that checks its host is no longer reported (RN-009). The rule's own suggested
  fix used to set it off. A new test runs rules on their own code examples.

**Six more rules have code to copy:** AND-061, AND-063, AND-065, IOS-016, IOS-024, and FLT-001.

## 0.13.1 — 2026-12-29

**Fewer false alarms, measured on 18 more apps masaudit had never seen.** Rules 2.9.1, still 228 rules. Of the sampled
app-code findings in 0.13.0's fix lists, 19% were false alarms, against 41% in the round before. 18 of the 22 false alarms
found are fixed here. See [the benchmark](docs/benchmark.md#round-8-0130-as-released-on-18-more-apps).

Some findings disappear or drop a level. A baseline from 0.13.0 keeps matching: checked on 247 projects, 1,988 findings.

**No longer reported:**

- A certificate handler that asks another function in the project, when that function compares the certificate or evaluates
  the trust (IOS-004). A function that always says yes is still reported.
- A plain-HTTP address that is only a Referer header or text to compare with (XPL-009).
- A WebView made in the code that never loads a page (AND-012), and body logging a release build leaves before (AND-030, now
  a note to confirm).
- A release build signed with the debug key when Expo's build server signs the production profile (AND-077, now a note).
- The time a token was fetched (XPL-045), and an old value the app deletes from a passcode setting (XPL-043).
- NFC through YubiKit or a shared library (IOS-039), a minimum supported build (XPL-040), and attestation through a shared
  library (XPL-021).

**Lower level:** reviewers judged 53 findings of these rules over five rounds and called none of them a real weakness as
described.

- AND-016: a whole private folder is medium and external storage low. The whole device stays high.
- IOS-020 and XPL-018 are low. IOS-021 and XPL-036 are in *Notes*.
- Code of a Compose desktop app is listed as code that doesn't ship on a phone.

**Also:** the HTTP, SQL, and CI-003 rules stay fast on a file built to stall them. A test that measures speed tries again
before it fails and allows for a slow machine, so a busy build machine no longer breaks the build.

## 0.13.0 — 2026-12-29

**Nine new rules, harder to stall, harder to fool.** Rules 2.9.0, now 228 rules. Some findings appear, disappear, or change
level. A baseline from 0.12.1 keeps matching: checked on 247 projects, 1,943 findings.

Measured twice on 18 apps masaudit had never seen. False alarms among the sampled app-code findings in the fix lists: 26% in
the first round, 41% in the second, when a rule just widened for this version misread safe SQL. This version fixes all 28
false alarms of the first round and 33 of the 38 of the second. Expect about 1 in 3 on new code until another round shows
otherwise. See [the benchmark](docs/benchmark.md#round-7-0130-before-its-release-on-18-more-apps).

**What you may notice when you update:**

- **A `masaudit:ignore` comment after code covers only its own line.** Before, it also hid a finding on the next line. A
  comment alone on its line still covers the line below. The report names every comment this affects.
- **`--update-baseline` refuses a baseline file it can't read** (exit code 2). Before, it wrote a new one over it, and the
  reasons in the old one were lost.
- **`--output report.sarif` and `report.json` now pick their format from the name**, unless you pass `--format`.
- **GitHub code scanning closes and reopens some alerts once:** the ones on a line that holds a masked secret, or a line
  too long to show whole.

**Accepted findings stay honest:**

- **A new secret in place of an accepted one is a new finding.** The report masks both, so before they looked the same and
  the new one passed as accepted.
- **`--prune-baseline` (new)** removes entries whose finding is gone and accepts nothing new. `--update-baseline` now says how
  many findings it accepted, by severity.
- **`baseline = …` in `.masaudit.ini` (new)** uses the baseline in every scan. A baseline or a settings file that is there but
  not used is named in the report.

**New rules:**

- **XPL-052 (critical):** Firebase rules that open the whole database or file store.
- **XPL-053 (high):** SQL built by joining strings in Swift, Objective-C, and Dart.
- **AND-078 (high):** a content provider that opens any file the caller names.
- **AND-079 (high):** an app that starts any Intent a link or another app describes.
- **IOS-048 (high):** a web view host check that look-alike domains pass (`evilbank.com` for `bank.com`).
- **XPL-054 (medium):** a web page that gets the camera, microphone, or location without a check.
- **XPL-055 (medium):** a build that downloads dependencies over plain HTTP.
- **XPL-056 (medium):** session replay that records the screen without masking.
- **AND-077 (medium):** a release build signed with the debug key.

**More weaknesses found by the rules you know:**

- **Certificate checks turned off through a library (IOS-004, critical):** Alamofire, AFNetworking, Starscream, SwiftNIO,
  Network.framework, and a check whose answer nobody reads. On Android (AND-004, AND-005), a check that catches the error and
  carries on; in Flutter (FLT-001), `SecureSocket`.
- **Secrets in the app's own files (XPL-001, critical):** `Info.plist`, JSON in `assets` or `res/raw`, `.xcconfig` values, and a
  dotenv file a Flutter app bundles. New kinds: Supabase, SendGrid, GitLab, npm, Shopify, and database addresses with a
  password. A secret compiled in by `buildConfigField` is found too (XPL-003).
- **More hardcoded keys (XPL-011):** a constant from another file, and keys for SQLCipher, Realm, Hive, MMKV, CommonCrypto, and
  JWT signing.
- **App Transport Security turned off in XcodeGen or Tuist** (IOS-001).
- **Workflows that run a pull request's code with your secrets (CI-003):** `workflow_run` and `issue_comment` too, and
  scripts that fetch the pull request themselves. `actions/checkout` v7 refuses a fork's code by default, so that case is
  medium. CI-004 also reads `github-script` steps and composite actions, and CI-006 signing passwords in Gradle files.
- **Host checks that look-alike domains pass** on Android and in React Native (AND-014, AND-075, RN-007, RN-009).
- **SQL on Android (AND-020):** Room raw queries, SQLDelight, and the WHERE clause of `query`, `delete`, and `update`.
- **A component guarded by a permission nobody declares (AND-015):** another app can declare it first.
- **Code loaded from another package with `createPackageContext` (AND-031).**

**Everything else:**

- **No crafted file can hang the scan:** six rules could take minutes or hours on a file made for it (CI-012, IOS-009,
  AND-076, AND-020, IOS-022, XPL-031). CI now tries 48 such files on every rule.
- **Debug checks are read as logic:** `if (BuildConfig.DEBUG || force)` ships, so findings in it are no longer lowered.
  Code after `if (!BuildConfig.DEBUG) return` doesn't ship, so it is. This can add and remove findings.
- **A rule that crashes no longer takes the report with it.** You get every other finding, the report says it's
  incomplete, and the exit code is 2.
- **New misses caught:** a strong password in a constant (XPL-003), codes and tokens from Kotlin's `.random()` (XPL-008),
  and a secret put into a string that is then logged (XPL-010).
- **Fewer false alarms:** event and type names read as personal data (XPL-034), a constant of another function (XPL-043),
  PendingIntent flags kept in a constant (AND-018), debug source sets (AND-013), Android's own NFC broadcast (AND-056),
  folders next to Documents (IOS-034), Reactotron loaded only in development (RN-018), Mac projects read as iPhone apps,
  `http://schema.org/` names and XML namespaces (XPL-009), test certificates and keys encrypted with git-crypt (CI-006),
  keys saved in encrypted preferences (XPL-026), and libraries that the app module shrinks (AND-027).
- **Settings only a debug, QA, or staging build uses** go to the notes: they don't ship.
- **Kotlin raw strings that end with a quote** no longer make masaudit misread the rest of the file.
- **Google Play's target for other devices (AND-028):** 35 for Wear OS and Android Automotive, 34 for Android TV.
- **Multiplatform desktop and web code** goes to the notes: it isn't in the mobile app.
- **GitHub's own actions pinned to a tag (CI-001)** are rated low, not medium.

## 0.12.1 — 2026-12-29

**A new README, now on PyPI too.** The scanner and its rules (2.8.0) haven't changed, so you get the same findings as
with 0.12.0.

- **AI agent checks:** the README has a section on what masaudit finds in skills, hooks, and MCP servers, and what it
  can't tell you.
- **Easier to start:** a cover, a one-command quick start, and a demo that begins with the app-type menu.

## 0.12.0 — 2026-12-29

**Reads AI agent skills, and more of what an agent runs by itself.** Rules 2.8.0, 219 rules: three are new, and six read
more files. A project with committed agent files can get new findings; no other finding changes. A baseline from 0.11.0
keeps matching.

- **Skills that download and run code (new, CI-015):** a script in a skill that feeds a download to a shell, `eval`, or
  `exec`, and a command Claude Code runs as soon as the skill is used (`` !`command` ``).
- **Instructions that say to do it (new, CI-016):** a `curl … | sh` in a skill or in `AGENTS.md`. It goes under
  *Check by hand*, because many are ordinary install steps.
- **Plain HTTP (new, CI-017):** an MCP server or hook reached over `http://` or `ws://` on another machine.
- **More skill folders:** `.agents`, `.github`, `.gemini`, and `.cursor` as well as `.claude`, and the rule, command, and
  agent folders beside them. Hidden text and hidden orders (CI-011, CI-012) are now found there too.
- **Codex's MCP servers:** `.codex/config.toml`, and servers listed in a Claude Code subagent, are checked for unpinned
  packages and secrets (CI-009, CI-010).
- **Permission to run anything (CI-013):** `Bash` or `Bash(*)` in a skill's or command's `allowed-tools`, a subagent with
  `bypassPermissions`, a trusted MCP server in Gemini CLI, and `*:*` in Cursor.
- **Hooks (CI-014):** Codex, Copilot, Gemini CLI, and Cursor hooks, hook scripts, and other settings that run a command,
  such as `statusLine`, `apiKeyHelper`, and an MCP server's own start command.
- **Fewer false alarms (CI-014):** a hook that only reads a download, such as `curl … | python3 -m json.tool`, is no
  longer reported.
- **Not found:** a script that saves a download to a file and runs it in a later step, or that hides the command.

## 0.11.0 — 2026-12-29

**Reads more loggers on every platform, and knows a logger that writes only in debug builds.** Rules 2.7.0, 216 rules:
none was added or removed, and every change is in XPL-010. A baseline from 0.10.0 keeps matching. The new findings are under *Check by hand*, so they don't fail a CI job.

- **Passwords passed to an app's own logger** are reported, such as `AppLog.d("pw $password")`. Before, own loggers were
  read for card data only. A token passed to one is still not reported: most are push tokens, which aren't secrets.
- **Android and Kotlin Multiplatform:** `Napier.e("token=$token")` and `Timber.tag("Auth").d(...)` are read like `Log.d`.
  A Kotlin message in a trailing lambda is read too: `Napier.e { "..." }`, Kermit's `Logger.e { "..." }` and
  `Logger.withTag("Pay").e(...)`, and kotlin-logging's `logger.info { "..." }`.
- **iOS:** a value that `Logger` or `os_log` is told to show, `\(token, privacy: .public)`, is reported. One without
  `.public` isn't, because iOS hides it. CocoaLumberjack (`DDLogInfo`) and `SwiftyBeaver.info` are read like `print`. An
  app's own logger is read when the project declares it and it writes with something that doesn't hide values.
- **React Native:** loggers other than `console` are read for card data and passwords: `logger.info('pw', password)`.
- **A logger that writes only in debug builds** lowers the finding as debug code: `if (BuildConfig.DEBUG)` in Kotlin and
  Java, `#if DEBUG` in Swift, and `if (__DEV__)` in React Native. masaudit can't follow a Kotlin or Java logger held in a
  variable (`logger.debug(...)`), or one that drops messages by level, so those findings keep their severity.

## 0.10.0 — 2026-12-28

**Finds card data in two more places, and drops an SQL false alarm.** Rules 2.6.0, 216 rules: one is new (XPL-051) and
none was removed. A baseline from 0.9.2 keeps matching, except for a card number written to a file: that finding moves
from XPL-044 to XPL-051. The new card findings are under *Check by hand*, so they don't fail a CI job.

- **New rule, XPL-051:** a full card number saved without encryption in preferences or a file, in Android, iOS, React
  Native, and Flutter. A number that is masked, cut, or encrypted isn't reported, and neither is one in the iOS
  keychain. PCI DSS allows keeping a card number only in a form nobody can read. XPL-031 still covers database columns.
- **XPL-050** now finds a card security code, magnetic-stripe data, or a PIN block that an iOS app saves by calling
  `SecItemAdd` or `SecItemUpdate` directly. Before, it recognized only keychain wrappers such as `keychain.set(…)`. It
  also reads `Data(cvv.utf8)` written to a file.
- **AND-020** no longer reports a number that comes from the class's own method, such as `getId()` or `size()` with no
  object before it, or from a Kotlin `fun getId(): Long`.

## 0.9.2 — 2026-12-28

**No change to the scanner or the rules (2.5.0).** A scan gives the same findings as 0.9.1, so there's no hurry to upgrade.

- **The benchmark no longer ties a weakness to a named app.** The published files keep the false alarms in full. For
  every other finding they show only the tool, the rule, and the verdict. The totals are the same. See
  [what's published](docs/benchmark.md#method).
- **The book links are now checked every week** against the live book, and against a saved copy of its headings in every
  test run, so a link in a report keeps opening the right section.

## 0.9.1 — 2026-12-27

**Scans app code that 0.9.0 skipped.** The rules don't change (2.5.0). A scan can report findings in files it didn't read
before, so a CI job that passed can fail.

- **App code in a folder named `build`, `out`, `generated`, `intermediates`, `coverage`, or `dist` is now scanned** when
  the folder is a package inside your source, such as `src/main/java/com/acme/build`. It was skipped, and the report
  didn't say so. Real build output is still skipped. In 45 public projects this adds 7 files and no findings. See
  [what masaudit reads](docs/how-it-works.md#what-masaudit-reads-and-what-it-doesnt).

## 0.9.0 — 2026-12-27

**Adds point-of-sale apps, and finds card data that an app logs or saves.** Rules 2.5.0, 215 rules: one is new
(XPL-050) and none was removed. Before you upgrade:

- **CI:** a scan can report findings that 0.8.3 didn't, so a job that passed can fail.
- **Baselines and suppressions** keep matching, except for a saved card security code: it's now XPL-050, not XPL-031 or
  XPL-044.
- **Scripts** that read the terminal output need `--format json`: the text changed.

What's new:

- **New app type, `pos` (point of sale):** for an app on a payment terminal, a phone or tablet with a card reader,
  tap to pay, or a till that hands the payment to another app. It runs every check that `banking` does except
  certificate pinning, because the payment provider's SDK makes those connections. `softpos`, `mpos`, `till`,
  `tap-to-pay`, and similar names work too. There are now 14 app types.
- **New rule, XPL-050:** a card security code, magnetic-stripe data, or a PIN block saved on the device: a database
  column (in code, or in a `.sql` or SQLDelight file that ships with the app), preferences, a keychain, or a file, in
  Android, iOS, React Native, and Flutter. It's under *Check by hand*. In 45 public projects it adds 3 findings, all
  real. XPL-031 and XPL-044 no longer report card security codes: XPL-050 does, also when the database is encrypted.
  It doesn't follow a value into another function, or into an object that is saved whole
  (`Json.encodeToString(card)`).
- **SQL files that ship with the app are now read**, in `assets`, `res/raw`, `Resources`, `composeResources`, and `ios`
  folders. One over 2 MiB is listed as skipped, so a run with `--fail-on-incomplete` fails until you `exclude` it.
- **New clue:** a card-reader, tap-to-pay, or payment-terminal SDK suggests `pos`. Receipt printers and barcode scanners
  don't. An app with such an SDK and card-number fields gets one suggestion, not two.
- **The first question is easier to answer:** the app types are in four groups, a star marks the ones your code points
  to, and a misspelled name gets a suggestion. You can type the start of a name.
- **The results are easier to read:** a line above the counts says whether the app is ready to release, each count has its
  own line, and long text wraps to your window.
- **Card data in logs (XPL-010):** now recognizes card numbers, magnetic-stripe data, PIN blocks, and security
  codes by name (`track2`, `pinBlock`) or by label (`"cardNo: $value"`), and reads an app's own loggers
  (`LogUtil.e`, `PosLogger.d`) for them in Kotlin, Java, Objective-C, and Dart. In 35 public payment projects this
  adds 35 findings, in 5 of them. 33 are full card numbers, magnetic-stripe data, or PIN blocks; 2 may be encrypted copies.
- **Fewer false alarms (XPL-010):** a masked number (`maskCardNo(pan)`, `strPanMask`, `card.last4`) and a method's
  name (`"onConfirmCardNo[…]"`) are no longer reported as a card number. That removes 10 false alarms from one of the
  same projects.
- **Square application secrets (XPL-001)** are reported. Live and sandbox ones are masked in every report.
- **App type:** NFC smart-card code (`IsoDep`, `NFCTagReaderSession`) alone no longer suggests `identity`. Payment and
  hardware-wallet apps use it too.

## 0.8.3 — 2026-12-27

**Reports SQL injection that 0.8.2 missed. If you use 0.8.2, upgrade and scan again.** Rules 2.4.3, 214 rules.
No rule was added or removed. A baseline from 0.8.2 keeps matching, but a scan can report AND-020 findings that
0.8.2 hid.

- **AND-020** skips `user.getId()` when the getter returns a number. 0.8.2 looked for that getter in the whole
  file that declares the class, so a numeric `getId()` in another class of the file, in a nested class, or in an
  overload hid a `getId()` that returns text. It now reads only the class's own members. 0.8.1 didn't have this
  bug.
- **Faster on crafted files:** a file with thousands of classes and queries no longer slows AND-020 down.
- **README:** shorter and clearer, with a current demo and a corrected comparison with other tools.
- **[LICENSING.md](LICENSING.md)** names the works the explanations are adapted from, and what was changed.
- **[Accuracy and speed](docs/precision.md#082-compared-with-081)** lists the ten apps, commits, and results
  behind the 0.8.2 comparison.

## 0.8.2 — 2026-12-26

**A scan can't hang or change between runs, and a report no longer looks cleaner than it should.** Rules 2.4.2,
214 rules. No rule was added or removed. A baseline from 0.8.1 keeps matching, except for some XPL-020
findings (below). On ten open-source apps, 0.8.2 adds no finding and drops four false alarms
([apps, commits, and results](docs/precision.md#082-compared-with-081)).

### Before you upgrade

- **Nothing to scan is no longer a pass.** A folder with no supported platform or CI files, such as one that
  holds only an APK, printed "No open findings to fix." and exited 0. The report now says nothing was
  scanned, `scope.complete` is `false`, and masaudit exits with code 1, with or without `--fail-on`. **A CI
  job that scans such a folder will start to fail:** point it at the app's source folder.
- **XPL-020** could report a different line on each run when a function used a zip entry's name more than once,
  so a baseline entry sometimes didn't match. It now always reports the first use. If your baseline holds a
  later line, the finding shows up once more: accept it again.

### Fixed

- **A scan could hang** on a query that uses a variable made of many joined constants (AND-020).
- **AND-020** no longer reports values that can't hold text: a boolean turned into SQL (`boolToSql(seen)`), a
  number by its declared type (`feed.getId()` when it returns `long`), and a constant or a multiplication
  held in a variable.
- **A symbolic link whose target is missing** was called a hard link and made `--fail-on-incomplete` fail.
  The report now lists it as a link, JSON has it in `scope.links_not_followed`, and it doesn't fail the run.

### Found now, missed before

- **XPL-001** also reads Android value resources (`res/values*/*.xml`), so a secret pasted into
  `strings.xml` is reported.
- **AND-020** follows a query built into a variable and then passed to `rawQuery` or `execSQL`, when the
  assignment is in the same function. It doesn't follow `+=`.
- **XPL-010** recognises a fully qualified `android.util.Log.d(...)`.

## 0.8.1 — 2026-12-25

**Advice brought up to date, and links to the book's new sections.** Rules 2.4.1, 214 rules. No rule was
added or removed, and no detector fires differently, so a baseline from 0.8.0 keeps matching.

- **IOS-041** drops from medium to low. Apple ignores the App Attest environment entitlement in an app that
  is distributed through TestFlight, the App Store, or an enterprise program, so a leftover `development`
  value doesn't weaken a release. The advice now says what does matter: your server must reject development
  attestations.
- **IOS-028:** Apple's advice is one App Attest key per user on each device, not one per install.
- **XPL-014:** NIST's final timeline. It deprecates RSA and elliptic curves after 2030 and disallows them after
  2035, so the advice no longer offers a larger RSA key for data that must stay secret beyond 2030.
- **XPL-015:** the advice names OWASP's current PBKDF2 counts, 220,000 for HMAC-SHA512 and 1,400,000 for
  HMAC-SHA1. The rule still accepts the earlier minimums, so code that followed them isn't reported.
- **XPL-023:** which padding an RSA `Cipher` uses by default depends on the provider.
- **CI-013:** Claude Code 2.1.257 and later ignore `bypassPermissions` in a project's settings. Older versions
  still obey it.
- **Book links:** the React Native and Flutter rules point to the book's new Chapter 34, and CI-009, CI-011,
  CI-012, CI-013, and CI-014 to its new section on coding agents (§15.9). IOS-029 and AND-030 now point to
  the section that covers them.

## 0.8.0 — 2026-11-12

**Reports can't be hidden from, and a scan can't look cleaner than it was.** Rules 2.4.0, 214 rules. Several
ideas come from NVIDIA's [SkillSpector](https://github.com/NVIDIA/skillspector), a scanner for AI agent
skills: an incomplete scan never passes as clean, suppressions carry reasons, and hidden Unicode is shown.
A baseline from 0.7.1 keeps matching: no fingerprint changed.

### New rules

- **XPL-049 Trojan Source** (CVE-2021-42574): a bidirectional control character that makes code read
  differently from how it runs. Reported for an override anywhere in code, a control outside any string or
  comment, a right-to-left pair that spans two strings or comments, or a right-to-left or first-strong
  control left open at the end of a line. Code that handles these characters by name is left alone: a
  literal holding only control characters (`const val RLO = "\u202e"` written raw, a sanitizer's
  `'\u202a'..'\u202e'`), an isolate around a value (`"\u2068" + name + "\u2069"`), LRM and RLM marks, and
  translation files, so Arabic, Hebrew, and Persian UI text doesn't trigger it. On the 19 precision-corpus
  apps the first version reported 14 such lines, all false alarms (Signal, Element, Wikipedia). On all 116
  measured apps this one puts none in a fix list; the 6 lines it finds are test strings holding a raw
  override inside text, listed under Notes.
- **AI coding agents (CI-009 to CI-014).** A committed agent setup runs on every developer's machine that
  opens the repository, and a pull request can change it:
  - CI-009: an MCP server started with `npx`, `uvx`, `pipx run`, `pnpm dlx`, or `docker run` without an
    exact version or digest.
  - CI-010: a secret written into an MCP server's `env`, `headers`, arguments, or URL.
  - CI-011: invisible text in `AGENTS.md`, `CLAUDE.md`, Cursor rules, and similar files: Unicode tag
    characters (the finding shows what they spell), variation-selector runs, zero-width runs, and
    bidirectional controls.
  - CI-012 (*Check by hand*): an HTML or `[//]: #` comment, which no Markdown viewer shows, that orders the
    agent to ignore instructions, keep something from the user, pipe a download into a shell, or send
    secrets somewhere.
  - CI-013: committed settings that let the agent run any command (`bypassPermissions`, an unrestricted
    `Bash` allow rule, Codex's `danger-full-access` or `approval_policy = "never"`) or start every project
    MCP server without asking.
  - CI-014: a committed hook that downloads code and runs it, or runs an unpinned package.

  masaudit now reads these agent files: MCP server lists (including `.vscode/mcp.json`, the only file read
  in `.vscode`), agent settings, and the Markdown agents load as instructions. No other Markdown is read.
  Of the 116 apps measured, 55 commit agent files (over 400 files in all). CI-009 finds 3 MCP servers
  started from `@latest` or with no version, all real; the other five
  rules find nothing, which matches a reading of every hook, MCP server, and hidden comment. See
  [Accuracy](docs/precision.md#hidden-characters-and-ai-coding-agents-rules-240).

### Reports

- **Hidden characters are shown.** Bidirectional controls, Unicode tag characters, zero-width and
  invisible characters from the scanned project appear as markers such as `<U+202E>` in Markdown, JSON,
  SARIF, terminal output, and GitHub annotations, so they can't reorder or hide what a reviewer or an AI
  assistant reads. JSON keeps a finding's real `path` for tools.
- **Imported SARIF text can't shape the report.** A rule that `--import-sarif` creates takes its help text
  from the other tool's file; it was written into `SECURITY-AUDIT.md` and the SARIF help as Markdown, so
  a crafted file could add links, headings, or lines to the fix plan an AI assistant reads. It's now
  escaped, its Markdown turned into plain words, and the tool name kept to one line.
- **What wasn't scanned is reported.** Files that `exclude` leaves out are counted per glob in every
  format, and a glob that matches nothing is named. A file with a source file's name but binary content
  is listed as not scanned instead of passing as clean. JSON has a new `scope` object; SARIF lists files
  not read as `toolExecutionNotifications`.
- **`--fail-on-incomplete`** (or `fail_on_incomplete = true` in `.masaudit.ini`, or the Action's
  `fail-on-incomplete` input) exits 1 when a file of a scanned type wasn't read. `--no-fail-on-incomplete`
  turns the setting off for one run.
- **`--fail-on none`** on the command line overrides `fail_on` in `.masaudit.ini`. The Action uses it, so
  `fail-on: none` no longer depends on resetting the exit code.

### Baselines

- Baseline schema 3: an entry can have a `reason` (shown in the report, the SARIF suppression, and the
  JSON) and an `expires` date, after which its finding counts again. Set them for new entries with
  `--baseline-reason` and `--baseline-expires`; `--update-baseline` keeps the ones already in the file and
  never moves an expiry date. Schema 1 and 2 files are still read.
- Entries that match no finding (fixed, moved, or excluded) and expired entries are reported, with their
  counts in the JSON `baseline` object.
- The Action's job summary lists every accepted finding with its reason, so a pull request's reviewer
  sees what it accepted.

### Other tools

- **osv-scanner** results import with dependency-specific advice and the book's section on dependencies
  (§15.4): masaudit stays offline, and `osv-scanner ... --format sarif` then `--import-sarif` adds known
  vulnerabilities in the versions your lockfiles pin. See [Bring results from other tools](docs/team.md).

### Tests

- `tests/test_fixture_snapshot.py` runs every rule on every fixture and fails on any change in any count,
  so a new rule that fires on another rule's fixtures is caught. Adding the eight rules changed no count
  for the existing rules.
- The fuzz harness covers the agent-config parsers, the Trojan Source check, hidden-text detection, and
  baseline files, with bidirectional and tag characters among its mutations.
- masaudit's own source, tests, and docs hold no raw hidden characters: the patterns that match them are
  written as escapes, and a test fails on any raw one.

## 0.7.1 — 2026-10-27

**Two rules that were wrong in benchmark round 5 are fixed.** Rules 2.3.2. On the findings judged in
benchmark rounds 1-5, 9 false alarms leave the fix lists and no real finding does. The release only
removes findings, so a 0.7.0 baseline leaves nothing open.

### False alarms found by benchmark round 5

- **XPL-027** read a `SecRandomCopyBytes` call at the start of a line as one whose status is ignored. It
  now sees a status compared on the same line after a `guard` or `if` on the line before, and Swift's
  one-expression closure, whose status the code keeps (`let status = data.withUnsafeMutableBytes {`).
- **XPL-042** reported `Runtime.exec("logcat -f " + path)`. That form runs the program with no shell, the
  same as the argument array the rule already accepts, so a value in it can't start another command; it is
  now reported only when the program is a shell (`su -c`, `sh -c`). Code under a top-level `tool/` folder
  (Dart's place for developer scripts) counts as a build script, and XPL-042 no longer judges build scripts,
  which run on a developer's machine.
- On the 16 round 5 apps this removes 6 findings judged false and none judged real; on the 114 apps of the
  earlier rounds and corpora it removes 9 more, each checked by hand, and no finding in the vulnerable
  recall apps.

### Docs

- `scripts/review_kit.py` gives a reviewer who isn't an AI a blind copy of a benchmark round (a link to each
  judged line, no tool names or verdicts) and compares their verdicts with the published ones. Round 5's
  judgments now keep the message each judge saw.
- [Benchmark on unseen apps](docs/benchmark.md), round 5: 0.7.0 on 16 more apps. 29% (19–40%) of the
  sampled app-code findings in the fix lists were false alarms, against 33% in round 4 (the intervals
  overlap). 0.7.0's reading of what ships lowered no finding on these apps; most false alarms left are a
  check the rule missed or context a pattern can't see. `scripts/benchmark_compare.py --round 5` repeats it.
- [Use masaudit in CI](docs/ci.md) has examples for Bitrise, CircleCI, GitLab CI/CD, Travis CI, and Docker.
  A test now parses every masaudit command in the documentation, so a wrong option or format name fails CI.

## 0.7.0 — 2026-10-27

**masaudit reads what ships.** Rules 2.3.1. About a third of the false alarms judged in benchmark round 3
were in code the app never ships or never runs: demo and test modules, files no Xcode target builds, a
function nothing calls. 0.7.0 reads the Gradle module graph, Xcode target membership, and the project's
call sites, and lowers those findings to Notes; none is dropped. On the findings judged in benchmark rounds
1-4, 13 false alarms leave the fix lists and no real finding does. Reports can show two new scopes,
`unshipped` and `unused`. A baseline written by 0.6.5 leaves nothing open in the fix lists on 100 apps (one
XPL-015 finding moves to its correct line, in Notes).

### Changed

- **masaudit reads which Gradle modules ship.** It follows the module graph from the app modules that are the
  product (not a demo, sample, or test app; also Kotlin Multiplatform modules an iOS app links), through
  release, debug, and test dependencies, transitively and inside Kotlin Multiplatform test source sets.
  Findings in a module reached only through debug or test dependencies are lowered as debug or test code;
  findings in a demo app, a test harness, a desktop app, or a module nothing depends on get the new scope
  `unshipped` and are lowered four levels, to Notes. A module named anywhere masaudit can't read as a
  dependency is never called unshipped, and when the build wires modules in code (`project(name)`,
  `subprojects.filter { }`), only demo and test apps are. React Native and Flutter package modules, Gradle
  build roots, and Xcode projects in a module folder are never lowered. On the findings judged in benchmark
  rounds 3 and 4, this and the two changes below take 10 false alarms out of the fix lists and no real finding.
- **masaudit reads which files an Xcode target builds.** A Swift or Objective-C source, or an `Info.plist`,
  that no app or extension target compiles or uses (an orphan file left in the repository) gets the scope
  `unshipped`; one only test targets or a debug-named target use counts as test code; and a sample or demo
  Xcode project is unshipped. Folder references and synchronized folders count as built, a build setting
  masaudit can't resolve keeps the whole project as shipped, and Swift package, CocoaPods, and Carthage
  folders are never lowered. This takes the round 3 iOS false alarms (an unbuilt macOS `Info.plist`, a sample
  app, and an unbuilt macOS source) out of the fix lists. Xcode file paths are resolved once per project, so
  a project file with deeply nested groups no longer slows the scan.
- **Findings in a function nothing calls are lowered.** When a Kotlin function, or a private or static Java
  method, is named nowhere else in the project, its findings get the new scope `unused` and go to Notes.
  Every source, resource, build, and config file is searched with only comments left out, so a name in a
  string (reflection), a layout's `android:onClick`, a keep rule, native code, or Swift counts as a call.
  Overrides, operators, annotated entry points (`@JavascriptInterface`, `@Provides`), Java instance methods
  (a callback needs no `@Override`), and public functions of library modules are never judged. This takes
  Feeder's unused password-based key derivation out of the fix list (benchmark round 3).
- XPL-015 read `@Throws(…) fun f(` as a function named `Throws`, so it reported every `@Throws` line in the file
  as a call that passes on the weak iteration count; it also took an overload's declaration for a call. It now
  reports the one real call.
- A build type or flavor named by a constant (`create(BuildTypes.LEAK_CANARY)`) is read: a debug tool added
  through `leakCanaryImplementation` is no longer reported as shipping in release (AND-037).
- AND-021 reads the merged manifest: when the app's manifest doesn't set `allowBackup`, a library module the
  app ships with (through release dependencies) that sets it to `false`, or adds backup rules, turns backup
  off for the app, as the manifest merger does.

### Docs

- [Benchmark on unseen apps](docs/benchmark.md), round 4: 0.6.5 on 16 more apps. 33% (23–44%) of the
  sampled app-code findings in the fix lists were false alarms, against 40% in round 3 (the intervals
  overlap). The new buckets took 46% of app-code findings out of the fix lists, and none of the 30 sampled
  there was a real vulnerability; counting every bucket, about 44% are false, so the rules themselves
  didn't get more accurate. `scripts/benchmark_compare.py --round 4` repeats it; `sample --buckets` and
  `--where` draw from one bucket set or from app code or CI only.
- README: the unseen-app sentence said "40% for 0.6.5"; that figure was for 0.6.4.

## 0.6.5 — 2026-10-26

**Two new report buckets that never fail CI.** Rules 2.3.0. Three benchmark rounds on unseen apps judged
193 app-code findings: 52 came from rules that report a protection the app has nowhere, and 1 of those
was a real vulnerability; four other rules were false alarms in two or more rounds. Fixing them case by
case didn't carry over to new apps, so they move out of the fix lists.

### Changed

- **Hardening checklist.** Rules that report a missing protection (pinning AND-007/IOS-007, screenshot
  blocking AND-045/IOS-030, tapjacking AND-046, Play Integrity AND-048, App Attest IOS-028, third-party
  keyboards IOS-036, root, debugger, emulator, and hooking detection XPL-021/022/038/039, screen-lock
  check XPL-028, forced update XPL-040) now report to *Hardening checklist*, a compact list of what your
  app type should have. Rules carry a new `kind` (`weakness` or `hardening`), also in the JSON.
- **Check by hand.** Findings from rules with `confidence: manual` go to their own *Check by hand* section
  instead of *Fix before release* or *Fix soon*. AND-015 (exported component without a permission),
  IOS-015 (script message handler), IOS-019 (privacy manifest), and XPL-009 (plain-HTTP URL) are now
  `manual`: each was a false alarm in two or more benchmark rounds.
- **`--fail-on` no longer counts either bucket**, and SARIF reports them at `note` level with a
  security severity of low at most, so GitHub's default code scanning check doesn't fail on them. A
  pipeline that failed on one of these rules before passes now; the findings are still in every report.
- Severity, fingerprints, and baselines are unchanged. A missing protection reported from test or debug
  code keeps the usual downgrade instead of joining the checklist.

**The trade-off.** Re-scored on the findings judged in benchmark rounds 1–3, false alarms in *Fix before
release* and *Fix soon* drop from 50 to 15, and real findings from 17 to 15 (the other 2 are under *Check
by hand*). That is the same data the rules were picked from, so round 4 will measure it on new apps. On
the deliberately vulnerable recall apps, every finding is still reported at the same severity, but 17 real
ones are now under *Check by hand* instead of *Fix before release*: AND-015 in DIVA and InsecureBankv2,
RN-008 in DVRN and DIRNA, RN-007 in RN-CTF, IOS-012 in DVIA. A rule leaves *Check by hand* once it
measures at 90% precision on unseen apps.

### Docs

- [Benchmark on unseen apps](docs/benchmark.md), round 3: 0.6.4 on 16 more apps. 40% of the sampled
  app-code findings were false alarms (29–52%), no better than round 2: the causes are spread over 22
  rules. The page says why, and what comes next (reading what ships from the project structure, and
  marking noisy rules *Check by hand*). `scripts/benchmark_compare.py --round 3` repeats it.

## 0.6.4 — 2026-10-26

**Fewer false alarms on apps no rule was tuned on.** Rules 2.2.4. Benchmark round 2 measured 0.6.3 on 18
more unseen apps and found 45% of its sampled app-code findings were false alarms. This release fixes the
causes of 21 of those 25, each with a test; nothing a judge called real was lost, the recall apps keep
every finding at its severity, and a baseline from 0.6.3 leaves nothing new open. On new code expect
fewer false alarms than 0.6.3 gave, but more than the after-fix figures in
[the benchmark](docs/benchmark.md), which come from the samples the fixes were written for.

### False alarms found by benchmark round 2

Each has a fixture that 0.6.3 gets wrong.

- XPL-009 skips XML and XMP namespace URLs (a type named for namespaces, `ns.` hosts), captive-portal
  checks that are plain HTTP by design (`generate_204`, captive.apple.com), and placeholder hosts
  (`not.required`).
- IOS-019 skips unit-test host apps and Mac apps (SDKROOT macosx, a Flutter `macos/` runner).
- AND-015 skips AndroidX's MediaTransferReceiver, which the system output switcher needs exported. An
  exported screen that reads nothing from its intent keeps its severity: DIVA's and InsecureBankv2's show
  credentials or move money without any input.
- RN-008 accepts a WebView limited by `originWhitelist` to named https origins.
- XPL-010 skips constants that name an option (`$kOptionAllowDeepLinkPassword`).
- XPL-017 skips files whose gRPC channels all go to the device itself (127.0.0.1).
- XPL-040 counts a version-blocking screen (`AppVersionBlocker`, `useAppVersionBlockCheck`).
- AND-031 skips loaders that unpack native libraries from the app's own APK.
- AND-047 skips keep rules in a module where minify is only ever set to false.

### Docs

- [Benchmark on unseen apps](docs/benchmark.md), round 2: 0.6.3 on 18 more apps no rule was tuned on.
  45% of the sampled app-code findings were false alarms (35% without one outlier file), worse than
  round 1; CI findings held up. The page lists the causes, the next release's work list.
  `scripts/benchmark_compare.py --round 2` repeats it.

## 0.6.3 — 2026-10-26

**Fewer false alarms and more found, measured on apps no rule was tuned on.** Rules 2.2.3. A new
[benchmark](docs/benchmark.md) scanned 21 unseen apps with masaudit, mobsfscan, Semgrep, and rnsec: about
1 in 4 of 0.6.2's app-code findings there were false alarms, against 1 in 10 on the tuned corpus. This
release fixes the causes it found, and the gaps the 0.6.2 fixtures turned up. Every change has a test;
on the 29-app corpus it removed only false alarms, and a baseline from 0.6.2 leaves nothing new open.

### False alarms fixed (from the 0.6.2 fixtures)

- KMP-003 counted only OkHttp's `CertificatePinner` as Android pinning. An unexpired `<pin-set>` in the
  network security config, which Android enforces for OkHttp and Ktor, now counts too.
- FLT-002 no longer flags `setString('locale', x).then((_) => refreshToken())`: the value now ends at the
  call's own `)`.

### Missed cases now found

- iOS:
  - IOS-003: Swift's `tlsMinimumSupportedProtocol`, Objective-C's `TLSMinimumSupportedProtocolVersion`,
    and a TLS maximum below 1.2.
  - IOS-033: the deprecated `sec_protocol_options_set_tls_min_version`.
  - IOS-023: the preference name held in a constant, and `true as NSNumber`.
  - IOS-031: Objective-C folder arguments built from nested messages.
  - IOS-032: Objective-C `openURL:` and Handoff handlers, and a host block-list, which isn't an
    allowlist.
  - IOS-035: an encoded object written straight to the App Group container.
  - IOS-040: a declared subdomain no longer covers its siblings (`api-eu.mixpanel.com` isn't
    `api.mixpanel.com`).
  - IOS-043: one view's `.autocorrectionDisabled()` no longer hides fields in other views (a view
    that contains the field still covers it).
  - IOS-044: the C Network.framework API with TLS turned off.
  - IOS-045: an HTML constant read through `Self.` or a type name.
  - IOS-046: one write excluded from backup no longer hides another write in the same file.
- Flutter:
  - FLT-001: static methods and closure variables that accept every certificate.
  - FLT-002: values across commas, such as `jsonEncode({... 'token': ...})`; and a push or device
    word now clears only that word.
  - FLT-004: webview_flutter_android's `setAllowFileAccess(true)` with JavaScript on.
  - FLT-005: the `InAppBrowser` subclass override.
- Kotlin Multiplatform:
  - KMP-002: fully qualified names in sub-packages.
  - KMP-004: a log level held in a constant.
  - KMP-005: each challenge handler is judged on its own, so a file where one function evaluates trust
    and another doesn't is reported.

### False alarms found by the benchmark

Each has a test; on the 29-app corpus the change removed only false alarms.

- Code that only runs in the IDE's preview counts as debug code: Jetpack Compose functions annotated
  `@Preview` (or a multi-preview annotation), SwiftUI `#Preview` blocks, and `PreviewProvider` structs;
  so do `mock`, `fake`, and `stub` folders in a shipping source set.
- IOS-019 skips a sample or demo Xcode project (SampleBrowser, ExampleApp) next to the real app.
- CI rules skip jobs switched off with `if: false`; CI-005 counts a Gradle task that pushes tags
  (`reckonTagPush`) as a push.
- IOS-017 rates a sign-in callback low when `ASWebAuthenticationSession`, FlutterWebAuth2, or the app's
  own web view receives it: no other app can catch the code, though one can still start a sign-in as
  yours. A redirect that goes through the OS keeps its severity.
- AND-045 reports screen protection as unknown, not missing, when a local Flutter package outside the
  scanned folder could set `FLAG_SECURE`.
- AND-050 no longer reports BouncyCastle added with `addProvider`, which puts it last; only
  `insertProviderAt(…, 1)` replaces the platform's provider.
- XPL-045 no longer reports a time passed into a function, such as a TOTP code; a hash of the time still
  counts. XPL-034 ignores enum cases and constants that name an event (`.addressAutofillPromptShown`).
- IOS-015 skips empty or log-only handler stubs; AND-015 accepts Wear OS complication and watch-face
  settings screens, which the system opens.

### Speed

- SARIF import checks whether a result's path is inside the scanned folder by name before looking it up.
  Another machine's paths (`/home/runner/...`, an automount on macOS) cost about 2 ms a result to look
  up, so a 20,000-result file took about 40 seconds.
- Debug-guard checks (`if (kDebugMode)`, `assert(...)`) and FLT-004's settings lookup read an index built
  once per file instead of rescanning the code before every hit; on crafted Dart files with thousands of
  hits that took 0.5 to 0.7 s on Python 3.9, and now under 0.1 s.
- AND-046 and AND-076 look up a button's or field's later settings from one pass per file. A file with
  thousands of buttons or text fields took 0.7 to 0.8 s (4 s on a slow CI runner); it now takes 0.2 s.

### Docs

- [Benchmark on unseen apps](docs/benchmark.md): masaudit, mobsfscan, Semgrep, and rnsec on 21 apps no
  rule was tuned on, with a judged sample and every loss; `scripts/benchmark_compare.py` repeats it.

IOS-022 still checks Podfiles and imports only: a Swift package is linked only when code imports it, and
the import check covers that.

## 0.6.2 — 2026-10-26

**Fixes from a third audit, aimed at the code the first two reached least:** iOS build settings, Flutter,
Kotlin Multiplatform, `--fix-safe`, SARIF import, and the workflow reader. Rules 2.2.2. On the 29-app
corpus (19 native, 10 React Native) every finding is unchanged, with the same fingerprints, so a baseline
from 0.6.1 keeps working.

### Crashes and hangs

- **A lone UTF-16 surrogate stopped every report** (exit 2). An Xcode project string such as `"\UD800"`
  decoded to one, and JSON, SARIF, and Markdown output couldn't encode it. Such characters are now
  replaced in every snippet, message, imported SARIF result, and file masaudit writes, and in terminal
  output. A file whose name isn't valid UTF-8 is skipped and listed under *Not scanned*.
- **xcconfig files that include each other many times** were re-read for every path through the includes:
  nine files with six includes each took 12 seconds, and more never finished. Each file is now resolved
  once per configuration, with at most 500 files. The result is the same, including where the depth limit
  and include cycles cut the chain.
- **Nine more crafted inputs** took 3 to 17 seconds on a 200 KB file and now take under 0.5 s: FLT-001,
  FLT-002, FLT-003, FLT-004, and FLT-005 (callback references, constant keys, nested calls and closures),
  KMP-004 (nested `install(Logging)` blocks), KMP-006 and Android `putString` with thousands of constant
  keys, and a 200 KB xcconfig that includes itself. `--fix-safe` on a manifest with thousands of comments
  took hours and now takes 0.01 s. Each rewrite gives the same results as before; tests compare the two.
- A deeply nested SARIF file or baseline gives a clear error instead of "internal error".

### Safety

- `--fix-safe --yes` writes the manifest the way reports are written: a new file replaces it, so a link
  planted at that path is never written through. The file keeps its permissions.
- Saving the app type replaces a hard-linked `.masaudit.ini` instead of reading it.
- The Kotlin and Java files masaudit reads to detect Android skip links, like every other read.

### Accuracy

- **`exclude` now applies to files masaudit reports by name without reading them:** keystores (CI-006),
  private key files (XPL-019), and source maps (RN-017). A lockfile or privacy manifest in an excluded
  folder still counts as present (CI-008, IOS-019). When a project has more than 200,000 files, the report
  says the name listing stopped, and CI-008 and IOS-019 don't report a file missing.
- **YAML anchors in workflows:** `permissions: *defaults` and `- *checkout` now stand for what the anchor
  marks, as GitHub reads them, so CI rules see aliased permissions and steps. Aliases can add at most 5,000
  nodes per file and nest 32 levels, so a file of aliases to aliases can't stall the scan. An unclosed `[`
  or quote in a workflow no longer hides the rest of the file.
- **SARIF import:** results for files outside the scanned folder are skipped with a note instead of being
  reported with another machine's path; a relative path under another machine's `%SRCROOT%` is read
  against the scanned folder. The 20,000-result limit now covers all runs in a file, and each source file
  is read once.
- False alarms fixed, each with a fixture: FLT-002 on constant values such as
  `setString('token_type', 'Bearer')`; FLT-008 on `--obfuscate` written on the next line of a folded
  (`run: >`) command; IOS-026 when the prompt is requested from Objective-C; IOS-040 on links to a
  vendor's help or docs site; IOS-042 on `options &= ~XML_PARSE_NOENT`; IOS-043 counted a text field built
  in a closure twice.
- Reports list the iOS notes in the same order on every run.

### Tests and docs

- 31 thinly tested Flutter, KMP, and iOS rules have a second vulnerable case and a near miss each.
- The fuzzer covers the Flutter and KMP rules, xcconfig includes, and the SARIF importer.
- [Accuracy and speed](docs/precision.md) says how small the Flutter and KMP corpus is, and that crafted
  slow inputs are fixed as audits find them rather than ruled out.
- Bug-report and pull-request templates, and CODEOWNERS.

## 0.6.1 — 2026-10-25

**A security fix for the GitHub Action, and fixes from a five-part audit of 0.6.0** (code, safety,
docs, release, and a newcomer's first run). If you run the Action on pull requests, update to v0.6.1.

### Security

- **The Action could run code from the repository it scanned.** Its Python calls ran from the checkout,
  so a pull request that added a `masaudit/` folder or a `json.py` replaced the scanner or the standard
  library: it ran with the job's token and could pass the `fail-on` gate. Every call now runs in
  Python's isolated mode with the Action's own source. CI scans a checkout with both files planted.
- **Files masaudit writes inside the scanned folder no longer follow links.** A symbolic link planted as
  `SECURITY-AUDIT.md`, the baseline, or `.masaudit.ini` made masaudit overwrite the file it pointed to.
  The link is now replaced by a new file, and a FIFO or device there is refused. A linked `.masaudit.ini`
  isn't read, so an error message can't print a line of another file.
- **Secrets next to a secret-like name are masked in every snippet,** whichever rule matched the line:
  `clientSecret = "..."`, `password=...` inside a string, `setItem('password', '...')`. Before, only the
  value the rule matched was masked, so a second secret on the line showed. Baseline fingerprints don't
  change.
- **File and folder names with control characters are skipped and listed under *Not scanned*.** A
  folder name with a newline could print a forged line, such as a GitHub `::error` command.
- **`--fix-safe --yes` ignores git submodules,** whose own config could make `git status` run a command.
- **A symbolic link to a hard link is treated as a hard link** (skipped), and a folder that can't be read
  is listed under *Not scanned* instead of being left out silently.

### React Native and Expo

- **Managed Expo apps get the protection checks.** With no `android/` or `ios/` folder, root, debugger,
  emulator, and hooking detection, forced update, screen lock, screenshot and overlay protection, Play
  Integrity, App Attest, third-party keyboards, and R8 were listed under *Checked, nothing found*. They now
  run on the app config (R8 reads expo-build-properties), and the report says that the native checks saw
  only the config, with `npx expo prebuild` for a full check.
- RN-001 treats a write inside `if (__DEV__)` as debug code.
- react-native-device-attest counts as attestation (AND-048, IOS-028, XPL-021).
- The fixes for AND-045, AND-046, AND-048, IOS-028, IOS-030, IOS-036, and XPL-021, XPL-022, XPL-038, and
  XPL-039 say what to use in React Native. XPL-029 is now "App code writes a secret into the WebView's DOM",
  since it also reads JavaScript.
- `minSdkVersion rootProject.ext.minSdkVersion`, as the React Native template writes it, is read from the
  root `ext` block instead of being reported as a value masaudit can't resolve.

### Fixes

- A Kotlin or Java string holding `putString(...)` sample code stopped the scan (exit 2).
- A form feed, U+0085, or U+2028 in a file shifted every later snippet and inline suppression by a line.
- **The baseline doesn't cover a new copy of an accepted line.** Two identical lines shared one
  fingerprint, so a pasted copy of a baselined weakness was accepted too. Each copy now has its own
  fingerprint. A baseline written before 0.6.1 keeps covering every identical line until
  `--update-baseline` rewrites it, so upgrading turns no accepted finding new.
- AND-027 reports an app module that never sets `isMinifyEnabled`: the Android Gradle plugin leaves R8 off
  by default. Flutter apps and convention plugins that set it are left alone.
- A Kotlin or Java file in a shipping source set is no longer treated as a test because its name ends in
  `Test` or `Spec`, and an iOS or JavaScript folder named Catalog, Internal, or Showcase is no longer
  treated as debug code.
- Suppressed and baselined findings no longer also appear under *Checked, nothing found*.
- Keeping your app type at the first-run question records the suggested type as reviewed, so the warning
  doesn't repeat. Saving the type replaces an existing `app_type` line instead of adding a second one, and
  a `.masaudit.ini` with a byte-order mark (Windows Notepad) is read.
- Reports say "an ecommerce app", and iOS findings name the app, not the `ios` folder.
- A malformed SARIF import and a baseline path that can't be written give a clear error instead of
  "internal error".

### Speed

Five crafted inputs took 25 seconds to hours on a 200 KB file; each now scans in under a second: a run of
`#` in Swift, `Math.random(` repeated on one line (Java, Dart), unclosed and nested calls in Kotlin, spaces
after a Gradle block name, and blank lines in an xcconfig. A test scans each one.

### Packaging and docs

- `masaudit.pyz` and the Claude Code plugin include the license texts.
- The release checks that the wheel holds every module and scans a React Native fixture before publishing.
- The fuzz job covers the React Native parsers.
- The skill points to `fixes-react-native.md`. The docs say which tests aren't reported, how a managed Expo
  app is checked, and that commands written as `masaudit` run as `uvx masaudit` with uv.

## 0.6.0 — 2026-10-25

**React Native, JavaScript and TypeScript included. Rules 2.2.0: 20 new React Native rules (207 in
total), and 32 cross-platform rules that now read JavaScript and TypeScript.** Until 0.5.0, masaudit
scanned only a React Native app's `android/` and `ios/` folders. Now it reads the app's JavaScript,
TypeScript, `package.json`, Expo config, and bundled `.env` files too, and a managed Expo app with no
native folders gets the Android and iOS checks that apply to its `app.json`. Independent reviewers
judged every finding the change adds to 10 open-source React Native apps: 57 of 63 are real (90%).
RN-007, RN-008, RN-015, and XPL-008 are under 90% there and marked *Check by hand*; XPL-036 is at 96%
across both corpora. Recall on three deliberately vulnerable React Native apps went from 6 to 21 of 28.
The 19-app native corpus doesn't change. [Accuracy and speed](docs/precision.md#react-native-precision)
has the tables.

- **New React Native rules (RN-001 to RN-020):**
  - Storage and secrets: tokens in AsyncStorage, unencrypted MMKV, or redux-persist (RN-001); secrets
    bundled through `.env`, `EXPO_PUBLIC_` variables, `@env`, or Expo `extra` (RN-002).
  - Network: request and response logging in release (RN-003); JS networking that accepts any
    certificate (RN-004); npm dependencies taken from a git branch, a plain-HTTP address, or `*`, and registries over HTTP or
    with TLS checks off (RN-019).
  - WebView: local file access (RN-005); any origin or URL scheme allowed (RN-006); a URL from
    navigation params or user input with no allowlist (RN-007, *Check by hand*); a bridge that trusts
    the page (RN-008, *Check by hand*).
  - Platform: deep-link data reaching `openURL`, `fetch`, a WebView, or navigation (RN-009); `eval` and
    `new Function` on strings (RN-010); SQLite queries joined from strings (RN-011); native modules that
    run a shell command or open a path sent from JavaScript (RN-020).
  - Auth and crypto: a biometric check that only returns a boolean (RN-012); crypto-js deriving the key
    from a passphrase string (RN-013).
  - Build and release: unsigned over-the-air updates through CodePush or expo-updates (RN-014),
    console output in release (RN-015, *Check by hand*), Hermes turned off (RN-016), a source map inside the app
    (RN-017), and debug tooling that connects in release builds (RN-018).
- **32 cross-platform rules read JavaScript and TypeScript,** among them hardcoded secrets and keys
  (XPL-001 to XPL-003, XPL-011), plain HTTP and WebSocket URLs (XPL-009), secrets in logs and on the
  clipboard (XPL-010, XPL-012), weak crypto and randomness (XPL-004, XPL-006 to XPL-008, XPL-013 to
  XPL-016, XPL-045), staging endpoints (XPL-036), OAuth flows (XPL-037), and HTML injection (XPL-046).
  The absence rules (root, debugger, emulator, and hooking detection, forced update) count React Native
  libraries and calls as evidence.
- **Android and iOS rules understand React Native and Expo:** pinning libraries count as pinning
  (AND-007, IOS-007); react-native-keychain and expo-secure-store accessibility classes (IOS-008,
  IOS-009); WebView props in JSX (AND-011, AND-013, IOS-014); and a managed Expo app's `app.json` for
  cleartext, backup, permissions, App Transport Security, and the privacy manifest. Fixes for these
  rules now say what to change in a React Native or Expo app.
- **A comparison with rnsec,** a React Native scanner, rule by rule: of its 105 rules, 61 are covered,
  14 in part, and 30 left out on purpose. See [Compared with rnsec](docs/compare-rnsec.md).
- **Foundations for JavaScript:**
  - The lexer handles template literals with nested `${...}`, regex literals, and JSX text, so strings
    and comments are found correctly in ordinary React Native files. It is checked against a reference
    implementation on 600,000 fuzzed inputs.
  - React Native is detected only from a `react-native` or `expo` dependency in `package.json`. Before,
    any Node project with an `index.js` counted.
  - Jest, Detox, and Maestro tests, mocks, and Storybook stories are scoped as test or debug code; code
    inside `if (__DEV__)` counts as debug code; a backend in `server/` or `backend/` isn't scanned as app
    code. `.expo`, `dist`, `web-build`, and `coverage` folders are skipped.
  - `.jsx`, `.mjs`, `.cjs`, `.env`, `.npmrc`, and `.yarnrc` files are read.
- **Faster on large JavaScript apps:** several app-type clues and evidence checks start with their
  literal text, which Python's regex engine finds faster. Expensify (107 MB of JavaScript) scans in about
  14 seconds instead of 21.
- **Hardening from an independent code review:** an `app.json` with a number or an object where Expo
  expects a list no longer stops the scan; `!(__DEV__)` and `false === __DEV__` count as release code; a
  Kotlin package or Swift group named `e2e` or `jest` is no longer taken for tests; and two checks that a
  minified file could make quadratic are linear again (one of them, the test-import check, predates
  0.6.0). From the final review: a native `stories` folder (a Stories feature) is no longer taken for
  Storybook and lowered as debug code; lower-case test source sets such as `src/androidtest/` count as
  tests; a JWT secret is found even when a variable named like a secret comes first in the file; an
  array literal nested hundreds of levels deep no longer stops the scan; and a long run of spaces after
  `import` no longer slows the import reader. The cache that pairs brackets in a large file was pushed
  out by short texts asked about in between, so some crafted 200 KB files took 1.7 seconds; they now
  take 0.3. The lexer finds where a regex literal ends with a few searches instead of stepping through
  each character class, so a file of unclosed `/[` lexes 3 to 6 times faster, with the same result.
- **False alarms removed after the independent review:** Apple's documented `http://maps.apple.com`
  link is not plain-HTTP traffic (XPL-009); mixed-content mode on a WebView showing inline HTML with no
  https base (AND-011); WebView file-URL switches and `originWhitelist={['*']}` when the app vets every
  navigation with `onShouldStartLoadWithRequest` (RN-005, RN-006); no pinning reported when React
  Native's HTTP client comes from a class that isn't in the repository (AND-007, now a note); and build
  scripts in an app package's own `tools/` or `scripts/` folder counted as shipping console output
  (RN-015).

## 0.5.0 — 2026-10-25

**Rules 2.1.0: 15 new rules (187 in total) and fixes to 20 existing ones.** Recall on apps with
planted weaknesses (OWASP MASTG demos, DIVA, InsecureBankv2, DVIA-v2) went from 70 to 126 of the 133
that a source scanner can see. The new and changed rules were written from those misses, so expect
less on unseen code; [Accuracy and speed](docs/precision.md#recall-on-apps-with-known-weaknesses) has
the method and every remaining miss. On the 19-app precision corpus they add 3 findings, all real, and
remove none.

- **New Android rules:** SSLSocket without a host-name check (AND-073), keystore keys unlocked long
  after authentication (AND-074), WebView that opens any URL (AND-075), sensitive fields the keyboard
  learns (AND-076).
- **New iOS rules:** sensitive fields the keyboard learns (IOS-043), sockets without TLS (IOS-044), a
  password field inside web-view HTML (IOS-045), secret files backups copy (IOS-046), hosts missing
  from `NSPinnedDomains` (IOS-047, *Check by hand*).
- **New cross-platform rules:** hardcoded credential checks and backdoors (XPL-043), secrets written to
  plain files (XPL-044), tokens taken from the clock (XPL-045), HTML injection in web pages (XPL-046),
  native buffer overflows from Java input (XPL-047), page data read in the page's own JavaScript world
  (XPL-048).
- **Fixed misses in existing rules,** for example: `MASTestApp` or `Contest` was taken for a test
  build; accept-all trust after a `guard let` unwrap; multi-line weak-TLS calls; bare
  `addJavascriptInterface`; plain tokens in a file that encrypts something else; cleartext and file
  access allowed by old targetSdk defaults; keys reaching `SecretKeySpec` through a helper; weak
  PBKDF2 through a wrapper; Core Data, Realm, and raw-SQL password columns.
- **False alarms removed:** a boolean extra named like a PIN, NSFileProtection comparisons, pinning
  done in an NSURLConnection delegate, a DOM read reported as a write, and `android:password="true"`
  fields.
- **Android projects are detected from their imports** when there is no manifest or Gradle file.
- **Hardening from an independent code review:**
  - Two crashes fixed: a WebView client whose `= false` body starts on the next line, and a number of
    more than 4,300 digits (Python 3.11+ refuses to convert it). Every place that reads a number from
    the scanned project now rejects absurd ones, including older rules.
  - Eleven checks that a crafted file could make quadratic are linear again, three of them in rules
    older than 0.5.0 (XPL-033 layout tags, KDF constants, and the HTTP scheme constant). A test scans
    each crafted file in under 3 seconds.
  - A regex in the new IOS-004 unwrap check could backtrack exponentially (found by CodeQL).
  - The AND-076 fix snippet set an OTP field to a phone keyboard; it now shows `number` and
    `textNoSuggestions` separately.
- **React Native is named in the README and the docs:** masaudit scans the native `android/` and `ios/`
  folders; the JavaScript isn't scanned yet.
- **`.html` pages and Core Data models are scanned.**
- `scripts/corpus.py` downloads the precision corpus at fixed commits, scans it, and compares scans.

- **Colors work in the terminal.** Since 0.1.0, the summary printed color codes as text (` [1m`)
  instead of colors: text cleaning ran after coloring and removed the escape character. Text from
  the scanned project is now cleaned before colors are added, and it still can't add its own.
- **GitHub Action job summary:** the run's page shows the app type, the verdict, and the top fixes.
- **Skipped files are reported.** Source and config files left out for safety (over the size limit,
  hard links, symbolic links out of the folder, FIFOs, unreadable files, the 200,000-file cap) are
  listed under *Residual risk*, so a skipped manifest never looks clean.
- **At most 50 findings per rule per file,** with a note giving the total, so a generated or crafted
  file can't flood the report or the SARIF upload.
- **SARIF paths are percent-encoded** (spaces, `#`, `%`, non-ASCII), as URI references must be.
- **README demo GIF,** recorded from this release with `scripts/demo.tape`.
- **Release:** the GitHub release is created with `gh release create` instead of a third-party
  action.
- **Repository hygiene:** test fixtures use a placeholder for the fake Google API key, and the
  deliberately old dio in a fixture is marked as test data for OSV-Scanner and Scorecard.

## 0.4.3 — 2026-10-24

From an independent audit before launch (newcomer walkthrough, docs against code, production
readiness).

- **GitHub Action:**
  - Paths in code scanning and annotations are now relative to the repository root when `path` is a
    subfolder. Before, alerts in a monorepo pointed at files that don't exist.
  - New `category` input (default `masaudit`). SARIF no longer sets `automationDetails`, whose ID
    changed with the detected platforms and overrode the upload category. Alerts from 0.4.2 and
    earlier were filed under `masaudit/<platforms>`; close them once, after your first 0.4.3 scan.
  - `fail-on: none` never fails on findings, even when `.masaudit.ini` sets `fail_on`.
  - `fail_on` is read by masaudit itself, so `FAIL_ON = low` or an empty value behaves as it does
    locally.
  - A tool error (exit code 2) fails the scan step with an error annotation, instead of a later,
    unrelated upload error.
- **Safety:**
  - A FIFO or device file in the scanned folder can no longer hang the scan.
  - `--fix-safe --yes` refuses to run `git status` when the folder's own `.git/config` sets a filter
    or diff command, which git would run.
- **Fixes:** `--explain AND-002` says the safe fix applies to `AndroidManifest.xml` only; the `.pyz`
  hint says `py` on Windows; `--help` says baselined findings are accepted, not ignored.
- **Docs:** the README and the tutorial show the paths without AI and with AI side by side; the
  tutorial explains the clue and what to do when the question doesn't appear; Windows `.pyz`
  commands use the full path; many corrections from checking every claim against the code.
- **Release:** the release fails if the tag doesn't match the version; the GitHub release waits for
  the approved PyPI upload; the release `.pyz` is byte-identical to the skill's bundled copy;
  setuptools 84.1.0 for the build (GHSA-xmj3-9gf7-h52w); Dependabot watches the pinned Python tools.
- **Packaging:** the full CC BY-SA 4.0 legal text, the license expression in the plugin and
  citation, and documentation, source, issue, and changelog links on PyPI.

## 0.4.2 — 2026-10-24

- **Documentation reorganized** by what you need: a tutorial on the demo app, how-to guides (app
  type, fixing, CI, team, AI assistants), reference pages (install, command line, config file,
  output formats, rules), and explanations (how it works, accuracy and speed). Old `docs/usage.md`
  links still work.
  - New reference topics: every way to install and upgrade, environment variables, skipped folders
    and files, the SARIF severity mapping, and the `--fail-on` default.
  - Corrected: the report ends with the AI fix plan, not *Residual risk*; the pre-commit hook always
    passes `--fail-on high`; `app_type_reviewed` silences that type even for new evidence.
- **GitHub Action: new `baseline` input,** so older apps can fail CI only on new findings.
- **The terminal's "Next" hint names the command you ran:** `uvx masaudit` or `pipx run masaudit`
  instead of `masaudit`, which isn't on your PATH under uvx or pipx run.
- **The `--fix-safe` hint appears only when a safe fix would change a file.** It no longer appears
  for a debuggable release build in Gradle, which masaudit never edits.

## 0.4.1 — 2026-10-24

- **Check your app type.** When the code suggests a riskier app type than the one chosen, masaudit
  warns instead of switching silently.
  - The warning names the evidence, the type that fits, how many checks the choice skips on this
    project's platforms, and which findings it hid under *Not needed*.
  - It shows in the terminal, at the top of the report, in JSON (`profile.warnings`), in SARIF
    (`toolConfigurationNotifications`), and as a GitHub Actions annotation on the evidence file. The
    first-run question offers to switch.
  - Evidence that changes nothing stays a quiet clue: a payment SDK in a news app runs the same checks.
  - `app_type_reviewed` in `.masaudit.ini` silences a suggestion the team reviewed and decided against.
- **Clues are evidence, not words.**
  - Clues are read only from shipping code, never tests, sample apps, or comments, and matched by
    package, import, pod, or Flutter package name.
  - New kinds: payment SDKs worldwide, Google Pay and Apple Pay, open banking, identity verification,
    MDM, game engines, and smart-home APIs.
  - False clues found on 19 real apps are gone: a view controller named `cvc`, "paypal" in a list of
    websites, Android Auto in a podcast player, and `.pkpass` attachments shown in a messenger.
  - Biometric and attestation clues are removed; their rules already report what matters.
- **About 3x faster.** Signal for Android went from 17.5 s to 5.6 s end to end, with identical
  findings on all 21 test apps.
  - The lexer is 9x faster, proven identical on 41,583 files and 280,000 fuzzed inputs.
  - One shared needle index answers the literal prefilters of most rules.
  - Patterns that defeated the regex engine now jump between literals.
- **Fixed slow paths a crafted repository could trigger:**
  - code files that took 5 seconds to 4 minutes each;
  - build scripts with cubic cost;
  - a workflow parser and a comment stripper that were quadratic.

  All are linear now, with tests.
- **Fixed:** on Windows, patterns broke on files with CRLF line endings. Every rule fixture now also
  runs with CRLF in CI.
- **Docs:** a shorter README with a quick start on the first screen, real terminal output, and a
  corrected accuracy section; new [usage](docs/usage.md) and [CI](docs/ci.md) guides; speed numbers
  in docs/precision.md. A test keeps the README's numbers in sync with the code.
- The "assumed general app" note now says MAS-L1+P, as it has been since 0.2.0. Shared text helpers
  moved to `textscan.py` and `guards.py`; `scripts/benchmark.py` times a scan per rule.

## 0.4.0 — 2026-10-24

**172 rules, up from 77, measured on 19 real apps.** (79 rules fired on those apps and were reviewed;
the rest are checked by their test fixtures.)

- **New rules:**
  - 32 Android (AND-035 to AND-065, AND-072), 21 iOS (IOS-022 to IOS-042), and 32 cross-platform
    (XPL-011 to XPL-042).
  - 6 Flutter (FLT-003 to FLT-008), 3 KMP (KMP-004 to KMP-006), and AND-034.
  - They cover hardcoded keys, tokens in plain preferences, broken ciphers, weak key derivation,
    Zip Slip, Dirty Stream, debug tools and DEBUG code in release, privacy manifests and
    required-reason APIs, IDFA without ATT, screenshot and overlay protection, and more.
  - First MAS-R rules: Play Integrity, App Attest, R8 keep rules, and root, debugger, emulator, and
    hooking detection. They apply only to banking, identity, loyalty, and game apps.
- **OWASP coverage:** 52 of the 78 MASWE weaknesses (was 29), and 132 MASTG tests cited (was 55).
- **Precision:**
  - Two rounds of review on Signal, Bitwarden, Wikipedia, Nextcloud, Element, DuckDuckGo,
    Thunderbird, and 12 more apps. The second round was independent of the builders.
  - Every false positive was fixed with a test fixture. Every rule is now at 90% precision or better
    on that corpus, or marked *Check by hand*. See docs/precision.md.
  - Biggest fixes: exported components that must be public (share targets, media services, widgets),
    SQL built only from app-owned values, random numbers outside security code, comments that
    silenced the pinning check, and CI findings ranked by who owns an action.
- **Smarter scope:**
  - Exact test folders and case-sensitive test file names (ABTest.kt is production code).
  - Debug-only code under `BuildConfig.DEBUG`, `#if DEBUG`, or `kDebugMode`, and non-release
    Gradle variants and internal modules.
  - Xcode shipping configurations read from each scheme's archive action.
- **Acknowledged findings:** Android Lint `tools:ignore`, lint.xml, and zizmor.yml policies are
  shown one level lower, with the reason from the source. They are never dropped.
- **More files:** large Xcode project files (up to 16 MiB), C/C++, storyboards, xibs, podspecs, shell
  scripts, and Fastfile.
- **Breaking:** severities and buckets changed for many rules, so `rules_version` is 2.0.0. Baselines
  made with 0.3.0 still load, but some findings now show as new.

## 0.3.0 — 2026-10-24

- **Flutter (Dart) source scanning.** Until now masaudit read a Flutter app's Android and iOS
  configuration but not its Dart code.
  - The cross-platform rules now read `.dart` files: hardcoded secrets (XPL-001 to XPL-003), ECB and
    CBC through package:encrypt and PointyCastle (XPL-004, XPL-005), fixed IVs such as
    `IV.allZerosOfLength` and `IV.fromUtf8('...')` (XPL-006), MD5 and SHA-1 from package:crypto
    (XPL-007), dart:math `Random()` in code that handles tokens or nonces (XPL-008), plain-HTTP URLs
    and `Uri.http(...)` (XPL-009), and tokens passed to `print`, `debugPrint`, or `log` (XPL-010).
  - New `FLT-001`: `badCertificateCallback` that returns `true` (TLS bypass, critical).
  - New `FLT-002`: tokens or passwords written to shared_preferences; use `flutter_secure_storage`.
  - The Android and iOS pinning checks (AND-007, IOS-007) no longer skip Flutter apps. Dart-side
    pinning (`SecurityContext(withTrustedRoots: false)`, `setTrustedCertificatesBytes`, Dio's
    `validateCertificate`, or a pinning package in `pubspec.yaml`) counts as pinning. Native-only
    pinning is listed under residual risk, because Dart's HttpClient has its own TLS stack and
    ignores it. React Native apps are still skipped.
  - The lexer understands Dart raw strings (`r'...'`), `'''` strings, and nested block comments.
  - Cross-platform rules now run on projects that are only Flutter (`pubspec.yaml`).
- README, the Claude Code plugin, the skill, and the GitHub Action now name Flutter as a supported
  platform.
- Rules version 1.1.0 (two new rules, Dart patterns in ten existing ones).

## 0.2.0 — 2026-10-23

- **App types:** 13 instead of 11, so every common app has a clear choice.
  - New: `identity` (eID, government, password manager, VPN, carrier), `loyalty` (points, coupons,
    gift cards, tickets), and `device-control` (smart locks, home devices, cars).
  - `fintech` is merged into `banking`; `--app-type fintech` and saved `.masaudit.ini` files still
    work. More aliases, such as `restaurant`, `rewards`, `dating`, and `smart-home`.
  - `general` now includes privacy checks (MAS-P), which the book recommends for every app that
    handles user data. Descriptions fit an 80-column terminal.
  - New code clues suggest `loyalty`, `identity`, `device-control`, and crypto wallets. The card
    clue no longer fires on the word "pan".
- **Fixed:** the Android pinning check went silent when any comment or test mentioned "pinning",
  and missed TrustKit added as a Gradle dependency. Found by scanning a real app.
- **Fixed:** `--import-sarif` mapped Android Lint's AllowBackup to the backup-pin rule and
  SetJavaScriptEnabled to the JavaScript-bridge rule. Every mapping now names its rule explicitly
  and is tested.
- **Fixed:** a crafted workflow file with a stray `}` inside `[...]` made the scanner hang. Found by
  the new fuzz tests.
- The closing hint shows the command you actually ran (`uvx masaudit`, `python3 masaudit.pyz`, ...)
  and offers `--fix-safe` only when a safe fix exists. `--fail-on` says why it exits 1.
- The report heading "What was checked and held" is now "Checked, nothing found".
- README: valid CI workflow, pre-commit snippet, prerequisites, XML suppression syntax, and plain
  definitions of SARIF, MAS profiles, and baselines.
- Added: coverage-guided fuzzing of every parser in CI, CodeQL, ruff, and the signed provenance
  bundle as a release asset. The release build uses setuptools 84 (CVE-2026-59890).

## 0.1.1 — 2026-10-23

- Fixed: `action.yml` was not valid YAML, so the GitHub Action failed to load (and Dependabot
  could not read it). CI now runs the Action itself on every change.

## 0.1.0 — 2026-10-23

- First version: risk-calibrated scanning for Android, iOS, Kotlin Multiplatform, and GitHub Actions;
  Markdown, JSON, and SARIF reports; inline suppressions and baselines; safe auto-fix preview;
  SARIF import from Android Lint, mobsfscan, Semgrep, and zizmor; a GitHub Action; a pre-commit hook;
  and a portable Agent Skill packaged as a Claude Code plugin.
