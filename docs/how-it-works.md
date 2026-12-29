[masaudit documentation](README.md) › How masaudit works

# How masaudit works

This page explains the ideas behind masaudit's results: why the app type matters, how a finding
lands in its bucket, and what masaudit never does.

## Most scanners give every app the same list

A debug flag left on, a test server that accepts any certificate, a token written to the log: most
mobile security problems are settings and code that got past review. Many scanners find them. But
they give a news app and a bank the same list, so a news app is told to pin certificates and detect
rooted phones. Those controls add cost and outage risk for no gain, and the team learns to ignore the
tool.

masaudit's answer is to ask first what the app protects, then scale the advice to it.

## App types map to OWASP MAS profiles

OWASP's Mobile Application Security project defines four testing profiles:

| Profile | Assumes | For |
|---|---|---|
| **L1** | The phone's OS can be trusted; other apps are the attackers | Every app |
| **L2** | The OS can't be trusted (rooted or jailbroken phones, physical access) | Sensitive data or functions: health, finance |
| **R** | The app's own user is the attacker: reverse engineers, cheaters | Apps protecting their own logic or assets |
| **P** | Personal data handling (privacy) | Every app that handles user data |

Each [app type](app-type.md) maps to a set of these profiles. A news app is L1 and P; a banking app is
all four. Each rule belongs to one or more profiles. A few rules, such as certificate pinning, apply
only to listed app types.

## How a finding gets its bucket

1. **Does your app need it?** If none of the rule's profiles is in your app type, or the rule is
   limited to other app types, the finding goes to **Not needed for your app**, with the reason. It is
   never dropped, so you can disagree.
2. **How severe is it here?** The rule's severity is the starting point (a detector can rate one hit
   higher or lower, and the finding says why). A finding in code that
   usually doesn't ship is lowered: two levels in debug code, four in tests and in Gradle modules no
   shipped mobile app uses, such as a multiplatform module's desktop or web code. masaudit works out debug conditions
   instead of looking for the word: `if (BuildConfig.DEBUG)` is debug code, `if (BuildConfig.DEBUG || force)` ships. A card number or password passed to the app's own logger counts as debug code when that logger
   writes only in a debug build (`AppLog.d` that logs under `if (BuildConfig.DEBUG)`). masaudit reads the Gradle module graph from the app modules that are the
   product: a module reached only through debug or test dependencies counts as debug or test code, and a
   demo app, test harness, desktop app, or module nothing depends on counts as *unshipped*. When the
   build wires modules together in code it can't read, it decides only the demo and test apps. For iOS,
   masaudit reads which files each Xcode target builds: a source or `Info.plist` no app or extension
   target uses, or a sample or demo Xcode project, counts as *unshipped*, and a file only test targets
   use counts as test code; Swift package, CocoaPods, and Carthage folders are never lowered. A finding in
   a Kotlin function, or a private or static Java method, that nothing in the project names counts as
   *unused* and is lowered the same way. A finding your team
   already marked as intentional for another tool, such as Android Lint's `tools:ignore`, is lowered
   one level and shows that decision.
3. **Which bucket?** Critical and high go to **Fix before release**; medium and low to **Fix soon**;
   informational to **Notes**. Two kinds of finding go to their own buckets instead, which never fail
   `--fail-on`:
   - **Hardening checklist:** a protection the app has nowhere, such as root detection or App Attest.
     It's advice for your app type, not a flaw in a line of code.
   - **Check by hand:** a finding from a rule that often misreads code (its confidence is `manual`).
     Confirm it before you fix it.

   A missing protection reported from test or debug code keeps the usual downgrade instead; a *Check by
   hand* finding there is lowered too, and stays in *Check by hand*.
4. **Accepted?** A suppression with a reason, or a baseline entry, moves the finding to *Accepted
   earlier*. It stays visible, with its reason, but doesn't count. A baseline entry past its `expires`
   date no longer accepts its finding.

## When the code disagrees with your app type

masaudit also reads evidence of risk in code that ships, such as card-number fields or a health data
API. If the evidence suggests a riskier type whose checks yours skips, it warns you instead of
changing the type: only you know whether that code ships and what the app protects. See
[Check your app type](app-type.md#when-masaudit-says-check-your-app-type).

## What masaudit reads, and what it doesn't

masaudit reads source and configuration: manifests, Gradle files, `Info.plist`, Xcode projects and
schemes, entitlements, Kotlin, Java, Swift, Objective-C, Dart, JavaScript, TypeScript, and C or C++
code, and GitHub workflows. Code rules run after comments are removed, so a comment never triggers a
finding.

- **AI coding agents:**
  - **MCP servers:** `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`,
    `.codex/config.toml`, and the servers a Claude Code subagent lists.
  - **Settings and hooks:** `.claude/settings.json`, `.codex/config.toml`, `.codex/hooks.json`,
    `.gemini/settings.json`, `.cursor/hooks.json`, `.cursor/permissions.json`, `.github/hooks/`, and the
    scripts in each tool's `hooks` folder.
  - **Skills:** `SKILL.md`, the Markdown beside it, and its scripts, in the `skills` folder of `.claude`, `.agents`,
    `.github`, `.gemini`, and `.cursor`.
  - **Instructions:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`,
    `.github/copilot-instructions.md`, and the rule, prompt, command, and agent folders of Cursor,
    Windsurf, Cline, Copilot, Claude Code, and Gemini CLI. No other Markdown is read.
  - **Not read:** an MCP server's own code, anything set up only on your computer, and links to folders.

- **React Native and Expo:** a project is React Native when a `package.json` lists `react-native` or
  `expo` as a dependency. masaudit then reads the JavaScript and TypeScript (`.js`, `.jsx`, `.ts`,
  `.tsx`, `.mjs`, `.cjs`), `package.json`, the Expo config (`app.json`, `app.config.*`, `eas.json`), the
  `.env` files that build tools compile into the app, and `.npmrc` and `.yarnrc`, along with the native
  `android/` and `ios/` folders. A managed Expo app commits no native folders: `expo prebuild` generates
  them from its config, so masaudit checks what the config sets and reports missing protections
  (screenshots, root detection, attestation, and the like) against it. For the full native check, run
  `npx expo prebuild` and scan again. JavaScript tests (`__tests__`, `__mocks__`, `*.test.*`,
  `*.spec.*`, and `e2e`, Detox, and Maestro folders) aren't reported. Storybook stories (`*.stories.*`
  and the `.storybook` folder) and code inside `if (__DEV__)` count as debug code, and bundler and Babel
  configs as build scripts. A backend kept in the same repository (`server/`, `backend/`, or
  `api-server/`) isn't scanned as app code.
- **Firebase rules:** Firestore and Cloud Storage rules (`.rules`), `database.rules.json`, and the files `firebase.json`
  names. It reads only the files in your repository, not the rules that are live in your Firebase project.
- **SQL files:** SQLDelight files (`.sq`, `.sqm`), and `.sql` files that ship with the app: in an `assets`,
  `res/raw`, `Resources`, or `composeResources` folder, or under `ios/`. Any other `.sql` file is most often a server's,
  so it isn't read.
- **Built apps:** it doesn't read APK or IPA files. To test a built app and the running app, use a
  tool such as [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) alongside masaudit.
- **Skipped folders:** build output, dependencies, and tool folders are never scanned: `build`, `out`,
  `generated`, `intermediates`, `.cxx`, `.externalNativeBuild`, `.gradle`, `DerivedData`, `Pods`,
  `Carthage`, `node_modules`, `.dart_tool`, `.build`, `.swiftpm`, `xcuserdata`, `.expo`, `.expo-shared`,
  `dist`, `web-build`, `coverage`, version-control and
  IDE folders, and Python virtual environments. The report doesn't list them. To skip more, use `exclude` in the
  [config file](config.md).
- **Your own code in a folder with one of those names** is scanned when the name is `build`, `out`, `generated`,
  `intermediates`, `coverage`, or `dist` and the folder is inside your source: `src/<source set>/java` or `kotlin`,
  a Swift package's `Sources`, `lib` in a Flutter app, or `src` beside a `package.json` (there, `dist` and `out` are
  still skipped). A `build` folder next to a module's own project file, such as `build.gradle.kts`, is always build
  output. If you scan a folder inside the source rather than the project, masaudit can't tell, and skips it.
- **Skipped files:** files over 2 MiB (16 MiB for `project.pbxproj`), hard links, symbolic links to
  folders, symbolic links to files outside the folder, and anything that isn't a regular file, such
  as a FIFO. A scan reads at most 200,000 files; in a
  larger repository, scan each app's folder separately. A file with a source file's name but binary
  content isn't read either. The report's *Residual risk* section lists every source or config file it
  skipped, and why, and how many files each `exclude` glob left out; `--fail-on-incomplete` turns a
  skipped file into a failed run. A symbolic link whose target is missing is listed there too, but it
  doesn't fail the run, because there is no file to read.
- **Nothing to scan:** a folder with no supported platform or CI files, such as one that holds only an
  APK, is never a clean result. The report says nothing was scanned, and masaudit exits with code 1.
- **Where it runs:** see [Install and upgrade](install.md).

It can't see your server, how the app behaves at runtime, or your business logic, which is where many
breaches happen. Every report has a *Residual risk* section for that reason.

In the terminal, *App type* and *Rules* show your app type and its MAS profiles. In JSON, `profile` holds both.

## Safe to run on any code

masaudit treats the project it scans as untrusted:

- It never builds or runs your code, and never follows a symbolic link out of the folder it scans.
- It makes **no network calls** (a test enforces it) and sends no telemetry.
- It refuses XML entity tricks, caps file sizes, and scans crafted files in linear time, so a hostile
  repository can't stall it.
- It masks secret values in every output.

To report a vulnerability in masaudit, see the
[security policy](https://github.com/hossam9k/masaudit/blob/main/SECURITY.md).

## Where the rules come from

Every rule cites a section of the free book
[*Mobile Application Security: A Study Book for Engineers*](https://github.com/hossam9k/mobile-app-security),
and OWASP's catalog IDs: MASWE (weaknesses), MASVS (controls), and MASTG (tests). How each rule was
checked on real apps is in [Accuracy and speed](precision.md).
