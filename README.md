# masaudit

**Find the security problems in your mobile app that matter for your kind of app.**

[![ci](https://github.com/hossam9k/masaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/hossam9k/masaudit/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hossam9k/masaudit/badge)](https://scorecard.dev/viewer/?uri=github.com/hossam9k/masaudit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15835/badge)](https://www.bestpractices.dev/projects/15835)
[![PyPI](https://img.shields.io/pypi/v/masaudit)](https://pypi.org/project/masaudit/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/hossam9k/masaudit/blob/main/LICENSING.md)

masaudit is a free scanner for the source code of **Android, iOS, React Native, Kotlin Multiplatform,
and Flutter** apps. It asks what kind of app you're building, then sorts what it finds into **fix
before release**, **fix soon**, or **not needed for your app**, and says why. A banking app is told to
pin certificates. A news app isn't.

[App types](https://github.com/hossam9k/masaudit/blob/main/docs/app-type.md) include banking, shopping,
health, social, games, news, and **point of sale** (tills, card readers, and tap to pay).

- **Private:** your code stays on your machine. No account, no telemetry.
- **Practical:** each finding says why it matters, how to fix it, and how to check the fix.
- **No AI needed:** an AI assistant can help with the fixes, but it's optional.

![masaudit asks what kind of app it is, then shows the top fixes; the same app scanned as a news app has 18 findings marked Not needed](https://raw.githubusercontent.com/hossam9k/masaudit/main/docs/demo.gif)

## Quick start

You need Python 3.9 or later. Open a terminal in your project's root folder and run **one** of these.
The first needs [uv](https://docs.astral.sh/uv/), the second needs [pipx](https://pipx.pypa.io/), and
the third is a single file that works offline:

```bash
# With uv
uvx masaudit .

# With pipx
pipx run masaudit .

# With the single file
python3 ~/Downloads/masaudit.pyz .
```

For the single file, first download `masaudit.pyz` from the
[latest release](https://github.com/hossam9k/masaudit/releases/latest). On Windows, run
`py $HOME\Downloads\masaudit.pyz .` in PowerShell.

Then:

1. Answer one question: "What kind of app is this?"
2. Open the report it writes, `SECURITY-AUDIT.md`. It lists your app's weaknesses, so if your repository is
   public, add it to `.gitignore`.
3. Start with the top fixes.

[Getting started](https://github.com/hossam9k/masaudit/blob/main/docs/getting-started.md) walks you
through your first scan and first fix, in about ten minutes.

## Update masaudit

uv and pipx can keep using an older copy, so ask for the newest one:

| You use | To update |
|---|---|
| uv | `uvx masaudit@latest .` |
| pipx | `pipx run --no-cache masaudit .` |
| The single file | Download it again from the [latest release](https://github.com/hossam9k/masaudit/releases/latest) |
| The Claude Code plugin | See [Update the plugin](https://github.com/hossam9k/masaudit/blob/main/docs/ai-assistants.md#update-the-plugin) |

To see which version you have, add `--version` in place of the dot, as in `uvx masaudit --version`.
[Install and upgrade](https://github.com/hossam9k/masaudit/blob/main/docs/install.md) covers pip and the
other ways to run it, and the
[changelog](https://github.com/hossam9k/masaudit/blob/main/CHANGELOG.md) says what changed.

## The same code, two kinds of app

The repository includes [Acme Wallet](https://github.com/hossam9k/masaudit/tree/main/examples/acme-wallet),
a demo app that is insecure on purpose. Here is what masaudit says about it:

| | As a **banking** app | As a **news** app |
|---|---|---|
| Fix before release | 10 | 8 |
| Fix soon | 12 | 12 |
| Check by hand (rules that often misread code) | 3 | 1 |
| Hardening checklist (extra protections, such as root detection) | 14 | 0 |
| Not needed for your app | 0 | 18, each with the reason |
| Full report | [banking report](https://github.com/hossam9k/masaudit/blob/main/docs/sample-report-banking.md) | [news report](https://github.com/hossam9k/masaudit/blob/main/docs/sample-report-news.md) |

In the terminal, the news scan looks like this (shortened):

```text
$ uvx masaudit examples/acme-wallet --app-type news
App type:   content (from --app-type)
Platforms:  android, ios, ci
Rules:      2.8.0, for OWASP MAS profiles L1+P
Clue:       Found a payment SDK (Stripe) in android/app/build.gradle.kts - ecommerce may fit

Not ready to release: fix 8 issues first.

  Fix before release:    8
  Fix soon:             12
  Check by hand:         1   confirm each one before you fix it
  Not needed:           18   for a content app

Top fixes:
  1. [critical] Release build is debuggable
     android/app/build.gradle.kts:17 (AND-002)
  2. [critical] WebView ignores TLS certificate errors
     .../WalletApi.kt:40 (AND-004)
  3. [critical] pull_request_target workflow checks out the pull request's code
     .github/workflows/release.yml:10 (CI-003)
```

## Choose your next step

| You want to | Read |
|---|---|
| Fix what the report found | [Read and fix the report](https://github.com/hossam9k/masaudit/blob/main/docs/fixing.md) |
| Pick the right app type, from news to banking to point of sale | [Choose your app type](https://github.com/hossam9k/masaudit/blob/main/docs/app-type.md) |
| Scan every pull request | [Use masaudit in CI](https://github.com/hossam9k/masaudit/blob/main/docs/ci.md) |
| Add it to an older app, or share settings | [Use masaudit in a team](https://github.com/hossam9k/masaudit/blob/main/docs/team.md) |
| Fix findings with an AI assistant | [Use masaudit with an AI assistant](https://github.com/hossam9k/masaudit/blob/main/docs/ai-assistants.md) |
| See everything | [Documentation](https://github.com/hossam9k/masaudit/blob/main/docs/README.md) |

**In GitHub Actions,** the step looks like this. The
[CI guide](https://github.com/hossam9k/masaudit/blob/main/docs/ci.md) has the complete workflow:

```yaml
- uses: hossam9k/masaudit@<commit-sha> # v0.12.0
  with:
    app-type: banking
    fail-on: high
```

**In Claude Code,** install the plugin and start a scan. Codex, GitHub Copilot, Cursor, Gemini CLI, and
other [Agent Skills](https://agentskills.io) tools can use the same skill:

```text
/plugin marketplace add hossam9k/masaudit
/plugin install masaudit@masaudit
/masaudit:scan
```

## What it checks

219 rules: 70 Android, 47 iOS, 20 React Native, 51 cross-platform code, 8 Flutter, 17 CI and supply
chain, 6 Kotlin Multiplatform. They cover 52 of the 78 weaknesses in OWASP's MASWE catalog and
cite 140 OWASP MASTG tests.

| Area | Examples |
|---|---|
| **Network** | Unencrypted traffic, ignored certificate errors, old TLS versions |
| **Storage** | Tokens saved in plain text, weak Keychain settings, secrets in backups, tokens, passwords, and card numbers in logs, saved card numbers and security codes |
| **Cryptography** | Hardcoded keys, broken ciphers, predictable random values |
| **Platform** | Exposed Android components, unsafe deep links and WebViews, SQL injection, Zip Slip |
| **Sign-in** | Fingerprint or face checks that can be bypassed |
| **Privacy** | Sensitive permissions, tracking without consent, missing privacy manifests |
| **Build and CI** | Debuggable releases, committed signing keys, unsafe GitHub Actions workflows |
| **AI coding agents** | Skills and hooks that download and run code, MCP servers that are unpinned or use plain HTTP, hidden instructions in `AGENTS.md`, settings that allow any command |
| **React Native and Expo** | Tokens in AsyncStorage, secrets in the app bundle, unsigned over-the-air updates |
| **Tampering** | Root, debugger, and hooking detection, for the app types that need it |

[Rules](https://github.com/hossam9k/masaudit/blob/main/docs/rules.md) lists every rule with its reason
and fix, and its OWASP IDs where they apply.

## How accurate it is

**Expect some false alarms.** We publish the numbers, including the bad ones:

| Measured on | Result |
|---|---|
| 16 apps the rules had never seen (0.7.0) | 29% of the sampled app-code findings in the fix lists were false alarms (likely range 19–40%). About 1 in 6 was a vulnerability as described; most of the rest matter less than they sound. |
| CI findings in the same apps | 1 of 30 was a false alarm |
| 19 apps used to improve the rules (0.4.0) | 78 of the 79 rules that found something were right at least 90% of the time |
| Apps that are vulnerable on purpose, also used to improve the rules | Found 126 of 133 planted weaknesses (95%), and 21 of 28 in React Native apps (75%) |
| Speed (0.10.0) | About 7 seconds for DuckDuckGo for Android (about 11,000 files) on an Apple M5 laptop |

The first two rows are the best guide to what you'll see. AI reviewers judged those samples, not
independent human experts, and every verdict is published so you can check it:
[benchmark](https://github.com/hossam9k/masaudit/blob/main/docs/benchmark.md) and
[accuracy and speed](https://github.com/hossam9k/masaudit/blob/main/docs/precision.md).

## What it can't do

- **It can't prove your app is secure.** It doesn't see your server, how the app behaves when it runs,
  or mistakes in your business logic. For a high-risk app, also get a professional security test.
- **It doesn't read built apps** (APK or IPA files), and it has no list of known vulnerable
  dependencies. It can [import results](https://github.com/hossam9k/masaudit/blob/main/docs/team.md) from tools that do,
  such as osv-scanner.
- **It doesn't scan web or Windows tills.** For point of sale, it reads the Android, iOS, React Native,
  Kotlin Multiplatform, or Flutter app. It doesn't check the payment terminal itself, or whether a shop
  meets PCI DSS.
- **It can't tell you that a skill or MCP server is trustworthy.** It reads the ones set up in your
  project for known risky patterns. It doesn't read an MCP server's own code, or skills installed only on
  your computer.
- **It skips build output, dependencies, and tool folders without listing them.** Your own code in a
  package named `build` or `generated` is scanned: see
  [what masaudit reads](https://github.com/hossam9k/masaudit/blob/main/docs/how-it-works.md#what-masaudit-reads-and-what-it-doesnt). The report does list
  the files it tried to read and couldn't, such as one over 2 MiB.

masaudit never builds or runs your code, makes no network calls while it scans, and masks secrets in
its reports. [How masaudit works](https://github.com/hossam9k/masaudit/blob/main/docs/how-it-works.md)
explains how.

## Where it fits with other tools

These tools do different jobs, and they work well together:

| | masaudit | MobSF | mobsfscan | Android Lint |
|---|---|---|---|---|
| Reads | Source code | Built apps and source code | Source code | Source code |
| Platforms | Android, iOS, React Native, Kotlin Multiplatform, Flutter, GitHub Actions | Android, iOS, Windows, React Native and other hybrid apps | Android, iOS, React Native and other hybrid apps | Android |
| Runs the app to test it | No | **Yes** | No | No |
| Sorts findings by the kind of app you have | **Yes** | No | No | No |
| Install | One file, uv, pipx, pip, or GitHub Action | Docker | pip, Docker, or GitHub Action | Comes with Android Studio and the Android SDK command-line tools |

From each project's public documentation, December 2026. If something is wrong or out of date,
please [open an issue](https://github.com/hossam9k/masaudit/issues).

## Contributing

**Have a question?** [Ask it in Discussions](https://github.com/hossam9k/masaudit/discussions/categories/q-a).

**Found a false alarm? Telling us is the most useful thing you can do.** Use the
[false-positive form](https://github.com/hossam9k/masaudit/issues/new?template=false-positive.yml).
To add a rule, see [CONTRIBUTING.md](https://github.com/hossam9k/masaudit/blob/main/CONTRIBUTING.md).
To report a security problem in masaudit itself, see
[SECURITY.md](https://github.com/hossam9k/masaudit/blob/main/SECURITY.md).

## About

Built by **Hossam Atef**, a mobile engineer, as the practical companion to his free book,
[*Mobile Application Security: A Study Book for Engineers*](https://github.com/hossam9k/mobile-app-security).
Every rule links to the section of the book that explains it.

masaudit is free. If it helps you, you can [sponsor it](https://github.com/sponsors/hossam9k).

## License and legal

- **License:** the code is Apache-2.0, the fix snippets are MIT-0 (paste them into any app), and the
  explanations are CC BY-SA 4.0. The reports masaudit writes about your app are yours to keep and share.
  [LICENSING.md](https://github.com/hossam9k/masaudit/blob/main/LICENSING.md) has the details and credits.
- **Not an OWASP project:** masaudit uses the public [OWASP MAS](https://mas.owasp.org/) (Mobile
  Application Security) standards as a reference. OWASP doesn't endorse it, and a clean report doesn't
  mean your app complies with any standard.
- **Other names:** product names and trademarks belong to their owners. Naming them here doesn't mean
  they endorse masaudit.
- **Your responsibility:** scan only code you have permission to use. masaudit comes without a warranty.
