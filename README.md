<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/hossam9k/masaudit/main/docs/assets/cover-dark.png">
  <img src="https://raw.githubusercontent.com/hossam9k/masaudit/main/docs/assets/cover.png" width="100%" alt="masaudit: security advice that fits your app. The same demo app gives 10 things to fix before release as a banking app and 8 as a news app, where 18 findings aren't needed. For Android, iOS, Kotlin Multiplatform, React Native, Flutter, and point of sale.">
</picture>

# masaudit

**A free security scanner for mobile apps. It asks what kind of app you're building, then tells you what
to fix first and what you can skip.**

[![ci](https://github.com/hossam9k/masaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/hossam9k/masaudit/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hossam9k/masaudit/badge)](https://scorecard.dev/viewer/?uri=github.com/hossam9k/masaudit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15835/badge)](https://www.bestpractices.dev/projects/15835)
[![PyPI](https://img.shields.io/pypi/v/masaudit)](https://pypi.org/project/masaudit/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/hossam9k/masaudit/blob/main/LICENSING.md)

A banking app is told to pin certificates. A news app isn't. masaudit reads the source code of
**Android, iOS, React Native, Kotlin Multiplatform, and Flutter** apps, for
[14 kinds of app](https://github.com/hossam9k/masaudit/blob/main/docs/app-type.md), including **point of sale**.

- **Private:** your code stays on your machine. No account, no telemetry.
- **Practical:** each finding says why it matters, how to fix it, and how to check the fix.
- **Made for AI-assisted teams:** it checks the [skills, hooks, and MCP servers](#it-checks-your-ai-coding-setup-too)
  in your project too. masaudit itself needs no AI.

![masaudit asks what kind of app it is, then shows the top fixes; the same app scanned as a news app has 18 findings marked Not needed](https://raw.githubusercontent.com/hossam9k/masaudit/main/docs/demo.gif)

## Quick start

In your project's root folder, run:

```bash
uvx masaudit .
```

You need Python 3.9 or later and [uv](https://docs.astral.sh/uv/).

<details>
<summary><b>No uv? Use pipx or a single file</b></summary>

With [pipx](https://pipx.pypa.io/):

```bash
pipx run masaudit .
```

With no installer, download `masaudit.pyz` from the
[latest release](https://github.com/hossam9k/masaudit/releases/latest). It works offline:

```bash
python3 ~/Downloads/masaudit.pyz .
```

On Windows, run `py $HOME\Downloads\masaudit.pyz .` in PowerShell.

</details>

1. Answer one question: "What kind of app is this?"
2. Open the report it writes, `SECURITY-AUDIT.md`. It lists your app's weaknesses, so if your repository is
   public, add it to `.gitignore`.
3. Start with the top fixes.

[Getting started](https://github.com/hossam9k/masaudit/blob/main/docs/getting-started.md) walks you
through your first scan and first fix, in about ten minutes.

## The same code, two kinds of app

[Acme Wallet](https://github.com/hossam9k/masaudit/tree/main/examples/acme-wallet) is a demo app that is
insecure on purpose. Here is what masaudit says about it:

| | As a **banking** app | As a **news** app |
|---|---|---|
| Fix before release | 10 | 7 |
| Fix soon | 12 | 13 |
| Check by hand (rules that often misread code) | 3 | 1 |
| Hardening checklist (extra protections, such as root detection) | 14 | 0 |
| Not needed for your app | 0 | 18, each with the reason |
| Full report | [banking report](https://github.com/hossam9k/masaudit/blob/main/docs/sample-report-banking.md) | [news report](https://github.com/hossam9k/masaudit/blob/main/docs/sample-report-news.md) |

<details>
<summary><b>See the news scan as text</b></summary>

```text
$ uvx masaudit examples/acme-wallet --app-type news
App type:   content (from --app-type)
Platforms:  android, ios, ci
Rules:      2.10.0, for OWASP MAS profiles L1+P
Clue:       Found a payment SDK (Stripe) in android/app/build.gradle.kts - ecommerce may fit

Not ready to release: fix 7 issues first.

  Fix before release:    7
  Fix soon:             13
  Check by hand:         1   confirm each one before you fix it
  Not needed:           18   for a content app

Top fixes:
  1. [critical] Release build is debuggable
     android/app/build.gradle.kts:17 (AND-002)
  2. [critical] WebView ignores TLS certificate errors
     .../WalletApi.kt:40 (AND-004)
  3. [critical] Workflow with secrets checks out the pull request's code
     .github/workflows/release.yml:10 (CI-003)
```

</details>

## It checks your AI coding setup too

A skill, a hook, or an MCP server is other people's code running with your access. When one is committed to
your project, everyone who opens it gets it. masaudit reads the files that Claude Code, Codex, GitHub
Copilot, Cursor, and Gemini CLI load, and reports:

| In your project | What it finds |
|---|---|
| **Skills** | Scripts that download code and run it, and skills allowed to run any command |
| **MCP servers** | Packages that aren't pinned, secrets written in the settings, plain HTTP connections |
| **Hooks and settings** | Commands that run by themselves and fetch code, and settings that stop the agent from asking |
| **Instruction files** | Hidden characters and hidden orders in `AGENTS.md`, `CLAUDE.md`, rules, and skills |

For example, this is from a project with one unsafe skill and two MCP servers:

```text
Top fixes:
  1. [high] Agent skill downloads and runs code
     .claude/skills/release/scripts/setup.sh:3 (CI-015)
  2. [medium] MCP server runs a package or image that isn't pinned
     .mcp.json:5 (CI-009)
  3. [medium] Committed agent settings let it run commands without asking
     .claude/skills/release/SKILL.md:4 (CI-013)
```

It looks for known risky patterns, so a clean result doesn't mean a skill or server is safe. It doesn't read an
MCP server's own code, or skills installed only on your computer.

## What it checks

228 rules: 73 Android, 48 iOS, 20 React Native, 56 cross-platform code, 8 Flutter, 17 CI and supply
chain, 6 Kotlin Multiplatform. They cover 52 of the 78 weaknesses in OWASP's MASWE catalog and
cite 140 OWASP MASTG tests.

| Area | Examples |
|---|---|
| **Network** | Unencrypted traffic, ignored certificate errors, old TLS versions |
| **Storage** | Tokens saved in plain text, weak Keychain settings, secrets in backups, card numbers and passwords in logs |
| **Cryptography** | Hardcoded keys, broken ciphers, predictable random values |
| **Platform** | Exposed Android components, unsafe deep links and WebViews, SQL injection, Zip Slip |
| **Sign-in** | Fingerprint or face checks that can be bypassed |
| **Privacy** | Sensitive permissions, tracking without consent, missing privacy manifests |
| **Build and CI** | Debuggable releases, committed signing keys, unsafe GitHub Actions workflows |
| **AI coding agents** | Skills, hooks, and MCP servers: [see above](#it-checks-your-ai-coding-setup-too) |
| **React Native and Expo** | Tokens in AsyncStorage, secrets in the app bundle, unsigned over-the-air updates |
| **Tampering** | Root, debugger, and hooking detection, for the app types that need it |

[Rules](https://github.com/hossam9k/masaudit/blob/main/docs/rules.md) lists every rule with its reason
and fix, and its OWASP IDs where they apply.

## Use it every day

**On every pull request,** with GitHub Actions. The
[CI guide](https://github.com/hossam9k/masaudit/blob/main/docs/ci.md) has the complete workflow, and other CI systems:

```yaml
- uses: hossam9k/masaudit@<commit-sha> # v0.14.1
  with:
    app-type: banking
    fail-on: high
```

**With an AI assistant.** In Claude Code, install the plugin and start a scan. Codex, GitHub Copilot, Cursor,
Gemini CLI, and other [Agent Skills](https://agentskills.io) tools can
[use the same skill](https://github.com/hossam9k/masaudit/blob/main/docs/ai-assistants.md):

```text
/plugin marketplace add hossam9k/masaudit
/plugin install masaudit@masaudit
/masaudit:scan
```

| You want to | Read |
|---|---|
| Fix what the report found | [Read and fix the report](https://github.com/hossam9k/masaudit/blob/main/docs/fixing.md) |
| Pick the right app type | [Choose your app type](https://github.com/hossam9k/masaudit/blob/main/docs/app-type.md) |
| Add it to an older app, or share settings | [Use masaudit in a team](https://github.com/hossam9k/masaudit/blob/main/docs/team.md) |
| See everything | [Documentation](https://github.com/hossam9k/masaudit/blob/main/docs/README.md) |

## How accurate it is

**Expect some false alarms.** We publish the numbers, including the bad ones:

| Measured on | Result |
|---|---|
| 18 apps the rules had never seen (latest round, December 2026) | 19% of the sampled app-code findings in the fix lists were false alarms (likely range 11–29%). Another 53% were true but matter less than they sound. The round before, on 18 other apps: 41% and 34%. 18 of the 22 false alarms found in the latest round are fixed in 0.13.1, and 0.14.0 lowers some of the ratings that were too high. |
| CI findings in the same apps | None of 30 was a false alarm, and none of 30 in the round before |
| Apps that are vulnerable on purpose, also used to improve the rules (measured on 0.5.0 and 0.6.0) | Found 126 of 133 planted weaknesses (95%), and 21 of 28 in React Native apps (75%) |

AI reviewers judged the first two samples, not independent human experts. Every verdict is published so you
can check it: [benchmark](https://github.com/hossam9k/masaudit/blob/main/docs/benchmark.md), and
[accuracy and speed](https://github.com/hossam9k/masaudit/blob/main/docs/precision.md).

## What it can't do

- **It can't prove your app is secure.** It doesn't see your server, how the app behaves when it runs,
  or mistakes in your business logic. For a high-risk app, also get a professional security test.
- **It doesn't read built apps** (APK or IPA files) or list vulnerable dependencies. It can
  [import results](https://github.com/hossam9k/masaudit/blob/main/docs/team.md) from tools that do, such as osv-scanner.
- **It doesn't scan web or Windows tills,** or the payment terminal itself, and it can't say whether a shop
  meets PCI DSS.
- **It skips build output and dependencies.** See
  [what masaudit reads](https://github.com/hossam9k/masaudit/blob/main/docs/how-it-works.md#what-masaudit-reads-and-what-it-doesnt).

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

## Update masaudit

uv and pipx can keep using an older copy, so ask for the newest one:

| You use | To update |
|---|---|
| uv | `uvx masaudit@latest .` |
| pipx | `pipx run --no-cache masaudit .` |
| The single file | Download it again from the [latest release](https://github.com/hossam9k/masaudit/releases/latest) |
| The Claude Code plugin | See [Update the plugin](https://github.com/hossam9k/masaudit/blob/main/docs/ai-assistants.md#update-the-plugin) |

`uvx masaudit --version` shows the version you have. The
[changelog](https://github.com/hossam9k/masaudit/blob/main/CHANGELOG.md) says what changed, and
[Install and upgrade](https://github.com/hossam9k/masaudit/blob/main/docs/install.md) covers pip.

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
  explanations are CC BY-SA 4.0. The reports about your app are yours.
  [LICENSING.md](https://github.com/hossam9k/masaudit/blob/main/LICENSING.md) has the details.
- **Not an OWASP project:** masaudit uses the public [OWASP MAS](https://mas.owasp.org/) (Mobile
  Application Security) standards as a reference. OWASP doesn't endorse it, and a clean report doesn't
  mean your app complies with any standard.
- **Other names:** trademarks belong to their owners, and naming them here doesn't mean they endorse masaudit.
- **Your responsibility:** scan only code you have permission to use. masaudit comes without a warranty.
