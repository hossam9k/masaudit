# SPDX-License-Identifier: Apache-2.0
"""The rules' code, one module per platform and topic (`android_network`, `ios_storage`, …).

`<platform>_code` reads source text, `<platform>_project` and `android_modules` read the project's structure, and the
topic modules hold the rules. A topic module imports the shared ones, never another topic, and the shared ones never
import a topic. A name with a leading underscore is private to this package, not to its module.
"""

# The modules that register rules. Listed, not discovered: a zipapp can't list its files on every supported Python.
MODULES = (
    "agents", "android_build", "android_ipc", "android_keys", "android_network", "android_privacy", "android_sql",
    "android_storage", "android_webview", "cards", "ci", "cross_build", "cross_crypto", "cross_firebase", "cross_input",
    "cross_logging", "cross_network", "cross_random", "cross_replay", "cross_resilience", "cross_secrets", "cross_storage", "flutter",
    "ios_build", "ios_network", "ios_privacy", "ios_storage", "ios_webview", "kmp", "rn_build", "rn_network",
    "rn_platform", "rn_storage", "rn_webview",
)
