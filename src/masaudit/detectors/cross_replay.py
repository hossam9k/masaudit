# SPDX-License-Identifier: Apache-2.0
"""Session replay that records the screen with masking turned off (book §18.4)."""

from __future__ import annotations

import dataclasses
import re
from typing import Iterable, Optional

from masaudit.context import Context, Hit, detector
from masaudit.detectors.cross_code import CODE, _files_with, _hit_at, _js_sources, js_dev_guarded
from masaudit.model import Rule

# Sentry, PostHog: `maskAllText = false`, `maskAllTextInputs: false`, `setMaskAllText(false)`. Mixpanel: an empty
# `autoMaskedViews`. All of them mask by default, so each line is a choice somebody made.
_UNMASKED = re.compile(
    r"\b(?:maskAll(?P<a>Texts?|TextInputs|Inputs|Images)\s{0,20}[=:]\s{0,20}false\b"
    r"|setMaskAll(?P<b>Texts?|TextInputs|Inputs|Images)\s{0,20}\(\s{0,20}false\b"
    r"|autoMaskedViews\s{0,20}[=:]\s{0,20}(?P<none>(?:emptySet|mutableSetOf|setOf|hashSetOf)\s{0,20}(?:<[^<>\n]{0,60}>)?\s{0,20}\(\s{0,20}\)"
    r"|\[\s{0,20}\]))")
_NEEDLES = ("maskAll", "setMaskAll", "autoMaskedViews")
_REPLAY = re.compile(r"replay|session_?recording", re.IGNORECASE)


@detector("xpl_session_replay_unmasked")
def session_replay_unmasked(ctx: Context, rule: Rule) -> Iterable[Hit]:
    js = {path for path, _code, _blank in _js_sources(ctx, _NEEDLES)}
    sources = list(_files_with(ctx, CODE, _NEEDLES)) + list(_js_sources(ctx, _NEEDLES))
    for path, code, blank in sources:
        if not _REPLAY.search(blank):
            continue
        worst: Optional["re.Match[str]"] = None
        for m in _UNMASKED.finditer(blank):
            if path in js and js_dev_guarded(code, blank, m.start()):
                continue
            if worst is None or (_images(worst) and not _images(m)):
                worst = m
        if worst is not None:
            what = "images, such as photos and ID scans," if _images(worst) else "the text on your screens"
            hit = _hit_at(ctx, path, code, worst.start(),
                          f"Session replay sends {what} to the replay service without masking.", blank)
            yield dataclasses.replace(hit, severity="low") if _images(worst) else hit


def _images(m: "re.Match[str]") -> bool:
    return (m.group("a") or m.group("b")) == "Images"
