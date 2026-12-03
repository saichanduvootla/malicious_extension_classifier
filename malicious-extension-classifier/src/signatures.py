"""
A simple signature-based detector, standing in for the IOC / YARA-style rules a
SOC already runs. Used as a baseline to measure what the ML model adds.

Signatures only know a *subset* of bad infrastructure (threat-intel is always
incomplete) plus a few exact code strings.
"""
from __future__ import annotations

import json
from pathlib import Path

KNOWN_BAD_DOMAINS = {"stats-collect.xyz", "track-analytics.ru", "45.133.1.20", "search-redirect.pw"}
CODE_SIGNATURES = [
    "chrome.management.setEnabled(e.id, false)",   # disables competing extensions
    "WebAssembly.instantiate(b)",                  # known miner loader
]


def signature_hit(ext_folder: str | Path) -> tuple[bool, str]:
    folder = Path(ext_folder)
    text = ""
    for f in list(folder.rglob("*.js")) + list(folder.rglob("manifest.json")):
        text += f.read_text(encoding="utf-8", errors="ignore") + "\n"
    for d in KNOWN_BAD_DOMAINS:
        if d in text:
            return True, f"IOC domain: {d}"
    for s in CODE_SIGNATURES:
        if s in text:
            return True, f"code signature: {s}"
    return False, ""
