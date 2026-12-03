"""
Static feature extraction for a browser extension.

Input : an unpacked extension folder (manifest.json + JS files), or a .crx/.zip.
Output: a flat dict of numeric features grouped into three families:
    perm_*  manifest permissions / host access / CSP
    api_*   JavaScript API call patterns   (js_* = risky JS primitives)
    net_*   network fetch behaviour
"""
from __future__ import annotations

import json
import math
import re
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

import pandas as pd

from .config import (API_PATTERNS, FEATURES_CSV, LABELS_CSV, NET_PATTERNS, RAW_DIR,
                     SENSITIVE_PERMISSIONS, SUSPICIOUS_TLDS)

URL_RE = re.compile(r"""https?://([A-Za-z0-9.\-]+)(?::\d+)?[^\s'"`)]*""")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
B64_RE = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
COMPILED_API = {k: re.compile(v) for k, v in API_PATTERNS.items()}
COMPILED_NET = {k: re.compile(v) for k, v in NET_PATTERNS.items()}


# ----------------------------------------------------------------------------- helpers
def _open_extension(path: Path) -> Path:
    """Return a folder for the extension; unpack .crx/.zip into a temp dir."""
    if path.is_dir():
        return path
    data = path.read_bytes()
    start = data.find(b"PK\x03\x04")        # CRX = header + zip payload
    if start < 0:
        raise ValueError(f"{path} is not a zip/crx archive")
    tmp = Path(tempfile.mkdtemp(prefix="ext_"))
    zpath = tmp / "payload.zip"
    zpath.write_bytes(data[start:])
    with zipfile.ZipFile(zpath) as z:
        z.extractall(tmp / "ext")
    return tmp / "ext"


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _read_js(folder: Path) -> str:
    parts = []
    for f in folder.rglob("*.js"):
        try:
            parts.append(f.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    return "\n".join(parts)


# ----------------------------------------------------------------------------- feature families
def manifest_features(manifest: dict) -> dict:
    perms = set(map(str, manifest.get("permissions", [])))
    hosts = set(map(str, manifest.get("host_permissions", [])))
    hosts |= {p for p in perms if "://" in p or p == "<all_urls>"}   # MV2 puts hosts in permissions
    perms -= hosts
    opt = set(map(str, manifest.get("optional_permissions", [])))

    f = {f"perm_{p}": int(p in perms) for p in SENSITIVE_PERMISSIONS}
    f["perm_count"] = len(perms)
    f["perm_sensitive_count"] = sum(p in perms for p in SENSITIVE_PERMISSIONS)
    f["perm_optional_count"] = len(opt)
    f["perm_all_urls"] = int("<all_urls>" in hosts or any(h.startswith("*://*/") for h in hosts))
    f["perm_host_count"] = len(hosts)
    f["perm_wildcard_hosts"] = sum("*" in h for h in hosts)

    cs = manifest.get("content_scripts", []) or []
    matches = [m for c in cs for m in c.get("matches", [])]
    f["cs_count"] = len(cs)
    f["cs_all_urls"] = int(any(m in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for m in matches))
    f["cs_document_start"] = int(any(c.get("run_at") == "document_start" for c in cs))
    f["cs_all_frames"] = int(any(c.get("all_frames") for c in cs))

    csp = manifest.get("content_security_policy", "")
    csp = json.dumps(csp) if isinstance(csp, dict) else str(csp)
    f["csp_unsafe_eval"] = int("unsafe-eval" in csp)
    f["mv3"] = int(manifest.get("manifest_version") == 3)
    f["externally_connectable"] = int("externally_connectable" in manifest)
    f["web_accessible_count"] = len(manifest.get("web_accessible_resources", []) or [])
    upd = str(manifest.get("update_url", ""))
    f["offstore_update_url"] = int(bool(upd) and "google.com" not in upd and "microsoft.com" not in upd)
    f["overrides_search_or_newtab"] = int(
        "chrome_settings_overrides" in manifest or "chrome_url_overrides" in manifest)
    return f


def code_features(js: str) -> dict:
    f = {name: len(rx.findall(js)) for name, rx in COMPILED_API.items()}
    f.update({name: len(rx.findall(js)) for name, rx in COMPILED_NET.items()})

    domains = {d.lower() for d in URL_RE.findall(js)}
    f["net_unique_domains"] = len(domains)
    f["net_ip_literal_urls"] = sum(bool(IP_RE.match(d)) for d in domains)
    f["net_suspicious_tld"] = sum(d.endswith(SUSPICIOUS_TLDS) for d in domains)
    f["net_plain_http"] = len(re.findall(r"http://(?!localhost)", js))
    f["net_total_calls"] = sum(f[k] for k in COMPILED_NET)

    lines = [l for l in js.splitlines() if l.strip()]
    f["js_total_chars"] = len(js)
    f["js_avg_line_len"] = (sum(map(len, lines)) / len(lines)) if lines else 0.0
    f["js_entropy"] = round(_shannon_entropy(js), 4)
    f["js_long_base64"] = len(B64_RE.findall(js))
    f["js_hex_escapes"] = len(HEX_ESC_RE.findall(js))
    return f


def extract(path: str | Path) -> dict:
    folder = _open_extension(Path(path))
    manifest_file = next(folder.rglob("manifest.json"), None)
    if manifest_file is None:
        raise FileNotFoundError(f"No manifest.json under {folder}")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8", errors="ignore"))
    feats = manifest_features(manifest)
    feats.update(code_features(_read_js(folder)))
    # Interaction features analysts care about
    feats["combo_cookies_and_network"] = int(feats["perm_cookies"] and feats["net_total_calls"] > 0)
    feats["combo_allurls_and_exec"] = int(feats["perm_all_urls"] and feats["api_execute_script"] > 0)
    feats["combo_obfuscation"] = feats["js_eval"] + feats["js_new_function"] + feats["js_atob"] \
        + feats["js_long_base64"]
    return feats


def build_feature_table(raw_dir: Path = RAW_DIR, labels_csv: Path = LABELS_CSV,
                        out_csv: Path = FEATURES_CSV) -> pd.DataFrame:
    labels = pd.read_csv(labels_csv)
    rows, failed = [], 0
    for ext_id, label in zip(labels["extension_id"], labels["label"]):
        try:
            feats = extract(raw_dir / ext_id)
        except Exception as e:           # corrupted sample: skip, but count it
            failed += 1
            print(f"  [skip] {ext_id}: {e}")
            continue
        rows.append({"extension_id": ext_id, **feats, "label": int(label)})
    df = pd.DataFrame(rows).fillna(0)
    df.to_csv(out_csv, index=False)
    print(f"Extracted {df.shape[1]-2} features for {len(df)} extensions ({failed} skipped) -> {out_csv}")
    return df


if __name__ == "__main__":
    build_feature_table()
