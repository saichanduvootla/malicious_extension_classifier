"""Central configuration: paths, feature vocabularies and run settings."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = Path(os.environ.get("EXT_DATA_DIR", ROOT / "data"))
RAW_DIR = DATA_DIR / "raw_extensions"        # one folder per extension
LABELS_CSV = DATA_DIR / "labels.csv"           # extension_id,label (1 = malicious)
FEATURES_CSV = DATA_DIR / "features.csv"
MODELS_DIR = Path(os.environ.get("EXT_OUT_DIR", ROOT)) / "models"
REPORTS_DIR = Path(os.environ.get("EXT_OUT_DIR", ROOT)) / "reports"

RANDOM_STATE = 42
N_SPLITS = 5          # stratified K-fold
TEST_SIZE = 0.20      # held-out test set

# --- Manifest permissions treated as security-relevant -----------------------
SENSITIVE_PERMISSIONS = [
    "tabs", "cookies", "webRequest", "webRequestBlocking", "declarativeNetRequest",
    "history", "downloads", "management", "nativeMessaging", "proxy", "privacy",
    "clipboardRead", "clipboardWrite", "debugger", "scripting", "storage",
    "notifications", "contextMenus", "identity", "geolocation", "activeTab",
    "bookmarks", "topSites", "webNavigation", "unlimitedStorage", "background",
]

# --- JavaScript API call patterns (regex) -----------------------------------
API_PATTERNS = {
    "api_cookies_getall":      r"chrome\.cookies\.getAll",
    "api_cookies_any":         r"chrome\.cookies\.\w+",
    "api_execute_script":      r"chrome\.(?:tabs|scripting)\.execute(?:Script)?",
    "api_webrequest_listener": r"chrome\.webRequest\.on\w+\.addListener",
    "api_history":             r"chrome\.history\.\w+",
    "api_management":          r"chrome\.management\.\w+",
    "api_downloads":           r"chrome\.downloads\.\w+",
    "api_native_messaging":    r"chrome\.runtime\.(?:sendNativeMessage|connectNative)",
    "api_proxy_settings":      r"chrome\.proxy\.settings",
    "api_tabs_query":          r"chrome\.tabs\.query",
    "api_storage":             r"chrome\.storage\.\w+",
    "js_eval":                 r"\beval\s*\(",
    "js_new_function":         r"new\s+Function\s*\(",
    "js_atob":                 r"\batob\s*\(",
    "js_document_cookie":      r"document\.cookie",
    "js_keylistener":          r"addEventListener\(\s*['\"](?:keydown|keypress|keyup)['\"]",
    "js_form_input_read":      r"querySelectorAll\(\s*['\"]input",
    "js_inner_html_inject":    r"\.innerHTML\s*=|insertAdjacentHTML",
    "js_set_timeout_string":   r"setTimeout\(\s*['\"]",
    "js_wasm":                 r"WebAssembly\.instantiate",
}

# --- Network fetch behaviour patterns ---------------------------------------
NET_PATTERNS = {
    "net_fetch":         r"\bfetch\s*\(",
    "net_xhr":           r"XMLHttpRequest",
    "net_websocket":     r"new\s+WebSocket\s*\(",
    "net_send_beacon":   r"navigator\.sendBeacon",
    "net_post_method":   r"method\s*:\s*['\"]POST['\"]",
    "net_image_beacon":  r"new\s+Image\(\)\.src\s*=",
}
SUSPICIOUS_TLDS = (".xyz", ".top", ".ru", ".tk", ".cn", ".pw", ".click", ".gq", ".ml")
