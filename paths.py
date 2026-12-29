"""Paths and constants for ArmanPro VPN."""
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", ROOT))


def _data_dir() -> Path:
    base = Path(os.environ.get("APPDATA", Path.home()))
    return base / "ShomboliVPN"


def _bootstrap_legacy_session(app_dir: Path) -> None:
    """Auto-import existing encrypted Windscribe session on first launch so user can connect immediately."""
    base = Path(os.environ.get("APPDATA", Path.home()))
    for legacy_name in ("ArmanProVPN", "GhodratVPN"):
        legacy = base / legacy_name
        if not legacy.exists():
            continue
        for fname in ("secrets.bin", "wg_keys.json", "api_domain.txt", "dns_cache.json", "us_nodes_cache.json", "last_location.json", "settings.json"):
            src = legacy / fname
            dst = app_dir / fname
            if src.exists() and not dst.exists():
                try:
                    shutil.copy2(src, dst)
                except OSError:
                    pass


APP_DIR = Path(os.environ.get("ARMANPRO_DATA_DIR") or _data_dir())
APP_DIR.mkdir(parents=True, exist_ok=True)
if not os.environ.get("ARMANPRO_DATA_DIR"):
    _bootstrap_legacy_session(APP_DIR)

APP_NAME = "Shomboli VPN"
APP_TITLE = "شومبولی | Shomboli VPN"
ICON_PATH = ROOT / "favicon.ico"
BG_IMAGE_PATH = BUNDLE_DIR / "assets" / "bg.jpg"
ENGINE_EXE = ROOT / "engine" / "sing-box.exe"
CORE_EXE = ROOT / "engine" / "armanpro-core.exe"
CONFIG_PATH = APP_DIR / "config.json"
PID_PATH = APP_DIR / "engine.pid"
SETTINGS_PATH = APP_DIR / "settings.json"
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)
APP_LOG = LOG_DIR / "log"
LOG_PATH = LOG_DIR / "engine.log"
DOMAIN_CACHE = APP_DIR / "api_domain.txt"
DNS_CACHE = APP_DIR / "dns_cache.json"
SECRETS_PATH = APP_DIR / "secrets.bin"
CACHE_DB = APP_DIR / "cache.db"
LAST_LOCATION = APP_DIR / "last_location.json"
WG_KEYS_PATH = APP_DIR / "wg_keys.json"
CLASH_API_ADDR = "127.0.0.1:19090"
