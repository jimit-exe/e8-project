import os
import platform
import logging
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Mode: "live" attempts real system checks; "demo" uses mock data.
# E8_MODE env var controls this. Legacy DEMO_MODE is also supported.
# ---------------------------------------------------------------------------
_e8_mode_raw = os.getenv("E8_MODE", "").lower()
if _e8_mode_raw in ("live", "demo"):
    E8_MODE = _e8_mode_raw
elif os.getenv("DEMO_MODE", "true").lower() == "true":
    E8_MODE = "demo"
else:
    E8_MODE = "live"

DEMO_MODE = E8_MODE == "demo"

# ---------------------------------------------------------------------------
# Platform detection — modules auto-degrade when checks can't run
# ---------------------------------------------------------------------------
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
IS_MACOS = platform.system() == "Darwin"

if IS_MACOS:
    # platform.release() on macOS returns the Darwin kernel version (e.g. 25.5.0),
    # which is not what users recognise. Report the marketing version instead.
    _mac_ver = platform.mac_ver()[0]
    OS_INFO = f"macOS {_mac_ver}" if _mac_ver else "macOS"
else:
    OS_INFO = f"{platform.system()} {platform.release()}"

# ---------------------------------------------------------------------------
# NVD API
# ---------------------------------------------------------------------------
NVD_API_KEY = os.getenv("NVD_API_KEY", "")

# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------
SECRET_KEY = os.getenv("SECRET_KEY", "e8-audit-dev-secret")

# ---------------------------------------------------------------------------
# Admin whitelist — accounts that ARE permitted to have admin rights
# ---------------------------------------------------------------------------
ADMIN_WHITELIST_PATH = os.path.join(
    os.path.dirname(__file__), "data", "admin_whitelist.json"
)

# Env-var override kept for backwards compatibility
ADMIN_WHITELIST = os.getenv(
    "ADMIN_WHITELIST", "Administrator,sysadmin,it_admin"
).split(",")

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(__file__)

CACHE_DIR = os.path.join(BASE_DIR, "cache")
os.makedirs(CACHE_DIR, exist_ok=True)

REPORT_OUTPUT_DIR = os.path.join(BASE_DIR, "reports", "output")
os.makedirs(REPORT_OUTPUT_DIR, exist_ok=True)

DATA_DIR = os.path.join(BASE_DIR, "data")

# SQLite database — scan history, remediation register, settings, assets
DB_PATH = os.getenv("DB_PATH", os.path.join(DATA_DIR, "e8_audit.db"))

# ---------------------------------------------------------------------------
# Backup compliance thresholds
# ---------------------------------------------------------------------------
RESTORE_TESTED_DAYS = int(os.getenv("RESTORE_TESTED_DAYS", "90"))

# ---------------------------------------------------------------------------
# Web server bind address
# ---------------------------------------------------------------------------
HOST = os.getenv("HOST", "127.0.0.1")

# macOS reserves port 5000 for the AirPlay Receiver (ControlCenter/AirTunes),
# which answers with HTTP 403 and makes the app look dead. Default to 5001 there.
_DEFAULT_PORT = 5001 if IS_MACOS else 5000
try:
    PORT = int(os.getenv("PORT", str(_DEFAULT_PORT)))
except ValueError:
    PORT = _DEFAULT_PORT

# ---------------------------------------------------------------------------
# Organisation name (shown on reports)
# ---------------------------------------------------------------------------
ORG_NAME = os.getenv("ORG_NAME", "Organisation")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
