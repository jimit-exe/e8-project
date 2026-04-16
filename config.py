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

# ---------------------------------------------------------------------------
# Backup compliance thresholds
# ---------------------------------------------------------------------------
RESTORE_TESTED_DAYS = int(os.getenv("RESTORE_TESTED_DAYS", "90"))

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
