"""Configuration settings for the Intelligent Honeypot System."""

from pathlib import Path
import os
from tempfile import TemporaryDirectory

# Project root directory
BASE_DIR = Path(__file__).resolve().parent

# Demo mode deliberately ignores every operational path override.
DEMO_MODE = os.getenv("HONEYNET_DEMO") == "1"
_DEMO_RUNTIME = TemporaryDirectory(prefix="honeynet-demo-") if DEMO_MODE else None
DEMO_ROOT = Path(_DEMO_RUNTIME.name).resolve() if _DEMO_RUNTIME else None
DEMO_USERNAMES = frozenset(("demo_viewer", "demo_analyst", "demo_admin"))

if DEMO_MODE:
    DATA_DIR = DEMO_ROOT / "data"
    LOGS_DIR = DEMO_ROOT / "logs"
    DB_PATH = DATA_DIR / "demo.db"
    COWRIE_LOG_PATH = LOGS_DIR / "synthetic.json"
    HMAC_KEY_PATH = DATA_DIR / ".hmac_key"
    MODEL_PATH = DATA_DIR / "model.joblib"
else:
    DATA_DIR = Path(os.getenv("HONEYPOT_DATA_DIR", BASE_DIR / "data"))
    DB_PATH = Path(os.getenv("HONEYPOT_DB_PATH", DATA_DIR / "honeypot.db"))
    LOGS_DIR = Path(os.getenv("HONEYPOT_LOGS_DIR", BASE_DIR / "logs"))
    COWRIE_LOG_PATH = Path(os.getenv("COWRIE_LOG_PATH", LOGS_DIR / "cowrie.json"))
    HMAC_KEY_PATH = Path(os.getenv("HONEYPOT_HMAC_KEY_PATH", DATA_DIR / ".hmac_key"))
    MODEL_PATH = Path(os.getenv("HONEYPOT_MODEL_PATH", DATA_DIR / "model-v3.joblib"))

def demo_or_env(name, default):
    return default if DEMO_MODE else os.getenv(name, default)

# Configurable alert rule thresholds
ALERT_ML_MALICIOUS_THRESHOLD = float(demo_or_env("ALERT_ML_MALICIOUS_THRESHOLD", "0.75"))
ALERT_ML_SUSPICIOUS_MIN_THRESHOLD = float(demo_or_env("ALERT_ML_SUSPICIOUS_MIN_THRESHOLD", "0.40"))
ALERT_LOGIN_ATTEMPTS_THRESHOLD = int(demo_or_env("ALERT_LOGIN_ATTEMPTS_THRESHOLD", "5"))
ALERT_COMMANDS_THRESHOLD = int(demo_or_env("ALERT_COMMANDS_THRESHOLD", "0"))
ALERT_DOWNLOADS_THRESHOLD = int(demo_or_env("ALERT_DOWNLOADS_THRESHOLD", "0"))





