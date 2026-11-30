"""Configuration settings for the Intelligent Honeypot System."""

from pathlib import Path
import os

# Project root directory
BASE_DIR = Path(__file__).resolve().parent

# Data directory and default SQLite database path
DATA_DIR = Path(os.getenv("HONEYPOT_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.getenv("HONEYPOT_DB_PATH", DATA_DIR / "honeypot.db"))

# Logs directory
LOGS_DIR = Path(os.getenv("HONEYPOT_LOGS_DIR", BASE_DIR / "logs"))

# Cowrie JSON log source path
COWRIE_LOG_PATH = Path(os.getenv("COWRIE_LOG_PATH", LOGS_DIR / "cowrie.json"))

# Secret HMAC key path for stable, unguessable event ID derivation
HMAC_KEY_PATH = Path(os.getenv("HONEYPOT_HMAC_KEY_PATH", DATA_DIR / ".hmac_key"))

# Machine learning model persistence path
MODEL_PATH = Path(os.getenv("HONEYPOT_MODEL_PATH", DATA_DIR / "model.joblib"))

# Configurable alert rule thresholds
ALERT_ML_MALICIOUS_THRESHOLD = float(os.getenv("ALERT_ML_MALICIOUS_THRESHOLD", "0.75"))
ALERT_ML_SUSPICIOUS_MIN_THRESHOLD = float(os.getenv("ALERT_ML_SUSPICIOUS_MIN_THRESHOLD", "0.40"))
ALERT_LOGIN_ATTEMPTS_THRESHOLD = int(os.getenv("ALERT_LOGIN_ATTEMPTS_THRESHOLD", "5"))
ALERT_COMMANDS_THRESHOLD = int(os.getenv("ALERT_COMMANDS_THRESHOLD", "0"))
ALERT_DOWNLOADS_THRESHOLD = int(os.getenv("ALERT_DOWNLOADS_THRESHOLD", "0"))





