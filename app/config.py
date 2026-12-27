"""
config.py
---------
One place that reads all settings from the environment (your .env file).

Why this exists: secrets like API keys must NEVER be written directly in code
(they'd leak the moment you push to GitHub). Instead we keep them in a file
called `.env` that is ignored by git, and read them here.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Reads the .env file (if present) and loads its values into the environment.
load_dotenv()

# The project folder, so files land in the same place wherever you run from.
PROJECT_DIR = Path(__file__).resolve().parent.parent


def _get(name, default=""):
    """Read a setting without stray spaces. A blank line in .env counts as not set."""
    return os.getenv(name, "").strip() or default


# --- API keys (left blank by default; the app still runs on sample data) ---
SHODAN_API_KEY = _get("SHODAN_API_KEY")
ABUSECH_AUTH_KEY = _get("ABUSECH_AUTH_KEY")
GREYNOISE_API_KEY = _get("GREYNOISE_API_KEY")

# AlienVault OTX. Several common names are accepted, so a key you already added works.
OTX_NAMES = ("OTX_API_KEY", "OTX_KEY", "ALIENVAULT_OTX_API_KEY", "ALIENVAULT_API_KEY", "ALIENVAULT_OTX_KEY", "OTX_API", "ALIENVAULT_KEY")
OTX_API_KEY = next((v for v in map(_get, OTX_NAMES) if v), "")

# ransomware.live. The key is free, from my.ransomware.live, and optional.
RANSOM_NAMES = ("RANSOMWARE_LIVE_API_KEY", "RANSOMWARE_LIVE_KEY", "RANSOMWARE_LIVE_TOKEN", "RANSOMWARELIVE_API_KEY")
RANSOM_API_KEY = next((v for v in map(_get, RANSOM_NAMES) if v), "")

# --- Daily alert (optional): a Discord or Slack webhook, Telegram, or both ---
ALERT_WEBHOOK_URL = _get("ALERT_WEBHOOK_URL")
TELEGRAM_BOT_TOKEN = _get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = _get("TELEGRAM_CHAT_ID")
TELEGRAM_API = "https://api.telegram.org"

# --- Where your honeypot sensor sits. Every attack arc lands on this point. ---
# Defaults to Frankfurt. Change these to your droplet's location.
SENSOR_LAT = float(_get("SENSOR_LAT", "50.1155"))
SENSOR_LNG = float(_get("SENSOR_LNG", "8.6842"))
SENSOR_NAME = _get("SENSOR_NAME", "My sensor")

# --- The permanent session archive (see archive.py) ---
GREYNOISE_API_URL = _get("GREYNOISE_API_URL", "https://api.greynoise.io/v3/sessions")
DATA_DIR = PROJECT_DIR / _get("DATA_DIR", "data")
ARCHIVE_DB = DATA_DIR / "archive.db"
RETRY_SCALE = 1.0  # tests set this to 0 so they don't wait

# The SQLite database file. It's created automatically on first run.
DB_PATH = str(PROJECT_DIR / _get("DB_PATH", "threatglobe.db"))

# --- AI for the "what is this / should I care" summaries ---
# Works with DeepSeek and any other service that uses the same
# /chat/completions format. Without a key, the app writes a simple summary
# from the node's own fields instead.
AI_API_KEY = _get("AI_API_KEY")
AI_BASE_URL = _get("AI_BASE_URL", "https://api.deepseek.com").rstrip("/")
AI_MODEL = _get("AI_MODEL", "deepseek-flash")

# --- Click-time enrichment APIs (all optional; each degrades gracefully) ---
VT_API_KEY = _get("VT_API_KEY")                 # VirusTotal (free: 4/min, 500/day)
ABUSEIPDB_API_KEY = _get("ABUSEIPDB_API_KEY")   # AbuseIPDB (free: 1000/day)
# GreyNoise community lookups reuse GREYNOISE_API_KEY (free: ~50/week).
# Enrichment results are cached this many seconds to protect those quotas.
ENRICH_CACHE_TTL = int(_get("ENRICH_CACHE_TTL", "21600"))  # 6 hours
