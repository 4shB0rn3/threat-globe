"""
database.py
-----------
A thin wrapper around SQLite (a database that lives in a single file, built
into Python, no server to install).

Two tables:
  * events     -> every threat point or attack arc we want to draw on the globe
  * geo_cache  -> remembers the lat/lng we looked up for each IP, so we never
                  ask the geolocation service for the same IP twice
"""

import json
import sqlite3
from contextlib import contextmanager

from . import config


@contextmanager
def get_connection():
    """Open the SQLite file, save changes at the end, then close it (Windows
    keeps a file locked until it is closed). row_factory lets us read columns
    by name (row["ip"]) instead of by number (row[3])."""
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    """Create the tables if they don't exist yet. Safe to call every run."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                layer        TEXT NOT NULL,
                kind         TEXT,
                source       TEXT,
                ip           TEXT,
                lat          REAL,
                lng          REAL,
                country      TEXT,
                label        TEXT,
                meta         TEXT,
                dst_lat      REAL,
                dst_lng      REAL,
                collected_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS geo_cache (
                ip      TEXT PRIMARY KEY,
                lat     REAL,
                lng     REAL,
                country TEXT
            )
            """
        )


def clear_events():
    """Wipe old events before storing a fresh batch."""
    with get_connection() as conn:
        conn.execute("DELETE FROM events")


def insert_events(events):
    """Store a list of event dictionaries."""
    with get_connection() as conn:
        for e in events:
            conn.execute(
                """INSERT INTO events
                   (layer, kind, source, ip, lat, lng, country, label, meta, dst_lat, dst_lng)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    e.get("layer"),
                    e.get("kind"),
                    e.get("source"),
                    e.get("ip"),
                    e.get("lat"),
                    e.get("lng"),
                    e.get("country"),
                    e.get("label"),
                    json.dumps(e.get("meta", {})),
                    e.get("dst_lat"),
                    e.get("dst_lng"),
                ),
            )


def get_all_events():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM events").fetchall()
    return [dict(r) for r in rows]


def count_events():
    with get_connection() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]


def geo_cache_get(ip):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT lat, lng, country FROM geo_cache WHERE ip = ?", (ip,)
        ).fetchone()
    return dict(row) if row else None


def geo_cache_set(ip, lat, lng, country):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO geo_cache (ip, lat, lng, country) VALUES (?, ?, ?, ?)",
            (ip, lat, lng, country),
        )


# --- enrichment cache (VirusTotal / AbuseIPDB / GreyNoise per IP) ---

def _ensure_enrich_table():
    with get_connection() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS enrich_cache (
                   ip TEXT PRIMARY KEY, data TEXT, ts REAL
               )"""
        )


def enrich_cache_get(ip, ttl_seconds):
    """Return cached enrichment dict if fresh enough, else None."""
    import time
    _ensure_enrich_table()
    with get_connection() as conn:
        row = conn.execute("SELECT data, ts FROM enrich_cache WHERE ip = ?", (ip,)).fetchone()
    if not row:
        return None
    if time.time() - row["ts"] > ttl_seconds:
        return None
    try:
        return json.loads(row["data"])
    except Exception:
        return None


def enrich_cache_set(ip, data):
    import time
    _ensure_enrich_table()
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO enrich_cache (ip, data, ts) VALUES (?, ?, ?)",
            (ip, json.dumps(data), time.time()),
        )
