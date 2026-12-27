"""
archive.py
----------
Keeps a permanent copy of the sessions your GreyNoise sensor recorded.

GreyNoise only lets a free account look back about 14 days, so anything we
don't save is eventually gone. This module:

  1. splits time into one-hour blocks (UTC),
  2. downloads each finished hour that we don't have yet,
  3. saves it, and marks that hour as done.

Because it works out what is MISSING each time it runs, your computer does not
need to be on all day. Run it at least once every few days and it catches up.

What is kept:
  * suspicious / malicious / unknown sessions -> one searchable row each
  * the complete original record -> for every suspicious or malicious session,
    and for unknown ones that contain more than a bare connection attempt
  * harmless (benign) scanners -> only hourly totals

It never invents data. If something goes wrong it stops and says why.
"""

import gzip
import hashlib
import json
import os
import sqlite3
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone

import requests

from . import config

API_URL = config.GREYNOISE_API_URL
PAGE_SIZE = 100          # the most GreyNoise allows per request
MAX_PAGES = 90           # past this, split the time block in half instead
SETTLE_MINUTES = 60      # wait this long after an hour ends before saving it
BASIC_PROTOCOLS = {"tcp", "udp", "icmp"}
HOUR = timedelta(hours=1)


class ArchiveError(Exception):
    """A problem we can explain to the user in plain words."""


class AccessDenied(ArchiveError):
    """GreyNoise answered 'no' (HTTP 400 or 403) for this request."""


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, hour TEXT NOT NULL,
    start_ms INTEGER, stop_ms INTEGER,
    classification TEXT, spoofable INTEGER,
    src_ip TEXT, src_port INTEGER, dst_port INTEGER, protocols TEXT,
    country TEXT, city TEXT, lat REAL, lng REAL, asn TEXT, org TEXT,
    tags TEXT, cves TEXT,
    ja4t TEXT, ja4 TEXT, ja3 TEXT, ja4h TEXT, hassh TEXT,
    http_method TEXT, http_path TEXT, user_agent TEXT,
    bytes INTEGER, profile TEXT, has_raw INTEGER
);
CREATE INDEX IF NOT EXISTS ix_sessions_hour ON sessions(hour);
CREATE INDEX IF NOT EXISTS ix_sessions_ip   ON sessions(src_ip);
CREATE INDEX IF NOT EXISTS ix_sessions_path ON sessions(http_path);
CREATE TABLE IF NOT EXISTS benign_hourly (
    hour TEXT, src_ip TEXT, org TEXT, country TEXT, hits INTEGER,
    PRIMARY KEY (hour, src_ip)
);
CREATE TABLE IF NOT EXISTS hours (
    hour TEXT PRIMARY KEY, fetched INTEGER, kept INTEGER, benign INTEGER,
    saved_at TEXT
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def connect():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.ARCHIVE_DB, timeout=30)
    conn.row_factory = sqlite3.Row
    # WAL lets the website read while the archive is writing.
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def _set_meta(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))


# --------------------------------------------------------------------------
# Talking to GreyNoise
# --------------------------------------------------------------------------

def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def find_sessions(body):
    """The reply is a dictionary that contains one list of sessions."""
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for key in ("sessions", "data", "items", "results"):
            if isinstance(body.get(key), list):
                return body[key]
        lists = [v for v in body.values()
                 if isinstance(v, list) and (not v or isinstance(v[0], dict))]
        if len(lists) == 1:
            return lists[0]
        if any(k in body and body[k] is None for k in ("sessions", "data", "items", "results")):
            return []
    raise ArchiveError("GreyNoise replied in a layout this program doesn't recognise. "
                       "Run: python archive.py --check")


def fetch_page(http, start, end, page, page_size=PAGE_SIZE, tries=6):
    params = {"start_time": iso(start), "end_time": iso(end), "page": page,
              "page_size": page_size, "sort_by": "lastPacket", "sort_desc": "false"}
    problem = ""
    for attempt in range(tries):
        wait = min(60, 2 ** attempt)
        try:
            r = http.get(API_URL, params=params, timeout=60,
                         headers={"key": config.GREYNOISE_API_KEY, "Accept": "application/json"})
        except requests.RequestException as exc:
            problem = f"couldn't reach GreyNoise ({type(exc).__name__})"
        else:
            if r.status_code == 200:
                try:
                    return find_sessions(r.json())
                except ValueError:
                    problem = "GreyNoise sent a reply that isn't valid JSON"
            elif r.status_code == 401:
                raise ArchiveError("GreyNoise rejected the key (401). Check GREYNOISE_API_KEY in .env.")
            elif r.status_code in (400, 403):
                raise AccessDenied(f"GreyNoise refused the request ({r.status_code}): {r.text[:200]}")
            elif r.status_code == 429:
                problem = "GreyNoise says we are asking too fast (429)"
                try:
                    wait = min(300, max(wait, int(r.headers.get("Retry-After", 0))))
                except ValueError:
                    pass
            elif r.status_code >= 500:
                problem = f"GreyNoise had a server error ({r.status_code})"
            else:
                raise ArchiveError(f"Unexpected reply from GreyNoise ({r.status_code}): {r.text[:200]}")
        if attempt < tries - 1:
            time.sleep(wait * config.RETRY_SCALE)
    raise ArchiveError(f"{problem}. Everything saved so far is safe. Run it again later to continue.")


def fetch_block(http, start, end):
    """Every session between start and end, without duplicates."""
    found = {}
    for page in range(1, MAX_PAGES + 1):
        batch = fetch_page(http, start, end, page)
        for s in batch:
            found[session_id(s)] = s
        if len(batch) < PAGE_SIZE:
            return found
    # Very busy block: servers often refuse to page this deep, so halve it.
    seconds = int((end - start).total_seconds())
    if seconds < 2:
        raise ArchiveError(f"Too many sessions in one second at {iso(start)}.")
    middle = start + timedelta(seconds=seconds // 2)
    found = fetch_block(http, start, middle)
    found.update(fetch_block(http, middle, end))
    return found


# --------------------------------------------------------------------------
# Reading one session
# --------------------------------------------------------------------------

def pick(record, path):
    """Read 'a.b.c' whether it is stored nested or as one dotted name."""
    if not isinstance(record, dict):
        return None
    if path in record:
        return record[path]
    head, _, rest = path.partition(".")
    return pick(record.get(head), rest) if rest else None


def text(value, limit=500):
    """Turn a value (or list of values) into short plain text, or None."""
    if isinstance(value, (list, tuple)):
        value = " | ".join(dict.fromkeys(str(v) for v in value if v not in (None, "")))
    return str(value)[:limit] if value not in (None, "") else None


def number(value, kind=int):
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    try:
        return kind(value)
    except (TypeError, ValueError):
        return None


def millis(value):
    n = number(value)
    if n is None and isinstance(value, str):
        try:
            n = int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            pass
    return n


def session_id(s):
    for key in ("_id", "id", "session_id", "sessionId"):
        if s.get(key):
            return str(s[key])
    # No ID in the reply: build a stable one from the record itself.
    return "h-" + hashlib.sha256(json.dumps(s, sort_keys=True).encode()).hexdigest()[:32]


def to_row(s, hour):
    tags = pick(s, "tag") or pick(s, "gnTagMetadata") or []
    tags = [t for t in (tags if isinstance(tags, list) else [tags]) if isinstance(t, dict)]
    protocols = pick(s, "protocol") or pick(s, "protocols") or []
    protocols = [protocols] if isinstance(protocols, str) else protocols
    classification = (text(pick(s, "classification")) or "unknown").lower()
    interesting = classification in ("suspicious", "malicious") or bool(
        {str(p).lower() for p in protocols} - BASIC_PROTOCOLS)
    return {
        "id": session_id(s), "hour": hour,
        "start_ms": millis(pick(s, "firstPacket")), "stop_ms": millis(pick(s, "lastPacket")),
        "classification": classification, "spoofable": int(bool(pick(s, "spoofable"))),
        "src_ip": text(pick(s, "source.ip")), "src_port": number(pick(s, "source.port")),
        "dst_port": number(pick(s, "destination.port")), "protocols": text(protocols),
        "country": text(pick(s, "sourceMetadata.country")), "city": text(pick(s, "sourceMetadata.city")),
        "lat": number(pick(s, "sourceMetadata.latitude"), float),
        "lng": number(pick(s, "sourceMetadata.longitude"), float),
        "asn": text(pick(s, "sourceMetadata.asn")), "org": text(pick(s, "sourceMetadata.org")),
        "tags": text([t.get("name") for t in tags]),
        "cves": text([c for t in tags for c in (t.get("cves") or [])]),
        "ja4t": text(pick(s, "tcp.ja4t")), "ja4": text(pick(s, "tls.ja4")),
        "ja3": text(pick(s, "tls.ja3")), "ja4h": text(pick(s, "http.ja4h")),
        "hassh": text(pick(s, "ssh.hassh")), "http_method": text(pick(s, "http.method")),
        "http_path": text(pick(s, "http.path")), "user_agent": text(pick(s, "http.useragent")),
        "bytes": number(pick(s, "network.bytes")),
        "profile": text(pick(s, "profile.name") or pick(s, "gnMetadata.persona.name")),
        "has_raw": int(interesting),
    }


# --------------------------------------------------------------------------
# Saving one hour
# --------------------------------------------------------------------------

def raw_path(hour):
    return config.DATA_DIR / "raw" / hour[:10] / f"{hour[11:13]}.jsonl.gz"


def save_hour(conn, hour, sessions):
    rows, raw, benign = [], [], {}
    for s in sessions.values():
        row = to_row(s, hour)
        if row["classification"] == "benign":
            entry = benign.setdefault(row["src_ip"] or "?", [row["org"], row["country"], 0])
            entry[2] += 1
            continue
        rows.append(row)
        if row["has_raw"]:
            raw.append(json.dumps(s, separators=(",", ":"), ensure_ascii=False))

    total = len(sessions)
    if total and sum(1 for r in rows if not r["src_ip"]) > total / 2:
        raise ArchiveError("Most sessions have no source address, so GreyNoise's layout has probably "
                           "changed. Nothing was saved for this hour. Run: python archive.py --check")

    # Write the raw file first, under a temporary name, so a crash or power cut
    # can never leave half a file marked as finished.
    path = raw_path(hour)
    if raw:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + ".part")
        with gzip.open(temp, "wt", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(raw) + "\n")
        os.replace(temp, path)

    with conn:      # all of this is saved together, or none of it
        conn.execute("DELETE FROM sessions WHERE hour = ?", (hour,))
        conn.execute("DELETE FROM benign_hourly WHERE hour = ?", (hour,))
        if rows:
            cols = list(rows[0])
            conn.executemany(
                f"INSERT OR IGNORE INTO sessions ({','.join(cols)}) VALUES ({','.join(':' + c for c in cols)})",
                rows)
        conn.executemany("INSERT INTO benign_hourly VALUES (?,?,?,?,?)",
                         [(hour, ip, org, country, hits) for ip, (org, country, hits) in benign.items()])
        n_benign = sum(b[2] for b in benign.values())
        conn.execute("INSERT OR REPLACE INTO hours VALUES (?,?,?,?,?)",
                     (hour, total, len(rows), n_benign, iso(datetime.now(timezone.utc))))
    return total, len(rows), n_benign


# --------------------------------------------------------------------------
# The main job
# --------------------------------------------------------------------------

def hours_to_fetch(conn, days, now=None):
    """Missing finished hours: newest 3 first (so the globe has something to
    show quickly), then oldest first (because those disappear first)."""
    now = now or datetime.now(timezone.utc)
    last = (now - timedelta(minutes=SETTLE_MINUTES)).replace(minute=0, second=0, microsecond=0) - HOUR
    first = (now - timedelta(days=days)).replace(minute=0, second=0, microsecond=0) + HOUR
    done = {r["hour"] for r in conn.execute("SELECT hour FROM hours")}
    missing, h = [], first
    while h <= last:
        if iso(h) not in done:
            missing.append(h)
        h += HOUR
    return missing[-3:][::-1] + missing[:-3]


def run(days=14, say=print):
    if not config.GREYNOISE_API_KEY:
        raise ArchiveError("No GreyNoise key found. Put it in the .env file as GREYNOISE_API_KEY=your-key")
    with closing(connect()) as conn, requests.Session() as http:
        with conn:
            _set_meta(conn, "last_try", iso(datetime.now(timezone.utc)))
        try:
            result = _run(conn, http, days, say)
        except ArchiveError as exc:
            with conn:
                _set_meta(conn, "last_error", str(exc))
            raise
        with conn:
            _set_meta(conn, "last_error", "")
            _set_meta(conn, "last_ok", iso(datetime.now(timezone.utc)))
        return result


def _run(conn, http, days, say):
    todo = hours_to_fetch(conn, days)
    if not todo:
        say("Already up to date.")
        return {"hours": 0, "sessions": 0, "empty": 0, "refused": 0}
    say(f"{len(todo)} hour(s) to download.")
    out = {"hours": 0, "sessions": 0, "empty": 0, "refused": 0}
    began = time.time()
    recent = datetime.now(timezone.utc) - timedelta(days=7)
    for i, hour in enumerate(todo, 1):
        try:
            sessions = fetch_block(http, hour, hour + HOUR)
        except AccessDenied:
            # Old hours can be out of reach on a free plan. A refusal for a
            # recent hour is a real problem, so that one stops the run.
            if hour >= recent:
                raise
            out["refused"] += 1
            say(f"[{i}/{len(todo)}] {hour:%d %b %H}:00  too old, GreyNoise won't provide it")
            continue
        if not sessions:
            # Not marked as done, so it is tried again next time.
            out["empty"] += 1
            say(f"[{i}/{len(todo)}] {hour:%d %b %H}:00  no sessions returned")
            continue
        total, kept, benign = save_hour(conn, iso(hour), sessions)
        out["hours"] += 1
        out["sessions"] += total
        left = (time.time() - began) / i * (len(todo) - i) / 60
        say(f"[{i}/{len(todo)}] {hour:%d %b %H}:00  {total:>6,} sessions "
            f"({benign:,} harmless)  about {left:.0f} min left")
    return out


def check():
    """Ask for a few sessions and report which details were found."""
    if not config.GREYNOISE_API_KEY:
        raise ArchiveError("No GreyNoise key found. Put it in the .env file as GREYNOISE_API_KEY=your-key")
    end = datetime.now(timezone.utc) - timedelta(hours=1)
    with requests.Session() as http:
        sessions = fetch_page(http, end - HOUR, end, 1, page_size=100, tries=2)
    rows = [to_row(s, iso(end)) for s in sessions]
    wanted = ["src_ip", "start_ms", "stop_ms", "dst_port", "protocols", "country", "lat", "asn",
              "ja4t", "ja4", "http_path", "user_agent", "tags"]
    found = {c: sum(1 for r in rows if r[c] is not None) for c in wanted}
    found["id"] = sum(1 for r in rows if not r["id"].startswith("h-"))
    found["classification"] = sum(1 for s in sessions if pick(s, "classification"))
    return len(rows), found


# --------------------------------------------------------------------------
# What the website reads
# --------------------------------------------------------------------------

def status():
    if not config.ARCHIVE_DB.exists():
        return {"ready": False, "sessions": 0, "error": ""}
    with closing(connect()) as conn:
        t = conn.execute("SELECT COUNT(*) n, SUM(fetched) s, SUM(benign) b, MIN(hour) a, MAX(hour) z FROM hours").fetchone()
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT * FROM meta")}
    gaps = 0
    if t["n"]:
        parse = lambda h: datetime.strptime(h, "%Y-%m-%dT%H:%M:%SZ")
        gaps = int((parse(t["z"]) - parse(t["a"])).total_seconds() // 3600) + 1 - t["n"]
    return {"ready": bool(t["n"]), "hours": t["n"], "sessions": t["s"] or 0, "benign": t["b"] or 0,
            "first_hour": t["a"], "last_hour": t["z"], "missing_hours": gaps,
            "last_ok": meta.get("last_ok"), "error": meta.get("last_error", "")}


_cache = {}


def sensor_events():
    """Sources from the newest 24 archived hours, one entry per address, busiest first."""
    with closing(connect()) as conn:
        version = tuple(conn.execute("SELECT COUNT(*), MAX(hour), MAX(saved_at) FROM hours").fetchone())
        if _cache.get("version") == version:
            return _cache["events"]
        newest = version[1]
        if not newest:
            return []
        since = iso(datetime.strptime(newest, "%Y-%m-%dT%H:%M:%SZ") - 23 * HOUR)
        groups = defaultdict(list)
        for r in conn.execute("SELECT * FROM sessions WHERE hour >= ? AND src_ip IS NOT NULL", (since,)):
            groups[r["src_ip"]].append(r)

    rank = {"malicious": 2, "suspicious": 1}
    events = []
    for ip, rows in groups.items():
        # An address that never completed a connection could be faked.
        real = [r for r in rows if not r["spoofable"]]
        placed = next((r for r in rows if r["lat"] is not None and r["lng"] is not None), None)
        if not real or not placed:
            continue
        common = lambda col: next((v for v, _ in Counter(r[col] for r in real if r[col]).most_common(1)), None)
        tags = [t for t, _ in Counter(t for r in real for t in (r["tags"] or "").split(" | ") if t).most_common(6)]
        path, port = common("http_path"), common("dst_port")
        label = tags[0] if tags else f"Requests {path}" if path else f"Port {port} probe" if port else "Probe"
        starts = [r["start_ms"] for r in real if r["start_ms"]]
        events.append({
            "layer": "sensor", "kind": "attack", "source": "greynoise", "ip": ip,
            "lat": placed["lat"], "lng": placed["lng"], "country": placed["country"],
            "label": label[:120], "hits": len(real),
            "meta": {"classification": max((r["classification"] for r in real), key=lambda c: rank.get(c, 0)),
                     "tags": tags, "dport": port, "path": path, "user_agent": common("user_agent"),
                     "ja4t": common("ja4t"), "ja4": common("ja4"), "ja3": common("ja3"),
                     "asn": placed["asn"], "org": placed["org"], "hits": len(real),
                     "first_seen": iso(datetime.fromtimestamp(min(starts) / 1000, timezone.utc)) if starts else None},
            "dst_lat": config.SENSOR_LAT, "dst_lng": config.SENSOR_LNG,
        })
    events.sort(key=lambda e: -e["hits"])
    _cache.update(version=version, events=events)
    return _cache["events"]
