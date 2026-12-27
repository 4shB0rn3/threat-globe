"""
reach.py
--------
"Aimed at me, or at everyone?"

GreyNoise runs its own worldwide sensor network. This asks GreyNoise for the
addresses that reached YOUR sensor but were NOT seen by that network, then
works out a share for every campaign.

  only you    the address is on GreyNoise's list of addresses unique to you
  elsewhere   it reached your sensor in the same period and isn't on that list
  not checked it is too new, or it was last seen before the period

Being seen only by you does not prove you were chosen. The address may be newly
rented, or GreyNoise's sensors may simply not have been in its path.
"""

import csv
import ipaddress
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone

import requests

from . import archive, campaigns, config

API = "https://api.greynoise.io/v3/workspaces/unique-ips"
DAYS = 14                       # how far back a free sensor account can look
SETTLE_MS = 24 * 3600 * 1000    # GreyNoise needs time to process a new address
PAGE = 10000
MOSTLY, HARDLY = 0.8, 0.2
WAIT_SECONDS = 600

SCHEMA = """
CREATE TABLE IF NOT EXISTS reach (ip TEXT PRIMARY KEY, only_me INTEGER, checked_ms INTEGER);
CREATE TABLE IF NOT EXISTS reach_log (id INTEGER PRIMARY KEY, at_ms INTEGER, how TEXT, only_me INTEGER, elsewhere INTEGER);
"""


class ReachError(Exception):
    """A problem worth showing to the user in plain words."""


class NotAllowed(ReachError):
    """GreyNoise refused this key for the comparison."""


def connect():
    conn = campaigns.connect()
    conn.executescript(SCHEMA)
    return conn


# --------------------------------------------------------------------------
# Getting the list of addresses unique to this sensor
# --------------------------------------------------------------------------

def _call(http, method, url, **kw):
    problem = ""
    for attempt in range(5):
        if attempt:
            time.sleep(3 * attempt * config.RETRY_SCALE)
        try:
            r = http.request(method, url, timeout=60, headers={"key": config.GREYNOISE_API_KEY, "Accept": "application/json"}, **kw)
        except requests.RequestException as exc:
            problem = f"couldn't reach GreyNoise ({type(exc).__name__})"
            continue
        if r.status_code == 401:
            raise ReachError("GreyNoise rejected the key (401). Check GREYNOISE_API_KEY in .env.")
        if r.status_code == 403:
            raise NotAllowed("GreyNoise does not let this key use the comparison (403).")
        if r.status_code == 429 or r.status_code >= 500:
            problem = f"GreyNoise answered {r.status_code}"
            continue
        if r.status_code not in (200, 202):
            raise ReachError(f"GreyNoise answered {r.status_code}. Nothing was changed.")
        try:
            data = r.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ReachError("GreyNoise sent an answer this app doesn't understand. Nothing was changed.")
        return data
    raise ReachError(f"Stopped: {problem}. Nothing was changed. Try again later.")


def download(say=lambda m: None):
    """Ask GreyNoise to compare, wait, and return the addresses unique to you."""
    if not config.GREYNOISE_API_KEY:
        raise ReachError("GREYNOISE_API_KEY is empty in .env.")
    with requests.Session() as http:
        job = _call(http, "POST", API, json={"query": f"last_seen:{DAYS}d", "source_workspace": "personal",
                                             "target_workspace": "greynoise"}).get("job_id")
        if not job:
            raise ReachError("GreyNoise didn't start the comparison. Nothing was changed.")
        say("GreyNoise is comparing. This can take a few minutes.")
        url, end = f"{API}/{requests.utils.quote(str(job), safe='')}", time.monotonic() + WAIT_SECONDS
        while True:
            d = _call(http, "GET", url, params={"limit": PAGE, "offset": 0})
            if d.get("status") == "complete":
                break
            if d.get("status") == "error":
                raise ReachError("GreyNoise couldn't finish the comparison. Nothing was changed. Try again later.")
            if time.monotonic() > end:
                raise ReachError("GreyNoise took too long. Nothing was changed. Try again later.")
            time.sleep(3 * config.RETRY_SCALE)
        found = list(d.get("unique_ips") or [])
        while d.get("has_more"):
            d = _call(http, "GET", url, params={"limit": PAGE, "offset": len(found)})
            page = d.get("unique_ips") or []
            if not page:
                raise ReachError("GreyNoise's list was cut short. Nothing was changed. Try again.")
            found.extend(page)
    return found


def read_file(path):
    """Read addresses from the file exported on GreyNoise's Compare page."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
            return [cell for row in csv.reader(f) for cell in row if _ip(cell)]
    except (OSError, csv.Error):
        raise ReachError(f"Can't read {path}.")


def _ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Saving the result
# --------------------------------------------------------------------------

def save(addresses, how, now=None):
    """Mark each source of the last 14 days as 'only you' or 'elsewhere'."""
    unique = {ip for ip in map(_ip, addresses) if ip}
    now = now or int(time.time() * 1000)
    if not archive.config.ARCHIVE_DB.exists():
        raise ReachError("There is no archive yet. Run archive.py first.")
    first_hour = datetime.fromtimestamp(now / 1000, timezone.utc) - timedelta(days=DAYS - 1)     # leave the edge out
    with closing(connect()) as conn:
        rows = conn.execute("""SELECT src_ip, MIN(start_ms) first FROM sessions WHERE hour >= ? AND src_ip IS NOT NULL
                               AND COALESCE(spoofable, 0) = 0 GROUP BY src_ip""", (archive.iso(first_hour),)).fetchall()
        # Without any overlap the list can't be about this sensor. Saving it
        # would wrongly mark every source as "seen elsewhere".
        if not any(r["src_ip"] in unique for r in rows):
            raise ReachError("None of the addresses in that list are in your archive, so nothing was changed. "
                             "Run archive.py first, or check that the list is for your own sensor.")
        marks = [(r["src_ip"], int(r["src_ip"] in unique), now) for r in rows
                 if r["src_ip"] in unique or (r["first"] or now) <= now - SETTLE_MS]
        mine = sum(m[1] for m in marks)
        with conn:
            conn.executemany("INSERT OR REPLACE INTO reach VALUES (?,?,?)", marks)
            conn.execute("INSERT INTO reach_log (at_ms, how, only_me, elsewhere) VALUES (?,?,?,?)", (now, how, mine, len(marks) - mine))
    return mine, len(marks) - mine


def last_check():
    if not archive.config.ARCHIVE_DB.exists():
        return None
    with closing(connect()) as conn:
        r = conn.execute("SELECT * FROM reach_log ORDER BY id DESC LIMIT 1").fetchone()
    return dict(r) if r else None


def daily(say=lambda m: None):
    """Called after each archive run: repeat a working comparison once a day."""
    last = last_check()
    if last and last["how"] == "api" and time.time() * 1000 - last["at_ms"] > 20 * 3600 * 1000:
        say("Comparing with GreyNoise's wider network...")
        save(download(say), "api")


# --------------------------------------------------------------------------
# What the website shows
# --------------------------------------------------------------------------

def summarise(only, elsewhere, total):
    judged = only + elsewhere
    share = only / judged if judged else None
    verdict = ("unknown" if not judged else "mine" if share >= MOSTLY else "everyone" if share <= HARDLY else "mixed")
    return {"only_me": only, "elsewhere": elsewhere, "unchecked": max(0, total - judged), "share": share, "verdict": verdict}


def groups():
    """The verdict for every campaign."""
    if last_check() is None:
        return {}
    with closing(connect()) as conn:
        return {r["id"]: summarise(r["mine"] or 0, r["other"] or 0, r["n"]) for r in conn.execute("""
            SELECT c.campaign_id id, COUNT(*) n, SUM(r.only_me = 1) mine, SUM(r.only_me = 0) other
            FROM (SELECT DISTINCT campaign_id, src_ip FROM campaign_ip) c LEFT JOIN reach r ON r.ip = c.src_ip GROUP BY 1""")}


def addresses():
    """ip -> True (only you) or False (seen elsewhere too)."""
    if last_check() is None:
        return {}
    with closing(connect()) as conn:
        return {r["ip"]: bool(r["only_me"]) for r in conn.execute("SELECT ip, only_me FROM reach")}
