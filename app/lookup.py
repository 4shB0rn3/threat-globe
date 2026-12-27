"""
lookup.py
---------
"Who are these servers?"

  ThreatFox (abuse.ch)  a shared list of servers used by malware. The whole list
                        is downloaded once, so EVERY attacker is checked, and
                        abuse.ch never learns which addresses you looked for.
  Shodan                what is running on a server: open ports and software.
                        Only the most interesting addresses are looked up, one
                        per second, and answers are kept for 7 days.

If Shodan refuses the key, its free InternetDB service is used instead. That
one is for non-commercial use, needs no key and gives fewer details.

Both keys travel in the web address, so error messages here never show it.
"""

import csv
import io
import ipaddress
import json
import os
import re
import time
import zipfile
from collections import Counter, defaultdict
from contextlib import closing

import requests

from . import archive, campaigns, config, news

THREATFOX_EXPORT = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
SHODAN_HOST = "https://api.shodan.io/shodan/host/{ip}"
INTERNETDB = "https://internetdb.shodan.io/{ip}"
LIST_AGE = 20 * 3600                # reuse the downloaded ThreatFox list this long
KEEP_DAYS = 7                       # how long a Shodan answer stays fresh
MAX_ZIP, MAX_CSV = 300_000_000, 3_000_000_000
PAUSE = 1.1                         # Shodan allows one request per second

SCHEMA = """
CREATE TABLE IF NOT EXISTS threatfox (
    ip TEXT, port TEXT, malware TEXT, threat TEXT, first_seen TEXT, last_seen TEXT, confidence INTEGER, ioc_id TEXT,
    PRIMARY KEY (ip, port, malware, threat));
CREATE TABLE IF NOT EXISTS shodan (ip TEXT PRIMARY KEY, at_ms INTEGER, source TEXT, found INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS lookup_log (id INTEGER PRIMARY KEY, at_ms INTEGER, what TEXT, checked INTEGER, found INTEGER);
"""


class LookupProblem(Exception):
    """A problem worth showing to the user in plain words."""


class KeyRefused(LookupProblem):
    """The service did not accept the key."""


def connect():
    conn = campaigns.connect()
    conn.executescript(SCHEMA)
    return conn


def now_ms():
    return int(time.time() * 1000)


def clean(value, limit=120):
    """Text from strangers: one line, no control characters, not too long."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", str(value)).strip()[:limit] if value not in (None, "") else None


def _public_ip(text):
    try:
        ip = ipaddress.ip_address(str(text).strip().strip("[]"))
        return str(ip) if ip.is_global else None
    except ValueError:
        return None


# --------------------------------------------------------------------------
# ThreatFox
# --------------------------------------------------------------------------

def threatfox_file(say=lambda m: None):
    """Download the full list, or reuse a copy from the last 20 hours."""
    path = config.DATA_DIR / "threatfox.csv.zip"
    if path.exists() and time.time() - path.stat().st_mtime < LIST_AGE:
        return path
    if not config.ABUSECH_AUTH_KEY:
        raise KeyRefused("ABUSECH_AUTH_KEY is empty in .env, so ThreatFox was skipped.")
    say("Downloading the ThreatFox list...")
    part = path.with_suffix(".part")
    try:
        with requests.get(THREATFOX_EXPORT.format(key=config.ABUSECH_AUTH_KEY), stream=True, timeout=120) as r:
            if r.status_code in (401, 403):
                raise KeyRefused("ThreatFox refused the key. Check ABUSECH_AUTH_KEY in .env.")
            if r.status_code != 200:
                raise LookupProblem(f"ThreatFox answered {r.status_code}.")
            size = 0
            with part.open("wb") as f:
                for chunk in r.iter_content(1 << 16):
                    size += len(chunk)
                    if size > MAX_ZIP:
                        raise LookupProblem("The ThreatFox list is far bigger than expected, so it was not used.")
                    f.write(chunk)
        if not zipfile.is_zipfile(part):
            raise LookupProblem("ThreatFox sent something that isn't the list.")
        os.replace(part, path)
    except requests.RequestException as exc:        # the message would show the key
        raise LookupProblem(f"Couldn't download the ThreatFox list ({type(exc).__name__}).") from None
    finally:
        part.unlink(missing_ok=True)
    return path


def read_threatfox(path):
    """Yield every ip:port entry of the list as a small dictionary."""
    with zipfile.ZipFile(path) as z:
        member = next((i for i in z.infolist() if i.filename.lower().endswith(".csv")), None)
        if member is None or member.file_size > MAX_CSV:
            raise LookupProblem("The ThreatFox download doesn't contain a list this app can read.")
        with z.open(member) as raw:
            lines, header = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline=""), []

            def data():
                for line in lines:
                    if line.startswith("#"):        # column names are in a comment line
                        if "ioc_value" in line and "ioc_type" in line:
                            header[:] = next(csv.reader([line.lstrip("# ").strip()], skipinitialspace=True))
                    else:
                        yield line

            for row in csv.reader(data(), skipinitialspace=True):
                if not header:
                    if "ioc_value" in row and "ioc_type" in row:
                        header[:] = row
                        continue
                    raise LookupProblem("The ThreatFox list has a new layout this app can't read yet.")
                if len(row) >= len(header) - 1:
                    entry = _entry(dict(zip(header, row)))
                    if entry:
                        yield entry


def _entry(r):
    """The same small record from a list row or from a search answer."""
    if r.get("ioc_type") != "ip:port":
        return None
    host, _, port = str(r.get("ioc_value") or r.get("ioc") or "").strip().rpartition(":")
    ip = _public_ip(host)
    if not ip:
        return None
    try:
        confidence = int(r.get("confidence_level") or 0)
    except ValueError:
        confidence = 0
    empty = lambda v: None if str(v).strip().lower() in ("", "none", "null") else clean(v, 40)
    return {"ip": ip, "port": clean(port, 5) or "", "malware": clean(r.get("malware_printable"), 80) or "Unknown malware",
            "threat": clean(r.get("threat_type"), 40) or "", "first_seen": empty(r.get("first_seen_utc") or r.get("first_seen")),
            "last_seen": empty(r.get("last_seen_utc") or r.get("last_seen")), "confidence": confidence,
            "ioc_id": clean(r.get("ioc_id") or r.get("id"), 20)}


def _attackers(conn):
    return {r[0] for r in conn.execute("SELECT DISTINCT src_ip FROM sessions WHERE src_ip IS NOT NULL AND COALESCE(spoofable,0)=0")}


def _store_threatfox(conn, entries, checked, replace):
    with conn:
        if replace:
            conn.execute("DELETE FROM threatfox")
        conn.executemany("INSERT OR REPLACE INTO threatfox VALUES (:ip,:port,:malware,:threat,:first_seen,:last_seen,:confidence,:ioc_id)", entries)
        found = conn.execute("SELECT COUNT(DISTINCT ip) FROM threatfox").fetchone()[0]
        conn.execute("INSERT INTO lookup_log (at_ms, what, checked, found) VALUES (?,?,?,?)", (now_ms(), "threatfox", checked, found))
    return checked, found


def check_threatfox(say=lambda m: None):
    """Compare every attacker with ThreatFox. Returns (checked, found)."""
    with closing(connect()) as conn:
        attackers = _attackers(conn)
        try:
            entries = [e for e in read_threatfox(threatfox_file(say)) if e["ip"] in attackers]
        except KeyRefused:
            raise
        except (LookupProblem, zipfile.BadZipFile, csv.Error, OSError) as exc:
            say(f"{exc if isinstance(exc, LookupProblem) else 'The ThreatFox list could not be read.'} Asking about the busiest addresses instead.")
            (config.DATA_DIR / "threatfox.csv.zip").unlink(missing_ok=True)
            some = [ip for ip, _ in _interesting(conn)][:60]
            return _store_threatfox(conn, _search_threatfox(some), len(some), False)
        return _store_threatfox(conn, entries, len(attackers), True)


def _search_threatfox(ips):
    out = []
    for ip in ips:
        try:
            r = requests.post(THREATFOX_API, headers={"Auth-Key": config.ABUSECH_AUTH_KEY}, timeout=30,
                              json={"query": "search_ioc", "search_term": ip, "exact_match": True})
            if r.status_code in (401, 403):
                raise KeyRefused("ThreatFox refused the key. Check ABUSECH_AUTH_KEY in .env.")
            data = r.json().get("data") if r.status_code == 200 else None
            if r.status_code != 200:
                raise LookupProblem(f"ThreatFox answered {r.status_code}.")
        except (requests.RequestException, ValueError, AttributeError) as exc:
            raise LookupProblem(f"ThreatFox could not be reached ({type(exc).__name__}).") from None
        for item in data if isinstance(data, list) else []:
            entry = _entry(item) if isinstance(item, dict) else None
            if entry and entry["ip"] == ip:
                out.append(entry)
        time.sleep(0.3 * config.RETRY_SCALE)
    return out


def newest_servers(limit=60, say=print):
    """The newest malware control servers, for the /live globe."""
    newest = {}
    for e in read_threatfox(threatfox_file(say)):
        if e["threat"] == "botnet_cc" and e["confidence"] >= 75 and e["first_seen"]:
            if e["ip"] not in newest or e["first_seen"] > newest[e["ip"]]["first_seen"]:
                newest[e["ip"]] = e
    return sorted(newest.values(), key=lambda e: e["first_seen"], reverse=True)[:limit]


# --------------------------------------------------------------------------
# Shodan
# --------------------------------------------------------------------------

def _interesting(conn):
    """(address, reason) for the addresses worth a Shodan lookup, best first."""
    out = {r["ip"]: "in ThreatFox" for r in conn.execute("SELECT DISTINCT ip FROM threatfox")}
    for card in news.view()["items"]:
        if card["level"] == 1 and not card["spread"]:
            out.setdefault(card["first_ip"], "new to you")
    groups = [c for c in campaigns.overview()["campaigns"] if not c["homepage"]]
    for n, c in enumerate(groups[:40]):
        for r in conn.execute("""SELECT src_ip, SUM(sessions) s FROM campaign_ip WHERE campaign_id=? GROUP BY src_ip
                                 ORDER BY s DESC, src_ip LIMIT ?""", (c["id"], 8 if n < 5 else 2)):
            out.setdefault(r["src_ip"], c["id"])
    return [(ip, why) for ip, why in out.items() if _public_ip(ip)]


def look_up(ips, say=lambda m: None):
    """Ask Shodan about each address and remember the answer."""
    source = "shodan" if config.SHODAN_API_KEY else "internetdb"
    if source == "internetdb":
        say("SHODAN_API_KEY is empty in .env. Using Shodan's free InternetDB, which has fewer details.")
    found = failed = 0
    with closing(connect()) as conn:
        for n, ip in enumerate(ips, 1):
            code, body = _ask(source, ip)
            if source == "shodan" and code in (401, 402, 403):
                say("Shodan does not let this key look up addresses. Using its free InternetDB, which has fewer details.")
                source = "internetdb"
                code, body = _ask(source, ip)
            if code not in (200, 404):
                failed += 1
                if failed >= 5 and not found:
                    raise LookupProblem("Shodan can't be reached right now. Try again later.")
                continue
            data = _read_host(body) if code == 200 and isinstance(body, dict) else None
            found += bool(data)
            with conn:
                conn.execute("INSERT OR REPLACE INTO shodan VALUES (?,?,?,?,?)", (ip, now_ms(), source, int(bool(data)), json.dumps(data or {})))
            if n % 10 == 0:
                say(f"  {n} of {len(ips)}")
        with conn:
            conn.execute("INSERT INTO lookup_log (at_ms, what, checked, found) VALUES (?,?,?,?)", (now_ms(), "shodan", len(ips) - failed, found))
    return len(ips) - failed, found, failed


def _ask(source, ip):
    """One request, tried up to 3 times. Returns (status or 0, answer)."""
    url = (SHODAN_HOST if source == "shodan" else INTERNETDB).format(ip=ip)
    for attempt in range(3):
        time.sleep((PAUSE if source == "shodan" else 0.2) * (1 + 3 * attempt) * config.RETRY_SCALE)
        try:
            r = requests.get(url, params={"key": config.SHODAN_API_KEY} if source == "shodan" else None, timeout=30)
        except requests.RequestException:
            continue
        if r.status_code == 429 or r.status_code >= 500:
            continue
        try:
            return r.status_code, r.json()
        except ValueError:
            return (r.status_code, None) if r.status_code != 200 else (0, None)
    return 0, None


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def _read_host(h):
    """Keep the useful parts of a Shodan or InternetDB answer."""
    services = []
    for s in map(_dict, _list(h.get("data"))[:60]):
        cert = _dict(_dict(s.get("ssl")).get("cert"))
        services.append({"port": s.get("port") if isinstance(s.get("port"), int) else None, "transport": clean(s.get("transport"), 5),
                         "product": clean(s.get("product"), 60), "version": clean(s.get("version"), 30),
                         "title": clean(_dict(s.get("http")).get("title"), 80), "device": clean(s.get("devicetype"), 30),
                         "cert_name": clean(_dict(cert.get("subject")).get("CN"), 80),
                         "cert": clean(_dict(cert.get("fingerprint")).get("sha256"), 64),
                         "ssh_key": clean(_dict(s.get("ssh")).get("fingerprint"), 100)})
    ports = sorted({p for p in _list(h.get("ports")) if isinstance(p, int)} | {s["port"] for s in services if s["port"]})
    return {"ports": ports[:60], "services": services, "tags": [clean(t, 30) for t in _list(h.get("tags"))[:10] if t],
            "hostnames": [clean(t, 100) for t in _list(h.get("hostnames"))[:5] if t], "os": clean(h.get("os"), 60),
            "software": [clean(c, 80) for c in _list(h.get("cpes"))[:10] if c], "updated": clean(h.get("last_update"), 30)}


def run_shodan(limit=100, say=lambda m: None):
    """Look up the most interesting addresses that have no fresh answer."""
    with closing(connect()) as conn:
        fresh = {r[0] for r in conn.execute("SELECT ip FROM shodan WHERE at_ms > ?", (now_ms() - KEEP_DAYS * 86400000,))}
        todo = [ip for ip, _ in _interesting(conn) if ip not in fresh][:limit]
    if not todo:
        return 0, 0, 0
    say(f"Looking up {len(todo)} addresses in Shodan, one per second...")
    return look_up(todo, say)


def last(what):
    if not archive.config.ARCHIVE_DB.exists():
        return None
    with closing(connect()) as conn:
        r = conn.execute("SELECT at_ms, checked, found FROM lookup_log WHERE what=? ORDER BY id DESC LIMIT 1", (what,)).fetchone()
    return dict(r) if r else None


def daily(say=lambda m: None):
    """Called after each archive run: repeat the ThreatFox check once a day."""
    before = last("threatfox")
    if before and now_ms() - before["at_ms"] > LIST_AGE * 1000:
        known = set(listed())
        check_threatfox(say)
        new = set(listed()) - known
        if new:
            say(f"{len(new)} of your attackers are newly listed in ThreatFox: {', '.join(sorted(new)[:10])}")


# --------------------------------------------------------------------------
# What the website shows
# --------------------------------------------------------------------------

def listed():
    """ip -> its ThreatFox entries."""
    if last("threatfox") is None:
        return {}
    out = defaultdict(list)
    with closing(connect()) as conn:
        for r in conn.execute("SELECT * FROM threatfox ORDER BY first_seen DESC"):
            out[r["ip"]].append(dict(r))
    return dict(out)


def groups_listed():
    """campaign -> how many of its addresses are in ThreatFox."""
    if last("threatfox") is None:
        return {}
    with closing(connect()) as conn:
        return {r[0]: r[1] for r in conn.execute("""SELECT campaign_id, COUNT(DISTINCT src_ip) FROM campaign_ip
                WHERE src_ip IN (SELECT ip FROM threatfox) GROUP BY campaign_id""")}


def for_group(cid):
    """What both services say about the addresses of one campaign."""
    if not archive.config.ARCHIVE_DB.exists():
        return None
    with closing(connect()) as conn:
        total = {r[0]: r[1] for r in conn.execute("SELECT src_ip, SUM(sessions) FROM campaign_ip WHERE campaign_id=? GROUP BY src_ip", (cid,))}
        if not total:
            return None
        fox = [dict(r) for r in conn.execute("""SELECT * FROM threatfox WHERE ip IN
               (SELECT src_ip FROM campaign_ip WHERE campaign_id=?) ORDER BY first_seen DESC LIMIT 50""", (cid,))]
        rows = [dict(r) for r in conn.execute("""SELECT * FROM shodan WHERE ip IN
                (SELECT src_ip FROM campaign_ip WHERE campaign_id=?)""", (cid,))]
    hosts = [{"ip": r["ip"], "at_ms": r["at_ms"], "source": r["source"], "found": bool(r["found"]), "sessions": total[r["ip"]],
              **json.loads(r["data"])} for r in rows]
    hosts.sort(key=lambda h: (-h["found"], -h["sessions"]))
    return {"threatfox": fox, "threatfox_check": last("threatfox"), "sources": len(total), "hosts": hosts, **_common(hosts)}


def _common(hosts):
    """What several looked-up servers have in common."""
    running, same = Counter(), defaultdict(set)
    for h in (h for h in hosts if h["found"]):
        running.update({f"{s['product']} on port {s['port']}" if s["product"] else f"Port {s['port']}" for s in h["services"] if s["port"]}
                       or {f"Port {p}" for p in h["ports"]})
        for s in h["services"]:
            for kind in ("ssh_key", "cert"):
                if s[kind]:
                    same[(kind, s[kind])].add(h["ip"])
    return {"running": [{"name": n, "servers": c} for n, c in running.most_common(8)],
            "shared": [{"kind": k, "value": v, "ips": sorted(ips)} for (k, v), ips in sorted(same.items(), key=lambda x: -len(x[1])) if len(ips) > 1][:8]}


def record_for_ai(cid):
    g = for_group(cid)
    if not g:
        return None
    return {"threatfox_matches": [{k: e[k] for k in ("malware", "threat", "first_seen", "confidence")} for e in g["threatfox"][:5]],
            "shodan_servers_known": sum(h["found"] for h in g["hosts"]), "shodan_servers_looked_up": len(g["hosts"]),
            "commonly_running": g["running"], "same_key_or_certificate_on_servers": [{"kind": s["kind"], "servers": len(s["ips"])} for s in g["shared"]]}
