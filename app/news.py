"""
news.py
-------
"New to me": finds things your sensor has never seen before.

It keeps the first time each of these appeared in your archive:
  cve      a vulnerability named in a GreyNoise label
  label    a GreyNoise label
  service  a kind of traffic, such as SSH or SIP
  page     a web page someone asked for
  tool     a tool fingerprint (JA4H, JA4 or HASSH)
  agent    the program name a visitor claims

The first 7 archived days are the LEARNING period. Everything is new on day
one, so nothing from that period is reported.

"Never seen" means never seen in your archive. It may be old news elsewhere.
"""

import re
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone

from . import archive, campaigns

LEARNING_DAYS = 7
MANY_SOURCES, SOME_SOURCES = 5, 2
SHOW = 40               # how many values of one type a card carries
KEEP_IPS = 200
VERSION = "1"           # change this when the rules in _things() change
KINDS = ("cve", "label", "service", "page", "tool", "agent")
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
    kind TEXT, value TEXT, day TEXT, first_ms INTEGER, first_ip TEXT, sessions INTEGER, ips TEXT,
    PRIMARY KEY (kind, value, day)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_sightings_day ON sightings(day);
CREATE TABLE IF NOT EXISTS sightings_done (day TEXT PRIMARY KEY, version TEXT);
"""


def connect():
    conn = campaigns.connect()
    conn.executescript(SCHEMA)
    return conn


def _split(text):
    return [v for v in (text or "").split(" | ") if v]


def _things(r):
    """Everything in one session that could be new."""
    for c in _split(r["cves"]):
        yield "cve", c.upper()
    for t in _split(r["tags"]):
        yield "label", t[:200]
    for p in _split((r["protocols"] or "").lower()):
        if p not in campaigns.PLAIN:
            yield "service", p.upper()
    for p in _split(r["http_path"]):
        yield "page", campaigns.clean_page(p)
    for f in campaigns.FINGERPRINTS:
        for v in _split(r[f]):
            yield "tool", f"{f}:{v}"
    if r["user_agent"]:
        yield "agent", r["user_agent"][:300]


def update():
    """Process every day that has new sessions. Returns the days processed."""
    with closing(connect()) as conn:
        have = {r["d"]: f"{VERSION}:{r['n']}/{r['s']}" for r in conn.execute(
            "SELECT substr(hour,1,10) d, COUNT(*) n, MAX(saved_at) s FROM hours GROUP BY d")}
        done = {r["day"]: r["version"] for r in conn.execute("SELECT * FROM sightings_done")}
        days = sorted(d for d in have if have[d] != done.get(d))
        for day in days:
            seen = {}
            for r in conn.execute("""
                    SELECT start_ms, src_ip, protocols, tags, cves, ja4, ja4h, hassh, http_path, user_agent FROM sessions
                    WHERE hour >= ? AND hour <= ? AND src_ip IS NOT NULL AND start_ms IS NOT NULL
                    AND COALESCE(spoofable, 0) = 0""", (day + "T00:00:00Z", day + "T23:00:00Z")):
                for key in set(_things(r)):
                    s = seen.get(key)
                    if s is None:
                        s = seen[key] = [r["start_ms"], r["src_ip"], 0, {}]
                    elif r["start_ms"] < s[0]:
                        s[0], s[1] = r["start_ms"], r["src_ip"]
                    s[2] += 1
                    if len(s[3]) < KEEP_IPS:
                        s[3][r["src_ip"]] = True
            with conn:
                conn.execute("DELETE FROM sightings WHERE day=?", (day,))
                conn.executemany("INSERT INTO sightings VALUES (?,?,?,?,?,?,?)", [
                    (k, v, day, s[0], s[1], s[2], " ".join(s[3])) for (k, v), s in seen.items()])
                conn.execute("INSERT OR REPLACE INTO sightings_done VALUES (?,?)", (day, have[day]))
        return days


# --------------------------------------------------------------------------
# What the website and the command line show
# --------------------------------------------------------------------------

def cve_key(cve):
    """Sort CVEs by year, then number, so the newest comes first."""
    year, number = cve.split("-")[1:3]
    return int(year), int(number)


def _level(card, year):
    """1 = look first, 2 = worth a look, 3 = probably noise."""
    things = card["things"]
    if any(cve_key(c)[0] >= year - 1 for c in things.get("cve", ())):
        return 1                                    # a CVE from this year or last year
    if card["spread"]:
        return 2 if "agent" in things else 1        # one new thing, used by many sources
    if {"cve", "label", "service"} & set(things) or card["sources"] >= SOME_SOURCES:
        return 2
    return 3


def _ms(iso):
    return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() * 1000)


_cache = {}


def view():
    """Everything first seen after the learning period, most important first."""
    empty = {"ready": False, "learning_until": None, "items": [], "unread": 0}
    if not archive.config.ARCHIVE_DB.exists():
        return empty
    with closing(connect()) as conn:
        span = conn.execute("SELECT MIN(hour) a, MAX(hour) z FROM hours").fetchone()
        version = [tuple(r) for r in conn.execute("SELECT * FROM sightings_done ORDER BY day")]
        if not span["a"] or not version:
            return empty
        read = conn.execute("SELECT value FROM meta WHERE key='news_read'").fetchone()
        read = int(read["value"]) if read else 0
        groups = [tuple(r) for r in conn.execute("SELECT day, version FROM campaign_done ORDER BY day")]
        key = (str(archive.config.ARCHIVE_DB), version, groups)
        if _cache.get("key") != key:
            _cache.update(key=key, items=_items(conn, _ms(span["a"]) + LEARNING_DAYS * 86400000, int(span["z"][:4])))
    start = _ms(span["a"]) + LEARNING_DAYS * 86400000
    end = _ms(span["z"]) + 3600000
    items = [{**i, "unread": i["first_ms"] > read and i["level"] < 3} for i in _cache["items"]]
    return {"ready": True, "learning_until": start, "learning": end <= start, "archive_end": end, "items": items,
            "unread": sum(i["unread"] for i in items)}


def _items(conn, start, year):
    rows = conn.execute("""
        SELECT s.kind, s.value, s.day, s.first_ms, s.first_ip, s.sessions, s.ips FROM sightings s
        JOIN (SELECT kind, value FROM sightings GROUP BY kind, value HAVING MIN(first_ms) >= ?) n
          ON n.kind = s.kind AND n.value = s.value ORDER BY s.first_ms""", (start,)).fetchall()
    found = {}
    for r in rows:
        i = found.setdefault((r["kind"], r["value"]), {
            "kind": r["kind"], "value": r["value"], "first_ms": r["first_ms"], "first_ip": r["first_ip"],
            "day": r["day"], "sessions": 0, "ips": set(), "capped": False})
        i["sessions"] += r["sessions"]
        ips = (r["ips"] or "").split()
        i["ips"].update(ips)
        i["capped"] |= len(ips) >= KEEP_IPS     # there may be more than we kept

    # A label that names a new CVE says the same thing twice: keep the CVE.
    items = [i for i in found.values() if not (i["kind"] == "label" and any(
        ("cve", c.upper()) in found for c in CVE.findall(i["value"])))]

    # Something used by many sources gets its own card. Everything else goes on
    # one card per visit: the first source, on the day it brought these things.
    cards = {}
    for i in items:
        spread = i["kind"] != "cve" and len(i["ips"]) >= MANY_SOURCES
        key = (i["kind"], i["value"]) if spread else (i["first_ip"], i["day"])
        c = cards.setdefault(key, {"first_ms": i["first_ms"], "first_ip": i["first_ip"], "day": i["day"], "spread": spread,
                                   "things": defaultdict(list), "sessions": 0, "ips": set(), "more_sources": False})
        c["first_ms"] = min(c["first_ms"], i["first_ms"])
        c["things"][i["kind"]].append(i["value"])
        if spread:
            c["sessions"] = i["sessions"]
        c["ips"] |= i["ips"]
        c["more_sources"] |= i["capped"]

    names, member = {}, {}
    if cards:
        names = {c["id"]: c["name"] for c in campaigns.overview()["campaigns"]}
        wanted = {(c["day"], c["first_ip"]) for c in cards.values()}
        for r in conn.execute("SELECT campaign_id, day, src_ip FROM campaign_ip WHERE day >= ?", (min(d for d, _ in wanted),)):
            if (r["day"], r["src_ip"]) in wanted:
                member[(r["day"], r["src_ip"])] = r["campaign_id"]
    out = []
    for c in cards.values():
        c["sources"] = len(c.pop("ips"))
        if not c["spread"]:     # what this address did that day, each session counted once
            c["sessions"] = conn.execute("""SELECT COUNT(*) FROM sessions WHERE src_ip=? AND hour >= ? AND hour <= ?
                AND COALESCE(spoofable, 0) = 0""", (c["first_ip"], c["day"] + "T00:00:00Z", c["day"] + "T23:00:00Z")).fetchone()[0]
        c["things"] = {k: sorted(c["things"][k], key=cve_key, reverse=True) if k == "cve" else c["things"][k]
                       for k in KINDS if k in c["things"]}
        c["level"] = _level(c, year)
        c["newest_cve"] = cve_key(c["things"]["cve"][0]) if "cve" in c["things"] else (0, 0)
        c["counts"] = {k: len(v) for k, v in c["things"].items()}
        c["things"] = {k: v[:SHOW] for k, v in c["things"].items()}
        group = member.get((c["day"], c["first_ip"]))
        c["group"] = {"id": group, "name": names[group]} if group in names else None
        out.append(c)
    out.sort(key=lambda c: (c["level"], [-n for n in c["newest_cve"]], -c["sources"] if c["spread"] else 0, -c["first_ms"]))
    return out


def mark_read(until):
    """Remember that everything first seen up to this time has been looked at."""
    if isinstance(until, bool) or not isinstance(until, int) or until < 0:
        raise ValueError("A time in milliseconds is needed.")
    with closing(connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('news_read', ?)", (str(until),))


NAMES = {"cve": "Vulnerability", "label": "Label", "service": "Service", "page": "Page", "tool": "Tool", "agent": "Program name"}


def describe(card, show=3):
    """One line about a card: its most telling things, then how much more."""
    kind = next(iter(card["things"]))
    text = ", ".join(card["things"][kind][:show])
    if kind != "cve":
        text = f"{NAMES[kind]}: {text}"
    left = {**card["counts"], kind: card["counts"][kind] - min(show, card["counts"][kind])}
    rest = sum(left.values())
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", text)[:90] + (f"  (+{rest:,} more)" if rest else "")


def lines(limit=15):
    """Plain text for the command line."""
    v = view()
    if not v["ready"]:
        return ["Nothing to compare yet. Run archive.py first."]
    if v["learning"]:
        return [f"Still learning what is normal, until {campaigns.stamp(v['learning_until'])}."]
    items, out = v["items"], []
    n = [sum(1 for i in items if i["level"] == k) for k in (1, 2, 3)]
    out.append(f"New to your sensor since {campaigns.stamp(v['learning_until'])}: "
               f"{n[0]} to look at first, {n[1]} worth a look, {n[2]} probably noise. {v['unread']} unread.")
    if limit and n[0] + n[1]:
        out += ["", f"{'First seen':<14}{'Sources':>8}{'Sessions':>10}  What"]
    for i in [i for i in items if i["level"] < 3][:limit]:
        when = campaigns.stamp(i["first_ms"])
        more = "+" if i["more_sources"] else ""
        out.append(f"{when[:6] + when[11:17]:<14}{str(i['sources']) + more:>8}{i['sessions']:>10,}  " + describe(i))
    return out
