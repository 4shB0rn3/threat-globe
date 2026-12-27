"""
campaigns.py
------------
Groups attacks by BEHAVIOUR instead of by IP address.

An attacker can rent a hundred servers, so a hundred addresses may be one
operation. What is harder to change is how the attack behaves. The rule is:

    Two sources belong to the same campaign when they
      (a) ask for mostly the same pages (or attack the same service), AND
      (b) use the same tool.

"Same tool" means a matching fingerprint: JA4H, JA4 or HASSH. If those don't
match, the same user agent counts as weaker evidence. The basic connection
fingerprint (JA4T) is only used when nothing better was recorded.

How it works:
  1. Each address is looked at one day at a time. Its separate sessions are
     joined, because the encrypted connection (JA4) and the page request
     (JA4H, path) are usually recorded as different sessions.
  2. Each result is compared with the REFERENCE behaviour of known campaigns.
     Always comparing with the reference stops unrelated attacks being chained
     together one small similarity at a time.
  3. No match means a new campaign. References are stored, so a campaign keeps
     the same code (like C-3F2A) as new data arrives.

A campaign means "same behaviour". It does not prove the same people did it.
"""

import hashlib
import json
import re
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone

from . import archive

SHARED_PAGES = 0.6      # share of the smaller page list that must be in common
PAGE_OVERLAP = 0.3      # and of both lists together (keeps giant scanners apart)
BURST_MS = 10 * 60 * 1000
# Smaller groups are counted, not listed. A group is listed when it has at least
# 3 sources and 20 sessions, or 100 sessions from any number of sources.
MIN_SOURCES, MIN_SESSIONS, BIG = 3, 20, 100
MAX_LISTED = 1000
# Change this when the grouping rules change: every day is then processed again.
RULES_VERSION = "2"
FINGERPRINTS = ("ja4h", "ja4", "hassh")
GENERIC = {"/", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/index.html", "/index.php"}
PLAIN = archive.BASIC_PROTOCOLS | {"tls", "http", "http2", "quic"}

# What a page or service belongs to: (pattern, name)
KNOWN = [(re.compile(p, re.I), n) for p, n in [
    (r"^/(global-protect|ssl-vpn|sslmgr)\b", "Palo Alto GlobalProtect VPN"),
    (r"^/(remote/(login|logincheck|fgt)|sslvpn|fgt_lang|api/v2/cmdb)", "Fortinet VPN"),
    (r"^/(\+cscoe\+|\+webvpn\+|\+cscol\+|\+cscot\+)", "Cisco VPN"),
    (r"^/dana(-na|-cached|-ws)?/", "Ivanti VPN"),
    (r"^/(vpn/|logon/logonpoint|citrix/|cgi/login|nf/auth|oauth/idp)", "Citrix Gateway"),
    (r"^/(api/sonicos|cgi-bin/userlogin|auth1?\.html)", "SonicWall VPN"),
    (r"^/(owa|ecp|autodiscover|ews|mapi)\b", "Microsoft Exchange"),
    (r"^/_layouts/", "Microsoft SharePoint"),
    (r"^/(rdweb|rdgateway)\b", "Microsoft Remote Desktop"),
    (r"(^|/)(wp-login|wp-admin|wp-content|wp-includes|wp-json|xmlrpc\.php|wordpress)", "WordPress"),
    (r"(^|/)\.(env|git|aws|ssh|svn|docker|npmrc)|(^|/)(credentials|secrets)\b", "exposed secret files"),
    (r"phpunit|think.?php|/vendor/|\.php$", "PHP applications"),
    (r"^/(actuator|jolokia|manager/html|struts|console/)", "Java applications"),
    (r"^/(solr|_search|_cat|v1/agent|containers/|version$|api/v1/pods)", "exposed cloud or data services"),
    (r"^/(cgi-bin|hnap1|boaform|goform|gponform|setup\.cgi|shell)", "routers and cameras"),
    (r"^service:ssh$", "SSH logins"), (r"^service:(rdp|smb|telnet|mysql|redis|sip|dns|ftp|smtp|snmp)$", ""),
]]

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (id TEXT PRIMARY KEY, reference TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_day (
    campaign_id TEXT, day TEXT, sessions INTEGER, data TEXT, PRIMARY KEY (campaign_id, day));
CREATE TABLE IF NOT EXISTS campaign_ip (
    campaign_id TEXT, day TEXT, src_ip TEXT, sessions INTEGER, first_ms INTEGER, last_ms INTEGER,
    country TEXT, org TEXT, asn TEXT, PRIMARY KEY (campaign_id, day, src_ip));
CREATE TABLE IF NOT EXISTS campaign_place (
    campaign_id TEXT, day TEXT, hour TEXT, lat REAL, lng REAL, country TEXT, sessions INTEGER,
    PRIMARY KEY (campaign_id, hour, lat, lng));
CREATE INDEX IF NOT EXISTS ix_cday ON campaign_day(day);
CREATE INDEX IF NOT EXISTS ix_cip ON campaign_ip(day);
CREATE INDEX IF NOT EXISTS ix_cplace ON campaign_place(day);
CREATE TABLE IF NOT EXISTS campaign_city (lat REAL, lng REAL, city TEXT, PRIMARY KEY (lat, lng));
CREATE TABLE IF NOT EXISTS campaign_done (day TEXT PRIMARY KEY, version TEXT, seen INTEGER);
"""
TABLES = ("campaigns", "campaign_day", "campaign_ip", "campaign_place", "campaign_done")


def connect():
    conn = archive.connect()
    conn.executescript(SCHEMA)
    return conn


# --------------------------------------------------------------------------
# Step 1: describe what one address did in one day
# --------------------------------------------------------------------------

_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{20,}|[0-9a-f]{16,}", re.I)
_NUM = re.compile(r"\d{4,}")


def clean_page(path):
    """/user/839201/x and /user/112233/x are the same page to an attacker."""
    path = path.split("?")[0].strip()
    return _NUM.sub("{number}", _ID.sub("{id}", path))[:120] or "/"


class Unit:
    """Everything one address did on one day."""
    __slots__ = ("ip", "day", "rows", "sessions", "pages", "services", "tools", "agents", "ja4t", "orders",
                 "hours", "place", "cls", "tags", "cves", "first", "last", "_burst", "_seen_ms")

    def __init__(self, ip, day):
        self.ip, self.day, self.sessions = ip, day, 0
        self.pages, self.services, self.cls = Counter(), Counter(), Counter()
        self.tools, self.agents, self.ja4t = Counter(), Counter(), Counter()
        self.tags, self.cves, self.hours, self.orders = Counter(), Counter(), Counter(), Counter()
        self.place, self.first, self.last, self._burst, self._seen_ms = None, None, None, [], None

    def add(self, r):
        self.sessions += 1
        ms = r["start_ms"]
        if ms:
            self.first = ms if self.first is None else min(self.first, ms)
            self.last = ms if self.last is None else max(self.last, ms)
        for p in (r["protocols"] or "").lower().split(" | "):
            if p and p not in PLAIN:
                self.services["service:" + p] += 1
        for field in FINGERPRINTS:
            for v in (r[field] or "").split(" | "):
                if v:
                    self.tools[f"{field}:{v}"] += 1
        if r["user_agent"]:
            self.agents["agent:" + r["user_agent"][:200]] += 1
        for v in (r["ja4t"] or "").split(" | "):
            if v:
                self.ja4t["ja4t:" + v] += 1
        for t in (r["tags"] or "").split(" | "):
            if t:
                self.tags[t] += 1
        for c in (r["cves"] or "").split(" | "):
            if c:
                self.cves[c] += 1
        self.cls[r["classification"] or "unknown"] += 1
        self.hours[r["hour"]] += 1
        if self.place is None and r["lat"] is not None and r["lng"] is not None:
            self.place = (round(r["lat"], 1), round(r["lng"], 1), r["country"] or "Unknown", r["org"], r["asn"])
        for page in (r["http_path"] or "").split(" | "):
            if not page:
                continue
            page = clean_page(page)
            self.pages[page] += 1
            if self._burst and ms and self._seen_ms and ms - self._seen_ms > BURST_MS:
                self.close()
            if page not in self._burst and len(self._burst) < 6:
                self._burst.append(page)
            self._seen_ms = ms or self._seen_ms

    def close(self):
        """Finish one visit and remember the order the pages came in."""
        if len(self._burst) > 1:
            self.orders[" > ".join(self._burst)] += 1
        self._burst = []

    def targets(self):
        pages = set(self.pages)
        return frozenset((pages - GENERIC) or pages) | frozenset(self.services)


def load_units(conn, day):
    marks = ",".join("?" * len(archive.BASIC_PROTOCOLS))
    rows = conn.execute(
        f"""SELECT * FROM sessions WHERE hour >= ? AND hour <= ? AND src_ip IS NOT NULL AND COALESCE(spoofable, 0) = 0
            AND protocols NOT IN ({marks}) ORDER BY start_ms""",
        (day + "T00:00:00Z", day + "T23:00:00Z", *archive.BASIC_PROTOCOLS))
    units = {}
    for r in rows:
        u = units.get(r["src_ip"])
        if u is None:
            u = units[r["src_ip"]] = Unit(r["src_ip"], day)
        u.add(r)
    for u in units.values():
        u.close()
    # An address that only opened an encrypted connection has shown no behaviour.
    return [u for u in units.values() if u.pages or u.services]


# --------------------------------------------------------------------------
# Step 2: compare with known campaigns
# --------------------------------------------------------------------------

class Reference:
    def __init__(self, cid, targets, tools, agents, ja4t):
        self.id, self.targets = cid, frozenset(targets)
        self.tools, self.agents, self.ja4t = frozenset(tools), frozenset(agents), frozenset(ja4t)

    def dump(self):
        return json.dumps({k: sorted(getattr(self, k)) for k in ("targets", "tools", "agents", "ja4t")})


def compare(ref, targets, tools, agents, ja4t):
    """Return (score, reason), or None when they are not the same behaviour."""
    common = len(ref.targets & targets)
    if not common:
        return None
    smaller = common / min(len(ref.targets), len(targets))
    overall = common / len(ref.targets | targets)
    if smaller < SHARED_PAGES or overall < PAGE_OVERLAP:
        return None
    if ref.tools & tools:
        return 2 + overall, "fingerprint"
    if ref.agents & agents:
        return 1 + overall, "user agent"
    if not (ref.tools or ref.agents) and not (tools or agents) and ref.ja4t & ja4t:
        return overall, "connection"
    return None


class Matcher:
    def __init__(self, references):
        self.by_target, self.ids = defaultdict(list), set()
        for r in references:
            self.add(r)

    def add(self, ref):
        self.ids.add(ref.id)
        for t in ref.targets:
            self.by_target[t].append(ref)

    def find(self, key):
        best, seen = None, set()
        for t in key[0]:
            for ref in self.by_target.get(t, ()):
                if ref.id in seen:
                    continue
                seen.add(ref.id)
                hit = compare(ref, *key)
                if hit and (best is None or hit[0] > best[0]):
                    best = (hit[0], hit[1], ref)
        return best

    def create(self, key):
        seed = json.dumps([sorted(k) for k in key]).encode()
        digest = hashlib.sha256(seed).hexdigest().upper()
        n = 4
        while "C-" + digest[:n] in self.ids:
            n += 1
        ref = Reference("C-" + digest[:n], *key)
        self.add(ref)
        return ref


# --------------------------------------------------------------------------
# Step 3: update the stored campaigns
# --------------------------------------------------------------------------

COUNTERS = ("pages", "services", "tools", "agents", "ja4t", "orders", "cls", "tags", "cves", "match")


def update(rebuild=False, say=lambda m: None):
    """Process every day that has new sessions. Returns the days processed."""
    with closing(connect()) as conn:
        if rebuild:
            with conn:
                for t in TABLES:
                    conn.execute(f"DELETE FROM {t}")
        have = {r["d"]: f"{RULES_VERSION}:{r['n']}/{r['s']}" for r in conn.execute(
            "SELECT substr(hour,1,10) d, COUNT(*) n, MAX(saved_at) s FROM hours GROUP BY d")}
        done = {r["day"]: r["version"] for r in conn.execute("SELECT day, version FROM campaign_done")}
        days = sorted(d for d in have if have[d] != done.get(d))
        if not days:
            return []

        groups, seen = defaultdict(list), Counter()
        for day in days:
            say(f"Reading {day}")
            for u in load_units(conn, day):
                seen[day] += u.sessions
                groups[(u.targets(), frozenset(u.tools), frozenset(u.agents), frozenset(u.ja4t))].append(u)

        refs = [Reference(r["id"], **json.loads(r["reference"])) for r in conn.execute("SELECT * FROM campaigns")]
        matcher, assigned, created = Matcher(refs), defaultdict(list), []
        # Biggest groups first, so the clearest behaviour becomes the reference.
        say("Grouping by behaviour")
        order = sorted(groups.items(), key=lambda kv: (-len(kv[1]), -sum(u.sessions for u in kv[1]), sorted(kv[0][0])))
        for key, units in order:
            hit = matcher.find(key)
            if hit:
                ref, why = hit[2], hit[1]
            else:
                ref = matcher.create(key)
                created.append(ref)
                why = "fingerprint" if key[1] else "user agent" if key[2] else "connection"
            assigned[ref.id].extend((u, why) for u in units)

        with conn:
            marks = ",".join("?" * len(days))
            for t in ("campaign_day", "campaign_ip", "campaign_place"):
                conn.execute(f"DELETE FROM {t} WHERE day IN ({marks})", days)
            conn.executemany("INSERT INTO campaigns VALUES (?,?)", [(r.id, r.dump()) for r in created])
            for cid, members in assigned.items():
                _store(conn, cid, members)
            conn.executemany("INSERT OR REPLACE INTO campaign_done VALUES (?,?,?)",
                             [(d, have[d], seen[d]) for d in days])
            # Forget references that no longer have any sessions behind them.
            conn.execute("DELETE FROM campaigns WHERE id NOT IN (SELECT campaign_id FROM campaign_day)")
        return days


def _store(conn, cid, members):
    per_day, places, ips = {}, Counter(), []
    for u, why in members:
        d = per_day.setdefault(u.day, {"sessions": 0, **{c: Counter() for c in COUNTERS}})
        d["sessions"] += u.sessions
        d["match"][why] += 1
        for c in COUNTERS[:-1]:
            d[c].update(getattr(u, c))
        lat, lng, country, org, asn = u.place or (None, None, "Unknown", None, None)
        ips.append((cid, u.day, u.ip, u.sessions, u.first, u.last, country, org, asn))
        for hour, n in u.hours.items():
            places[(u.day, hour, lat if lat is not None else 0, lng if lng is not None else 0,
                    country if lat is not None else "")] += n
    conn.executemany("INSERT INTO campaign_day VALUES (?,?,?,?)", [
        (cid, day, d["sessions"], json.dumps({c: dict(d[c].most_common(60)) for c in COUNTERS}))
        for day, d in per_day.items()])
    conn.executemany("INSERT INTO campaign_ip VALUES (?,?,?,?,?,?,?,?,?)", ips)
    conn.executemany("""INSERT INTO campaign_place VALUES (?,?,?,?,?,?,?)
                        ON CONFLICT DO UPDATE SET sessions = sessions + excluded.sessions""",
                     [(cid, *k, n) for k, n in places.items()])


# --------------------------------------------------------------------------
# What the website reads
# --------------------------------------------------------------------------

def product(target):
    for pattern, name in KNOWN:
        if pattern.search(target):
            return name or target.split(":")[1].upper() + " service"
    return None


def name_for(pages, services):
    counts, total = Counter(), 0
    for target, n in list(pages.items()) + list(services.items()):
        if target in GENERIC and len(pages) > 1:
            continue
        total += n
        counts[product(target) or ("home page" if target in GENERIC else "")] += n
    if not total:
        return "Home page checks"
    top, n = counts.most_common(1)[0]
    if top == "home page":
        return "Home page checks"
    if top and n >= total / 2:
        return top[0].upper() + top[1:]
    if len([c for c in counts if c]) >= 3:
        return "Mixed web scan"
    # Prefer a page that says something over the home page.
    choices = {k: n for k, n in pages.items() if k not in GENERIC} or services or pages
    first = max(choices, key=choices.get)
    if first.startswith("service:"):
        return first[8:].upper() + " service"
    return f"Requests for {first[:48]}"


_cache = {}


def _hours_between(a, b):
    f = "%Y-%m-%dT%H:%M:%SZ"
    a, b = datetime.strptime(a, f), datetime.strptime(b, f)
    return [(a + timedelta(hours=i)).strftime(f) for i in range(int((b - a).total_seconds() // 3600) + 1)]


def overview():
    """Every listed campaign with its hourly activity, busiest first."""
    if not archive.config.ARCHIVE_DB.exists():
        return {"ready": False, "campaigns": [], "hours": []}
    with closing(connect()) as conn:
        version = [tuple(r) for r in conn.execute("SELECT day, version FROM campaign_done ORDER BY day")]
        key = (str(archive.config.ARCHIVE_DB), version)
        if _cache.get("key") == key:
            return _cache["value"]
        span = conn.execute("SELECT MIN(hour) a, MAX(hour) z, SUM(fetched) n, SUM(benign) b FROM hours").fetchone()
        if not span["a"] or not version:
            return {"ready": False, "campaigns": [], "hours": [], "archived": bool(span["a"])}
        hours = _hours_between(span["a"], span["z"])
        index = {h: i for i, h in enumerate(hours)}

        info = {r["campaign_id"]: dict(r) for r in conn.execute(
            """SELECT campaign_id, SUM(sessions) sessions, COUNT(DISTINCT src_ip) sources,
                      COUNT(DISTINCT org) orgs, MIN(first_ms) first_ms, MAX(last_ms) last_ms
               FROM campaign_ip GROUP BY campaign_id""")}
        listed = {c: v for c, v in info.items() if (v["sources"] >= MIN_SOURCES and v["sessions"] >= MIN_SESSIONS) or v["sessions"] >= BIG}
        listed = dict(sorted(listed.items(), key=lambda kv: -kv[1]["sessions"])[:MAX_LISTED])
        series = {c: [0] * len(hours) for c in listed}
        for r in conn.execute("SELECT campaign_id c, hour, SUM(sessions) n FROM campaign_place GROUP BY c, hour"):
            if r["c"] in series and r["hour"] in index:
                series[r["c"]][index[r["hour"]]] += r["n"]
        merged = {c: {k: Counter() for k in COUNTERS} for c in listed}
        for r in conn.execute("SELECT campaign_id, data FROM campaign_day"):
            if r["campaign_id"] in merged:
                for k, v in json.loads(r["data"]).items():
                    merged[r["campaign_id"]][k].update(v)

        out = []
        for cid, v in listed.items():
            m, s = merged[cid], series[cid]
            out.append({"id": cid, "name": name_for(m["pages"], m["services"]),
                        "sessions": v["sessions"], "sources": v["sources"], "orgs": v["orgs"],
                        "first_ms": v["first_ms"], "last_ms": v["last_ms"],
                        "last_day": sum(s[-24:]), "state": _state(s),
                        "homepage": not m["services"] and set(m["pages"]) <= GENERIC, "series": s})
        out.sort(key=lambda c: (-c["sessions"], c["id"]))
        grouped = sum(c["sessions"] for c in out)
        value = {"ready": True, "hours": hours, "campaigns": out, "total": span["n"], "benign": span["b"],
                 "in_campaigns": grouped, "small_groups": len(info) - len(out),
                 "small_sessions": sum(v["sessions"] for v in info.values()) - grouped}
        _cache.update(key=key, value=value, merged=merged)
        return value


def _cities(conn):
    """{(lat, lng): city} for every place on the map. New places are looked up once."""
    new = conn.execute("""SELECT 1 FROM campaign_place p LEFT JOIN campaign_city c ON c.lat=p.lat AND c.lng=p.lng
                          WHERE p.country<>'' AND c.lat IS NULL LIMIT 1""").fetchone()
    if new:
        with conn:
            conn.execute("""INSERT OR REPLACE INTO campaign_city
                            SELECT la, lo, city FROM (SELECT ROUND(lat,1) la, ROUND(lng,1) lo, city, COUNT(*) n FROM sessions
                            WHERE lat IS NOT NULL AND lng IS NOT NULL GROUP BY la, lo, city ORDER BY city IS NULL DESC, n)""")
            # A place without any session left still gets a row, so that the search above can stop.
            conn.execute("INSERT OR IGNORE INTO campaign_city SELECT DISTINCT lat, lng, NULL FROM campaign_place WHERE country<>''")
    return {(r["lat"], r["lng"]): r["city"] for r in conn.execute("SELECT * FROM campaign_city")}


_world = {}
MAX_PLACES = 500


def world():
    """Where all attacking servers are hosted, hour by hour, for the opening view."""
    view = overview()
    if not view["ready"]:
        return {"ready": False}
    if _world.get("key") == _cache["key"]:
        return _world["value"]
    with closing(connect()) as conn:
        names = _cities(conn)
        total = conn.execute("""SELECT lat, lng, MAX(country) country, SUM(sessions) n FROM campaign_place WHERE country<>''
                                GROUP BY lat, lng ORDER BY n DESC""").fetchall()
        kept = {(r["lat"], r["lng"]): i for i, r in enumerate(total[:MAX_PLACES])}
        at = {h: i for i, h in enumerate(view["hours"])}
        series, frames = [0] * len(at), defaultdict(list)
        for r in conn.execute("SELECT hour, lat, lng, country, SUM(sessions) n FROM campaign_place GROUP BY hour, lat, lng"):
            if r["hour"] in at:
                series[at[r["hour"]]] += r["n"]
                if r["country"] and (r["lat"], r["lng"]) in kept:
                    frames[at[r["hour"]]].append((kept[r["lat"], r["lng"]], r["n"]))
        first = {r["d"]: r["n"] for r in conn.execute(
            "SELECT d, COUNT(*) n FROM (SELECT MIN(day) d FROM campaign_ip GROUP BY src_ip) GROUP BY d")}
        countries = [dict(r) for r in conn.execute("""SELECT country name, SUM(sessions) sessions FROM campaign_ip
                                                      WHERE country IS NOT NULL AND country<>'Unknown' GROUP BY country ORDER BY sessions DESC""")]
        sources = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM campaign_ip").fetchone()[0]
    days = sorted({h[:10] for h in view["hours"]})
    value = {"ready": True, "series": series, "sessions": sum(series), "sources": sources, "countries": countries,
             "places": [{"lat": r["lat"], "lng": r["lng"], "country": r["country"], "city": names.get((r["lat"], r["lng"])), "sessions": r["n"]} for r in total[:MAX_PLACES]],
             "more_places": max(0, len(total) - MAX_PLACES), "frames": {str(k): v for k, v in frames.items()},
             "days": days, "new_servers": [first.get(d, 0) for d in days]}
    _world.update(key=_cache["key"], value=value)
    return value


def _state(s):
    """new, rising, active or quiet, judged against the newest archived hour."""
    recent = sum(s[-24:])
    if not recent:
        return "quiet"
    before = s[:-48]
    if len(before) >= 24 and not any(before):
        return "new"
    earlier = s[:-24]
    if len(earlier) >= 24 and recent >= 100 and recent > 2 * sum(earlier) / (len(earlier) / 24):
        return "rising"
    return "active"


def detail(cid):
    view = overview()
    c = next((c for c in view["campaigns"] if c["id"] == cid), None)
    if c is None:
        return None
    m = _cache["merged"][cid]
    with closing(connect()) as conn:
        q = lambda sql: [dict(r) for r in conn.execute(sql, (cid,))]
        countries = q("""SELECT country name, COUNT(DISTINCT src_ip) sources, SUM(sessions) sessions
                         FROM campaign_ip WHERE campaign_id=? GROUP BY country ORDER BY sessions DESC LIMIT 8""")
        orgs = q("""SELECT COALESCE(org,'Unknown') name, MAX(asn) asn, COUNT(DISTINCT src_ip) sources, SUM(sessions) sessions
                    FROM campaign_ip WHERE campaign_id=? GROUP BY org ORDER BY sessions DESC LIMIT 8""")
        sources = q("""SELECT src_ip ip, SUM(sessions) sessions, MIN(first_ms) first_ms, MAX(last_ms) last_ms,
                              MAX(country) country, MAX(org) org
                       FROM campaign_ip WHERE campaign_id=? GROUP BY src_ip ORDER BY sessions DESC LIMIT 100""")
        nets = Counter(r["src_ip"].rsplit(".", 1)[0] for r in conn.execute(
            "SELECT DISTINCT src_ip FROM campaign_ip WHERE campaign_id=?", (cid,)) if r["src_ip"].count(".") == 3)
        ref = conn.execute("SELECT reference FROM campaigns WHERE id=?", (cid,)).fetchone()
        others = {r["id"]: json.loads(r["reference"])["targets"] for r in conn.execute("SELECT * FROM campaigns")}
        places = conn.execute("""SELECT hour, lat, lng, country, sessions FROM campaign_place
                                 WHERE campaign_id=? AND country<>'' ORDER BY hour""", (cid,)).fetchall()

    mine = set(json.loads(ref["reference"])["targets"])
    related = [{"id": o["id"], "name": o["name"], "sources": o["sources"]} for o in view["campaigns"]
               if o["id"] != cid and len(mine & set(others.get(o["id"], ()))) >= 0.5 * len(mine | set(others.get(o["id"], ())))]
    spots, frames, index = [], defaultdict(list), {}
    at = {h: i for i, h in enumerate(view["hours"])}
    for r in places:
        spot = (r["lat"], r["lng"], r["country"])
        if spot not in index:
            index[spot] = len(spots)
            spots.append(spot)
        if r["hour"] in at:
            frames[at[r["hour"]]].append((index[spot], r["sessions"]))
    top = lambda counter, n: [{"name": k, "sessions": v} for k, v in counter.most_common(n)]
    strip = lambda items: [{**i, "kind": i["name"].split(":", 1)[0], "name": i["name"].split(":", 1)[1]} for i in items]
    match = m["match"]
    return {**{k: v for k, v in c.items() if k != "series"},
            "pages": top(m["pages"], 10) + [{"name": k[8:].upper() + " service", "sessions": v} for k, v in m["services"].most_common(4)],
            "order": [{"steps": k.split(" > "), "times": v} for k, v in m["orders"].most_common(3)],
            "tools": strip(top(m["tools"], 6)) + strip(top(m["agents"], 4)) + ([] if m["tools"] else strip(top(m["ja4t"], 3))),
            "tags": top(m["tags"], 8), "cves": top(m["cves"], 8), "classes": dict(m["cls"]),
            "countries": countries, "organisations": orgs, "source_list": sources,
            "neighbours": {"networks": sum(1 for n in nets.values() if n > 1), "sources": sum(n for n in nets.values() if n > 1),
                           "top": [{"name": k + ".0/24", "sources": n} for k, n in nets.most_common(4) if n > 1]},
            "evidence": max(match, key=match.get) if match else "connection", "match": dict(match),
            "related": related[:6], "places": [{"lat": a, "lng": b, "country": n} for a, b, n in spots],
            "frames": {str(k): v for k, v in frames.items()}}


def record_for_ai(d):
    """A short factual record of a campaign, without the source list."""
    return {"what": "group of sources with the same behaviour, seen by one honeypot sensor imitating a Palo Alto GlobalProtect VPN",
            "name": d["name"], "sessions": d["sessions"], "sources": d["sources"], "state": d["state"],
            "first_seen": stamp(d["first_ms"]), "last_seen": stamp(d["last_ms"]),
            **{k: d[k] for k in ("pages", "order", "tools", "tags", "cves", "classes", "evidence", "neighbours")},
            "hosting_countries": [c["name"] for c in d["countries"]], "hosting_companies": [o["name"] for o in d["organisations"]]}


def summary(d):
    """Plain-text summary used when no AI key is set."""
    pages = ", ".join(p["name"] for p in d["pages"][:3])
    return (f"{d['sources']:,} source{'' if d['sources'] == 1 else 's'} made {d['sessions']:,} sessions between {stamp(d['first_ms'])} and "
            f"{stamp(d['last_ms'])}, mainly for {pages}. They were grouped by {d['evidence']}. "
            "The same behaviour doesn't prove the same people are behind it.")


def stamp(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%d %b %Y %H:%M UTC") if ms else "unknown"
