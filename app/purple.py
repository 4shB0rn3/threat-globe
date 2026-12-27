"""
purple.py
---------
The purple loop. For every campaign it prepares:

  1. a REPLAY PLAN: harmless requests that look like the campaign,
  2. RULES in KQL and Sigma that look for the behaviour, not for IP addresses,
  3. a STATUS: seen -> replayed -> detected or missed.

What keeps the replay harmless:
  * It only connects to private addresses (your own network or this computer).
  * It repeats page names and program names only. The attackers' form data,
    passwords and query strings are never sent, and never stored in a plan.
  * A page or program name that could itself be an attack is left out.
  * It is slow and small, and every request carries a marker header.
"""

import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time
import uuid
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import archive, campaigns

MARKER = "X-Threat-Globe-Replay"
MAX_PAGES = 8
PAIR_SHARE = 0.8        # a page is tied to a program name used in 80% of its visits
WINDOW = "10m"
# seen -> replayed -> practice (passed the check on this PC) -> detected or missed

# Only plain characters may be replayed. This drops commands, traversal
# (../), encoded characters and template tricks hidden in page names.
SAFE_PAGE = re.compile(r"/[A-Za-z0-9._~/+\-]*")
SAFE_AGENT = re.compile(r"[A-Za-z0-9 ._/;:,()+\-]{1,300}")

# Services the replay can test by opening a connection: name -> port
TCP_SERVICES = {"rdp": 3389, "smb": 445, "telnet": 23, "mysql": 3306, "redis": 6379, "ftp": 21, "smtp": 25,
                "postgres": 5432, "postgresql": 5432, "mongodb": 27017, "vnc": 5900, "mssql": 1433}

SCHEMA = """CREATE TABLE IF NOT EXISTS purple_log (
    id INTEGER PRIMARY KEY, campaign_id TEXT NOT NULL, at TEXT NOT NULL, status TEXT NOT NULL, detail TEXT);"""


def connect():
    conn = campaigns.connect()
    conn.executescript(SCHEMA)
    return conn


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

def statuses():
    """The latest status of every campaign that has one."""
    if not archive.config.ARCHIVE_DB.exists():
        return {}
    with closing(connect()) as conn:
        return {r["campaign_id"]: r["status"] for r in conn.execute("SELECT campaign_id, status FROM purple_log ORDER BY id")}


def history(cid):
    with closing(connect()) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT at, status, detail FROM purple_log WHERE campaign_id=? ORDER BY id DESC LIMIT 20", (cid,))]


def _log(cid, status, detail=None):
    with closing(connect()) as conn, conn:
        conn.execute("INSERT INTO purple_log (campaign_id, at, status, detail) VALUES (?,?,?,?)",
                     (cid, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), status, detail))


def mark(cid, status):
    """Record your own result. Detected and missed only make sense after a replay."""
    if status not in ("seen", "detected", "missed"):
        raise ValueError("Status must be seen, detected or missed.")
    if status != "seen" and statuses().get(cid, "seen") == "seen":
        raise ValueError("Run the replay first, then record whether your rule fired.")
    _log(cid, status, "Reset by you" if status == "seen" else "Recorded by you")


# --------------------------------------------------------------------------
# What the campaign does, in a form rules and replays can use
# --------------------------------------------------------------------------

_cache = {}


def _requests(cid):
    """How often each (page, method, program name) was seen in this campaign."""
    with closing(connect()) as conn:
        rows = conn.execute("""
            SELECT s.http_path path, s.http_method method, s.user_agent agent, COUNT(*) n
            FROM (SELECT DISTINCT src_ip FROM campaign_ip WHERE campaign_id = ?1) i
            CROSS JOIN sessions s ON s.src_ip = i.src_ip
            JOIN campaign_ip c ON c.campaign_id = ?1 AND c.src_ip = s.src_ip AND c.day = substr(s.hour, 1, 10)
            WHERE s.http_path IS NOT NULL AND COALESCE(s.spoofable, 0) = 0 GROUP BY 1, 2, 3""", (cid,)).fetchall()
    methods, agents = defaultdict(Counter), defaultdict(Counter)
    for r in rows:
        for raw in r["path"].split(" | "):
            if raw:
                page = campaigns.clean_page(raw)
                methods[page][(r["method"] or "GET").upper()] += r["n"]
                agents[page][r["agent"] or ""] += r["n"]
    return methods, agents


def kit(cid):
    """Everything the purple loop shows for one campaign."""
    d = campaigns.detail(cid)
    if d is None:
        return None
    key = (cid, d["sessions"], d["last_ms"])
    if key not in _cache:
        if len(_cache) > 200:
            _cache.clear()
        _cache[key] = _build(d)
    log = history(cid)
    return {**_cache[key], "status": log[0]["status"] if log else "seen", "history": log}


def _build(d):
    out = {"id": d["id"], "name": d["name"], "kind": None, "steps": [], "skipped": 0, "rules": None,
           "strength": None, "checks": [], "need": 0, "notes": [], "why_not": None}
    if any(p["name"].startswith("/") for p in d["pages"]):
        _build_web(d, out)
    else:
        _build_service(d, out)
    return out


def _build_web(d, out):
    out["kind"] = "web"
    methods, agents = _requests(d["id"])
    pages = [(p, sum(c.values())) for p, c in agents.items() if p not in campaigns.GENERIC and "{" not in p and len(p) < 120]
    pages.sort(key=lambda x: (-x[1], x[0]))
    if not pages:
        out["why_not"] = ("This group only opened pages that every visitor opens, or pages whose names keep changing. "
                          "A rule for it would match normal visitors.")
        return
    # Leave out pages that are rare in this campaign: they are noise.
    pages = [p for p in pages if p[1] >= pages[0][1] * 0.05][:MAX_PAGES]
    checks = []
    for page, total in pages:
        agent, n = agents[page].most_common(1)[0]
        tied = bool(agent) and " | " not in agent and len(agent) < 300 and n >= PAIR_SHARE * total
        checks.append({"page": page, "agent": clean_text(agent) if tied else None})
        method = methods[page].most_common(1)[0][0]
        if SAFE_PAGE.fullmatch(page) and ".." not in page and (not tied or SAFE_AGENT.fullmatch(agent)):
            out["steps"].append({"method": method if method in ("GET", "POST", "HEAD") else "GET", "page": page,
                                 "agent": agent if tied else "Mozilla/5.0"})
        else:
            out["skipped"] += 1
    need = 1 if len(checks) == 1 else 2
    if len(out["steps"]) < need:
        out["steps"] = []
        out["notes"].append("No replay: these page names contain characters that could be an attack themselves. The rules still work.")
    elif out["skipped"]:
        out["notes"].append(f"The replay leaves out {out['skipped']} page(s) whose names could be an attack themselves.")
    tied = sum(1 for c in checks if c["agent"])
    out["strength"] = "strong" if tied == len(checks) and len({c["agent"] for c in checks}) > 1 else "medium" if need == 2 or tied else "weak"
    out["notes"].append({
        "strong": "Strong: one source must open at least two of these pages, with the exact program names this group uses.",
        "medium": "Medium: this looks for a combination that some normal visitors could also produce. Check for false alarms.",
        "weak": "Weak: this looks for a single page. Expect false alarms if your real users open it."}[out["strength"]])
    if tied:
        out["notes"].append("The rule stops matching if the attackers change their program names.")
    if any(re.match(r"/(global-protect|ssl-vpn)\b", c["page"]) for c in checks):
        out["notes"].append("Real GlobalProtect users open some of these pages too, so test the rule on normal traffic.")
    out["checks"], out["need"] = checks, need
    out["rules"] = web_rules(d, checks, need)


def _build_service(d, out):
    # Pages are absent, so every entry is a service, like "SSH service".
    service = d["pages"][0]["name"].removesuffix(" service").lower() if d["pages"] else ""
    if service == "ssh":
        out.update(kind="ssh", strength="medium", steps=[{"method": "SSH", "page": "port 22", "agent": "threatglobe-replay"}],
                   rules=ssh_rules(d))
        out["notes"] = ["Medium: this finds any repeated SSH login attempt, not this group alone. Login logs don't record the "
                        "SSH fingerprint that sets the group apart.",
                        "The replay asks to log in as a user that doesn't exist. It never sends a password."]
    elif service in TCP_SERVICES:
        port = TCP_SERVICES[service]
        out.update(kind="connect", strength="weak", steps=[{"method": "CONNECT", "page": f"port {port}", "agent": None}],
                   rules=port_rules(d, service, port))
        out["notes"] = ["Weak: this counts connections to one port, so normal use can match it.",
                        "The replay only opens and closes connections. Your firewall must log them."]
    else:
        out["why_not"] = f"This version has no safe replay or useful rule for {service.upper() or 'this'} traffic."


def clean_text(s):
    """Remove line breaks and control characters from attacker-supplied text."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", " ", s)


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

# Where the logs are -> (label, table, page expression, program name expression, source address)
PATH_OF = 'tolower(extract(@"^(?:[a-z]+://)?[^/]*(/[^?#]*)", 1, {}))'
WEB_SOURCES = {
    "asim": ("Any web log (ASIM)", "_Im_WebSession(starttime=ago(Lookback), endtime=now())", PATH_OF.format("Url"), "HttpUserAgent", "SrcIpAddr"),
    "iis": ("IIS (W3CIISLog)", "W3CIISLog\n| where TimeGenerated > ago(Lookback)", "tolower(csUriStem)", 'replace_string(csUserAgent, "+", " ")', "cIP"),
    "csl": ("Firewall or proxy (CommonSecurityLog)", "CommonSecurityLog\n| where TimeGenerated > ago(Lookback)", PATH_OF.format("RequestURL"), "RequestClientApplication", "SourceIP"),
}


def kql(s):
    """A KQL string that can't be broken out of."""
    return json.dumps(clean_text(s))


def _head(d):
    return (f"// {d['id']} {clean_text(d['name'])}\n// Made by Threat Globe from {d['sources']:,} source(s) and {d['sessions']:,} session(s)\n"
            "// Looks for behaviour, not IP addresses\n")


def web_rules(d, checks, need):
    rows = ",\n".join(f"    {kql(c['page'].lower())}, {kql((c['agent'] or '').replace('+', ' '))}" for c in checks)
    out = []
    for key, (label, table, page, agent, ip) in WEB_SOURCES.items():
        out.append({"id": key, "label": label, "text": f"""{_head(d)}let Lookback = 1h;
let Pages = datatable(Page:string, Program:string) [
{rows}
];   // an empty Program means any program name
{table}
| extend Page = {page}
| extend Agent = replace_string(tostring({agent}), "+", " ")
| join kind=inner Pages on Page
| where isempty(Program) or Agent =~ Program
| summarize PagesHit = dcount(Page), Requests = count(), PageList = make_set(Page, 20),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by SourceAddress = {ip}, bin(TimeGenerated, {WINDOW})
| where PagesHit >= {need}
"""})
    detection = {}
    for i, c in enumerate(checks, 1):
        item = {"cs-uri-stem": sigma(c["page"])}
        if c["agent"]:
            item["cs-user-agent"] = sigma(c["agent"])
        detection[f"page_{i}"] = item
    detection["condition"] = "1 of page_*"
    base = _sigma(d, {"category": "webserver"}, detection, "medium", ["attack.reconnaissance", "attack.t1595"])
    if need > 1:
        base += _correlation(d, "value_count", "c-ip", {"field": "cs-uri-stem", "gte": need})
    return out + [{"id": "sigma", "label": "Sigma", "text": base}]


def ssh_rules(d):
    text = _head(d) + f"""let Lookback = 1h;
Syslog
| where TimeGenerated > ago(Lookback)
| where Facility in ("auth", "authpriv") and ProcessName == "sshd"
| where SyslogMessage has_any ("Invalid user", "Failed password")
| extend SourceAddress = extract(@"from ([0-9a-fA-F.:]+)", 1, SyslogMessage)
| where isnotempty(SourceAddress)
| summarize Attempts = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by SourceAddress, Computer, bin(TimeGenerated, {WINDOW})
| where Attempts >= 5
"""
    base = _sigma(d, {"product": "linux", "service": "sshd"},
                  {"keywords": ["Invalid user", "Failed password"], "condition": "keywords"}, "medium",
                  ["attack.credential-access", "attack.t1110"])
    return [{"id": "syslog", "label": "Linux (Syslog)", "text": text},
            {"id": "sigma", "label": "Sigma", "text": base + _correlation(d, "event_count", "src_ip", {"gte": 5})}]


def port_rules(d, service, port):
    text = _head(d) + f"""let Lookback = 1h;
CommonSecurityLog
| where TimeGenerated > ago(Lookback)
| where DestinationPort == {port}   // {service}
| summarize Connections = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by SourceAddress = SourceIP, DestinationIP, bin(TimeGenerated, {WINDOW})
| where Connections >= 5
"""
    base = _sigma(d, {"category": "firewall"}, {"selection": {"dst_port": port}, "condition": "selection"}, "low",
                  ["attack.reconnaissance", "attack.t1595"])
    return [{"id": "csl", "label": "Firewall (CommonSecurityLog)", "text": text},
            {"id": "sigma", "label": "Sigma", "text": base + _correlation(d, "event_count", "src_ip", {"gte": 5})}]


def sigma(s):
    """Escape the characters that are wildcards in Sigma."""
    return re.sub(r"([\\*?])", r"\\\1", s)


def _yaml(value, depth=0):
    """Write simple data as YAML. Quoted text uses JSON rules, which YAML accepts."""
    pad, out = "    " * depth, ""
    for k, v in value.items():
        if isinstance(v, dict):
            out += f"{pad}{k}:\n{_yaml(v, depth + 1)}"
        elif isinstance(v, list):
            out += f"{pad}{k}:\n" + "".join(f"{pad}    - {json.dumps(i)}\n" for i in v)
        else:
            out += f"{pad}{k}: {json.dumps(v)}\n"
    return out


def _id(d, part):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"threat-globe/{d['id']}/{part}"))


def _sigma(d, logsource, detection, level, tags):
    return _yaml({"title": f"Threat Globe {d['id']} {clean_text(d['name'])}"[:100], "id": _id(d, "base"),
                  "name": "threat_globe_" + d["id"].lower().replace("-", "_"), "status": "experimental",
                  "description": f"Behaviour of campaign {d['id']}, seen from {d['sources']} source(s) on a personal sensor.",
                  "author": "Threat Globe", "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "tags": tags,
                  "logsource": logsource, "detection": detection,
                  "falsepositives": ["Normal visitors who behave the same way"], "level": level})


def _correlation(d, kind, by, condition):
    return "---\n" + _yaml({"title": f"Threat Globe {d['id']} repeated from one source", "id": _id(d, "correlation"),
                            "status": "experimental", "correlation": {
                                "type": kind, "rules": ["threat_globe_" + d["id"].lower().replace("-", "_")],
                                "group-by": [by], "timespan": WINDOW, "condition": condition}, "level": "medium"})


# --------------------------------------------------------------------------
# Practice check: the web rule's logic, run on a log file on this computer
# --------------------------------------------------------------------------

# A line of an Apache, nginx or practice server log ("combined" format)
LOG_LINE = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" \d+ \S+ "[^"]*" "([^"]*)"')
PAGE = re.compile(r"^(?:[a-z]+://)?[^/]*(/[^?#]*)", re.I)
WINDOW_SECONDS = 600
ORDINARY = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"


def read_log(path):
    """Yield (time, source, page, program name) for each request in a log file."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LOG_LINE.match(line)
            page = PAGE.match(m[4]) if m else None
            if not page:
                continue
            try:
                when = datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                continue
            yield when, m[1], page[1], m[5]


def run_rule(checks, need, requests):
    """The same steps as the KQL rule: match page and program name, group by
    source and 10 minutes, then count the different pages."""
    wanted = defaultdict(set)
    for c in checks:
        wanted[c["page"].lower()].add((c["agent"] or "").replace("+", " ").lower())
    groups = defaultdict(lambda: {"pages": set(), "requests": 0})
    for when, source, page, agent in requests:
        names = wanted.get(page.lower(), ())
        if "" in names or agent.replace("+", " ").lower() in names:
            g = groups[(source, int(when // WINDOW_SECONDS) * WINDOW_SECONDS)]
            g["pages"].add(page.lower())
            g["requests"] += 1
    return [{"source": s, "start": t, "pages": len(g["pages"]), "requests": g["requests"]}
            for (s, t), g in sorted(groups.items(), key=lambda kv: kv[0][1]) if len(g["pages"]) >= need]


def check(cid, path):
    """Run a campaign's rule logic on a log file and record a pass."""
    k = kit(cid)
    if k is None:
        raise NotAllowed(f"There is no campaign {cid}.")
    if not k["rules"]:
        raise NotAllowed(k["why_not"])
    if k["kind"] != "web":
        raise NotAllowed("The practice check only works for groups that attack web pages.")
    try:
        requests = list(read_log(path))
    except OSError:
        raise NotAllowed(f"Can't open {path}. Start the practice server and run a replay first.")
    pages = {c["page"].lower() for c in k["checks"]}
    alerts = run_rule(k["checks"], k["need"], requests)
    # One ordinary browser opening every page should not set the rule off.
    noisy = bool(run_rule(k["checks"], k["need"], [(0, "visitor", c["page"], ORDINARY) for c in k["checks"]]))
    if alerts and k["status"] in ("seen", "replayed"):
        _log(cid, "practice", "Rule logic matched the practice log on this computer")
    return {"requests": len(requests), "on_pages": sum(1 for r in requests if r[2].lower() in pages), "alerts": alerts,
            "need": k["need"], "total_pages": len(pages), "noisy": noisy}


# --------------------------------------------------------------------------
# Replay
# --------------------------------------------------------------------------

LAB_NETWORKS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")]


class NotAllowed(ValueError):
    """The target isn't a private address, or this campaign can't be replayed."""


def lab_address(host):
    """Turn a host into an address, and refuse everything that isn't private."""
    try:
        found = {i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        raise NotAllowed(f"Can't find a machine called {host}.")
    for a in found:
        if not any(ipaddress.ip_address(a) in n for n in LAB_NETWORKS if n.version == ipaddress.ip_address(a).version):
            raise NotAllowed(f"{host} is {a}, which is not a private address. The replay only runs against your own lab.")
    return sorted(found, key=lambda a: ":" in a)[0]     # IPv4 first


def parse_target(target):
    """Accept 192.168.56.10, 192.168.56.10:8080 or http(s)://host:port."""
    try:
        u = urlsplit(target if "://" in target else "http://" + target)
        port = u.port
    except ValueError:
        raise NotAllowed("The target must look like http://192.168.56.10 or 192.168.56.10:8080.")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise NotAllowed("The target must look like http://192.168.56.10 or 192.168.56.10:8080.")
    return u.scheme, u.hostname, port


def replay(cid, target, rounds=8, pause=0.2, say=print):
    """Send the harmless copy of a campaign to a lab machine. Returns the number sent."""
    k = kit(cid)
    if k is None:
        raise NotAllowed(f"There is no campaign {cid}.")
    if not k["steps"]:
        raise NotAllowed(k["why_not"] or k["notes"][0])
    scheme, host, port = parse_target(target)
    address = lab_address(host)         # the checked address is the one used below
    rounds = max(1, min(rounds, 20))
    sent = 0
    for n in range(rounds):
        for step in k["steps"]:
            result = _send(k["kind"], cid, step, scheme, host, address, port)
            sent += result[0]
            if n == 0 or not result[0]:
                say(f"  {step['method']:<8}{step['page']:<44}{result[1]}")
            if not result[0]:
                raise NotAllowed(f"Stopped: the lab machine did not answer. {sent} request(s) sent, so the status was not changed.")
            time.sleep(pause)
    _log(cid, "replayed", f"{sent} harmless request(s) to {host}")
    return sent


def _send(kind, cid, step, scheme, host, address, port):
    """Send one step. Returns (1 if it reached the machine else 0, what happened)."""
    try:
        if kind == "web":
            return 1, f"answered {_http(cid, step, scheme, host, address, port)}"
        if kind == "ssh":
            return _ssh(address, port or 22)
        number = port or int(step["page"].split()[1])
        with socket.create_connection((address, number), timeout=5):
            return 1, "connected"
    except (OSError, http.client.HTTPException) as exc:
        return 0, f"failed: {exc}"


def _http(cid, step, scheme, host, address, port):
    if scheme == "https":       # lab machines rarely have a trusted certificate
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(address, port or 443, timeout=10, context=context)
    else:
        conn = http.client.HTTPConnection(address, port or 80, timeout=10)
    with closing(conn):
        body = "harmless=replay" if step["method"] == "POST" else None
        conn.request(step["method"], step["page"], body=body,
                     headers={"Host": host if ":" not in host else f"[{host}]", "User-Agent": step["agent"], MARKER: cid})
        return conn.getresponse().status       # redirects are never followed


def _ssh(address, port):
    nowhere = "NUL" if sys.platform == "win32" else "/dev/null"
    command = ["ssh", "-F", nowhere, "-p", str(port), "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
               "-o", "PubkeyAuthentication=no", "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={nowhere}",
               "-o", "ConnectTimeout=5", f"threatglobe-replay@{address}", "exit"]
    try:
        r = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=20, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 0, "failed: the ssh program is not installed"
    except subprocess.TimeoutExpired:
        return 0, "failed: no answer"
    if "Permission denied" in r.stderr:
        return 1, "login refused, as expected"
    last = (r.stderr.strip().splitlines() or ["no answer"])[-1]
    return 0, f"failed: {last[:120]}"
