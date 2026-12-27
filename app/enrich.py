"""
enrich.py
---------
Click-time reputation enrichment for a single IP, from three free sources:

  * VirusTotal   -> how many AV engines flag the IP (detection ratio)
  * AbuseIPDB    -> a 0-100 abuse-confidence score + report count
  * GreyNoise    -> community classification (benign scanner vs malicious)

This runs ONLY when you press "Check reputation" on a node's dossier, never on
every click, because these free tiers are quota-limited (VirusTotal 500/day,
AbuseIPDB 1000/day, GreyNoise community ~50/week). Results are cached per IP so
inspecting the same node twice costs nothing.

Every source is independent: a missing key or a failing call just returns null
for that one source; the others still work.
"""

import requests

from . import config, database


def _vt(ip):
    if not config.VT_API_KEY:
        return None
    r = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": config.VT_API_KEY},
        timeout=15,
    )
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}"}
    a = r.json().get("data", {}).get("attributes", {})
    stats = a.get("last_analysis_stats", {})
    total = sum(v for v in stats.values() if isinstance(v, int))
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total": total,
        "reputation": a.get("reputation"),
        "as_owner": a.get("as_owner"),
    }


def _abuseipdb(ip):
    if not config.ABUSEIPDB_API_KEY:
        return None
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=15,
    )
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}"}
    d = r.json().get("data", {})
    return {
        "score": d.get("abuseConfidenceScore"),
        "reports": d.get("totalReports"),
        "isp": d.get("isp"),
        "usage": d.get("usageType"),
        "country": d.get("countryCode"),
    }


def _greynoise(ip):
    if not config.GREYNOISE_API_KEY:
        return None
    r = requests.get(
        f"https://api.greynoise.io/v3/community/{ip}",
        headers={"key": config.GREYNOISE_API_KEY},
        timeout=15,
    )
    if r.status_code == 404:
        return {"classification": "unknown", "noise": False, "riot": False}
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}"}
    d = r.json()
    return {
        "classification": d.get("classification"),
        "name": d.get("name"),
        "noise": d.get("noise"),
        "riot": d.get("riot"),
        "last_seen": d.get("last_seen"),
    }


def _safe(fn, ip):
    try:
        return fn(ip)
    except Exception as exc:
        return {"error": str(exc)}


def enrich_ip(ip):
    """Return reputation from all three sources, using the cache when fresh."""
    cached = database.enrich_cache_get(ip, config.ENRICH_CACHE_TTL)
    if cached is not None:
        cached["cached"] = True
        return cached

    result = {
        "ip": ip,
        "virustotal": _safe(_vt, ip),
        "abuseipdb": _safe(_abuseipdb, ip),
        "greynoise": _safe(_greynoise, ip),
        "cached": False,
    }
    database.enrich_cache_set(ip, result)
    return result
