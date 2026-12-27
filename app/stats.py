"""
stats.py
--------
Turns the raw list of events into intelligence: top countries, families, ASNs,
and which of your attackers are themselves known malware servers.
"""

from collections import Counter

from . import lookup, view


def _top(counter, n=6):
    return [{"name": name, "count": count} for name, count in counter.most_common(n) if name]


def compute_stats():
    rows, _, _ = view.current()

    threat_countries = Counter()
    attack_countries = Counter()
    families = Counter()
    asns = Counter()
    threat_ips, attack_ips = set(), set()

    for r in rows:
        country = r.get("country")
        meta = r.get("meta") or {}
        hits = r.get("hits", 1)   # one address can account for many sessions
        asn = meta.get("asn")
        org = meta.get("org")
        asn_label = f"{asn} {org}".strip() if asn or org else None
        if asn_label:
            asns[asn_label] += hits

        if r["layer"] == "sensor":
            attack_countries[country] += hits
            if r.get("ip"):
                attack_ips.add(r["ip"])
        else:
            threat_countries[country] += 1
            families[r.get("label")] += 1
            if r.get("ip"):
                threat_ips.add(r["ip"])

    # An address is worth flagging when it attacks you AND is a known server.
    # Sharing a country means nothing, so that is no longer compared.
    known = lookup.listed()
    shared = {ip: known[ip][0]["malware"] for ip in attack_ips if ip in known}
    shared.update({ip: "known C2 server" for ip in threat_ips & attack_ips if ip not in shared})

    combined = Counter()
    combined.update(threat_countries)
    combined.update(attack_countries)

    return {
        "totals": {
            "threat": sum(threat_countries.values()),
            "attacks": sum(attack_countries.values()),
            "countries": len([c for c in combined if c]),
        },
        "top_threat_countries": _top(threat_countries),
        "top_attack_countries": _top(attack_countries),
        "top_families": _top(families),
        "top_asns": _top(asns),
        "known_attackers": [{"ip": ip, "malware": shared[ip]} for ip in sorted(shared)][:30],
        "threatfox_checked": lookup.last("threatfox") is not None,
    }
