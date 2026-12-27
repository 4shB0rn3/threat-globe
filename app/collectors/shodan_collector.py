"""
shodan_collector.py
-------------------
Project 1 (part A): use Shodan to find live Command-and-Control (C2) servers.

Each result already includes latitude/longitude, so no separate geolocation is
needed. We pull the fields the dossier shows: ASN, org, port, product, JARM,
hostnames, and timestamp.

NOTE: each Shodan search can spend a query credit, so keep the list short.
"""

from .. import config

C2_QUERIES = [
    # (Shodan query, friendly label). Each search spends ~1 Shodan query credit,
    # so trim this list or run collect.py only a few times a day to save credits.
    #
    # JARM caveat: operators can randomize/change these fingerprints, and
    # unrelated servers sometimes share a TLS stack, so a JARM hit is a strong
    # *lead*, not proof. Verify a host (ports, cert, VirusTotal) before trusting it.
    ('product:"Cobalt Strike Beacon"', "Cobalt Strike"),
    ('ssl.jarm:"2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da"', "Cobalt Strike (JARM)"),
    ('product:"Metasploit"', "Metasploit"),
    # Sliver — default teamserver JARM fingerprint.
    ('ssl.jarm:"3fd21b20d00000021c43d21b21b43d41226dd5dfc615dd4a96265559485910"', "Sliver"),
    # Havoc — default teamserver leaks this HTTP response header.
    ('"X-Havoc: true"', "Havoc"),
    # Mythic — default page title plus certificate organisation.
    ('http.title:"Mythic" ssl.cert.subject.o:"Mythic"', "Mythic"),
]


def collect(limit_per_query=20):
    if not config.SHODAN_API_KEY:
        print("[shodan] no API key set -> skipping")
        return []
    try:
        import shodan
    except ImportError:
        print("[shodan] 'shodan' package not installed -> skipping")
        return []

    api = shodan.Shodan(config.SHODAN_API_KEY)
    events = []
    for query, label in C2_QUERIES:
        try:
            results = api.search(query, limit=limit_per_query)
            for m in results.get("matches", []):
                loc = m.get("location", {})
                ssl = m.get("ssl") or {}
                meta = {
                    "asn": m.get("asn"),
                    "org": m.get("org"),
                    "port": m.get("port"),
                    "product": m.get("product"),
                    "hostnames": m.get("hostnames"),
                    "first_seen": m.get("timestamp"),
                }
                if ssl.get("jarm"):
                    meta["jarm"] = ssl["jarm"]
                events.append({
                    "layer": "threat", "kind": "c2", "source": "shodan",
                    "ip": m.get("ip_str"),
                    "lat": loc.get("latitude"), "lng": loc.get("longitude"),
                    "country": loc.get("country_name"),
                    "label": label, "meta": meta,
                })
        except Exception as exc:
            print(f"[shodan] query failed ({query}): {exc}")
    print(f"[shodan] collected {len(events)} events")
    return events
