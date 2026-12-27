"""
threatfox_collector.py
----------------------
The newest malware control servers reported to ThreatFox (abuse.ch), for the
/live globe. This replaced the Feodo Tracker list, which had become almost empty.
"""

import csv
import zipfile

from .. import lookup


def collect():
    try:
        servers = lookup.newest_servers()
    except (lookup.LookupProblem, zipfile.BadZipFile, csv.Error, OSError) as exc:
        print(f"[threatfox] {exc if isinstance(exc, lookup.LookupProblem) else 'the list could not be read'}")
        return []
    print(f"[threatfox] collected {len(servers)} servers")
    return [{
        "layer": "threat", "kind": "botnet", "source": "threatfox", "ip": e["ip"], "lat": None, "lng": None, "country": None,
        "label": e["malware"],
        "meta": {"port": e["port"], "first_seen": e["first_seen"], "last_online": e["last_seen"], "confidence": f"{e['confidence']}%"},
    } for e in servers]
