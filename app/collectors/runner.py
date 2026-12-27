"""
runner.py
---------
Refreshes the threat-infrastructure layer (Shodan + ThreatFox).

Your sensor's sessions are handled separately by archive.py.
If a refresh brings nothing back, the previous data is left in place.
"""

from .. import config, database, geolocate
from . import shodan_collector, threatfox_collector


def run():
    database.init_db()
    events = shodan_collector.collect() + threatfox_collector.collect()

    print("[runner] placing servers on the map. This can take 2 minutes.")
    for e in events:
        if e.get("lat") is None and e.get("ip"):
            e["lat"], e["lng"], country = geolocate.geolocate(e["ip"])
            e["country"] = e.get("country") or country

    placed = [e for e in events if e.get("lat") is not None]
    if not placed:
        print("[runner] nothing new came back, so the existing data was left alone")
        return 0
    database.clear_events()
    database.insert_events(placed)
    print(f"[runner] stored {len(placed)} events in {config.DB_PATH}")
    return len(placed)


if __name__ == "__main__":
    run()
