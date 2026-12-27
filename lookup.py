"""
Who are these servers?

    python lookup.py                check all attackers in ThreatFox, look up the most
                                    interesting ones in Shodan
    python lookup.py --limit 200    allow more Shodan lookups in one run (default 100)
    python lookup.py --ip 1.2.3.4   look up one address again
"""

import argparse
import sys

from app import campaigns, lookup

ENC = sys.stdout.encoding or "utf-8"


def tell(text=""):
    print(str(text).encode(ENC, "replace").decode(ENC), flush=True)


def main():
    p = argparse.ArgumentParser(description="Look up your attackers in ThreatFox and Shodan.")
    p.add_argument("--limit", type=int, default=100, help="most Shodan lookups in one run (default 100)")
    p.add_argument("--ip", help="look up only this address")
    a = p.parse_args()
    if a.limit < 1:
        p.error("--limit must be at least 1")
    if not lookup.archive.config.ARCHIVE_DB.exists():
        tell("There is no archive yet. Run archive.py first.")
        return 1
    try:
        return one(a.ip) if a.ip else everything(a.limit)
    except KeyboardInterrupt:
        tell("\nStopped by you. Finished lookups are saved.")
        return 130


def one(text):
    ip = lookup._public_ip(text)
    if not ip:
        tell("That is not a public IP address.")
        return 1
    try:
        lookup.look_up([ip], tell)
    except lookup.LookupProblem as exc:
        tell(f"STOPPED: {exc}")
        return 1
    with lookup.closing(lookup.connect()) as conn:
        r = conn.execute("SELECT * FROM shodan WHERE ip=?", (ip,)).fetchone()
    if not r:
        tell("Shodan didn't answer. Try again later.")
        return 1
    if not r["found"]:
        tell(f"Shodan knows nothing about {ip}.")
    else:
        d = lookup.json.loads(r["data"])
        tell(f"{ip}  open ports: {', '.join(map(str, d['ports'])) or 'none'}")
        for s in d["services"]:
            tell(f"  {s['port']}: {' '.join(filter(None, (s['product'], s['version'], s['title'], s['cert_name']))) or 'unknown software'}")
    for e in lookup.listed().get(ip, []):
        tell(f"  ThreatFox: {e['malware']}, first reported {e['first_seen']}, confidence {e['confidence']}%")
    return 0


def everything(limit):
    problems = 0
    try:
        checked, found = lookup.check_threatfox(tell)
        tell(f"\nThreatFox: {found} of {checked:,} addresses are listed.")
        for ip, entries in list(lookup.listed().items())[:15]:
            e = entries[0]
            tell(f"  {ip:<16}{e['malware'][:28]:<30}first reported {(e['first_seen'] or 'unknown')[:10]}, confidence {e['confidence']}%")
    except lookup.LookupProblem as exc:
        problems = 1
        tell(f"\nThreatFox: {exc}")
    tell()
    try:
        done, known, failed = lookup.run_shodan(limit, tell)
        tell(f"Shodan: {done} looked up, {known} known." + (f" {failed} didn't answer." if failed else "")
             if done or failed else "Shodan: every interesting address already has a fresh answer.")
    except lookup.LookupProblem as exc:
        problems = 1
        tell(f"Shodan: {exc}")

    tell(f"\n{'Code':<9}{'ThreatFox':>10}{'Shodan':>9}  Most often running")
    for c in [c for c in campaigns.overview()["campaigns"] if not c["homepage"]][:12]:
        g = lookup.for_group(c["id"])
        known = sum(h["found"] for h in g["hosts"])
        tell(f"{c['id']:<9}{len({e['ip'] for e in g['threatfox']}):>10}{str(known) + '/' + str(len(g['hosts'])):>9}  "
             + (", ".join(f"{r['name']} ({r['servers']})" for r in g["running"][:3]) or "-"))
        for s in g["shared"][:2]:
            tell(f"{'':<28}  Same {'SSH key' if s['kind'] == 'ssh_key' else 'certificate'} on {len(s['ips'])} servers")
    tell("\nShodan 8/10 means 10 looked up and 8 known. Not being listed does not mean harmless.")
    return problems


if __name__ == "__main__":
    sys.exit(main())
