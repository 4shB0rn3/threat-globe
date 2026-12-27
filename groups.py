"""
The APT group tracker.

    python groups.py                    update everything, then show what's new
    python groups.py check              show what each service sends (to find faults)
    python groups.py list               the groups you follow, then all others
    python groups.py follow "APT41"     follow a group (any of its names works)
    python groups.py unfollow "APT41"
    python groups.py export "n0n"       save a group's addresses, domains and CVEs as a CSV file
    python groups.py alert-test         send a test message to Discord, Slack or Telegram
    python groups.py track "New Name"   follow a name that is in no list yet
"""

import argparse
import sys

from app import alerts, groups

ENC = sys.stdout.encoding or "utf-8"


def tell(text=""):
    print(str(text).encode(ENC, "replace").decode(ENC), flush=True)


def main():
    p = argparse.ArgumentParser(description="Track reported activity of known attack groups.")
    p.add_argument("command", nargs="?", default="update", choices=["update", "check", "list", "follow", "unfollow", "track", "export", "alert-test"])
    p.add_argument("name", nargs="?", help="a group name, such as APT41")
    a = p.parse_args()
    if a.command in ("follow", "unfollow", "track", "export") and not a.name:
        p.error("give the name of a group")
    try:
        if a.command == "update":
            problems = groups.update(tell)
            show()
            alerts.daily(lambda m: tell(f"\n{m}"))
            if problems:
                tell("\nSome sources had problems. Everything else was saved:")
                for x in problems:
                    tell(f"  {x}")
        elif a.command == "check":
            groups.check(tell)
        elif a.command == "list":
            v = groups.listing()
            if not v["ready"]:
                tell("Nothing here yet. Run groups.py first.")
            for g in v["groups"]:
                tell(f"{'*' if g['followed'] else ' '} {g['id']:<18}{g['name'][:30]:<32}{', '.join(g['aliases'][:4])}")
        elif a.command == "export":
            path, n = groups.save_export(a.name)
            tell(f"Saved {n} lines to {path}")
        elif a.command == "alert-test":
            if not alerts.channels():
                tell("Alerts are off. docs/12_ALERTS.md shows how to turn them on.")
                return 1
            done, problems = alerts.send("Threat Globe: this is a test. Your daily alert works.")
            for x in done:
                tell(f"Sent to {x}. Check that it arrived.")
            for x in problems:
                tell(f"Problem: {x}.")
            return 1 if problems else 0
        else:
            gid = groups.track(a.name) if a.command == "track" else groups.follow(a.name, a.command == "follow")
            tell(f"{'Stopped following' if a.command == 'unfollow' else 'Now following'} {a.name} ({gid})." + ("" if a.command == "unfollow" else " Run groups.py to collect its reports."))
    except (groups.GroupProblem, alerts.AlertProblem) as exc:
        tell(f"STOPPED: {exc}")
        return 1
    except KeyboardInterrupt:
        tell("\nStopped by you. Finished parts are saved.")
        return 130
    return 0


def show(days=7):
    tell("\nCollected for the groups you follow:\n")
    tell(f"{'Group':<26}{'Reports':>8}{'Victims':>9}{'Addresses':>11}{'Domains':>9}  {'Newest report':<15}Newest victim")
    for t in groups.totals():
        tell(f"{t['name']:<26}{t['reports']:>8}{t['victims']:>9}{t['addresses']:>11}{t['domains']:>9}  {t['latest_report'] or '-':<15}{t['latest_victim'] or '-'}")
    tell("(reports and victims from the last year)")
    tell(f"\nOnly the last {days} days:\n")
    tell(f"{'Group':<26}{'Reports':>8}{'Victims':>9}{'Changes':>9}{'Touched me':>12}")
    news = groups.whats_new(days)
    for g in news:
        tell(f"{g['name']:<26}{len(g['reports']):>8}{g['victim_count']:>9}{len(g['alerts']):>9}{len(g['hits']):>12}")
    for g in news:
        for c in g["alerts"][:3]:
            tell(f"\n{g['name']}: new {'victim country' if c['kind'] == 'country' else c['kind']} reported on {c['day']}: {c.get('name') or c['value']} ({c['source']})")
        for h in g["hits"][:3]:
            tell(f"\n{g['name']}: {h['ip']} is in a report from {h['day']} and also visited your sensor. This is a lead, not proof.")
    tell("\nOpen http://localhost:8090/groups for the details.")


if __name__ == "__main__":
    sys.exit(main())
