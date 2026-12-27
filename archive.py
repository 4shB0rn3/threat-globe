"""
Save your GreyNoise sensor sessions permanently.

    python archive.py --check     test the key and the data layout (saves nothing)
    python archive.py             download everything that is missing
    python archive.py --status    show what is saved
    python archive.py --days 30   try to reach further back than 14 days
"""

import argparse
import sys

import news as news_command
from app import alerts, archive, campaigns, groups, lookup, news, reach


def main():
    p = argparse.ArgumentParser(description="Save GreyNoise sensor sessions permanently.")
    p.add_argument("--check", action="store_true", help="test the key, save nothing")
    p.add_argument("--status", action="store_true", help="show what is saved")
    p.add_argument("--days", type=int, default=14, help="how far back to look (default 14)")
    a = p.parse_args()
    if not 1 <= a.days <= 365:
        p.error("--days must be between 1 and 365")

    try:
        if a.check:
            n, found = archive.check()
            print(f"The key works. {n} sessions received.\n")
            for name, count in found.items():
                print(f"  {name:<15} found in {count} of {n}")
            print("\nSome details are only present in some sessions, so not every line will be full."
                  "\n'id', 'src_ip', 'start_ms', 'stop_ms' and 'classification' should be.")
            return 0
        if not a.status:
            r = archive.run(a.days, say=lambda m: print(m, flush=True))
            print(f"\nFinished: {r['hours']} hour(s) and {r['sessions']:,} sessions saved.")
            if r["empty"]:
                print(f"{r['empty']} hour(s) returned nothing. They will be tried again next time.")
            if r["refused"]:
                print(f"{r['refused']} hour(s) were too old for GreyNoise to provide.")
            print("Updating campaigns...")
            campaigns.update()
            news.update()
            try:
                reach.daily(say=lambda m: print(m, flush=True))
            except reach.ReachError as exc:
                print(f"The daily comparison didn't work: {exc}")
            try:
                lookup.daily(say=lambda m: print(m, flush=True))
            except lookup.LookupProblem as exc:
                print(f"The daily ThreatFox check didn't work: {exc}")
            try:
                groups.daily(say=lambda m: print(m, flush=True))
            except groups.GroupProblem as exc:
                print(f"The APT group tracker didn't update: {exc}")
            alerts.daily(say=lambda m: print(m, flush=True))
            print()
            news_command.show(10)
            print()
    except archive.ArchiveError as exc:
        print(f"\nSTOPPED: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped by you. Finished hours are saved. Run it again to continue.")
        return 130

    s = archive.status()
    if not s["ready"]:
        print("Nothing is saved yet.")
        return 0
    size = sum(f.stat().st_size for f in archive.config.DATA_DIR.rglob("*") if f.is_file())
    print(f"Archive: {s['sessions']:,} sessions ({s['benign']:,} harmless), {s['hours']} hours, "
          f"{size / 1e6:.1f} MB\n         {s['first_hour']} to {s['last_hour']}, {s['missing_hours']} hour(s) missing in between")
    if s["error"]:
        print(f"Last problem: {s['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
