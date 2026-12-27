"""
Group your archived sessions into campaigns.

    python campaigns.py             update with any new sessions, then list the biggest
    python campaigns.py --rebuild   start again from scratch (campaign codes may change)
"""

import argparse
import sys

from app import campaigns


def main():
    p = argparse.ArgumentParser(description="Group archived sessions into campaigns.")
    p.add_argument("--rebuild", action="store_true", help="start again from scratch")
    a = p.parse_args()
    campaigns.update(a.rebuild, say=lambda m: print(m, flush=True))
    show()
    return 0


def show(limit=15):
    v = campaigns.overview()
    if not v["ready"]:
        print("Nothing to group yet. Run archive.py first.")
        return
    tell = lambda s: s.encode(sys.stdout.encoding or "utf-8", "replace").decode(sys.stdout.encoding or "utf-8")
    targeted = [c for c in v["campaigns"] if not c["homepage"]]
    print(f"\n{len(targeted)} campaigns with a clear target, and {len(v['campaigns']) - len(targeted)} groups that only "
          f"opened the home page.\nTogether they cover {v['in_campaigns']:,} sessions. "
          f"{v['small_groups']:,} smaller groups are not listed.\n")
    print(f"{'Code':<8}{'State':<8}{'Sessions':>10}{'Sources':>9}  {'First seen':<13}Name")
    for c in targeted[:limit]:
        print(tell(f"{c['id']:<8}{c['state']:<8}{c['sessions']:>10,}{c['sources']:>9,}  "
                   f"{campaigns.stamp(c['first_ms'])[:6] + campaigns.stamp(c['first_ms'])[11:17]:<13}{c['name']}"))


if __name__ == "__main__":
    sys.exit(main())
