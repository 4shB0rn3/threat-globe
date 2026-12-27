"""
Aimed at me, or at everyone?

    python compare.py                    ask GreyNoise which addresses only your sensor saw
    python compare.py --file unique.csv  use a file exported from GreyNoise's Compare page
"""

import argparse
import sys

from app import campaigns, reach

NAMES = {"mine": "mostly only you", "mixed": "mixed", "everyone": "everyone", "unknown": "not checked"}
FALLBACK = f"""
You can still get the list from the GreyNoise website:
  1. Sign in at https://viz.greynoise.io and open Observe, then Compare.
  2. Keep your own workspace on the left and "Global Observation Grid" on the right.
  3. Type  last_seen:{reach.DAYS}d  in the search bar and press Compare.
  4. Under "Unique IP Addresses", press Export.
  5. Run this again with that file:
     python compare.py --file "C:\\path\\to\\the\\file.csv\""""


def main():
    p = argparse.ArgumentParser(description="Compare your attackers with GreyNoise's wider network.")
    p.add_argument("--file", help="a CSV file exported from GreyNoise's Compare page")
    a = p.parse_args()
    say = lambda m: print(m, flush=True)
    try:
        found = reach.read_file(a.file) if a.file else reach.download(say)
        mine, other = reach.save(found, "file" if a.file else "api")
    except reach.NotAllowed as exc:
        print(f"\nSTOPPED: {exc}\n{FALLBACK}")
        return 1
    except reach.ReachError as exc:
        print(f"\nSTOPPED: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\nStopped by you. Nothing was changed.")
        return 130
    print(f"\nChecked {mine + other:,} addresses from the last {reach.DAYS} days:"
          f"\n  {mine:>7,} seen only by your sensor ({mine / (mine + other):.0%})\n  {other:>7,} also seen by GreyNoise's wider network\n")
    found = reach.groups()
    print(f"{'Code':<9}{'Only you':>9}{'Checked':>9}  {'Aimed at':<17}Name")
    enc = sys.stdout.encoding or "utf-8"
    for c in [c for c in campaigns.overview()["campaigns"] if not c["homepage"]][:15]:
        r = found.get(c["id"]) or reach.summarise(0, 0, c["sources"])
        share = "-" if r["share"] is None else f"{r['share']:.0%}"
        line = f"{c['id']:<9}{share:>9}{r['only_me'] + r['elsewhere']:>9,}  {NAMES[r['verdict']]:<17}{c['name']}"
        print(line.encode(enc, "replace").decode(enc))
    print("\n\"Only you\" does not prove you were chosen. See docs/09_ME_OR_EVERYONE.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
