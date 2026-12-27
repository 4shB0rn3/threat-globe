"""
"New to me": what has your sensor never seen before?

    python news.py             update, then list the most important new things
    python news.py --all       list every new thing that isn't probably noise
"""

import argparse
import sys

from app import news


def main():
    p = argparse.ArgumentParser(description="List what your sensor has never seen before.")
    p.add_argument("--all", action="store_true", help="list more than the top 25")
    a = p.parse_args()
    print("Looking for new things...", flush=True)
    news.update()
    show(100000 if a.all else 25)
    return 0


def show(limit):
    enc = sys.stdout.encoding or "utf-8"
    for line in news.lines(limit):
        print(line.encode(enc, "replace").decode(enc))


if __name__ == "__main__":
    sys.exit(main())
