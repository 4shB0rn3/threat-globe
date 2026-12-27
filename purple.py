"""
The purple loop: replay a campaign harmlessly in your own lab, then record
whether your rule caught it.

    python purple.py list                                       every campaign and its status
    python purple.py target                                     start a practice web server on this computer
    python purple.py replay C-0501 --target http://127.0.0.1:8099
    python purple.py check C-0501                               test the rule on the practice server's log
    python purple.py rules                                      save the rules of all campaigns as files
    python purple.py mark C-0501 detected                       or: missed, seen
"""

import argparse
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import campaigns, config, purple


PYTHON = r".venv\Scripts\python" if sys.platform == "win32" else ".venv/bin/python"


def tell(text):
    enc = sys.stdout.encoding or "utf-8"
    print(str(text).encode(enc, "replace").decode(enc), flush=True)


def show_list(_):
    known, view = purple.statuses(), campaigns.overview()["campaigns"]
    tell(f"{'Code':<9}{'Status':<10}{'Sessions':>10}  Name")
    for c in view:
        if not c["homepage"]:
            tell(f"{c['id']:<9}{known.get(c['id'], 'seen'):<10}{c['sessions']:>10,}  {c['name']}")


def do_replay(a):
    cid = a.code.upper()
    scheme, host, _ = purple.parse_target(a.target)
    purple.lab_address(host)            # refuse public addresses before asking anything
    if not a.yes:
        answer = input(f"Is {host} a machine you own, in your own lab? Type yes: ")
        if answer.strip().lower() != "yes":
            tell("Nothing was sent.")
            return
    tell(f"Replaying {cid}. Only the first round is shown.")
    sent = purple.replay(cid, a.target, a.rounds, say=tell)
    tell(f"Done: {sent} harmless request(s) sent. Status is now 'replayed'.\n\n"
         f"If you used the practice server, test the rule on its log:\n  {PYTHON} purple.py check {cid}\n"
         f"If you used a lab machine, run the rule in your SIEM, then record the result:\n"
         f"  {PYTHON} purple.py mark {cid} detected   (or: missed)")


def do_check(a):
    cid = a.code.upper()
    r = purple.check(cid, a.log or config.DATA_DIR / "practice_access.log")
    tell(f"Checking the rule for {cid}\n"
         f"  Requests in the log:              {r['requests']:,}\n"
         f"  Requests to this group's pages:   {r['on_pages']:,}\n"
         f"  The rule needs:                   {r['need']} of {r['total_pages']} page(s), from one source, within 10 minutes\n")
    if r["alerts"]:
        tell(f"RULE FIRED {len(r['alerts'])} time(s)")
        for x in r["alerts"][-5:]:
            t = datetime.fromtimestamp(x["start"]).astimezone()
            tell(f"  {t:%d %b %Y}, 10 minutes from {t:%H:%M}: {x['source']} opened {x['pages']} page(s) in {x['requests']} request(s)")
    elif r["on_pages"]:
        tell("RULE DID NOT FIRE. The pages were opened, but not in the way this rule looks for.")
    else:
        tell("RULE DID NOT FIRE. This log has no requests to this group's pages. Run the replay first.")
    tell("\nOrdinary browser test: " + ("the rule also fired, so expect false alarms." if r["noisy"] else "the rule stayed quiet, as it should."))
    if r["alerts"]:
        tell("\nThis checks the rule's logic on this computer. It does not run KQL or prove that Sentinel would catch it.")


def do_mark(a):
    purple.mark(a.code.upper(), a.status)
    tell(f"{a.code.upper()} is now '{a.status}'.")


def save_rules(_):
    folder = config.DATA_DIR / "rules"
    folder.mkdir(parents=True, exist_ok=True)
    made = skipped = 0
    for c in campaigns.overview()["campaigns"]:
        rules = purple.kit(c["id"])["rules"]
        if not rules:
            skipped += 1
            continue
        for r in rules:
            name = f"{c['id']}.yml" if r["id"] == "sigma" else f"{c['id']}_{r['id']}.kql"
            (folder / name).write_text(r["text"], encoding="utf-8", newline="\n")
        made += 1
    tell(f"Saved rules for {made} campaigns in {folder}\n{skipped} campaigns have no useful rule.")


class Practice(BaseHTTPRequestHandler):
    """Answers 404 to everything and writes a normal web server log line."""
    server_version, sys_version = "Practice", ""

    def answer(self):
        self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10000))
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
        agent = self.headers.get("User-Agent", "-").replace('"', "'")
        when = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        line = f'{self.client_address[0]} - - [{when}] "{self.command} {self.path} HTTP/1.1" 404 0 "-" "{agent}"'
        tell(line)
        with (config.DATA_DIR / "practice_access.log").open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    do_GET = do_POST = do_HEAD = answer

    def log_message(self, *a):
        pass


def practice(a):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    tell(f"Practice web server on http://127.0.0.1:{a.port}. Press Ctrl+C to stop.\n"
         f"Requests are saved in {config.DATA_DIR / 'practice_access.log'}")
    with ThreadingHTTPServer(("127.0.0.1", a.port), Practice) as server:
        server.serve_forever()


def main():
    p = argparse.ArgumentParser(description="Replay campaigns in your own lab and record the result.")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="every campaign and its status").set_defaults(run=show_list)
    t = sub.add_parser("target", help="start a practice web server on this computer")
    t.add_argument("--port", type=int, default=8099)
    t.set_defaults(run=practice)
    r = sub.add_parser("replay", help="send a harmless copy of a campaign to your lab machine")
    r.add_argument("code")
    r.add_argument("--target", required=True, help="your lab machine, like http://192.168.56.10")
    r.add_argument("--rounds", type=int, default=8, help="how many times to repeat it (1 to 20, default 8)")
    r.add_argument("--yes", action="store_true", help="don't ask whether the machine is yours")
    r.set_defaults(run=do_replay)
    k = sub.add_parser("check", help="test a web group's rule on the practice server's log")
    k.add_argument("code")
    k.add_argument("--log", help="another Apache or nginx log file to check")
    k.set_defaults(run=do_check)
    sub.add_parser("rules", help="save the rules of all campaigns as files").set_defaults(run=save_rules)
    m = sub.add_parser("mark", help="record whether your rule fired")
    m.add_argument("code")
    m.add_argument("status", choices=["detected", "missed", "seen"])
    m.set_defaults(run=do_mark)
    a = p.parse_args()
    try:
        a.run(a)
    except ValueError as exc:
        tell(f"STOPPED: {exc}")
        return 1
    except KeyboardInterrupt:
        tell("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
