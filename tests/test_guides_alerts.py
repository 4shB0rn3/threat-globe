"""Test guides, CSV export and alerts."""
import csv, io, json, re, threading, unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from fastapi import HTTPException

from app import alerts, config, groups, main
from app.guides import AZURE, COMMANDS, GUIDES
from tests import test_groups
from tests.test_groups import ago

ORDINARY = ["C:\\Windows\\system32\\svchost.exe -k netsvcs -p", "notepad.exe C:\\report.txt", "powershell.exe -NoProfile -File backup.ps1", "vssadmin list shadows",
            "net use Z: \\\\server\\share", "sc query WinDefend", "reg query HKLM\\SOFTWARE", "certutil -hashfile a.exe SHA256", "wbadmin get versions", "powershell.exe -ExecutionPolicy Bypass -File a.ps1",
            "net user", "wevtutil qe System", "Get-MpPreference", "7z x archive.7z", "nltest /sc_query:lab", "wmic os get caption", "bcdedit /enum", "chrome.exe --type=renderer", "powershell.exe -Command Get-Content a.txt -Encoding UTF8", "powershell.exe -ExecutionPolicy RemoteSigned -File C:\\VeryLongFolderNameHere\\script.ps1"]


class Guides(unittest.TestCase):
    def test_each_search_finds_its_own_trace_and_not_ordinary_commands(self):
        for g in COMMANDS:
            p = re.compile("(?i)" + g["find"])
            self.assertTrue(p.search(g["run"].replace('$_"', '1"')), g["ids"])
            self.assertFalse([c for c in ORDINARY if p.search(c)], g["ids"])
            self.assertNotRegex(g["find"], "['\"]")          # would break out of the KQL or PowerShell text
            if g.get("typed"): self.assertTrue(p.search(g["typed"]), g["ids"])
            # PowerShell event 4104 records the check, the query and the save script too. None may set off a rule.
            for own in (GUIDES[g["ids"][0]]["check"], GUIDES[g["ids"][0]]["kql"], AZURE["save"]): self.assertFalse(p.search(own.split("let Pattern", 1)[-1]), (g["ids"], own))
            for text in (GUIDES[g["ids"][0]]["kql"], GUIDES[g["ids"][0]]["check"]): self.assertIn(g["find"], text)

    def test_short_forms_of_encoded_commands(self):
        p = re.compile("(?i)" + next(g["find"] for g in COMMANDS if "T1059" in g["ids"]))
        for o in ("-e", "-ec", "-en", "-enc", "-enco", "-EncodedCommand", "/enc"): self.assertTrue(p.search(f"powershell.exe -nop {o} VwByAGkAdABlAC0ATwB1AHQA"), o)

    def test_practice_commands_do_nothing(self):
        for g in COMMANDS:
            if g["ids"][0] == "T1059": continue
            self.assertRegex(g["run"], r'^(1\.\.3 \| ForEach-Object \{ )?cmd\.exe /c "?echo ')
            self.assertNotRegex(g["run"].removeprefix("1..3 |"), r"[|&><]")


class Fake(unittest.TestCase):
    """A stand-in for Discord and Telegram."""
    def setUp(self):
        test_groups.GroupTests.setUp(self); self.got, self.code = [], 204; test = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                test.got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(test.code); self.send_header("Content-Length", "0"); self.end_headers()
        s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown); self.url = f"http://127.0.0.1:{s.server_address[1]}"
        for k, v in (("ALERT_WEBHOOK_URL", "https://discord.com/api/webhooks/1/SECRET"), ("TELEGRAM_BOT_TOKEN", ""), ("TELEGRAM_CHAT_ID", "")):
            m = mock.patch.object(config, k, v); m.start(); self.addCleanup(m.stop)
        real = alerts.requests.post
        m = mock.patch.object(alerts.requests, "post", lambda u, **k: real(u.replace("https://discord.com", self.url), **k)); m.start(); self.addCleanup(m.stop)

    setUpClass, tearDownClass = classmethod(test_groups.GroupTests.setUpClass.__func__), classmethod(test_groups.GroupTests.tearDownClass.__func__)
    build, vpn, go, otx, pulse = (getattr(test_groups.GroupTests, n) for n in ("build", "vpn", "go", "otx", "pulse"))
    tearDown = test_groups.GroupTests.tearDown

    def test_new_method_is_sent_once(self):
        alerts.daily(self.said.append); self.assertEqual(self.got, [])          # nothing collected yet
        self.go(); alerts.daily(self.said.append); self.assertEqual(self.got, [])         # the first update is only remembered
        self.otx(self.pulse("n", 1, name="@everyone APT28", attack_ids=[{"id": "T1566.001"}])); self.go()
        self.code = 500; alerts.daily(self.said.append); self.assertIn("tried again next time", self.said[-1]); self.assertNotIn("SECRET", " ".join(self.said))
        self.code = 204; alerts.daily(self.said.append); alerts.daily(self.said.append); self.assertEqual(len(self.got), 2)
        path, body = self.got[-1]; self.assertEqual((path, body["allowed_mentions"]), ("/api/webhooks/1/SECRET", {"parse": []})); self.assertIn("APT28: new method reported: ", body["content"]); self.assertIn("T1566", body["content"]); self.assertNotIn("@everyone", body["content"])

    def test_visit_is_sent_even_the_first_time(self):
        hit = {"id": "G0007", "name": "APT28", "alerts": [], "hits": [{"ip": "8.8.8.8", "sessions": 3, "freshness": "fresh"}, {"ip": "9.9.9.9", "sessions": 1, "freshness": "old"}]}
        self.go()
        with mock.patch.object(groups, "whats_new", lambda *a, **k: [hit]): alerts.daily(self.said.append); alerts.daily(self.said.append)
        self.assertEqual(len(self.got), 1); self.assertIn("8[.]8[.]8[.]8", self.got[0][1]["content"]); self.assertNotIn("9[.]9", self.got[0][1]["content"])

    def test_settings(self):
        self.assertEqual(alerts.state(), {"on": ["Discord"], "problem": None})
        for bad in ("http://discord.com/api/webhooks/1/x", "https://discord.com.evil.example/api/webhooks/1/x", "https://evil.example/", "x", "https://[bad"):
            with mock.patch.object(config, "ALERT_WEBHOOK_URL", bad): self.assertTrue(alerts.state()["problem"]); alerts.daily(self.said.append)
        with mock.patch.object(config, "ALERT_WEBHOOK_URL", ""): 
            self.assertEqual(alerts.state(), {"on": [], "problem": None})
            with mock.patch.object(config, "TELEGRAM_BOT_TOKEN", "T"): self.assertIn("both", alerts.state()["problem"])
            with mock.patch.multiple(config, TELEGRAM_BOT_TOKEN="T", TELEGRAM_CHAT_ID="5", TELEGRAM_API=self.url, create=True):
                self.code = 200; self.assertEqual(alerts.send("hi"), (["Telegram"], [])); self.assertEqual(self.got[-1][0], "/botT/sendMessage")
            with mock.patch.multiple(config, TELEGRAM_BOT_TOKEN="TOPSECRET", TELEGRAM_CHAT_ID="5", TELEGRAM_API="http://127.0.0.1:1"):
                self.assertNotIn("TOPSECRET", str(alerts.send("hi")))

    def test_export(self):
        self.otx(self.pulse("p", 3, name="=APT28 report"), indicators=[{"type": "IPv4", "indicator": "8.8.4.4"}, {"type": "domain", "indicator": "docs.google.com"}, {"type": "domain", "indicator": "bad.top"}, {"type": "CVE", "indicator": "cve-2024-1"}])
        self.go(); get = lambda **k: main.export_group("G0007", **k); r = get(); rows = list(csv.DictReader(io.StringIO(r.body.decode())))
        self.assertEqual([x["Value"] for x in rows], ["8.8.4.4", "bad.top", "CVE-2024-1"]); self.assertEqual(rows[0]["Report"], "'=APT28 report"); self.assertRegex(r.headers["content-disposition"], r'filename="APT28_[\d-]+\.csv"')
        self.assertEqual(len(get(type="domain", days=2).body.splitlines()), 1); self.assertEqual(len(get(type="domain", days=30).body.splitlines()), 2)
        for gid, kind, code in (("nope", "", 404), ("G0007", "x", 400)):
            with self.assertRaises(HTTPException) as e: main.export_group(gid, type=kind)
            self.assertEqual(e.exception.status_code, code)
        path, n = groups.save_export("Fancy Bear"); self.assertEqual((n, path.read_bytes().count(b"\r\n"), path.read_bytes().count(b"\r\r")), (3, 4, 0))
        for name in ("Nobody Here", "Akira"):
            with self.assertRaises(groups.GroupProblem): groups.save_export(name)
        self.assertEqual(main.follow_group("G0007", {"follow": True})["alerts"]["on"], ["Discord"])

    def test_results_match_what_can_be_proved(self):
        self.go()
        with closing(groups.connect()) as c, c:
            for t in ("T1490", "T1078"): c.execute("INSERT OR IGNORE INTO technique VALUES (?,?,'[\"impact\"]',0)", (t, t))
            c.execute("INSERT OR REPLACE INTO result VALUES ('T1078','practice','2026-12-24')")       # as version 10 saved it
            got = {m["id"]: m for m in groups.would_catch(c, {"techniques": ["T1490", "T1078", "T1000"]})}
        self.assertEqual((got["T1078"]["status"], got["T1490"]["status"]), ("logic", "untested"))
        groups.set_result("T1490", "practice"); groups.set_result("T1078", "logic")
        for tid, status in (("T1490", "logic"), ("T1078", "practice"), ("T1000", "practice"), ("T1000", "logic"), ("T1490", "x")):
            with self.assertRaises(groups.GroupProblem): groups.set_result(tid, status)

    def test_ai_draft(self):
        self.go(); good = "// Looks for x\n// False alarm: y\nlet Lookback = 1h;\nDeviceProcessEvents\n\n| where TimeGenerated > ago(Lookback) and ProcessCommandLine has \"x\""
        answer = lambda t, source="ai": mock.patch.object(groups.llm, "ask", lambda *a, **k: {"summary": t, "source": source, "model": "m"})
        with mock.patch.object(config, "AI_API_KEY", "k"):
            with answer(f"Here:\n```kql\n{good}\n```"): d = main.method_draft("T1000")
            self.assertNotIn("\n\n", d["kql"]); self.assertTrue(d["kql"].startswith("// Looks for x"))
            m = {x["id"]: x for x in groups.detail("G0007")["methods"]}["T1000"]; self.assertEqual((m["draft"]["kql"], m["guide"]), (d["kql"], None))
            groups.set_result("T1000", "logic")
            for bad in ("", "Sorry, I can't.", ".drop table SecurityEvent | x " * 3, good + "\n| join (externaldata(a:string)['https://x']) on a", good.replace("DeviceProcessEvents", "Madeup")):
                with answer(bad), self.assertRaises(groups.GroupProblem): groups.draft("T1000")
            self.assertEqual({x["id"]: x["status"] for x in groups.detail("G0007")["methods"]}["T1000"], "logic")
            with answer(good): groups.draft("T1000")
            self.assertEqual({x["id"]: x["status"] for x in groups.detail("G0007")["methods"]}["T1000"], "untested")       # a new query has no result yet
            with answer("\n\n(AI unavailable: too many requests)", "template"), self.assertRaisesRegex(groups.GroupProblem, "too many requests"): groups.draft("T1000")
        with mock.patch.object(config, "AI_API_KEY", ""), self.assertRaisesRegex(groups.GroupProblem, "AI key"): groups.draft("T1000")

    def test_report_that_is_not_about_the_group(self):
        p = self.pulse("wrong", 2); self.otx(p, indicators=[{"type": "IPv4", "indicator": "8.8.4.4"}]); self.go()
        r = groups.detail("G0007")["reports"][0]; d = main.hide_report("G0007", {"url": r["url"]})
        self.assertNotIn(r["url"], [x["url"] for x in d["reports"]]); self.assertEqual(d["iocs"], [])
        p["modified"] = ago(0) + "T1"; self.go(); self.assertNotIn(r["url"], [x["url"] for x in groups.detail("G0007")["reports"]])
        with self.assertRaises(groups.GroupProblem): groups.hide_report("G0007", "https://nope.example/")


if __name__ == "__main__":
    unittest.main()
