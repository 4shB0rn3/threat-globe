import json, threading, time, unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app import campaigns, config, reach
from tests.test_campaigns import START, VPN, CampaignTests as Base

NOW = int((START + timedelta(days=10)).timestamp() * 1000)


class ReachTests(unittest.TestCase):
    setUpClass, tearDownClass = classmethod(Base.setUpClass.__func__), classmethod(Base.tearDownClass.__func__)
    build, vpn = Base.build, Base.vpn

    def setUp(self):
        Base.setUp(self); self.old = (reach.API, config.GREYNOISE_API_KEY, config.RETRY_SCALE)
        config.GREYNOISE_API_KEY, config.RETRY_SCALE = "good", 0

    def tearDown(self):
        reach.API, config.GREYNOISE_API_KEY, config.RETRY_SCALE = self.old; Base.tearDown(self)

    def serve(self, ips=(), answers=(), page=None):
        answers, calls = list(answers), []
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def reply(self, code, body):
                raw = json.dumps(body).encode(); self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def do_POST(self):
                calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                if answers and answers[0][0] >= 400: return self.reply(*answers.pop(0))
                self.reply(202, {"job_id": "j/1"})
            def do_GET(self):
                if answers: return self.reply(*answers.pop(0))
                off = int(self.path.split("offset=")[1]); size = page or 10000
                self.reply(200, {"status": "complete", "unique_ips": list(ips)[off:off + size], "has_more": off + size < len(ips)})
        s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown); reach.API = f"http://127.0.0.1:{s.server_address[1]}/u"
        return calls

    def test_download_waits_retries_and_reads_every_page(self):
        ips = [f"10.0.0.{i}" for i in range(25)]
        calls = self.serve(ips, [(503, {}), (200, {"status": "pending"}), (429, {}), (200, {"status": "running"})], page=10)
        self.assertEqual(reach.download(), ips)
        self.assertEqual(calls[-1], {"query": "last_seen:14d", "source_workspace": "personal", "target_workspace": "greynoise"})

    def test_refusals_are_explained(self):
        for code, kind in ((403, reach.NotAllowed), (401, reach.ReachError), (400, reach.ReachError)):
            self.serve(answers=[(code, {"message": "forbidden"})])
            with self.assertRaises(kind): reach.download()
        self.serve(answers=[(200, {"status": "error"})])
        with self.assertRaises(reach.ReachError): reach.download()

    def test_verdict_for_each_group(self):
        self.vpn([f"203.0.113.{i}" for i in range(10)], "toolA"); self.vpn([f"198.51.100.{i}" for i in range(5)], "toolB", pages=["/x", "/y"])
        self.vpn(["203.0.113.99"], "toolA", start=START + timedelta(days=9, hours=20))
        ids = {c["sources"]: c["id"] for c in self.build()}
        self.assertEqual(reach.groups(), {})
        self.assertEqual(reach.save([f" 203.0.113.{i}" for i in range(9)] + ["8.8.8.8", "junk"], "api", NOW), (9, 6))
        g = reach.groups()
        self.assertEqual((g[ids[11]]["verdict"], g[ids[11]]["only_me"], g[ids[11]]["elsewhere"], g[ids[11]]["unchecked"]), ("mine", 9, 1, 1))
        self.assertEqual(g[ids[5]]["verdict"], "everyone")

    def test_a_list_about_someone_else_changes_nothing(self):
        self.vpn(["203.0.113.1"], "toolA"); self.build()
        for bad in ([], ["8.8.8.8"]):
            with self.assertRaises(reach.ReachError): reach.save(bad, "api", NOW)
        self.assertIsNone(reach.last_check())

    def test_exported_file(self):
        self.vpn(["203.0.113.1", "203.0.113.2"], "toolA"); self.build()
        f = Path(self.tmp.name) / "a b.csv"; f.write_text('\ufeffip,country\r\n"203.0.113.1",NL\r\n', encoding="utf-8")
        self.assertEqual(reach.save(reach.read_file(f), "file", NOW), (1, 1))
        with self.assertRaises(reach.ReachError): reach.read_file("nope.csv")

    def test_daily_only_repeats_a_working_api_check(self):
        self.vpn(["203.0.113.1"], "toolA"); self.build(); calls = self.serve(["203.0.113.1"])
        reach.daily(); self.assertEqual(calls, [])
        reach.save(["203.0.113.1"], "file", NOW); reach.daily(); self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
