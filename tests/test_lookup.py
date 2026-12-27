import io, json, threading, time, unittest, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import campaigns, config, lookup, news
from tests.test_campaigns import VPN, CampaignTests as Base

HEAD = '# ThreatFox IOCs\r\n# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"\r\n'
row = lambda ip, name="Cobalt Strike", seen="2026-12-20 10:00:00", conf=100, kind="ip:port", threat="botnet_cc": f'"{seen}", "7", "{ip}", "{kind}", "{threat}", "x", "None", "{name}", "", "{conf}", "None", "a,b", "0", "z"\r\n'
KEY = "SECRETKEY"


def zipped(text, name="full.csv"):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z: z.writestr(name, text)
    return b.getvalue()


class LookupTests(unittest.TestCase):
    setUpClass, tearDownClass = classmethod(Base.setUpClass.__func__), classmethod(Base.tearDownClass.__func__)
    build, vpn = Base.build, Base.vpn

    def setUp(self):
        Base.setUp(self); news._cache.clear()
        self.old = [(o, n, getattr(o, n)) for o, n in ((lookup, "THREATFOX_EXPORT"), (lookup, "THREATFOX_API"), (lookup, "SHODAN_HOST"), (lookup, "INTERNETDB"), (config, "SHODAN_API_KEY"), (config, "ABUSECH_AUTH_KEY"), (config, "RETRY_SCALE"))]
        config.SHODAN_API_KEY = config.ABUSECH_AUTH_KEY = KEY; config.RETRY_SCALE = 0
        self.answer, self.calls = {}, []
        test = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def go(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0)); test.calls.append(self.path)
                kind = self.path.split("/")[1]; a = test.answer.get(kind, (404, {}))
                if isinstance(a, list): a = a.pop(0) if len(a) > 1 else a[0]
                code, body = a; body = body(self.path) if callable(body) else body
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            do_GET = do_POST = go
        s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown); u = f"http://127.0.0.1:{s.server_address[1]}"
        lookup.THREATFOX_EXPORT, lookup.THREATFOX_API, lookup.SHODAN_HOST, lookup.INTERNETDB = u + "/export/{key}/f.zip", u + "/search/", u + "/shodan/{ip}", u + "/idb/{ip}"

    def tearDown(self):
        for o, n, v in self.old: setattr(o, n, v)
        Base.tearDown(self)

    def attack(self, ips=("5.5.5.1", "5.5.5.2", "5.5.5.3")):
        self.vpn(ips, "T"); cid = self.build()[0]["id"]; news.update(); return cid

    def test_every_attacker_is_matched_from_one_download(self):
        cid = self.attack()
        self.answer["export"] = (200, zipped(HEAD + row("5.5.5.2:443") + row("9.9.9.9:80") + row("5.5.5.3", kind="domain") + row("junk:1") + row("5.5.5.2:8080", "Evil\x1b[31m", "2026-12-22 00:00:00")))
        self.assertEqual(lookup.check_threatfox(), (3, 1)); lookup.check_threatfox()
        self.assertEqual(len(self.calls), 1)                 # the second check reused the download
        self.assertEqual(lookup.groups_listed(), {cid: 1})
        self.assertEqual([(e["port"], e["malware"]) for e in lookup.listed()["5.5.5.2"]], [("8080", "Evil [31m"), ("443", "Cobalt Strike")])

    def test_new_layout_falls_back_to_searching(self):
        self.attack()
        for bad in (zipped("a,b,c\r\n1,2,3\r\n"), b"<html>login</html>"):
            self.answer = {"export": (200, bad), "search": (200, {"query_status": "ok", "data": [{"ioc": "5.5.5.1:80", "ioc_type": "ip:port", "malware_printable": "Mirai", "first_seen": "2026-12-01 00:00:00 UTC", "confidence_level": 75}]})}
            self.assertEqual(lookup.check_threatfox(), (3, 1)); self.assertEqual(lookup.listed()["5.5.5.1"][0]["malware"], "Mirai")
        self.answer["search"] = (200, {"query_status": "no_result", "data": "Your search did not yield any results"})
        lookup.check_threatfox()

    def test_keys_never_appear_in_messages(self):
        self.attack(); said = []
        self.answer["export"] = (403, {})
        with self.assertRaises(lookup.KeyRefused) as e: lookup.check_threatfox(said.append)
        said.append(str(e.exception))
        lookup.THREATFOX_EXPORT = "http://127.0.0.1:1/{key}"; lookup.THREATFOX_API = lookup.SHODAN_HOST = "http://127.0.0.1:1/{ip}"
        with self.assertRaises(lookup.LookupProblem) as e: lookup.check_threatfox(said.append)
        said.append(str(e.exception)); lookup.run_shodan(say=said.append)
        self.assertNotIn(KEY, " ".join(said))

    def test_shodan_finds_what_servers_share(self):
        cid = self.attack()
        host = lambda path: {"ports": [22, 443], "tags": ["vpn"], "hostnames": ["h"], "data": [{"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.9", "ssh": {"fingerprint": "aa:bb"}}, {"port": 443, "ssl": {"cert": {"subject": {"CN": "x\ny"}, "fingerprint": {"sha256": path.split('?')[0]}}}, "http": {"title": "<b>"}}, "junk"]}
        self.answer["shodan"] = [(200, host), (429, {}), (200, host), (404, {"error": "No information"})]
        self.assertEqual(lookup.run_shodan(), (3, 2, 0)); self.assertEqual(lookup.run_shodan(), (0, 0, 0))
        g = lookup.for_group(cid)
        self.assertEqual([(s["kind"], len(s["ips"])) for s in g["shared"]], [("ssh_key", 2)])
        self.assertIn({"name": "OpenSSH on port 22", "servers": 2}, g["running"])
        self.assertEqual(g["hosts"][0]["services"][1]["cert_name"], "x y")

    def test_refused_shodan_key_uses_internetdb(self):
        cid = self.attack(); self.answer = {"shodan": (403, {"error": "Access denied"}), "idb": (200, {"ports": [80], "cpes": ["cpe:/a:f5:nginx"], "tags": [], "hostnames": [], "vulns": []})}
        self.assertEqual(lookup.run_shodan(), (3, 3, 0)); self.assertEqual(sum("shodan" in c for c in self.calls), 1)
        self.assertEqual(lookup.for_group(cid)["running"], [{"name": "Port 80", "servers": 3}])

    def test_newest_servers_for_the_globe(self):
        self.answer["export"] = (200, zipped(HEAD + row("8.8.4.4:1", seen="2026-12-01 00:00:00") + row("8.8.8.8:1") + row("8.8.8.8:2") + row("1.1.1.1:1", conf=50) + row("1.0.0.1:1", threat="payload_delivery") + row("10.0.0.1:1")))
        config.DATA_DIR.mkdir(exist_ok=True)
        self.assertEqual([e["ip"] for e in lookup.newest_servers(say=lambda m: None)], ["8.8.8.8", "8.8.4.4"])

    def test_nothing_checked(self):
        self.assertEqual((lookup.listed(), lookup.groups_listed(), lookup.for_group("C-X")), ({}, {}, None))


if __name__ == "__main__":
    unittest.main()
