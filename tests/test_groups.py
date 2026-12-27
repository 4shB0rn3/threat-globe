import json, threading, unittest
from datetime import datetime, timedelta, timezone
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from app import campaigns, config, groups, news, purple
from tests.test_campaigns import VPN, CampaignTests as Base

ago = lambda n: (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%d")


def mitre():
    ref = lambda i, k="groups": [{"source_name": "mitre-attack", "external_id": i, "url": f"https://attack.mitre.org/{k}/{i}"}]
    o = [{"type": "x-mitre-collection", "id": "c", "x_mitre_version": "99"}]
    for n in range(120):
        o.append({"type": "attack-pattern", "id": f"t{n}", "name": f"Method {n}", "external_references": ref(f"T{1000 + n}"), "kill_chain_phases": [{"phase_name": "initial-access" if n < 3 else "execution"}]})
    for n in range(60):
        o.append({"type": "intrusion-set", "id": f"g{n}", "name": f"Zeta{n:02d} Crew", "aliases": [], "external_references": ref(f"G{9000 + n}")})
    o += [{"type": "intrusion-set", "id": "a", "name": "APT28", "aliases": ["APT28", "Fancy Bear", "Shared Name"], "modified": "2026-01-01", "description": "[APT28](https://x) acts.(Citation: C)", "external_references": ref("G0007") + [{"source_name": "C", "url": "https://r.example/1", "description": "CISA et al.. (2024, February 7). Big Report. Retrieved May 1, 2024."}, {"source_name": "bad", "url": "javascript:alert(1)", "description": "x"}]},
          {"type": "intrusion-set", "id": "b", "name": "Akira", "aliases": ["Shared Name"], "description": "A ransomware group", "external_references": ref("G1024")},
          {"type": "intrusion-set", "id": "dead", "name": "Gone", "revoked": True, "external_references": ref("G0001")},
          {"type": "malware", "id": "m", "name": "X-Agent"}, {"type": "tool", "id": "u", "name": "Mimikatz"},
          {"type": "campaign", "id": "k", "name": "Op", "first_seen": "2024-01-01T00", "last_seen": "2024-02-01T00", "external_references": ref("C1", "campaigns")},
          {"type": "relationship", "id": "r0", "relationship_type": "attributed-to", "source_ref": "k", "target_ref": "a"}]
    for n, (s, t) in enumerate((("a", "t0"), ("a", "t5"), ("a", "m"), ("a", "u"), ("k", "t6"), ("b", "t0"), ("b", "u"), ("a", "gone")), 1):
        o.append({"type": "relationship", "id": f"r{n}", "relationship_type": "uses", "source_ref": s, "target_ref": t})
    return {"objects": o}


class GroupTests(unittest.TestCase):
    setUpClass, tearDownClass = classmethod(Base.setUpClass.__func__), classmethod(Base.tearDownClass.__func__)
    build, vpn = Base.build, Base.vpn

    def setUp(self):
        Base.setUp(self); news._cache.clear()
        self.old = [(o, n, getattr(o, n)) for o, n in ((groups, "MITRE"), (groups, "MISP"), (groups, "ATOMIC"), (groups, "OTX"), (groups, "RANSOM"), (groups, "RANSOM_KEYED"), (config, "RANSOM_API_KEY"), (groups, "FEEDS"), (config, "OTX_API_KEY"), (config, "RETRY_SCALE"))]
        config.RETRY_SCALE, config.OTX_API_KEY, config.RANSOM_API_KEY = 0, "good", ""; self.calls = []; self.said = []
        self.a = {"/mitre": mitre(), "/misp": {"values": [{"value": "Non-Actor", "uuid": "3", "meta": {"synonyms": ["Fancy Bear", "Lonely Name"]}}, {"value": "n0n", "uuid": "1", "description": "Extortion group.", "meta": {"refs": ["https://blog.example/dark-web-profile-n0n/", "javascript:x"], "cfr-suspected-victims": ["Spain"]}}, {"value": "Kingdom", "uuid": "2", "meta": {}}, {"value": "APT28", "meta": {"synonyms": ["Sofacy", "G0007"], "cfr-suspected-victims": ["France", "NATO", "Russian Federation"], "cfr-target-category": ["Government, Administration"]}}]},
                  "/atomic": b"Tactic,Technique #\nx,T1000\nx,T1000\n", "/feed": b"<rss/>", "/rl/groups": [{"name": "akira"}, {"name": "n0n"}, {"name": "brandnew", "altname": "Brand X"}] + [{"name": f"gang{i}x"} for i in range(25)], "/rl/groupvictims/akira": [{"victim": "Base", "attackdate": ago(100)}]}
        self.otx(self.pulse("base", 100, name="APT28 base"))
        test = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                u = urlsplit(self.path); test.calls.append(self.path)
                body = 401 if u.path.startswith("/otx") and self.headers.get("X-OTX-API-KEY") != "good" else 403 if u.path.startswith("/pro") and self.headers.get("X-API-KEY") != "rkey" else test.a.get(u.path, 404)
                if callable(body): body = body({k: v[0] for k, v in parse_qs(u.query).items()})
                code = body if isinstance(body, int) else 200
                raw = b"{}" if code != 200 else body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown); u = f"http://127.0.0.1:{s.server_address[1]}"
        groups.MITRE, groups.MISP, groups.ATOMIC, groups.OTX, groups.RANSOM, groups.RANSOM_KEYED, groups.FEEDS = u + "/mitre", u + "/misp", u + "/atomic", u + "/otx", u + "/rl", u + "/pro", [("Blog", u + "/feed")]

    def tearDown(self):
        for o, n, v in self.old: setattr(o, n, v)
        Base.tearDown(self)

    def go(self): return groups.update(self.said.append)

    def otx(self, *pulses, indicators=()):
        self.a["/otx/search/pulses"] = {"results": list(pulses)}
        for p in pulses: self.a[f"/otx/pulses/{p['id']}/indicators"] = {"results": list(indicators)}

    def pulse(self, i, days, **k): return {"id": i, "name": f"Report {i}", "adversary": "Fancy Bear", "created": ago(days) + "T1", "modified": ago(days) + "T1", "author_name": "someone", **k}

    def test_profiles(self):
        self.go(); d = groups.detail("G0007")
        self.assertEqual((d["name"], d["aliases"], d["about"]), ("APT28", ["Fancy Bear", "Shared Name", "Sofacy"], "APT28 acts."))
        self.assertEqual([m["id"] for m in d["methods"]], ["T1000", "T1005", "T1006"])      # T1006 comes from its campaign
        self.assertEqual(([m["id"] for m in d["entry"]], d["entry"][0]["atomics"]), (["T1000"], 2))
        self.assertEqual(d["known_reports"], [{"title": "Big Report.", "url": "https://r.example/1", "day": "2024-02-07"}])
        self.assertEqual({c["name"] for c in d["countries"]}, {"France", "Russia"}); self.assertEqual([i["name"] for i in d["industries"]], ["Government"])
        self.assertEqual([g["name"] for g in groups.listing()["groups"] if g["followed"]], ["Akira", "APT28"])
        self.assertIsNone(groups.detail("G0001"))

    def test_names_in_text(self):
        self.go()
        with closing(groups.connect()) as c: n = groups.Names(groups.profiles(c))
        hits = lambda t: sorted(n.inside(t))
        self.assertEqual([hits(t) for t in ("APT 28 is back", "fancy bear hits", "APT280", "Akira is an anime", "Akira ransomware", "Shared Name")], [["G0007"], ["G0007"], [], [], ["G1024"], []])

    def test_news(self):
        rss = lambda *i: ("<rss><channel>" + "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate><description>{x}</description></item>" for t, l, d, x in i) + "</channel></rss>").encode()
        when = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
        self.a["/feed"] = rss(("APT28 &lt;b&gt;strikes&lt;/b&gt;", "https://b.example/1", when, ""), ("Overview", "https://b.example/2", when, "by APT28"), ("APT28 bad link", "javascript:x", when, ""), ("Other", "https://b.example/3", when, "nothing"))
        self.go()
        self.assertEqual({(r["title"], r["sure"]) for r in groups.detail("G0007")["reports"] if r["source"] == "Blog"}, {("APT28 strikes", "named in the headline"), ("Overview", "mentioned in the article")})
        self.a["/feed"] = b'<!DOCTYPE x [<!ENTITY a "b">]><rss/>'
        self.assertTrue(any("Security news" in p for p in self.go()))

    def test_changes_need_older_history_and_use_parent_methods(self):
        self.otx(self.pulse("old", 90, targeted_countries=["Germany"], attack_ids=["T1007"], malware_families=[{"display_name": "Oldie"}]),
                 self.pulse("new", 3, targeted_countries=["Germany", "Japan", "Nowhere"], attack_ids=[{"id": "T1002"}, "T1005.001", "T1007", "junk"], malware_families=["Fresh", "x agent"], industries=["Energy"]),
                 self.pulse("wrong", 3, adversary="Someone Else", attack_ids=["T1009"]))
        self.assertEqual(self.go(), [])
        self.assertEqual({(c["kind"], c["value"]) for c in groups.detail("G0007")["changes"]}, {("method", "T1002"), ("country", "Japan"), ("tool", "Fresh"), ("industry", "Energy")})
        self.assertEqual(groups.detail("G0007")["report_count"], 2)
        g = next(g for g in groups.whats_new(7) if g["id"] == "G0007"); self.assertEqual((len(g["alerts"]), len(g["reports"])), (4, 1))
        self.assertEqual(next(g for g in groups.whats_new(1) if g["id"] == "G0007")["reports"], [])

    def test_touched_and_freshness(self):
        self.vpn(["5.5.5.1", "5.5.5.2"], "T"); cid = self.build()[0]["id"]; news.update()
        self.otx(self.pulse("p", 3), indicators=[{"type": "IPv4", "indicator": "5.5.5.1", "created": ago(3)}, {"type": "IPv4", "indicator": "9.9.9.9", "created": ago(300)}, {"type": "IPv4", "indicator": "10.0.0.1"}, {"type": "hostname", "indicator": "evil.example", "created": ago(60)}, {"type": "FileHash-MD5", "indicator": "x"}])
        self.go(); d = groups.detail("G0007"); t = d["touched"]
        self.assertEqual([(a["ip"], a["sessions"], a["group"], a["freshness"]) for a in t["addresses"]], [("5.5.5.1", 3, cid, "fresh")])
        self.assertEqual((t["compared"], {i["value"]: i["freshness"] for i in d["iocs"]}), (2, {"5.5.5.1": "fresh", "evil.example": "aging", "9.9.9.9": "old"}))
        n = len(self.calls); self.go(); self.assertFalse(any("indicators" in c for c in self.calls[n:]))    # unchanged reports aren't fetched again

    def test_would_i_catch_it(self):
        self.vpn(["5.5.5.1"], "T"); cid = self.build()[0]["id"]; self.go()
        with closing(groups.connect()) as c, c: c.execute("INSERT INTO technique VALUES ('T1133','External','[\"initial-access\"]',0)")
        with closing(groups.connect()) as c: got = lambda: {m["id"]: (m["status"], [g["id"] for g in m["groups"]]) for m in groups.would_catch(c, {"techniques": ["T1000", "T1133"]})}; first = got()
        self.assertEqual(first, {"T1000": ("untested", []), "T1133": ("untested", [cid])})
        purple._log(cid, "replayed"); purple.mark(cid, "detected"); groups.set_result("T1000", "missed")
        with closing(groups.connect()) as c: self.assertEqual({m["id"]: m["status"] for m in groups.would_catch(c, {"techniques": ["T1000", "T1133"]})}, {"T1000": "missed", "T1133": "detected"})
        groups.set_result("T1000", "untested")
        for bad in (("T1000", "x"), ("T9999", "missed")):
            with self.assertRaises(groups.GroupProblem): groups.set_result(*bad)

    def test_wordpress_is_not_remote_desktop(self):
        for i in range(3): self.f.add(f"5.5.5.{i}", datetime(2026, 12, 9, tzinfo=timezone.utc), path="/wp-login.php", ja4h="T")
        self.build(); lab = groups._lab()
        self.assertEqual(list(lab), ["T1190"])

    def test_ransomware_claims_never_link_to_leak_sites(self):
        self.a["/rl/groupvictims/akira"] = [{"victim": "Acme", "country": "US", "attackdate": ago(2), "claim_url": "http://x.onion/1", "press": ["http://y.onion/2"]}, {"victim": "Old", "attackdate": ago(900)}, "junk"]
        self.go(); d = groups.detail("G1024")
        self.assertEqual([(v["name"], v["country"], v["url"]) for v in d["victims"]], [("Acme", "United States", "https://www.ransomware.live/group/akira")])
        self.assertFalse(any("apt28" in c for c in self.calls if "/rl/" in c))

    def test_one_broken_source_keeps_the_rest(self):
        self.otx(self.pulse("p", 3)); self.go(); config.OTX_API_KEY = "bad"; self.a["/mitre"] = {"objects": []}
        with closing(groups.connect()) as c, c: groups._meta(c, "profiles_ms", 1)
        problems = " ".join(self.go())
        self.assertIn("incomplete list", problems); self.assertIn("refused the key", problems); self.assertEqual(groups.detail("G0007")["report_count"], 1)
        config.OTX_API_KEY = ""; self.assertIn("OTX_API_KEY", " ".join(self.go()))

    def test_empty_answers_are_reported(self):
        self.a["/otx/search/pulses"] = {"results": []}; self.a["/rl/groupvictims/akira"] = []
        p = " | ".join(self.go()); self.assertIn("sent no reports at all", p); self.assertIn("no victims were sent for Akira", p)
        self.a["/otx/search/pulses"] = {"results": [self.pulse("x", 900)]}; self.a["/rl/groupvictims/akira"] = {"surprise": 1}
        p = " | ".join(self.go()); self.assertIn("none from the last year", p); self.assertIn("new layout", p)

    def test_newest_reports_are_found_when_the_default_order_is_oldest_first(self):
        old, new = [self.pulse(f"o{i}", 900) for i in range(50)], [self.pulse("n", 2)]
        self.a["/otx/search/pulses"] = lambda q: {"results": new if q.get("sort") == "-modified" else old}
        self.go(); self.assertEqual(groups.detail("G0007")["report_count"], 1)

    def test_tags_and_descriptions_count_but_overviews_do_not(self):
        self.otx(self.pulse("t", 2, adversary="", name="Edge attacks", tags=["fancy bear"]), self.pulse("d", 2, adversary=None, name="B", description="by APT28"),
                 self.pulse("o", 2, adversary="", name="C", description="APT28, Akira ransomware and Zeta01 Crew"))
        self.go(); self.assertEqual({r["title"]: r["sure"] for r in groups.detail("G0007")["reports"]}, {"Edge attacks": "tagged with its name", "B": "mentions it in the description"})

    def test_ransomware_wrapped_answers_old_names_and_monthly_lists(self):
        self.a["/rl/groupvictims/akira"] = {"client": "x", "victims": [{"post_title": "Wrapped", "published": ago(4), "country": "DE"}]}
        self.go(); self.assertEqual([v["name"] for v in groups.detail("G1024")["victims"]], ["Wrapped"])
        del self.a["/rl/groupvictims/akira"]; y, m = groups._recent_months()[0]
        self.a[f"/rl/victims/{y}/{m:02d}"] = [{"victim": "Monthly", "group": "Akira", "attackdate": ago(0)}, {"victim": "No", "group": "other", "attackdate": ago(0)}]
        self.go(); self.assertEqual({v["name"] for v in groups.detail("G1024")["victims"]}, {"Monthly"})       # a fresh list replaces the old one

    def test_key_gives_fresher_victims_and_undated_addresses(self):
        config.RANSOM_API_KEY = "rkey"; self.a["/pro/groups"] = {"client": "me", "groups": [{"group": g["name"], "altname": None, "victims": 1} for g in self.a["/rl/groups"]]}; self.vpn(["5.5.5.1"], "T"); self.build(); news.update()
        self.a["/pro/victims/"] = lambda q: {"client": "me", "count": 1, "victims": [{"victim": "Newest", "group": "akira", "attackdate": ago(1)}] if q == {"group": "akira"} else []}
        for wrapped in ({"client": "me", "group": "akira", "ip": ["5.5.5.1", "9[.]9[.]9[.]9:443", "10.0.0.1", 7], "domain": ["evil[.]example", "bad one"]}, {"client": "me", "iocs": {"ip": [{"value": "5.5.5.1"}], "md5": ["x"]}}):
            self.a["/pro/iocs/akira"] = wrapped; self.assertEqual(self.go(), [])
        d = groups.detail("G1024")
        self.assertEqual(([v["name"] for v in d["victims"]], {i["value"]: i["freshness"] for i in d["iocs"]}), (["Newest"], {"5.5.5.1": "undated", "9.9.9.9": "undated", "evil.example": "undated"}))
        self.assertEqual([(a["ip"], a["day"]) for a in d["touched"]["addresses"]], [("5.5.5.1", None)])
        self.assertFalse(any("/rl/" in c for c in self.calls)); self.assertTrue(any("2 known addresses, 1 domains" in s for s in self.said))
        t = next(t for t in groups.totals() if t["id"] == "G1024"); self.assertEqual((t["latest_report"], t["latest_victim"]), (None, ago(1)))

    def test_refused_key_uses_the_keyless_service(self):
        config.RANSOM_API_KEY = "wrong"; p = " ".join(self.go())
        self.assertIn("RANSOMWARE_LIVE_API_KEY", p); self.assertNotIn("wrong", p); self.assertEqual([v["name"] for v in groups.detail("G1024")["victims"]], ["Base"])

    def test_check_never_shows_the_key(self):
        config.OTX_API_KEY = "good"; config.RANSOM_API_KEY = "rkey"; self.a["/pro/iocs/akira"] = {"ip": ["1.1.1.1"]}; groups.check(self.said.append); text = "\n".join(self.said)
        self.assertIn("APT28 base", text); self.assertIn("1 ip", text); self.assertNotIn("good", text); self.assertNotIn("rkey", text); self.assertFalse(groups.db_path().exists())

    def test_groups_outside_mitre(self):
        self.go(); gid = groups.follow("N0N"); d = groups.detail(gid)
        self.assertEqual((d["name"], d["source"], d["about"], [c["name"] for c in d["countries"]]), ("n0n", "MISP", "Extortion group.", ["Spain"]))
        self.assertEqual(d["known_reports"], [{"title": "blog.example: dark web profile n0n", "url": "https://blog.example/dark-web-profile-n0n/", "day": None}])
        self.a["/rl/groupvictims/n0n"] = [{"victim": "Shop", "attackdate": ago(1), "country": "GB", "activity": "Not Found", "permalink": "https://www.ransomware.live/id/abc"}]
        self.go(); self.assertEqual([(v["name"], v["industry"], v["url"]) for v in groups.detail(gid)["victims"]], [("Shop", None, "https://www.ransomware.live/id/abc")])
        with closing(groups.connect()) as c: n = groups.Names(groups.profiles(c))
        self.assertEqual((n.exact("Fancy Bear"), n.exact("brand x"), n.exact("Lonely Name")[:2]), ("G0007", "R-brandnew", "M-"))      # MITRE keeps its own names
        kingdom = n.exact("Kingdom")
        self.assertEqual([n.inside(t) for t in ("United Kingdom news", "Kingdom falls", "Kingdom ransomware hits", "ransomware group Kingdom hits", "n0n ransomware", "none")], [set(), set(), {kingdom}, {kingdom}, {gid}, set()])

    def test_track_any_name_until_a_list_has_it(self):
        self.go(); gid = groups.track("WhiteNew Crew"); self.assertEqual(gid, "X-whitenewcrew")
        self.a["/otx/search/pulses"] = lambda q: {"results": [self.pulse("w", 2, adversary="", name="WhiteNew Crew attacks", description="They did X")] if q["q"] == "WhiteNew Crew" else []}
        self.go(); self.assertEqual(groups.detail(gid)["report_count"], 1)
        self.a["/rl/groups"].append({"name": "whitenewcrew"}); self.go()
        self.assertIsNone(groups.detail(gid)); d = groups.detail("R-whitenewcrew"); self.assertEqual((d["followed"], d["report_count"], d["source"]), (True, 1, "ransomware.live"))
        for bad in ("", "a", None, "x" * 60):
            with self.assertRaises(groups.GroupProblem): groups.track(bad)
        self.assertEqual(groups.track("sofacy"), "G0007")
        x = groups.track("Only Mine"); groups.follow(x, False); self.assertIsNone(groups.detail(x))

    def test_same_victim_listed_twice_keeps_the_first_date(self):
        self.a["/rl/groupvictims/akira"] = [{"victim": "Leware Company of Florida", "attackdate": ago(5)}, {"victim": "Leware Company ofFlorida", "attackdate": ago(30)}]
        self.go(); self.assertEqual([v["day"] for v in groups.detail("G1024")["victims"]], [ago(30)])

    def test_every_page_of_addresses_is_read(self):
        self.otx(self.pulse("p", 3)); self.go()
        self.a["/otx/pulses/p/indicators"] = lambda q: {"next": "more" if q["page"] == "1" else None, "results": [{"type": "IPv4", "indicator": f"9.9.9.{q['page']}"}]}
        with closing(groups.connect()) as c, c: c.execute("UPDATE pulse SET modified='2026-01-01'")      # as left by an older version
        self.go(); self.assertEqual({i["value"] for i in groups.detail("G0007")["iocs"]}, {"9.9.9.1", "9.9.9.2"})

    def test_gang_profile_adds_methods(self):
        config.RANSOM_API_KEY = "rkey"; self.a["/pro/victims/"] = {"victims": [{"victim": "V", "attackdate": ago(1)}]}; self.a["/pro/iocs/akira"] = {"ip": []}
        self.a["/pro/groups/akira"] = {"group": "akira", "ttps": [{"tactic_id": "TA0001", "techniques": [{"technique_id": "T1001", "technique_name": "x"}]}], "tools": {"malware": ["Locker"]}}
        self.go(); d = groups.detail("G1024"); self.assertIn("T1001", [m["id"] for m in d["methods"]]); self.assertIn("Locker", [t["name"] for t in d["tools"]])

    def test_ai_gets_only_what_was_collected(self):
        self.otx(self.pulse("p", 3, description="Secret text " * 200)); self.go(); seen = {}
        old = groups.llm.ask; groups.llm.ask = lambda record, plain, rules, limit: seen.update(r=record, plain=plain, rules=rules) or {"summary": "ok", "source": "ai"}
        self.addCleanup(setattr, groups.llm, "ask", old)
        self.assertEqual(groups.explain("G0007")["summary"], "ok"); self.assertTrue(seen["r"]["reports"][0]["text"].startswith("Secret text")); self.assertLess(len(json.dumps(seen["r"])), 30000); self.assertIn("ONLY the record", seen["rules"])
        x = groups.track("Empty One"); self.assertEqual(groups.explain(x)["source"], "template"); self.assertNotIn("ok", groups.explain(x)["summary"]); self.assertIsNone(groups.explain("nope"))

    def test_other_peoples_sites_are_set_apart(self):
        why = lambda d, title="Report", v=(): groups.doubt(d, title, set(v))
        for d in ("docs.google.com", "o.pki.goog", "WWW.icann.org", "x.example.com", "a.test", "file.name"): self.assertTrue(why(d), d)
        for d in ("evilgoogle.com", "forgitlab.com", "ghost.x.workers.dev", "drive-google.com.evil.top", "xred.mooo.com"): self.assertIsNone(why(d), d)
        self.assertTrue(why("kfc.com", "KFC Named in Gang's Latest Breach Claim")); self.assertIsNone(why("kfc.com")); self.assertTrue(why("www.acme.co", v=["acme"])); self.assertIsNone(why("acmeabcd.onion", v=["acmeabcd"]))
        g = {"name": "The Gentlemen", "aliases": []}
        i = lambda v, t, title, day=ago(1): {"value": v, "type": t, "title": title, "url": "https://x.example/" + title[:3], "source": "s", "day": day}
        out = groups.by_report(g, [i("1.1.1.1", "ip", "INC and The Gentlemen Ransomware"), i("google.com", "domain", "INC and The Gentlemen Ransomware"), i("CVE-1", "cve", "The Gentlemen are knocking", None)], [])
        self.assertEqual([(r["mixed"], r["ip"], r["counts"]["doubtful"], r["cve"], r["freshness"]) for r in out], [(True, ["1.1.1.1"], 1, [], "fresh"), (False, [], 0, ["CVE-1"], "undated")])

    def test_address_stuck_inside_a_domain(self):
        self.assertEqual([groups.glued(x) for x in ("beaconipv48.8.8.8site.io", "ipv4.example.com", "beaconipv410.0.0.1x.io", "a.io")], ["8.8.8.8", None, None, None])
        self.otx(self.pulse("p", 3)); self.a["/otx/pulses/p/indicators"] = {"next": None, "results": [{"type": "hostname", "indicator": "beaconipv48.8.8.8site.io"}]}
        self.go(); d = groups.detail("G0007"); self.assertEqual((d["touched"]["compared"], d["ioc_reports"][0]["ip"], d["ioc_reports"][0]["counts"]["doubtful"]), (1, ["8.8.8.8"], 1))

    def test_ordinary_word_is_not_a_group(self):
        g = {"x": {"id": "x", "name": "Cleaver", "aliases": [], "source": "MITRE"}}; n = groups.Names(g)
        self.assertEqual((n.inside("Jane Cleaver joins the board"), n.inside("Iranian group Cleaver returns")), (set(), {"x"}))

    def test_follow_and_compare(self):
        self.go(); groups.follow("fancy bear", False); self.assertEqual([g["id"] for g in groups.listing()["groups"] if g["followed"]], ["G1024"])
        for n in range(14): groups.follow(f"Zeta{n:02d} Crew")
        for bad in ("Zeta20 Crew", "Nobody", "Shared Name"):
            with self.assertRaises(groups.GroupProblem): groups.follow(bad)
        c = groups.compare("G0007", "G1024")
        self.assertEqual(([m["id"] for m in c["methods"]["shared"]], c["methods"]["only_a"], [t["name"] for t in c["tools"]["shared"]], c["tools"]["only_a"]), (["T1000"], 2, ["Mimikatz"], ["X-Agent"]))
        self.assertIsNone(groups.compare("G0007", "X"))

    def test_nothing_collected(self):
        self.assertFalse(groups.listing()["ready"]); groups.daily(); self.assertFalse(groups.db_path().exists())


if __name__ == "__main__":
    unittest.main()
