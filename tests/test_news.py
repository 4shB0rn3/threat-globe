import unittest
from datetime import timedelta

from app import campaigns, news
from tests.test_campaigns import START, CampaignTests as Base


class NewsTests(unittest.TestCase):
    setUpClass, tearDownClass = classmethod(Base.setUpClass.__func__), classmethod(Base.tearDownClass.__func__)
    tearDown = Base.tearDown

    def setUp(self):
        Base.setUp(self); news._cache.clear()

    def hit(self, day, ip, path="/old", agent="old", tool="old", tags=(), **k):
        self.f.add(ip, START + timedelta(days=day), path=path, agent=agent, ja4h=tool, **k)
        for h in self.f.hours.values():
            if str(self.f.n) in h: h[str(self.f.n)]["tag"] = [{"name": n, "cves": c} for n, c in tags]

    def run_all(self):
        self.f.save(); campaigns.update(); news.update(); return news.view()

    def got(self, v): return [(i["things"], i["level"], i["sources"]) for i in v["items"]]

    def test_learning_period_reports_nothing(self):
        self.hit(0, "10.0.0.1"); self.hit(3, "10.0.0.1", path="/early")
        v = self.run_all(); self.assertTrue(v["learning"]); self.assertEqual(v["items"], [])

    def test_only_never_seen_things_are_reported_and_ranked(self):
        self.hit(0, "10.0.0.1"); self.hit(2, "10.0.0.1", path="/early")
        for i in range(5): self.hit(9, f"10.0.1.{i}", path="/spreading?x=1")
        self.hit(9, "10.0.0.1", path="/early"); self.hit(9, "10.0.0.9", path="/lonely")
        self.hit(9, "10.0.0.1", tags=[("Box CVE-2026-11111 Attempt", ["CVE-2026-11111"]), ("Odd Scanner", [])])
        v = self.run_all()
        self.assertEqual(self.got(v), [({"cve": ["CVE-2026-11111"], "label": ["Odd Scanner"]}, 1, 1), ({"page": ["/spreading"]}, 1, 5), ({"page": ["/lonely"]}, 3, 1)])
        self.assertEqual(v["unread"], 2); self.assertTrue(v["items"][1]["spread"]); self.assertTrue(v["items"][1]["group"])

    def test_one_visit_is_one_card_and_newest_cves_come_first(self):
        self.hit(0, "10.0.0.1")
        for i in range(60): self.hit(9, "10.0.0.7", path=f"/word{chr(97 + i % 26)}{i}")
        for n, c in enumerate(("CVE-2014-1", "CVE-2014-9734", "CVE-2015-1579")): self.hit(9, "10.0.0.8", path=f"/old{n}", tags=[("x", [c])])
        self.hit(8, "10.0.0.9", tags=[("a", ["CVE-2025-55182"])]); self.hit(8, "10.0.0.10", tags=[("b", ["CVE-2026-140097", "CVE-2020-1111"])]); self.hit(9, "10.0.0.11", tags=[("c", ["CVE-2026-99999"])])
        v = self.run_all()
        self.assertEqual([(i["first_ip"], i["level"]) for i in v["items"]], [("10.0.0.10", 1), ("10.0.0.11", 1), ("10.0.0.9", 1), ("10.0.0.8", 2), ("10.0.0.7", 3)])
        self.assertEqual([i["sessions"] for i in v["items"]], [1, 1, 1, 3, 60])
        self.assertEqual(v["items"][0]["things"]["cve"], ["CVE-2026-140097", "CVE-2020-1111"])
        self.assertEqual((v["items"][4]["counts"]["page"], len(v["items"][4]["things"]["page"])), (60, news.SHOW))
        self.assertIn("CVE-2026-140097, CVE-2020-1111", "\n".join(news.lines()))

    def test_read_marker_and_later_data(self):
        self.hit(0, "10.0.0.1"); self.hit(9, "10.0.0.1", tags=[("First", [])])
        v = self.run_all(); self.assertEqual(v["unread"], 1)
        news.mark_read(v["archive_end"]); self.assertEqual(news.view()["unread"], 0)
        self.hit(10, "10.0.0.1", tags=[("Second", []), ("First", [])])
        v = self.run_all()
        self.assertEqual([i["things"] for i in v["items"] if i["unread"]], [{"label": ["Second"]}])
        self.assertEqual(news.update(), [])
        for bad in (None, "x", True, -1):
            with self.assertRaises(ValueError): news.mark_read(bad)

    def test_older_data_arriving_late_removes_false_news(self):
        self.hit(0, "10.0.0.1"); self.hit(9, "10.0.0.1", path="/a")
        self.assertEqual(len(self.run_all()["items"]), 1)
        self.hit(4, "10.0.0.1", path="/a")
        self.assertEqual(self.run_all()["items"], [])

    def test_text_output_is_one_line_each(self):
        self.hit(0, "10.0.0.1"); self.hit(9, "10.0.0.1", tags=[("bad\nname\x1b[31m", [])])
        self.run_all(); self.assertFalse(any("\n" in l or "\x1b" in l for l in news.lines()))

    def test_empty(self): self.assertFalse(news.view()["ready"])


if __name__ == "__main__":
    unittest.main()
