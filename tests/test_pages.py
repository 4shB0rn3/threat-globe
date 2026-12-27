"""The four pages: every file they need is served, and the sensor overview adds up."""
import re, unittest
from datetime import timedelta

from app import campaigns, main
from tests.test_campaigns import CampaignTests, Feed, START  # noqa: F401

PAGES = {"campaigns": ("/", "My sensor"), "groups": ("/groups", "APT groups"), "news": ("/new", "New to me"), "index": ("/live", "Last 24 hours")}


class Pages(unittest.TestCase):
    def test_menu_and_files(self):
        for page, (url, name) in PAGES.items():
            html = (main.STATIC_DIR / f"{page}.html").read_text(encoding="utf-8")
            self.assertRegex(html, rf'aria-current="page"[^>]*>{name}<')
            for other, _ in PAGES.values(): self.assertIn(f'href="{other}"', html)
            files = re.findall(r'"/static/([\w.]+)\?v=\d+"', html)
            self.assertTrue(files)
            for f in files: self.assertTrue((main.STATIC_DIR / f).is_file(), f)

    def test_every_id_a_script_uses_exists(self):
        made_later = {"noise"}
        for name in ("campaigns", "groups", "news", "index"):
            html = (main.STATIC_DIR / f"{name}.html").read_text(encoding="utf-8")
            ids = set(re.findall(r'id="([\w-]+)"', html))
            self.assertLessEqual(set(re.findall(r"\$\('([\w-]+)'\)", html)) - made_later, ids, name)


class World(unittest.TestCase):
    setUp, tearDown = CampaignTests.setUp, CampaignTests.tearDown

    def test_overview_adds_up(self):
        for i in range(12): self.f.add(f"203.0.113.{i}", START + timedelta(hours=i % 3), path="/a.php", ja4h="t")
        for i in range(12): self.f.add(f"198.51.100.{i}", START + timedelta(days=1), path="/b.php", ja4h="u", place=(35.7, 139.7, "Japan", "Host"))
        old = campaigns.MIN_SOURCES, campaigns.MIN_SESSIONS
        campaigns.MIN_SOURCES = campaigns.MIN_SESSIONS = 1
        try: self.f.save(); campaigns.update(); campaigns._world.clear(); w = campaigns.world()
        finally: campaigns.MIN_SOURCES, campaigns.MIN_SESSIONS = old
        self.assertEqual((w["sessions"], w["sources"]), (24, 24))
        self.assertEqual(sum(w["series"]), 24)
        self.assertEqual(sum(n for f in w["frames"].values() for _, n in f), 24)
        self.assertEqual({c["name"] for c in w["countries"]}, {"Netherlands", "Japan"})
        self.assertEqual(sum(w["new_servers"]), 24)
        self.assertEqual(len(w["new_servers"]), len(w["days"]))


del CampaignTests   # its own file runs it
if __name__ == "__main__": unittest.main()
