import json, random, sys, tempfile, unittest
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from app import archive, campaigns, config

START = datetime(2026, 12, 9, tzinfo=timezone.utc)
VPN = ["/global-protect/prelogin.esp", "/global-protect/getconfig.esp", "/ssl-vpn/login.esp"]


class Feed:
    """Builds sessions shaped like GreyNoise's and saves them the way archive.py does."""
    def __init__(self): self.hours, self.n = defaultdict(dict), 0

    def add(self, ip, at, protocol="http", path=None, ja4h=None, ja4=None, agent=None, hassh=None, cls="suspicious", place=(52.4, 4.9, "Netherlands", "Example Hosting")):
        self.n += 1
        ms = int(at.timestamp() * 1000)
        s = {"_id": str(self.n), "firstPacket": ms, "lastPacket": ms + 9, "classification": cls, "protocol": [protocol, "tcp"] if protocol != "tcp" else ["tcp"],
             "source": {"ip": ip, "port": 1}, "destination": {"port": 443}, "tcp": {"ja4t": ["same"]}, "tag": [],
             "sourceMetadata": {"latitude": place[0], "longitude": place[1], "country": place[2], "org": place[3], "asn": "AS1"}}
        if path: s["http"] = {"path": [path], "useragent": [agent] if agent else [], "ja4h": [ja4h] if ja4h else []}
        if ja4: s["tls"] = {"ja4": [ja4]}
        if hassh: s["ssh"] = {"hassh": [hassh]}
        self.hours[archive.iso(at.replace(minute=0, second=0, microsecond=0))][s["_id"]] = s

    def save(self):
        with closing(archive.connect()) as c:
            for h, s in self.hours.items(): archive.save_hour(c, h, s)
        self.hours.clear()


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.saved, campaigns.MIN_SOURCES, campaigns.MIN_SESSIONS = (campaigns.MIN_SOURCES, campaigns.MIN_SESSIONS), 1, 1

    @classmethod
    def tearDownClass(cls): campaigns.MIN_SOURCES, campaigns.MIN_SESSIONS = cls.saved

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        config.DATA_DIR = Path(self.tmp.name); config.ARCHIVE_DB = config.DATA_DIR / "archive.db"
        campaigns._cache.clear(); self.f = Feed()

    def tearDown(self): self.tmp.cleanup()

    def build(self, **k):
        self.f.save(); campaigns.update(**k); return campaigns.overview()["campaigns"]

    def vpn(self, ips, tool, start=START, pages=VPN):
        for i, ip in enumerate(ips):
            for k, p in enumerate(pages): self.f.add(ip, start + timedelta(minutes=i, seconds=k), path=p, ja4h=tool, agent="PAN")

    def test_same_behaviour_is_one_campaign_and_tools_split(self):
        self.vpn([f"203.0.113.{i}" for i in range(20)], "toolA")
        for i in range(5):
            for p in VPN: self.f.add(f"198.51.100.{i}", START, path=p, ja4h="toolB", agent="other")
        c = self.build()
        self.assertEqual([x["sources"] for x in c], [20, 5])
        self.assertEqual(c[0]["name"], "Palo Alto GlobalProtect VPN")
        d = campaigns.detail(c[0]["id"])
        self.assertEqual(d["order"][0]["steps"], VPN)
        self.assertEqual(d["related"][0]["id"], c[1]["id"])
        self.assertEqual(d["neighbours"]["sources"], 20)
        self.assertEqual(d["evidence"], "fingerprint")

    def test_source_seen_asking_for_one_page_still_joins(self):
        self.vpn([f"203.0.113.{i}" for i in range(9)], "toolA")
        self.f.add("198.51.100.9", START, path=VPN[1], ja4h="toolA")
        self.assertEqual(self.build()[0]["sources"], 10)

    def test_giant_scanner_does_not_swallow_a_campaign(self):
        for i in range(400): self.f.add("192.0.2.1", START + timedelta(seconds=i), path=(VPN + [f"/x{k}/a" for k in range(397)])[i], ja4h="toolA")
        self.vpn([f"203.0.113.{i}" for i in range(9)], "toolA")
        self.assertEqual(sorted(x["sources"] for x in self.build()), [1, 9])

    def test_encryption_and_page_sessions_are_joined_by_address(self):
        for i in range(4):
            self.f.add(f"203.0.113.{i}", START, protocol="tls", ja4="J", cls="unknown")
            self.f.add(f"203.0.113.{i}", START, path=VPN[0], agent=f"random{i}")
        self.assertEqual(self.build()[0]["sources"], 4)

    def test_different_services_stay_apart_and_bare_connections_are_ignored(self):
        for i in range(4):
            self.f.add(f"203.0.113.{i}", START, protocol="ssh", hassh="H")
            self.f.add(f"198.51.100.{i}", START, protocol="rdp")
            self.f.add(f"192.0.2.{i}", START, protocol="tcp", cls="unknown")
        self.assertEqual(sorted(x["name"] for x in self.build()), ["RDP service", "SSH logins"])

    def test_codes_stay_the_same_and_nothing_is_counted_twice(self):
        self.vpn([f"203.0.113.{i}" for i in range(9)], "toolA")
        first = self.build()[0]
        self.vpn([f"198.51.100.{i}" for i in range(9)], "toolA", START + timedelta(days=1))
        self.vpn(["203.0.113.200"], "toolA", START + timedelta(hours=5))     # late data for day one
        second = self.build()[0]
        self.assertEqual(first["id"], second["id"])
        self.assertEqual((second["sources"], second["sessions"]), (19, 57))
        self.assertEqual(sum(second["series"]), 57)
        self.assertEqual(campaigns.update(), [])
        self.assertEqual(self.build(rebuild=True)[0]["sessions"], 57)

    def test_replay_adds_up(self):
        self.vpn([f"203.0.113.{i}" for i in range(9)], "toolA")
        d = campaigns.detail(self.build()[0]["id"])
        self.assertEqual(sum(n for f in d["frames"].values() for _, n in f), d["sessions"])

    def test_states(self):
        flat = [5] * 240
        self.assertEqual(campaigns._state(flat), "active")
        self.assertEqual(campaigns._state(flat[:216] + [0] * 24), "quiet")
        self.assertEqual(campaigns._state([0] * 216 + [9] * 24), "new")
        self.assertEqual(campaigns._state([1] * 216 + [9] * 24), "rising")

    def test_page_names_with_numbers_match(self):
        self.assertEqual(campaigns.clean_page("/a/12345/b?x=1"), campaigns.clean_page("/a/99999/b"))

    def test_empty(self):
        self.assertFalse(campaigns.overview()["ready"]); self.assertIsNone(campaigns.detail("C-X"))


if __name__ == "__main__":
    unittest.main()
