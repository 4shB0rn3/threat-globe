"""Run from the project folder:  python -m unittest discover -s tests"""
import gzip, sqlite3, sys, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]
from fake_greynoise import Fake
from app import archive, config, view

quiet = lambda m: None


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        config.DATA_DIR = Path(self.tmp.name) / "data"
        config.ARCHIVE_DB = config.DATA_DIR / "archive.db"
        config.DB_PATH = str(Path(self.tmp.name) / "t.db")
        config.GREYNOISE_API_KEY, config.RETRY_SCALE = "good", 0
        archive._cache.clear()
        view.database.init_db()

    def tearDown(self): self.tmp.cleanup()

    def use(self, **kw):
        f = Fake(**kw); archive.API_URL = f.url; return f

    def count(self, sql):
        c = sqlite3.connect(config.ARCHIVE_DB)
        try: return c.execute(sql).fetchone()[0]
        finally: c.close()

    def test_everything_is_saved_once(self):
        self.use()
        r = archive.run(1, quiet)
        self.assertEqual(r["sessions"], r["hours"] * 250)
        self.assertEqual(self.count("select count(*) from sessions") + self.count("select sum(hits) from benign_hourly"), r["sessions"])
        self.assertEqual(archive.run(1, quiet)["hours"], 0)

    def test_raw_files_match_the_database(self):
        self.use(); archive.run(1, quiet)
        n = 0
        for p in (config.DATA_DIR / "raw").rglob("*.gz"):
            with gzip.open(p, "rt", encoding="utf-8") as f: n += sum(1 for _ in f)
        self.assertEqual(n, self.count("select sum(has_raw) from sessions"))

    def test_busy_hour_is_split(self):
        self.use(per_hour=20000)
        with archive.requests.Session() as http:
            h = datetime(2026, 12, 16, 5, tzinfo=timezone.utc)
            self.assertEqual(len(archive.fetch_block(http, h, h + archive.HOUR)), 20000)

    def test_rate_limit_and_server_errors_are_retried(self):
        self.use(behaviour=lambda n, a, b: (429, "", {"Retry-After": "1"}) if n == 1 else (503, "", {}) if n == 2 else None)
        self.assertGreater(archive.run(1, quiet)["hours"], 0)

    def test_stopping_midway_keeps_finished_hours_and_resumes(self):
        self.use(behaviour=lambda n, a, b: (500, "", {}) if n > 9 else None)
        with self.assertRaises(archive.ArchiveError): archive.run(1, quiet)
        saved = self.count("select count(*) from hours")
        self.assertEqual(saved, 3)
        self.assertIn("server error", archive.status()["error"])
        self.use(); archive.run(1, quiet)
        self.assertEqual(archive.status()["error"], "")
        self.assertEqual(self.count("select count(*) from sessions") + self.count("select sum(hits) from benign_hourly"),
                         self.count("select count(*) from hours") * 250)

    def test_wrong_key_and_missing_key(self):
        self.use(); config.GREYNOISE_API_KEY = "bad"
        with self.assertRaisesRegex(archive.ArchiveError, "401"): archive.run(1, quiet)
        config.GREYNOISE_API_KEY = ""
        with self.assertRaisesRegex(archive.ArchiveError, "No GreyNoise key"): archive.run(1, quiet)

    def test_too_old_is_skipped_but_recent_refusal_stops(self):
        edge = (datetime.now(timezone.utc) - timedelta(days=9)).timestamp()
        self.use(per_hour=5, behaviour=lambda n, a, b: (403, "limit", {}) if a < edge else None)
        r = archive.run(10, quiet)
        self.assertGreater(r["refused"], 20); self.assertGreater(r["hours"], 200)
        self.use(behaviour=lambda n, a, b: (403, "no", {}))
        config.DATA_DIR = Path(self.tmp.name) / "d2"; config.ARCHIVE_DB = config.DATA_DIR / "archive.db"
        with self.assertRaises(archive.AccessDenied): archive.run(1, quiet)

    def test_empty_hours_are_tried_again(self):
        self.use(behaviour=lambda n, a, b: (200, '{"sessions": []}', {}))
        self.assertGreater(archive.run(1, quiet)["empty"], 0)
        self.assertFalse(archive.status()["ready"])

    def test_unknown_layout_stops(self):
        self.use(behaviour=lambda n, a, b: (200, '{"hello": 1}', {}))
        with self.assertRaisesRegex(archive.ArchiveError, "layout"): archive.run(1, quiet)

    def test_sample_and_real_data_never_mix(self):
        self.assertTrue(view.current()[1])
        self.use(); archive.run(1, quiet)
        events, sample, _ = view.current()
        self.assertFalse(sample); self.assertTrue(events)
        self.assertTrue(all(e["source"] == "greynoise" for e in events))
        self.assertFalse([e for e in events if e["ip"].startswith("198.")])   # no benign, no fakeable


if __name__ == "__main__":
    unittest.main()
