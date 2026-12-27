"""
view.py
-------
Decides what the globe shows.

Rule: sample data and real data are never mixed. Samples appear only while
there is no real data at all, and the page then shows a clear banner.
"""

from . import archive, database
from .collectors import mock_data
import json


def current():
    """Return (events, is_sample, archive_status)."""
    status = archive.status()
    threats = [dict(r, meta=json.loads(r["meta"] or "{}"))
               for r in database.get_all_events()
               if r["layer"] == "threat" and r["source"] != "mock"]
    if not threats and not status["ready"]:
        return mock_data.all_mock(), True, status
    sensor = archive.sensor_events() if status["ready"] else []
    return threats + sensor, False, status
