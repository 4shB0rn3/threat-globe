"""
collect.py
----------
Refresh the threat-infrastructure dots (Shodan + ThreatFox). Each run uses
Shodan credits. Your sensor's sessions are handled by archive.py instead.

    python collect.py

The web server reads from the same database, so a reload
in the browser will show the new data.
"""

from app.collectors import runner

if __name__ == "__main__":
    runner.run()
