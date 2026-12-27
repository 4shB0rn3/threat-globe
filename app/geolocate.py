"""
geolocate.py
------------
Turns an IP address (e.g. "203.0.113.10") into a point on the map
(latitude, longitude, country).

We use ip-api.com because it is free and needs no API key. The free tier
allows about 45 lookups per minute, so we:
  1. check our local cache first (instant, no network), and
  2. pause briefly between real lookups to stay under the limit.
"""

import time

import requests

from . import database

IPAPI_URL = "http://ip-api.com/json/{ip}"


def geolocate(ip):
    """Return (lat, lng, country) for an IP. Uses the cache when possible."""
    cached = database.geo_cache_get(ip)
    if cached and cached["lat"] is not None:
        return cached["lat"], cached["lng"], cached["country"]

    try:
        resp = requests.get(IPAPI_URL.format(ip=ip), timeout=10)
        data = resp.json()
        if data.get("status") == "success":
            lat = data["lat"]
            lng = data["lon"]
            country = data.get("country")
            database.geo_cache_set(ip, lat, lng, country)
            time.sleep(1.4)  # stay comfortably under ~45 lookups/minute
            return lat, lng, country
        else:
            print(f"[geolocate] no location for {ip}: {data.get('message')}")
    except Exception as exc:
        print(f"[geolocate] failed for {ip}: {exc}")

    return None, None, None
