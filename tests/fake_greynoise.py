"""A pretend GreyNoise server for tests, shaped like the real reply seen on 22 Dec 2026."""
import json, random, threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ORGS = [("Netherlands","NL",52.37,4.9,"AS1001","Example Hosting One"),("Latvia","LV",56.95,24.1,"AS1002","Example Hosting Two"),
        ("United States","US",40.7,-74.0,"AS1003","Example Cloud"),("France","FR",48.85,2.35,"AS1004","Example Servers")]
PATHS = ["/global-protect/prelogin.esp","/global-protect/getconfig.esp","/ssl-vpn/login.esp"]


def session(ms, n, rnd):
    c = rnd.choice(ORGS); kind = rnd.random()
    s = {"_id": f"261222-{ms}-{n}", "firstPacket": ms, "lastPacket": ms + 40, "classification": "unknown",
         "destination": {"ip": "192.0.2.10", "port": 443}, "network": {"bytes": 900, "packets": 9},
         "source": {"ip": f"203.0.113.{rnd.randint(1,120)}", "port": rnd.randint(1024, 65000)},
         "sourceMetadata": {"asn": c[4], "org": c[5], "country": c[0], "country_code": c[1], "latitude": c[2], "longitude": c[3], "city": ""},
         "profile.name": ["Palo Alto Global Protect"], "protocol": ["tcp"], "spoofable": False, "tag": [], "tcp": {"ja4t": ["65535_2-1-3_1460_8"]}}
    if kind < .35:
        s.update(classification="suspicious", protocol=["http", "tcp"],
                 http={"path": [rnd.choice(PATHS)], "method": ["POST"], "useragent": ["PAN GlobalProtect"]})
    elif kind < .55:
        s.update(protocol=["tls", "tcp"], tls={"ja4": ["t13d1516h2_example"]})
    elif kind < .75:
        s.update(classification="benign", source={"ip": "198.51.100.7", "port": 4000}, tag=[{"name": "Modat", "intention": "benign", "cves": []}])
    elif kind < .85:
        s.update(spoofable=True, source={"ip": f"198.18.0.{rnd.randint(1,200)}", "port": 1})
    elif kind < .86:
        s.update(tag=[{"name": "<img src=x onerror=window.PWNED=1>", "cves": ["CVE-2024-3400"]}], classification="malicious")
    return s


class Fake:
    """behaviour: a function(call_number, start, end) returning None or (status, body, headers)"""
    def __init__(self, per_hour=250, behaviour=None):
        self.per_hour, self.behaviour, self.calls = per_hour, behaviour, 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                outer.calls += 1
                q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                t = lambda k: int(datetime.strptime(q[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
                a, b = t("start_time"), t("end_time")
                special = outer.behaviour and outer.behaviour(outer.calls, a, b)
                if self.headers.get("key") != "good":
                    special = (401, "{}", {})
                if special:
                    status, body, head = special
                else:
                    items, per = [], outer.per_hour
                    for hour in range(a // 3600, (b - 1) // 3600 + 1):
                        for k in range(per):
                            ms = hour * 3600000 + k * 3600000 // per
                            if a * 1000 <= ms < b * 1000:
                                n = hour * per + k
                                items.append(session(ms, n, random.Random(n)))
                    p, size = int(q["page"]), int(q["page_size"])
                    status, head = 200, {}
                    body = json.dumps({"sessions": items[(p-1)*size:p*size], "request_metadata": {}, "pagination": {"page": p}})
                self.send_response(status)
                for k, v in head.items(): self.send_header(k, v)
                self.end_headers(); self.wfile.write(body.encode())
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}/v3/sessions"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
