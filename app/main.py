"""
main.py
-------
The web server. It serves two things:
  * pages: / is the campaign view, /live is the last-24-hours globe
  * data:  everything under /api, sent to those pages as JSON

Run it with:   python -m uvicorn app.main:app --port 8090
Then open:     http://localhost:8090
"""

import mimetypes
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from . import alerts, campaigns, config, database, groups, lookup, news, purple, reach, enrich, llm, stats, view

app = FastAPI(title="Threat Globe")

MAX_ARCS = 300   # drawing more than this makes the globe slow and unreadable

STATIC_DIR = Path(__file__).parent / "static"

# Make sure the tables exist as soon as this module is imported. This is cheap
# and idempotent, and means the API works even before the startup event runs.
database.init_db()

# The shared look (theme.css) and the globe (earth.js)
# Some Windows computers list these file types wrongly, and browsers then ignore the files
mimetypes.add_type("text/css", ".css"); mimetypes.add_type("text/javascript", ".js")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/api/events")
def get_events():
    """Return everything the globe needs: the sensor location, the threat
    points (Project 1), and the attack arcs (Project 3)."""
    rows, is_sample, archive_status = view.current()
    points, arcs = [], []

    for r in rows:
        meta = r.get("meta") or {}

        if r["layer"] == "sensor" and r.get("dst_lat") is not None:
            arcs.append(
                {
                    "startLat": r["lat"],
                    "startLng": r["lng"],
                    "endLat": r["dst_lat"],
                    "endLng": r["dst_lng"],
                    "ip": r["ip"],
                    "country": r["country"],
                    "label": r["label"],
                    "kind": r["kind"],
                    "meta": meta,
                }
            )
        else:
            points.append(
                {
                    "lat": r["lat"],
                    "lng": r["lng"],
                    "ip": r["ip"],
                    "country": r["country"],
                    "label": r["label"],
                    "kind": r["kind"],
                    "meta": meta,
                }
            )

    return {
        "sample": is_sample,
        "archive": archive_status,
        "sensor": {
            "lat": config.SENSOR_LAT,
            "lng": config.SENSOR_LNG,
            "name": config.SENSOR_NAME,
        },
        "points": points,
        "arcs": arcs[:MAX_ARCS],
        "total_sources": len(arcs),
    }


@app.get("/api/stats")
def get_stats():
    """Return the summarised intelligence view (top countries, families, and
    cross-layer correlations). The globe's INTEL panel reads this."""
    return stats.compute_stats()


@app.post("/api/explain")
def explain(node: dict = Body(...)):
    """Return a plain-English 'what is this / should I care' summary for a node.
    Uses the AI service if a key is configured, otherwise a template built from the fields."""
    return llm.explain_event(node)


@app.get("/api/enrich")
def enrich_ip(ip: str):
    """Reputation for one IP from VirusTotal + AbuseIPDB + GreyNoise (cached).
    Called only when the user presses 'Check reputation' on a node."""
    return enrich.enrich_ip(ip)


@app.get("/api/campaigns")
def list_campaigns():
    view = campaigns.overview()
    known = purple.statuses()
    aimed = reach.groups()
    in_threatfox = lookup.groups_listed()
    groups = [{**c, "status": known.get(c["id"], "seen"), "reach": aimed.get(c["id"]), "threatfox": in_threatfox.get(c["id"], 0)} for c in view["campaigns"]]
    return {**view, "campaigns": groups, "reach_check": reach.last_check(), "sensor": {"lat": config.SENSOR_LAT, "lng": config.SENSOR_LNG, "name": config.SENSOR_NAME}}


@app.get("/api/world")
def whole_world():
    """All attacking servers by place and hour, for the opening view."""
    return campaigns.world()


@app.get("/api/campaigns/{cid}")
def one_campaign(cid: str):
    found = campaigns.detail(cid)
    if not found:
        raise HTTPException(404, "No campaign with that code")
    return found


@app.post("/api/campaigns/{cid}/explain")
def explain_campaign(cid: str):
    found = one_campaign(cid)
    aimed = reach.groups().get(cid)
    return llm.ask({**campaigns.record_for_ai(found), "seen_by_greynoise_wider_network": aimed,
                    "server_lookups": lookup.record_for_ai(cid)}, campaigns.summary(found))


@app.get("/api/campaigns/{cid}/purple")
def purple_kit(cid: str):
    """The replay plan, the rules and the test history of one campaign."""
    kit = purple.kit(cid)
    if not kit:
        raise HTTPException(404, "No campaign with that code")
    return kit


@app.get("/api/campaigns/{cid}/servers")
def group_servers(cid: str):
    """What ThreatFox and Shodan say about the addresses of one campaign."""
    found = lookup.for_group(cid)
    if not found:
        raise HTTPException(404, "No campaign with that code")
    return found


@app.post("/api/campaigns/{cid}/status")
def set_status(cid: str, body: dict = Body(...)):
    try:
        purple.mark(cid, body.get("status"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return purple.kit(cid)


@app.get("/api/news")
def get_news():
    """Everything the sensor has never seen before, most important first."""
    return with_reach(news.view())


def with_reach(view):
    """Add whether each first source was seen only by this sensor."""
    known = reach.addresses()
    fox = lookup.listed()
    return {**view, "items": [{**i, "only_me": known.get(i["first_ip"]),
                               "threatfox": fox[i["first_ip"]][0]["malware"] if i["first_ip"] in fox else None} for i in view["items"]]}


@app.post("/api/news/read")
def read_news(body: dict = Body(...)):
    try:
        news.mark_read(body.get("until"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return with_reach(news.view())


@app.get("/new")
def new_page():
    return FileResponse(STATIC_DIR / "news.html")


@app.get("/api/groups")
def list_groups():
    return {**groups.listing(), "alerts": alerts.state()}


@app.get("/api/groups/new")
def group_news(days: int = 7):
    totals = {t["id"]: t for t in groups.totals()}
    return [{**g, "total": totals.get(g["id"])} for g in groups.whats_new(max(1, min(days, 90)))]


@app.get("/api/groups/compare")
def compare_groups(a: str, b: str):
    found = groups.compare(a, b)
    if not found:
        raise HTTPException(404, "No group with that code")
    return found


@app.get("/api/groups/{gid}")
def one_group(gid: str):
    found = groups.detail(gid)
    if not found:
        raise HTTPException(404, "No group with that code")
    return found


@app.post("/api/groups/track")
def track_name(body: dict = Body(...)):
    """Follow a name that isn't in any list."""
    try:
        gid = groups.track(body.get("name"))
    except groups.GroupProblem as exc:
        raise HTTPException(400, str(exc))
    return {**list_groups(), "tracked": gid}


@app.post("/api/groups/{gid}/explain")
def explain_group(gid: str):
    found = groups.explain(gid)
    if not found:
        raise HTTPException(404, "No group with that code")
    return found


@app.get("/api/groups/{gid}/export")
def export_group(gid: str, type: str = "", days: int = 0):
    """The group's addresses, domains and CVEs as a CSV file."""
    if type not in ("", "ip", "domain", "cve"):
        raise HTTPException(400, "The type must be ip, domain or cve.")
    found = groups.export(gid, type or None, max(0, days) or None)
    if not found:
        raise HTTPException(404, "No group with that code")
    return Response(found[1], media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{groups.file_name(found[0])}"'})


@app.post("/api/groups/{gid}/follow")
def follow_group(gid: str, body: dict = Body(...)):
    try:
        groups.follow(gid, bool(body.get("follow")))
    except groups.GroupProblem as exc:
        raise HTTPException(400, str(exc))
    return list_groups()


@app.post("/api/methods/{tid}")
def method_result(tid: str, body: dict = Body(...)):
    try:
        groups.set_result(tid, body.get("status"))
    except groups.GroupProblem as exc:
        raise HTTPException(400, str(exc))
    return {"id": tid, "status": body.get("status")}


@app.post("/api/methods/{tid}/draft")
def method_draft(tid: str):
    """A first version of a rule, written by the AI. Not tested."""
    try:
        return groups.draft(tid)
    except groups.GroupProblem as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/groups/{gid}/hide")
def hide_report(gid: str, body: dict = Body(...)):
    try:
        groups.hide_report(gid, body.get("url"))
    except groups.GroupProblem as exc:
        raise HTTPException(400, str(exc))
    return one_group(gid)


@app.get("/groups")
def groups_page():
    return FileResponse(STATIC_DIR / "groups.html")


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "campaigns.html")


@app.get("/live")
def live():
    return FileResponse(STATIC_DIR / "index.html")
