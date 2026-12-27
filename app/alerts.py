"""
alerts.py
---------
A short message when something important happens to a group you follow:

  * a report names a method the group wasn't known for, or
  * an address from a report about the group has visited your sensor.

Each event is sent once. If sending fails, it is tried again the next time.
The message never contains your sensor's own address or any key.
"""

from contextlib import closing
from urllib.parse import urlsplit

import requests

from . import config, groups

MOST = 8        # lines in one message; the page shows the rest


class AlertProblem(ValueError):
    """A problem worth showing to the user in plain words."""


def _webhook():
    """The Discord or Slack address from .env, as (service, address)."""
    url = config.ALERT_WEBHOOK_URL
    if not url:
        return None
    try:
        u = urlsplit(url)
    except ValueError:
        u = urlsplit("")
    if u.scheme == "https" and u.hostname in ("discord.com", "discordapp.com") and u.path.startswith("/api/webhooks/"):
        return "Discord", url
    if u.scheme == "https" and u.hostname == "hooks.slack.com":
        return "Slack", url
    raise AlertProblem("ALERT_WEBHOOK_URL in .env isn't a Discord or Slack webhook address.")


def channels():
    """The places messages go to, as (service, address, how to fill it)."""
    out = []
    hook = _webhook()
    if hook:
        # The settings stop a message from calling people with @everyone.
        body = (lambda t: {"content": t[:1900], "allowed_mentions": {"parse": []}}) if hook[0] == "Discord" else \
               (lambda t: {"text": t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), "unfurl_links": False})
        out.append((hook[0], hook[1], body))
    if config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID:
        out.append(("Telegram", f"{config.TELEGRAM_API}/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage",
                    lambda t: {"chat_id": config.TELEGRAM_CHAT_ID, "text": t[:4000], "disable_web_page_preview": True}))
    elif config.TELEGRAM_BOT_TOKEN or config.TELEGRAM_CHAT_ID:
        raise AlertProblem("Telegram needs both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env.")
    return out


def state():
    """What the page shows about alerts. Never includes an address or key."""
    try:
        return {"on": [c[0] for c in channels()], "problem": None}
    except AlertProblem as exc:
        return {"on": [], "problem": str(exc)}


def send(text):
    """Send to every channel. Returns (services that worked, problems)."""
    done, problems = [], []
    for name, url, body in channels():
        try:
            r = requests.post(url, json=body(text), timeout=20, allow_redirects=False)
            if 200 <= r.status_code < 300:
                done.append(name)
            else:
                problems.append(f"{name} refused the message ({r.status_code})")
        except requests.RequestException as exc:
            # The full error would contain the secret address.
            problems.append(f"{name} could not be reached ({type(exc).__name__})")
    return done, problems


def _connect():
    conn = groups.connect()
    conn.execute("CREATE TABLE IF NOT EXISTS alerted (key TEXT PRIMARY KEY, day TEXT)")
    return conn


def pending():
    """Events not sent yet, as (lines, quiet): quiet ones are only remembered.

    A group's first update can show many 'new' methods at once, so those are
    remembered without a message. A visit to your sensor is always worth one."""
    with closing(_connect()) as conn:
        sent = {r["key"] for r in conn.execute("SELECT key FROM alerted")}
    lines, quiet = [], []
    for g in groups.whats_new(30, most=100000):
        started = f"group/{g['id']}"
        for h in g["hits"]:
            key = f"visit/{g['id']}/{h['ip']}"
            if key not in sent and h["freshness"] != "old":
                times = f"{h['sessions']:,} time{'' if h['sessions'] == 1 else 's'}"
                lines.append((key, f"{g['name']}: {h['ip'].replace('.', '[.]')} is in a report about this group and visited your sensor {times}. A lead, not proof."))
        for c in g["alerts"]:
            key = f"method/{g['id']}/{c['value'].split('.')[0]}"
            if c["kind"] == "method" and key not in sent:
                name = f"{c['name']} ({c['value']})" if c.get("name") else c["value"]
                (lines if started in sent else quiet).append((key, f"{g['name']}: new method reported: {name}. {c['source']}, {c['day']}."))
        if started not in sent:
            quiet.append((started, ""))
    return lines, quiet


def daily(say=print):
    """Send what is new. Called after each update; does nothing when alerts are off."""
    if not groups.db_path().exists():
        return
    try:
        if not channels():
            return
    except AlertProblem as exc:
        say(f"No alert was sent: {exc}")
        return
    lines, quiet = pending()
    done = []
    if lines:
        text = f"Threat Globe, {groups.today()}\n\n" + "\n".join(t for _, t in lines[:MOST])
        if len(lines) > MOST:
            text += f"\nand {len(lines) - MOST} more on the page"
        done, problems = send(text)
        for p in problems:
            say(f"Alert problem: {p}." + ("" if done else " It will be tried again next time."))
        if done:
            say(f"Alert sent to {' and '.join(done)}: {len(lines)} new event{'' if len(lines) == 1 else 's'}.")
    else:
        say("Alerts: nothing new to send.")
    with closing(_connect()) as conn, conn:
        conn.executemany("INSERT OR IGNORE INTO alerted VALUES (?,?)", [(k, groups.today()) for k, _ in quiet + (lines if done else [])])
