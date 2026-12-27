# Step 4 — Every API key, where to get it, and where it goes

All keys live in your `.env` file on the app host. The app sends each key only to its own
service, never to the browser, and `.env` is git-ignored so
it can't be pushed to GitHub. Every key is optional; a missing one just falls
back (sample data, or "add <KEY>" in the details panel).

| `.env` setting          | Service      | Where to get it                                   | Free limit            | Powers                          |
|-------------------------|--------------|---------------------------------------------------|-----------------------|---------------------------------|
| `SHODAN_API_KEY`        | Shodan       | account.shodan.io          | your plan             | Live C2 servers      |
| `ABUSECH_AUTH_KEY`      | abuse.ch     | auth.abuse.ch → connect a login → generate key    | free                  | ThreatFox: known malware servers |
| `GREYNOISE_API_KEY`     | GreyNoise    | viz.greynoise.io → username → API Key             | free (Swarm)          | Sensor sessions + reputation    |
| `VT_API_KEY`            | VirusTotal   | virustotal.com → sign up → profile → API Key      | 4/min, 500/day        | Reputation: AV detection ratio  |
| `ABUSEIPDB_API_KEY`     | AbuseIPDB    | abuseipdb.com → account → API                     | 1000/day              | Reputation: abuse score         |
| `OTX_API_KEY`           | AlienVault OTX | otx.alienvault.com → settings                   | free                  | Reports for the APT group tracker |
| `RANSOMWARE_LIVE_API_KEY` | ransomware.live | my.ransomware.live, then confirm your email | free | Fresher victims and addresses of ransomware gangs |
| `ALERT_WEBHOOK_URL`, or `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` | Discord, Slack or Telegram | [12_ALERTS.md](12_ALERTS.md) | free | The daily alert |
| `AI_API_KEY`            | DeepSeek     | platform.deepseek.com → API keys                  | pay-as-you-go         | AI "what is this" summaries      |

## Notes per service

**Shodan** — needs a paid membership. Keep the query list small (in `app/collectors/shodan_collector.py`)
to conserve query credits.

**abuse.ch** — since Feb 2025 the feeds need a free Auth-Key. At auth.abuse.ch,
log in with Google/GitHub/etc., connect **at least two** login providers (so you
don't lose access if one shuts down), hit **Save profile**, then generate the key.

**GreyNoise** — the same key does two jobs: pulls your sensor's sessions and does community reputation lookups in the details panel. Community
lookups are limited to roughly **50/week**, which is why reputation is a manual
button, not automatic, and results are cached.

**VirusTotal** — free public key: 4 requests/minute, 500/day. The details panel shows
"X/Y engines flagged malicious."

**AbuseIPDB** — free key: 1000 checks/day. The details panel shows a 0–100 abuse score
(≥80 red, ≥25 amber, else green) and the report count.

**AI (DeepSeek)** — optional. With it, "Explain (AI)" gives a model-written verdict; the
key stays server-side and is never sent to the browser. Without it, you still get
a solid built-in summary.

## Protecting your quotas

Reputation only runs when you press **Check reputation**, and each IP's result is
cached for 6 hours (`ENRICH_CACHE_TTL`). So you can inspect the same node all day
for one lookup. That's what keeps you inside the free tiers.

Next: **[00_ARCHIVE_GUIDE.md](00_ARCHIVE_GUIDE.md)**.
