<div align="center">

# Threat Globe

**Turns the attacks on your own decoy server into groups you can understand and detections you can test.**

A self-hosted purple-team workbench. It archives every session from a GreyNoise honeypot sensor, groups attackers by behaviour, writes a KQL rule for each group, and gives you a harmless replay to prove that the rule works.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite&logoColor=white)
![Platforms](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Ubuntu-informational)
![Tests](https://img.shields.io/badge/tests-144%20passing-brightgreen)

</div>

<!-- DEMO CLIP: in GitHub's web editor, drag threat-globe-demo.mp4 onto the blank line below.
     GitHub uploads it and replaces it with a player link. -->

https://github.com/user-attachments/assets/c9f6ecf4-b537-48ec-ac8d-8a3c1ec53d2d

<!-- FULL VIDEO: paste your YouTube link, then move this line out of the comment.
**[Watch the full walkthrough](YOUR-YOUTUBE-LINK)**
-->

![My sensor: all attacks on the globe](docs/screenshots/my-sensor.jpg)

---

## Why this exists

A decoy server on the internet is attacked all day. The raw result is hundreds of thousands of log lines and a list of addresses that is out of date by tomorrow, because attackers rent a new address in minutes.

Behaviour changes much more slowly. Threat Globe groups attackers by **what they ask for** and **which tool they use**, then asks the question a defender cares about: *would I catch this?* Every rule comes with a safe way to test it, and the app keeps "my rule read a harmless trace" separate from "my rule caught a realistic attack".

## What you get

| Page | What it shows |
| --- | --- |
| **My sensor** | Every attack on a 3D Earth, an hour-by-hour replay, and the attack groups behind them |
| **Attack group** | Pages attacked, tool fingerprints, vulnerabilities, hosting, known malware servers, and whether the group is aimed at you or at everyone |
| **Purple loop** | A KQL or Sigma rule for the group, a harmless replay for your lab, and the recorded result |
| **New to me** | Pages, tools and CVEs that your sensor has never seen before, sorted by how much they matter |
| **APT groups** | Profiles, dated reports, claimed victims and known addresses for the groups you follow |
| **Would I catch it?** | Which of a group's ATT&CK methods you have a rule for, and which rules you have proven |
| **Last 24 hours** | The newest day of attacks beside known control servers and malware servers |

Plus: **compare** two APT groups, a **daily alert** on Discord, Slack or Telegram, **CSV export** of reported indicators, and **AI summaries** that only use collected facts.

![One attack group in detail](docs/screenshots/attack-group.jpg)

## How it works

```
 Sensor ───► Archive ───► Group ───► Compare ───► Rule ───► Replay ───► Result
 GreyNoise   SQLite,      same       GreyNoise,   KQL and   harmless,   practised,
 honeypot    every        pages +    ThreatFox,   Sigma     own lab     detected
 sessions    session      same tool  Shodan                 only        or missed
```

1. **Archive.** Sessions are downloaded and kept for good. A free sensor account can only look back about 14 days.
2. **Group.** Two sources join when they ask for mostly the same pages and share a tool fingerprint.
3. **Compare.** Addresses are checked against GreyNoise's wider network and ThreatFox. The busiest are looked up in Shodan.
4. **Rule.** The group's behaviour becomes a detection rule. It never relies on IP addresses.
5. **Replay.** The same requests are sent to your own lab, without anything harmful in them.
6. **Result.** You record whether the rule fired.

### How strong is a group?

| Evidence | Meaning |
| --- | --- |
| **Strong** | A web (JA4H), encryption (JA4) or SSH (HASSH) fingerprint matches |
| **Medium** | Only the program name matches, which is easy to fake |
| **Weak** | Only the basic connection fingerprint (JA4T) matches |

The same behaviour doesn't prove that the same people are behind it.

## Purple loop

![Purple loop: the generated rule](docs/screenshots/purple-loop.jpg)

The replay is built to be safe:

- It refuses every public address, so it can only run against your own lab.
- Page names that could be an attack themselves are left out.
- It never sends a password or a payload.

No lab? `purple.py` can start a small practice server on your own computer.

## Would I catch it?

![Would I catch it: three separate scores](docs/screenshots/would-i-catch-it.jpg)

Three scores stay separate on purpose:

| Score | What it proves |
| --- | --- |
| **Ready** | A rule and a test guide exist for this method |
| **Proven** | The rule found a harmless trace, so the log arrives and the rule can read it |
| **Detected** | The rule caught a realistic test, such as Atomic Red Team |

The guides are written by hand. For a method without a guide, AI can draft a rule, which is always labelled **AI draft, not tested**. No Microsoft Sentinel? Each guide also explains how to test the KQL on a free Azure Data Explorer cluster.

## Quick start

**Requirements:** Python 3.10 or newer, and a browser with internet access. No keys are needed to look around with sample data.

**Windows (PowerShell)**

```powershell
git clone https://github.com/4shB0rn3/threat-globe.git
cd threat-globe
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python -m uvicorn app.main:app --port 8090
```

**Ubuntu**

```bash
git clone https://github.com/4shB0rn3/threat-globe.git
cd threat-globe
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python -m uvicorn app.main:app --port 8090
```

Open **http://localhost:8090/live** to see the sample data. The app has no login, so keep it on your own computer.

**With your own sensor:** set up a free [GreyNoise Swarm](https://docs.greynoise.io/docs/swarm-overview) sensor ([guide](docs/02_GREYNOISE_SENSOR.md)), add your key to `.env`, and run `archive.py`. The [archive guide](docs/00_ARCHIVE_GUIDE.md) covers the daily schedule.

## Configuration

All settings live in `.env`, which is never committed. Every key is optional.

| Key | What it turns on |
| --- | --- |
| `GREYNOISE_API_KEY` | Your sensor's sessions, the "me or everyone" check, reputation |
| `ABUSECH_AUTH_KEY` | ThreatFox: which attackers are known malware servers |
| `SHODAN_API_KEY` | Known control servers, and details about your busiest attackers |
| `OTX_API_KEY` | Reports for the APT groups you follow |
| `RANSOMWARE_LIVE_API_KEY` | Fresher claims and addresses of ransomware gangs |
| `VT_API_KEY`, `ABUSEIPDB_API_KEY` | The **Check reputation** button |
| `AI_API_KEY`, `AI_BASE_URL`, `AI_MODEL` | AI summaries and rule drafts, from any OpenAI-compatible service |
| `ALERT_WEBHOOK_URL`, or the two `TELEGRAM_` keys | The daily alert |


## Commands

| Command | What it does |
| --- | --- |
| `archive.py` | Downloads what is missing, then updates everything below |
| `campaigns.py` | Groups attackers by behaviour |
| `news.py` | Lists what is new to your sensor |
| `compare.py` | Aimed at me, or at everyone? |
| `lookup.py` | Checks attackers in ThreatFox and Shodan |
| `groups.py` | Updates the APT group tracker |
| `purple.py` | Practice server, replay, rules and results |
| `collect.py` | Refreshes the known bad servers on the last 24 hours page |

## Project layout

```
app/
  main.py            FastAPI app and all endpoints
  archive.py         Downloads and stores sensor sessions
  campaigns.py       Groups sessions by behaviour
  purple.py          Rules, safe replay, results
  guides.py          Hand-written test guides for each ATT&CK method
  news.py            First time each page, tool and CVE was seen
  reach.py           Your attackers against GreyNoise's wider network
  lookup.py          ThreatFox and Shodan lookups
  groups.py          APT profiles, reports, claims, comparison
  llm.py             AI summaries, with a built-in fallback
  collectors/        Shodan, ThreatFox and sample data
  static/            Browser pages (plain JavaScript, no build step)
tests/               144 tests
docs/                A guide for each part
```

## Tests

```bash
python -m unittest discover -t . -s tests
```

## Limits

- The globe shows where servers are **hosted**, never where attackers are.
- A decoy sees attacks from the outside only. Methods used after a break-in need a lab.
- Victims come from the gangs' own claims, which can be false or exaggerated.
- A proven rule is not a promise. It shows that the rule works on a known trace, not what share of real attacks you would catch.
- It is a single-user tool for your own computer. It isn't hardened for a public network.

## Responsible use

Threat Globe is for defence and learning. Run replays and tests only on computers you own. Sensor data can hold text written by attackers and your sensor's address, so treat the `data` folder as private. It is ignored by git, and no sensor data is part of this repository.

## Credits

- Sensor and network data: [GreyNoise](https://www.greynoise.io/)
- APT profiles: [MITRE ATT&CK](https://attack.mitre.org/). © The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.
- More groups and names: [MISP galaxy](https://github.com/MISP/misp-galaxy). Country positions: [mledoze/countries](https://github.com/mledoze/countries) (ODbL 1.0)
- Reports and claims: [AlienVault OTX](https://otx.alienvault.com/) and [ransomware.live](https://www.ransomware.live/)
- Lookups: [ThreatFox](https://threatfox.abuse.ch/), [Shodan](https://www.shodan.io/), [VirusTotal](https://www.virustotal.com/), [AbuseIPDB](https://www.abuseipdb.com/)
- Globe: [globe.gl](https://github.com/vasturiano/globe.gl)

## License

No license is granted. The code is public to read and learn from; all rights are reserved by the author. Contact me before reusing it. Data and libraries listed under Credits keep their own licenses.

---

Built by **Abein Varghese Titus** · [Medium](https://medium.com/@0x4bein) · [GitHub](https://github.com/4shB0rn3)
