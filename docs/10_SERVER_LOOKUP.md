# Who are these servers?

```powershell
.venv\Scripts\python lookup.py
```

It uses `ABUSECH_AUTH_KEY` and `SHODAN_API_KEY` from your `.env`. Results appear
on each group under **Who are these servers?**

## What it checks

| Service | Question it answers | Which addresses |
|---|---|---|
| ThreatFox | Is this address a known malware server? | All of them |
| Shodan | What is running on this server? | The most interesting ones, up to 100 per run |

"Most interesting" means addresses found in ThreatFox, addresses from the top
"New to me" cards, and the busiest addresses of your 40 largest groups.

Shodan address lookups don't use query credits. They run at one per second, and
answers are kept for 7 days, so a second run continues with addresses that have
no recent answer. ThreatFox is checked again once a day by `archive.py`.

If Shodan doesn't accept your key for lookups, the free InternetDB service is
used. It shows ports but fewer details, and it is for non-commercial use only.

## How to read it

- **Listed in ThreatFox:** someone reported this address as a malware server, for
  example to control infected computers. Check the date. Rented addresses change
  hands, so an old report may be about a previous user.
- **Not listed:** says nothing. Most attacking servers are never reported.
  ThreatFox also drops reports older than 6 months.
- **Same SSH key or certificate on several servers:** a good sign that they were
  copied from one setup. It is not proof: hosting companies sometimes reuse
  images too.
- **Shodan knows nothing:** the server has no open ports, or Shodan has not
  scanned it yet.

Look one address up again with `lookup.py --ip 1.2.3.4`.

## The /live page

`collect.py` now takes its malware servers from ThreatFox. The old source, Feodo
Tracker, had become almost empty. The "same country" match is gone, because two
servers in one country have nothing to do with each other.
