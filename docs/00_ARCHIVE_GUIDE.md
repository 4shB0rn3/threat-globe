# Archive guide (Windows and Ubuntu)

The archive saves your GreyNoise sensor sessions permanently. GreyNoise lets a
free account look back about 14 days, so older sessions are lost unless saved.

## First-time setup

You need Python 3.10 or newer. On Windows, get it from python.org and tick
**"Add python.exe to PATH"** in the installer.

**Windows (PowerShell, inside the threat-globe folder)**

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
notepad .env
```

**Ubuntu**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
nano .env
```

In `.env`, put your key straight after `GREYNOISE_API_KEY=` and save.

## Commands

The examples use Windows. On Ubuntu, write `.venv/bin/python` instead of
`.venv\Scripts\python`.

| Command | What it does |
|---|---|
| `.venv\Scripts\python archive.py --check` | Tests your key. Saves nothing. |
| `.venv\Scripts\python archive.py` | Downloads everything missing, then updates the campaigns and lists what's new |
| `.venv\Scripts\python news.py` | Lists what your sensor has never seen before |
| `.venv\Scripts\python compare.py` | Compares your attackers with GreyNoise's wider network |
| `.venv\Scripts\python lookup.py` | Looks up your attackers in ThreatFox and Shodan |
| `.venv\Scripts\python groups.py` | Updates the APT group tracker |
| `.venv\Scripts\python campaigns.py` | Groups what is saved into campaigns and lists the biggest |
| `.venv\Scripts\python archive.py --status` | Shows what is saved |
| `.venv\Scripts\python -m uvicorn app.main:app --port 8090` | Starts the globe at http://localhost:8090 |

You can stop a download with Ctrl+C. Run it again and it continues.

## Run it every day

It fills any gaps by itself, so the computer doesn't have to stay on.
Just make sure it runs at least once every 14 days.

**Windows:** open PowerShell in the threat-globe folder and paste these lines.
They use the folder you are in, so spaces in its name are fine. If the computer
was off at 20:00, the task runs when it is next on.

```powershell
$action   = New-ScheduledTaskAction -Execute "$PWD\run_archive.bat"
$trigger  = New-ScheduledTaskTrigger -Daily -At 20:00
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName ThreatGlobeArchive -Action $action -Trigger $trigger -Settings $settings
```

To test it now, run `Start-ScheduledTask ThreatGlobeArchive`, wait a few
minutes, then open `data\archive.log`.

**Ubuntu:** run `crontab -e` and add this line, with your own path:

```
0 20 * * * cd /home/youruser/threat-globe && .venv/bin/python archive.py >> data/archive.log 2>&1
```

## Moving from Windows to Ubuntu later

Stop the globe and the archive, then copy the `data` folder and `.env` across.
Don't copy `.venv`; create it again on the new machine.

## What is saved

- `data/archive.db`: one searchable row for each session that isn't harmless,
  plus hourly totals for harmless scanners
- `data/raw/<date>/<hour>.jsonl.gz`: complete original records for suspicious
  and malicious sessions, and for unknown ones with more than a bare connection

`data` and `.env` are never uploaded to GitHub. `data` contains your sensor's IP
address, so don't share it.
