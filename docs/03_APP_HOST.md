# Step 3 — Run the globe app

Goal: the website. This runs on a **different** machine from the sensor — your
existing Ubuntu box is ideal (free). A second small droplet works too.

It runs on sample data immediately; you don't need any keys to see the globe.

## 3.1 Prerequisites

Ubuntu with Python 3.10+:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
python3 --version        # 3.10 or higher
```

## 3.2 Get the project and install it

Unzip the project or `git clone` it, then:

```bash
cd threat-globe
python3 -m venv .venv
source .venv/bin/activate           # your prompt shows (.venv)
pip install -r requirements.txt
```

## 3.3 First run (sample data)

```bash
uvicorn app.main:app --port 8090 --reload
```

Open <http://localhost:8090>. The first page asks for sensor data. Open
<http://localhost:8090/live> to see the globe with sample data. Click any dot for its
details, with the **Check reputation** and **Explain (AI)** buttons. (Without keys, reputation shows "add <KEY>" and Explain uses a built-in
summary. Both light up once you add keys in the next step.)

Stop with `Ctrl+C`. To reach it from other devices on a network you trust (the app has no login):

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8090
# then visit http://<this-machine-ip>:8090
```

## 3.4 Add your keys

```bash
cp .env.example .env
nano .env
```

Fill in whatever you have (see **[04_API_KEYS.md](04_API_KEYS.md)** for each),
save, then pull real data:

```bash
python archive.py          # saves your sensor's sessions
python collect.py          # refreshes Shodan + ThreatFox (uses Shodan credits)
```

Reload the browser. Re-run `collect.py` any time to refresh.

## 3.5 Keep it refreshing automatically (cron)

Save new sessions every day — `crontab -e`, then add (use full paths):

```
0 20 * * * cd /home/youruser/threat-globe && .venv/bin/python archive.py >> data/archive.log 2>&1
```

## 3.6 Keep the website running after logout (systemd, optional)

Create `/etc/systemd/system/threatglobe.service`:

```ini
[Unit]
Description=Threat Globe
After=network.target

[Service]
User=youruser
WorkingDirectory=/home/youruser/threat-globe
ExecStart=/home/youruser/threat-globe/.venv/bin/uvicorn app.main:app --port 8090
Restart=always

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now threatglobe
sudo systemctl status threatglobe
```

## 3.7 Keep it private

The app has no login. Don't open its port to the internet. To use it away from home,
put it behind a VPN or a tunnel that asks for a sign-in.

Next: **[04_API_KEYS.md](04_API_KEYS.md)**.
