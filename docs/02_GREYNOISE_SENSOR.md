# Step 2 — Turn the droplet into a GreyNoise Swarm sensor

Goal: your droplet catches internet attacks and forwards them to GreyNoise,
which hands you full session data (source IP, classification, tags, payloads).
That session data becomes the attack arcs on your globe.

## 2.1 Create a GreyNoise account and verify

1. Sign up at <https://viz.greynoise.io> (free).
2. Swarm requires a **one-time $1 card verification** before you can deploy a
   sensor. It is not a subscription — just identity verification.

## 2.2 Grab your API key and workspace ID

In the Visualizer, click your **username (top menu) → API Key**. Copy this:

- **API key** — a long string. You'll use it to install the sensor *and* in the
  app's `.env` as `GREYNOISE_API_KEY`.

## 2.3 Register the sensor and get the install command

In the Visualizer: **Observe → Sensors → "I have a sensor ready"**.

It gives you a one-line install command that already contains your key and
workspace. It looks like this:

```bash
GREYNOISE_API_KEY=<your key> && curl -H "key: ${GREYNOISE_API_KEY}" -L \
  https://api.greynoise.io/v1/workspaces/<your workspace id>/sensors/bootstrap/script \
  | sudo bash -s -- -k ${GREYNOISE_API_KEY}
```

## 2.4 Run it on the droplet

SSH into the droplet (`ssh root@<droplet-ip>`), paste that command, and run it.
Installation takes about 3–5 minutes.

Two things to know:

- **Your SSH port changes.** After install you'll be logged out, and you must
  reconnect on a new, non-standard port that the script prints (also shown on the
  sensor's detail page). Example: `ssh -p 38221 root@<droplet-ip>`. Write it down.
- **The installer aborts if ports 80 or 443 are already in use.** On a fresh
  droplet they're free, so this only bites if you reused a box — don't.

## 2.5 Assign a device profile (or you capture nothing)

A fresh sensor runs the **Default** profile, which opens no ports and captures
nothing. In the Visualizer, open your sensor and **assign a device profile**.
Profiles come in interaction levels:

- **Low / shallow** — answers scans and login attempts; minimal risk. Good first choice.
- **Medium** — protocol handshakes and basic service emulation.
- **High / vulnerable** — fully exploitable; captures full exploit payloads and
  binary drops. Highest signal, and the deception runs in GreyNoise's cloud, so
  there's no lateral-movement risk to you.

Given your offensive lean, a firewall/VPN edge appliance or a Redis/WordPress
profile pulls in the interesting CVE-scanning traffic. Switching profiles is a
UI action; no redeploy.

## 2.6 Confirm it's capturing

Within minutes to hours, sessions appear under your sensor in the Explorer. The
internet scans constantly, so it won't stay empty. Full community-dataset access
is granted once you have at least one active sensor (new users also get a 30-day
preview).

## 2.7 Point the app at it

You now have the key for the app's `.env` (set up in the next step):

```
GREYNOISE_API_KEY=<your key>
```

Also set `SENSOR_LAT` / `SENSOR_LNG` to your droplet's city so the arcs land in
the right place. Sessions are saved by `archive.py`: see [00_ARCHIVE_GUIDE.md](00_ARCHIVE_GUIDE.md).

Next: **[03_APP_HOST.md](03_APP_HOST.md)**.
