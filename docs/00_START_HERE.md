# Threat Globe — start here

This is the whole setup, in the order you should do it. Each step has its own
file. You do not need to finish everything to see the globe — it runs on sample
data from step 3 onward, and each API key you add lights up another slice.

## What you're building

Two machines, exactly as in the architecture diagram:

```
        the internet (attackers, scanners)
                    │
                    ▼
   ┌────────────────────────────┐
   │  Droplet A — the sensor    │  dedicated bait box (GreyNoise Swarm)
   │  forwards traffic over     │
   │  WireGuard to GreyNoise    │
   └──────────────┬─────────────┘
                  │ session data (API)
                  ▼
   ┌────────────────────────────┐      Shodan ─┐
   │  App host — your home box   │◄── polls ───┤ abuse.ch
   │  (or Droplet B)             │              │ GreyNoise sessions
   │  collector + SQLite + web   │──► browser: the rotating globe
   └────────────────────────────┘
        click a dot → details → reputation (VirusTotal + AbuseIPDB + GreyNoise)
                                → AI summary (DeepSeek)
```

**Why two machines:** the GreyNoise installer takes over ports 80/443 and
changes the SSH port, so the sensor must be its own box. Your app runs
elsewhere — your existing Ubuntu machine (free) or a second small droplet.

## The order

1. **[01_DIGITALOCEAN.md](01_DIGITALOCEAN.md)** — make the account, create the sensor droplet.
2. **[02_GREYNOISE_SENSOR.md](02_GREYNOISE_SENSOR.md)** — turn that droplet into a live honeypot sensor.
3. **[03_APP_HOST.md](03_APP_HOST.md)** — run the globe app (works immediately on sample data).
4. **[04_API_KEYS.md](04_API_KEYS.md)** — get each key and paste it into `.env` to go live.
5. **[00_ARCHIVE_GUIDE.md](00_ARCHIVE_GUIDE.md)** — save your sessions every day.

## What it costs

- **Sensor droplet:** ~$6/month (1 GB Basic droplet). New DigitalOcean accounts
  get $200 free credit for 60 days, so the first ~2 months are effectively free.
- **GreyNoise Swarm:** free, with a one-time $1 card verification.
- **App host:** free if you use your home Ubuntu box; otherwise another ~$6/mo droplet.
- **All the APIs** (Shodan aside, which needs a paid membership): free at these volumes.

So steady-state is about **$6/month**, or ~$12 if you run the app on a droplet too.
