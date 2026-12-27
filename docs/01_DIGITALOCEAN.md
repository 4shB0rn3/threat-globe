# Step 1 — DigitalOcean account and the sensor droplet

Goal: a fresh Ubuntu virtual machine with a public IP that will become your
GreyNoise sensor. Nothing else runs on it.

## 1.1 Create the account

1. Go to <https://www.digitalocean.com> and sign up (GitHub/Google login works).
2. Add a payment method. New accounts get **$200 in free credit for 60 days**,
   which more than covers this project's first two months.
3. Verify your email.

## 1.2 Add an SSH key (recommended, more secure than a password)

On your own computer:

```bash
ssh-keygen -t ed25519 -C "threat-globe"        # press Enter through the prompts
cat ~/.ssh/id_ed25519.pub                       # copy this whole line
```

In DigitalOcean: **Settings → Security → SSH Keys → Add SSH Key**, paste it, name it.

## 1.3 Create the droplet (the sensor box)

**Create → Droplets**, then:

| Setting            | Choose this                                              |
|--------------------|---------------------------------------------------------|
| Region             | Anywhere you want the sensor to appear on the map        |
| OS image           | **Ubuntu 24.04 (LTS)**                                    |
| Droplet type       | **Basic**                                                |
| CPU option         | **Regular (SSD)** — the cheapest column                  |
| Size               | **1 GB RAM / 1 vCPU / 25 GB SSD — about $6/month**       |
| Authentication     | **SSH Key** (the one you just added)                     |
| Hostname           | e.g. `gn-sensor`                                          |

> **Why 1 GB, not the $4 / 512 MB size?** GreyNoise's minimum is 1 GB RAM. The
> $6 tier is the right, safe pick. Pricing is the same in every region.

Click **Create Droplet**. In under a minute you'll get a **public IPv4 address** —
write it down. That IP is your sensor.

## 1.4 Connect to it

```bash
ssh root@<your-droplet-ip>
```

Type `yes` to accept the fingerprint the first time. You're now on the box.

## 1.5 One free extra: a Cloud Firewall (optional but tidy)

A sensor should accept traffic from everywhere (that's the point), so if you add
a DigitalOcean **Cloud Firewall** (free), set inbound to allow all, and outbound
to allow all. The GreyNoise installer manages what it needs. You can also skip
the firewall entirely for the sensor.

## Billing note (important)

DigitalOcean bills per second with a monthly cap, and **a powered-off droplet
still charges you** — to actually stop paying you must **destroy** the droplet.
Inbound bandwidth is free; you won't hit the outbound allowance with a sensor.

Next: **[02_GREYNOISE_SENSOR.md](02_GREYNOISE_SENSOR.md)**.
