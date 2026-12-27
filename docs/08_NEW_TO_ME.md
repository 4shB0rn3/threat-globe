# "New to me" guide

This page lists things your sensor has never seen before, so they don't get lost
among repeated traffic. Open **New to me** on the main screen, or run:

```powershell
.venv\Scripts\python news.py
```

`archive.py` also updates the list each time it runs, so the daily task keeps it
fresh. The page shows a count of unread items. It doesn't send messages.

## How it decides what is new

The first 7 days in your archive are the learning period. Anything seen then
counts as normal. Anything that first appears later is listed.

| Type | Example |
|---|---|
| Vulnerability | A CVE number inside a GreyNoise label |
| Label | GreyNoise's name for a kind of traffic |
| Service | SSH, RDP or SIP traffic |
| Page | A web page someone asked for |
| Tool | A fingerprint of the program used (JA4H, JA4 or HASSH) |
| Program name | What the visitor claims to be. Easy to fake. |

## How it groups and ranks them

**One visit is one card.** Everything new that one address brought on one day
sits together. Something used by 5 or more sources gets its own card.

| Section | What goes in it |
|---|---|
| Look at these first | CVEs published this year or last year, and new pages or tools used by 5 or more sources |
| Worth a look | Older CVEs, new labels and services, and new things used by 2 or more sources |
| Probably noise | The rest |

Cards with the newest CVEs come first. The year in a CVE number is when the
number was reserved, which is usually, but not always, the year it was published.

A number like 200+ means "at least 200".

## What to do with a card

1. Open its group, if it has one, to see the whole behaviour.
2. For a CVE, check whether you run the affected product.
3. Use the group's **Purple loop** tab to test your detection.

## Limits

- New means new to your archive. It may be common elsewhere.
- A CVE label can mean someone only looked for the product. It doesn't prove an
  attack was attempted.
- GreyNoise sometimes adds new labels. Old traffic can then look new.
- Changing the sensor's profile will make many things new at once.
