# Campaign guide

The main page groups attacks by what they do, not by IP address. One person can
rent a hundred servers, so a hundred addresses can be one campaign.

## Reading the screen

- **The Earth:** every country that hosts attacking servers is covered in small pegs.
  A redder, taller peg means more sessions came from servers near that spot. The
  colours show where servers are rented, never where the attackers are.
- **The lines** run from the busiest places to your sensor: 14 in the opening view
  and up to 24 for one group. Switch them off at the bottom left.
- **Left:** your totals and the attack groups. Click a group to see only that group,
  on the globe and on the right. Click it again, or the X, to go back.
- **Bottom:** press **Play replay**, or drag the slider, to go through the archive
  hour by hour. **Whole period** adds everything up again.

## How sources are grouped

Two sources join the same campaign when both of these are true:

1. They ask for mostly the same pages, or attack the same service (such as SSH).
2. They use the same tool, judged by its fingerprint.

A fingerprint describes how a program talks: the order and format of the details
it sends. It is harder to change than an IP address or a name.

| Evidence | Meaning |
|---|---|
| Strong | A web (JA4H), encryption (JA4) or SSH (HASSH) fingerprint matches |
| Medium | Only the user agent matches. This is the program's own claim, so it is easy to fake. |
| Weak | Only the basic connection fingerprint (JA4T) matches |

Popular tools share fingerprints, so a match shows the same behaviour. It does
not prove the same people are behind it.

Page order and timing are shown for each campaign, but they don't decide the
grouping. Sources often visit in pieces, and that would split real campaigns.

## What is left out

- Harmless scanners, and traffic whose source address could be faked
- Sources that only opened a connection and asked for nothing
- Small groups: under 100 sessions, unless they have 3 sources and 20 sessions
- Groups that only opened the home page. Tick **Include home page checks** to see them.

## Labels

| Label | Meaning |
|---|---|
| New | First seen in the last 48 hours of the archive |
| Rising | The last 24 hours are more than double the earlier daily average |
| Active | Seen in the last 24 hours |
| Quiet | Not seen in the last 24 hours |

"Last 24 hours" is counted back from the newest hour in the archive.

## Campaign codes

A code such as C-3F2A stays the same as new sessions arrive. `campaigns.py
--rebuild` starts again and can change codes, so only use it if needed.
