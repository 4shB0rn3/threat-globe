# APT group tracker

```powershell
.venv\Scripts\python groups.py
```

Then open http://localhost:8090/groups. The first run downloads about 55 MB. After
that, `archive.py` updates the tracker once a day.

## Choosing groups

You start with five groups that are reported to attack VPNs or other
internet-facing devices. Follow up to 15:

```powershell
.venv\Scripts\python groups.py follow "APT41"
.venv\Scripts\python groups.py unfollow "APT41"
.venv\Scripts\python groups.py list
```

You can also press **Follow** on the page. Run `groups.py` afterwards to collect
that group's reports.

The list has well over 1,000 groups: everyone in MITRE ATT&CK and the MISP galaxy, plus
every gang on ransomware.live. For groups you don't follow, you see only the profile
and any security news headlines. Reports, victims and addresses are collected for the groups you follow.

### A name that isn't in the list

Search for it on the page and press **Track "name" anyway**, or run:

```powershell
.venv\Scripts\python groups.py track "New Name"
.venv\Scripts\python groups.py
```

The app then searches AlienVault OTX and the security blogs for that name. If a list
adds the group later, your data moves to its proper profile. A name that is also an
ordinary word can bring in unrelated reports.

### Why the AI doesn't look groups up

The AI model has no internet access, so it can't know a group that is newer than its
training and may invent an answer. **Summarise (AI)** on the Overview page
therefore sends only the reports collected here and asks for a summary of those. It
can still make mistakes, so check important points in the linked reports.

## If a group stays empty

`groups.py` says how much each service sent. To see the answers themselves, run
`.venv\Scripts\python groups.py check`. It doesn't show your key.

## Where the information comes from

| Source | What it gives | How far to trust it |
|---|---|---|
| MITRE ATT&CK | Names, methods, tools, reports | Carefully reviewed, updated about twice a year |
| MISP galaxy | More groups, other names, victim countries, industries | Community list, without dates |
| AlienVault OTX | Dated reports, methods, victims, addresses | Anyone can publish. The author is shown. |
| ransomware.live | Every known ransomware gang, and the victims each one claims | The criminals' own words. Can be false. |
| Security blogs | Headlines naming a group | The page shows if the name is in the headline or only in the text |

OTX needs a free key, named `OTX_API_KEY` in `.env`.

ransomware.live works without a key, but a free one from my.ransomware.live, named
`RANSOMWARE_LIVE_API_KEY`, gives fresher victims and adds the known addresses of
ransomware gangs. Those addresses have no dates. Without the key, only one request
a minute is allowed, so following several gangs makes `groups.py` slower.

MITRE, MISP and the blogs need no key.

## The pages

Press the panel button at the top left, or Ctrl+B, to hide or show the group list.

- **What's new:** dated reports, claimed victims and changes for your groups.
- **Overview:** victim countries on a dot map, industries, ways in, tools, and
  what was reported for the first time in the last 30 days.
- **Reports and victims:** a timeline, oldest on the left. Each name has its country
  and industry below it. The bars above show the whole year. Click one to go there.
  In the list below, **Not about this group** removes a wrong report for good.
- **Known addresses:** grouped by report, each marked fresh (30 days), aging (180 days)
  or old. Sites everyone uses and victims' own sites are set apart: don't block or
  hunt for those.
- **Has it touched me?** compares the reported addresses with your whole archive.
- **Would I catch it?** lists the group's methods and your test result for each.
- **Compare:** what two groups share, rarest first.

## Please read this before drawing conclusions

- **A match is a lead, not proof.** Addresses are rented, shared and hacked, and
  community reports contain mistakes. Never write "APT28 attacked me" from this.
- **"No match" says little.** Most of a group's addresses are never published.
- **A report's date is not the attack's date.** Reports often come months later.
- **"New" means new in these sources.** The group may have done it for years.
- **The map shows victims, never attackers.** Nobody can show where these groups
  are, or what they are doing at this moment.

## Saving a group's addresses

On **Known addresses**, choose a type and date, then press **Save as CSV**. Or run:

```powershell
.venv\Scripts\python groups.py export "n0n"
```

The file leaves out domains that probably belong to someone else, and holds nothing from
your sensor. `SharedReport` says "yes" when the report's title names more than one group.
Check the entries before you block or hunt for them: anyone can publish on OTX.

## Testing your detection

**Would I catch it?** starts with three scores: how many methods have a ready rule, how
many rules found their practice trace, and how many caught a realistic test. The middle
one shows that your rules work, not what share of real attacks you would catch.

**How to test** gives you:

1. the setup that lets Windows record commands (once per lab computer),
2. a harmless command that only leaves the same trace, usually by printing a line,
3. a check on the same computer, which needs no Sentinel,
4. a search in KQL for Sentinel or Defender,
5. the buttons to record the result.

| Result | What it means |
|---|---|
| **Practice passed** | The trace was recorded and the rule can read it |
| **KQL passed** | The rule made the right decision on sample rows. The real log wasn't tested. |
| **Detected** | A realistic test set off your rule |
| **Missed** | The test ran, but the rule stayed quiet |

The rules are written by hand and belong to a method, not to a group, so a tested rule
serves every group that uses the method. For a method without a rule, **Draft with AI**
asks your AI for a first version. It is marked as not tested, and can be wrong.

**Test your KQL for free, without Sentinel** has the steps for Azure Data Explorer. If you
made the `SecurityEvent` table there before version 10.1, first run
`.drop table SecurityEvent ifexists`, because its columns have changed.

Your sensor sees only attacks from outside. When one of your attack groups shows
the same method, the page links to its Purple loop. Other methods need a lab
machine. **Ready-made test** opens Atomic Red Team, a free library of small tests.
Read each test before running it, and use only machines you own. Then press
**Detected** or **Missed**. The result counts for every group with that method.
