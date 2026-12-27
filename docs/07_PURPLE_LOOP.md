# Purple loop guide

For each campaign: add its rule, copy the attack harmlessly in your own lab, and
record whether the rule fired.

The examples use Windows. On Ubuntu, write `.venv/bin/python` instead of
`.venv\Scripts\python`.

## Try it on one computer first

This needs no lab. It tests the rule's logic on your computer, not in Sentinel.

1. In one PowerShell window: `.venv\Scripts\python purple.py target`
2. In a second window, with a code from your list:
   `.venv\Scripts\python purple.py replay C-0501 --target http://127.0.0.1:8099`
3. The first window shows each request. They are also saved in
   `data\practice_access.log`.
4. In the second window, run the rule on that log:
   `.venv\Scripts\python purple.py check C-0501`

If the rule fires, the status becomes **Passed the practice check**. The check
also pretends to be one ordinary browser opening the same pages, and tells you
if the rule would raise a false alarm for it. It works for web groups only.

## The real test

You need a lab machine whose logs reach Sentinel (or another SIEM). For web
campaigns it needs a web server that records the page and the user agent, such
as IIS. The pages don't have to exist: a "404 not found" is still logged.

1. Choose a campaign, open **Purple loop**, and add its rule to your lab.
2. Run the replay command shown there, with your lab machine's address.
3. Wait for the logs to arrive, then run the rule.
4. Press **Yes, detected** or **No, missed**.

If it was missed, first check that the replay is in your logs at all. If it
isn't, you have a logging gap. If it is, the rule needs work.

## Which rule to pick

| Choice | Use it when |
|---|---|
| Any web log (ASIM) | Your web logs already work with Sentinel's ASIM parsers |
| IIS (W3CIISLog) | The lab machine runs IIS |
| Firewall or proxy (CommonSecurityLog) | A firewall or proxy records full web addresses and user agents |
| Linux (Syslog) | SSH campaigns |
| Sigma | You use another SIEM. Its field names may need mapping to yours. |

`purple.py rules` saves the rules of every campaign in `data\rules`.

Rules are starting points. Run them on normal traffic and check for false alarms
before you turn on alerts.

## What keeps the replay harmless

- It refuses every public address. Only private addresses are allowed.
- It never sends the attackers' form data, passwords or query strings.
- Pages or program names that could be an attack themselves are left out.
- It is slow: 8 rounds by default, 20 at most.
- Web requests carry the header `X-Threat-Globe-Replay`. The rules ignore it.

A private address can still belong to someone else, such as your employer or a
customer. Only use machines you own.

## Status

| Status | Meaning |
|---|---|
| Not tested yet | The sensor saw it. You have not replayed it. |
| Replayed | The replay reached your lab machine. The result isn't recorded. |
| Passed the practice check | The rule's logic matched the practice log on your computer |
| Detected | You confirmed that your rule fired |
| Missed | You confirmed that it didn't |

Some groups have no replay or rule. Those that only opened the home page look
like any visitor, and this version can't safely copy services such as SIP or NTP.
