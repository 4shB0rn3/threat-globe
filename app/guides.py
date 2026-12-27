r"""
guides.py
---------
How to test the methods that ransomware groups and other intruders use most.

Each guide has the same four parts:
  1. what the method is, in plain words,
  2. a HARMLESS command that only leaves the same trace in the logs,
  3. a check of that trace on the lab computer itself,
  4. the same check as KQL, for Microsoft Sentinel or Defender.

The same rule serves every group that uses the method. Parts 3 and 4 share one
search pattern, so they can't drift apart. Some patterns spell a letter as [e]:
PowerShell logs the check itself too, and this keeps a check from finding itself.

The practice
command mostly uses "echo", which prints a line and does nothing else. A pass
therefore proves that your logs arrive and your rule reads them. It doesn't
prove that you would catch the real thing: that needs the ready-made test.
"""

import base64
import json

_PRACTICE = base64.b64encode("Write-Output 'Threat Globe practice'".encode("utf-16-le")).decode()

# In the order worth testing: what hurts most and is easy to test comes first.
# ids: the methods a guide covers. find: the search pattern (no quote marks).
COMMANDS = [
    dict(ids=["T1490"], what="Deletes Windows backups, so that you can't recover without paying.",
         find=r"vssadmin(\.exe)?\s.*(delete\s+shadows|resize\s+shadowstorage)|wmic(\.exe)?\s.*shadowcopy\s.*delete|bcdedit(\.exe)?\s.*recoveryenabled\s+no|wbadmin(\.exe)?\s+delete\s",
         run="cmd.exe /c echo vssadmin delete shadows /all /quiet",
         noise="Some backup programs delete old shadow copies themselves."),
    dict(ids=["T1489"], what="Stops databases, backup and security programs, so their files can be encrypted.",
         find=r"\b(net1?|sc)(\.exe)?\s+(stop|delete)\s|\bStop-Service\s|taskkill(\.exe)?\s.*/im\s", least=3,
         run='1..3 | ForEach-Object { cmd.exe /c "echo net stop PracticeService$_" }',
         noise="Administrators and installers stop services too. The rule needs three within 10 minutes."),
    dict(ids=["T1685", "T1685.001"], what="Switches off the antivirus or its logging.",
         find=r"Set-MpPreference\s.*-Disable\w+\s|Add-MpPreference\s.*-Exclusion\w+\s|DisableAntiSpywar[e]|\b(net1?|sc)(\.exe)?\s+(stop|delete|config)\s+(WinDefend|Sense|MsMpSvc|EventLog)\b",
         run="cmd.exe /c echo Set-MpPreference -DisableRealtimeMonitoring 1",
         typed="'Set-MpPreference -DisableRealtimeMonitoring 1 (practice)'",
         noise="Software installers sometimes add an exclusion."),
    dict(ids=["T1685.005", "T1070"], what="Clears the event logs to hide what happened.",
         find=r"wevtutil(\.exe)?\s+(cl|clear-log)\s|\bClear-EventLog\s",
         run="cmd.exe /c echo wevtutil cl Practice",
         noise="Rare in normal use."),
    dict(ids=["T1003", "T1003.001", "T1003.002"], what="Copies the places where Windows keeps passwords.",
         find=r"comsvcs(\.dll)?\W.*MiniDum[p]|procdump(64)?(\.exe)?\s.*lsas[s]|reg(\.exe)?\s+save\s+(hklm|hkey_local_machine)\\(sam|security|system)\b",
         run=r"cmd.exe /c echo reg save HKLM\SAM practice.hiv",
         noise="Rare in normal use."),
    dict(ids=["T1059", "T1059.001"], what="Runs PowerShell with its commands hidden in a long coded text.",
         find=r"(powershell|pwsh)(\.exe)?\W.*\s[-/]e(c|n[a-z]*)?\s+[A-Za-z0-9+/=]{20,}",
         run=f"powershell.exe -NoProfile -EncodedCommand {_PRACTICE}",
         noise="Management tools such as Intune use coded commands as well. Exclude the ones you know."),
    dict(ids=["T1547", "T1547.001"], what="Adds a program that starts by itself at every login.",
         find=r"reg(\.exe)?\s+add\s.*\\CurrentVersion\\Run|(New|Set)-ItemProperty\s.*\\CurrentVersion\\Run",
         run=r"cmd.exe /c echo reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Practice /d notepad.exe",
         typed=r"'New-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run (practice)'",
         noise="Installers add such entries. Look at which program is added."),
    dict(ids=["T1074", "T1074.001", "T1560", "T1560.001"], what="Packs files into one archive before stealing them.",
         find=r"\b(7za?|rar|winrar)(\.exe)?\s+a\s|\bCompress-Archive\s",
         run=r"cmd.exe /c echo 7z a practice.7z C:\Practice",
         typed=r"'Compress-Archive C:\Practice (practice)'",
         noise="Backups and normal users make archives too. Look for large ones on servers."),
    dict(ids=["T1027", "T1140"], what="Unpacks a hidden program with a tool that is already in Windows.",
         find=r"certutil(\.exe)?\s.*-(decode|decodehex|urlcache)\b",
         run="cmd.exe /c echo certutil -decode practice.txt practice.bin",
         noise="Administrators sometimes use certutil with certificates."),
    dict(ids=["T1047"], what="Starts programs on other computers through Windows' own management tool.",
         find=r"wmic(\.exe)?\s.*process\s.*call\s+create|Invoke-(Wmi|Cim)Method\s.*Win32_Process",
         run="cmd.exe /c echo wmic process call create notepad.exe",
         noise="Some management tools work this way."),
    dict(ids=["T1021.002", "T1569.002"], what="Runs commands on other computers with PsExec.",
         find=r"psexec(64)?(\.exe)?\s+.*\\\\|PSEXESV[C]",
         run=r"cmd.exe /c echo psexec \\practice-pc ipconfig",
         noise="Administrators use PsExec too. Look for unusual people and times."),
    dict(ids=["T1482", "T1087", "T1087.002", "T1069.002"], what="Lists the network's administrators and connected domains.",
         find=r"nltest(\.exe)?\s.*/(domain_trusts|dclist)|\bnet1?(\.exe)?\s+(group|user)\s.*/domain",
         run="cmd.exe /c echo nltest /domain_trusts",
         noise="Login scripts and administrators do this now and then."),
    dict(ids=["T1136", "T1136.001"], what="Creates a new account to come back with later.",
         find=r"\bnet1?(\.exe)?\s+user\s.*/add\b|\bNew-LocalUser\s",
         run="cmd.exe /c echo net user practice /add",
         noise="New computers being set up."),
    dict(ids=["T1219", "T1219.002"], what="Installs an ordinary remote support program to keep control.",
         find=r"\b(anydes[k]|teamviewe[r]|screenconnec[t]|ater[a]|splashto[p]|rustdes[k]|meshagen[t])\w*",
         run="cmd.exe /c echo anydesk --practice",
         noise="Your own support team may use one of these. Remove it from the rule."),
    dict(ids=["T1567", "T1567.002", "T1537"], what="Uploads stolen files to online storage with a tool such as rclone.",
         find=r"\brclone(\.exe)?\s+.*(copy|sync|move)\s|\bmega(cmd|-put)\b",
         run=r"cmd.exe /c echo rclone copy C:\Practice remote:practice",
         noise="Rare on normal office computers."),
]

SETUP = r"""auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f"""


def _process_kql(g):
    least = g.get("least", 1)
    # One line can stop several services, so this rule counts matches, not lines.
    times = 'sum(countof(Command, Pattern, "regex"))' if least > 1 else "count()"
    return f"""// {g['ids'][0]}: {g['what']}
// Reads three logs and uses the ones you have. A table you don't have is skipped.
let Lookback = 1h;
let Pattern = @"(?i){g['find']}";
union isfuzzy=true
    (DeviceProcessEvents   // Defender: programs that start
    | where TimeGenerated > ago(Lookback)
    | project TimeGenerated, Computer = DeviceName, User = AccountName, Command = ProcessCommandLine, StartedBy = InitiatingProcessFileName),
    (SecurityEvent   // Windows event 4688: programs that start
    | where TimeGenerated > ago(Lookback) and EventID == 4688
    | project TimeGenerated, Computer, User = Account, Command = CommandLine, StartedBy = ParentProcessName),
    (Event   // PowerShell event 4104: commands typed inside PowerShell
    | where TimeGenerated > ago(Lookback) and Source == "Microsoft-Windows-PowerShell" and EventID == 4104
    | project TimeGenerated, Computer, User = UserName, Command = RenderedDescription, StartedBy = "PowerShell")
| where Command matches regex Pattern
| summarize Times = {times}, Commands = make_set(substring(Command, 0, 500), 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by Computer, User, bin(TimeGenerated, 10m)
| where Times >= {least}
"""


def _process_check(g):
    least = g.get("least", 1)
    return ("$found = Get-WinEvent -FilterHashtable @{LogName='Security','Microsoft-Windows-PowerShell/Operational'; Id=4688,4104; StartTime=(Get-Date).AddMinutes(-15)} | "
            f"Where-Object Message -match '{g['find']}'\n"
            f"if (@($found).Count -ge {least}) {{ \"FOUND: $(@($found).Count) event(s)\" }} else {{ 'NOT FOUND' }}")


OTHERS = [
    dict(ids=["T1486"], after="T1685", what="Encrypts files, so that nobody can open them.", source="Defender (DeviceFileEvents)",
         run="""$d = "$env:TEMP\\threat-globe-practice"
New-Item -ItemType Directory -Force $d | Out-Null
1..60 | ForEach-Object { Set-Content "$d\\file$_.txt" 'practice'; Rename-Item "$d\\file$_.txt" "file$_.txt.practice" }
Remove-Item "$d\\*.practice" """.strip(),
         does="Makes 60 tiny files of its own in your temporary folder, renames them, then deletes them. It encrypts nothing.",
         kql="""// T1486: many files renamed by one program in a short time
let Lookback = 1h;
DeviceFileEvents
| where TimeGenerated > ago(Lookback) and ActionType == "FileRenamed"
| extend NewEnding = tolower(extract(@"(\\.[^.\\\\]+)$", 1, FileName))
| summarize Files = dcount(FileName), Examples = make_set(FileName, 5), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by DeviceName, InitiatingProcessFileName, NewEnding, bin(TimeGenerated, 5m)
| where Files >= 50
""", noise="Photo tools, installers and sync programs rename many files. Defender doesn't record every rename, so a miss here may be the log, not the rule.",
         sample="""let DeviceFileEvents = union
    (range n from 1 to 60 step 1 | extend FileName = strcat("file", n, ".txt.practice"), InitiatingProcessFileName = "powershell.exe"),
    (range n from 1 to 10 step 1 | extend FileName = strcat("holiday", n, ".jpg"), InitiatingProcessFileName = "explorer.exe")
    | extend TimeGenerated = now() - 10m, DeviceName = "LAB-TEST", ActionType = "FileRenamed";
""", expect="One row, for powershell.exe with about 60 files. The 10 holiday photos must not appear, because renaming a few photos is normal."),
    dict(ids=["T1021.001"], after="T1547", what="Moves to other computers with Remote Desktop and a stolen password.", source="Windows event 4624",
         run="mstsc.exe", does="Opens Remote Desktop. Connect from one lab computer to another one with your own test account.",
         check="""$found = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddMinutes(-15)} | Where-Object { $_.Properties[8].Value -eq 10 }
if ($found) { "FOUND: $(@($found).Count) event(s)" } else { 'NOT FOUND' }""", check_note="Run this on the computer you connected to.",
         kql="""// T1021.001: a Remote Desktop login that is new for this person and computer
let Lookback = 1h;
let History = 14d;
let Logins = SecurityEvent
    | where TimeGenerated > ago(History) and EventID == 4624 and LogonType == 10;
Logins
| where TimeGenerated > ago(Lookback)
| join kind=leftanti (Logins | where TimeGenerated <= ago(Lookback)) on Account, Computer
| summarize Logins = count(), From = make_set(IpAddress, 10), FirstSeen = min(TimeGenerated) by Account, Computer
""", noise="A new colleague, or an administrator on a new server."),
    dict(ids=["T1078", "T1078.004"], after="T1136", what="Logs in with a real, stolen password, so it looks like a normal user.", source="Entra ID (SigninLogs)",
         run="Start-Process https://myaccount.microsoft.com", does="Opens a sign-in page. Sign in with your own test account while a VPN shows another country. Use your own test tenant.",
         kql="""// T1078: a successful sign-in from a country this person hasn't used in 14 days
let Lookback = 1h;
let History = 14d;
let Good = SigninLogs
    | where TimeGenerated > ago(History) and ResultType == "0" and isnotempty(Location);
Good
| where TimeGenerated > ago(Lookback)
| join kind=leftanti (Good | where TimeGenerated <= ago(Lookback)) on UserPrincipalName, Location
| summarize Logins = count(), Addresses = make_set(IPAddress, 10), Apps = make_set(AppDisplayName, 10), FirstSeen = min(TimeGenerated)
    by UserPrincipalName, Location
""", noise="Travel and VPNs. Look for a new device or a changed password as well.",
         sample="""let SigninLogs = datatable(MinutesAgo:long, Location:string, IPAddress:string) [
    4320, "IN", "198.51.100.7",
    30,   "IN", "198.51.100.7",
    10,   "DE", "203.0.113.10"
]
    | extend TimeGenerated = now() - MinutesAgo * 1m, ResultType = "0", UserPrincipalName = "test@lab.example", AppDisplayName = "Practice app";
""", expect="One row, for DE. IN must not appear, because this person also signed in from there three days ago."),
]


def _build():
    empty = {"check": None, "check_note": None, "setup": None, "typed": None, "sample": None, "expect": None}
    out = [{**empty, "ids": g["ids"], "what": g["what"], "source": "Windows event 4688 and PowerShell event 4104, or Defender (DeviceProcessEvents)",
            "run": g["run"], "typed": g.get("typed"),
            "does": ("Runs a short coded PowerShell command that prints one line of text." if g["ids"][0] == "T1059" else
                     "Only prints the words on the screen. It carries out nothing."),
            "check": _process_check(g), "setup": SETUP, "kql": _process_kql(g), "noise": g["noise"]} for g in COMMANDS]
    for g in OTHERS:
        at = next(n for n, x in enumerate(out) if x["ids"][0] == g["after"])
        out.insert(at + 1, {**empty, **{k: v for k, v in g.items() if k != "after"}})
    return {t: {"order": n, **{k: v for k, v in g.items() if k != "ids"}} for n, g in enumerate(out) for t in g["ids"]}


GUIDES = _build()

# Testing the KQL without Sentinel: Azure Data Explorer runs the same language.
# The number columns are "long", because its upload page reads numbers that way.
AZURE = {"tables": """.execute database script <|
.create-merge table SecurityEvent (TimeGenerated:datetime, EventID:long, Computer:string, Account:string, CommandLine:string, ParentProcessName:string, LogonType:long, IpAddress:string)
.create-merge table Event (TimeGenerated:datetime, Source:string, EventID:long, Computer:string, UserName:string, RenderedDescription:string)
.create-merge table DeviceProcessEvents (TimeGenerated:datetime, DeviceName:string, AccountName:string, ProcessCommandLine:string, InitiatingProcessFileName:string)""",
         "save": r"""$events = Get-WinEvent -FilterHashtable @{LogName='Security','Microsoft-Windows-PowerShell/Operational'; Id=4688,4624,4104; StartTime=(Get-Date).AddHours(-1)}
$security = @($events | Where-Object { $_.Id -eq 4688 -or ($_.Id -eq 4624 -and $_.Properties[8].Value -eq 10) } | ForEach-Object {
    $p = $_.Properties; $login = $_.Id -eq 4624
    [pscustomobject]@{
        TimeGenerated     = $_.TimeCreated.ToUniversalTime().ToString('o')
        EventID           = $_.Id
        Computer          = $_.MachineName
        Account           = if ($login) { "$($p[6].Value)\$($p[5].Value)" } else { "$($p[2].Value)\$($p[1].Value)" }
        CommandLine       = if ($login) { '' } else { "$($p[8].Value)" -replace '[\r\n]+', ' ; ' }
        ParentProcessName = if ($login) { '' } else { "$($p[13].Value)" }
        LogonType         = if ($login) { 10 } else { 0 }
        IpAddress         = if ($login) { "$($p[18].Value)" } else { '' }
    }
})
$typed = @($events | Where-Object { $_.Id -eq 4104 } | ForEach-Object {
    $text = "$($_.Message)" -replace '[\r\n]+', ' ; '
    [pscustomobject]@{
        TimeGenerated       = $_.TimeCreated.ToUniversalTime().ToString('o')
        Source              = 'Microsoft-Windows-PowerShell'
        EventID             = $_.Id
        Computer            = $_.MachineName
        UserName            = "$($_.UserId)"
        RenderedDescription = $text.Substring(0, [Math]::Min($text.Length, 8000))
    }
})
if ($security.Count) { $security | Export-Csv "$env:PUBLIC\SecurityEvent.csv" -NoTypeInformation -Encoding UTF8 }
if ($typed.Count) { $typed | Export-Csv "$env:PUBLIC\Event.csv" -NoTypeInformation -Encoding UTF8 }
"SecurityEvent.csv: $($security.Count) events. Event.csv: $($typed.Count) events. Both are in $env:PUBLIC"
"""}
