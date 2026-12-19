# 🔎 Splunk Hunting Queries (SPL)

Replace `index=*` with your index. Sysmon assumed as `sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` (adjust to your environment).

---

## Credential Access — LSASS access (T1003.001)

```spl
index=* EventCode=10 TargetImage="*\\lsass.exe"
| search NOT SourceImage IN ("*\\MsMpEng.exe", "*\\wininit.exe", "*\\csrss.exe", "*\\svchost.exe")
| stats count values(GrantedAccess) as access by host SourceImage SourceUser
| sort - count
```

Suspicious `GrantedAccess` values: `0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`.

### Credential dumping tools by command line

```spl
index=* (EventCode=1 OR EventCode=4688)
| rex field=CommandLine "(?i)(?<tool>mimikatz|sekurlsa|lsadump|procdump.*lsass|comsvcs\.dll.*minidump|ntdsutil)"
| where isnotnull(tool)
| table _time host User ParentImage Image CommandLine tool
```

> `rex` is case-sensitive — keep the `(?i)` flag.

---

## Lateral Movement — Pass-the-Hash (T1550.002)

```spl
index=* EventCode=4624 Logon_Type=9 Logon_Process=seclogo
| table _time host Account_Name Network_Account_Name Source_Network_Address
```

```spl
index=* EventCode=4624 Logon_Type=3 Authentication_Package=NTLM
| search NOT Account_Name="ANONYMOUS LOGON" NOT Account_Name="*$"
| stats dc(host) as targets values(host) as hosts by Account_Name Source_Network_Address
| where targets > 2
```

---

## Persistence — New accounts (T1136)

```spl
index=* EventCode IN (4720, 4732, 4728)
| eval action=case(EventCode=4720,"Account created", EventCode=4732,"Added to local group", EventCode=4728,"Added to global group")
| table _time host action Account_Name Group_Name SubjectUserName
| sort _time
```

## Persistence — New services (T1543.003)

```spl
index=* (EventCode=7045 OR EventCode=4697)
| table _time host Service_Name Service_File_Name Service_Account Service_Start_Type
```

Red flags: random service names, binaries in `\Temp\`, `\AppData\`, `\Users\Public\`, or `cmd /c` / `powershell` in the image path.

## Persistence — Scheduled tasks (T1053.005)

```spl
index=* (EventCode=4698 OR (EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"))
| table _time host User TaskName CommandLine
```

## Persistence — Run keys (T1547.001)

```spl
index=* EventCode=13 TargetObject IN ("*\\CurrentVersion\\Run\\*", "*\\CurrentVersion\\RunOnce\\*")
| table _time host Image TargetObject Details
```

---

## Execution — Encoded PowerShell (T1059.001)

```spl
index=* EventCode=1 Image="*\\powershell.exe"
| rex field=CommandLine "(?i)-e(nc|ncodedcommand)?\s+(?<b64>[A-Za-z0-9+/=]{20,})"
| where isnotnull(b64)
| table _time host User ParentImage CommandLine b64
```

```spl
index=* EventCode=4104
| search ScriptBlockText IN ("*DownloadString*", "*IEX*", "*FromBase64String*", "*Invoke-Mimikatz*", "*Net.WebClient*")
| table _time host ScriptBlockText
```

---

## Command & Control — Beaconing

```spl
index=* EventCode=3
| bin _time span=1m
| stats count by _time host Image DestinationIp DestinationPort
| stats count as intervals avg(count) as avg stdev(count) as sd by host Image DestinationIp DestinationPort
| where intervals > 30 AND sd < 1
| sort - intervals
```

## Exfiltration — Large outbound transfers (T1048)

```spl
index=* (sourcetype=*firewall* OR sourcetype=*proxy*)
| stats sum(bytes_out) as total_out by src_ip dest_ip dest_port
| eval MB=round(total_out/1024/1024,2)
| where MB > 50
| sort - MB
```

---

## Building a timeline for one host

```spl
index=* host="WORKSTATION-01"
| eval detail=coalesce(CommandLine, TargetObject, Service_Name, TaskName, DestinationIp)
| table _time EventCode User Image detail
| sort _time
```
