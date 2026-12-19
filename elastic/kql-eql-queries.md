# 🔍 Elastic Hunting Queries (KQL / EQL)

Field names follow **ECS** (Winlogbeat / Elastic Agent). Widen the time range in Discover before trusting an empty result.

---

## KQL (Discover)

### LSASS access — T1003.001
```kql
event.code : "10" and winlog.event_data.TargetImage : *lsass.exe
  and not process.executable : (*MsMpEng.exe or *wininit.exe or *csrss.exe)
```

### Credential dumping tools
```kql
process.command_line : (*mimikatz* or *sekurlsa* or *lsadump* or *comsvcs.dll*MiniDump* or *procdump*lsass*)
```

### Pass-the-Hash — T1550.002
```kql
event.code : "4624" and winlog.event_data.LogonType : "9" and winlog.event_data.LogonProcessName : "seclogo"
```

### New local account + admin group — T1136
```kql
event.code : ("4720" or "4732" or "4728")
```

### New service — T1543.003
```kql
event.code : ("7045" or "4697")
```

### Scheduled task creation — T1053.005
```kql
event.code : "4698" or (process.name : "schtasks.exe" and process.command_line : *create*)
```

### Run key modification — T1547.001
```kql
event.code : "13" and registry.path : (*CurrentVersion\\Run* or *CurrentVersion\\RunOnce*)
```

### Encoded PowerShell — T1059.001
```kql
process.name : "powershell.exe" and process.command_line : (*-enc* or *-EncodedCommand* or *FromBase64String*)
```

---

## EQL (Elastic Security → Timelines / Rules)

### Office app spawning a shell
```eql
process where event.type == "start" and
  process.parent.name in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe") and
  process.name in ("cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe", "rundll32.exe")
```

### Account created, then added to Administrators within 5 minutes
```eql
sequence by winlog.event_data.TargetSid with maxspan=5m
  [iam where event.code == "4720"]
  [iam where event.code == "4732"]
```

### Executable dropped in a temp/user folder, then executed
```eql
sequence by host.id, file.path with maxspan=10m
  [file where event.type == "creation" and file.extension == "exe" and
     file.path : ("?:\\Users\\*\\AppData\\*", "?:\\Windows\\Temp\\*", "?:\\Users\\Public\\*")]
  [process where event.type == "start"] by process.executable
```

### Process making network connections soon after starting
```eql
sequence by process.entity_id with maxspan=1m
  [process where event.type == "start" and process.parent.name == "powershell.exe"]
  [network where destination.ip != null and not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
```
