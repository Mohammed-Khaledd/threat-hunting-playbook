# 🧭 Hunt Methodology

Threat hunting starts from one assumption: **the attacker is already inside**. The job is to prove or disprove it with data.

## The loop

```
Threat Intel ──► Hypothesis ──► Data Collection ──► Investigation ──► Findings ──► Detections
      ▲                                                                              │
      └──────────────────────────────── Feedback ◄───────────────────────────────────┘
```

### 1. Start from intelligence
Use IOCs (hashes, IPs, domains) **and** TTPs (how the attacker behaves). IOCs change quickly; TTPs don't.

### 2. Write a testable hypothesis
A good hypothesis names **who / what / where** and is something the data can confirm or reject.

| Weak | Strong |
|---|---|
| "There might be malware." | "An attacker dumped LSASS on a workstation using a non-standard process, so Sysmon Event ID 10 will show unusual access to `lsass.exe`." |
| "Check for persistence." | "The attacker created a new local account and added it to Administrators — Event IDs 4720 and 4732 will appear close together." |

### 3. Pick the data source

| Behavior | Best source |
|---|---|
| Process execution | Sysmon 1, Security 4688 |
| Credential access | Sysmon 10, Security 4624/4625/4648 |
| Account changes | Security 4720, 4722, 4724, 4728, 4732 |
| Services | System 7045, Security 4697 |
| Scheduled tasks | Security 4698, Task Scheduler logs |
| Network | Sysmon 3, firewall/proxy, PCAP |
| PowerShell | 4103, 4104 |

### 4. Investigate and pivot
From the first hit, pivot on every field: host, user, process, parent process, command line, hash, destination IP. Build a **timeline** as you go.

### 5. Record findings
For each finding: timestamp, host, user, evidence, ATT&CK technique.

### 6. Turn the hunt into detections
Every successful hunt should end with a rule (SPL alert, Elastic rule, Sigma) so the same behavior is caught automatically next time.

### 7. Propose defenses
| Technique | Defense |
|---|---|
| LSASS dumping | Credential Guard, LSA protection (RunAsPPL), ASR rule for LSASS |
| Pass-the-Hash | LAPS, disable NTLM where possible, tiered admin model |
| New accounts / services | Alert on 4720 / 7045, restrict admin rights |
| Encoded C2 | Egress filtering, TLS inspection, beaconing detection |
| Exfiltration | DLP, egress monitoring, alerting on large outbound transfers |
