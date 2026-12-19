# 🎯 Threat Hunting Playbook

A practical, hypothesis-driven threat hunting playbook for SOC analysts and threat hunters — ready-to-use **Splunk SPL**, **Elastic KQL/EQL** queries, **tshark/Wireshark** network hunting commands, and a **Python C2 decoder**, all mapped to **MITRE ATT&CK**.

Built from hands-on practice while preparing for and earning the **eCTHP (Certified Threat Hunting Professional)** and **eCIR (Certified Incident Responder)** certifications.

> ⚠️ This repo contains generic techniques and queries only — no exam content, lab data or answers.

---

## 📁 Structure

| Folder | What's inside |
|---|---|
| [`methodology/`](methodology/hunt-methodology.md) | How to build a hunt hypothesis and run a hunt end to end |
| [`splunk/`](splunk/hunting-queries.md) | SPL queries for Windows / Sysmon hunting |
| [`elastic/`](elastic/kql-eql-queries.md) | KQL & EQL queries for Kibana / Elastic Security |
| [`network/`](network/tshark-cheatsheet.md) | tshark & Wireshark commands for network hunting |
| [`scripts/`](scripts/xor_c2_decoder.py) | Python tool to extract and XOR-decode C2 traffic from a PCAP |

---

## 🗺️ ATT&CK Coverage

| Tactic | Technique | Splunk | Elastic | Network |
|---|---|:-:|:-:|:-:|
| Credential Access | T1003.001 – LSASS Memory | ✅ | ✅ | |
| Lateral Movement | T1550.002 – Pass the Hash | ✅ | ✅ | |
| Persistence | T1136 – Create Account | ✅ | ✅ | |
| Persistence | T1543.003 – Windows Service | ✅ | ✅ | |
| Persistence | T1053.005 – Scheduled Task | ✅ | ✅ | |
| Persistence | T1547.001 – Registry Run Keys | ✅ | ✅ | |
| Execution | T1059.001 – PowerShell | ✅ | ✅ | |
| Command & Control | T1071 / T1132 – Encoded C2 | | | ✅ |
| Exfiltration | T1041 / T1048 – Exfiltration | ✅ | | ✅ |

---

## 🚀 Quick Start

```bash
# Decode XOR-encoded C2 traffic from TCP stream 5 of a capture, single-byte key brute force
python3 scripts/xor_c2_decoder.py capture.pcap --stream 5 --bruteforce

# Decode with a known key
python3 scripts/xor_c2_decoder.py capture.pcap --stream 5 --key 0x5a
```

Requires `tshark` on your PATH and Python 3.9+.

---

## 💡 Tips that save hours

- **Splunk:** set the time picker to **All time** when hunting historical data — most "no results" are a time range problem.
- **Elastic:** widen the date range in Discover to cover the full incident window before trusting an empty result.
- **Splunk `rex` is case-sensitive** — prefix the pattern with `(?i)` when matching command lines.
- Always pivot: **host → user → process → parent → network**. One IOC usually leads to the next.

---

## 👤 Author

**Mohamed Khaled** — SOC Analyst · eCTHP · eCIR
[LinkedIn](https://www.linkedin.com/in/mohamedkhaled808) · [TryHackMe](https://tryhackme.com/p/MohamedKhaled808)
