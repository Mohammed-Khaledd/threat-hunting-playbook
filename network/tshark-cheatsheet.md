# 🌐 Network Hunting with tshark & Wireshark

## First look at a capture

```bash
# Capture summary (duration, packets, size)
capinfos capture.pcap

# Protocol hierarchy
tshark -r capture.pcap -qz io,phs

# Top talkers (IP conversations)
tshark -r capture.pcap -qz conv,ip

# TCP conversations — sort by bytes to spot exfiltration
tshark -r capture.pcap -qz conv,tcp
```

## Hunting for C2

```bash
# DNS queries — look for long / random subdomains (DNS tunneling, DGA)
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e frame.time -e ip.src -e dns.qry.name

# HTTP requests — user agents, URIs, hosts
tshark -r capture.pcap -Y http.request -T fields -e ip.src -e http.host -e http.request.uri -e http.user_agent

# TLS SNI — destination hostnames even when traffic is encrypted
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name

# Connections to uncommon ports
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && !(tcp.dstport in {80 443 53 445 139 3389 22})" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn
```

### Beaconing — connection times to one destination
```bash
tshark -r capture.pcap -Y "ip.dst == 203.0.113.10 && tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.time_relative
```
Regular intervals (e.g. every 60s ± jitter) suggest an implant beacon.

## Reconstructing a session

```bash
# List TCP streams
tshark -r capture.pcap -T fields -e tcp.stream | sort -n | uniq

# Follow a stream as ASCII / hex / raw
tshark -r capture.pcap -qz follow,tcp,ascii,5
tshark -r capture.pcap -qz follow,tcp,hex,5
tshark -r capture.pcap -qz follow,tcp,raw,5
```

For non-printable payloads (encoded/encrypted C2) use the raw output and decode it — see [`scripts/xor_c2_decoder.py`](../scripts/xor_c2_decoder.py).

## Extracting files

```bash
tshark -r capture.pcap --export-objects http,./http_objects
tshark -r capture.pcap --export-objects smb,./smb_objects
sha256sum ./http_objects/*
```

## Useful Wireshark display filters

| Goal | Filter |
|---|---|
| Traffic of one host | `ip.addr == 10.0.0.5` |
| Failed TCP connections | `tcp.flags.reset == 1` |
| HTTP POST (uploads / exfil) | `http.request.method == "POST"` |
| Large frames | `frame.len > 1400` |
| SMB file access | `smb2.cmd == 5` |
| Kerberos errors | `kerberos.error_code` |
| NTLM authentication | `ntlmssp` |
| Long DNS names | `len(dns.qry.name) > 50` |
