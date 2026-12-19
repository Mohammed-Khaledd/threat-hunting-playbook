#!/usr/bin/env python3
"""
xor_c2_decoder.py - Extract a TCP stream from a PCAP and decode XOR-encoded C2 traffic.

Uses tshark to pull the raw payload of each direction of a TCP stream, then
XOR-decodes it with a known key or brute-forces a single-byte key, ranking
candidates by how much of the output is readable text.

Usage:
    python3 xor_c2_decoder.py capture.pcap --stream 5 --bruteforce
    python3 xor_c2_decoder.py capture.pcap --stream 5 --key 0x5a
    python3 xor_c2_decoder.py capture.pcap --stream 5 --key "secret"

Requires: tshark on PATH, Python 3.9+
"""

import argparse
import shutil
import string
import subprocess
import sys

PRINTABLE = set(bytes(string.printable, "ascii"))
COMMON = set(bytes(string.ascii_letters + string.digits + " ", "ascii"))


def extract_stream(pcap: str, stream: int) -> list[tuple[str, bytes]]:
    """Return [(direction, payload_bytes), ...] for one TCP stream using tshark raw follow."""
    cmd = ["tshark", "-r", pcap, "-qz", f"follow,tcp,raw,{stream}"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

    chunks = []
    for line in out.splitlines():
        line = line.rstrip()
        if not line or line.startswith(("=", "Follow:", "Filter:", "Node ")):
            continue
        # tshark indents server->client data with a tab
        direction = "server->client" if line.startswith("\t") else "client->server"
        hexdata = line.strip()
        try:
            chunks.append((direction, bytes.fromhex(hexdata)))
        except ValueError:
            continue
    return chunks


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(b in PRINTABLE for b in data) / len(data)


def score(data: bytes) -> float:
    """Readability score: printable ratio plus a bonus for letters, digits and spaces."""
    if not data:
        return 0.0
    return printable_ratio(data) + sum(b in COMMON for b in data) / len(data)


def parse_key(value: str) -> bytes:
    if value.lower().startswith("0x"):
        return bytes([int(value, 16)])
    if value.isdigit():
        return bytes([int(value)])
    return value.encode()


def main() -> None:
    parser = argparse.ArgumentParser(description="Decode XOR-encoded C2 traffic from a PCAP TCP stream.")
    parser.add_argument("pcap", help="Path to the capture file")
    parser.add_argument("--stream", type=int, required=True, help="TCP stream index (tcp.stream)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--key", help="XOR key: 0x5a, 90, or a string like 'secret'")
    group.add_argument("--bruteforce", action="store_true", help="Try every single-byte key")
    parser.add_argument("--top", type=int, default=3, help="Candidates to show when brute forcing")
    args = parser.parse_args()

    if not shutil.which("tshark"):
        sys.exit("[!] tshark not found on PATH")

    chunks = extract_stream(args.pcap, args.stream)
    if not chunks:
        sys.exit(f"[!] No payload found in TCP stream {args.stream}")

    blob = b"".join(data for _, data in chunks)
    print(f"[+] Stream {args.stream}: {len(chunks)} segments, {len(blob)} bytes")

    if args.key:
        key = parse_key(args.key)
        for direction, data in chunks:
            print(f"\n--- {direction} ---")
            print(xor(data, key).decode("utf-8", errors="replace"))
        return

    ranked = sorted(
        ((score(xor(blob, bytes([k]))), k) for k in range(1, 256)),
        reverse=True,
    )
    for _, k in ranked[: args.top]:
        ratio = printable_ratio(xor(blob, bytes([k])))
        print(f"\n=== key 0x{k:02x} ({ratio:.0%} printable) ===")
        for direction, data in chunks:
            print(f"--- {direction} ---")
            print(xor(data, bytes([k])).decode("utf-8", errors="replace")[:500])


if __name__ == "__main__":
    main()
