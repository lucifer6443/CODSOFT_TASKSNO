#!/usr/bin/env python3
"""
Network Packet Analyzer - CodSoft Cyber Security Internship, Task 1

Captures packets (live or from a .pcap file), extracts source/destination IP,
protocol, ports and a payload preview, and prints them as an organised table
with a summary at the end.

Use only on networks you own or have written permission to monitor.
Payloads are hidden by default so output is safe to share.
"""
import argparse
import csv
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw,
                           rdpcap, sniff, wrpcap)
except ImportError:
    sys.exit("Scapy is required. Install it with: pip install scapy")

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ")
FIELDS = ["no", "time", "protocol", "src", "src_port", "dst", "dst_port", "length", "info", "payload"]


def preview(data: bytes, show: bool, limit: int = 48) -> str:
    """Printable preview of the payload, or a placeholder when hidden."""
    if not data:
        return ""
    if not show:
        return f"[{len(data)} bytes hidden]"
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return text + ("..." if len(data) > limit else "")


def parse(pkt, number: int, show_payload: bool):
    """Turn a Scapy packet into a flat dict, or None if it has no IP/ARP layer."""
    row = dict.fromkeys(FIELDS, "")
    row["no"] = number
    row["time"] = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    row["length"] = len(pkt)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        row.update(protocol="ARP", src=arp.psrc, dst=arp.pdst,
                   info="who-has" if arp.op == 1 else "is-at" if arp.op == 2 else f"op {arp.op}")
        return row

    if pkt.haslayer(IP):
        ip = pkt[IP]
        row.update(src=ip.src, dst=ip.dst, protocol=str(ip.proto))
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        row.update(src=ip6.src, dst=ip6.dst, protocol=str(ip6.nh))
    else:
        return None

    raw = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        row.update(protocol="TCP", src_port=tcp.sport, dst_port=tcp.dport, info=f"flags={tcp.flags}")
        if raw.startswith(HTTP_METHODS):
            row["protocol"] = "HTTP"
            row["info"] = f"request {raw.split(b' ', 1)[0].decode()}"
        elif 443 in (tcp.sport, tcp.dport):
            row["protocol"] = "TLS/TCP"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        row.update(protocol="UDP", src_port=udp.sport, dst_port=udp.dport)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            row["protocol"] = "DNS"
            name = pkt[DNSQR].qname
            row["info"] = "query " + (name.decode(errors="replace") if isinstance(name, bytes) else str(name))
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        row.update(protocol="ICMP",
                   info={0: "echo-reply", 8: "echo-request"}.get(icmp.type, f"type {icmp.type}"))

    row["payload"] = preview(raw, show_payload)
    return row


def endpoint(addr, port):
    return f"{addr}:{port}" if port != "" else str(addr)


class Reporter:
    def __init__(self, csv_path=None):
        self.count = 0
        self.protocols = Counter()
        self.talkers = Counter()
        self.bytes_total = 0
        self.rows = []
        self.csv_path = csv_path
        print(f"{'No':>4}  {'Time':<12}  {'Proto':<8}  {'Source':<24}  {'Destination':<24}  {'Len':>5}  Info")
        print("-" * 110)

    def show(self, row):
        self.count += 1
        self.protocols[row["protocol"]] += 1
        self.talkers[row["src"]] += 1
        self.bytes_total += row["length"]
        self.rows.append(row)
        info = row["info"]
        print(f"{row['no']:>4}  {row['time']:<12}  {row['protocol']:<8}  "
              f"{endpoint(row['src'], row['src_port']):<24}  {endpoint(row['dst'], row['dst_port']):<24}  "
              f"{row['length']:>5}  {info}")
        if row["payload"]:
            print(f"{'':>4}  {'':<12}  payload: {row['payload']}")

    def summary(self):
        print("\n" + "=" * 40 + " SUMMARY " + "=" * 40)
        print(f"Packets analysed : {self.count}")
        print(f"Total bytes      : {self.bytes_total}")
        print("By protocol      : " + ", ".join(f"{p}={n}" for p, n in self.protocols.most_common()))
        print("Top sources      : " + ", ".join(f"{a} ({n})" for a, n in self.talkers.most_common(3)))
        if self.csv_path:
            with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=FIELDS)
                w.writeheader()
                w.writerows(self.rows)
            print(f"CSV saved to     : {self.csv_path}")


def main():
    ap = argparse.ArgumentParser(description="Network Packet Analyzer (Scapy)")
    ap.add_argument("-i", "--iface", help="interface to capture on (default: Scapy's default)")
    ap.add_argument("-c", "--count", type=int, default=20, help="packets to capture (default 20, 0 = unlimited)")
    ap.add_argument("-f", "--filter", help="BPF filter, e.g. 'tcp port 80' or 'udp port 53'")
    ap.add_argument("-r", "--read", help="analyse an existing .pcap file instead of sniffing")
    ap.add_argument("--csv", help="save results to a CSV file")
    ap.add_argument("--pcap", help="save raw packets to a .pcap file (may contain private data)")
    ap.add_argument("--show-payload", action="store_true",
                    help="show a payload preview (may reveal passwords/cookies; keep local)")
    args = ap.parse_args()

    report = Reporter(args.csv)
    state = {"n": 0}
    captured = []

    def handle(pkt):
        row = parse(pkt, state["n"] + 1, args.show_payload)
        if row:
            state["n"] += 1
            report.show(row)
            captured.append(pkt)

    try:
        if args.read:
            for pkt in rdpcap(args.read):
                handle(pkt)
        else:
            print("Capturing... press Ctrl+C to stop. Run as Administrator/root.")
            sniff(iface=args.iface, filter=args.filter, prn=handle, count=args.count, store=False)
    except PermissionError:
        sys.exit("Permission denied: run as Administrator (Windows) or with sudo (Linux/macOS).")
    except KeyboardInterrupt:
        print("\nStopped by user.")
    except Exception as exc:
        sys.exit(f"Capture failed: {exc} (is Npcap/libpcap installed?)")

    report.summary()
    if args.pcap and captured and not args.read:
        wrpcap(args.pcap, captured)
        print(f"PCAP saved to    : {args.pcap}  (do not commit this file)")


if __name__ == "__main__":
    main()
