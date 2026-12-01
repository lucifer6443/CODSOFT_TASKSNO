# Task 1: Network Packet Analyzer

A Python command-line tool built with Scapy for examining network packets. It can capture traffic live or read an existing PCAP file, then display packet details and a traffic summary.

## Features

- Displays source and destination IP addresses, ports, protocol type, packet length, and packet information.
- Recognizes ARP, ICMP, TCP, UDP, DNS, HTTP requests, and TLS/TCP traffic.
- Shows a summary with packet counts by protocol, total bytes, and the most frequent source addresses.
- Supports capture filters, packet count limits, CSV export, and optional PCAP output.
- Hides packet payload contents by default; `--show-payload` prints a short preview that may contain private information.

## Requirements

- Python 3.8 or newer
- Scapy (listed in `requirements.txt`)
- Windows: Npcap, with the terminal started as Administrator for live capture
- Linux/macOS: libpcap and permission to capture packets (usually `sudo`)

## Install and run on Windows

1. Install Python and [Npcap](https://npcap.com/).
2. Open **Command Prompt** or **PowerShell as Administrator** and change to this folder:

   ```powershell
   cd path\to\CODSOFT_TASKSNO\task1
   ```

3. Install Scapy:

   ```powershell
   py -m pip install -r requirements.txt
   ```

4. Start a live capture (20 packets by default):

   ```powershell
   py packet_analyzer.py
   ```

   You can stop an unlimited capture with `Ctrl+C`. For example, capture 50 TCP packets:

   ```powershell
   py packet_analyzer.py --count 50 --filter "tcp"
   ```

To analyze a capture file instead of sniffing live traffic, run `py packet_analyzer.py --read input.pcap`. Optional examples include `--csv results.csv` to save a report and `--iface "Wi-Fi"` to select an interface.

## Sample output

[`sample_output.txt`](sample_output.txt) shows a packet table with timestamps, protocols, endpoints, packet lengths, and brief details, followed by totals and protocol/source summaries. It uses synthetic traffic and reserved example IP ranges, not a real network capture. Payloads are hidden by default.

## Disclaimer

Use this tool only on networks you own or have permission to monitor. Packet captures and payload previews can contain sensitive data; keep them private and do not commit them. The repository ignores `.pcap` and `.pcapng` files.
