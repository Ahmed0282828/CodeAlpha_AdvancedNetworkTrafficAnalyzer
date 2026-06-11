# Advanced Network Traffic Analyzer

## Overview

Advanced Network Traffic Analyzer is a Python-based cybersecurity tool developed using Scapy.

The application captures live network packets and analyzes important packet information such as:

- Source IP Address
- Destination IP Address
- Protocol Type (TCP, UDP, ICMP)
- Packet Size
- Payload Information
- Traffic Statistics

---

## Features

### Live Packet Capture
Captures network packets in real time.

### Protocol Detection
Identifies:

- TCP
- UDP
- ICMP

### IP Address Analysis
Displays source and destination IP addresses.

### Payload Analysis
Inspects packet payloads and identifies encrypted/binary data.

### Packet Logging
Stores captured packet information in:

packet_logs.txt

### Traffic Summary Report
Displays:

- Total Packets
- TCP Packets
- UDP Packets
- ICMP Packets

---

## Technologies Used

- Python
- Scapy
- VS Code

---

## Installation

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Run the Program

```bash
python sniffer.py
```

---

## Project Structure

```text
CodeAlpha_AdvancedNetworkTrafficAnalyzer
│
├── sniffer.py
├── packet_logs.txt
├── requirements.txt
├── README.md
│
└── screenshots
```

---

## Learning Outcomes

This project helped in understanding:

- Network Monitoring
- Packet Analysis
- TCP/IP Protocols
- Cybersecurity Fundamentals
- Python Scripting

---

## Author

Ahmed Usman MIR 
Cyber Security student!