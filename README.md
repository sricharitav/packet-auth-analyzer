# Packet & Authentication Anomaly Analyzer

A modular Python pipeline for analyzing PCAP captures and SSH authentication logs to detect port scans, brute-force login bursts, and statistical outliers—emitting CSV, Markdown, and JSON triage reports alongside advisory firewall rules.

## Overview
Built for network security coursework and lab triage, the analyzer separates ingestion, feature engineering, anomaly scoring, reporting, and unit testing into focused modules.

## Requirements

### System-Level Requirements
- **OS / Architecture**: Linux (tested on Ubuntu ARM64 in a VM with NAT networking on `enp2s0`), macOS, or Windows.
- **Python**: Python 3.11+ recommended (`scapy` supports Python 3.x; check `scikit-learn` wheel compatibility for your Python version).
- **Optional CLI / Capture Tools**: `tshark` or `tcpdump` if capturing live PCAPs; `ufw` or `iptables` only if manually reviewing/applying advisory firewall rules.
- **Privileges**: No root rights are required to parse existing `.pcap` files or auth logs; elevated privileges are only needed for live interface sniffing or applying firewall rules.

### Project-Level Requirements
- Python dependencies are listed in `requirements.txt` (`pandas`, `scikit-learn`, `scapy`, and standard-library `unittest`).
- Install via `pip` inside an isolated virtual environment (no Node.js or external package manager runtime is required).

### Build / Compilation Step
- **None (pure Python)**. No compilation or native build step is required; dependencies install via `pip` from prebuilt wheels where available.

## Project Structure
```text
packet-auth-analyzer/
├── pcaps/
│   ├── sample_traffic.pcap
│   └── live_nat.pcap          # Local captures (gitignored)
├── logs/
│   └── sample_auth.log
├── src/
│   ├── parse_pcap.py          # Extracts IP/TCP/UDP, DNS, and HTTP summary fields
│   ├── parse_logs.py          # Parses SSH Accepted/Failed events & timestamps
│   ├── features.py            # Per-IP features + 60s rolling burst metrics
│   ├── detect.py              # Threshold rules, Isolation Forest & Logistic Regression
│   ├── triage_report.py       # CLI entrypoint + CSV/MD/JSON triage outputs
│   └── test_features.py       # Unit tests for 60s burst window edge cases
├── outputs/                   # Generated reports (gitignored)
└── requirements.txt
cd ~/packet-auth-analyzer
python3 -m venv net-analyzer-venv
source net-analyzer-venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cd ~/packet-auth-analyzer/src
python triage_report.py --pcap ../pcaps/sample_traffic.pcap --log ../logs/sample_auth.log --prefix triage --plain
cd ~/packet-auth-analyzer
python -m unittest discover -s src -p "test_*.py" -v
