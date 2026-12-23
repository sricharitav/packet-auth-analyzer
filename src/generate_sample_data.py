from pathlib import Path
from scapy.all import Ether, IP, TCP, wrpcap

base_dir = Path(__file__).resolve().parent.parent
pcap_path = base_dir / "pcaps" / "sample_traffic.pcap"
log_path = base_dir / "logs" / "sample_auth.log"

packets = []

# Normal outbound HTTP/HTTPS traffic
for port in [80, 443, 80, 443]:
    pkt = (
        Ether(src="52:54:00:12:34:56", dst="52:54:00:65:43:21")
        / IP(src="192.168.2.128", dst="93.184.216.34")
        / TCP(sport=51500 + port, dport=port, flags="S")
    )
    packets.append(pkt)

# Simulated TCP SYN port scan from a single source IP
scanner_ip = "198.51.100.42"
target_ip = "192.168.2.128"
for dport in range(20, 65):
    pkt = (
        Ether(src="00:0c:29:aa:bb:cc", dst="52:54:00:12:34:56")
        / IP(src=scanner_ip, dst=target_ip)
        / TCP(sport=44000 + dport, dport=dport, flags="S")
    )
    packets.append(pkt)

wrpcap(str(pcap_path), packets)

log_lines = [
    "Dec 16 12:01:02 ubuntu-vm sshd[1101]: Accepted publickey for cherry from 192.168.2.10 port 52110 ssh2",
    "Dec 16 12:03:15 ubuntu-vm sshd[1108]: Accepted password for admin from 192.168.2.15 port 52188 ssh2",
    "Dec 16 12:05:01 ubuntu-vm sshd[1201]: Failed password for invalid user admin from 203.0.113.77 port 41001 ssh2",
    "Dec 16 12:05:02 ubuntu-vm sshd[1202]: Failed password for invalid user root from 203.0.113.77 port 41002 ssh2",
    "Dec 16 12:05:03 ubuntu-vm sshd[1203]: Failed password for invalid user ubuntu from 203.0.113.77 port 41003 ssh2",
    "Dec 16 12:05:04 ubuntu-vm sshd[1204]: Failed password for invalid user test from 203.0.113.77 port 41004 ssh2",
    "Dec 16 12:05:05 ubuntu-vm sshd[1205]: Failed password for invalid user admin from 203.0.113.77 port 41005 ssh2",
    "Dec 16 12:05:06 ubuntu-vm sshd[1206]: Failed password for invalid user guest from 203.0.113.77 port 41006 ssh2",
    "Dec 16 12:08:40 ubuntu-vm sshd[1250]: Accepted publickey for cherry from 192.168.2.10 port 52490 ssh2",
]

log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
print(f"Wrote {len(packets)} packets to {pcap_path}")
print(f"Wrote {len(log_lines)} log lines to {log_path}")
