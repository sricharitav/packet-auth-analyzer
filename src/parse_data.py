from pathlib import Path
import re
import pandas as pd
from scapy.all import IP, TCP, rdpcap

base_dir = Path(__file__).resolve().parent.parent
pcap_path = base_dir / "pcaps" / "sample_traffic.pcap"
log_path = base_dir / "logs" / "sample_auth.log"

AUTH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)


def parse_pcap_to_df(path: Path) -> pd.DataFrame:
    packets = rdpcap(str(path))
    rows = []
    for idx, pkt in enumerate(packets):
        if IP in pkt:
            tcp_layer = pkt[TCP] if TCP in pkt else None
            rows.append(
                {
                    "pkt_id": idx,
                    "timestamp": float(pkt.time),
                    "src_ip": pkt[IP].src,
                    "dst_ip": pkt[IP].dst,
                    "proto": int(pkt[IP].proto),
                    "sport": int(tcp_layer.sport) if tcp_layer else None,
                    "dport": int(tcp_layer.dport) if tcp_layer else None,
                    "tcp_flags": str(tcp_layer.flags) if tcp_layer else "",
                }
            )
    return pd.DataFrame(rows)


def parse_auth_log_to_df(path: Path) -> pd.DataFrame:
    rows = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = AUTH_PATTERN.match(raw_line.strip())
        if match:
            data = match.groupdict()
            data["line_no"] = line_no
            data["src_port"] = int(data["src_port"])
            rows.append(data)
    return pd.DataFrame(rows)


if __name__ == "__main__":
    pkt_df = parse_pcap_to_df(pcap_path)
    auth_df = parse_auth_log_to_df(log_path)

    print("=== Packet DataFrame Summary ===")
    print("Rows:", len(pkt_df), "| Unique source IPs:", pkt_df["src_ip"].nunique())
    print(
        pkt_df.groupby("src_ip")
        .agg(pkt_count=("pkt_id", "count"), unique_dports=("dport", "nunique"))
        .reset_index()
    )

    print("\n=== Auth Log DataFrame Summary ===")
    print("Rows:", len(auth_df))
    print(
        auth_df.groupby(["src_ip", "status"])
        .agg(attempts=("line_no", "count"), unique_users=("user", "nunique"))
        .reset_index()
    )
