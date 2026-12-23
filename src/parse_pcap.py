from pathlib import Path
import pandas as pd
from scapy.all import DNS, IP, TCP, UDP, rdpcap


def parse_pcap_to_df(pcap_path: Path) -> pd.DataFrame:
    if not pcap_path.exists():
        print(f"Warning: PCAP file not found at {pcap_path}; returning empty packet DataFrame.")
        return pd.DataFrame(
            columns=[
                "pkt_id",
                "timestamp",
                "pkt_time",
                "src_ip",
                "dst_ip",
                "proto",
                "sport",
                "dport",
                "tcp_flags",
                "dns_qname",
                "is_http_port",
            ]
        )

    packets = rdpcap(str(pcap_path))
    rows = []
    for idx, pkt in enumerate(packets):
        if IP in pkt:
            tcp_layer = pkt[TCP] if TCP in pkt else None
            udp_layer = pkt[UDP] if UDP in pkt else None
            sport = int(tcp_layer.sport) if tcp_layer else (int(udp_layer.sport) if udp_layer else None)
            dport = int(tcp_layer.dport) if tcp_layer else (int(udp_layer.dport) if udp_layer else None)
            dns_qname = ""
            if DNS in pkt and pkt[DNS].qr == 0 and pkt[DNS].qd is not None:
                qname = pkt[DNS].qd.qname
                dns_qname = (
                    qname.decode("utf-8", errors="ignore").rstrip(".")
                    if isinstance(qname, bytes)
                    else str(qname).rstrip(".")
                )

            ts = float(pkt.time)
            rows.append(
                {
                    "pkt_id": idx,
                    "timestamp": ts,
                    "pkt_time": pd.to_datetime(ts, unit="s", errors="coerce"),
                    "src_ip": pkt[IP].src,
                    "dst_ip": pkt[IP].dst,
                    "proto": int(pkt[IP].proto),
                    "sport": sport,
                    "dport": dport,
                    "tcp_flags": str(tcp_layer.flags) if tcp_layer else "",
                    "dns_qname": dns_qname,
                    "is_http_port": int(dport in {80, 443, 8080, 8443}),
                }
            )
    return pd.DataFrame(rows)
