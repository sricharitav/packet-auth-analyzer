import argparse
import json
from pathlib import Path
import pandas as pd

from detect import score_anomalies
from features import build_ip_feature_table
from parse_logs import parse_auth_log_to_df
from parse_pcap import parse_pcap_to_df

base_dir = Path(__file__).resolve().parent.parent
default_pcap = base_dir / "pcaps" / "sample_traffic.pcap"
default_log = base_dir / "logs" / "sample_auth.log"
output_dir = base_dir / "outputs"
output_dir.mkdir(parents=True, exist_ok=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run modular packet and auth log anomaly detection and write triage reports."
    )
    parser.add_argument("--pcap", type=Path, default=default_pcap, help="Input PCAP file path")
    parser.add_argument("--log", type=Path, default=default_log, help="Input auth log file path")
    parser.add_argument("--prefix", type=str, default="triage", help="Output filename prefix")
    parser.add_argument("--plain", action="store_true", help="Print wide unwrapped table and plain-text summary")
    return parser.parse_args()


def print_clean_terminal_output(ranked_df: pd.DataFrame, md_path: Path) -> None:
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 200)
    cols = [
        "src_ip",
        "pkt_count",
        "unique_dports",
        "max_dports_60s",
        "failed_logins",
        "max_failed_60s",
        "anomaly_score",
        "logreg_prob",
        "triage_reason",
    ]
    available = [c for c in cols if c in ranked_df.columns]
    print("=== Clean Triage Table ===")
    print(ranked_df[available].to_string(index=False))
    print("\n=== Clean Summary ===")
    for raw_line in md_path.read_text(encoding="utf-8").splitlines():
        clean_line = raw_line.replace("**", "").replace("`", "")
        print(clean_line)


def write_triage_reports(
    ranked_df: pd.DataFrame,
    pcap_file: Path,
    log_file: Path,
    csv_path: Path,
    md_path: Path,
    json_path: Path,
) -> None:
    export_df = ranked_df.copy()
    export_df["firewall_rules_str"] = export_df["firewall_rules"].apply(lambda r: " ; ".join(r))
    export_df.to_csv(csv_path, index=False)

    flagged = ranked_df[ranked_df["triage_reason"] != "NORMAL"]
    lines = [
        "# Network Packet & Authentication Triage Summary",
        "",
        f"- **PCAP Input:** `{pcap_file}`",
        f"- **Auth Log Input:** `{log_file}`",
        f"- **Total Source IPs Evaluated:** {len(ranked_df)}",
        f"- **Flagged Source IPs:** {len(flagged)}",
        "",
        "## Flagged Activity Details",
    ]

    if flagged.empty:
        lines.append("- No port scan, brute-force, or ML outlier activity detected.")
    else:
        for _, row in flagged.iterrows():
            lines.append(
                f"- **{row['src_ip']}** — `{row['triage_reason']}` | "
                f"Packets: {row['pkt_count']}, Unique Dports: {row['unique_dports']}, "
                f"Failed Logins: {row['failed_logins']} (users: {row['distinct_failed_users']}), "
                f"IsoScore: {row['anomaly_score']}, LogRegProb: {row['logreg_prob']}"
            )
            if row["firewall_rules"]:
                lines.append("  - Suggested Firewall Rules (review before applying):")
                for rule in row["firewall_rules"]:
                    lines.append(f"    - `{rule}`")

    lines.extend(
        [
            "",
            "## Recommended Next Checks",
            "- Inspect source IPs flagged for `PORT_SCAN` in Wireshark or `tshark` to verify whether scanning was authorized internal testing or external probing.",
            "- Check the authentication log for any subsequent `Accepted` logins from `BRUTE_FORCE` source IPs and verify SSH key-only or rate-limiting controls.",
            "- Review suggested firewall rules before applying them so active SSH or management access is not disrupted.",
        ]
    )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    payload = {
        "pcap_input": str(pcap_file),
        "log_input": str(log_file),
        "total_ips_evaluated": int(len(ranked_df)),
        "flagged_ip_count": int(len(flagged)),
        "findings": ranked_df.to_dict(orient="records"),
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    args = parse_args()
    pkt_df = parse_pcap_to_df(args.pcap)
    auth_df = parse_auth_log_to_df(args.log)
    features_df = build_ip_feature_table(pkt_df, auth_df)
    ranked_df = score_anomalies(features_df)

    csv_out = output_dir / f"{args.prefix}_findings.csv"
    md_out = output_dir / f"{args.prefix}_summary.md"
    json_out = output_dir / f"{args.prefix}_report.json"
    write_triage_reports(ranked_df, args.pcap, args.log, csv_out, md_out, json_out)

    if args.plain:
        print_clean_terminal_output(ranked_df, md_out)
    else:
        print(
            ranked_df[
                [
                    "src_ip",
                    "pkt_count",
                    "unique_dports",
                    "failed_logins",
                    "anomaly_score",
                    "logreg_prob",
                    "triage_reason",
                ]
            ].to_string(index=False)
        )
