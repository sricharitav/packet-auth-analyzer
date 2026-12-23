import argparse
import json
from pathlib import Path
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from parse_data import parse_auth_log_to_df, parse_pcap_to_df

base_dir = Path(__file__).resolve().parent.parent
default_pcap = base_dir / "pcaps" / "sample_traffic.pcap"
default_log = base_dir / "logs" / "sample_auth.log"
output_dir = base_dir / "outputs"
output_dir.mkdir(parents=True, exist_ok=True)

PORT_SCAN_PORT_THRESHOLD = 10
BRUTE_FORCE_FAIL_THRESHOLD = 4
FEATURE_COLS = [
    "pkt_count",
    "unique_dports",
    "unique_dst_ips",
    "syn_count",
    "failed_logins",
    "distinct_failed_users",
    "accepted_logins",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect port scans and brute-force logins from PCAP and auth log inputs."
    )
    parser.add_argument(
        "--pcap",
        type=Path,
        default=default_pcap,
        help=f"Path to input PCAP file (default: {default_pcap})",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=default_log,
        help=f"Path to input auth log file (default: {default_log})",
    )
    parser.add_argument(
        "--prefix",
        type=str,
        default="triage",
        help="Output filename prefix inside outputs/ (default: triage)",
    )
    return parser.parse_args()


def load_pcap_safe(pcap_file: Path) -> pd.DataFrame:
    if not pcap_file.exists():
        print(f"Warning: PCAP file not found at {pcap_file}; continuing with empty packet DataFrame.")
        return pd.DataFrame(
            columns=["pkt_id", "timestamp", "src_ip", "dst_ip", "proto", "sport", "dport", "tcp_flags"]
        )
    return parse_pcap_to_df(pcap_file)


def load_log_safe(log_file: Path) -> pd.DataFrame:
    if not log_file.exists():
        print(f"Warning: Log file not found at {log_file}; continuing with empty auth DataFrame.")
        return pd.DataFrame(
            columns=["timestamp", "status", "method", "user", "src_ip", "src_port", "line_no"]
        )
    return parse_auth_log_to_df(log_file)


def build_ip_feature_table(pkt_df: pd.DataFrame, auth_df: pd.DataFrame) -> pd.DataFrame:
    if not pkt_df.empty:
        net_features = (
            pkt_df.groupby("src_ip")
            .agg(
                pkt_count=("pkt_id", "count"),
                unique_dports=("dport", "nunique"),
                unique_dst_ips=("dst_ip", "nunique"),
                syn_count=("tcp_flags", lambda s: int(s.astype(str).str.contains("S").sum())),
            )
            .reset_index()
        )
    else:
        net_features = pd.DataFrame(
            columns=["src_ip", "pkt_count", "unique_dports", "unique_dst_ips", "syn_count"]
        )

    if not auth_df.empty:
        failed_df = auth_df[auth_df["status"] == "Failed"]
        accepted_df = auth_df[auth_df["status"] == "Accepted"]

        failed_agg = (
            failed_df.groupby("src_ip")
            .agg(
                failed_logins=("line_no", "count"),
                distinct_failed_users=("user", "nunique"),
            )
            .reset_index()
        )
        accepted_agg = (
            accepted_df.groupby("src_ip")
            .agg(accepted_logins=("line_no", "count"))
            .reset_index()
        )
        auth_features = pd.merge(failed_agg, accepted_agg, on="src_ip", how="outer")
    else:
        auth_features = pd.DataFrame(
            columns=["src_ip", "failed_logins", "distinct_failed_users", "accepted_logins"]
        )

    features = pd.merge(net_features, auth_features, on="src_ip", how="outer").fillna(0)
    for col in FEATURE_COLS:
        features[col] = features[col].astype(int)

    return features


def build_firewall_rules(src_ip: str, port_scan: bool, brute_force: bool) -> list[str]:
    if not (port_scan or brute_force):
        return []
    rules = [
        f"sudo ufw deny from {src_ip} to any",
        f"sudo iptables -A INPUT -s {src_ip} -j DROP",
    ]
    if brute_force and not port_scan:
        rules.append(f"sudo ufw deny from {src_ip} to any port 22 proto tcp")
    return rules


def score_anomalies(features: pd.DataFrame) -> pd.DataFrame:
    df = features.copy()
    if df.empty:
        df["ml_anomaly"] = pd.Series(dtype=bool)
        df["anomaly_score"] = pd.Series(dtype=float)
        df["logreg_prob"] = pd.Series(dtype=float)
        df["port_scan_alert"] = pd.Series(dtype=bool)
        df["brute_force_alert"] = pd.Series(dtype=bool)
        df["triage_reason"] = pd.Series(dtype=str)
        df["risk_priority"] = pd.Series(dtype=int)
        df["firewall_rules"] = pd.Series(dtype=object)
        return df

    df["port_scan_alert"] = df["unique_dports"] >= PORT_SCAN_PORT_THRESHOLD
    df["brute_force_alert"] = df["failed_logins"] >= BRUTE_FORCE_FAIL_THRESHOLD

    if len(df) >= 3:
        iso_model = IsolationForest(contamination=0.25, random_state=42)
        preds = iso_model.fit_predict(df[FEATURE_COLS])
        scores = iso_model.decision_function(df[FEATURE_COLS])
        df["ml_anomaly"] = preds == -1
        df["anomaly_score"] = scores.round(4)
    else:
        df["ml_anomaly"] = False
        df["anomaly_score"] = 0.0

    # Starter baseline fit on rule-derived high-risk labels when both classes exist
    rule_target = (df["port_scan_alert"] | df["brute_force_alert"]).astype(int)
    if rule_target.nunique() == 2 and len(df) >= 3:
        scaler = StandardScaler()
        x_scaled = scaler.fit_transform(df[FEATURE_COLS])
        clf = LogisticRegression(random_state=42, max_iter=500)
        clf.fit(x_scaled, rule_target)
        df["logreg_prob"] = clf.predict_proba(x_scaled)[:, 1].round(4)
    else:
        df["logreg_prob"] = rule_target.astype(float)

    def reasons(row: pd.Series) -> str:
        tags = []
        if row["port_scan_alert"]:
            tags.append(f"PORT_SCAN({row['unique_dports']} ports)")
        if row["brute_force_alert"]:
            tags.append(f"BRUTE_FORCE({row['failed_logins']} fails)")
        if row["ml_anomaly"]:
            tags.append("ML_OUTLIER")
        return ", ".join(tags) if tags else "NORMAL"

    df["triage_reason"] = df.apply(reasons, axis=1)
    df["risk_priority"] = (
        df["port_scan_alert"].astype(int) * 2
        + df["brute_force_alert"].astype(int) * 2
        + df["ml_anomaly"].astype(int)
    )
    df["firewall_rules"] = df.apply(
        lambda r: build_firewall_rules(r["src_ip"], r["port_scan_alert"], r["brute_force_alert"]),
        axis=1,
    )

    return df.sort_values(
        by=["risk_priority", "logreg_prob", "failed_logins", "unique_dports", "anomaly_score"],
        ascending=[False, False, False, False, True],
    ).reset_index(drop=True)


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
            "- Check the authentication log for any subsequent `Accepted` logins from `BRUTE_FORCE` source IPs and confirm SSH key-only or rate-limiting controls.",
            "- Always verify suggested firewall commands against active SSH/management sessions before running them on a host.",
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
    pkt_df = load_pcap_safe(args.pcap)
    auth_df = load_log_safe(args.log)

    features_df = build_ip_feature_table(pkt_df, auth_df)
    ranked_df = score_anomalies(features_df)

    csv_out = output_dir / f"{args.prefix}_findings.csv"
    md_out = output_dir / f"{args.prefix}_summary.md"
    json_out = output_dir / f"{args.prefix}_report.json"
    write_triage_reports(ranked_df, args.pcap, args.log, csv_out, md_out, json_out)

    print("=== Ranked IP Triage Table ===")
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
    print(f"\nSaved CSV report to: {csv_out}")
    print(f"Saved Markdown report to: {md_out}")
    print(f"Saved JSON report to: {json_out}")
