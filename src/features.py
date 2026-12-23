import pandas as pd

FEATURE_COLS = [
    "pkt_count",
    "unique_dports",
    "max_dports_60s",
    "unique_dst_ips",
    "syn_count",
    "dns_query_count",
    "http_port_pkts",
    "failed_logins",
    "max_failed_60s",
    "distinct_failed_users",
    "accepted_logins",
]


def _peak_failed_in_window(failed_group: pd.DataFrame, window: str = "60s") -> int:
    valid = failed_group.dropna(subset=["event_time"]).sort_values("event_time")
    if valid.empty:
        return 0
    rolling_counts = valid.set_index("event_time")["line_no"].rolling(window).count()
    return int(rolling_counts.max())


def _peak_unique_dports_in_window(pkt_group: pd.DataFrame, window_seconds: float = 60.0) -> int:
    valid = pkt_group.dropna(subset=["timestamp", "dport"]).sort_values("timestamp")
    if valid.empty:
        return 0

    timestamps = valid["timestamp"].to_numpy(dtype=float)
    dports = valid["dport"].to_numpy(dtype=int)
    max_ports = 0
    left = 0

    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] > window_seconds:
            left += 1
        window_unique = len(set(dports[left : right + 1]))
        if window_unique > max_ports:
            max_ports = window_unique

    return int(max_ports)


def build_ip_feature_table(pkt_df: pd.DataFrame, auth_df: pd.DataFrame) -> pd.DataFrame:
    if not pkt_df.empty:
        net_features = (
            pkt_df.groupby("src_ip")
            .agg(
                pkt_count=("pkt_id", "count"),
                unique_dports=("dport", "nunique"),
                unique_dst_ips=("dst_ip", "nunique"),
                syn_count=("tcp_flags", lambda s: int(s.astype(str).str.contains("S").sum())),
                dns_query_count=("dns_qname", lambda s: int((s.astype(str).str.len() > 0).sum())),
                http_port_pkts=("is_http_port", "sum"),
            )
            .reset_index()
        )
        port_burst_df = (
            pkt_df.groupby("src_ip", group_keys=False)
            .apply(lambda g: _peak_unique_dports_in_window(g, window_seconds=60.0), include_groups=False)
            .rename("max_dports_60s")
            .reset_index()
        )
        net_features = pd.merge(net_features, port_burst_df, on="src_ip", how="left")
    else:
        net_features = pd.DataFrame(
            columns=[
                "src_ip",
                "pkt_count",
                "unique_dports",
                "max_dports_60s",
                "unique_dst_ips",
                "syn_count",
                "dns_query_count",
                "http_port_pkts",
            ]
        )

    if not auth_df.empty:
        failed_df = auth_df[auth_df["status"] == "Failed"]
        accepted_df = auth_df[auth_df["status"] == "Accepted"]

        if not failed_df.empty:
            failed_agg = (
                failed_df.groupby("src_ip")
                .agg(
                    failed_logins=("line_no", "count"),
                    distinct_failed_users=("user", "nunique"),
                )
                .reset_index()
            )
            burst_series = (
                failed_df.groupby("src_ip", group_keys=False)
                .apply(lambda g: _peak_failed_in_window(g, window="60s"), include_groups=False)
                .rename("max_failed_60s")
                .reset_index()
            )
            failed_agg = pd.merge(failed_agg, burst_series, on="src_ip", how="left")
        else:
            failed_agg = pd.DataFrame(
                columns=["src_ip", "failed_logins", "max_failed_60s", "distinct_failed_users"]
            )

        accepted_agg = (
            accepted_df.groupby("src_ip")
            .agg(accepted_logins=("line_no", "count"))
            .reset_index()
        )
        auth_features = pd.merge(failed_agg, accepted_agg, on="src_ip", how="outer")
    else:
        auth_features = pd.DataFrame(
            columns=[
                "src_ip",
                "failed_logins",
                "max_failed_60s",
                "distinct_failed_users",
                "accepted_logins",
            ]
        )

    features = pd.merge(net_features, auth_features, on="src_ip", how="outer").fillna(0)
    for col in FEATURE_COLS:
        features[col] = features[col].astype(int)

    return features
