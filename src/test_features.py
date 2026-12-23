import unittest
import pandas as pd

from features import (
    _peak_failed_in_window,
    _peak_unique_dports_in_window,
    build_ip_feature_table,
)


class TestBurstWindows(unittest.TestCase):
    def test_peak_failed_empty_returns_zero(self) -> None:
        empty_df = pd.DataFrame(columns=["event_time", "line_no"])
        self.assertEqual(_peak_failed_in_window(empty_df, window="60s"), 0)

    def test_peak_failed_boundary_59s_vs_61s(self) -> None:
        base = pd.Timestamp("2026-12-18 10:00:00")
        within_window = pd.DataFrame(
            {
                "event_time": [
                    base,
                    base + pd.Timedelta(seconds=20),
                    base + pd.Timedelta(seconds=59),
                ],
                "line_no": [1, 2, 3],
            }
        )
        self.assertEqual(_peak_failed_in_window(within_window, window="60s"), 3)

        outside_window = pd.DataFrame(
            {
                "event_time": [
                    base,
                    base + pd.Timedelta(seconds=61),
                ],
                "line_no": [1, 2],
            }
        )
        self.assertEqual(_peak_failed_in_window(outside_window, window="60s"), 1)

    def test_peak_unique_dports_empty_and_duplicates(self) -> None:
        empty_pkts = pd.DataFrame(columns=["timestamp", "dport"])
        self.assertEqual(_peak_unique_dports_in_window(empty_pkts, window_seconds=60.0), 0)

        # Repeated probes to ports 22 and 80 within 10s should count as 2 unique ports
        dup_pkts = pd.DataFrame(
            {
                "timestamp": [1000.0, 1002.0, 1005.0, 1009.0],
                "dport": [22, 80, 22, 80],
            }
        )
        self.assertEqual(_peak_unique_dports_in_window(dup_pkts, window_seconds=60.0), 2)

    def test_peak_unique_dports_60s_window_cutoff(self) -> None:
        pkts = pd.DataFrame(
            {
                "timestamp": [1000.0, 1050.0, 1060.0, 1070.0],
                "dport": [21, 22, 23, 80],
            }
        )
        # At t=1070.0, 1070.0 - 1000.0 = 70s (> 60s), so port 21 drops out;
        # [1010.0, 1070.0, 1071.0] has 3 unique ports (22, 23, 80).
        self.assertEqual(_peak_unique_dports_in_window(pkts, window_seconds=60.0), 3)

    def test_build_ip_feature_table_merges_burst_metrics(self) -> None:
        pkt_df = pd.DataFrame(
            {
                "pkt_id": [0, 1, 2],
                "timestamp": [100.0, 105.0, 110.0],
                "src_ip": ["198.51.100.10"] * 3,
                "dst_ip": ["192.168.2.128"] * 3,
                "dport": [22, 80, 443],
                "tcp_flags": ["S", "S", "S"],
                "dns_qname": ["", "", ""],
                "is_http_port": [0, 1, 1],
            }
        )
        auth_df = pd.DataFrame(
            {
                "line_no": [1, 2, 3],
                "event_time": pd.to_datetime(
                    [
                        "2026-12-18 10:00:00",
                        "2026-12-18 10:00:15",
                        "2026-12-18 10:02:30",
                    ]
                ),
                "status": ["Failed", "Failed", "Failed"],
                "user": ["root", "admin", "guest"],
                "src_ip": ["203.0.113.77"] * 3,
            }
        )

        table = build_ip_feature_table(pkt_df, auth_df).set_index("src_ip")
        self.assertEqual(int(table.loc["198.51.100.10", "max_dports_60s"]), 3)
        self.assertEqual(int(table.loc["203.0.113.77", "failed_logins"]), 3)
        self.assertEqual(int(table.loc["203.0.113.77", "max_failed_60s"]), 2)


if __name__ == "__main__":
    unittest.main()
