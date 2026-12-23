from pathlib import Path
import re
import pandas as pd

AUTH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)


def parse_auth_log_to_df(log_path: Path, year: int = 2026) -> pd.DataFrame:
    if not log_path.exists():
        print(f"Warning: Log file not found at {log_path}; returning empty auth DataFrame.")
        return pd.DataFrame(
            columns=["timestamp", "event_time", "status", "method", "user", "src_ip", "src_port", "line_no"]
        )

    rows = []
    for line_no, raw_line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        match = AUTH_PATTERN.match(raw_line.strip())
        if match:
            data = match.groupdict()
            data["line_no"] = line_no
            data["src_port"] = int(data["src_port"])
            data["event_time"] = pd.to_datetime(
                f"{year} {data['timestamp']}",
                format="%Y %b %d %H:%M:%S",
                errors="coerce",
            )
            rows.append(data)
    return pd.DataFrame(rows)
