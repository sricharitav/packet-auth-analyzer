import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from features import FEATURE_COLS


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


def score_anomalies(
    features: pd.DataFrame,
    port_scan_threshold: int = 10,
    port_burst_threshold: int = 10,
    brute_force_threshold: int = 4,
    burst_threshold: int = 3,
) -> pd.DataFrame:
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

    df["port_scan_alert"] = (df["unique_dports"] >= port_scan_threshold) | (
        df["max_dports_60s"] >= port_burst_threshold
    )
    df["brute_force_alert"] = (df["failed_logins"] >= brute_force_threshold) | (
        df["max_failed_60s"] >= burst_threshold
    )

    if len(df) >= 3:
        iso_model = IsolationForest(contamination=0.25, random_state=42)
        preds = iso_model.fit_predict(df[FEATURE_COLS])
        scores = iso_model.decision_function(df[FEATURE_COLS])
        df["ml_anomaly"] = preds == -1
        df["anomaly_score"] = scores.round(4)
    else:
        df["ml_anomaly"] = False
        df["anomaly_score"] = 0.0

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
            tags.append(
                f"PORT_SCAN({row['unique_dports']} ports, peak {row['max_dports_60s']}/60s)"
            )
        if row["brute_force_alert"]:
            tags.append(
                f"BRUTE_FORCE({row['failed_logins']} fails, peak {row['max_failed_60s']}/60s)"
            )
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
        by=[
            "risk_priority",
            "logreg_prob",
            "max_failed_60s",
            "max_dports_60s",
            "failed_logins",
            "unique_dports",
            "anomaly_score",
        ],
        ascending=[False, False, False, False, False, False, True],
    ).reset_index(drop=True)
