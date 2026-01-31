"""Detection algorithms for security log analysis.

Each detector returns a DataFrame with a standardized schema:
    detection_type | severity | source_ip | username | timestamp | description | details

The ``run_all_detections`` function runs all four detectors and returns a
single concatenated DataFrame sorted by severity.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SENSITIVE_SERVICES = {"SSH", "RDP"}

ALERT_COLUMNS = [
    "detection_type",
    "severity",
    "source_ip",
    "username",
    "timestamp",
    "description",
    "details",
]


def _empty_alerts() -> pd.DataFrame:
    return pd.DataFrame(columns=ALERT_COLUMNS)


# ---------------------------------------------------------------------------
# 1. Brute-force detection
# ---------------------------------------------------------------------------

def detect_bruteforce(
    df: pd.DataFrame,
    window_minutes: int = 5,
    fail_threshold: int = 5,
    success_grace_minutes: int = 10,
) -> pd.DataFrame:
    """Detect brute-force login attempts using rolling failure counts per IP.

    An incident is a burst of >= *fail_threshold* failed logins from a single
    source_ip within *window_minutes*.  Severity is CRITICAL when a successful
    login follows within *success_grace_minutes*, HIGH otherwise.
    """
    dff = df.copy()
    failed = dff[dff["failed"] == 1].copy()
    if failed.empty:
        return _empty_alerts()

    failed = failed.set_index("timestamp").sort_index()
    window = pd.Timedelta(minutes=int(window_minutes))
    alerts: list[dict] = []

    for ip, g in failed.groupby("source_ip"):
        g = g.sort_index()
        counts = g["failed"].rolling(f"{int(window_minutes)}min").sum()
        hits = counts[counts >= fail_threshold]
        if hits.empty:
            continue

        hit_times = hits.index.sort_values()
        burst_start = hit_times[0]
        burst_end = hit_times[0]
        burst_max = int(hits.loc[hit_times[0]])

        def _finalize(start_ts: pd.Timestamp, end_ts: pd.Timestamp, max_cnt: int) -> None:
            severity = "HIGH"
            desc = f"{max_cnt} failed logins in {window_minutes} min"
            details = ""

            grace = pd.Timedelta(minutes=int(success_grace_minutes))
            succ = dff[
                (dff["source_ip"] == ip)
                & (dff["timestamp"] >= start_ts)
                & (dff["timestamp"] <= end_ts + grace)
                & (dff["success"] == 1)
            ]
            if not succ.empty:
                severity = "CRITICAL"
                success_ts = succ["timestamp"].min()
                details = f"Successful login at {success_ts:%Y-%m-%d %H:%M:%S} (possible compromise)"

            usernames = dff[
                (dff["source_ip"] == ip)
                & (dff["timestamp"] >= start_ts)
                & (dff["timestamp"] <= end_ts)
            ]["username"].unique()

            alerts.append({
                "detection_type": "Brute-Force",
                "severity": severity,
                "source_ip": ip,
                "username": ", ".join(sorted(usernames)),
                "timestamp": start_ts,
                "description": desc,
                "details": details,
            })

        for t in hit_times[1:]:
            if t - burst_end > window:
                _finalize(burst_start, burst_end, burst_max)
                burst_start = t
                burst_end = t
                burst_max = int(hits.loc[t])
            else:
                burst_end = t
                burst_max = max(burst_max, int(hits.loc[t]))

        _finalize(burst_start, burst_end, burst_max)

    return pd.DataFrame(alerts, columns=ALERT_COLUMNS) if alerts else _empty_alerts()


# ---------------------------------------------------------------------------
# 2. Off-hours activity detection
# ---------------------------------------------------------------------------

def detect_off_hours(df: pd.DataFrame) -> pd.DataFrame:
    """Detect successful access during off-hours.

    Severity is based on event count per (IP, user) group and service type:
    - HIGH if >= 6 events or service is SSH/RDP
    - MEDIUM if 3-5 events
    - LOW if 1-2 events
    """
    off = df[(df["is_off_hours"]) & (df["success"] == 1)].copy()
    if off.empty:
        return _empty_alerts()

    alerts: list[dict] = []
    grouped = off.groupby(["source_ip", "username"])

    for (ip, user), g in grouped:
        count = len(g)
        services = set(g["service"].unique())
        has_sensitive = bool(services & SENSITIVE_SERVICES)

        if count >= 6 or has_sensitive:
            severity = "HIGH"
        elif count >= 3:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        alerts.append({
            "detection_type": "Off-Hours Access",
            "severity": severity,
            "source_ip": ip,
            "username": user,
            "timestamp": g["timestamp"].min(),
            "description": f"{count} successful off-hours event(s)",
            "details": f"Services: {', '.join(sorted(services))}",
        })

    return pd.DataFrame(alerts, columns=ALERT_COLUMNS) if alerts else _empty_alerts()


# ---------------------------------------------------------------------------
# 3. Z-score anomaly detection
# ---------------------------------------------------------------------------

def detect_zscore_anomalies(df: pd.DataFrame, z_threshold: float = 3.0) -> pd.DataFrame:
    """Flag IPs whose total event count is a statistical outlier (z-score).

    Severity depends on z-score magnitude and failure rate:
    - CRITICAL if fail_rate > 80%
    - HIGH if fail_rate > 50%
    - MEDIUM otherwise
    """
    ip_stats = df.groupby("source_ip").agg(
        total=("source_ip", "size"),
        fails=("failed", "sum"),
    )
    if len(ip_stats) < 2:
        return _empty_alerts()

    mean = ip_stats["total"].mean()
    std = ip_stats["total"].std()
    if std == 0:
        return _empty_alerts()

    ip_stats["z_score"] = (ip_stats["total"] - mean) / std
    ip_stats["fail_rate"] = ip_stats["fails"] / ip_stats["total"]
    flagged = ip_stats[ip_stats["z_score"] >= z_threshold]

    if flagged.empty:
        return _empty_alerts()

    alerts: list[dict] = []
    for ip, row in flagged.iterrows():
        fail_rate = row["fail_rate"]
        if fail_rate > 0.8:
            severity = "CRITICAL"
        elif fail_rate > 0.5:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        users = df[df["source_ip"] == ip]["username"].unique()
        first_ts = df[df["source_ip"] == ip]["timestamp"].min()

        alerts.append({
            "detection_type": "Z-Score Anomaly",
            "severity": severity,
            "source_ip": ip,
            "username": ", ".join(sorted(users)),
            "timestamp": first_ts,
            "description": f"z-score {row['z_score']:.1f} ({int(row['total'])} events)",
            "details": f"Failure rate: {fail_rate:.0%}",
        })

    return pd.DataFrame(alerts, columns=ALERT_COLUMNS) if alerts else _empty_alerts()


# ---------------------------------------------------------------------------
# 4. High-volume user detection
# ---------------------------------------------------------------------------

def detect_high_volume(df: pd.DataFrame, multiplier: float = 3.0) -> pd.DataFrame:
    """Flag users whose daily event volume significantly exceeds their own average.

    Severity:
    - HIGH if ratio >= 5x average
    - MEDIUM if ratio >= multiplier (default 3x)
    """
    if "user_daily_count" not in df.columns or "date" not in df.columns:
        return _empty_alerts()

    daily = df.groupby(["username", "date"])["user_daily_count"].first().reset_index()
    user_avg = daily.groupby("username")["user_daily_count"].mean().rename("avg_daily")
    daily = daily.merge(user_avg, on="username")
    daily["ratio"] = daily["user_daily_count"] / daily["avg_daily"].replace(0, np.nan)
    flagged = daily[daily["ratio"] >= multiplier].copy()

    if flagged.empty:
        return _empty_alerts()

    alerts: list[dict] = []
    for _, row in flagged.iterrows():
        ratio = row["ratio"]
        severity = "HIGH" if ratio >= 5.0 else "MEDIUM"

        user_events = df[(df["username"] == row["username"]) & (df["date"] == row["date"])]
        ips = user_events["source_ip"].unique()
        first_ts = user_events["timestamp"].min()

        alerts.append({
            "detection_type": "High Volume",
            "severity": severity,
            "source_ip": ", ".join(sorted(ips)),
            "username": row["username"],
            "timestamp": first_ts,
            "description": f"{ratio:.1f}x normal daily volume ({int(row['user_daily_count'])} events)",
            "details": f"User average: {row['avg_daily']:.0f} events/day",
        })

    return pd.DataFrame(alerts, columns=ALERT_COLUMNS) if alerts else _empty_alerts()


# ---------------------------------------------------------------------------
# Unified runner
# ---------------------------------------------------------------------------

@dataclass
class DetectionConfig:
    """Parameters for all detection algorithms."""
    bf_window_minutes: int = 5
    bf_fail_threshold: int = 5
    bf_success_grace_minutes: int = 10
    z_threshold: float = 3.0
    volume_multiplier: float = 3.0


def run_all_detections(df: pd.DataFrame, config: DetectionConfig | None = None) -> pd.DataFrame:
    """Run all detection algorithms and return a single sorted DataFrame.

    Each detector is wrapped in try/except so one failure does not crash the
    entire pipeline.
    """
    if config is None:
        config = DetectionConfig()

    results: list[pd.DataFrame] = []

    detectors = [
        ("Brute-Force", lambda: detect_bruteforce(
            df,
            window_minutes=config.bf_window_minutes,
            fail_threshold=config.bf_fail_threshold,
            success_grace_minutes=config.bf_success_grace_minutes,
        )),
        ("Off-Hours Access", lambda: detect_off_hours(df)),
        ("Z-Score Anomaly", lambda: detect_zscore_anomalies(df, z_threshold=config.z_threshold)),
        ("High Volume", lambda: detect_high_volume(df, multiplier=config.volume_multiplier)),
    ]

    for name, fn in detectors:
        try:
            result = fn()
            if not result.empty:
                results.append(result)
        except Exception:
            logger.exception("Detector %s failed", name)

    if not results:
        return _empty_alerts()

    combined = pd.concat(results, ignore_index=True)
    combined["_sev_order"] = combined["severity"].map(SEVERITY_ORDER)
    combined = combined.sort_values(["_sev_order", "timestamp"]).drop(columns="_sev_order").reset_index(drop=True)
    return combined
