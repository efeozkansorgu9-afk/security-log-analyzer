import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

from src.features import engineer_features
from src.detect import run_all_detections, DetectionConfig, SEVERITY_ORDER

# -------------------- Page config --------------------
st.set_page_config(page_title="Security Log Analyzer", layout="wide")

st.title("Security Log Analyzer & Anomaly Detector")
st.caption("Rule-based detections + statistical analysis on CSV security logs.")

REQUIRED_COLS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "service",
    "status",
    "status_reason",
]

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CSV = BASE_DIR / "data" / "security_logs.csv"


# -------------------- Data loading --------------------
@st.cache_data(show_spinner=False)
def _read_csv_bytes(file_bytes: bytes) -> pd.DataFrame:
    return pd.read_csv(pd.io.common.BytesIO(file_bytes))


@st.cache_data(show_spinner=False)
def _read_csv_path(path_str: str) -> pd.DataFrame:
    return pd.read_csv(path_str)


def load_logs(uploaded_file) -> pd.DataFrame:
    """Load logs from sidebar upload or fall back to default CSV."""
    if uploaded_file is not None:
        return _read_csv_bytes(uploaded_file.getvalue())
    if DEFAULT_CSV.exists():
        return _read_csv_path(str(DEFAULT_CSV))
    st.error(
        "No CSV uploaded and default file not found.\n\n"
        f"Upload a CSV from the sidebar, or place it at: {DEFAULT_CSV}"
    )
    st.stop()


def normalize_and_validate(df: pd.DataFrame) -> pd.DataFrame:
    """Ensure required columns exist and basic types are correct."""
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]

    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        st.error(f"CSV is missing required columns: {missing}")
        st.stop()

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)
    df["status"] = df["status"].astype(str).str.strip()
    return df


# -------------------- Sidebar --------------------
with st.sidebar:
    st.header("Data")
    uploaded = st.file_uploader("Upload security_logs.csv", type=["csv"])

    st.header("Detection Settings")
    window_minutes = st.slider("Brute-force window (minutes)", 1, 30, 5)
    fail_threshold = st.slider("Failed attempts threshold", 1, 50, 5)
    z_threshold = st.slider("Z-score threshold", 1.0, 5.0, 3.0, step=0.5)
    volume_multiplier = st.slider("Volume anomaly multiplier", 2.0, 10.0, 3.0, step=0.5)

    st.header("Work Hours")
    work_start, work_end = st.slider("Work hours", 0, 23, (9, 18))

    st.header("Filters")


# -------------------- Load + feature engineering --------------------
raw = load_logs(uploaded)
df = normalize_and_validate(raw)
df = engineer_features(df, work_start=work_start, work_end=work_end)

# Sidebar filters (need data loaded first)
with st.sidebar:
    services = sorted(df["service"].dropna().astype(str).unique().tolist())
    selected_services = st.multiselect("Service filter", options=services, default=services)

    all_ips = sorted(df["source_ip"].dropna().unique().tolist())
    selected_ips = st.multiselect("IP filter", options=all_ips, default=[])

    all_users = sorted(df["username"].dropna().unique().tolist())
    selected_users = st.multiselect("Username filter", options=all_users, default=[])

    severity_options = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    selected_severities = st.multiselect("Severity filter", options=severity_options, default=severity_options)

# Apply service filter to data
df_view = df.copy()
if selected_services:
    df_view = df_view[df_view["service"].astype(str).isin(selected_services)]
if selected_ips:
    df_view = df_view[df_view["source_ip"].isin(selected_ips)]
if selected_users:
    df_view = df_view[df_view["username"].isin(selected_users)]

# -------------------- Run detections --------------------
config = DetectionConfig(
    bf_window_minutes=window_minutes,
    bf_fail_threshold=fail_threshold,
    z_threshold=z_threshold,
    volume_multiplier=volume_multiplier,
)
all_alerts = run_all_detections(df_view, config)

# Apply severity filter to alerts
if selected_severities and not all_alerts.empty:
    alerts_filtered = all_alerts[all_alerts["severity"].isin(selected_severities)].copy()
else:
    alerts_filtered = all_alerts.copy()


# -------------------- Tabs --------------------
tab_overview, tab_bruteforce, tab_offhours, tab_details = st.tabs(
    ["Overview", "Brute-Force Attacks", "Off-Hours Activity", "Anomaly Details"]
)

# ==================== Tab 1: Overview ====================
with tab_overview:
    total_logs = len(df_view)
    total_anomalies = len(alerts_filtered)
    unique_attackers = alerts_filtered["source_ip"].nunique() if not alerts_filtered.empty else 0

    bf_alerts = alerts_filtered[alerts_filtered["detection_type"] == "Brute-Force"] if not alerts_filtered.empty else pd.DataFrame()
    critical_bf = len(bf_alerts[bf_alerts["severity"] == "CRITICAL"]) if not bf_alerts.empty else 0
    total_bf = len(bf_alerts)
    attack_success_rate = f"{critical_bf / total_bf:.0%}" if total_bf > 0 else "N/A"

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Logs", f"{total_logs:,}")
    col2.metric("Anomalies Detected", f"{total_anomalies:,}")
    col3.metric("Attack Success Rate", attack_success_rate)
    col4.metric("Unique Suspicious IPs", f"{unique_attackers:,}")

    st.divider()

    # Anomaly timeline
    if not alerts_filtered.empty:
        st.subheader("Anomaly Timeline")
        timeline = alerts_filtered.copy()
        timeline["date_bucket"] = timeline["timestamp"].dt.floor("1h")
        timeline_counts = timeline.groupby("date_bucket").size().rename("count")
        st.bar_chart(timeline_counts)
    else:
        st.info("No anomalies detected with current settings.")

    st.divider()

    # Top suspicious IPs and users side by side
    left, right = st.columns(2)

    with left:
        st.subheader("Top 5 Suspicious IPs")
        if not alerts_filtered.empty:
            # An IP may appear in comma-separated lists; split them
            ip_series = alerts_filtered["source_ip"].str.split(", ").explode()
            ip_counts = ip_series.value_counts().head(5).reset_index()
            ip_counts.columns = ["source_ip", "alert_count"]
            st.dataframe(ip_counts, use_container_width=True, hide_index=True)
        else:
            st.info("No data.")

    with right:
        st.subheader("Top 5 Suspicious Users")
        if not alerts_filtered.empty:
            user_series = alerts_filtered["username"].str.split(", ").explode()
            user_counts = user_series.value_counts().head(5).reset_index()
            user_counts.columns = ["username", "alert_count"]
            st.dataframe(user_counts, use_container_width=True, hide_index=True)
        else:
            st.info("No data.")

    st.divider()

    # Severity distribution
    st.subheader("Severity Distribution")
    if not alerts_filtered.empty:
        sev_counts = alerts_filtered["severity"].value_counts().reindex(
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        ).fillna(0)
        st.bar_chart(sev_counts)
    else:
        st.info("No anomalies detected.")


# ==================== Tab 2: Brute-Force Attacks ====================
with tab_bruteforce:
    bf = alerts_filtered[alerts_filtered["detection_type"] == "Brute-Force"] if not alerts_filtered.empty else pd.DataFrame()

    if bf.empty:
        st.info("No brute-force incidents detected with current thresholds.")
    else:
        crit = int((bf["severity"] == "CRITICAL").sum())
        high = int((bf["severity"] == "HIGH").sum())

        c1, c2, c3 = st.columns(3)
        c1.metric("Total Incidents", len(bf))
        c2.metric("CRITICAL", crit)
        c3.metric("HIGH", high)

        st.divider()
        st.subheader("Incidents")
        show_bf = bf.copy()
        show_bf["timestamp"] = show_bf["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
        st.dataframe(show_bf, use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("Attack Timeline")

        # Scatter plot: time vs description (fail count), colored by severity
        fig, ax = plt.subplots(figsize=(10, 4))
        color_map = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "gold", "LOW": "green"}
        for sev, group in bf.groupby("severity"):
            ax.scatter(
                group["timestamp"],
                range(len(group)),
                c=color_map.get(sev, "gray"),
                label=sev,
                s=80,
                alpha=0.8,
            )
        ax.set_xlabel("Time")
        ax.set_ylabel("Incident")
        ax.legend()
        fig.autofmt_xdate()
        fig.tight_layout()
        st.pyplot(fig)
        plt.close(fig)


# ==================== Tab 3: Off-Hours Activity ====================
with tab_offhours:
    oh = alerts_filtered[alerts_filtered["detection_type"] == "Off-Hours Access"] if not alerts_filtered.empty else pd.DataFrame()

    if oh.empty:
        st.info("No off-hours activity detected with current work hours settings.")
    else:
        c1, c2 = st.columns(2)
        c1.metric("Off-Hours Alerts", len(oh))
        high_oh = int((oh["severity"].isin(["CRITICAL", "HIGH"])).sum())
        c2.metric("HIGH+ Severity", high_oh)

        st.divider()
        st.subheader("Events")
        show_oh = oh.copy()
        show_oh["timestamp"] = show_oh["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
        st.dataframe(show_oh, use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("Off-Hours Distribution by Hour")

        # Show distribution of all off-hours successful events
        off_events = df_view[(df_view["is_off_hours"]) & (df_view["success"] == 1)]
        if not off_events.empty:
            hour_dist = off_events["hour"].value_counts().sort_index()
            st.bar_chart(hour_dist)
        else:
            st.info("No off-hours events in filtered data.")


# ==================== Tab 4: Anomaly Details ====================
with tab_details:
    st.subheader("All Detected Anomalies")

    if not alerts_filtered.empty:
        # CSV download
        csv_data = alerts_filtered.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Download anomalies as CSV",
            data=csv_data,
            file_name="anomalies.csv",
            mime="text/csv",
        )

        st.divider()
        show_all = alerts_filtered.copy()
        show_all["timestamp"] = show_all["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
        st.dataframe(show_all, use_container_width=True, hide_index=True)
    else:
        st.info("No anomalies detected with current settings.")

    st.divider()
    with st.expander("Raw data preview"):
        preview = df_view.drop(columns=["date"], errors="ignore").head(200)
        st.dataframe(preview, use_container_width=True, hide_index=True)
