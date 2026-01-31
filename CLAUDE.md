# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Security Log Analyzer — a Streamlit web app for detecting brute-force attacks, off-hours access, statistical anomalies, and high-volume activity in authentication logs. Uses rule-based detection and statistical analysis on CSV-formatted security logs.

## Commands

```bash
# Install dependencies (requires Python 3.13+, virtual env recommended)
pip install -r requirements.txt

# Run the Streamlit app
streamlit run app.py       # opens at http://localhost:8501

# Regenerate synthetic test data
python data/generate_logs.py   # outputs data/security_logs.csv
```

No test framework or linter is configured.

## Architecture

### Three-Layer Pipeline

```
CSV logs → load & normalize (app.py) → engineer_features (src/features.py) → run_all_detections (src/detect.py) → Streamlit tabbed UI (app.py)
```

### Key Files

- **`app.py`** — Streamlit dashboard. Handles data loading, normalization, sidebar controls, and a 4-tab UI (Overview, Brute-Force, Off-Hours, Anomaly Details). Imports `engineer_features` from `src/features.py` and `run_all_detections` from `src/detect.py`.
- **`src/features.py`** — Feature engineering: `add_time_features`, `add_status_flags`, `add_rolling_fail_counts`, `add_user_daily_volume`, and the unified `engineer_features()` entry point.
- **`src/detect.py`** — Four detection algorithms (`detect_bruteforce`, `detect_off_hours`, `detect_zscore_anomalies`, `detect_high_volume`) plus `run_all_detections()` which runs all and returns a single DataFrame with standardized alert schema.
- **`data/generate_logs.py`** — Generates synthetic security logs with injected anomalies (brute-force, off-hours, volume). Requires `faker`.

### CSV Schema

Logs must have these columns: `timestamp`, `source_ip`, `username`, `event_type`, `service`, `status`, `status_reason`.

### Alert Schema

All detectors return rows with: `detection_type`, `severity`, `source_ip`, `username`, `timestamp`, `description`, `details`.

### Detection Algorithms

1. **Brute-Force** — Rolling window of failed logins per IP. CRITICAL if success follows burst, HIGH otherwise.
2. **Off-Hours Access** — Successful events during off-hours, grouped by (IP, user). Severity based on count and service sensitivity.
3. **Z-Score Anomaly** — Per-IP event count z-scores. Severity based on z-score + failure rate.
4. **High Volume** — Per-user daily volume vs their own average. Severity based on ratio.

### UI Structure

Sidebar: detection parameters, work hours, filters (service, IP, username, severity). Main area: 4 tabs — Overview (KPIs, timeline, top IPs/users, severity chart), Brute-Force (incidents table + scatter plot), Off-Hours (events + hour distribution), Anomaly Details (download CSV, full table, raw data).
