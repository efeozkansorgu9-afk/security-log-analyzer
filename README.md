# Security Log Analyzer & Anomaly Detector

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://efeozkansorgu9-afk-security-log-analyzer-app-ty0fxq.streamlit.app/)

> **Rule-based and statistical anomaly detection for authentication logs**
> Built with Python, Pandas, and Streamlit

[![Python](https://img.shields.io/badge/Python-3.13+-blue.svg)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.53+-red.svg)](https://streamlit.io/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## Overview

An interactive security log analysis dashboard that detects authentication attacks, anomalous behavior, and suspicious activity patterns. Uses rule-based detection combined with statistical analysis to identify threats across CSV-formatted security logs.

**Key Capabilities:**
- Brute-force attack detection (configurable failed-attempt threshold and time window)
- Off-hours access monitoring (configurable work hours)
- Statistical anomaly detection (Z-score based)
- High-volume activity detection (ratio vs. user average)
- Interactive 4-tab dashboard with filtering
- CSV export of detected anomalies

---

## Problem Statement

Organizations process large volumes of security logs daily, making manual review impractical. This system:
- Automatically detects brute-force attacks and tracks whether they succeed
- Identifies suspicious off-hours access and volume anomalies
- Flags statistically anomalous IPs using Z-score analysis
- Provides configurable thresholds to tune detection sensitivity

---

## Features

### 1. Multi-Algorithm Threat Detection

**Brute-Force Attack Detection:**
- Rolling window analysis (configurable 1-30 minute window)
- Threshold-based alerting (configurable 1-50 failed attempts)
- Success-after-failure pattern recognition
- Severity: CRITICAL if attack succeeds, HIGH otherwise

**Off-Hours Access Detection:**
- Configurable work hours (default: 9 AM - 6 PM)
- Service-specific severity (SSH/RDP = HIGH, others based on event count)
- Grouping by (IP, username) pair
- Severity: HIGH if 6+ events or sensitive service, MEDIUM if 3-5, LOW if 1-2

**Statistical Anomaly Detection:**
- Per-IP event count Z-scores (configurable threshold, default 3.0)
- Failure rate analysis
- Severity: CRITICAL if failure rate > 80%, HIGH if > 50%, MEDIUM otherwise

**High-Volume Activity Detection:**
- Per-user daily volume compared to their own average
- Configurable multiplier (default 3x)
- Severity: HIGH if ratio >= 5x, MEDIUM if >= 3x

---

### 2. Interactive Dashboard

**Overview Tab:**
- 4 KPI metrics (Total Logs, Anomalies, Attack Success Rate, Suspicious IPs)
- Anomaly Timeline (hourly bar chart)
- Top 5 Suspicious IPs and Users tables
- Severity Distribution chart (CRITICAL, HIGH, MEDIUM, LOW)

**Brute-Force Attacks Tab:**
- Incident-level metrics
- Incidents table with severity and details
- Attack timeline scatter plot (matplotlib)

**Off-Hours Activity Tab:**
- Summary metrics
- Events table
- Hour distribution bar chart

**Anomaly Details Tab:**
- Downloadable CSV export
- Full anomaly table
- Raw data preview expander

---

### 3. Filtering & Configuration

**Sidebar Controls:**
- **Data Upload:** CSV file upload
- **Detection Settings:**
  - Brute-force time window (1-30 minutes)
  - Failed attempts threshold (1-50 attempts)
  - Z-score threshold (1.0-5.0)
  - Volume anomaly multiplier (2.0-10.0)
- **Work Hours:** Adjustable range (0-23 hours)
- **Multi-Select Filters:**
  - Service type (SSH, RDP, VPN, ERP_Portal, FileShare)
  - IP address
  - Username
  - Severity level (CRITICAL, HIGH, MEDIUM, LOW)

---

## Sample Results

From the included synthetic test dataset (2,865 logs over 3 days):

| Metric | Value |
|--------|-------|
| **Total Logs Processed** | 2,865 |
| **Anomalies Detected** | 296 (10.3%) |
| **Brute-Force Incidents** | 2 |
| **Off-Hours Alerts** | 292 |
| **Z-Score Anomalies** | 1 |
| **High-Volume Alerts** | 1 |
| **Unique Suspicious IPs** | 44 |
| **Attack Success Rate** | 50% (1 of 2 brute-force incidents) |

**Severity Breakdown:**
- CRITICAL: 1 (0.3%)
- HIGH: 270 (91.2%)
- MEDIUM: 19 (6.4%)
- LOW: 6 (2.0%)

---

## Tech Stack

- **Python 3.13+** - Core language
- **Streamlit** - Web dashboard framework
- **Pandas** - Data manipulation and analysis
- **NumPy** - Statistical calculations
- **Matplotlib** - Chart generation
- **Faker** - Synthetic test data generation

---

## Installation

### Prerequisites
```
Python 3.13 or higher
pip package manager
```

### Setup Instructions

1. **Clone the repository:**
```bash
git clone https://github.com/efeozkansorgu9-afk/security-log-analyzer.git
cd security-log-analyzer
```

2. **Create virtual environment (recommended):**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

3. **Install dependencies:**
```bash
pip install -r requirements.txt
```

4. **Generate test data (optional):**
```bash
python data/generate_logs.py
```

5. **Run the dashboard:**
```bash
streamlit run app.py
```

6. **Open in browser:**
```
http://localhost:8501
```

---

## Project Structure

```
security-log-analyzer/
│
├── app.py                      # Main Streamlit dashboard
├── src/
│   ├── __init__.py             # Module initialization
│   ├── features.py             # Feature engineering functions
│   └── detect.py               # 4 detection algorithms
│
├── data/
│   ├── security_logs.csv       # Synthetic test dataset
│   └── generate_logs.py        # Data generator with injected anomalies
│
├── requirements.txt            # Python dependencies
├── CLAUDE.md                   # Architecture documentation
└── README.md                   # This file
```

### Architecture

Three-layer pipeline:

```
CSV logs → load & normalize (app.py)
         → engineer_features (src/features.py)
         → run_all_detections (src/detect.py)
         → Streamlit tabbed UI (app.py)
```

---

## Usage

1. **Upload CSV File:**
   - Drag and drop your CSV file in the sidebar
   - Or use the default test dataset

2. **Configure Detection:**
   - Adjust thresholds in the sidebar
   - Set work hours for your organization

3. **Explore Tabs:**
   - **Overview:** High-level metrics and timelines
   - **Brute-Force:** Detailed attack analysis
   - **Off-Hours:** After-hours activity patterns
   - **Anomaly Details:** Full incident table with CSV export

4. **Apply Filters:**
   - Filter by service, IP, username, or severity

### CSV File Format

Your CSV file must include these columns:
```
timestamp,source_ip,username,event_type,service,status,status_reason
```

**Example row:**
```csv
2026-01-25 09:15:23,192.168.1.45,admin,Login,SSH,Success,AuthOK
```

---

## Detection Algorithm Details

### 1. Brute-Force Detection
```python
detect_bruteforce(df, window_minutes=5, fail_threshold=5, success_grace_minutes=10)
# Groups failed login attempts by source_ip
# Uses rolling time window to detect bursts
# Flags if threshold exceeded within window
# Checks if a successful login follows the burst
```

### 2. Off-Hours Detection
```python
detect_off_hours(df)
# Reads is_off_hours flag from feature-engineered DataFrame
# Groups successful off-hours events by (IP, username)
# Assigns severity based on event count and service type
```

### 3. Z-Score Anomaly Detection
```python
detect_zscore_anomalies(df, z_threshold=3.0)
# Calculates per-IP total event counts
# Computes Z-scores to find statistical outliers
# Assigns severity based on failure rate
```

### 4. High-Volume Detection
```python
detect_high_volume(df, multiplier=3.0)
# Compares per-user daily volume to their own average
# Flags users exceeding multiplier * average
# Assigns severity based on ratio magnitude
```

---

## Testing

Generate synthetic test data:
```bash
python data/generate_logs.py
```

**Injected test scenarios:**
- 40 brute-force attempts on `root` user (with successful login at end)
- 15 brute-force attempts on `admin` user (no success)
- Off-hours access by `jdoe` (4 events), `mmanager` (2 events), `service_account` (3 events)
- Volume anomaly: `guest` user with 800 file downloads in a single day
- 2,000 normal authentication logs as baseline

---

## Future Enhancements

- [ ] Machine Learning models (Isolation Forest, LSTM)
- [ ] Real-time log streaming (Kafka integration)
- [ ] Email/Slack alert notifications
- [ ] User behavior analytics (UEBA)
- [ ] Threat intelligence integration (IP reputation)
- [ ] Docker containerization
- [ ] Database backend (PostgreSQL/MongoDB)
- [ ] REST API for external integrations

---

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## Author

**Efe Ozkan Sorgu**
- GitHub: [@efeozkansorgu9-afk](https://github.com/efeozkansorgu9-afk)
- LinkedIn: [Efe Ozkan Sorgu](https://www.linkedin.com/in/efe-özkan-sorgu-6230ba387/)
- Email: efeozkansorgu9@gmail.com

---

## Acknowledgments

- Inspired by real-world SOC (Security Operations Center) workflows
- Built as part of cybersecurity portfolio for summer 2026 internship applications

---

## References

- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
