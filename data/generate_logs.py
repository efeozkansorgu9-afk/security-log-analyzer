"""Generate synthetic security logs with injected anomalies.

Produces a CSV file at ``data/security_logs.csv`` containing normal activity
plus several injected attack patterns: brute-force attempts, off-hours access,
and high-volume download anomalies.

Requires the ``faker`` package: ``pip install faker``
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from faker import Faker

fake = Faker()

NUM_NORMAL_LOGS = 2000
START_TIME = datetime(2026, 1, 25, 8, 0, 0)

USERS = ["admin", "user1", "jdoe", "service_account", "guest", "mmanager", "root"]
IPS = [f"192.168.1.{i}" for i in range(10, 50)] + ["10.0.0.5", "172.16.0.22"]
EXTERNAL_IPS = [fake.ipv4() for _ in range(10)]
SERVICES = ["SSH", "RDP", "VPN", "ERP_Portal", "FileShare"]


def generate_normal_activity(num: int) -> list[list]:
    """Generate *num* normal-looking authentication log entries."""
    data = []
    for _ in range(num):
        if random.random() > 0.2:
            hour = random.randint(9, 18)
        else:
            hour = random.randint(0, 23)

        timestamp = START_TIME + timedelta(
            days=random.randint(0, 2),
            hours=hour,
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59),
        )

        user = random.choice(USERS)
        ip = random.choice(IPS)
        service = random.choice(SERVICES)

        status = "Success" if random.random() > 0.05 else "Failed"
        status_reason = "AuthOK" if status == "Success" else random.choice(["WrongPass", "UserNotFound"])

        event_type = "Login"
        data.append([timestamp, ip, user, event_type, service, status, status_reason])
    return data


def inject_brute_force(data: list, target_ip: str, target_user: str, count: int = 30, success_at_end: bool = False) -> None:
    """Inject a brute-force attack burst into the log data."""
    base_time = START_TIME + timedelta(days=1, hours=22, minutes=15)
    for i in range(count):
        timestamp = base_time + timedelta(seconds=i * 2)
        data.append([timestamp, target_ip, target_user, "Login", "SSH", "Failed", "WrongPass"])

    if success_at_end:
        timestamp = base_time + timedelta(seconds=count * 2 + 5)
        data.append([timestamp, target_ip, target_user, "Login", "SSH", "Success", "AuthOK"])


def inject_off_hours_activity(data: list, user: str, ip: str, count: int = 1) -> None:
    """Inject off-hours successful access events."""
    for i in range(count):
        timestamp = START_TIME + timedelta(days=i % 3, hours=3, minutes=45 + i * 7)
        service = random.choice(["ERP_Portal", "SSH", "RDP"])
        data.append([timestamp, ip, user, "File_Access", service, "Success", "AuthOK"])


def inject_volume_anomaly(data: list, user: str, ip: str, count: int = 800) -> None:
    """Inject a high-volume download burst for a single user on a single day."""
    # Use day 0 to concentrate anomaly; normal activity is spread across days 0-2
    base_time = START_TIME + timedelta(days=0, hours=10, minutes=0)
    for i in range(count):
        timestamp = base_time + timedelta(seconds=i * 3)
        data.append([timestamp, ip, user, "File_Download", "FileShare", "Success", "DownloadOK"])


def main() -> None:
    """Generate the full synthetic dataset and write to CSV."""
    logs = generate_normal_activity(NUM_NORMAL_LOGS)

    attacker_ip = EXTERNAL_IPS[0]
    inject_brute_force(logs, attacker_ip, "root", count=40, success_at_end=True)
    inject_brute_force(logs, EXTERNAL_IPS[1], "admin", count=15, success_at_end=False)

    # Multiple off-hours events for richer demo data
    inject_off_hours_activity(logs, "jdoe", IPS[5], count=4)
    inject_off_hours_activity(logs, "mmanager", IPS[8], count=2)
    inject_off_hours_activity(logs, "service_account", EXTERNAL_IPS[3], count=3)

    inject_volume_anomaly(logs, "guest", IPS[2])

    columns = ["timestamp", "source_ip", "username", "event_type", "service", "status", "status_reason"]
    df = pd.DataFrame(logs, columns=columns).sort_values("timestamp")

    out_path = Path(__file__).resolve().parent / "security_logs.csv"
    df.to_csv(out_path, index=False)
    print(f"Wrote {out_path} | rows={len(df)}")


if __name__ == "__main__":
    main()
