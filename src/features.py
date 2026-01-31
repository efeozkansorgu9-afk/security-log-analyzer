"""Feature engineering helpers for security log analysis.

Each function takes a DataFrame and returns an augmented copy.
The ``engineer_features`` entry point runs all helpers in order.
"""

import pandas as pd


def add_time_features(df: pd.DataFrame, work_start: int = 9, work_end: int = 18) -> pd.DataFrame:
    """Add hour, day_of_week, and is_off_hours columns.

    Off-hours are defined as hour < work_start OR hour >= work_end.
    """
    df = df.copy()
    df["hour"] = df["timestamp"].dt.hour
    df["day_of_week"] = df["timestamp"].dt.dayofweek  # 0=Mon, 6=Sun
    df["is_off_hours"] = (df["hour"] < work_start) | (df["hour"] >= work_end)
    return df


def add_status_flags(df: pd.DataFrame) -> pd.DataFrame:
    """Add binary ``failed`` and ``success`` columns based on the status field."""
    df = df.copy()
    status_l = df["status"].str.lower()
    df["failed"] = (status_l == "failed").astype(int)
    df["success"] = (status_l == "success").astype(int)
    return df


def add_rolling_fail_counts(df: pd.DataFrame, windows: tuple[str, ...] = ("5min", "15min")) -> pd.DataFrame:
    """Add rolling failure count columns per source_ip for each time window."""
    df = df.sort_values("timestamp").copy()
    # Use a helper index to avoid duplicate-timestamp reindex issues
    df = df.reset_index(drop=True)
    df = df.set_index("timestamp")

    for w in windows:
        col = f"fail_count_{w}"
        rolled = (
            df.groupby("source_ip")["failed"]
            .rolling(w)
            .sum()
            .droplevel(0)  # drop source_ip level
        )
        # Assign by positional alignment to avoid reindex on duplicate timestamps
        df[col] = rolled.values

    return df.reset_index()


def add_user_daily_volume(df: pd.DataFrame) -> pd.DataFrame:
    """Add user_daily_count: number of events per (username, date) pair."""
    df = df.copy()
    df["date"] = df["timestamp"].dt.date
    daily = (
        df.groupby(["username", "date"])
        .size()
        .rename("user_daily_count")
        .reset_index()
    )
    return df.merge(daily, on=["username", "date"], how="left")


def engineer_features(df: pd.DataFrame, work_start: int = 9, work_end: int = 18) -> pd.DataFrame:
    """Run all feature engineering steps in order.

    Parameters
    ----------
    df : DataFrame with at least ``timestamp``, ``source_ip``, ``username``, ``status`` columns.
    work_start : hour (0-23) when work hours begin.
    work_end : hour (0-23) when work hours end (exclusive).

    Returns
    -------
    DataFrame with all feature columns added.
    """
    df = add_time_features(df, work_start, work_end)
    df = add_status_flags(df)
    df = add_rolling_fail_counts(df)
    df = add_user_daily_volume(df)
    return df
