"""Explainable time-based correlations over normalized security events."""
from __future__ import annotations
import pandas as pd


def correlate_auth_sequences(events: pd.DataFrame, window_minutes: int = 15,
                             failure_threshold: int = 5) -> pd.DataFrame:
    """Find failed logins followed by success for same source IP and account.

    ``event_ids`` preserves exact source-event lineage for downstream investigation.
    """
    if window_minutes <= 0 or failure_threshold < 1:
        raise ValueError("window_minutes debe ser >0 y failure_threshold >=1")
    needed = {"timestamp", "source_ip", "username", "outcome"}
    missing = needed - set(events.columns)
    if missing:
        raise ValueError(f"Faltan columnas: {sorted(missing)}")
    df = events.copy()
    if "event_id" not in df.columns:
        df["event_id"] = pd.NA
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df["outcome"] = df["outcome"].astype("string").str.lower().str.strip()
    for column in ("source_ip", "username", "event_id"):
        df[column] = df[column].astype("string").str.strip()
    df = df.dropna(subset=["timestamp", "source_ip", "username"]).sort_values("timestamp")
    df = df[(df.source_ip != "") & (df.username != "")]
    failures = {"fail", "failed", "failure", "denied", "invalid", "error"}
    successes = {"success", "succeeded", "successful", "allowed", "login_success"}
    alerts = []
    for (ip, user), group in df.groupby(["source_ip", "username"], dropna=True):
        group = group.reset_index(drop=True)
        for _, row in group.iterrows():
            if row["outcome"] not in successes:
                continue
            start = row["timestamp"] - pd.Timedelta(minutes=window_minutes)
            prior = group[(group.timestamp >= start) & (group.timestamp < row.timestamp)
                          & group.outcome.isin(failures)]
            if len(prior) >= failure_threshold:
                ids = [str(x) for x in prior.event_id.dropna().tolist()]
                if pd.notna(row.event_id):
                    ids.append(str(row.event_id))
                alerts.append({
                    "correlation": "failures_then_success", "source_ip": str(ip),
                    "username": str(user), "first_failure": prior.timestamp.min().isoformat(),
                    "successful_login": row.timestamp.isoformat(),
                    "failed_attempts": int(len(prior)), "window_minutes": window_minutes,
                    "evidence_event_count": int(len(prior) + 1), "event_ids": ids,
                    "status": "potential_activity", "requires_human_validation": True,
                    "reason": f"{len(prior)} fallos seguidos de un acceso exitoso dentro de {window_minutes} minutos.",
                })
    cols = ["correlation", "source_ip", "username", "first_failure", "successful_login",
            "failed_attempts", "window_minutes", "evidence_event_count", "event_ids",
            "status", "requires_human_validation", "reason"]
    return pd.DataFrame(alerts, columns=cols).drop_duplicates(
        subset=["correlation", "source_ip", "username", "successful_login"]
    ).reset_index(drop=True)


def correlate_multi_host(events: pd.DataFrame, window_minutes: int = 10,
                         host_threshold: int = 3) -> pd.DataFrame:
    """Flag a source contacting multiple destination hosts in a time window.

    This is a triage signal, not proof of lateral movement. ``event_ids`` records
    every source event in the evaluated window.
    """
    needed = {"timestamp", "source_ip", "destination_ip"}
    missing = needed - set(events.columns)
    if missing:
        raise ValueError(f"Faltan columnas: {sorted(missing)}")
    if window_minutes <= 0 or host_threshold < 2:
        raise ValueError("Parámetros fuera de rango")
    df = events.copy()
    if "event_id" not in df.columns:
        df["event_id"] = pd.NA
    df["timestamp"] = pd.to_datetime(df.timestamp, utc=True, errors="coerce")
    for column in ("source_ip", "destination_ip", "event_id"):
        df[column] = df[column].astype("string").str.strip()
    df = df.dropna(subset=["timestamp", "source_ip", "destination_ip"]).sort_values("timestamp")
    df = df[(df.source_ip != "") & (df.destination_ip != "")]
    results = []
    for ip, group in df.groupby("source_ip"):
        group = group.reset_index(drop=True)
        left = 0
        times = group.timestamp.tolist()
        for right, current in enumerate(times):
            while current - times[left] > pd.Timedelta(minutes=window_minutes):
                left += 1
            win = group.iloc[left:right + 1]
            hosts = sorted(win.destination_ip.astype(str).unique())
            if len(hosts) >= host_threshold:
                results.append({
                    "correlation": "single_source_multi_host", "source_ip": str(ip),
                    "first_seen": win.timestamp.min().isoformat(),
                    "last_seen": current.isoformat(), "distinct_hosts": len(hosts),
                    "hosts": hosts, "event_count": len(win),
                    "event_ids": [str(x) for x in win.event_id.dropna().tolist()],
                    "status": "potential_activity", "requires_human_validation": True,
                })
    cols = ["correlation", "source_ip", "first_seen", "last_seen", "distinct_hosts",
            "hosts", "event_count", "event_ids", "status", "requires_human_validation"]
    return pd.DataFrame(results, columns=cols).reset_index(drop=True)
