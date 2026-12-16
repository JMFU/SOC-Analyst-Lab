"""Explainable authentication-failure detections for SOC Analyst Lab Nivel 2."""
from __future__ import annotations
from dataclasses import dataclass
import pandas as pd

REQUIRED_COLUMNS = {"timestamp", "source_ip", "username", "outcome"}
FAILED_VALUES = {"fail", "failed", "failure", "denied", "invalid", "error"}

@dataclass(frozen=True)
class DetectionConfig:
    window_minutes: int = 10
    guessing_threshold: int = 5
    spraying_threshold: int = 10
    brute_force_threshold: int = 8
    def __post_init__(self):
        if self.window_minutes <= 0:
            raise ValueError("window_minutes debe ser mayor que cero")
        for key in ("guessing_threshold", "spraying_threshold", "brute_force_threshold"):
            if getattr(self, key) < 2:
                raise ValueError(f"{key} debe ser al menos 2")

def _failed_events(events: pd.DataFrame) -> pd.DataFrame:
    missing = REQUIRED_COLUMNS - set(events.columns)
    if missing:
        raise ValueError(f"Faltan columnas requeridas: {sorted(missing)}")
    df = events.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    for col in ("source_ip", "username"):
        df[col] = df[col].astype("string").str.strip()
    df["outcome"] = df["outcome"].astype("string").str.strip().str.lower()
    df = df.dropna(subset=["timestamp", "source_ip", "username"])
    df = df[(df.source_ip != "") & (df.username != "")]
    return df[df.outcome.isin(FAILED_VALUES)].sort_values("timestamp").reset_index(drop=True)

def _windows(group: pd.DataFrame, minutes: int):
    times = group.timestamp.tolist()
    delta = pd.Timedelta(minutes=minutes)
    left = 0
    for right, current in enumerate(times):
        while left <= right and current - times[left] > delta:
            left += 1
        yield group.iloc[left:right + 1]

def _make_alert(kind, technique, ip, window, threshold, evidence):
    return {
        "detection": kind, "mitre_attack": technique, "source_ip": str(ip),
        "first_seen": window.timestamp.min().isoformat(),
        "last_seen": window.timestamp.max().isoformat(),
        "failed_attempts": int(len(window)),
        "distinct_users": int(window.username.nunique()),
        "users": sorted(window.username.astype(str).unique().tolist()),
        "threshold": int(threshold), "evidence": evidence,
        "requires_human_validation": True, "status": "potential_activity",
    }

def _parse_attack_label(value) -> bool:
    if not pd.api.types.is_scalar(value) or pd.isna(value):
        raise ValueError("Las etiquetas de ataque deben ser booleanas, 0/1 o true/false")
    if pd.api.types.is_bool(value):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1"}:
            return True
        if normalized in {"false", "0"}:
            return False
    if pd.api.types.is_number(value) and value in (0, 1):
        return bool(value)
    raise ValueError("Las etiquetas de ataque deben ser booleanas, 0/1 o true/false")

def detect_auth_attacks(events: pd.DataFrame, config: DetectionConfig = DetectionConfig()) -> pd.DataFrame:
    """Detect patterns compatible with guessing, spraying and generic brute force.

    T1110.001 is based on repeated failures against one account. T1110.003 is
    based on failures across many accounts; logs without password identifiers
    cannot prove that the same password was reused.
    """
    columns = ["detection", "mitre_attack", "source_ip", "first_seen", "last_seen",
               "failed_attempts", "distinct_users", "users", "threshold", "evidence",
               "requires_human_validation", "status"]
    df = _failed_events(events)
    if df.empty:
        return pd.DataFrame(columns=columns)
    alerts = []
    for ip, ip_group in df.groupby("source_ip", sort=True):
        for win in _windows(ip_group, config.window_minutes):
            if len(win) >= config.brute_force_threshold:
                alerts.append(_make_alert("brute_force", "T1110", ip, win,
                    config.brute_force_threshold,
                    f"{len(win)} fallos desde una IP en {config.window_minutes} minutos."))
        for username, user_group in ip_group.groupby("username", sort=True):
            for win in _windows(user_group, config.window_minutes):
                if len(win) >= config.guessing_threshold:
                    alerts.append(_make_alert("password_guessing", "T1110.001", ip, win,
                        config.guessing_threshold, f"{len(win)} fallos contra la cuenta {username}."))
        for win in _windows(ip_group, config.window_minutes):
            users = win.username.nunique()
            if users >= config.spraying_threshold:
                alerts.append(_make_alert("password_spraying", "T1110.003", ip, win,
                    config.spraying_threshold, f"{users} cuentas distintas recibieron fallos."))
    if not alerts:
        return pd.DataFrame(columns=columns)
    result = pd.DataFrame(alerts)
    result["_users_key"] = result["users"].map(tuple)
    result = result.drop_duplicates(
        subset=["detection", "source_ip", "first_seen", "last_seen", "_users_key"]
    ).drop(columns=["_users_key"])
    return result.sort_values(["first_seen", "source_ip", "detection"]).reset_index(drop=True)

def evaluate_alerts(alerts: pd.DataFrame, labeled_events: pd.DataFrame,
                    label_column: str = "is_attack") -> dict:
    """Approximate precision by source IP; not a substitute for analyst adjudication."""
    if label_column not in labeled_events or "source_ip" not in labeled_events:
        raise ValueError(f"Se requieren source_ip y {label_column}")
    if alerts.empty:
        return {"alerts": 0, "true_positive": 0, "false_positive": 0, "precision": 0.0}
    attack_mask = labeled_events[label_column].map(_parse_attack_label)
    labeled_ips = labeled_events["source_ip"].astype("string").str.strip()
    attack_ips = set(labeled_ips[attack_mask].dropna())
    alert_ips = alerts["source_ip"].astype("string").str.strip().dropna().unique()
    alert_ips = [ip for ip in alert_ips if ip]
    tp = int(sum(ip in attack_ips for ip in alert_ips))
    fp = int(len(alert_ips) - tp)
    return {"alerts": int(len(alert_ips)), "true_positive": tp,
            "false_positive": fp, "precision": float(tp / len(alert_ips)) if alert_ips else 0.0}
