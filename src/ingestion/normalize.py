"""Normalize heterogeneous security events into a traceable SOC schema."""
from __future__ import annotations
import pandas as pd

ALIASES = {
    "timestamp": ["timestamp", "@timestamp", "time", "event_time", "date"],
    "source_ip": ["source_ip", "src_ip", "srcip", "client_ip", "ip_address"],
    "destination_ip": ["destination_ip", "dest_ip", "dst_ip", "dstip"],
    "username": ["username", "user", "account", "user_name", "subject_user"],
    "event_type": ["event_type", "event", "event_name", "type", "category"],
    "outcome": ["outcome", "status", "result", "action"],
    "severity": ["severity", "level", "priority"],
    "host": ["host", "hostname", "computer", "device"],
    "event_id": ["event_id", "id", "record_id", "uid"],
    "source": ["source", "log_source", "provider", "vendor"],
}
CANONICAL = list(ALIASES)

def _key(value):
    return str(value).strip().lower().replace(" ", "_").replace("-", "_")

def _raw_value(value):
    if pd.api.types.is_scalar(value) and pd.isna(value):
        return None
    return str(value)

def normalize_events(events: pd.DataFrame, source_name: str = "unknown") -> pd.DataFrame:
    """Map common aliases, normalize timestamps to UTC and preserve raw records."""
    if not isinstance(events, pd.DataFrame):
        raise TypeError("events debe ser un pandas.DataFrame")
    if events.empty:
        return pd.DataFrame(columns=CANONICAL + ["normalization_warnings", "raw_record"])
    df = events.copy()
    lookup = {_key(c): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    for canonical, aliases in ALIASES.items():
        col = next((lookup[a] for a in aliases if a in lookup), None)
        out[canonical] = df[col] if col is not None else pd.NA
    out["timestamp"] = pd.to_datetime(out["timestamp"], utc=True, errors="coerce")
    for col in ["source_ip", "destination_ip", "username", "host", "event_id"]:
        out[col] = out[col].astype("string").str.strip()
    for col in ["event_type", "outcome", "severity", "source"]:
        out[col] = out[col].astype("string").str.strip().str.lower()
    out["source"] = out["source"].fillna(source_name)
    out["event_type"] = out["event_type"].fillna("unknown")
    out["outcome"] = out["outcome"].fillna("unknown")
    out["severity"] = out["severity"].fillna("unknown")
    warnings = []
    for _, row in out.iterrows():
        w = []
        if pd.isna(row["timestamp"]): w.append("invalid_or_missing_timestamp")
        source_missing = pd.isna(row["source_ip"]) or row["source_ip"] == ""
        destination_missing = pd.isna(row["destination_ip"]) or row["destination_ip"] == ""
        if source_missing and destination_missing: w.append("missing_network_identity")
        warnings.append(";".join(w))
    out["normalization_warnings"] = warnings
    out["raw_record"] = [{str(k): _raw_value(v) for k, v in row.items()} for row in df.to_dict("records")]
    return out.reset_index(drop=True)

def validate_normalized(events: pd.DataFrame) -> dict:
    missing = sorted(set(CANONICAL) - set(events.columns))
    invalid_ts = int(events["timestamp"].isna().sum()) if "timestamp" in events else len(events)
    warnings = int(events["normalization_warnings"].ne("").sum()) if "normalization_warnings" in events else len(events)
    return {"rows": int(len(events)), "missing_columns": missing, "invalid_timestamps": invalid_ts,
            "rows_with_warnings": warnings, "valid": not missing and invalid_ts == 0}
