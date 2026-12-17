"""Read-only ingestion adapter for Wazuh alerts.json / NDJSON exports."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Iterable
import pandas as pd
from src.ingestion.normalize import normalize_events, validate_normalized


def _first(mapping: dict, *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, ""):
            return value
    return None


def wazuh_alert_to_record(alert: dict) -> dict:
    """Map one Wazuh 4.x-style alert to the lab's canonical event schema.

    Deliberately does not infer source_ip from agent.ip or outcome from rule level.
    Original alert content is retained in raw_record by normalize_events().
    """
    if not isinstance(alert, dict):
        raise TypeError("Cada alerta Wazuh debe ser un objeto JSON")
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = mitre.get("id", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    record = {
        "timestamp": _first(alert, "timestamp", "@timestamp"),
        "source_ip": _first(data, "srcip", "src_ip", "source_ip", "client_ip"),
        "destination_ip": _first(data, "dstip", "dest_ip", "destination_ip"),
        "username": _first(data, "srcuser", "src_user", "user", "username", "dstuser"),
        "event_type": _first(rule, "description") or "wazuh_alert",
        "outcome": _first(data, "outcome", "status", "result", "action") or "unknown",
        "severity": rule.get("level"),
        "host": agent.get("name"),
        "event_id": _first(alert, "id"),
        "source": "wazuh",
        "wazuh_rule_id": rule.get("id"),
        "wazuh_rule_description": rule.get("description"),
        "wazuh_rule_groups": rule.get("groups", []),
        "wazuh_agent_id": agent.get("id"),
        "wazuh_agent_name": agent.get("name"),
        "wazuh_agent_ip": agent.get("ip"),
        "wazuh_location": alert.get("location"),
        "wazuh_full_log": alert.get("full_log"),
        "wazuh_mitre_ids": mitre_ids,
        "wazuh_raw": alert,
    }
    return record


def normalize_wazuh_alerts(alerts: Iterable[dict]) -> pd.DataFrame:
    """Convert parsed Wazuh alert objects into canonical normalized events."""
    records = [wazuh_alert_to_record(item) for item in alerts]
    if not records:
        empty = pd.DataFrame(columns=[
            "timestamp", "source_ip", "destination_ip", "username", "event_type",
            "outcome", "severity", "host", "event_id", "source",
            "normalization_warnings", "raw_record", "wazuh_rule_id",
            "wazuh_rule_description", "wazuh_rule_groups", "wazuh_agent_id",
            "wazuh_agent_name", "wazuh_agent_ip", "wazuh_location",
            "wazuh_full_log", "wazuh_mitre_ids", "wazuh_raw",
        ])
        return empty
    frame = pd.DataFrame(records)
    canonical = normalize_events(frame, source_name="wazuh")
    extra = [c for c in frame.columns if c.startswith("wazuh_")]
    for column in extra:
        canonical[column] = frame[column].values
    return canonical


def read_wazuh_alerts(path: str | Path) -> pd.DataFrame:
    """Read a Wazuh alerts.json file (one JSON alert per line).

    Fails closed on malformed lines and reports the exact line number; it never
    silently drops an alert. A JSON array file is also accepted.
    """
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8-sig")
    if not content.strip():
        return normalize_wazuh_alerts([])
    try:
        parsed = json.loads(content)
        if isinstance(parsed, list):
            alerts = parsed
        elif isinstance(parsed, dict):
            alerts = [parsed]
        else:
            raise ValueError("El JSON raíz debe ser objeto o lista")
    except json.JSONDecodeError:
        alerts = []
        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON inválido en línea {line_number}: {exc.msg}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"La línea {line_number} no contiene un objeto JSON")
            alerts.append(item)
    return normalize_wazuh_alerts(alerts)


def validate_wazuh_events(events: pd.DataFrame) -> dict:
    """Return canonical validation plus Wazuh-specific coverage diagnostics."""
    base = validate_normalized(events)
    return {
        **base,
        "wazuh_rows": int(len(events)),
        "missing_rule_ids": int(events["wazuh_rule_id"].isna().sum()) if "wazuh_rule_id" in events else len(events),
        "missing_agent_ids": int(events["wazuh_agent_id"].isna().sum()) if "wazuh_agent_id" in events else len(events),
        "missing_event_ids": int(events["event_id"].isna().sum()) if "event_id" in events else len(events),
        "source_is_wazuh": bool(events["source"].eq("wazuh").all()) if len(events) and "source" in events else len(events) == 0,
    }
