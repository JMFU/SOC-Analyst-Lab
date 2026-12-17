"""Local, read-only investigation tools for the supervised SOC agent.

Inputs are in-memory records (pandas DataFrames or sequences of mappings).
The module performs no filesystem, network, shell, Wazuh API, or response actions.
All source text (including Wazuh descriptions and logs) is treated as untrusted data.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

import pandas as pd


class ToolValidationError(ValueError):
    """Raised when a read-only investigation query is invalid."""


MAX_LIMIT = 500


def _records(data: Any, name: str) -> list[dict]:
    if isinstance(data, pd.DataFrame):
        return data.to_dict(orient="records")
    if isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)):
        result = []
        for index, item in enumerate(data):
            if not isinstance(item, Mapping):
                raise ToolValidationError(f"{name}[{index}] debe ser un objeto/diccionario")
            result.append(dict(item))
        return result
    raise ToolValidationError(f"{name} debe ser DataFrame o secuencia de objetos")


def _json_safe(value: Any) -> Any:
    """Convert common pandas/numpy values without interpreting their contents."""
    if value is None:
        return None
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if value is pd.NA:
        return None
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if hasattr(value, "item"):
        try:
            return value.item()
        except (ValueError, TypeError):
            pass
    return value


def _limit(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_LIMIT:
        raise ToolValidationError(f"limit debe ser un entero entre 1 y {MAX_LIMIT}")
    return value


def _string_set(values: Sequence[str] | None, field: str) -> set[str] | None:
    if values is None:
        return None
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or not values:
        raise ToolValidationError(f"{field} debe ser una secuencia no vacía de cadenas")
    result = set()
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ToolValidationError(f"Cada valor de {field} debe ser una cadena no vacía")
        result.add(value.strip())
    return result


def _time_bound(value: str | None, field: str) -> pd.Timestamp | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ToolValidationError(f"{field} debe ser una fecha ISO-8601 con zona horaria")
    try:
        parsed = pd.Timestamp(value)
    except (TypeError, ValueError) as exc:
        raise ToolValidationError(f"{field} no es una fecha válida") from exc
    if parsed.tzinfo is None:
        raise ToolValidationError(f"{field} debe incluir zona horaria")
    return parsed.tz_convert("UTC")


def _within_time(row: Mapping, start: pd.Timestamp | None, end: pd.Timestamp | None,
                 timestamp_field: str = "timestamp") -> bool:
    if start is None and end is None:
        return True
    value = row.get(timestamp_field)
    if value is None or pd.isna(value):
        return False
    try:
        stamp = pd.to_datetime(value, utc=True, errors="coerce")
    except (TypeError, ValueError):
        return False
    if pd.isna(stamp):
        return False
    return (start is None or stamp >= start) and (end is None or stamp <= end)


def _result(tool: str, rows: list[dict], limit: int, **metadata: Any) -> dict:
    selected = rows[:limit]
    return {
        "tool": tool,
        "count": len(selected),
        "truncated": len(rows) > limit,
        "records": [_json_safe(row) for row in selected],
        **metadata,
    }


def lookup_events(
    events: Any,
    *,
    event_ids: Sequence[str] | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    host: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = 100,
) -> dict:
    """Retrieve normalized events by exact IDs and/or explicit metadata filters.

    If exact IDs are requested, absent IDs are reported in ``missing_event_ids``.
    A query must contain at least one selector; unbounded table dumps are rejected.
    """
    rows = _records(events, "events")
    requested = _string_set(event_ids, "event_ids")
    start, end = _time_bound(start_time, "start_time"), _time_bound(end_time, "end_time")
    if start is not None and end is not None and start > end:
        raise ToolValidationError("start_time no puede ser posterior a end_time")
    filters = {"source_ip": source_ip, "username": username, "host": host}
    for field, value in filters.items():
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ToolValidationError(f"{field} debe ser una cadena no vacía")
    if requested is None and not any(v is not None for v in filters.values()) and start is None and end is None:
        raise ToolValidationError("Se requiere al menos un filtro para consultar eventos")

    matches = []
    all_available_ids = {
        row.get("event_id") for row in rows
        if isinstance(row.get("event_id"), str)
    }
    for row in rows:
        event_id = row.get("event_id")
        if requested is not None and event_id not in requested:
            continue
        if any(value is not None and str(row.get(field, "")).strip() != value.strip()
               for field, value in filters.items()):
            continue
        if not _within_time(row, start, end):
            continue
        matches.append(row)
    missing = sorted(requested - all_available_ids) if requested is not None else []
    return _result("event_lookup", matches, _limit(limit), missing_event_ids=missing)


def _row_event_ids(row: Mapping) -> set[str]:
    values = row.get("event_ids", [])
    if not isinstance(values, (list, tuple, set)):
        return set()
    return {str(value) for value in values if value is not None and str(value).strip()}


def lookup_correlations(
    correlations: Any,
    *,
    event_ids: Sequence[str] | None = None,
    source_ip: str | None = None,
    correlation_type: str | None = None,
    limit: int = 100,
) -> dict:
    """Retrieve correlation records; event-ID filtering requires traceable IDs."""
    rows = _records(correlations, "correlations")
    requested = _string_set(event_ids, "event_ids")
    if requested is None and source_ip is None and correlation_type is None:
        raise ToolValidationError("Se requiere event_ids, source_ip o correlation_type")
    for field, value in (("source_ip", source_ip), ("correlation_type", correlation_type)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ToolValidationError(f"{field} debe ser una cadena no vacía")
    matches = []
    for row in rows:
        if requested is not None and not (requested & _row_event_ids(row)):
            continue
        if source_ip is not None and str(row.get("source_ip", "")).strip() != source_ip.strip():
            continue
        if correlation_type is not None and row.get("correlation") != correlation_type:
            continue
        matches.append(row)
    return _result("correlation_lookup", matches, _limit(limit))


def lookup_anomalies(
    windows: Any,
    *,
    event_ids: Sequence[str] | None = None,
    source_ip: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = 100,
) -> dict:
    """Retrieve anomaly windows using source IP, event IDs, and/or time bounds."""
    rows = _records(windows, "windows")
    requested = _string_set(event_ids, "event_ids")
    start, end = _time_bound(start_time, "start_time"), _time_bound(end_time, "end_time")
    if start is not None and end is not None and start > end:
        raise ToolValidationError("start_time no puede ser posterior a end_time")
    if requested is None and source_ip is None and start is None and end is None:
        raise ToolValidationError("Se requiere event_ids, source_ip o un límite temporal")
    if source_ip is not None and (not isinstance(source_ip, str) or not source_ip.strip()):
        raise ToolValidationError("source_ip debe ser una cadena no vacía")
    matches = []
    for row in rows:
        if requested is not None and not (requested & _row_event_ids(row)):
            continue
        if source_ip is not None and str(row.get("source_ip", "")).strip() != source_ip.strip():
            continue
        if not _within_time(row, start, end, timestamp_field="window_start"):
            continue
        matches.append(row)
    return _result("anomaly_lookup", matches, _limit(limit))


def lookup_wazuh_rules(
    events: Any,
    *,
    rule_ids: Sequence[str] | None = None,
    agent_id: str | None = None,
    limit: int = 100,
) -> dict:
    """Return distinct Wazuh rule metadata present in an authorized local export."""
    rows = _records(events, "events")
    requested = _string_set(rule_ids, "rule_ids")
    if requested is None and agent_id is None:
        raise ToolValidationError("Se requiere rule_ids o agent_id")
    if agent_id is not None and (not isinstance(agent_id, str) or not agent_id.strip()):
        raise ToolValidationError("agent_id debe ser una cadena no vacía")
    found = {}
    for row in rows:
        rule_id = row.get("wazuh_rule_id")
        if rule_id is None:
            continue
        rule_key = str(rule_id)
        if requested is not None and rule_key not in requested:
            continue
        if agent_id is not None and str(row.get("wazuh_agent_id", "")).strip() != agent_id.strip():
            continue
        key = (rule_key, str(row.get("wazuh_agent_id", "")))
        found.setdefault(key, {
            "wazuh_rule_id": rule_key,
            "wazuh_rule_description": row.get("wazuh_rule_description"),
            "wazuh_rule_groups": row.get("wazuh_rule_groups", []),
            "wazuh_mitre_ids": row.get("wazuh_mitre_ids", []),
            "wazuh_agent_id": row.get("wazuh_agent_id"),
            "wazuh_agent_name": row.get("wazuh_agent_name"),
            "source": row.get("source", "wazuh"),
        })
    missing = sorted(requested - {key[0] for key in found}) if requested is not None else []
    return _result("wazuh_rule_lookup", list(found.values()), _limit(limit),
                   missing_rule_ids=missing)
