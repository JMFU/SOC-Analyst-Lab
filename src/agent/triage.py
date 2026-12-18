"""Deterministic, read-only triage engine for the supervised SOC agent.

Only structured signals with traceable event IDs influence the result. Text from
logs, rule descriptions, and external records is never interpreted as instructions.
The engine creates an investigation hypothesis, not an incident verdict.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .validator import validate_case_input, validate_case_report

LIMITATIONS = [
    "El triage es heurístico y no confirma un incidente.",
    "Una correlación temporal no demuestra causalidad ni actividad maliciosa.",
    "Una anomalía depende del detector, sus datos y su calibración.",
    "La legitimidad de la cuenta, IP, host y actividad requiere contexto humano.",
    "Los datos textuales de eventos y reglas se tratan como contenido no confiable.",
]
AUTH_RECOMMENDATIONS = [
    "Verificar con el propietario de la cuenta si el acceso exitoso fue legítimo.",
    "Revisar los eventos de autenticación originales y el contexto temporal.",
    "Corroborar la IP de origen con inventario y fuentes autorizadas.",
]
MULTI_HOST_RECOMMENDATIONS = [
    "Verificar si la comunicación entre los hosts corresponde a la topología y operación esperadas.",
    "Revisar los eventos originales y la identidad del activo de origen.",
]
ANOMALY_RECOMMENDATIONS = [
    "Inspeccionar las características de la ventana y compararlas con una línea base pertinente.",
    "Comprobar la calidad de los datos y el umbral/configuración del detector.",
]
GENERAL_RECOMMENDATIONS = [
    "Recopilar contexto adicional antes de escalar o cerrar la investigación."
]


class TriageInputError(ValueError):
    """Raised when triage evidence is malformed or cannot be safely linked."""


def _records(value: Any, name: str) -> list[dict]:
    """Accept records or a read-only lookup result containing ``records``."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        value = value.get("records")
    if value is None:
        return []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise TriageInputError(f"{name} debe ser una secuencia de registros")
    result = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise TriageInputError(f"{name}[{index}] debe ser un objeto")
        result.append(dict(item))
    return result


def _event_id_list(record: Mapping) -> set[str]:
    value = record.get("event_ids")
    if not isinstance(value, (list, tuple, set)):
        return set()
    return {item.strip() for item in value if isinstance(item, str) and item.strip()}


def _mitre_ids(events: list[dict]) -> list[str]:
    found = set()
    for event in events:
        value = event.get("wazuh_mitre_ids", event.get("mitre_ids", []))
        candidates = [value] if isinstance(value, str) else value if isinstance(value, (list, tuple, set)) else []
        for item in candidates:
            if isinstance(item, str) and item.strip():
                found.add(item.strip())
    return sorted(found)


def triage_case(case: Any, *, correlations: Any = None, anomalies: Any = None) -> dict:
    """Build a schema-1.0 triage report from a validated case.

    Supported correlation types: ``failures_then_success`` and
    ``single_source_multi_host``. An anomaly contributes only when
    ``is_anomaly is True``. All supporting records must share at least one
    event_id with the case. No free-text source field can change the result.
    """
    validated = validate_case_input(case)
    events = validated["events"]
    events_by_id = {event["event_id"]: event for event in events}
    valid_ids = set(events_by_id)

    correlation_records = _records(correlations, "correlations")
    anomaly_records = _records(anomalies, "anomalies")
    linked_auth, linked_multi, linked_anomaly = [], [], []
    ignored_unlinked = 0

    for record in correlation_records:
        ids = _event_id_list(record) & valid_ids
        kind = record.get("correlation")
        if kind is not None and not isinstance(kind, str):
            raise TriageInputError("correlation debe ser una cadena")
        if kind not in {"failures_then_success", "single_source_multi_host"}:
            continue
        if not ids:
            ignored_unlinked += 1
            continue
        (linked_auth if kind == "failures_then_success" else linked_multi).append((record, ids))

    for record in anomaly_records:
        if record.get("is_anomaly") is not True:
            continue
        ids = _event_id_list(record) & valid_ids
        if not ids:
            ignored_unlinked += 1
            continue
        linked_anomaly.append((record, ids))

    signal_descriptions = []
    evidence_roles: dict[str, set[str]] = {}

    def add_evidence(ids: set[str], role: str) -> None:
        for event_id in ids:
            evidence_roles.setdefault(event_id, set()).add(role)

    if linked_auth:
        signal_descriptions.append("correlation:failures_then_success — fallos de autenticación seguidos de acceso exitoso")
        for _, ids in linked_auth:
            add_evidence(ids, "authentication_sequence")
    if linked_multi:
        signal_descriptions.append("correlation:single_source_multi_host — una IP contactó múltiples hosts")
        for _, ids in linked_multi:
            add_evidence(ids, "multi_host_activity")
    if linked_anomaly:
        signal_descriptions.append("detector:is_anomaly — una o más ventanas fueron marcadas como anómalas")
        for _, ids in linked_anomaly:
            add_evidence(ids, "anomaly_window")

    evidence = []
    for event_id in sorted(evidence_roles):
        event = events_by_id[event_id]
        evidence.append({"event_id": event_id, "source": event["source"], "role": "+".join(sorted(evidence_roles[event_id]))})

    signal_event_sets = [
        set().union(*(ids for _, ids in group))
        for group in (linked_auth, linked_multi, linked_anomaly)
        if group
    ]
    signal_families = len(signal_event_sets)
    has_signal = signal_families > 0
    # High confidence requires corroborating signal families with disjoint
    # event lineage; overlapping signals are not treated as independent.
    disjoint_corroboration = any(
        signal_event_sets[i].isdisjoint(signal_event_sets[j])
        for i in range(len(signal_event_sets))
        for j in range(i + 1, len(signal_event_sets))
    )
    if linked_auth:
        priority = "high"
    elif linked_multi or linked_anomaly:
        priority = "medium"
    else:
        priority = "undetermined"

    if not has_signal:
        confidence = "undetermined"
        status = "insufficient_evidence"
        hypothesis = ("La evidencia disponible no contiene señales estructuradas y trazables "
                      "suficientes para formular una hipótesis operativa.")
        recommendations = list(GENERAL_RECOMMENDATIONS)
    else:
        status = "requires_human_validation"
        confidence = "high" if disjoint_corroboration else "medium" if (linked_auth or linked_multi) else "low"
        hypotheses, recommendations = [], []
        if linked_auth:
            hypotheses.append("Se observó una secuencia de fallos de autenticación seguida de un acceso exitoso; debe verificarse si el acceso fue legítimo.")
            recommendations.extend(AUTH_RECOMMENDATIONS)
        if linked_multi:
            hypotheses.append("Una misma IP de origen contactó múltiples hosts; esto no demuestra movimiento lateral.")
            recommendations.extend(MULTI_HOST_RECOMMENDATIONS)
        if linked_anomaly:
            hypotheses.append("El detector marcó una o más ventanas como anómalas; la señal requiere revisión contextual y no confirma actividad maliciosa.")
            recommendations.extend(ANOMALY_RECOMMENDATIONS)
        hypothesis = " ".join(hypotheses)

    limitations = list(LIMITATIONS)
    if ignored_unlinked:
        limitations.append(f"Se ignoraron {ignored_unlinked} señales sin event_id coincidente con el caso.")
    if not evidence:
        limitations.append("No se generó evidencia atribuible: las señales disponibles no pudieron vincularse a los event_id del caso.")

    report = {
        "schema_version": "1.0",
        "case_id": validated["case_id"],
        "status": status,
        "priority": priority,
        "hypothesis": hypothesis,
        "confidence": confidence,
        "evidence": evidence,
        "signals": signal_descriptions,
        "mitre_techniques": _mitre_ids(events),
        "limitations": limitations,
        "recommendations": list(dict.fromkeys(recommendations)),
        "human_validation": {"required": True, "decision": "pending", "reviewer": None, "timestamp": None},
    }
    return validate_case_report(report, valid_event_ids=sorted(valid_ids))
