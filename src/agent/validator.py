"""Validadores estrictos para entradas y reportes del agente SOC.

No se utiliza eval, ejecución de comandos, acceso a red ni interpretación de
logs como instrucciones. Las validaciones son puramente locales.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, Sequence

from .schemas import (
    ALLOWED_CONFIDENCE,
    ALLOWED_HUMAN_DECISIONS,
    ALLOWED_PRIORITIES,
    ALLOWED_STATUSES,
    CASE_INPUT_REQUIRED_FIELDS,
    EVIDENCE_REQUIRED_FIELDS,
    EVENT_REQUIRED_FIELDS,
    HUMAN_VALIDATION_REQUIRED_FIELDS,
    REPORT_REQUIRED_FIELDS,
    SCHEMA_VERSION,
)


class ContractValidationError(ValueError):
    """La entrada o salida no cumple el contrato del agente."""


def _require_mapping(value: Any, name: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise ContractValidationError(f"{name} debe ser un objeto/diccionario")
    return value


def _require_nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractValidationError(f"{field} debe ser una cadena no vacía")
    return value.strip()


def _validate_timestamp(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ContractValidationError(f"{field} debe ser una fecha ISO-8601")
    candidate = value.strip()
    try:
        parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContractValidationError(f"{field} no es una fecha ISO-8601 válida") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ContractValidationError(f"{field} debe incluir zona horaria")


def validate_case_input(payload: Any) -> dict:
    """Valida un caso de investigación y devuelve una copia superficial segura.

    Requiere event_id únicos y timestamps con zona horaria. No elimina ni
    modifica campos adicionales: la evidencia original debe conservarse.
    """
    data = _require_mapping(payload, "payload")
    missing = [key for key in CASE_INPUT_REQUIRED_FIELDS if key not in data]
    if missing:
        raise ContractValidationError(f"Faltan campos del caso: {missing}")

    case_id = _require_nonempty_string(data["case_id"], "case_id")
    events = data["events"]
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)) or not events:
        raise ContractValidationError("events debe ser una lista no vacía")

    seen_ids = set()
    validated_events = []
    for index, raw_event in enumerate(events):
        event = _require_mapping(raw_event, f"events[{index}]")
        missing_event = [key for key in EVENT_REQUIRED_FIELDS if key not in event]
        if missing_event:
            raise ContractValidationError(
                f"events[{index}] carece de campos: {missing_event}"
            )

        event_id = _require_nonempty_string(
            event["event_id"], f"events[{index}].event_id"
        )
        if event_id in seen_ids:
            raise ContractValidationError(f"event_id duplicado: {event_id}")
        seen_ids.add(event_id)

        timestamp = event["timestamp"]
        _validate_timestamp(timestamp, f"events[{index}].timestamp")
        validated_event = dict(event)
        validated_event["event_id"] = event_id
        validated_event["timestamp"] = timestamp.strip()
        for field in ("source", "event_type", "outcome"):
            validated_event[field] = _require_nonempty_string(
                event[field], f"events[{index}].{field}"
            )

        # Copia para no alterar el objeto entregado por el llamador.
        validated_events.append(validated_event)

    result = dict(data)
    result["case_id"] = case_id
    result["events"] = validated_events
    return result


def validate_case_report(report: Any, valid_event_ids: Sequence[str]) -> dict:
    """Valida el reporte y verifica que toda evidencia cite IDs de entrada.

    El campo human_validation.required debe ser True y la decisión inicial
    debe ser pending. Esta versión no implementa todavía la persistencia de
    decisiones humanas.
    """
    data = _require_mapping(report, "report")
    missing = [key for key in REPORT_REQUIRED_FIELDS if key not in data]
    if missing:
        raise ContractValidationError(f"Faltan campos del reporte: {missing}")

    if data["schema_version"] != SCHEMA_VERSION:
        raise ContractValidationError("schema_version no compatible")
    _require_nonempty_string(data["case_id"], "case_id")

    if data["status"] not in ALLOWED_STATUSES:
        raise ContractValidationError("status no permitido")
    if data["priority"] not in ALLOWED_PRIORITIES:
        raise ContractValidationError("priority no permitido")
    if data["confidence"] not in ALLOWED_CONFIDENCE:
        raise ContractValidationError("confidence no permitido")

    _require_nonempty_string(data["hypothesis"], "hypothesis")

    evidence = data["evidence"]
    if not isinstance(evidence, list):
        raise ContractValidationError("evidence debe ser una lista")
    allowed_ids = set(valid_event_ids)
    for index, item in enumerate(evidence):
        item = _require_mapping(item, f"evidence[{index}]")
        missing_item = [key for key in EVIDENCE_REQUIRED_FIELDS if key not in item]
        if missing_item:
            raise ContractValidationError(
                f"evidence[{index}] carece de campos: {missing_item}"
            )
        event_id = _require_nonempty_string(
            item["event_id"], f"evidence[{index}].event_id"
        )
        if event_id not in allowed_ids:
            raise ContractValidationError(
                f"evidence referencia event_id no recibido: {event_id}"
            )
        _require_nonempty_string(item["source"], f"evidence[{index}].source")
        _require_nonempty_string(item["role"], f"evidence[{index}].role")

    for field in ("signals", "mitre_techniques", "limitations", "recommendations"):
        value = data[field]
        if not isinstance(value, list):
            raise ContractValidationError(f"{field} debe ser una lista")
        if any(not isinstance(item, str) or not item.strip() for item in value):
            raise ContractValidationError(f"{field} solo admite cadenas no vacías")

    human = _require_mapping(data["human_validation"], "human_validation")
    missing_human = [
        key for key in HUMAN_VALIDATION_REQUIRED_FIELDS if key not in human
    ]
    if missing_human:
        raise ContractValidationError(
            f"human_validation carece de campos: {missing_human}"
        )
    if human["required"] is not True:
        raise ContractValidationError("La validación humana debe ser obligatoria")
    if human["decision"] not in ALLOWED_HUMAN_DECISIONS:
        raise ContractValidationError("Decisión humana no permitida")
    if human["decision"] != "pending":
        raise ContractValidationError(
            "Un reporte nuevo debe iniciar con decisión humana pending"
        )
    if human["reviewer"] is not None or human["timestamp"] is not None:
        raise ContractValidationError(
            "Un reporte pendiente no debe inventar revisor ni timestamp"
        )

    return dict(data)
