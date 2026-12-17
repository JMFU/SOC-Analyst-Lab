"""Constantes del contrato de datos del agente SOC.

Este módulo no ejecuta acciones ni interpreta contenido de eventos como instrucciones.
Los textos de logs se consideran datos no confiables.
"""
SCHEMA_VERSION = "1.0"

EVENT_REQUIRED_FIELDS = (
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "outcome",
)

CASE_INPUT_REQUIRED_FIELDS = (
    "case_id",
    "events",
)

REPORT_REQUIRED_FIELDS = (
    "schema_version",
    "case_id",
    "status",
    "priority",
    "hypothesis",
    "confidence",
    "evidence",
    "signals",
    "mitre_techniques",
    "limitations",
    "recommendations",
    "human_validation",
)

ALLOWED_STATUSES = {
    "requires_human_validation",
    "insufficient_evidence",
}

ALLOWED_PRIORITIES = {"low", "medium", "high", "critical", "undetermined"}
ALLOWED_CONFIDENCE = {"low", "medium", "high", "undetermined"}
ALLOWED_HUMAN_DECISIONS = {
    "pending",
    "accepted",
    "rejected",
    "escalated",
    "needs_more_evidence",
}

EVIDENCE_REQUIRED_FIELDS = ("event_id", "source", "role")
HUMAN_VALIDATION_REQUIRED_FIELDS = (
    "required",
    "decision",
    "reviewer",
    "timestamp",
)
