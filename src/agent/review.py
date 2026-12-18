"""Human review events; the original triage report is never modified."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from collections.abc import Mapping

DECISIONS = {"accepted", "rejected", "escalated", "needs_more_evidence"}
TRANSITIONS = {"pending": DECISIONS, "needs_more_evidence": {"accepted", "rejected", "escalated"}}

class ReviewValidationError(ValueError):
    pass

def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def report_digest(report):
    if not isinstance(report, dict):
        raise ReviewValidationError("report debe ser un objeto")
    return sha256(canonical_json(report).encode("utf-8")).hexdigest()

def create_review_event(report, *, decision, reviewer, justification, timestamp=None,
                        previous_decision="pending"):
    if not isinstance(report, dict):
        raise ReviewValidationError("report debe ser un objeto")
    if decision not in DECISIONS:
        raise ReviewValidationError("decision no permitida")
    if previous_decision not in TRANSITIONS or decision not in TRANSITIONS[previous_decision]:
        raise ReviewValidationError("transición de decisión no permitida")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ReviewValidationError("reviewer debe identificar al analista")
    if not isinstance(justification, str) or len(justification.strip()) < 10:
        raise ReviewValidationError("justification debe contener al menos 10 caracteres")
    human = report.get("human_validation")
    if not isinstance(human, Mapping):
        raise ReviewValidationError("human_validation debe ser un objeto")
    if human.get("required") is not True or human.get("decision") != "pending":
        raise ReviewValidationError("el reporte original debe exigir HITL y conservar pending")
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise ReviewValidationError("timestamp ISO-8601 inválido") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ReviewValidationError("timestamp debe estar expresado en UTC")
    return {
        "event_type": "human_review", "case_id": report.get("case_id"),
        "report_sha256": report_digest(report), "previous_decision": previous_decision,
        "decision": decision, "reviewer": reviewer.strip(), "timestamp": timestamp,
        "justification": justification.strip(),
    }


def record_review(path, report, *, decision, reviewer, justification, timestamp=None):
    """Derive the previous decision from the verified audit log and append safely.

    A single writer process is required; concurrent writers are not coordinated.
    """
    from .audit import append_audit_event, read_audit_events
    digest = report_digest(report)
    previous = "pending"
    for event in read_audit_events(path):
        if event.get("event_type") == "human_review" and event.get("case_id") == report.get("case_id"):
            if event.get("report_sha256") != digest:
                raise ReviewValidationError("el caso ya tiene revisiones ligadas a otro hash de reporte")
            previous = event.get("decision")
    review = create_review_event(
        report, decision=decision, reviewer=reviewer, justification=justification,
        timestamp=timestamp, previous_decision=previous,
    )
    return append_audit_event(path, review)
