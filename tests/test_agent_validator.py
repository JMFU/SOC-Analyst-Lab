import pytest

from src.agent.schemas import SCHEMA_VERSION
from src.agent.validator import (
    ContractValidationError,
    validate_case_input,
    validate_case_report,
)


def valid_input():
    return {
        "case_id": "CASE-0001",
        "events": [
            {
                "event_id": "evt-001",
                "timestamp": "2026-12-17T10:00:00Z",
                "source": "wazuh",
                "event_type": "authentication",
                "outcome": "failed",
                "full_log": "untrusted event text",
            }
        ],
    }


def valid_report():
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": "CASE-0001",
        "status": "requires_human_validation",
        "priority": "high",
        "hypothesis": "Repeated authentication failures require review",
        "confidence": "medium",
        "evidence": [
            {"event_id": "evt-001", "source": "wazuh", "role": "failed_authentication"}
        ],
        "signals": ["repeated_authentication_failures"],
        "mitre_techniques": ["T1110"],
        "limitations": ["The events do not prove account compromise"],
        "recommendations": ["Review the source events and account context"],
        "human_validation": {
            "required": True,
            "decision": "pending",
            "reviewer": None,
            "timestamp": None,
        },
    }


def test_valid_input_is_accepted_and_preserves_extra_fields():
    payload = valid_input()
    result = validate_case_input(payload)
    assert result["case_id"] == "CASE-0001"
    assert result["events"][0]["full_log"] == "untrusted event text"
    assert payload["events"][0]["event_id"] == "evt-001"

def test_input_normalizes_event_identity_and_fields_for_lookup():
    payload = valid_input()
    payload["events"][0].update({
        "event_id": " evt-001 ",
        "timestamp": " 2026-12-17T10:00:00Z ",
        "source": " wazuh ",
        "event_type": " authentication ",
        "outcome": " failed ",
    })
    result = validate_case_input(payload)
    event = result["events"][0]
    assert event["event_id"] == "evt-001"
    assert event["timestamp"] == "2026-12-17T10:00:00Z"
    assert event["source"] == "wazuh"
    assert event["event_type"] == "authentication"
    assert event["outcome"] == "failed"
    assert payload["events"][0]["event_id"] == " evt-001 "


def test_input_rejects_missing_case_id():
    payload = valid_input()
    del payload["case_id"]
    with pytest.raises(ContractValidationError, match="Faltan campos"):
        validate_case_input(payload)


def test_input_rejects_empty_events():
    payload = valid_input()
    payload["events"] = []
    with pytest.raises(ContractValidationError, match="lista no vacía"):
        validate_case_input(payload)


def test_input_rejects_duplicate_event_ids():
    payload = valid_input()
    payload["events"].append(dict(payload["events"][0]))
    with pytest.raises(ContractValidationError, match="duplicado"):
        validate_case_input(payload)


def test_input_rejects_naive_timestamp():
    payload = valid_input()
    payload["events"][0]["timestamp"] = "2026-12-17T10:00:00"
    with pytest.raises(ContractValidationError, match="zona horaria"):
        validate_case_input(payload)


def test_input_rejects_invalid_timestamp():
    payload = valid_input()
    payload["events"][0]["timestamp"] = "not-a-date"
    with pytest.raises(ContractValidationError, match="ISO-8601 válida"):
        validate_case_input(payload)


def test_input_rejects_missing_event_source():
    payload = valid_input()
    del payload["events"][0]["source"]
    with pytest.raises(ContractValidationError, match="carece de campos"):
        validate_case_input(payload)


def test_input_rejects_non_mapping_event():
    payload = valid_input()
    payload["events"] = ["not-an-object"]
    with pytest.raises(ContractValidationError, match="objeto/diccionario"):
        validate_case_input(payload)


def test_report_is_accepted_when_evidence_exists():
    result = validate_case_report(valid_report(), ["evt-001"])
    assert result["human_validation"]["decision"] == "pending"


def test_report_rejects_unknown_event_reference():
    report = valid_report()
    report["evidence"][0]["event_id"] = "evt-does-not-exist"
    with pytest.raises(ContractValidationError, match="no recibido"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_human_validation_disabled():
    report = valid_report()
    report["human_validation"]["required"] = False
    with pytest.raises(ContractValidationError, match="obligatoria"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_pre_decided_case():
    report = valid_report()
    report["human_validation"]["decision"] = "accepted"
    with pytest.raises(ContractValidationError, match="pending"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_invalid_priority():
    report = valid_report()
    report["priority"] = "emergency"
    with pytest.raises(ContractValidationError, match="priority"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_invalid_schema_version():
    report = valid_report()
    report["schema_version"] = "99.0"
    with pytest.raises(ContractValidationError, match="schema_version"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_non_list_signals():
    report = valid_report()
    report["signals"] = "one-signal"
    with pytest.raises(ContractValidationError, match="signals debe ser una lista"):
        validate_case_report(report, ["evt-001"])


def test_report_rejects_invented_reviewer_for_pending_case():
    report = valid_report()
    report["human_validation"]["reviewer"] = "analyst-1"
    with pytest.raises(ContractValidationError, match="no debe inventar"):
        validate_case_report(report, ["evt-001"])
