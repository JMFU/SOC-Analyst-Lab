import json
import pytest
from src.agent.review import create_review_event, record_review, ReviewValidationError
from src.agent.audit import append_audit_event, verify_audit_log, AuditIntegrityError

def report():
    return {"case_id": "C-1", "human_validation": {"required": True, "decision": "pending"}}

def test_review_event_does_not_mutate_original():
    original = report()
    event = create_review_event(original, decision="accepted", reviewer="analyst-01",
        justification="Corroborated with authorized asset owner.", timestamp="2026-12-18T12:00:00Z")
    assert original["human_validation"]["decision"] == "pending"
    assert event["decision"] == "accepted" and len(event["report_sha256"]) == 64

def test_review_requires_reviewer_and_justification():
    with pytest.raises(ReviewValidationError):
        create_review_event(report(), decision="rejected", reviewer=" ", justification="Not enough.")
    with pytest.raises(ReviewValidationError):
        create_review_event(report(), decision="rejected", reviewer="analyst", justification="short")

def test_review_rejects_malformed_human_validation():
    malformed = {"case_id": "C-1", "human_validation": "pending"}
    with pytest.raises(ReviewValidationError, match="debe ser un objeto"):
        create_review_event(malformed, decision="accepted", reviewer="analyst",
            justification="Reviewed supporting evidence.")

def test_review_rejects_invalid_transition():
    with pytest.raises(ReviewValidationError, match="transición"):
        create_review_event(report(), decision="accepted", reviewer="analyst",
            justification="Evidence checked carefully.", previous_decision="accepted")

def test_review_requires_utc_timestamp():
    with pytest.raises(ReviewValidationError, match="UTC"):
        create_review_event(report(), decision="escalated", reviewer="analyst",
            justification="Escalating for further specialist review.", timestamp="2026-12-18T12:00:00-06:00")

def test_audit_append_and_verify(tmp_path):
    path = tmp_path / "audit.jsonl"
    append_audit_event(path, {"decision": "accepted", "case_id": "C-1"})
    append_audit_event(path, {"decision": "rejected", "case_id": "C-2"})
    result = verify_audit_log(path)
    assert result["valid"] and result["records"] == 2

def test_audit_detects_modified_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    append_audit_event(path, {"decision": "accepted", "case_id": "C-1"})
    record = json.loads(path.read_text())
    record["event"]["decision"] = "rejected"
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(AuditIntegrityError, match="hash"):
        verify_audit_log(path)

def test_audit_detects_deleted_middle_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    for i in range(3): append_audit_event(path, {"case_id": str(i)})
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n" + lines[2] + "\n")
    with pytest.raises(AuditIntegrityError):
        verify_audit_log(path)

@pytest.mark.parametrize("content", ["1\n", "[]\n", '{"event": [], "sequence": 1}\n'])
def test_audit_rejects_non_object_records_and_events(tmp_path, content):
    path = tmp_path / "audit.jsonl"
    path.write_text(content)
    with pytest.raises(AuditIntegrityError):
        verify_audit_log(path)


def test_record_review_enforces_transition_from_audit_history(tmp_path):
    path = tmp_path / "reviews.jsonl"
    original = report()
    record_review(path, original, decision="needs_more_evidence", reviewer="analyst-a",
        justification="Need additional endpoint telemetry.")
    record_review(path, original, decision="escalated", reviewer="analyst-b",
        justification="Escalating after collecting the requested context.")
    result = verify_audit_log(path)
    assert result["records"] == 2

def test_record_review_rejects_duplicate_or_terminal_transition(tmp_path):
    path = tmp_path / "reviews.jsonl"
    original = report()
    record_review(path, original, decision="accepted", reviewer="analyst-a",
        justification="Evidence confirmed with system owner.")
    with pytest.raises(ReviewValidationError, match="transición"):
        record_review(path, original, decision="rejected", reviewer="analyst-b",
            justification="Second incompatible decision attempt.")
