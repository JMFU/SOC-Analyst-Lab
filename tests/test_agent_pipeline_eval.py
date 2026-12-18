import pytest
from evals.golden_soc import build_golden_cases, evaluate_golden_cases
from src.agent.pipeline import run_soc_case

def test_golden_dataset_has_50_cases():
    assert len(build_golden_cases()) == 50

def test_golden_evaluation_is_reproducible_and_traceable():
    result = evaluate_golden_cases()
    assert result["case_count"] == 50 and result["passed"]
    assert result["evidence_traceability_rate"] == 1.0
    assert result["human_validation_schema_rate"] == 1.0

def test_pipeline_is_read_only_and_requires_human():
    case = {"case_id": "PIPE-1", "events": [
        {"event_id": "e1", "timestamp": "2026-12-17T10:00:00Z", "source": "wazuh", "event_type": "auth", "outcome": "failed"}]}
    result = run_soc_case(case)
    assert result["execution"]["read_only"] is True
    assert result["report"]["human_validation"]["decision"] == "pending"

def test_pipeline_rejects_invalid_case():
    with pytest.raises(ValueError):
        run_soc_case({"case_id": "bad", "events": []})
