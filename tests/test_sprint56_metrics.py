import pytest
import json
import sys

from evals.metrics import classification_metrics, validate_adjudication_metadata
from evals.run_metrics import main


def test_metrics_perfect_classifier():
    result = classification_metrics(["benign", "incident"], ["benign", "incident"])
    assert result["accuracy"] == 1.0
    assert result["macro_f1"] == 1.0


def test_metrics_detect_false_positive_and_false_negative():
    result = classification_metrics(
        ["benign", "incident"], ["incident", "benign"]
    )
    assert result["accuracy"] == 0.0
    assert result["per_class"]["incident"]["recall"] == 0.0
    assert result["per_class"]["incident"]["precision"] == 0.0


def test_metrics_reject_different_lengths():
    with pytest.raises(ValueError):
        classification_metrics(["benign"], [])


def test_independent_metadata_requires_two_reviewers_and_test_split():
    valid = {
        "ground_truth_source": "analyst_adjudicated",
        "reviewers": ["analyst-a", "analyst-b"],
        "disagreements_resolved": True,
        "split": "test",
    }
    assert validate_adjudication_metadata(valid)
    invalid = dict(valid, reviewers=["analyst-a"])
    with pytest.raises(ValueError):
        validate_adjudication_metadata(invalid)
    invalid = dict(valid, reviewers=["analyst-a", " analyst-a "])
    with pytest.raises(ValueError):
        validate_adjudication_metadata(invalid)


def test_synthetic_data_cannot_be_claimed_as_independent():
    with pytest.raises(ValueError):
        validate_adjudication_metadata({
            "ground_truth_source": "synthetic",
            "reviewers": ["a", "b"],
            "disagreements_resolved": True,
            "split": "test",
        })


def test_metrics_cli_writes_parseable_json(tmp_path, monkeypatch, capsys):
    metadata = {
        "ground_truth_source": "analyst_adjudicated",
        "reviewers": ["analyst-a", "analyst-b"],
        "disagreements_resolved": True,
        "split": "test",
    }
    gold = tmp_path / "gold.json"
    predictions = tmp_path / "predictions.json"
    output = tmp_path / "results" / "metrics.json"
    gold.write_text(json.dumps({"metadata": metadata, "cases": [
        {"case_id": "case-1", "label": "benign"},
        {"case_id": "case-2", "label": "incident"},
    ]}), encoding="utf-8")
    predictions.write_text(json.dumps({"cases": [
        {"case_id": "case-1", "label": "benign"},
        {"case_id": "case-2", "label": "benign"},
    ]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "run_metrics", "--gold", str(gold), "--predictions", str(predictions),
        "--output", str(output),
    ])

    main()

    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["case_count"] == 2
    assert result["metrics"]["accuracy"] == 0.5
    assert json.loads(capsys.readouterr().out)["benchmark_type"] == "independently_adjudicated_test"


def test_metrics_cli_rejects_duplicate_case_ids(tmp_path, monkeypatch):
    metadata = {
        "ground_truth_source": "analyst_adjudicated",
        "reviewers": ["analyst-a", "analyst-b"],
        "disagreements_resolved": True,
        "split": "test",
    }
    gold = tmp_path / "gold.json"
    predictions = tmp_path / "predictions.json"
    gold.write_text(json.dumps({"metadata": metadata, "cases": [
        {"case_id": "duplicate", "label": "benign"},
        {"case_id": "duplicate", "label": "incident"},
    ]}), encoding="utf-8")
    predictions.write_text(json.dumps({"cases": [
        {"case_id": "duplicate", "label": "benign"},
    ]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "run_metrics", "--gold", str(gold), "--predictions", str(predictions),
    ])

    with pytest.raises(ValueError, match="duplicate case_id"):
        main()
