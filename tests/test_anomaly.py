import numpy as np
import pandas as pd
import pytest

from src.analytics.anomaly import (FEATURE_COLUMNS, RobustZDetector,
    deterministic_baseline, explain_window, extract_window_features, run_benchmark)


def test_extract_window_features_preserves_event_ids_and_aggregates():
    events = pd.DataFrame([
        {"timestamp":"2026-12-01T10:00:00Z", "source_ip":"203.0.113.5", "username":"a", "destination_ip":"10.0.0.1", "event_type":"login", "outcome":"failed", "severity":"5", "event_id":"e1"},
        {"timestamp":"2026-12-01T10:01:00Z", "source_ip":"203.0.113.5", "username":"b", "destination_ip":"10.0.0.2", "event_type":"login", "outcome":"success", "severity":"7", "event_id":"e2"},
    ])
    result = extract_window_features(events)
    assert len(result) == 1
    assert result.iloc[0].event_count == 2
    assert result.iloc[0].failed_count == 1
    assert result.iloc[0].event_ids == ["e1", "e2"]


def test_extract_empty_events_returns_schema():
    cols = ["timestamp", "source_ip", "username", "destination_ip", "event_type", "outcome", "severity", "event_id"]
    assert extract_window_features(pd.DataFrame(columns=cols)).empty


def test_baseline_and_explanation_are_deterministic():
    frame = pd.DataFrame([{"failed_count": 5, "unique_users": 1, "unique_destinations": 1}])
    assert deterministic_baseline(frame).tolist() == [1]
    assert "5 fallos" in explain_window(frame.iloc[0])[0]


def test_robust_z_detector_fits_and_predicts():
    normal = pd.DataFrame([{c: 1.0 for c in FEATURE_COLUMNS} for _ in range(12)])
    test = pd.DataFrame([{c: 1.0 for c in FEATURE_COLUMNS}, {**{c: 1.0 for c in FEATURE_COLUMNS}, "failed_count": 30.0}])
    model = RobustZDetector().fit(normal)
    assert model.predict(test).tolist() == [0, 1]


def test_benchmark_is_reproducible_and_has_three_models():
    rng = np.random.default_rng(9)
    rows = []
    for i in range(100):
        anomaly = int(i >= 75)
        rows.append({"event_count": int(rng.integers(1, 4)) + anomaly*8,
                     "failed_count": int(rng.integers(0, 2)) + anomaly*9,
                     "unique_users": int(rng.integers(1, 3)) + anomaly*5,
                     "unique_destinations": int(rng.integers(1, 3)) + anomaly*4,
                     "unique_event_types": int(rng.integers(1, 3)),
                     "failure_ratio": float(rng.uniform(0, .3)) + anomaly*.7,
                     "severity_max": float(rng.integers(1, 6)) + anomaly*5,
                     "is_anomaly": anomaly})
    data = pd.DataFrame(rows)
    first = run_benchmark(data)
    second = run_benchmark(data)
    assert first == second
    assert set(first["results"]) == {"deterministic_baseline", "isolation_forest", "robust_z"}
    assert all(0 <= m["f1"] <= 1 for m in first["results"].values())


def test_benchmark_rejects_missing_class():
    data = pd.DataFrame([{**{c: 1 for c in FEATURE_COLUMNS}, "is_anomaly": 0} for _ in range(20)])
    with pytest.raises(ValueError, match="ambas clases"):
        run_benchmark(data)
