import pandas as pd
import pytest
from src.detection.brute_force import DetectionConfig, detect_auth_attacks, evaluate_alerts

def events(rows):
    return pd.DataFrame(rows, columns=["timestamp", "source_ip", "username", "outcome"])

def test_guessing_and_generic_brute_force():
    rows = [(f"2026-01-01T10:0{i}:00Z", "203.0.113.10", "ana", "failed") for i in range(6)]
    alerts = detect_auth_attacks(events(rows), DetectionConfig(10, 5, 10, 6))
    assert {"password_guessing", "brute_force"}.issubset(set(alerts.detection))
    assert alerts[alerts.detection == "password_guessing"].iloc[0].mitre_attack == "T1110.001"

def test_password_spraying():
    rows = [(f"2026-01-01T10:{i:02d}:00Z", "203.0.113.20", f"user{i}", "failed") for i in range(10)]
    alerts = detect_auth_attacks(events(rows), DetectionConfig(10, 5, 8, 20))
    assert "password_spraying" in set(alerts.detection)
    assert alerts[alerts.detection == "password_spraying"].iloc[0].mitre_attack == "T1110.003"

def test_successes_not_counted():
    rows = [(f"2026-01-01T10:0{i}:00Z", "203.0.113.30", "ana", "success") for i in range(8)]
    assert detect_auth_attacks(events(rows)).empty

def test_window_expires_old_events():
    rows = [(f"2026-01-01T10:{m:02d}:00Z", "203.0.113.40", "ana", "failed") for m in (0, 20, 40)]
    assert detect_auth_attacks(events(rows), DetectionConfig(10, 3, 10, 3)).empty

def test_missing_columns_raise():
    with pytest.raises(ValueError, match="Faltan columnas"):
        detect_auth_attacks(pd.DataFrame({"ip": ["1.2.3.4"]}))

def test_invalid_config():
    with pytest.raises(ValueError):
        DetectionConfig(window_minutes=0)

def test_false_positive_metric():
    alerts = pd.DataFrame({"source_ip": ["203.0.113.1", "203.0.113.2"]})
    labels = pd.DataFrame({"source_ip": ["203.0.113.1", "203.0.113.2"], "is_attack": [True, False]})
    result = evaluate_alerts(alerts, labels)
    assert result["true_positive"] == 1 and result["false_positive"] == 1
    assert result["precision"] == 0.5

def test_false_positive_metric_parses_string_labels():
    alerts = pd.DataFrame({"source_ip": ["203.0.113.1", "203.0.113.2"]})
    labels = pd.DataFrame({"source_ip": ["203.0.113.1", "203.0.113.2"], "is_attack": ["True", "False"]})
    result = evaluate_alerts(alerts, labels)
    assert result["true_positive"] == 1 and result["false_positive"] == 1
    assert result["precision"] == 0.5

def test_false_positive_metric_rejects_unknown_labels():
    alerts = pd.DataFrame({"source_ip": ["203.0.113.1"]})
    labels = pd.DataFrame({"source_ip": ["203.0.113.1"], "is_attack": ["unknown"]})
    with pytest.raises(ValueError, match="etiquetas de ataque"):
        evaluate_alerts(alerts, labels)

def test_false_positive_metric_accepts_empty_alerts_without_schema():
    labels = pd.DataFrame({"source_ip": ["203.0.113.1"], "is_attack": [True]})
    assert evaluate_alerts(pd.DataFrame(), labels) == {
        "alerts": 0, "true_positive": 0, "false_positive": 0, "precision": 0.0
    }

def test_false_positive_metric_strips_and_deduplicates_source_ips():
    alerts = pd.DataFrame({"source_ip": ["203.0.113.1", "203.0.113.1", "203.0.113.2"]})
    labels = pd.DataFrame({"source_ip": [" 203.0.113.1 "], "is_attack": [True]})
    result = evaluate_alerts(alerts, labels)
    assert result["alerts"] == 2
    assert result["true_positive"] == 1 and result["false_positive"] == 1
    assert result["precision"] == 0.5
