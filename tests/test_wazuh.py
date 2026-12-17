import json
import pytest
import pandas as pd
from src.ingestion.wazuh import normalize_wazuh_alerts, read_wazuh_alerts, validate_wazuh_events


def sample_alert():
    return {
        "timestamp": "2026-12-01T10:00:00.000+0000", "id": "1764583200.123",
        "agent": {"id": "001", "name": "web-01", "ip": "192.0.2.10"},
        "rule": {"id": "5710", "level": 10, "description": "Multiple authentication failures", "groups": ["authentication_failures"], "mitre": {"id": ["T1110"]}},
        "data": {"srcip": "198.51.100.23", "srcuser": "alice"},
        "location": "/var/log/auth.log", "full_log": "Failed password for alice from 198.51.100.23",
    }


def test_maps_alert_and_preserves_wazuh_context():
    df = normalize_wazuh_alerts([sample_alert()])
    row = df.iloc[0]
    assert row.source_ip == "198.51.100.23"
    assert row.host == "web-01"
    assert row.severity == "10"
    assert row.outcome == "unknown"  # no outcome inferred from rule severity/description
    assert row.wazuh_rule_id == "5710"
    assert row.wazuh_agent_id == "001"
    assert row.wazuh_mitre_ids == ["T1110"]
    assert "wazuh_raw" in df.columns
    assert validate_wazuh_events(df)["valid"] is True


def test_does_not_mislabel_agent_ip_as_source_ip():
    alert = sample_alert()
    alert["data"] = {}
    df = normalize_wazuh_alerts([alert])
    assert pd.isna(df.iloc[0].source_ip)
    assert df.iloc[0].wazuh_agent_ip == "192.0.2.10"


def test_reads_ndjson_and_json_array(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(sample_alert()) + "\n" + json.dumps(sample_alert()), encoding="utf-8")
    assert len(read_wazuh_alerts(path)) == 2
    path.write_text(json.dumps([sample_alert()]), encoding="utf-8")
    assert len(read_wazuh_alerts(path)) == 1


def test_malformed_ndjson_fails_with_line_number(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(sample_alert()) + "\n{bad json", encoding="utf-8")
    with pytest.raises(ValueError, match="línea 2"):
        read_wazuh_alerts(path)


def test_empty_file_returns_empty_dataframe(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("", encoding="utf-8")
    assert read_wazuh_alerts(path).empty
