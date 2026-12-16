import pandas as pd
import pytest
from src.ingestion.normalize import normalize_events, validate_normalized
from src.correlation.correlate import correlate_auth_sequences, correlate_multi_host

def test_normalize_aliases_and_utc():
    raw = pd.DataFrame([{"@timestamp":"2026-01-01T10:00:00-06:00", "src_ip":"192.0.2.1", "user":"ana", "status":"failed", "host":"srv1"}])
    out = normalize_events(raw, "firewall")
    assert out.loc[0, "timestamp"] == pd.Timestamp("2026-01-01T16:00:00Z")
    assert out.loc[0, "source_ip"] == "192.0.2.1" and out.loc[0, "source"] == "firewall"

def test_bad_timestamp_is_flagged():
    out = normalize_events(pd.DataFrame([{"time":"bad", "client_ip":"192.0.2.2"}]))
    assert validate_normalized(out)["valid"] is False
    assert "invalid_or_missing_timestamp" in out.loc[0, "normalization_warnings"]

def test_blank_network_identity_is_flagged():
    out = normalize_events(pd.DataFrame([{"time": "2026-01-01T10:00:00Z", "src_ip": "   ", "dst_ip": ""}]))
    assert "missing_network_identity" in out.loc[0, "normalization_warnings"]

def test_empty_input_keeps_schema():
    out = normalize_events(pd.DataFrame())
    assert "timestamp" in out.columns and len(out) == 0

def test_raw_record_supports_list_values():
    out = normalize_events(pd.DataFrame([{"time": "2026-01-01T10:00:00Z", "tags": ["auth", "failure"]}]))
    assert out.loc[0, "raw_record"]["tags"] == "['auth', 'failure']"

def test_failures_then_success():
    rows = [{"timestamp":f"2026-01-01T10:0{i}:00Z", "source_ip":"192.0.2.5", "username":"ana", "outcome":"failed"} for i in range(5)]
    rows.append({"timestamp":"2026-01-01T10:06:00Z", "source_ip":"192.0.2.5", "username":"ana", "outcome":"success"})
    out = correlate_auth_sequences(pd.DataFrame(rows), 15, 5)
    assert len(out) == 1 and out.iloc[0].failed_attempts == 5

def test_no_success_means_no_sequence_alert():
    df = pd.DataFrame([{"timestamp":f"2026-01-01T10:0{i}:00Z", "source_ip":"192.0.2.5", "username":"ana", "outcome":"failed"} for i in range(7)])
    assert correlate_auth_sequences(df).empty

def test_multi_host_correlation():
    df = pd.DataFrame([{"timestamp":f"2026-01-01T10:0{i}:00Z", "source_ip":"192.0.2.8", "destination_ip":f"198.51.100.{i}"} for i in [1,2,3]])
    out = correlate_multi_host(df, 10, 3)
    assert len(out) >= 1 and out.iloc[0].distinct_hosts >= 3

def test_invalid_parameters_raise():
    with pytest.raises(ValueError): correlate_auth_sequences(pd.DataFrame(), 0, 2)

def test_correlations_ignore_blank_identities():
    auth = pd.DataFrame([
        {"timestamp":f"2026-01-01T10:0{i}:00Z", "source_ip":" ", "username":"ana", "outcome":"failed"}
        for i in range(5)
    ] + [{"timestamp":"2026-01-01T10:06:00Z", "source_ip":" ", "username":"ana", "outcome":"success"}])
    assert correlate_auth_sequences(auth).empty

    hosts = pd.DataFrame([
        {"timestamp":f"2026-01-01T10:0{i}:00Z", "source_ip":" ", "destination_ip":f"198.51.100.{i}"}
        for i in range(3)
    ] + [{"timestamp":"2026-01-01T10:04:00Z", "source_ip":"192.0.2.1", "destination_ip":" "}])
    assert correlate_multi_host(hosts).empty
