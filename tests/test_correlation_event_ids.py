import pandas as pd

from src.correlation.correlate import correlate_auth_sequences, correlate_multi_host


def test_auth_correlation_preserves_failed_and_success_event_ids():
    events = pd.DataFrame([
        {"event_id": f"f{i}", "timestamp": f"2026-12-17T10:0{i}:00Z",
         "source_ip": "198.51.100.1", "username": "alice", "outcome": "failed"}
        for i in range(5)
    ] + [
        {"event_id": "success-1", "timestamp": "2026-12-17T10:06:00Z",
         "source_ip": "198.51.100.1", "username": "alice", "outcome": "success"}
    ])
    result = correlate_auth_sequences(events, window_minutes=15, failure_threshold=5)
    assert len(result) == 1
    assert result.iloc[0]["event_ids"] == ["f0", "f1", "f2", "f3", "f4", "success-1"]


def test_multi_host_correlation_preserves_window_event_ids():
    events = pd.DataFrame([
        {"event_id": f"e{i}", "timestamp": f"2026-12-17T10:0{i}:00Z",
         "source_ip": "198.51.100.1", "destination_ip": f"192.0.2.{i+1}"}
        for i in range(3)
    ])
    result = correlate_multi_host(events, window_minutes=10, host_threshold=3)
    assert not result.empty
    assert result.iloc[-1]["event_ids"] == ["e0", "e1", "e2"]


def test_correlation_remains_compatible_without_event_id_column():
    events = pd.DataFrame([
        {"timestamp": f"2026-12-17T10:0{i}:00Z", "source_ip": "198.51.100.1",
         "username": "alice", "outcome": "failed"}
        for i in range(5)
    ] + [
        {"timestamp": "2026-12-17T10:06:00Z", "source_ip": "198.51.100.1",
         "username": "alice", "outcome": "success"}
    ])
    result = correlate_auth_sequences(events, failure_threshold=5)
    assert len(result) == 1
    assert result.iloc[0]["event_ids"] == []
