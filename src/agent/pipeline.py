"""Deterministic orchestration: validation -> bounded read-only lookup -> triage."""
from .validator import validate_case_input
from .tools import lookup_events, lookup_correlations, lookup_anomalies
from .triage import triage_case

def run_soc_case(case, *, correlations=(), anomalies=()):
    validated = validate_case_input(case)
    ids = [event["event_id"] for event in validated["events"]]
    event_result = lookup_events(validated["events"], event_ids=ids)
    corr_result = lookup_correlations(correlations, event_ids=ids) if correlations else {"records": [], "count": 0}
    anomaly_result = lookup_anomalies(anomalies, event_ids=ids) if anomalies else {"records": [], "count": 0}
    report = triage_case(validated, correlations=corr_result, anomalies=anomaly_result)
    return {"case_id": validated["case_id"], "report": report, "execution": {
        "pipeline_version": "1.0", "event_count": event_result["count"],
        "correlation_count": corr_result["count"], "anomaly_count": anomaly_result["count"],
        "read_only": True, "human_validation_required": True}}
