"""Deterministic 50-case synthetic regression set; not a production benchmark."""
from src.agent.pipeline import run_soc_case

def build_golden_cases():
    cases = []
    for i in range(20):
        ids = [f"auth-{i}-fail", f"auth-{i}-success"]
        case = {"case_id": f"GOLD-AUTH-{i:03d}", "events": [
            {"event_id": ids[0], "timestamp": "2026-12-17T10:00:00Z", "source": "wazuh", "event_type": "authentication", "outcome": "failed"},
            {"event_id": ids[1], "timestamp": "2026-12-17T10:02:00Z", "source": "wazuh", "event_type": "authentication", "outcome": "success"}]}
        cases.append({"case": case, "correlations": [{"correlation": "failures_then_success", "event_ids": ids}], "anomalies": [],
                      "expected_status": "requires_human_validation", "expected_priority": "high"})
    for i in range(15):
        ids = [f"multi-{i}-{j}" for j in range(3)]
        case = {"case_id": f"GOLD-MULTI-{i:03d}", "events": [
            {"event_id": eid, "timestamp": f"2026-12-17T10:0{j}:00Z", "source": "firewall", "event_type": "network", "outcome": "observed"}
            for j, eid in enumerate(ids)]}
        cases.append({"case": case, "correlations": [{"correlation": "single_source_multi_host", "event_ids": ids}], "anomalies": [],
                      "expected_status": "requires_human_validation", "expected_priority": "medium"})
    for i in range(10):
        eid = f"anom-{i}"
        case = {"case_id": f"GOLD-ANOM-{i:03d}", "events": [
            {"event_id": eid, "timestamp": "2026-12-17T10:00:00Z", "source": "analytics", "event_type": "window", "outcome": "observed"}]}
        cases.append({"case": case, "correlations": [], "anomalies": [{"is_anomaly": True, "event_ids": [eid]}],
                      "expected_status": "requires_human_validation", "expected_priority": "medium"})
    for i in range(5):
        case = {"case_id": f"GOLD-EMPTY-{i:03d}", "events": [
            {"event_id": f"empty-{i}", "timestamp": "2026-12-17T10:00:00Z", "source": "syslog", "event_type": "system", "outcome": "unknown"}]}
        cases.append({"case": case, "correlations": [], "anomalies": [],
                      "expected_status": "insufficient_evidence", "expected_priority": "undetermined"})
    return cases

def evaluate_golden_cases(cases=None):
    cases = build_golden_cases() if cases is None else cases
    rows = []
    for item in cases:
        report = run_soc_case(item["case"], correlations=item["correlations"], anomalies=item["anomalies"])["report"]
        ids = {e["event_id"] for e in item["case"]["events"]}
        rows.append({"case_id": item["case"]["case_id"],
            "status_ok": report["status"] == item["expected_status"],
            "priority_ok": report["priority"] == item["expected_priority"],
            "schema_ok": report["human_validation"]["required"] is True and report["human_validation"]["decision"] == "pending",
            "traceable": all(e["event_id"] in ids for e in report["evidence"])})
    n = len(rows)
    rates = {key: sum(row[key] for row in rows) / n if n else 0.0
             for key in ("status_ok", "priority_ok", "schema_ok", "traceable")}
    return {"dataset": "synthetic_soc_golden_v1", "case_count": n,
        "status_accuracy": rates["status_ok"], "priority_accuracy": rates["priority_ok"],
        "human_validation_schema_rate": rates["schema_ok"], "evidence_traceability_rate": rates["traceable"],
        "passed": bool(n and all(value == 1.0 for value in rates.values())), "results": rows,
        "limitations": ["Dataset sintético y derivado de reglas del propio laboratorio.",
            "No mide detección en producción, falsos positivos reales ni generalización.",
            "Requiere casos adjudicados independientemente para medir rendimiento real."]}
