"""Generate a deterministic, fully synthetic SOC anomaly benchmark dataset."""
from pathlib import Path
import numpy as np
import pandas as pd

rng = np.random.default_rng(20261217)
rows = []
for i in range(160):
    anomaly = int(i >= 120)
    if anomaly:
        event_count = int(rng.integers(8, 25))
        failed_count = int(rng.integers(5, 22))
        unique_users = int(rng.integers(1, 12))
        unique_destinations = int(rng.integers(1, 10))
        failure_ratio = float(rng.uniform(.55, 1.0))
        severity_max = float(rng.integers(7, 13))
    else:
        event_count = int(rng.integers(1, 8))
        failed_count = int(rng.integers(0, 4))
        unique_users = int(rng.integers(1, 4))
        unique_destinations = int(rng.integers(1, 4))
        failure_ratio = float(rng.uniform(0, .45))
        severity_max = float(rng.integers(1, 8))
    rows.append({
        "window_id": f"SYN-{i+1:04d}",
        "event_count": event_count,
        "failed_count": failed_count,
        "unique_users": unique_users,
        "unique_destinations": unique_destinations,
        "unique_event_types": int(rng.integers(1, 5)),
        "failure_ratio": round(failure_ratio, 4),
        "severity_max": severity_max,
        "is_anomaly": anomaly,
        "source_ip": f"198.51.100.{(i % 200)+1}",
        "event_ids": f"{i*3+1};{i*3+2};{i*3+3}",
    })

out = Path(__file__).parent / "evals" / "datasets" / "soc_anomaly_synthetic_v1.csv"
pd.DataFrame(rows).to_csv(out, index=False)
print(f"Wrote {len(rows)} synthetic windows to {out}")
