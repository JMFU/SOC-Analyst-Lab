"""Generate a deterministic synthetic SOC anomaly benchmark dataset."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

SEED = 20261217
SCENARIO_COUNTS = {
    "normal_routine": 80,
    "normal_high_activity": 40,
    "anomaly_subtle": 24,
    "anomaly_evident": 16,
}


def _draw_window(rng: np.random.Generator, scenario: str, index: int,
                 first_event_id: int) -> dict:
    if scenario == "normal_routine":
        event_count = int(rng.integers(1, 13))
        failed_count = int(rng.integers(0, min(3, event_count - 1) + 1))
        unique_users = int(rng.integers(1, min(4, event_count) + 1))
        unique_destinations = int(rng.integers(1, min(4, event_count) + 1))
        severity_max = int(rng.integers(1, 10))
    elif scenario == "normal_high_activity":
        event_count = int(rng.integers(10, 31))
        failed_count = int(rng.integers(0, 7))
        unique_users = int(rng.integers(2, 9))
        unique_destinations = int(rng.integers(2, 9))
        severity_max = int(rng.integers(1, 12))
    elif scenario == "anomaly_subtle":
        event_count = int(rng.integers(4, 19))
        failed_count = int(rng.integers(2, min(8, event_count) + 1))
        unique_users = int(rng.integers(2, min(6, event_count) + 1))
        unique_destinations = int(rng.integers(2, min(6, event_count) + 1))
        severity_max = int(rng.integers(2, 11))
    elif scenario == "anomaly_evident":
        event_count = int(rng.integers(8, 33))
        failed_count = int(rng.integers(5, min(18, event_count) + 1))
        unique_users = int(rng.integers(4, min(10, event_count) + 1))
        unique_destinations = int(rng.integers(3, min(9, event_count) + 1))
        severity_max = int(rng.integers(4, 13))
    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    return {
        "window_id": f"SYN-{index + 1:04d}",
        "scenario": scenario,
        "event_count": event_count,
        "failed_count": failed_count,
        "unique_users": unique_users,
        "unique_destinations": unique_destinations,
        "unique_event_types": int(rng.integers(1, min(5, event_count) + 1)),
        "failure_ratio": round(failed_count / event_count, 4),
        "severity_max": severity_max,
        "is_anomaly": int(scenario.startswith("anomaly_")),
        "source_ip": f"198.51.100.{(index % 200) + 1}",
        "event_ids": ";".join(
            f"EVT-{event_id:05d}"
            for event_id in range(first_event_id, first_event_id + event_count)
        ),
    }


def generate_dataset(output_path: str | Path | None = None) -> pd.DataFrame:
    """Write and return a reproducible dataset; the label is not a feature."""
    rng = np.random.default_rng(SEED)
    scenarios = [
        scenario
        for scenario, count in SCENARIO_COUNTS.items()
        for _ in range(count)
    ]
    rng.shuffle(scenarios)

    rows = []
    next_event_id = 1
    for index, scenario in enumerate(scenarios):
        row = _draw_window(rng, scenario, index, next_event_id)
        next_event_id += row["event_count"]
        rows.append(row)
    dataset = pd.DataFrame(rows)

    destination = Path(output_path) if output_path else (
        Path(__file__).parent / "evals" / "datasets" / "soc_anomaly_synthetic_v1.csv"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(destination, index=False)
    return dataset


if __name__ == "__main__":
    dataset = generate_dataset()
    print(f"Wrote {len(dataset)} synthetic windows with seed {SEED}.")
