"""Run the Etapa 4 benchmark and write a reproducible JSON report."""
from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn

from src.analytics.anomaly import FEATURE_COLUMNS, run_benchmark

ROOT = Path(__file__).parent
DATASET_PATH = ROOT / "evals" / "datasets" / "soc_anomaly_synthetic_v1.csv"
REPORT_PATH = ROOT / "evals" / "results" / "anomaly_benchmark_v1.json"


def build_benchmark_report(dataset_path: str | Path = DATASET_PATH) -> dict:
    dataset_path = Path(dataset_path)
    dataset_bytes = dataset_path.read_bytes()
    dataset = pd.read_csv(dataset_path)
    report = run_benchmark(
        dataset,
        random_state=42,
        test_size=0.30,
        contamination=0.10,
    )
    return {
        "dataset": {
            "path": dataset_path.name,
            "sha256": hashlib.sha256(dataset_bytes).hexdigest(),
            "rows": int(len(dataset)),
            "class_counts": {
                "normal": int((dataset["is_anomaly"] == 0).sum()),
                "anomaly": int((dataset["is_anomaly"] == 1).sum()),
            },
            "scenario_counts": {
                str(name): int(count)
                for name, count in dataset["scenario"].value_counts().sort_index().items()
            },
            "experimental_anomaly_prevalence": float(dataset["is_anomaly"].mean()),
        },
        "benchmark": {
            "random_state": report["random_state"],
            "test_size": report["test_size"],
            "contamination": 0.10,
            "isolation_forest_estimators": 200,
            "robust_z_threshold": 3.5,
            "train_rows": report["train_rows"],
            "test_rows": report["test_rows"],
            "train_normal_rows": report["train_normal_rows"],
            "feature_columns": list(FEATURE_COLUMNS),
            "label_column": "is_anomaly",
        },
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
        },
        "results": report["results"],
    }


def main() -> None:
    report = build_benchmark_report()
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote benchmark report to {REPORT_PATH.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
