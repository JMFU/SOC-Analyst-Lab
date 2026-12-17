"""Explainable anomaly detection and reproducible evaluation for SOC events.

All outputs are triage signals. This module never performs response actions.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import train_test_split

FAILURES = {"fail", "failed", "failure", "denied", "invalid", "error"}
FEATURE_COLUMNS = [
    "event_count", "failed_count", "unique_users", "unique_destinations",
    "unique_event_types", "failure_ratio", "severity_max",
]


def extract_window_features(events: pd.DataFrame, window_minutes: int = 5) -> pd.DataFrame:
    """Aggregate normalized events into source-IP/time windows.

    Returns event_ids for traceability. Labels are deliberately not accepted as
    model features and must be kept in a separate evaluation column.
    """
    required = {"timestamp", "source_ip", "username", "destination_ip", "event_type", "outcome", "severity", "event_id"}
    missing = required - set(events.columns)
    if missing:
        raise ValueError(f"Faltan columnas requeridas: {sorted(missing)}")
    if window_minutes < 1:
        raise ValueError("window_minutes debe ser >= 1")
    df = events.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp", "source_ip"])
    df["source_ip"] = df["source_ip"].astype("string").str.strip()
    df = df[df.source_ip.notna() & df.source_ip.ne("")].copy()
    if df.empty:
        return pd.DataFrame(columns=["source_ip", "window_start", *FEATURE_COLUMNS, "event_ids"])
    df["window_start"] = df.timestamp.dt.floor(f"{window_minutes}min")
    df["outcome_norm"] = df.outcome.astype("string").str.lower().str.strip()
    df["severity_num"] = pd.to_numeric(df.severity, errors="coerce").fillna(0)
    rows = []
    for (ip, start), group in df.groupby(["source_ip", "window_start"], sort=True):
        failed = group.outcome_norm.isin(FAILURES)
        rows.append({
            "source_ip": str(ip), "window_start": start,
            "event_count": int(len(group)),
            "failed_count": int(failed.sum()),
            "unique_users": int(group.username.dropna().astype(str).nunique()),
            "unique_destinations": int(group.destination_ip.dropna().astype(str).nunique()),
            "unique_event_types": int(group.event_type.dropna().astype(str).nunique()),
            "failure_ratio": float(failed.mean()),
            "severity_max": float(group.severity_num.max()),
            "event_ids": [str(x) for x in group.event_id.dropna().tolist()],
        })
    return pd.DataFrame(rows)


def deterministic_baseline(features: pd.DataFrame) -> np.ndarray:
    """Transparent triage baseline; thresholds are intentionally explicit."""
    required = {"failed_count", "unique_users", "unique_destinations"}
    missing = required - set(features.columns)
    if missing:
        raise ValueError(f"Faltan features: {sorted(missing)}")
    return ((features.failed_count >= 5) |
            (features.unique_users >= 5) |
            (features.unique_destinations >= 5)).astype(int).to_numpy()


@dataclass
class RobustZDetector:
    """Simple statistical detector using median/MAD on normal training rows."""
    columns: Iterable[str] = tuple(FEATURE_COLUMNS)
    threshold: float = 3.5

    def fit(self, x: pd.DataFrame):
        self.columns_ = list(self.columns)
        values = x[self.columns_].astype(float)
        self.median_ = values.median()
        mad = (values - self.median_).abs().median()
        self.scale_ = (1.4826 * mad).replace(0, 1.0)
        return self

    def score_samples(self, x: pd.DataFrame) -> np.ndarray:
        z = ((x[self.columns_].astype(float) - self.median_) / self.scale_).abs()
        return z.max(axis=1).to_numpy()

    def predict(self, x: pd.DataFrame) -> np.ndarray:
        return (self.score_samples(x) >= self.threshold).astype(int)


def _metrics(y_true, y_pred) -> dict:
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def run_benchmark(dataset: pd.DataFrame, label_column: str = "is_anomaly",
                  random_state: int = 42, test_size: float = 0.30,
                  contamination: float = 0.10) -> dict:
    """Compare deterministic, Isolation Forest and robust-z on held-out data.

    Unsupervised models are fitted only on normal rows from the training split.
    The label column is never included in the feature matrix.
    """
    missing = set(FEATURE_COLUMNS + [label_column]) - set(dataset.columns)
    if missing:
        raise ValueError(f"Faltan columnas: {sorted(missing)}")
    if not 0 < test_size < 1 or not 0 < contamination <= 0.5:
        raise ValueError("test_size debe estar en (0,1) y contamination en (0,0.5]")
    data = dataset.dropna(subset=FEATURE_COLUMNS + [label_column]).copy()
    y = data[label_column].astype(int).to_numpy()
    if set(np.unique(y)) != {0, 1}:
        raise ValueError("El dataset debe contener ambas clases 0 y 1")
    x = data[FEATURE_COLUMNS].astype(float)
    idx_train, idx_test = train_test_split(np.arange(len(data)), test_size=test_size,
                                            random_state=random_state, stratify=y)
    x_train, x_test = x.iloc[idx_train], x.iloc[idx_test]
    y_train, y_test = y[idx_train], y[idx_test]
    x_train_normal = x_train.iloc[np.where(y_train == 0)[0]]
    if len(x_train_normal) < 5:
        raise ValueError("Se requieren al menos 5 ventanas normales en entrenamiento")

    predictions = {"deterministic_baseline": deterministic_baseline(data.iloc[idx_test])}
    iso = IsolationForest(n_estimators=200, contamination=contamination,
                          random_state=random_state, n_jobs=1)
    iso.fit(x_train_normal)
    predictions["isolation_forest"] = (iso.predict(x_test) == -1).astype(int)
    robust = RobustZDetector().fit(x_train_normal)
    predictions["robust_z"] = robust.predict(x_test)

    results = {name: _metrics(y_test, pred) for name, pred in predictions.items()}
    return {
        "dataset_rows": int(len(data)), "train_rows": int(len(idx_train)),
        "test_rows": int(len(idx_test)), "train_normal_rows": int(len(x_train_normal)),
        "random_state": random_state, "test_size": test_size,
        "feature_columns": list(FEATURE_COLUMNS), "results": results,
    }


def explain_window(row: pd.Series) -> list[str]:
    """Human-readable reasons; not a claim that the host is compromised."""
    reasons = []
    if float(row.get("failed_count", 0)) >= 5:
        reasons.append(f"{int(row['failed_count'])} fallos de autenticación en la ventana")
    if float(row.get("unique_users", 0)) >= 5:
        reasons.append(f"actividad sobre {int(row['unique_users'])} cuentas distintas")
    if float(row.get("unique_destinations", 0)) >= 5:
        reasons.append(f"contacto con {int(row['unique_destinations'])} destinos distintos")
    if float(row.get("failure_ratio", 0)) >= 0.8:
        reasons.append("proporción elevada de fallos")
    return reasons or ["desviación estadística; revisar características y eventos originales"]
