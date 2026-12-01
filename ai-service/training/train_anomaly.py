"""
Trains TRINETRA's unsupervised Isolation Forest network anomaly detection model
and saves both the fitted Scikit-learn pipeline and honest evaluation metadata.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from training.prepare_dataset import (
    DEFAULT_SAMPLE_PATH,
    FEATURE_COLUMNS,
    NUMERIC_FEATURES,
    clean_and_encode_flows,
    generate_benchmark_sample_csv,
)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_PATH = MODELS_DIR / "anomaly_pipeline.joblib"
METADATA_PATH = MODELS_DIR / "anomaly_metadata.json"
MODEL_VERSION = "iforest-v1.0"


def train_and_evaluate(dataset_path: Path, dataset_label: str) -> None:
    if not dataset_path.exists():
        generate_benchmark_sample_csv(dataset_path)

    df = pd.read_csv(dataset_path)
    X_all = clean_and_encode_flows(df)
    y_all = df["is_anomaly"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X_all, y_all, test_size=0.25, stratify=y_all, random_state=42
    )

    # Train IsolationForest strictly on benign baseline flows so anomalies stand out naturally
    X_train_benign = X_train[y_train == 0]

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=150,
                    contamination=0.05,
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(X_train_benign)

    # Compute calibration bounds from training decision scores to map scores cleanly to [0.0, 1.0]
    train_decision = pipeline.decision_function(X_train)
    score_min = float(np.percentile(train_decision, 1))
    score_max = float(np.percentile(train_decision, 99))

    # Predict on held-out test set: IsolationForest returns -1 for anomaly, +1 for normal
    raw_preds = pipeline.predict(X_test)
    y_pred = (raw_preds == -1).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "test_samples": int(len(y_test)),
        "train_benign_samples": int(len(X_train_benign)),
    }

    # Baseline numeric statistics from benign training flows for feature-deviation explanations
    baselines = {}
    for col in NUMERIC_FEATURES:
        col_vals = X_train_benign[col].to_numpy()
        baselines[col] = {
            "mean": round(float(np.mean(col_vals)), 3),
            "std": round(float(max(np.std(col_vals), 1e-3)), 3),
            "p95": round(float(np.percentile(col_vals, 95)), 3),
        }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    artifact = {
        "pipeline": pipeline,
        "feature_columns": FEATURE_COLUMNS,
        "numeric_features": NUMERIC_FEATURES,
        "score_bounds": {"min": score_min, "max": score_max},
        "baselines": baselines,
        "model_version": MODEL_VERSION,
    }
    joblib.dump(artifact, MODEL_PATH)

    metadata = {
        "model_version": MODEL_VERSION,
        "algorithm": "IsolationForest (scikit-learn)",
        "dataset_source": dataset_label,
        "total_rows": int(len(df)),
        "features": NUMERIC_FEATURES + ["protocol"],
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "metrics": metrics,
        "baselines": baselines,
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"Saved model -> {MODEL_PATH}")
    print(f"Saved metadata -> {METADATA_PATH}")
    print(f"Evaluation Metrics: {json.dumps(metrics)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train TRINETRA Isolation Forest anomaly detector")
    parser.add_argument("--data", type=str, default=str(DEFAULT_SAMPLE_PATH), help="Path to prepared CSV")
    parser.add_argument(
        "--dataset-label",
        type=str,
        default="research-benchmark-sample (CICIDS2017/UNSW-NB15 modeled)",
        help="Honest source label for metadata",
    )
    args = parser.parse_args()
    train_and_evaluate(Path(args.data), args.dataset_label)
