"""
Trains and benchmarks TRINETRA's supervised multi-class threat classification models
and persists the best-performing pipeline alongside honest held-out evaluation metrics.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from training.prepare_dataset import (
    DEFAULT_SAMPLE_PATH,
    FEATURE_COLUMNS,
    NUMERIC_FEATURES,
    canonicalize_attack_category,
    clean_and_encode_flows,
    generate_benchmark_sample_csv,
)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
CLASSIFIER_MODEL_PATH = MODELS_DIR / "threat_classifier.joblib"
CLASSIFIER_METADATA_PATH = MODELS_DIR / "classifier_metadata.json"

MODEL_VERSION_MAP = {
    "RandomForestClassifier": "rf-classifier-v1.0",
    "LogisticRegression": "logreg-classifier-v1.0",
}

CLASS_ORDER = [
    "Benign",
    "Scanning",
    "CredentialAttack",
    "Flooding",
    "DataExfiltration",
    "OtherAttack",
]


def _evaluate_candidate(
    pipeline: Pipeline,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    class_labels: List[str],
) -> Dict[str, Any]:
    y_pred = pipeline.predict(X_test)
    report = classification_report(
        y_test,
        y_pred,
        labels=class_labels,
        output_dict=True,
        zero_division=0,
    )

    per_class = {}
    for label in class_labels:
        stats = report.get(label, {})
        per_class[label] = {
            "precision": round(float(stats.get("precision", 0.0)), 4),
            "recall": round(float(stats.get("recall", 0.0)), 4),
            "f1_score": round(float(stats.get("f1-score", 0.0)), 4),
            "support": int(stats.get("support", 0)),
        }

    cm = confusion_matrix(y_test, y_pred, labels=class_labels)

    return {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "macro_precision": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": class_labels,
            "matrix": cm.tolist(),
        },
        "test_samples": int(len(y_test)),
    }


def _extract_feature_importances(pipeline: Pipeline, feature_names: List[str]) -> List[Dict[str, Any]]:
    clf = pipeline.named_steps["classifier"]
    if hasattr(clf, "feature_importances_"):
        raw_weights = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        raw_weights = np.mean(np.abs(np.asarray(clf.coef_, dtype=float)), axis=0)
    else:
        return []

    total = float(np.sum(raw_weights))
    if total > 0:
        raw_weights = raw_weights / total

    ranked = sorted(
        (
            {"feature": name, "importance": round(float(score), 4)}
            for name, score in zip(feature_names, raw_weights)
        ),
        key=lambda item: item["importance"],
        reverse=True,
    )
    return ranked[:8]


def train_and_evaluate(dataset_path: Path, dataset_label: str) -> None:
    if not dataset_path.exists():
        generate_benchmark_sample_csv(dataset_path)

    df = pd.read_csv(dataset_path)
    X_all = clean_and_encode_flows(df)

    if "attack_category" in df.columns:
        y_all = df["attack_category"].apply(canonicalize_attack_category).to_numpy()
    elif "is_anomaly" in df.columns:
        y_all = np.where(df["is_anomaly"].astype(int) == 1, "OtherAttack", "Benign")
    else:
        raise ValueError("Dataset must contain 'attack_category' or 'is_anomaly' target labels.")

    present_set = set(y_all.tolist())
    class_labels = [c for c in CLASS_ORDER if c in present_set] + sorted(present_set - set(CLASS_ORDER))

    X_train, X_test, y_train, y_test = train_test_split(
        X_all,
        y_all,
        test_size=0.25,
        stratify=y_all,
        random_state=42,
    )

    candidates = [
        (
            "RandomForestClassifier",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    (
                        "classifier",
                        RandomForestClassifier(
                            n_estimators=200,
                            max_depth=14,
                            min_samples_split=3,
                            class_weight="balanced",
                            random_state=42,
                            n_jobs=-1,
                        ),
                    ),
                ]
            ),
        ),
        (
            "LogisticRegression",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    (
                        "classifier",
                        LogisticRegression(
                            max_iter=1500,
                            class_weight="balanced",
                            random_state=42,
                        ),
                    ),
                ]
            ),
        ),
    ]

    comparison = []
    best_entry = None

    for algo_name, pipeline in candidates:
        pipeline.fit(X_train, y_train)
        eval_metrics = _evaluate_candidate(pipeline, X_test, y_test, class_labels)
        comparison.append(
            {
                "algorithm": algo_name,
                "accuracy": eval_metrics["accuracy"],
                "macro_precision": eval_metrics["macro_precision"],
                "macro_recall": eval_metrics["macro_recall"],
                "macro_f1": eval_metrics["macro_f1"],
                "weighted_f1": eval_metrics["weighted_f1"],
            }
        )

        if best_entry is None or (
            eval_metrics["macro_f1"],
            eval_metrics["accuracy"],
        ) > (
            best_entry["metrics"]["macro_f1"],
            best_entry["metrics"]["accuracy"],
        ):
            best_entry = {
                "algorithm": algo_name,
                "pipeline": pipeline,
                "metrics": eval_metrics,
            }

    selected_algo = best_entry["algorithm"]
    selected_pipeline = best_entry["pipeline"]
    selected_metrics = best_entry["metrics"]
    selected_metrics["train_samples"] = int(len(y_train))

    model_version = MODEL_VERSION_MAP.get(selected_algo, "classifier-v1.0")
    feature_importances = _extract_feature_importances(selected_pipeline, FEATURE_COLUMNS)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    artifact = {
        "pipeline": selected_pipeline,
        "classes": class_labels,
        "feature_columns": FEATURE_COLUMNS,
        "numeric_features": NUMERIC_FEATURES,
        "model_version": model_version,
        "selected_algorithm": selected_algo,
        "feature_importances": feature_importances,
    }
    joblib.dump(artifact, CLASSIFIER_MODEL_PATH)

    metadata = {
        "model_version": model_version,
        "selected_algorithm": f"{selected_algo} (scikit-learn)",
        "classes": class_labels,
        "dataset_source": dataset_label,
        "total_rows": int(len(df)),
        "features": NUMERIC_FEATURES + ["protocol"],
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "metrics": selected_metrics,
        "model_comparison": comparison,
        "feature_importances": feature_importances,
    }
    CLASSIFIER_METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"Saved classifier -> {CLASSIFIER_MODEL_PATH}")
    print(f"Saved metadata -> {CLASSIFIER_METADATA_PATH}")
    print(f"Selected Algorithm: {selected_algo} ({model_version})")
    print(f"Model Comparison: {json.dumps(comparison)}")
    print(f"Held-out Metrics: {json.dumps(selected_metrics)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train TRINETRA supervised multi-class threat classifier")
    parser.add_argument("--data", type=str, default=str(DEFAULT_SAMPLE_PATH), help="Path to prepared CSV")
    parser.add_argument(
        "--dataset-label",
        type=str,
        default="research-benchmark-sample (CICIDS2017/UNSW-NB15 modeled)",
        help="Honest source label for metadata",
    )
    args = parser.parse_args()
    train_and_evaluate(Path(args.data), args.dataset_label)
