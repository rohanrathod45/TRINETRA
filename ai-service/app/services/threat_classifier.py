import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from app.schemas import ClassifierFlowResult, ClassifyResponse, NetworkFlowInput
from training.prepare_dataset import clean_and_encode_flows

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
CLASSIFIER_MODEL_PATH = MODELS_DIR / "threat_classifier.joblib"
CLASSIFIER_METADATA_PATH = MODELS_DIR / "classifier_metadata.json"

_CLF_ARTIFACT: Optional[Dict[str, Any]] = None
_CLF_METADATA: Optional[Dict[str, Any]] = None

CLASS_RISK_SEVERITY = {
    "Benign": "low",
    "Scanning": "medium",
    "CredentialAttack": "high",
    "Flooding": "high",
    "DataExfiltration": "critical",
    "OtherAttack": "high",
}

FEATURE_LABELS = {
    "connection_count": "Connection count",
    "bytes_sent": "Bytes sent",
    "bytes_received": "Bytes received",
    "unique_destinations": "Unique destinations",
    "failed_connections": "Failed connections",
    "dst_port": "Destination port",
    "connection_duration": "Connection duration (s)",
    "request_frequency": "Request frequency (/s)",
}


def _load_classifier_if_needed() -> None:
    global _CLF_ARTIFACT, _CLF_METADATA
    if _CLF_ARTIFACT is None and CLASSIFIER_MODEL_PATH.exists():
        _CLF_ARTIFACT = joblib.load(CLASSIFIER_MODEL_PATH)
    if _CLF_METADATA is None and CLASSIFIER_METADATA_PATH.exists():
        _CLF_METADATA = json.loads(CLASSIFIER_METADATA_PATH.read_text(encoding="utf-8"))


def get_classifier_model_info() -> Dict[str, Any]:
    _load_classifier_if_needed()
    if _CLF_ARTIFACT is None or _CLF_METADATA is None:
        return {
            "loaded": False,
            "model_version": None,
            "message": "Supervised threat classifier not trained yet. Run training/train_classifier.py.",
        }
    return {
        "loaded": True,
        **_CLF_METADATA,
    }


def _build_classification_reasons(
    predicted_label: str,
    confidence: float,
    row_dict: Dict[str, Any],
    top_importances: List[Dict[str, Any]],
) -> List[str]:
    reasons = [f"Classifier predicts '{predicted_label}' with {confidence * 100:.1f}% probability"]
    top_numeric = [
        item["feature"]
        for item in top_importances
        if item["feature"] in FEATURE_LABELS
    ][:3]

    highlights = []
    for feat in top_numeric:
        val = float(row_dict.get(feat, 0.0))
        highlights.append(f"{FEATURE_LABELS[feat]}={val:g}")
    if highlights:
        reasons.append("Key signals inspected: " + ", ".join(highlights))
    return reasons


def classify_flows(flows: List[NetworkFlowInput]) -> ClassifyResponse:
    _load_classifier_if_needed()
    if _CLF_ARTIFACT is None:
        raise RuntimeError("Threat classifier is not trained. Run: python -m training.train_classifier")

    raw_rows = [flow.model_dump() for flow in flows]
    df_raw = pd.DataFrame(raw_rows)
    X = clean_and_encode_flows(df_raw)

    pipeline = _CLF_ARTIFACT["pipeline"]
    model_version = _CLF_ARTIFACT.get("model_version", "rf-classifier-v1.0")
    selected_algo = _CLF_ARTIFACT.get("selected_algorithm", "RandomForestClassifier")
    top_importances = _CLF_ARTIFACT.get("feature_importances", [])

    classes = [str(c) for c in pipeline.classes_]
    proba_matrix = pipeline.predict_proba(X)

    results: List[ClassifierFlowResult] = []
    for idx, (probs, row_dict) in enumerate(zip(proba_matrix, raw_rows)):
        best_pos = int(np.argmax(probs))
        predicted_label = classes[best_pos]
        confidence = round(float(probs[best_pos]), 4)

        prob_map = {
            cls: round(float(score), 4)
            for cls, score in sorted(zip(classes, probs), key=lambda pair: pair[1], reverse=True)
        }

        severity = CLASS_RISK_SEVERITY.get(predicted_label, "medium")
        if predicted_label == "Scanning" and confidence >= 0.85:
            severity = "high"

        results.append(
            ClassifierFlowResult(
                index=idx,
                predicted_label=predicted_label,
                confidence=confidence,
                severity=severity,
                probabilities=prob_map,
                reasons=_build_classification_reasons(predicted_label, confidence, row_dict, top_importances),
            )
        )

    return ClassifyResponse(
        model_version=model_version,
        selected_algorithm=selected_algo,
        total_flows=len(results),
        results=results,
    )
