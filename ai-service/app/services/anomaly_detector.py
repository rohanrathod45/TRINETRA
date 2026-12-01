import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from app.schemas import AnomalyDetectResponse, AnomalyFlowResult, NetworkFlowInput
from training.prepare_dataset import NUMERIC_FEATURES, clean_and_encode_flows

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
MODEL_PATH = MODELS_DIR / "anomaly_pipeline.joblib"
METADATA_PATH = MODELS_DIR / "anomaly_metadata.json"

_ARTIFACT: Optional[Dict[str, Any]] = None
_METADATA: Optional[Dict[str, Any]] = None


def _load_model_if_needed() -> None:
    global _ARTIFACT, _METADATA
    if _ARTIFACT is None and MODEL_PATH.exists():
        _ARTIFACT = joblib.load(MODEL_PATH)
    if _METADATA is None and METADATA_PATH.exists():
        _METADATA = json.loads(METADATA_PATH.read_text(encoding="utf-8"))


def get_anomaly_model_info() -> Dict[str, Any]:
    _load_model_if_needed()
    if _ARTIFACT is None or _METADATA is None:
        return {
            "loaded": False,
            "model_version": None,
            "message": "Anomaly model not trained yet. Run training/train_anomaly.py.",
        }
    return {
        "loaded": True,
        **_METADATA,
    }


def _build_deviation_reasons(row_dict: Dict[str, Any], baselines: Dict[str, Any], is_anomaly: bool) -> List[str]:
    reasons: List[str] = []
    checks = [
        ("failed_connections", "Failed connections"),
        ("connection_count", "Connection count"),
        ("unique_destinations", "Unique destinations"),
        ("bytes_sent", "Bytes sent"),
        ("request_frequency", "Request frequency"),
        ("connection_duration", "Connection duration (s)"),
    ]

    for key, label in checks:
        val = float(row_dict.get(key, 0.0))
        base = baselines.get(key)
        if not base:
            continue
        p95 = float(base.get("p95", 0.0))
        mean = float(base.get("mean", 0.0))
        std = float(base.get("std", 1.0))
        z = (val - mean) / max(std, 1e-3)
        if val > max(p95 * 1.5, mean + 3 * std):
            reasons.append(f"{label} ({val:g}) significantly exceeds benign baseline (p95={p95:g}, z={z:.1f})")

    if not reasons:
        reasons.append(
            "Combined multi-feature flow pattern deviates from normal baseline"
            if is_anomaly
            else "Flow metrics fall within normal baseline range"
        )
    return reasons[:4]


def detect_anomalies(flows: List[NetworkFlowInput]) -> AnomalyDetectResponse:
    _load_model_if_needed()
    if _ARTIFACT is None:
        raise RuntimeError("Isolation Forest model is not trained. Run: python -m training.train_anomaly")

    raw_rows = [flow.model_dump() for flow in flows]
    df_raw = pd.DataFrame(raw_rows)
    X = clean_and_encode_flows(df_raw)

    pipeline = _ARTIFACT["pipeline"]
    bounds = _ARTIFACT["score_bounds"]
    baselines = _ARTIFACT.get("baselines", {})
    model_version = _ARTIFACT.get("model_version", "iforest-v1.0")

    raw_preds = pipeline.predict(X)
    raw_scores = pipeline.decision_function(X)

    # Higher decision_function = more normal; invert & normalize into [0.0, 1.0] where >= 0.50 is anomalous
    s_min = float(bounds.get("min", -0.25))
    s_max = float(bounds.get("max", 0.25))
    span = max(s_max - s_min, 1e-6)

    results: List[AnomalyFlowResult] = []
    anomalies_detected = 0

    for idx, (pred, dec_score, row_dict) in enumerate(zip(raw_preds, raw_scores, raw_rows)):
        is_anom = bool(pred == -1)
        if is_anom:
            anomalies_detected += 1

        # Map decision_function=0 (IsolationForest boundary) cleanly near 0.55-0.60 and normal around 0.05-0.40
        norm_score = float(np.clip((s_max - float(dec_score)) / span, 0.0, 1.0))
        if is_anom and norm_score < 0.55:
            norm_score = float(np.clip(0.55 + abs(float(dec_score)), 0.55, 1.0))
        elif not is_anom and norm_score >= 0.50:
            norm_score = 0.48

        if not is_anom:
            severity = "low"
        elif norm_score >= 0.85:
            severity = "critical"
        elif norm_score >= 0.70:
            severity = "high"
        else:
            severity = "medium"

        results.append(
            AnomalyFlowResult(
                index=idx,
                is_anomaly=is_anom,
                anomaly_score=round(norm_score, 4),
                raw_decision_score=round(float(dec_score), 4),
                severity=severity,
                reasons=_build_deviation_reasons(row_dict, baselines, is_anom),
            )
        )

    return AnomalyDetectResponse(
        model_version=model_version,
        total_flows=len(results),
        anomalies_detected=anomalies_detected,
        results=results,
    )
