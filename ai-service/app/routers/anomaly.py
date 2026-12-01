from fastapi import APIRouter, HTTPException

from app.schemas import AnomalyDetectRequest, AnomalyDetectResponse
from app.services.anomaly_detector import detect_anomalies, get_anomaly_model_info

router = APIRouter(prefix="/ai/anomaly", tags=["Network Anomaly Detection"])


@router.get("/model-info")
def model_info():
    return {
        "success": True,
        "data": get_anomaly_model_info(),
    }


@router.post("/detect", response_model=AnomalyDetectResponse)
def detect_network_anomalies(payload: AnomalyDetectRequest) -> AnomalyDetectResponse:
    try:
        return detect_anomalies(payload.flows)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
