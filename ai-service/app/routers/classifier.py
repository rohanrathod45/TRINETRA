from fastapi import APIRouter, HTTPException

from app.schemas import ClassifyRequest, ClassifyResponse
from app.services.threat_classifier import classify_flows, get_classifier_model_info

router = APIRouter(prefix="/ai/classify", tags=["Supervised Threat Classification"])


@router.get("/model-info")
def classifier_model_info():
    return {
        "success": True,
        "data": get_classifier_model_info(),
    }


@router.post("/predict", response_model=ClassifyResponse)
def predict_threat_classes(payload: ClassifyRequest) -> ClassifyResponse:
    try:
        return classify_flows(payload.flows)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
