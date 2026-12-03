import os
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers.nlp import router as nlp_router
from app.routers.anomaly import router as anomaly_router
from app.routers.classifier import router as classifier_router
from app.services.nlp_processor import get_nlp_status
from app.services.anomaly_detector import get_anomaly_model_info
from app.services.threat_classifier import get_classifier_model_info

load_dotenv()

app = FastAPI(
    title="TRINETRA AI/NLP Microservice",
    description="Python FastAPI service for cybersecurity NLP entity extraction and ML analytics.",
    version="0.1.0",
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5000,http://localhost:5173").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check():
    nlp_status = get_nlp_status()
    anomaly_info = get_anomaly_model_info()
    classifier_info = get_classifier_model_info()
    return {
        "success": True,
        "service": "TRINETRA AI Service",
        "nlp_engine": nlp_status["engine"],
        "spacy_model": nlp_status["spacy_model"],
        "anomaly_model_loaded": anomaly_info.get("loaded", False),
        "anomaly_model_version": anomaly_info.get("model_version"),
        "classifier_model_loaded": classifier_info.get("loaded", False),
        "classifier_model_version": classifier_info.get("model_version"),
    }


app.include_router(nlp_router)
app.include_router(anomaly_router)
app.include_router(classifier_router)
