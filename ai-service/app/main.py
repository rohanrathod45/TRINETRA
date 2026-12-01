import os
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers.nlp import router as nlp_router
from app.services.nlp_processor import get_nlp_status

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
    return {
        "success": True,
        "service": "TRINETRA AI Service",
        "nlp_engine": nlp_status["engine"],
        "spacy_model": nlp_status["spacy_model"],
    }


app.include_router(nlp_router)
