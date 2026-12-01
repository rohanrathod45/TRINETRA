from fastapi import APIRouter

from app.schemas import NlpExtractRequest, NlpExtractResponse
from app.services.nlp_processor import process_intelligence_text

router = APIRouter(prefix="/ai/nlp", tags=["NLP Intelligence"])


@router.post("/extract", response_model=NlpExtractResponse)
def extract_entities(payload: NlpExtractRequest) -> NlpExtractResponse:
    return process_intelligence_text(
        raw_text=payload.text,
        source=payload.source,
        source_url=payload.source_url,
        known_actors=payload.known_actors,
    )
