from typing import List, Optional
from pydantic import BaseModel, Field


class NlpExtractRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=100000, description="Public advisory or threat report text")
    source: str = Field(default="manual-advisory", min_length=1, max_length=120)
    source_url: Optional[str] = Field(default=None, max_length=500)
    known_actors: List[str] = Field(
        default_factory=list,
        description="Optional threat actor names synced from MongoDB to aid matching",
    )


class ExtractedIoc(BaseModel):
    value: str
    normalized_value: str
    type: str
    confidence: int
    source: str
    source_url: Optional[str] = None


class ExtractedEntity(BaseModel):
    name: str
    entity_type: str
    confidence: int
    source: str
    source_url: Optional[str] = None
    evidence_snippet: str


class NlpExtractResponse(BaseModel):
    success: bool = True
    engine: str
    spacy_model: Optional[str] = None
    iocs: List[ExtractedIoc]
    malware: List[ExtractedEntity]
    threat_actors: List[ExtractedEntity]
    campaigns: List[ExtractedEntity]
    organizations: List[ExtractedEntity]
    summary: str
