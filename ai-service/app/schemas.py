from typing import Dict, List, Optional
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


class NetworkFlowInput(BaseModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: int = Field(default=443, ge=0, le=65535)
    protocol: str = Field(default="TCP")
    connection_count: int = Field(default=1, ge=0)
    bytes_sent: float = Field(default=0.0, ge=0.0)
    bytes_received: float = Field(default=0.0, ge=0.0)
    unique_destinations: int = Field(default=1, ge=0)
    failed_connections: int = Field(default=0, ge=0)
    connection_duration: float = Field(default=0.0, ge=0.0)
    request_frequency: float = Field(default=0.0, ge=0.0)


class AnomalyFlowResult(BaseModel):
    index: int
    is_anomaly: bool
    anomaly_score: float
    raw_decision_score: float
    severity: str
    reasons: List[str]


class AnomalyDetectRequest(BaseModel):
    flows: List[NetworkFlowInput] = Field(..., min_length=1, max_length=200)


class AnomalyDetectResponse(BaseModel):
    success: bool = True
    model_version: str
    total_flows: int
    anomalies_detected: int
    results: List[AnomalyFlowResult]


class ClassifierFlowResult(BaseModel):
    index: int
    predicted_label: str
    confidence: float
    severity: str
    probabilities: Dict[str, float]
    reasons: List[str]


class ClassifyRequest(BaseModel):
    flows: List[NetworkFlowInput] = Field(..., min_length=1, max_length=200)


class ClassifyResponse(BaseModel):
    success: bool = True
    model_version: str
    selected_algorithm: str
    total_flows: int
    results: List[ClassifierFlowResult]
