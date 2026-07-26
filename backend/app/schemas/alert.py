from typing import Literal, List, Optional
from pydantic import BaseModel, Field

AttackType = Literal[
    "Brute Force",
    "Impossible Travel",
    "Device Spoofing",
    "Credential Stuffing",
    "Insider Threat",
    "Lateral Movement",
    "Low-and-Slow Exfiltration",
    "Insider Drift",
    "Normal"
]

RiskSeverity = Literal["critical", "high", "medium", "low"]

class Alert(BaseModel):
    id: str = Field(..., description="Unique alert identifier")
    entity_id: str = Field(..., description="Target entity ID")
    timestamp: str = Field(..., description="ISO 8601 timestamp")
    attack_type: AttackType = Field(..., description="Classified attack category")
    risk: float = Field(..., ge=0.0, le=1.0, description="Composite risk score (0.0 to 1.0)")
    severity: RiskSeverity = Field(..., description="Derived severity level")
    anomaly_score: float = Field(..., ge=0.0, le=1.0, description="Isolation Forest anomaly score")
    sequence_score: float = Field(..., ge=0.0, le=1.0, description="LSTM / sequence anomaly score")
    attack_probability: float = Field(..., ge=0.0, le=1.0, description="XGBoost attack classification score")
    reasons: List[str] = Field(default_factory=list, description="SHAP feature attribution explanations")
    source_ip: str = Field(..., description="Source IP address")
    geo_location: str = Field(..., description="Geographic location")
    device_fingerprint: str = Field(..., description="Device fingerprint")
    resource_accessed: str = Field(..., description="Resource accessed")

class Prediction(BaseModel):
    """Per-row prediction result returned by the upload pipeline."""
    row_index: int = Field(..., description="Zero-based row index in the uploaded Excel file")
    entity_id: str = Field(..., description="Entity ID from the row")
    timestamp: str = Field(..., description="ISO 8601 timestamp from the row")
    predicted_attack_type: AttackType = Field(..., description="ML-predicted attack category")
    risk: float = Field(..., ge=0.0, le=1.0, description="Composite risk score")
    severity: RiskSeverity = Field(..., description="Derived severity level")
    is_alert: bool = Field(..., description="True if risk >= 0.40")
    shap_summary: List[str] = Field(default_factory=list, description="SHAP-style explanation bullets")

class PredictResponse(BaseModel):
    alerts: List[Alert]
    processed: int
    avgRisk: float

class UploadResponse(BaseModel):
    filename: str
    parsedRows: int
    alerts: List[Alert]
    predictions: List[Prediction]
    avgRisk: float
