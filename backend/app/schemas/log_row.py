from typing import Literal, Optional
from pydantic import BaseModel, Field

EntityType = Literal["user", "service_account", "edge_device", "service"]
AuthMethod = Literal["Password", "MFA", "SSO", "Certificate"]

class LogRow(BaseModel):
    entity_id: str = Field(..., description="Unique entity ID (e.g. U123, SA01, ED05)")
    entity_type: EntityType = Field(default="user", description="Type of entity")
    timestamp: str = Field(..., description="ISO 8601 timestamp")
    source_ip: str = Field(..., description="Origin IPv4 address")
    geo_location: str = Field(..., description="Origin location (e.g. Pune, IN)")
    resource_accessed: str = Field(..., description="Accessed resource or service")
    auth_method: str = Field(default="Password", description="Authentication method used")
    session_duration: int = Field(default=15, description="Duration in minutes")
    command_sequence: str = Field(default="login->view->logout", description="Sequence of actions")
    device_fingerprint: str = Field(default="Windows-Chrome", description="OS / Browser / Device details")
    label: Optional[str] = Field(default="normal", description="Ground truth label if available")

class PredictRequest(BaseModel):
    rows: list[LogRow]
