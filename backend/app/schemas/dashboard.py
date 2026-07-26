from typing import List
from pydantic import BaseModel
from app.schemas.alert import Alert

class AttackTypeCount(BaseModel):
    type: str
    count: int

class RiskyUserSummary(BaseModel):
    entity_id: str
    risk: float
    attack_type: str

class DashboardResponse(BaseModel):
    totalLogs: int
    alertCount: int
    criticalUsers: int
    attackTypes: List[AttackTypeCount]
    recentAlerts: List[Alert]
    topRiskyUsers: List[RiskyUserSummary]
