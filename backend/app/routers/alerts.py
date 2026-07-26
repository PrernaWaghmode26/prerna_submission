"""
GET /api/alerts router for retrieving filtered alert lists.
"""

from typing import Optional, List
from fastapi import APIRouter, Query
from pydantic import BaseModel
from app.schemas.alert import Alert
from app.db.storage import storage_engine

router = APIRouter(prefix="/api", tags=["Alerts"])

class AlertsResponse(BaseModel):
    alerts: List[Alert]

@router.get("/alerts", response_model=AlertsResponse)
def get_alerts(
    risk: Optional[str] = Query(None, description="Severity level: critical, high, medium, low"),
    type: Optional[str] = Query(None, description="Attack type filter (e.g. Brute Force, Impossible Travel)")
):
    """Returns detected alerts, optionally filtered by risk severity or attack type."""
    alerts = storage_engine.get_alerts(risk_filter=risk, type_filter=type)
    return AlertsResponse(alerts=alerts)
