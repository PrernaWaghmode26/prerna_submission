"""
GET /api/dashboard router for aggregated KPIs and metrics.
"""

from fastapi import APIRouter
from app.schemas.dashboard import DashboardResponse
from app.db.storage import storage_engine

router = APIRouter(prefix="/api", tags=["Dashboard"])

@router.get("/dashboard", response_model=DashboardResponse)
def get_dashboard():
    """Returns dashboard overview KPIs, attack distribution, recent alerts, and top risky users."""
    data = storage_engine.get_dashboard_data()
    return DashboardResponse(**data)
