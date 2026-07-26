"""
POST /api/predict router for scoring batch of LogRow objects.
"""

from fastapi import APIRouter
from app.schemas.log_row import PredictRequest
from app.schemas.alert import PredictResponse
from app.services.scorer import ml_engine
from app.db.storage import storage_engine

router = APIRouter(prefix="/api", tags=["Predict"])

@router.post("/predict", response_model=PredictResponse)
def predict_batch(body: PredictRequest):
    """Scores a batch of log rows, generates alerts, updates storage, and returns results."""
    log_rows = body.rows
    alerts, avg_risk = ml_engine.process_log_rows(log_rows)
    storage_engine.save_logs_and_alerts(log_rows, alerts)
    
    # Filter non-normal alerts to return to caller
    active_alerts = [a for a in alerts if a.risk >= 0.40]
    
    return PredictResponse(
        alerts=active_alerts,
        processed=len(log_rows),
        avgRisk=avg_risk
    )
