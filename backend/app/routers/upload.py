"""
POST /api/upload-excel router for parsing .xlsx files and scoring log rows.
"""

import io
import pandas as pd
from fastapi import APIRouter, UploadFile, File, HTTPException
from app.schemas.log_row import LogRow
from app.schemas.alert import UploadResponse, Prediction
from app.services.scorer import ml_engine, get_severity
from app.db.storage import storage_engine

router = APIRouter(prefix="/api", tags=["Upload"])

@router.post("/upload-excel", response_model=UploadResponse)
async def upload_excel(file: UploadFile = File(...)):
    """Parses an uploaded .xlsx file, scores each row via ML engine, and returns detected alerts and per-row predictions."""
    if not file.filename.endswith((".xlsx", ".xls")):
        raise HTTPException(status_code=400, detail="Only Excel files (.xlsx, .xls) are accepted.")
        
    try:
        contents = await file.read()
        df = pd.read_excel(io.BytesIO(contents))
        
        # Ensure column names match LogRow schema
        required_cols = ["entity_id", "timestamp", "source_ip", "geo_location", "resource_accessed"]
        for col in required_cols:
            if col not in df.columns:
                raise HTTPException(status_code=400, detail=f"Missing required column in Excel: '{col}'")
                
        log_rows = []
        for _, row in df.iterrows():
            log_rows.append(LogRow(
                entity_id=str(row["entity_id"]),
                entity_type=str(row.get("entity_type", "user")),
                timestamp=str(row["timestamp"]),
                source_ip=str(row["source_ip"]),
                geo_location=str(row["geo_location"]),
                resource_accessed=str(row["resource_accessed"]),
                auth_method=str(row.get("auth_method", "Password")),
                session_duration=int(row.get("session_duration", 15)),
                command_sequence=str(row.get("command_sequence", "login->view->logout")),
                device_fingerprint=str(row.get("device_fingerprint", "Windows-Chrome")),
                label=str(row.get("label", "normal"))
            ))
            
        alerts, avg_risk = ml_engine.process_log_rows(log_rows)
        storage_engine.save_logs_and_alerts(log_rows, alerts)
        
        active_alerts = [a for a in alerts if a.risk >= 0.40]
        
        # Build per-row predictions list (matches frontend Prediction type)
        predictions = []
        for idx, alert in enumerate(alerts):
            predictions.append(Prediction(
                row_index=idx,
                entity_id=alert.entity_id,
                timestamp=alert.timestamp,
                predicted_attack_type=alert.attack_type,
                risk=alert.risk,
                severity=alert.severity,
                is_alert=alert.risk >= 0.40,
                shap_summary=alert.reasons
            ))
        
        return UploadResponse(
            filename=file.filename,
            parsedRows=len(log_rows),
            alerts=active_alerts,
            predictions=predictions,
            avgRisk=avg_risk
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing Excel file: {str(e)}")
