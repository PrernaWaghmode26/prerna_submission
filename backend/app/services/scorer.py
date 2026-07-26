"""
Scorer & Risk Calculation Engine.
Orchestrates feature extraction, Isolation Forest, Sequence Scorer, XGBoost, and SHAP Explainer.
Calculates composite risk score and outputs Alert models matching frontend specs.
"""

import uuid
import numpy as np
import pandas as pd
from typing import List, Tuple
from app.schemas.log_row import LogRow
from app.schemas.alert import Alert, RiskSeverity, AttackType
from app.services.feature_engineering import feature_extractor
from app.models.isolation import IsolationForestModel
from app.models.lstm import SequenceScorer
from app.models.xgboost import XGBoostClassifierModel
from app.services.explainer import explainer

# Instantiate model components
isolation_model = IsolationForestModel()
sequence_scorer = SequenceScorer()
xgboost_model = XGBoostClassifierModel()

def get_severity(risk: float) -> RiskSeverity:
    """Derive severity from composite risk score matching frontend contract threshold."""
    if risk >= 0.85:
        return "critical"
    elif risk >= 0.65:
        return "high"
    elif risk >= 0.40:
        return "medium"
    else:
        return "low"

class MLScoringEngine:
    def process_log_rows(self, rows: List[LogRow]) -> Tuple[List[Alert], float]:
        """
        Processes a batch of LogRows, calculates risk scores, and returns generated Alert list and average risk.
        """
        if not rows:
            return [], 0.0
            
        # Convert LogRows to DataFrame
        df = pd.DataFrame([r.model_dump() for r in rows])
        
        # 1. Feature Engineering
        feature_df = feature_extractor.extract_features(df)
        
        # 2. Isolation Forest Anomaly Scoring
        anomaly_scores = isolation_model.predict_anomaly_scores(feature_df)
        
        # 3. Sequence Scoring
        sequence_scores = sequence_scorer.predict_sequence_scores(df)
        
        # 4. XGBoost Attack Classification
        attack_types, attack_probs = xgboost_model.predict_attacks(df, feature_df)
        
        alerts: List[Alert] = []
        total_risk = 0.0
        
        for i, row in df.iterrows():
            anom_s = float(anomaly_scores[i])
            seq_s = float(sequence_scores[i])
            atk_p = float(attack_probs[i])
            atk_type = attack_types[i]
            
            # Composite Risk Formula required by spec:
            # risk = min(1.0, 0.4 * anomaly_score + 0.3 * sequence_score + 0.3 * attack_probability)
            composite_risk = min(1.0, 0.4 * anom_s + 0.3 * seq_s + 0.3 * atk_p)
            composite_risk = float(np.round(composite_risk, 4))
            total_risk += composite_risk
            
            # SHAP Explainer Reasons
            row_dict = row.to_dict()
            f_dict = feature_df.iloc[i].to_dict()
            reasons = explainer.generate_reasons(row_dict, f_dict, atk_type)
            
            severity = get_severity(composite_risk)
            
            alert = Alert(
                id=f"A{uuid.uuid4().hex[:8].upper()}",
                entity_id=str(row["entity_id"]),
                timestamp=str(row["timestamp"]),
                attack_type=atk_type if composite_risk >= 0.40 else "Normal",
                risk=composite_risk,
                severity=severity,
                anomaly_score=float(np.round(anom_s, 4)),
                sequence_score=float(np.round(seq_s, 4)),
                attack_probability=float(np.round(atk_p, 4)),
                reasons=reasons,
                source_ip=str(row["source_ip"]),
                geo_location=str(row["geo_location"]),
                device_fingerprint=str(row["device_fingerprint"]),
                resource_accessed=str(row["resource_accessed"])
            )
            alerts.append(alert)
            
        avg_risk = float(np.round(total_risk / len(rows), 4)) if rows else 0.0
        return alerts, avg_risk

ml_engine = MLScoringEngine()
