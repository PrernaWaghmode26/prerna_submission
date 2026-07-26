"""
Isolation Forest Model for Unsupervised Anomaly Scoring.
Identifies outliers in access patterns and produces anomaly scores [0.0 - 1.0].
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

class IsolationForestModel:
    def __init__(self, contamination: float = 0.05):
        self.contamination = contamination
        self.model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=42,
            n_jobs=-1
        )
        self.is_fitted = False

    def fit(self, feature_df: pd.DataFrame):
        """Fit Isolation Forest model on numerical feature matrix."""
        if feature_df.empty:
            return
        X = feature_df.values
        self.model.fit(X)
        self.is_fitted = True

    def predict_anomaly_scores(self, feature_df: pd.DataFrame) -> np.ndarray:
        """
        Return normalized anomaly score between 0.0 (very normal) and 1.0 (highly anomalous).
        Isolation Forest decision function returns higher values for inliers, lower for outliers.
        """
        if feature_df.empty:
            return np.array([])
            
        if not self.is_fitted:
            # Fit on the fly if not yet pre-trained
            self.fit(feature_df)
            
        X = feature_df.values
        # raw decision_function: typically ranges roughly [-0.5, 0.5]
        raw_scores = self.model.decision_function(X)
        
        # Convert decision function score to normalized anomaly score [0.0, 1.0]
        # Invert score: lower decision score means higher anomaly score
        anomaly_scores = 1.0 / (1.0 + np.exp(raw_scores * 8.0)) # Sigmoid transformation
        
        # Rule-based enhancements for extreme signals
        if "geo_velocity" in feature_df.columns:
            high_vel_mask = feature_df["geo_velocity"].values > 500.0
            anomaly_scores[high_vel_mask] = np.maximum(anomaly_scores[high_vel_mask], 0.85)
            
        if "has_failed_auth" in feature_df.columns and "cmd_count" in feature_df.columns:
            brute_mask = (feature_df["has_failed_auth"].values == 1) & (feature_df["cmd_count"].values > 2)
            anomaly_scores[brute_mask] = np.maximum(anomaly_scores[brute_mask], 0.88)
            
        return np.clip(anomaly_scores, 0.0, 1.0)
