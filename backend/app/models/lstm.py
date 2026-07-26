"""
Sequence Scorer for Command Sequence Anomaly Scoring.
Evaluates command sequence patterns and flags unusual step transitions or malicious execution chains.
"""

import numpy as np
import pandas as pd
from typing import List

# Suspicious keywords in command sequences
SUSPICIOUS_TRANSITIONS = {
    "failed": 0.45,
    "elevate": 0.85,
    "privilege": 0.85,
    "dump": 0.90,
    "exfil": 0.95,
    "download_chunk": 0.75,
    "fetch_all": 0.70,
    "scan_ports": 0.80,
    "pivot": 0.85,
    "exec": 0.80,
    "db_query": 0.60
}

# Normal baseline sequences
NORMAL_PATTERNS = [
    "login->view->logout",
    "login->hr->payroll->logout",
    "login->github->push->logout",
    "connect->fetch_telemetry->disconnect",
    "connect->ping->send_metrics->disconnect",
    "auth->sync_db->logout"
]

class SequenceScorer:
    def __init__(self):
        pass

    def predict_sequence_scores(self, df: pd.DataFrame) -> np.ndarray:
        """
        Calculates sequence anomaly score between 0.0 and 1.0 for each log entry's command_sequence.
        """
        scores = []
        
        for _, row in df.iterrows():
            cmd_seq = str(row.get("command_sequence", "")).lower()
            
            # Direct match on known normal baseline
            if cmd_seq in [p.lower() for p in NORMAL_PATTERNS]:
                scores.append(0.05)
                continue
                
            score = 0.1 # Default benign sequence baseline score
            steps = cmd_seq.split("->")
            
            # Check for suspicious command keyword occurrences
            keyword_score = 0.0
            for step in steps:
                for kw, weight in SUSPICIOUS_TRANSITIONS.items():
                    if kw in step:
                        keyword_score = max(keyword_score, weight)
                        
            # Repeated failed attempts multiplier
            failed_count = sum(1 for step in steps if "failed" in step)
            if failed_count > 1:
                keyword_score = max(keyword_score, min(0.40 + failed_count * 0.20, 0.95))
                
            # Sequence complexity & length anomaly
            if len(steps) > 5 and keyword_score > 0.3:
                keyword_score = min(1.0, keyword_score + 0.15)
                
            score = max(score, keyword_score)
            scores.append(score)
            
        return np.clip(np.array(scores), 0.0, 1.0)
