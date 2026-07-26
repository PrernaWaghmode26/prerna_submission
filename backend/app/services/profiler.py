"""
User Profiler Service for Entity Behavioral Baselines & Session History.
Builds UserProfile objects matching GET /api/users/:id endpoint requirements.
"""

import pandas as pd
from typing import List, Dict, Any
from app.schemas.user import UserProfile
from app.schemas.log_row import LogRow

class UserProfiler:
    def build_profile(self, entity_id: str, logs: List[Dict[str, Any]]) -> UserProfile:
        """
        Calculates normal behavioral patterns (normal device, normal location, typical active hours)
        and session history for a given entity_id.
        """
        entity_logs = [l for l in logs if str(l.get("entity_id")) == entity_id]
        
        if not entity_logs:
            # Fallback cold-start profile
            return UserProfile(
                entity_id=entity_id,
                normal_login_time="09:00 - 18:00 IST",
                normal_device="Windows-Chrome",
                normal_location="Pune, IN",
                total_sessions=0,
                avg_session_duration=25.0,
                history=[],
                behavior_sequence=["login", "view", "logout"]
            )
            
        df = pd.DataFrame(entity_logs)
        
        # Most frequent device & location
        normal_device = str(df["device_fingerprint"].mode()[0]) if not df.empty and "device_fingerprint" in df else "Windows-Chrome"
        normal_location = str(df["geo_location"].mode()[0]) if not df.empty and "geo_location" in df else "Pune, IN"
        
        # Session statistics
        total_sessions = len(df)
        avg_duration = float(df["session_duration"].mean()) if "session_duration" in df else 30.0
        
        # Typical active login hours range
        df["dt"] = pd.to_datetime(df["timestamp"])
        min_hour = df["dt"].dt.hour.min()
        max_hour = df["dt"].dt.hour.max()
        normal_login_time = f"{min_hour:02d}:00 - {max_hour:02d}:00 IST"
        
        # Convert logs to LogRow instances
        history_rows: List[LogRow] = []
        for _, row in df.head(30).iterrows():
            history_rows.append(LogRow(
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
            
        # Behavior sequence sample
        sample_seq = str(df.iloc[0].get("command_sequence", "login->hr->payroll->logout")).split("->")
        
        return UserProfile(
            entity_id=entity_id,
            normal_login_time=normal_login_time,
            normal_device=normal_device,
            normal_location=normal_location,
            total_sessions=total_sessions,
            avg_session_duration=float(round(avg_duration, 1)),
            history=history_rows,
            behavior_sequence=sample_seq
        )

user_profiler = UserProfiler()
