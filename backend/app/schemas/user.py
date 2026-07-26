from typing import List
from pydantic import BaseModel
from app.schemas.log_row import LogRow

class UserProfile(BaseModel):
    entity_id: str
    normal_login_time: str
    normal_device: str
    normal_location: str
    total_sessions: int
    avg_session_duration: float
    history: List[LogRow]
    behavior_sequence: List[str]
