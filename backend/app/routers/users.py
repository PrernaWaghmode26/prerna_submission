"""
GET /api/users/:id router for behavioral baseline & session history.
"""

from fastapi import APIRouter
from app.schemas.user import UserProfile
from app.db.storage import storage_engine
from app.services.profiler import user_profiler

router = APIRouter(prefix="/api", tags=["Users"])

@router.get("/users/{user_id}", response_model=UserProfile)
def get_user_profile(user_id: str):
    """Returns a user's behavioral baseline profile and session history."""
    logs = storage_engine.get_logs_by_entity(user_id)
    profile = user_profiler.build_profile(user_id, logs)
    return profile
