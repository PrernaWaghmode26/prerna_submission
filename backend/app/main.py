from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from app.routers import dashboard, alerts, users, predict, upload
from app.db.storage import storage_engine

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Seed initial synthetic logs on startup if DB is empty
    storage_engine.seed_initial_data_if_empty()
    yield

app = FastAPI(
    title="Cyber Security AI Threat Detection Engine",
    description="FastAPI Backend for Behavioral Anomaly Detection, Sequence Scoring, XGBoost Classification & SHAP Explainability",
    version="1.0.0",
    lifespan=lifespan
)

# CORS configuration matching frontend specifications
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

# Include API Routers
app.include_router(dashboard.router)
app.include_router(alerts.router)
app.include_router(users.router)
app.include_router(predict.router)
app.include_router(upload.router)

@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": "Cyber AI Threat Detection Backend",
        "version": "1.0.0",
        "endpoints": [
            "/api/dashboard",
            "/api/alerts",
            "/api/users/{id}",
            "/api/predict",
            "/api/upload-excel"
        ],
        "docs": "/docs"
    }
