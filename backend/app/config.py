import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
TRAINED_MODELS_DIR = BASE_DIR / "trained_models"
EXCEL_LOGS_PATH = DATA_DIR / "logs.xlsx"
DB_PATH = DATA_DIR / "cyber_ai.db"

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(TRAINED_MODELS_DIR, exist_ok=True)
