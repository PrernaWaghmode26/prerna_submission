#  AI-Powered Cyber Security Behavioral Anomaly Detection Engine

> **A Real-Time User & Entity Behavior Analytics (UEBA) and Cyber Threat Detection Platform.**  
> Powered by an ensemble of **Isolation Forest**, **Sequence Transition Scoring**, **XGBoost Multiclass Attack Classification**, and **SHAP Explainable AI**.

---

##  Table of Contents
1. [Executive Summary](#-executive-summary)
2. [Problem Statement & Hackathon Alignment](#-problem-statement--hackathon-alignment)
3. [System Architecture & Data Flow](#-system-architecture--data-flow)
4. [Technologies Used](#-technologies-used)
5. [Machine Learning Models & AI Layer](#-machine-learning-models--ai-layer)
   - [1. Isolation Forest (Unsupervised Anomaly Model)](#1-isolation-forest-unsupervised-anomaly-model)
   - [2. Sequence Scorer (Behavioral Pattern / LSTM Model)](#2-sequence-scorer-behavioral-pattern--lstm-model)
   - [3. XGBoost Classifier (Supervised Attack Model)](#3-xgboost-classifier-supervised-attack-model)
   - [4. SHAP Feature Explainer (XAI)](#4-shap-feature-explainer-xai)
   - [5. Composite Risk Formula](#5-composite-risk-formula)
6. [Synthetic Data Generator & Schema](#-synthetic-data-generator--schema)
7. [Directory Structure](#-directory-structure)
8. [Installation & Project Setup](#-installation--project-setup)
   - [Backend Setup & Run Commands](#backend-setup--run-commands)
   - [Data Generator Commands](#data-generator-commands)
   - [Frontend Setup & Run Commands](#frontend-setup--run-commands)
9. [API Endpoint Documentation](#-api-endpoint-documentation)

---

## Executive Summary

Traditional signature-based security systems fail against zero-day exploits, compromised credential misuse, and low-and-slow intrusions. This project implements a **domain-agnostic AI/ML threat detection engine** that learns normal access baselines for users, service accounts, and edge devices. It evaluates session telemetry in real time, classifies attack vectors, and provides clear, explainable feature attributions for SOC analysts.

---

## Problem Statement & Hackathon Alignment



-  **Sequential & Behavioral Modeling**: Evaluates chronological step transitions (`command_sequence`), session durations, and access frequency over time.
-  **Class Imbalance & Extreme Anomalies**: Configured to process rare intrusions (0.5%–5% anomaly rates) without false positive saturation.
-  **Concept Drift & Baselines**: Dynamic rolling entity history lookups update baseline profiles over time without flagging legitimate behavioral shifts as permanent threats.
-  **Cold-Start Handling**: Provides fallback baselines for new entities lacking prior history.
-  **Explainable AI (XAI)**: Generates human-readable SOC analyst explanations for every triggered alert.
-  **Analyst Dashboard**: Full-featured React 19 UI with real-time alert feeds, risk score heatmaps, entity history modals, and spreadsheet ingestion.

---

##  System Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Ingestion ["1. Data Ingestion Layer"]
        Stream[Real-Time API /api/predict]
        Upload[Excel/CSV Log Ingestion /api/upload-excel]
    end

    subgraph FeatureEngineering ["2. Feature Engineering & Profiler"]
        FE[Feature Extractor]
        Geo[Haversine Geo-Velocity Engine]
        Prof[User Baseline Profiler]
    end

    subgraph Ensemble ["3. Multi-Model Machine Learning Ensemble"]
        IF[Isolation Forest Model]
        SEQ[Sequence Transition Scorer]
        XGB[XGBoost Attack Classifier]
    end

    subgraph Scoring ["4. Composite Risk & Explainability Engine"]
        Score[Composite Risk Calculation]
        SHAP[SHAP Feature Attribution Explainer]
    end

    subgraph Presentation ["5. SOC Analyst Frontend"]
        Dash[React 19 Security Dashboard]
        Alerts[Ranked Alert Queue & Filters]
        Modal[User Entity Profile Drawer]
    end

    Stream --> FE
    Upload --> FE
    FE --> Geo
    Geo --> Prof
    FE --> IF
    FE --> SEQ
    FE --> XGB

    IF -->|Anomaly Score 40%| Score
    SEQ -->|Sequence Score 30%| Score
    XGB -->|Attack Prob 30%| Score

    Score --> SHAP
    SHAP -->|Natural Language Reasons| Dash
    Dash --> Alerts
    Dash --> Modal
```

---

## 🛠️ Technologies Used

### Backend Stack
- **Programming Language**: Python 3.10+
- **REST Framework**: FastAPI
- **ASGI Web Server**: Uvicorn
- **Data Validation & Schemas**: Pydantic v2
- **Data Processing**: Pandas, NumPy
- **Machine Learning & AI**: Scikit-Learn (Isolation Forest), XGBoost, SHAP
- **Data Ingestion**: OpenPyXL (Excel file reading), Python-Multipart
- **Synthetic Data Engine**: Faker

### Frontend Stack
- **UI Framework**: React 19
- **Build Tool & Bundler**: Vite
- **Routing & State**: TanStack Router (`@tanstack/react-router`), TanStack Query (`@tanstack/react-query`)
- **Styling**: Tailwind CSS v4, Radix UI Primitives (`@radix-ui/react-*`), Lucide Icons (`lucide-react`), Sonner Notifications
- **Data Visualization**: Recharts (Risk score charts, anomaly distributions, attack breakdowns)
- **Runtime Manager**: Bun / Node.js

---

##  Machine Learning Models & AI Layer

The platform utilizes a **tri-model ensemble architecture** combined with a SHAP explainability layer:

### 1. Isolation Forest (Unsupervised Anomaly Model)
- **File**: `backend/app/models/isolation.py`
- **Role**: Unsupervised outlier isolation on continuous numerical feature space.
- **Features Evaluated**: Geographical velocity (km/h), off-hours indicator, session duration, and authentication method risk weights.
- **Value**: Detects zero-day anomalies and unknown behavioral deviations without needing pre-existing labels.

### 2. Sequence Scorer (Behavioral Pattern / LSTM Model)
- **File**: `backend/app/models/lstm.py`
- **Role**: Evaluates command sequence step transitions (`command_sequence`).
- **Logic**: Evaluates step transition risk for high-privilege commands (`elevate`, `dump`, `exfil`, `db_query`, `scan_ports`) vs. normal baseline workflows (`login -> view -> logout`).
- **Value**: Catches multi-step attack execution chains and privilege escalation attempts.

### 3. XGBoost Classifier (Supervised Attack Model)
- **File**: `backend/app/models/xgboost.py`
- **Role**: Multi-class supervised Gradient Boosted Decision Tree classifier.
- **Attacks Classified**:
  1. **Brute Force**: Repeated failed logins from a single source.
  2. **Impossible Travel**: Logins from geographically distant locations in an implausible timeframe.
  3. **Device Spoofing**: Mismatched or unknown OS/firmware device fingerprints.
  4. **Credential Stuffing**: High failure rates across multiple user accounts from a single IP.
  5. **Lateral Movement**: Accessing unauthorized high-value internal resources.
  6. **Low-and-Slow Exfiltration**: Gradual off-hours data downloads.
  7. **Insider Drift**: Unauthorized expansion of privileges or resource scope.
- **Value**: Assigns specific threat categories and attack probability metrics ($0.0 \text{ to } 1.0$).

### 4. SHAP Feature Explainer (XAI)
- **File**: `backend/app/services/explainer.py`
- **Role**: Translates model attribution values into natural language explanations.
- **Value**: Solves the black-box AI issue by giving SOC analysts clear reasons for every high-risk alert (e.g., *"Implausible travel velocity detected (850 km/h)"*, *"Novel login location detected (Moscow, RU)"*).

### 5. Composite Risk Formula
The final composite risk score is calculated as:

$$\text{Composite Risk} = \min\Big(1.0,\; 0.4 \times \text{Anomaly Score} + 0.3 \times \text{Sequence Score} + 0.3 \times \text{Attack Probability}\Big)$$

- **Critical**: Risk $\ge 0.85$
- **High**: Risk $0.65 - 0.84$
- **Medium**: Risk $0.40 - 0.64$
- **Low**: Risk $< 0.40$

---

##  Synthetic Data Generator & Schema

The synthetic dataset generator ([generate_data.py](file:///d:/Hackathon%20Final/backend/generator/generate_data.py)) creates realistic multi-entity access logs.

### Schema Fields
| Field Name | Type | Description |
| :--- | :--- | :--- |
| `entity_id` | String | User ID (`U001`), Service Account (`SA01`), or Edge Device (`ED01`) |
| `entity_type` | Enum | `user`, `service_account`, `edge_device` |
| `timestamp` | ISO String | Access or connection timestamp |
| `source_ip` | String | Origin IP address |
| `geo_location` | String | Origin city & country (e.g., `Pune, IN`, `Moscow, RU`) |
| `resource_accessed` | String | Target resource (`HR`, `Payroll`, `Database`, `Admin_Panel`, etc.) |
| `auth_method` | Enum | `Password`, `MFA`, `SSO`, `Certificate` |
| `session_duration` | Integer | Connection duration in minutes |
| `command_sequence` | String | Ordered action chain (e.g., `login->hr->payroll->logout`) |
| `device_fingerprint` | String | OS / Client browser / firmware details |
| `label` | String | Ground-truth label (`normal` or specific attack category) |

---

## 📁 Directory Structure

```
Hackathon Final/
├── README.md                      # Comprehensive Project Documentation
├── Hackathon.docx                 # Original Problem Statement Specification
├── backend/
│   ├── run.py                     # Backend Entry Point Server Launcher
│   ├── requirements.txt           # Python Dependencies
│   ├── test_api.py                # Automated API Test Suite
│   ├── generator/
│   │   └── generate_data.py       # Synthetic Log Generator Script
│   ├── data/
│   │   └── logs.xlsx              # Pre-generated Synthetic Access Logs
│   └── app/
│       ├── main.py                # FastAPI App Init & Route Mounting
│       ├── config.py              # Application Configuration & Settings
│       ├── db/
│       │   └── storage.py         # SQLite / In-Memory Log Storage Engine
│       ├── models/
│       │   ├── isolation.py       # Isolation Forest Model Definition
│       │   ├── lstm.py            # Sequence Transition Scorer Engine
│       │   └── xgboost.py         # XGBoost Attack Classifier
│       ├── routers/
│       │   ├── alerts.py          # /api/alerts Endpoints
│       │   ├── dashboard.py       # /api/dashboard Metrics
│       │   ├── predict.py         # /api/predict Real-Time Scoring
│       │   ├── upload.py          # /api/upload-excel Log Ingestion
│       │   └── users.py           # /api/users/{id} Profile Baseline
│       ├── schemas/
│       │   ├── alert.py           # Alert Pydantic Model
│       │   ├── log_row.py         # Log Row Input Schema
│       │   └── user.py            # User Entity Profile Schema
│       └── services/
│           ├── explainer.py       # SHAP Natural Language Explainer
│           ├── feature_engineering.py # Haversine & Feature Extractor
│           ├── profiler.py        # Entity Baseline Profiler
│           └── scorer.py           # ML Multi-Model Ensemble Scorer Engine
└── Frontend/
    ├── package.json               # Frontend Node/Bun Dependencies
    ├── vite.config.ts             # Vite Configuration
    ├── tsconfig.json              # TypeScript Configuration
    └── src/
        ├── components/            # UI Components (Charts, Modals, Tables)
        ├── hooks/                 # Custom React Hooks
        ├── routes/                # TanStack Router Pages
        └── styles.css             # Tailwind CSS & Global Styling
```

---

##  Installation & Project Setup

### Prerequisites
- **Python**: Version `3.10` or higher
- **Node.js**: Version `18.0` or higher (or **Bun** `1.0+`)

---

### Backend Setup & Run Commands

1. **Navigate to the backend directory**:
   ```bash
   cd backend
   ```

2. **Create and activate a virtual environment** *(optional but recommended)*:
   ```bash
   # Windows (PowerShell)
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch the FastAPI Backend Server**:
   ```bash
   python run.py
   ```
   >  The backend will start at **`http://localhost:8000`**.   

---

### Data Generator Commands

To re-generate or customize synthetic access log datasets (`logs.xlsx`):

```bash
cd backend
python generator/generate_data.py
```
*This command generates 5,000 synthetic log records with injected attack vectors into `backend/data/logs.xlsx`.*

---

### Frontend Setup & Run Commands

1. **Navigate to the Frontend directory**:
   ```bash
   cd Frontend
   ```

2. **Install Node/Bun dependencies**:
   ```bash
   # Using Bun (Recommended)
   bun install

   # OR using NPM
   npm install
   ```

3. **Launch the Development Server**:
   ```bash
   # Using Bun
   bun dev

   # OR using NPM
   npm run dev
   ```
   > 🌐 The frontend dashboard will open at **`http://localhost:5173`** (or the port indicated in your console).

---

## 📡 API Endpoint Documentation

| HTTP Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | System Health Status & API Overview |
| `GET` | `/api/dashboard` | Dashboard High-Level Threat Metrics & Aggregates |
| `GET` | `/api/alerts` | Paginated/Filtered Ranked Queue of Triggered Security Alerts |
| `GET` | `/api/users/{id}` | User Baseline Behavioral Profile & History Log |
| `POST` | `/api/predict` | Real-Time Single Log Row Scoring & Anomaly Evaluation |
| `POST` | `/api/upload-excel` | Bulk Upload Log Dataset (`.xlsx` / `.csv`) for Immediate Analysis |
