# CyberGuard AI Architecture

This document describes the architecture and component map for CyberGuard AI.

## Components

### Frontend
- `frontend/`
- React + Vite dashboard
- Displays threat intelligence, risk score, account actions, and fraud detection summaries
- Talks to backend API at `/api/*`

### Backend
- `backend/`
- Express API server
- Routes:
  - `/api/threat-intel` - threat intelligence data
  - `/api/threat-intel/risk-score` - combined risk score summary
  - `/api/accounts/*` - account operations like reset password, enable MFA, lock account, and review activity

### Machine Learning
- `backend/ml/`
- Synthetic training script:
  - `train_fraud_model.py`
- Models:
  - Isolation Forest
  - Random Forest
  - XGBoost
- Use case:
  - Detect abnormal transactions
  - Detect unusual spending patterns

## Cloud and GPU components

### Google Cloud
- BigQuery: store logs, alerts, risk scores
- Cloud Storage: store raw data
- Gemini Enterprise Agent Platform: natural language investigation and incident response
- Looker: security dashboards and analytics

### NVIDIA
- RAPIDS cuDF: accelerate log analysis and feature engineering
- Spark RAPIDS: accelerate large-scale processing
- NVIDIA GPUs: accelerate model training

## Data flow

1. Data ingestion from logs, transactions, and alerts
2. Raw data stored in Cloud Storage
3. Structured logs, alerts, and risk scores stored in BigQuery
4. Query data and features for analytics in Looker and investigation via Gemini
5. Fraud detection models trained on GPUs using RAPIDS and Spark RAPIDS
6. Dashboard displays insights and supports account actions
