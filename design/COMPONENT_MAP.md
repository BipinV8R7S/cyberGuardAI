# CyberGuard AI Component Map

## User-facing

- **React Dashboard** (`frontend/src/App.jsx`)
  - Displays threat intelligence
  - Shows overall risk score
  - Provides account actions for reset password, MFA, activity review, and temporary lock

- **User actions**
  - Reset password
  - Enable/Disable MFA
  - Review recent activity
  - Lock/Unlock account temporarily

## API services

- **Express backend** (`backend/src/server.js`)
  - Central router for API endpoints
  - Uses CORS and JSON body parsing

- **Threat intelligence service** (`backend/src/routes/threatIntel.js`)
  - Provides active threat records
  - Supplies a summary risk score

- **Account management service** (`backend/src/routes/accounts.js`)
  - Simulates account actions and activity logging

## Machine learning

- **Training script** (`backend/ml/train_fraud_model.py`)
  - Generates synthetic transaction data
  - Trains Isolation Forest, Random Forest, and XGBoost models
  - Saves model artifacts to `backend/ml/models`

## Cloud architecture

- **BigQuery**
  - Logs
  - Alerts
  - Risk scores

- **Cloud Storage**
  - Raw data storage

- **Gemini Enterprise Agent Platform**
  - NLP-based investigation and incident response

- **Looker**
  - Security dashboards

## NVIDIA acceleration

- **RAPIDS cuDF**
  - Accelerated log analysis
  - Accelerated feature engineering

- **Spark RAPIDS**
  - Accelerated large-scale processing

- **NVIDIA GPUs**
  - Faster fraud model training
