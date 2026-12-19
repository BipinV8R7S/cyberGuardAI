# CyberGuard AI

CyberGuard AI is a cybersecurity and fraud risk intelligence platform scaffolded for HackTron. It includes a Node.js backend API with threat intelligence endpoints and a React/Vite dashboard to display incident risk scores and fraud indicators.

## Structure

- `backend/`: Express API server for threat intelligence and risk scoring.
- `frontend/`: Vite + React web UI for CyberGuard intelligence visualization.

## Get started

1. `cd cyberGuardAI` (the cloned repository)
2. `npm run install:all`
3. `npm run dev`

## Features

- Risk scoring simulation for cybersecurity and fraud signals
- Dashboard with incident highlights, risk data, and prevention recommendations
- Modular backend service layer for future AI integration

## HackTron focus

Use this scaffold as the base for CyberGuard AI. Add ML models, additional threat feeds, user authentication, and fraud detection rules for your HackTron entry.

## Machine Learning Models

### Fraud Detection

Algorithms:

- Isolation Forest
- XGBoost
- Random Forest

Detect:

- Abnormal transactions
- Unusual spending

## Google Cloud Components

### BigQuery

Store:

- Logs
- Alerts
- Risk scores

### Cloud Storage

Store raw data.

### Gemini Enterprise Agent Platform

Natural language investigation.

### Looker

Security dashboards.

## NVIDIA Components

### RAPIDS cuDF

Accelerate:

- Log analysis
- Feature engineering

### Spark RAPIDS

Accelerate:

- Large-scale processing

### NVIDIA GPUs

Train fraud detection models faster.
