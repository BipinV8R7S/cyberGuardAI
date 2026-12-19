Fraud Detection ML models

This folder contains a small training script that generates synthetic transaction data
and trains three models useful for fraud detection:

- Isolation Forest (anomaly detection)
- Random Forest (classification)
- XGBoost (classification)

Run the trainer to generate model artifacts saved under `models/`.

Commands:

```bash
python3 backend/ml/train_fraud_model.py
```

## Scoring a transaction

`predict.py` loads the trained models (training them first if needed) and scores one
transaction read as JSON from stdin. The backend's `POST /api/fraud/score` endpoint calls it.

```bash
echo '{"amount": 4500, "device_score": 0.05, "velocity": 6, "merchant_risk": 4}' \
  | python3 backend/ml/predict.py
```

It prints a JSON result with a `riskScore` (0-100), a `verdict` (approve / review / block),
per-model fraud probabilities, and an isolation-forest anomaly flag.
