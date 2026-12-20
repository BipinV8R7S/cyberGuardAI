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
transaction read as JSON from stdin.

```bash
echo '{"amount": 4500, "device_score": 0.05, "velocity": 6, "merchant_risk": 4}' \
  | python3 backend/ml/predict.py
```

It prints a JSON result with a `riskScore` (0-100), a `verdict` (approve / review / block),
per-model fraud probabilities, and an isolation-forest anomaly flag.

### Serve mode (used by the backend)

Starting Python and loading scikit-learn/XGBoost takes far longer than scoring, so the
backend's `POST /api/fraud/score` endpoint keeps one long-lived worker instead of running
`predict.py` per request (see `backend/src/lib/fraudWorker.js`). `predict.py --serve` loads
the models once, prints `{"ready": true}`, then answers one JSON line per request:

```
{"id": 1, "tx": {"amount": 4500, "device_score": 0.05, "velocity": 6, "merchant_risk": 4}}
{"id": 1, "result": {"riskScore": 96, "verdict": "block", ...}}
```

Invalid requests get `{"id": ..., "error": "Invalid input: ..."}`. The backend restarts the
worker if it exits or stops answering.
