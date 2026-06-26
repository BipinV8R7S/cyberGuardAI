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
