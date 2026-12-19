"""Score one transaction with the trained fraud models.

Reads a JSON object from stdin:
    {"amount": 120.5, "device_score": 0.4, "velocity": 1, "merchant_risk": 2}
and prints a JSON result to stdout. Trains the models first if they are missing.
"""
import contextlib
import json
import os
import sys

import joblib

from train_fraud_model import train_and_save

FEATURES = ['amount', 'device_score', 'velocity', 'merchant_risk']
DEFAULT_MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'models')


def load_models(model_dir=DEFAULT_MODEL_DIR):
    rf_path = os.path.join(model_dir, 'random_forest.joblib')
    iso_path = os.path.join(model_dir, 'isolation_forest.joblib')
    if not (os.path.exists(rf_path) and os.path.exists(iso_path)):
        # Keep stdout clean for the JSON result: training prints its report to stderr.
        with contextlib.redirect_stdout(sys.stderr):
            train_and_save(output_dir=model_dir)

    models = {
        'random_forest': joblib.load(rf_path),
        'isolation_forest': joblib.load(iso_path),
    }
    xgb_path = os.path.join(model_dir, 'xgboost.joblib')
    if os.path.exists(xgb_path):
        try:
            models['xgboost'] = joblib.load(xgb_path)
        except Exception as exc:  # xgboost not installed in this environment
            print(f'XGBoost model skipped: {exc}', file=sys.stderr)
    return models


def validate(tx):
    if not isinstance(tx, dict):
        raise ValueError('input must be a JSON object')
    missing = [f for f in FEATURES if f not in tx]
    if missing:
        raise ValueError(f'missing fields: {", ".join(missing)}')
    return [[float(tx[f]) for f in FEATURES]]


def score_transaction(tx, models):
    X = validate(tx)

    probabilities = {'random_forest': float(models['random_forest'].predict_proba(X)[0][1])}
    if 'xgboost' in models:
        probabilities['xgboost'] = float(models['xgboost'].predict_proba(X)[0][1])

    iso = models['isolation_forest']
    anomaly = bool(iso.predict(X)[0] == -1)
    anomaly_score = float(-iso.decision_function(X)[0])  # higher = more unusual

    fraud_probability = sum(probabilities.values()) / len(probabilities)
    risk_score = round(100 * min(1.0, 0.8 * fraud_probability + (0.2 if anomaly else 0.0)))

    if risk_score >= 70:
        verdict = 'block'
    elif risk_score >= 40:
        verdict = 'review'
    else:
        verdict = 'approve'

    return {
        'riskScore': risk_score,
        'verdict': verdict,
        'fraudProbability': round(fraud_probability, 4),
        'modelProbabilities': {k: round(v, 4) for k, v in probabilities.items()},
        'anomaly': anomaly,
        'anomalyScore': round(anomaly_score, 4),
    }


def main():
    try:
        tx = json.load(sys.stdin)
        result = score_transaction(tx, load_models(os.environ.get('MODEL_DIR', DEFAULT_MODEL_DIR)))
    except (ValueError, json.JSONDecodeError) as exc:
        print(f'Invalid input: {exc}', file=sys.stderr)
        sys.exit(2)
    json.dump(result, sys.stdout)


if __name__ == '__main__':
    main()
