"""Score one transaction with the trained fraud models.

Reads a JSON object from stdin:
    {"amount": 120.5, "device_score": 0.4, "velocity": 1, "merchant_risk": 2}
and prints a JSON result to stdout. Trains the models first if they are missing.

With --serve it stays running for the backend: it loads the models once, prints
{"ready": true}, then answers one JSON line per request on stdin:
    {"id": 1, "tx": {...}}  ->  {"id": 1, "result": {...}}  or  {"id": 1, "error": "..."}
Loading scikit-learn/XGBoost dominates the cost of a single score, so keeping
one process alive makes each request take milliseconds instead of seconds.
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


def serve(model_dir):
    """Answers newline-delimited JSON requests until stdin closes."""
    models = load_models(model_dir)
    out = sys.stdout
    # Anything else that prints (library warnings, training reports) must not
    # corrupt the protocol stream, so route stray stdout to stderr.
    sys.stdout = sys.stderr

    def reply(message):
        out.write(json.dumps(message) + '\n')
        out.flush()

    reply({'ready': True})
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request_id = None
        try:
            request = json.loads(line)
            request_id = request.get('id') if isinstance(request, dict) else None
            if not isinstance(request, dict) or 'tx' not in request:
                raise ValueError('request must be an object with "id" and "tx"')
            reply({'id': request_id, 'result': score_transaction(request['tx'], models)})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            reply({'id': request_id, 'error': f'Invalid input: {exc}'})


def main():
    model_dir = os.environ.get('MODEL_DIR', DEFAULT_MODEL_DIR)
    if '--serve' in sys.argv[1:]:
        serve(model_dir)
        return
    try:
        tx = json.load(sys.stdin)
        result = score_transaction(tx, load_models(model_dir))
    except (ValueError, json.JSONDecodeError) as exc:
        print(f'Invalid input: {exc}', file=sys.stderr)
        sys.exit(2)
    json.dump(result, sys.stdout)


if __name__ == '__main__':
    main()
