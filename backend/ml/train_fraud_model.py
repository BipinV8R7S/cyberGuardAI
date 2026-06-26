"""Train simple fraud detection models on synthetic data and save artifacts.
"""
import os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib


def generate_synthetic_transactions(n=5000, fraud_ratio=0.03, random_state=42):
    rng = np.random.RandomState(random_state)
    amounts = np.concatenate([
        rng.exponential(scale=50, size=int(n * (1 - fraud_ratio))),
        rng.exponential(scale=1200, size=int(n * fraud_ratio))
    ])
    timestamps = rng.randint(1609459200, 1690000000, size=n)
    device_score = rng.beta(2, 5, size=n)  # lower = suspicious
    velocity = rng.poisson(1.0, size=n)
    merchant_risk = rng.randint(0, 5, size=n)

    labels = np.zeros(n, dtype=int)
    # Mark last fraction as fraud
    n_fraud = int(n * fraud_ratio)
    labels[-n_fraud:] = 1

    df = pd.DataFrame({
        'amount': amounts,
        'ts': timestamps,
        'device_score': device_score,
        'velocity': velocity,
        'merchant_risk': merchant_risk,
        'label': labels
    })
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    return df


def train_and_save(output_dir='models'):
    os.makedirs(output_dir, exist_ok=True)
    df = generate_synthetic_transactions()

    X = df[['amount', 'device_score', 'velocity', 'merchant_risk']].values
    y = df['label'].values

    # Train isolation forest on non-fraud examples for anomaly detection
    iso = IsolationForest(contamination=0.03, random_state=1)
    iso.fit(X[y == 0])
    joblib.dump(iso, os.path.join(output_dir, 'isolation_forest.joblib'))

    # Train Random Forest
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=1)
    rf = RandomForestClassifier(n_estimators=100, random_state=1)
    rf.fit(X_train, y_train)
    y_pred = rf.predict(X_test)
    print('Random Forest classification report:')
    print(classification_report(y_test, y_pred, zero_division=0))
    joblib.dump(rf, os.path.join(output_dir, 'random_forest.joblib'))

    # Train XGBoost if available
    try:
        import xgboost as xgb
        xgb_clf = xgb.XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=1)
        xgb_clf.fit(X_train, y_train)
        y_pred2 = xgb_clf.predict(X_test)
        print('XGBoost classification report:')
        print(classification_report(y_test, y_pred2, zero_division=0))
        joblib.dump(xgb_clf, os.path.join(output_dir, 'xgboost.joblib'))
    except Exception as e:
        print('XGBoost training skipped (package missing or failed):', e)

    print('Models saved to', output_dir)


if __name__ == '__main__':
    train_and_save(output_dir=os.path.join(os.path.dirname(__file__), 'models'))
