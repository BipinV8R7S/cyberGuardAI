import os

import joblib

from train_fraud_model import generate_synthetic_transactions, train_and_save


def test_synthetic_data_shape_and_fraud_ratio():
    df = generate_synthetic_transactions(n=1000, fraud_ratio=0.05)
    assert len(df) == 1000
    assert set(df.columns) == {'amount', 'ts', 'device_score', 'velocity', 'merchant_risk', 'label'}
    assert df['label'].sum() == 50
    assert (df['amount'] >= 0).all()


def test_train_and_save_writes_usable_models(tmp_path):
    train_and_save(output_dir=str(tmp_path))
    for name in ('isolation_forest.joblib', 'random_forest.joblib'):
        assert os.path.exists(tmp_path / name)

    rf = joblib.load(tmp_path / 'random_forest.joblib')
    preds = rf.predict([[25.0, 0.4, 1, 2], [5000.0, 0.1, 6, 4]])
    assert len(preds) == 2
    assert set(preds) <= {0, 1}
