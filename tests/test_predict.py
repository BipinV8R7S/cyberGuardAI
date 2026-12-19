import json
import os
import subprocess
import sys

import pytest

from predict import load_models, score_transaction

PREDICT = os.path.join(os.path.dirname(__file__), '..', 'backend', 'ml', 'predict.py')


@pytest.fixture(scope='module')
def models(tmp_path_factory):
    return load_models(str(tmp_path_factory.mktemp('models')))


def test_suspicious_transaction_scores_high(models):
    result = score_transaction({'amount': 4500, 'device_score': 0.05, 'velocity': 6, 'merchant_risk': 4}, models)
    assert result['riskScore'] >= 70
    assert result['verdict'] == 'block'
    assert result['anomaly'] is True


def test_normal_transaction_scores_low(models):
    result = score_transaction({'amount': 25, 'device_score': 0.4, 'velocity': 1, 'merchant_risk': 1}, models)
    assert result['riskScore'] < 40
    assert result['verdict'] == 'approve'
    assert 0 <= result['fraudProbability'] <= 1


def test_missing_fields_are_rejected(models):
    with pytest.raises(ValueError, match='missing fields'):
        score_transaction({'amount': 10}, models)


def test_cli_reads_stdin_and_prints_json(tmp_path):
    env = {**os.environ, 'MODEL_DIR': str(tmp_path)}
    tx = json.dumps({'amount': 30, 'device_score': 0.5, 'velocity': 1, 'merchant_risk': 0})
    out = subprocess.run([sys.executable, PREDICT], input=tx, capture_output=True, text=True, env=env, check=True)
    assert json.loads(out.stdout)['verdict'] in {'approve', 'review', 'block'}

    bad = subprocess.run([sys.executable, PREDICT], input='{}', capture_output=True, text=True, env=env)
    assert bad.returncode == 2
