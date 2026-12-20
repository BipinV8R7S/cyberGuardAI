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


def test_serve_mode_answers_many_requests_from_one_process(tmp_path):
    env = {**os.environ, 'MODEL_DIR': str(tmp_path)}
    requests = [
        {'id': 1, 'tx': {'amount': 4500, 'device_score': 0.05, 'velocity': 6, 'merchant_risk': 4}},
        {'id': 2, 'tx': {'amount': 25, 'device_score': 0.4, 'velocity': 1, 'merchant_risk': 1}},
        {'id': 3, 'tx': {'amount': 10}},
        'not json',
    ]
    stdin = '\n'.join(r if isinstance(r, str) else json.dumps(r) for r in requests) + '\n'
    out = subprocess.run([sys.executable, PREDICT, '--serve'], input=stdin, capture_output=True, text=True,
                         env=env, check=True, timeout=300)
    lines = [json.loads(line) for line in out.stdout.splitlines()]
    assert lines[0] == {'ready': True}
    assert lines[1]['id'] == 1 and lines[1]['result']['verdict'] == 'block'
    assert lines[2]['id'] == 2 and lines[2]['result']['verdict'] == 'approve'
    assert lines[3]['id'] == 3 and 'missing fields' in lines[3]['error']
    assert lines[4]['id'] is None and lines[4]['error'].startswith('Invalid input')
    assert len(lines) == 5
