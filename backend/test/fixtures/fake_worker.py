"""Stand-in for `predict.py --serve` (stdlib only) used by fraudWorker tests.

Transactions steer its behaviour: amount -1 crashes the process, amount -2
never answers, and amount -3 returns a protocol error. Anything else echoes
back with the worker's pid so tests can tell when it was restarted.
"""
import json
import os
import sys

if os.environ.get('FAKE_MISSING_MODULE'):
    sys.stderr.write("ModuleNotFoundError: No module named 'sklearn'\n")
    sys.exit(1)

print(json.dumps({'ready': True}), flush=True)
for line in sys.stdin:
    request = json.loads(line)
    amount = request['tx'].get('amount')
    if amount == -1:
        sys.stderr.write('boom\n')
        sys.exit(3)
    if amount == -2:
        continue
    if amount == -3:
        print(json.dumps({'id': request['id'], 'error': 'Invalid input: bad'}), flush=True)
        continue
    print(json.dumps({'id': request['id'], 'result': {'echo': request['tx'], 'pid': os.getpid()}}), flush=True)
