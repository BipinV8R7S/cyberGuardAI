import { Router } from 'express';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { HttpError, asyncRoute } from '../lib/validation.js';
import { FraudWorker } from '../lib/fraudWorker.js';

const ML_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../ml');
// First run trains the models, which takes a few seconds.
const TIMEOUT_MS = 120_000;

export function parseTransaction(body) {
  const amount = Number(body?.amount);
  const deviceScore = Number(body?.deviceScore);
  const velocity = Number(body?.velocity);
  const merchantRisk = Number(body?.merchantRisk);

  if (!Number.isFinite(amount) || amount < 0 || amount > 1e9) throw new HttpError(400, 'amount must be a number from 0 to 1,000,000,000');
  if (!Number.isFinite(deviceScore) || deviceScore < 0 || deviceScore > 1) throw new HttpError(400, 'deviceScore must be from 0 to 1');
  if (!Number.isInteger(velocity) || velocity < 0 || velocity > 1000) throw new HttpError(400, 'velocity must be a whole number from 0 to 1000');
  if (!Number.isInteger(merchantRisk) || merchantRisk < 0 || merchantRisk > 4) throw new HttpError(400, 'merchantRisk must be a whole number from 0 to 4');

  return { amount, device_score: deviceScore, velocity, merchant_risk: merchantRisk };
}

/**
 * Runs backend/ml/predict.py once for a single transaction (JSON on stdin).
 * Slow (pays Python + model startup every call); kept for scripts and debugging.
 * The API uses the long-lived worker below instead.
 */
export function runPython(transaction, { python = process.env.PYTHON || 'python3' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(python, [path.join(ML_DIR, 'predict.py')], { cwd: ML_DIR });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new HttpError(504, 'Fraud model timed out'));
    }, TIMEOUT_MS);

    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(new HttpError(503, `Fraud model unavailable: cannot start ${python} (${err.code})`));
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        console.error('[fraud] predict.py failed:', stderr.trim());
        const missing = /ModuleNotFoundError: No module named '([^']+)'/.exec(stderr);
        return reject(new HttpError(503, missing
          ? `Fraud model unavailable: Python package "${missing[1]}" is missing. Run: pip install -r requirements.txt`
          : 'Fraud model failed to run'));
      }
      try {
        resolve(JSON.parse(stdout));
      } catch {
        reject(new HttpError(502, 'Fraud model returned invalid output'));
      }
    });
    child.stdin.end(JSON.stringify(transaction));
  });
}

let sharedWorker;
/** The process-wide scoring worker, created on first use. */
export function getFraudWorker() {
  if (!sharedWorker) sharedWorker = new FraudWorker({ script: path.join(ML_DIR, 'predict.py'), cwd: ML_DIR });
  return sharedWorker;
}

export function createFraudRouter({ score = (tx) => getFraudWorker().score(tx) } = {}) {
  const router = Router();

  router.post('/score', asyncRoute(async (req, res) => {
    const transaction = parseTransaction(req.body);
    res.json(await score(transaction));
  }));

  return router;
}
