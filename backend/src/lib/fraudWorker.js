import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { HttpError } from './validation.js';

/**
 * Keeps one long-lived `predict.py --serve` process and sends it transactions
 * as newline-delimited JSON. Importing scikit-learn/XGBoost and loading the
 * models costs seconds; scoring one transaction costs milliseconds, so paying
 * the startup once instead of per request is what makes scoring fast.
 *
 * The process is started on first use (or by warm()), and restarted on the
 * next request if it exits or stops answering.
 */
export class FraudWorker {
  constructor({
    python = process.env.PYTHON || 'python3',
    script,
    cwd,
    // Starting can include training the models if they are missing.
    startTimeoutMs = 120_000,
    requestTimeoutMs = 15_000,
    spawnFn = spawn
  } = {}) {
    this.python = python;
    this.script = script;
    this.cwd = cwd;
    this.startTimeoutMs = startTimeoutMs;
    this.requestTimeoutMs = requestTimeoutMs;
    this.spawnFn = spawnFn;
    this.child = null;
    this.ready = null; // Promise that settles once the worker said {"ready": true}
    this.pending = new Map();
    this.nextId = 1;
    this.stderr = '';
  }

  /** Starts the worker ahead of the first request. Never throws. */
  warm() {
    this.#ensureStarted().catch((err) => console.error('[fraud] worker warm-up failed:', err.message));
  }

  /**
   * Starts the worker and waits until the models are loaded, for at most
   * timeoutMs. Resolves true when ready, false on failure or timeout (the
   * worker keeps starting in the background and is retried on first use).
   */
  async warmUp(timeoutMs = 60_000) {
    let timer;
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(false), timeoutMs); });
    const started = this.#ensureStarted().then(() => true, (err) => {
      console.error('[fraud] worker warm-up failed:', err.message);
      return false;
    });
    try {
      return await Promise.race([started, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  async score(transaction) {
    await this.#ensureStarted();
    const child = this.child;
    if (!child) throw new HttpError(503, 'Fraud model failed to run');
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new HttpError(504, 'Fraud model timed out'));
        // A worker that stops answering is replaced on the next request.
        this.#discard(child);
      }, this.requestTimeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      child.stdin.write(JSON.stringify({ id, tx: transaction }) + '\n');
    });
  }

  stop() {
    this.#discard(this.child);
  }

  #ensureStarted() {
    if (!this.ready) this.ready = this.#start();
    return this.ready;
  }

  #start() {
    return new Promise((resolve, reject) => {
      this.stderr = '';
      let started = false;
      const child = this.spawnFn(this.python, [this.script, '--serve'], { cwd: this.cwd, stdio: ['pipe', 'pipe', 'pipe'] });
      this.child = child;

      const fail = (err) => {
        if (started) return;
        started = true;
        clearTimeout(timer);
        this.#discard(child);
        reject(err);
      };
      const timer = setTimeout(() => fail(new HttpError(504, 'Fraud model took too long to start')), this.startTimeoutMs);

      child.stderr.on('data', (d) => {
        // Keep the tail only: enough to explain a crash.
        this.stderr = (this.stderr + d).slice(-4000);
      });
      child.stdin.on('error', () => {}); // EPIPE after a crash; handled by 'exit'.
      child.on('error', (err) => {
        fail(new HttpError(503, `Fraud model unavailable: cannot start ${this.python} (${err.code})`));
      });

      readline.createInterface({ input: child.stdout }).on('line', (line) => {
        let message;
        try {
          message = JSON.parse(line);
        } catch {
          console.error('[fraud] ignoring non-JSON worker output:', line.slice(0, 200));
          return;
        }
        if (message.ready && !started) {
          started = true;
          clearTimeout(timer);
          resolve();
          return;
        }
        const entry = this.pending.get(message.id);
        if (!entry) return;
        this.pending.delete(message.id);
        clearTimeout(entry.timer);
        if (message.error) entry.reject(new HttpError(400, message.error));
        else entry.resolve(message.result);
      });

      child.on('exit', (code, signal) => {
        if (this.child === child) {
          this.child = null;
          this.ready = null; // next request starts a fresh worker
        }
        const err = this.#crashError(code, signal);
        fail(err);
        for (const [id, entry] of this.pending) {
          clearTimeout(entry.timer);
          entry.reject(err);
          this.pending.delete(id);
        }
      });
    });
  }

  #crashError(code, signal) {
    const stderr = this.stderr.trim();
    if (stderr) console.error(`[fraud] worker exited (${signal || code}):`, stderr);
    const missing = /ModuleNotFoundError: No module named '([^']+)'/.exec(stderr);
    if (missing) {
      return new HttpError(503, `Fraud model unavailable: Python package "${missing[1]}" is missing. Run: pip install -r requirements.txt`);
    }
    return new HttpError(503, 'Fraud model failed to run');
  }

  /** Detaches a worker at once, so no new request is sent to it, then kills it. */
  #discard(child) {
    if (child && this.child === child) {
      this.child = null;
      this.ready = null;
    }
    this.#kill(child);
  }

  #kill(child) {
    if (child && child.exitCode === null && !child.killed) child.kill('SIGKILL');
  }
}
