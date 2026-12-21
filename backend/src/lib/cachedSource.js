/**
 * Caches the result of an async loader for `ttlMs`.
 *
 * - Concurrent callers share one in-flight load.
 * - Once there is data, an expired entry is returned immediately and refreshed
 *   in the background (stale-while-revalidate), so no visitor waits on a feed.
 * - If a refresh fails, the last good data keeps being served (marked stale)
 *   and the error is recorded, so one flaky feed never blanks the page.
 */
export class CachedSource {
  constructor(loader, { ttlMs, retryMs = 60_000, now = () => Date.now() }) {
    this.loader = loader;
    this.ttlMs = ttlMs;
    this.retryMs = retryMs;
    this.now = now;
    this.data = undefined;
    this.fetchedAt = null; // last successful load
    this.attemptedAt = null; // last attempt, successful or not
    this.error = null;
    this.inflight = null;
  }

  isFresh() {
    if (this.attemptedAt === null) return false;
    // After a failed attempt, try again sooner (at most a minute) instead of waiting a full interval.
    const wait = this.error !== null ? Math.min(this.ttlMs, this.retryMs) : this.ttlMs;
    return this.now() - this.attemptedAt < wait;
  }

  async get() {
    if (this.isFresh()) return this.data;
    const refresh = this.refresh();
    return this.data !== undefined ? this.data : refresh;
  }

  /** Starts (or joins) a load and resolves with the resulting data. */
  refresh() {
    if (!this.inflight) {
      this.inflight = (async () => {
        try {
          this.data = await this.loader();
          this.fetchedAt = this.now();
          this.error = null;
        } catch (err) {
          this.error = err.message || String(err);
        } finally {
          this.attemptedAt = this.now();
          this.inflight = null;
        }
        return this.data;
      })();
    }
    return this.inflight;
  }

  status() {
    return {
      ok: this.error === null && this.fetchedAt !== null,
      updatedAt: this.fetchedAt ? new Date(this.fetchedAt).toISOString() : null,
      stale: this.error !== null && this.fetchedAt !== null,
      error: this.error
    };
  }
}

/** fetch() with a timeout that returns parsed JSON or throws a readable error. */
export async function fetchJson(fetchFn, url, { timeoutMs = 25_000, ...init } = {}) {
  let res;
  try {
    res = await fetchFn(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch (err) {
    throw new Error(err.name === 'TimeoutError' ? `timed out after ${timeoutMs / 1000}s` : `unreachable (${err.cause?.code || err.message})`);
  }
  if (!res.ok) {
    // Many APIs explain a refusal in a JSON "message" field ("Invalid API key"); keep it short.
    let reason = '';
    try {
      const body = await res.json();
      const msg = typeof body?.message === 'string' ? body.message : typeof body?.error === 'string' ? body.error : '';
      reason = msg.replace(/\s+/g, ' ').trim().slice(0, 80);
    } catch { /* no JSON body */ }
    throw new Error(reason ? `HTTP ${res.status}: ${reason}` : `HTTP ${res.status}`);
  }
  try {
    return await res.json();
  } catch {
    throw new Error('response was not valid JSON');
  }
}
