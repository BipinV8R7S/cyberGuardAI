import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const MAX_ACTIVITY = 100;

export const SEED_THREATS = [
  {
    id: 'threat-001',
    category: 'phishing',
    title: 'Credential harvesting campaign',
    riskScore: 88,
    indicators: ['suspicious-email-domains', 'ssl-mismatch', 'unusual-attachment'],
    guidance: 'Block phishing URLs and enforce MFA on affected accounts.'
  },
  {
    id: 'threat-002',
    category: 'fraud',
    title: 'Synthetic identity transaction spike',
    riskScore: 82,
    indicators: ['new-device', 'velocity-anomaly', 'discrepancy-in-kyc-data'],
    guidance: 'Flag high-risk accounts for manual review and verify KYC documents.'
  },
  {
    id: 'threat-003',
    category: 'malware',
    title: 'Ransomware delivery via remote access',
    riskScore: 94,
    indicators: ['remote-desktop-session', 'encrypted-payload', 'data-exfiltration'],
    guidance: 'Isolate affected hosts, update endpoint detection signatures, and restore from backups.'
  }
];

function newUser(email, passwordHash) {
  return {
    email,
    passwordHash,
    createdAt: new Date().toISOString(),
    mfa: { enabled: false, secret: null, pendingSecret: null },
    lockedUntil: null,
    failedLogins: 0,
    reset: null,
    activity: []
  };
}

function newThreat(threat) {
  return {
    id: `threat-${crypto.randomUUID().slice(0, 8)}`,
    ...threat,
    status: 'active',
    reportedAt: new Date().toISOString()
  };
}

function seedThreatRecords() {
  return SEED_THREATS.map((t) => ({ ...t, status: 'active', reportedAt: new Date().toISOString() }));
}

const sortByRisk = (a, b) => b.riskScore - a.riskScore;

/**
 * In-memory store, optionally persisted to a JSON file. All methods are async so
 * the interface matches the Postgres store; callers always await.
 * Pass file = null for a pure in-memory store (used by tests).
 */
export function createStore(file) {
  let db = { users: {}, threats: seedThreatRecords() };
  if (file && fs.existsSync(file)) {
    db = { users: {}, threats: seedThreatRecords(), ...JSON.parse(fs.readFileSync(file, 'utf8')) };
  }

  function save() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, file);
  }

  return {
    kind: file ? 'file' : 'memory',
    async init() {},
    async close() {},

    async getUser(email) {
      return db.users[email] ?? null;
    },

    async createUser(email, passwordHash) {
      const user = newUser(email, passwordHash);
      db.users[email] = user;
      save();
      return user;
    },

    async updateUser(email, fn) {
      const user = db.users[email];
      if (!user) return null;
      fn(user);
      save();
      return user;
    },

    async addActivity(email, action, source) {
      const user = db.users[email];
      if (!user) return;
      user.activity.unshift({ ts: Date.now(), action, source });
      user.activity.length = Math.min(user.activity.length, MAX_ACTIVITY);
      save();
    },

    async listThreats({ includeResolved = false } = {}) {
      return db.threats.filter((t) => includeResolved || t.status === 'active').sort(sortByRisk);
    },

    async addThreat(threat) {
      const record = newThreat(threat);
      db.threats.push(record);
      save();
      return record;
    },

    async resolveThreat(id) {
      const threat = db.threats.find((t) => t.id === id && t.status === 'active');
      if (!threat) return null;
      threat.status = 'resolved';
      threat.resolvedAt = new Date().toISOString();
      save();
      return threat;
    }
  };
}

/**
 * Postgres-backed store. Users and threats are each a row with a JSONB `data`
 * column, so the stored shape is identical to the in-memory store — only
 * persistence differs. Durable and shared across instances (Cloud Run, etc.).
 *
 * `pool` is a pg Pool (injected so tests can supply their own / a mock).
 */
export function createPostgresStore(pool) {
  const one = async (sql, params) => (await pool.query(sql, params)).rows[0] ?? null;

  return {
    kind: 'postgres',

    async init() {
      await pool.query(`CREATE TABLE IF NOT EXISTS users (
        email TEXT PRIMARY KEY,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await pool.query(`CREATE TABLE IF NOT EXISTS threats (
        id TEXT PRIMARY KEY,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      const { rows } = await pool.query('SELECT COUNT(*)::int AS n FROM threats');
      if (rows[0].n === 0) {
        for (const t of seedThreatRecords()) {
          await pool.query('INSERT INTO threats (id, data) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING', [t.id, t]);
        }
      }
    },

    async close() {
      await pool.end();
    },

    async getUser(email) {
      const row = await one('SELECT data FROM users WHERE email = $1', [email]);
      return row ? row.data : null;
    },

    async createUser(email, passwordHash) {
      const user = newUser(email, passwordHash);
      await pool.query('INSERT INTO users (email, data) VALUES ($1, $2)', [email, user]);
      return user;
    },

    // Read-modify-write inside a transaction with row locking, so concurrent
    // requests on the same account (e.g. failed-login counting) stay correct.
    async updateUser(email, fn) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const { rows } = await client.query('SELECT data FROM users WHERE email = $1 FOR UPDATE', [email]);
        if (rows.length === 0) {
          await client.query('ROLLBACK');
          return null;
        }
        const user = rows[0].data;
        fn(user);
        await client.query('UPDATE users SET data = $2, updated_at = now() WHERE email = $1', [email, user]);
        await client.query('COMMIT');
        return user;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async addActivity(email, action, source) {
      await this.updateUser(email, (user) => {
        user.activity.unshift({ ts: Date.now(), action, source });
        user.activity.length = Math.min(user.activity.length, MAX_ACTIVITY);
      });
    },

    async listThreats({ includeResolved = false } = {}) {
      const sql = includeResolved
        ? 'SELECT data FROM threats'
        : "SELECT data FROM threats WHERE data->>'status' = 'active'";
      const { rows } = await pool.query(sql);
      return rows.map((r) => r.data).sort(sortByRisk);
    },

    async addThreat(threat) {
      const record = newThreat(threat);
      await pool.query('INSERT INTO threats (id, data) VALUES ($1, $2)', [record.id, record]);
      return record;
    },

    async resolveThreat(id) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const { rows } = await client.query('SELECT data FROM threats WHERE id = $1 FOR UPDATE', [id]);
        if (rows.length === 0 || rows[0].data.status !== 'active') {
          await client.query('ROLLBACK');
          return null;
        }
        const threat = rows[0].data;
        threat.status = 'resolved';
        threat.resolvedAt = new Date().toISOString();
        await client.query('UPDATE threats SET data = $2, updated_at = now() WHERE id = $1', [id, threat]);
        await client.query('COMMIT');
        return threat;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    }
  };
}
