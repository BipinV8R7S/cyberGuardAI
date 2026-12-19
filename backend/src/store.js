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

function emptyDb() {
  return {
    users: {},
    threats: SEED_THREATS.map((t) => ({ ...t, status: 'active', reportedAt: new Date().toISOString() }))
  };
}

/**
 * A small JSON-file store. Writes go to a temp file and are renamed into place,
 * so a crash mid-write never leaves a half-written database.
 * Pass file = null for an in-memory store (used by tests).
 */
export function createStore(file) {
  let db = emptyDb();
  if (file && fs.existsSync(file)) {
    db = { ...emptyDb(), ...JSON.parse(fs.readFileSync(file, 'utf8')) };
  }

  function save() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, file);
  }

  return {
    save,

    getUser(email) {
      return db.users[email] ?? null;
    },

    createUser(email, passwordHash) {
      const user = {
        email,
        passwordHash,
        createdAt: new Date().toISOString(),
        mfa: { enabled: false, secret: null, pendingSecret: null },
        lockedUntil: null,
        failedLogins: 0,
        reset: null,
        activity: []
      };
      db.users[email] = user;
      save();
      return user;
    },

    /** Applies fn to the user and persists the result. */
    updateUser(email, fn) {
      const user = db.users[email];
      if (!user) return null;
      fn(user);
      save();
      return user;
    },

    addActivity(email, action, source) {
      const user = db.users[email];
      if (!user) return;
      user.activity.unshift({ ts: Date.now(), action, source });
      user.activity.length = Math.min(user.activity.length, MAX_ACTIVITY);
      save();
    },

    listThreats({ includeResolved = false } = {}) {
      return db.threats
        .filter((t) => includeResolved || t.status === 'active')
        .sort((a, b) => b.riskScore - a.riskScore);
    },

    addThreat(threat) {
      const record = {
        id: `threat-${crypto.randomUUID().slice(0, 8)}`,
        ...threat,
        status: 'active',
        reportedAt: new Date().toISOString()
      };
      db.threats.push(record);
      save();
      return record;
    },

    resolveThreat(id) {
      const threat = db.threats.find((t) => t.id === id && t.status === 'active');
      if (!threat) return null;
      threat.status = 'resolved';
      threat.resolvedAt = new Date().toISOString();
      save();
      return threat;
    }
  };
}
