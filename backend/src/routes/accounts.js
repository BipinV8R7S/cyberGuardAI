import { Router } from 'express';

const router = Router();

const sampleUser = {
  id: 'user-123',
  email: 'user@example.com',
  mfaEnabled: false,
  locked: false,
  recentActivity: [
    { ts: Date.now() - 1000 * 60 * 20, action: 'change_password', source: 'web' },
    { ts: Date.now() - 1000 * 60 * 60, action: 'login', source: 'web' }
  ]
};

router.post('/reset-password', (req, res) => {
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: 'email is required' });

  // Simulate sending a reset email
  sampleUser.recentActivity.unshift({ ts: Date.now(), action: 'requested_password_reset', source: email });
  return res.json({ status: 'ok', message: `Password reset link sent to ${email}` });
});

router.post('/enable-mfa', (req, res) => {
  const { enable } = req.body || {};
  sampleUser.mfaEnabled = !!enable;
  sampleUser.recentActivity.unshift({ ts: Date.now(), action: sampleUser.mfaEnabled ? 'mfa_enabled' : 'mfa_disabled', source: 'ui' });
  return res.json({ status: 'ok', mfaEnabled: sampleUser.mfaEnabled });
});

router.get('/recent-activity', (req, res) => {
  return res.json({ recentActivity: sampleUser.recentActivity.slice(0, 20) });
});

router.post('/lock', (req, res) => {
  const { lock } = req.body || {};
  sampleUser.locked = lock === true;
  sampleUser.recentActivity.unshift({ ts: Date.now(), action: sampleUser.locked ? 'account_locked' : 'account_unlocked', source: 'ui' });
  return res.json({ status: 'ok', locked: sampleUser.locked });
});

export default router;
