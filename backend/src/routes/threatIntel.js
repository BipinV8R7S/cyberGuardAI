import { Router } from 'express';

const router = Router();

const sampleThreatIntel = [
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

router.get('/', (req, res) => {
  res.json({ data: sampleThreatIntel });
});

router.get('/risk-score', (req, res) => {
  const overallScore = Math.round(
    sampleThreatIntel.reduce((acc, item) => acc + item.riskScore, 0) / sampleThreatIntel.length
  );

  res.json({ overallRiskScore: overallScore, summary: 'Elevated threat and fraud risk detected across monitored channels.' });
});

export default router;
