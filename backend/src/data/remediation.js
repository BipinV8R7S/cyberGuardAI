/**
 * Incident-response playbook for suspected mercenary-spyware (Pegasus/Predator)
 * compromise of a mobile device.
 *
 * This is defensive guidance for the OWNER of an affected device. It is drawn from
 * widely published advice — Apple's Lockdown Mode documentation, Amnesty
 * International's Security Lab and the Citizen Lab forensic reports, and CISA's
 * mobile-security guidance. It contains no offensive tooling: the goal is to
 * contain, remove and prevent an infection, never to attack another system.
 *
 * Steps are grouped by phase and ordered. Each has an `applies` predicate so the
 * report only shows what a given finding warrants.
 */

const always = () => true;
const ifInfected = (ctx) => ctx.verdict !== 'clean';
const ifPersistencePath = (ctx) => ctx.types.has('path');
const ifNetworkVector = (ctx) => ctx.types.has('domain');

export const PLAYBOOK = [
  // ---- CONTAIN: limit further data loss right now ----
  {
    phase: 'contain',
    title: 'Isolate the device from networks',
    applies: ifInfected,
    detail: 'Enable airplane mode (or power the device off) to cut the spyware\'s command-and-control channel and stop live data exfiltration. Do this before any other change so the operator cannot react.'
  },
  {
    phase: 'contain',
    title: 'Do not factory-reset yet — preserve evidence first',
    applies: ifInfected,
    detail: 'If this device may be part of a legal case or you want it analysed, take an encrypted backup / sysdiagnose first. A wipe destroys the forensic trail. Hand the backup to a trusted forensics team (e.g. via the open-source MVT toolkit) rather than analysing on the device itself.'
  },
  {
    phase: 'contain',
    title: 'Assume credentials entered on this device are exposed',
    applies: ifInfected,
    detail: 'Treat every password, 2FA seed, session token and message on the device as read by the attacker. Do the account recovery below from a separate, known-clean device.'
  },

  // ---- ERADICATE: remove the spyware ----
  {
    phase: 'eradicate',
    title: 'Reboot the device',
    applies: ifInfected,
    detail: 'Much Pegasus tooling is non-persistent and does not survive a restart (it re-infects later). A reboot removes the running implant and is a fast first containment step — but it does NOT fix the vulnerability, so continue with the steps below.'
  },
  {
    phase: 'eradicate',
    title: 'Update to the latest OS immediately',
    applies: ifInfected,
    detail: 'Install the newest iOS/Android version. Mercenary spyware relies on known, now-patched vulnerabilities; updating closes the entry point used for re-infection.'
  },
  {
    phase: 'eradicate',
    title: 'Check for and remove rogue configuration profiles / MDM / device admins',
    applies: ifInfected,
    detail: 'iOS: Settings > General > VPN & Device Management — remove any profile you did not install. Android: Settings > Security > Device admin apps — revoke anything unexpected. These give an attacker persistence and control.'
  },
  {
    phase: 'eradicate',
    title: 'Persistence detected — perform a full wipe and clean restore',
    applies: ifPersistencePath,
    detail: 'A staging/persistence artifact was found on disk, so a reboot is not enough. Back up only personal data (photos, documents — not apps or system settings), factory-reset the device, update the OS, and restore data selectively. Reinstall apps from the official store, not from a backup that may carry the implant.'
  },

  // ---- RECOVER: secure the accounts ----
  {
    phase: 'recover',
    title: 'Rotate all credentials from a clean device',
    applies: ifInfected,
    detail: 'From a separate, trusted device, change passwords for email, banking, cloud, messaging and social accounts. Change the Apple ID / Google account password first, then sign out all other sessions.'
  },
  {
    phase: 'recover',
    title: 'Revoke and re-issue multi-factor authentication',
    applies: ifInfected,
    detail: 'Remove TOTP seeds that were stored on the infected device and re-enrol MFA. Prefer a hardware security key (FIDO2) over SMS or app codes for high-value accounts.'
  },
  {
    phase: 'recover',
    title: 'Notify people whose data passed through the device',
    applies: ifInfected,
    detail: 'Messages, contacts and shared files may have been exfiltrated. Warn contacts who may now be targeted, and your organisation\'s security team if this is a work device.'
  },

  // ---- HARDEN: prevent the next attack ----
  {
    phase: 'harden',
    title: 'Turn on Lockdown Mode (iOS 16+) / equivalent hardening',
    applies: always,
    detail: 'Apple\'s Lockdown Mode (Settings > Privacy & Security > Lockdown Mode) blocks the attack surface mercenary spyware uses — risky message attachment types, some web technologies, and wired connections to a locked device. On Android, keep Google Play Protect on and minimise sideloaded apps.'
  },
  {
    phase: 'harden',
    title: 'Keep automatic OS and app updates enabled',
    applies: always,
    detail: 'Zero-click chains are patched quickly once discovered. Automatic updates close them before they can be reused against you.'
  },
  {
    phase: 'harden',
    title: 'Reduce the zero-click surface',
    applies: ifNetworkVector,
    detail: 'A network/message delivery vector was indicated. Disable message previews, be cautious with links from unknown senders, and consider separate devices for high-risk communications. Re-run a forensic scan (MVT) periodically.'
  },
  {
    phase: 'harden',
    title: 'Enrol in Apple\'s / Google\'s high-risk user programs',
    applies: ifInfected,
    detail: 'If you are a journalist, activist or other likely target, enable Apple\'s threat notifications and Google\'s Advanced Protection Program for stronger account and device defences.'
  }
];

export const PHASES = [
  { key: 'contain', label: 'Contain', note: 'Stop ongoing data loss' },
  { key: 'eradicate', label: 'Eradicate', note: 'Remove the spyware' },
  { key: 'recover', label: 'Recover', note: 'Secure the accounts' },
  { key: 'harden', label: 'Harden', note: 'Prevent re-infection' }
];

export function buildRemediation(ctx) {
  const steps = PLAYBOOK.filter((s) => s.applies(ctx));
  return PHASES
    .map((phase) => ({
      ...phase,
      steps: steps.filter((s) => s.phase === phase.key).map(({ title, detail }) => ({ title, detail }))
    }))
    .filter((phase) => phase.steps.length > 0);
}
