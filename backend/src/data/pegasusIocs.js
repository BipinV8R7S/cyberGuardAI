/**
 * Indicators of compromise (IOCs) for Pegasus and related mercenary spyware.
 *
 * These are DETECTION signatures only — public indicators published by Amnesty
 * International's Security Lab and the Citizen Lab, and used by the open-source
 * Mobile Verification Toolkit (MVT). They let a forensic analyst spot traces of
 * an infection in device logs. Nothing here is spyware or exploit code; it is the
 * list of things a compromised device leaves behind.
 *
 * Sources:
 *   - Amnesty International, "Forensic Methodology Report: How to catch NSO
 *     Group's Pegasus" (2021), and the amnesty-iphone-* MVT indicator sets.
 *   - Citizen Lab reports on Pegasus, Predator (Cytrox) and related actors.
 *
 * This is a representative teaching subset, not the full published feed.
 */

export const IOC_FEED = {
  updated: '2024-05-01',
  families: ['Pegasus', 'Predator', 'Generic mercenary spyware'],

  // Processes/binaries observed on compromised iOS devices (from MVT indicators).
  processes: [
    { value: 'bh', family: 'Pegasus', note: 'Short, suspicious process name tied to Pegasus infections' },
    { value: 'roleaccountd', family: 'Pegasus', note: 'Masquerades as a system daemon' },
    { value: 'stagingd', family: 'Pegasus', note: 'Pegasus staging process' },
    { value: 'com.apple.private.alloy.photostream', family: 'Pegasus', note: 'Abused lookalike service name' },
    { value: 'ABSCarryLog', family: 'Pegasus', note: 'Artifact name seen in infections' },
    { value: 'fmld', family: 'Pegasus', note: 'Suspicious daemon name' },
    { value: 'pcsd', family: 'Pegasus', note: 'Suspicious daemon name' },
    { value: 'launchafd', family: 'Pegasus', note: 'Suspicious daemon name' }
  ],

  // Domains/hosts from spyware delivery and C2 infrastructure.
  domains: [
    { value: 'free247downloads.com', family: 'Pegasus', note: 'Pegasus network injection / delivery domain' },
    { value: 'urlpush.net', family: 'Pegasus', note: 'Pegasus infrastructure' },
    { value: 'opposedarrangement.net', family: 'Pegasus', note: 'Pegasus infrastructure' },
    { value: 'bun54l2b67.get1tag.com', family: 'Pegasus', note: 'Pegasus delivery subdomain' },
    { value: 'political-leaks.com', family: 'Pegasus', note: 'Pegasus infrastructure' },
    { value: 'cloudbyday.net', family: 'Pegasus', note: 'Pegasus infrastructure' },
    { value: 'branchverification.com', family: 'Predator', note: 'Predator (Cytrox) infrastructure' },
    { value: 'bulter.linksain.com', family: 'Predator', note: 'Predator infrastructure' }
  ],

  // File-path fragments that show up in forensic timelines.
  paths: [
    { value: '/private/var/db/com.apple.xpc.roleaccountd.staging', family: 'Pegasus', note: 'Pegasus staging path' },
    { value: 'Library/Caches/com.apple.mobile.installation.plist', family: 'Generic mercenary spyware', note: 'Tampered installation cache' },
    { value: '/private/var/tmp/bh', family: 'Pegasus', note: 'Pegasus temp artifact' }
  ]
};

/** Flatten the feed into one list for matching. */
export function allIndicators(feed = IOC_FEED) {
  return [
    ...feed.processes.map((i) => ({ ...i, type: 'process' })),
    ...feed.domains.map((i) => ({ ...i, type: 'domain' })),
    ...feed.paths.map((i) => ({ ...i, type: 'path' }))
  ];
}
