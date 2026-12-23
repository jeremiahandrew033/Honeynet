// One scripted decoy session shared by the timeline, the demo and the tour.
// The text below is display data only. Nothing is sent to a shell or API.
export const sampleSession = { id: 'HN-042', source: 'decoy-04', protocol: 'SSH' };
export const sampleEvents = [
  {
    id: 'login', time: '14:32:08', type: 'CREDENTIAL ATTEMPT', label: 'Login attempts',
    title: 'Repeated login pattern', color: 'mint', level: 'OBSERVED',
    summary: 'Three failed logins', evidence: '3 failed → 1 accepted',
    detail: 'The decoy rejected three attempts, then accepted a login. The visitor could now interact with its simulated shell.',
    question: 'What did the visitor do after signing in?',
    steps: [
      'The decoy records a login attempt.',
      'Three failures precede an accepted login.',
      'The attempts may be related.',
      'Compare login times with the first command.',
      'Repeated failures alone cannot establish intent.',
    ],
  },
  {
    id: 'discovery', time: '14:32:17', type: 'RECONNAISSANCE', label: 'Discovery',
    title: 'Service discovery sequence', color: 'amber', level: 'REVIEW',
    summary: 'Identity and host checks', evidence: 'whoami → hostname',
    detail: 'The visitor checked the current account and the name of the host. An administrator might run the same commands during routine work.',
    question: 'Did the visitor do anything beyond checking the host?',
    steps: [
      'The shell records two commands.',
      'Both belong to the same SSH session.',
      'The visitor checked the account and host.',
      'Compare the commands with the login history.',
      'Routine checks can look like reconnaissance.',
    ],
  },
  {
    id: 'exit', time: '14:32:26', type: 'UNUSUAL BEHAVIOR', label: 'Session exit',
    title: 'Quick disconnect', color: 'blue', level: 'ANALYZE',
    summary: 'Session closed', evidence: 'exit · 18 s after first attempt',
    detail: 'The visitor left after two checks. The short session could reflect an automated visit or someone realizing they reached the wrong host.',
    question: 'Do other sessions follow the same sequence?',
    steps: [
      'The visitor exits the shell.',
      'The full sequence spans 18 seconds.',
      'Only two checks precede the exit.',
      'Look for the same timing in other visits.',
      'A short visit alone cannot confirm automation.',
    ],
  },
] as const;
export type SampleEvent = (typeof sampleEvents)[number];
