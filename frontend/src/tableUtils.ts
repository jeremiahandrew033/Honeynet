export type BadgeVariant = 'critical' | 'high' | 'medium' | 'low' | 'neutral' | 'active';

/**
 * Strip C0/C1 control characters and BiDi override characters from untrusted
 * honeypot telemetry before rendering as plain text.
 */
export function sanitizeTelemetryText(input: unknown, fallback = '—'): string {
  if (input === null || input === undefined) return fallback;
  const raw = String(input);
  if (!raw) return fallback;
  let cleaned = '';
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (
      (code >= 0x00 && code <= 0x1f && code !== 0x09 && code !== 0x0a) ||
      (code >= 0x7f && code <= 0x9f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    cleaned += raw[i];
  }
  return cleaned.length > 0 ? cleaned : fallback;
}

export function formatUtcTimestamp(raw: string | null | undefined): string {
  const safe = sanitizeTelemetryText(raw, '');
  if (!safe) return '—';
  if (safe.length >= 19) {
    return safe.slice(0, 19).replace('T', ' ') + ' UTC';
  }
  return safe;
}

export function eventTypeToBadge(eventType: string): { variant: BadgeVariant; category: string } {
  const lower = eventType.toLowerCase();
  if (lower.includes('download') || lower.includes('upload') || lower.includes('malware')) {
    return { variant: 'high', category: 'Payload / Transfer' };
  }
  if (lower.includes('command.input') || lower.includes('command')) {
    return { variant: 'medium', category: 'Shell Command' };
  }
  if (lower.includes('login.failed') || lower.includes('failed')) {
    return { variant: 'medium', category: 'Auth Failure' };
  }
  if (lower.includes('login.success')) {
    return { variant: 'low', category: 'Auth Success' };
  }
  if (lower.includes('client.')) {
    return { variant: 'neutral', category: 'SSH Client' };
  }
  return { variant: 'neutral', category: 'Session Lifecycle' };
}

export function mlLabelToBadge(label: string | null | undefined): BadgeVariant {
  if (label === 'MALICIOUS') return 'critical';
  if (label === 'SUSPICIOUS') return 'medium';
  if (label === 'BENIGN') return 'active';
  return 'neutral';
}
