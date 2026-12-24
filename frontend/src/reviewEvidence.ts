import type { LocalReviewResult } from './api.ts';
import type { AttackCandidate } from './types.ts';

// Keep operator guidance independent of the model and session payloads.
export const nextCheck: Record<string, string> = {
  T1110: 'Compare the failed login times with any successful login in this session.',
  'T1059.004': 'Check whether Cowrie recorded command input or a rejection, then inspect the next event.',
  T1105: 'Check the transfer outcome and look for a related file event in the timeline.',
  T1082: 'Check whether the system query was isolated or followed by other discovery requests.',
  T1033: 'Compare the user query with the login and surrounding command events.',
  T1083: 'Look for file activity after the directory request.',
};

export function reviewBreakdown(candidates: Pick<AttackCandidate, 'technique_id'>[], result: LocalReviewResult | null) {
  const ids = candidates.map(c => c.technique_id);
  const accepted = result?.status === 'validated' || result?.status === 'abstained';
  // Older servers return only selected IDs. Never infer which other IDs were offered.
  const offered = accepted ? result?.offered : undefined;
  const selected = result?.status === 'validated'
    ? ids.filter(id => result.selected.includes(id) && (!offered || offered.includes(id))) : [];
  return {
    complete: offered !== undefined,
    selected,
    unselected: offered ? ids.filter(id => offered.includes(id) && !selected.includes(id)) : [],
    excluded: offered ? ids.filter(id => !offered.includes(id)) : [],
  };
}
