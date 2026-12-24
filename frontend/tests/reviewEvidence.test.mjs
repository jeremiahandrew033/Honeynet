import assert from 'node:assert/strict';
import test from 'node:test';
import { reviewBreakdown } from '../src/reviewEvidence.ts';

const rules = ['T1082', 'T1033', 'T1083'].map(technique_id => ({ technique_id }));

test('compares only the current rule IDs and distinguishes exclusions from non-selection', () => {
  const result = { status: 'validated', offered: ['T1033', 'T1082'], selected: ['T1033', 'T1033', 'T1105', 'T1083'] };
  assert.deepEqual(reviewBreakdown(rules, result), {
    complete: true, selected: ['T1033'], unselected: ['T1082'], excluded: ['T1083'],
  });
});

test('abstention preserves the offered group without highlighting a finding', () => {
  assert.deepEqual(reviewBreakdown(rules, { status: 'abstained', offered: ['T1083'], selected: [] }), {
    complete: true, selected: [], unselected: ['T1083'], excluded: ['T1082', 'T1033'],
  });
});

test('errors, skipped reviews and older APIs never imply a negative selection', () => {
  for (const status of ['rejected', 'running', 'unavailable', 'skipped_no_supported_candidates']) {
    assert.deepEqual(reviewBreakdown(rules, { status, offered: ['T1082'], selected: ['T1082'] }),
      { complete: false, selected: [], unselected: [], excluded: [] });
  }
  assert.deepEqual(reviewBreakdown(rules, { status: 'validated', selected: ['T1033'] }),
    { complete: false, selected: ['T1033'], unselected: [], excluded: [] });
});
