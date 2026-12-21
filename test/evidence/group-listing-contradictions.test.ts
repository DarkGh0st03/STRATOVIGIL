// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Pre-M4 R-2: a current policy listing and fresh direct evidence that the
 * listed policy does not exist are an explicit contradiction (as M1
 * `slot.presence`), never a complete inventory. Stale evidence, acquisition
 * failures and unresolved identity references are not contradictions.
 * Expected outcomes follow docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md
 * and are written from the rule.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { GROUP_EVIDENCE_VERSION } from '../../src/evidence/index.js';
import type { GroupEvidence } from '../../src/domain/index.js';
import { FRESH, FRESH_LATER, G, P, POLICY_DOC, STALE, World, gid, groupReview, pid, review } from './group-world.js';

const blockerCodes = (g: { blockers: readonly { code: string }[] }): string[] => [...new Set(g.blockers.map((b) => b.code))].sort();
const listingConflicts = (e: GroupEvidence) => e.conflicts.filter((c) => c.predicate === 'policy-listing');

/** A current group with complete membership and the other policy listing complete and empty. */
function base(other: 'inline' | 'managed'): World {
  const w = new World();
  w.group(G('g'), gid(1));
  w.members(G('g'), []);
  if (other === 'inline') w.inlineListing(G('g'), []);
  else w.managedListing(G('g'), []);
  return w;
}

describe('R-2: component version', () => {
  it('is 0.3.0 (rule changes; output schemas unchanged at v0.2)', () => {
    expect(GROUP_EVIDENCE_VERSION).toBe('0.3.0');
  });
});

describe('R-2: inline policies', () => {
  for (const order of ['listing-first', 'absence-first'] as const) {
    it(`a current complete listing naming p and a fresh NoSuchEntity for p conflict (${order})`, () => {
      const w = base('managed');
      const ids = order === 'listing-first' ? ['a-list', 'b-get'] : ['b-list', 'a-get'];
      w.inlineListing(G('g'), ['p'], { id: ids[0] ?? '' });
      w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found', id: ids[1] ?? '' });
      const r = review(w);
      const [conflict, ...rest] = listingConflicts(r.evidence);
      expect(rest).toEqual([]);
      expect(conflict?.values).toEqual(
        [
          { value: 'inline policy p not found', evidence: [ids[1]] },
          { value: 'listing names inline policy p', evidence: [ids[0]] },
        ].sort((a, b) => a.value.localeCompare(b.value)),
      );
      const g = groupReview(r, G('g'));
      expect(g.policies.inline.state).toBe('conflicting');
      expect(g.policies.inventoryComplete).toBe(false);
      expect(g.policies.documentsComplete).toBe(false);
      expect(blockerCodes(g)).toContain('policy-inventory-conflict');
      expect(r.summary.evidenceCoverage.policyEvidenceComplete).toBe(0);
      expect(r.summary.conflicts).toBe(1);
      // Both observations are kept with their provenance.
      const inv = r.evidence.policyInventories.find((p) => p.policyClass === 'group-inline');
      expect(inv?.parts.map((p) => p.observationId)).toEqual([ids[0]]);
      expect(inv?.inline[0]?.document.observations.map((o) => [o.observationId, o.disposition])).toEqual([[ids[1], 'not-found']]);
    });
  }

  it('a current partial listing that names p also conflicts with a fresh NoSuchEntity', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p'], { truncated: true });
    w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found' });
    const r = review(w);
    expect(listingConflicts(r.evidence)).toHaveLength(1);
    expect(groupReview(r, G('g')).policies.inline.state).toBe('conflicting');
  });

  it('stale NoSuchEntity is not a contradiction: the document is not fresh', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p']);
    w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found', at: STALE });
    const r = review(w);
    const g = groupReview(r, G('g'));
    expect(r.evidence.conflicts).toEqual([]);
    expect(g.policies.inline.state).toBe('complete-non-empty');
    expect(g.policies.inline.items[0]?.document).toBe('not-fresh');
    expect(g.policies.documentsComplete).toBe(false);
  });

  it('an acquisition failure is not a contradiction', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p']);
    w.inlinePolicy(G('g'), 'p', null, { outcome: 'access-denied' });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).policies.inline.items[0]?.document).toBe('acquisition-failed');
  });

  it('a NoSuchEntity pinned to a group id never observed is unattributed, not a contradiction of this group', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p']);
    w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found', groupId: gid(9) });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).policies.inline.state).toBe('complete-non-empty');
  });

  it('a stale listing and a fresh NoSuchEntity: the inventory is not fresh, no contradiction', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p'], { at: STALE });
    w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found' });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).policies.inline.state).toBe('not-fresh');
  });

  it('a listed policy with a fresh document is unaffected', () => {
    const w = base('managed');
    w.inlineListing(G('g'), ['p']);
    w.inlinePolicy(G('g'), 'p', w.doc('p.json', POLICY_DOC('s3:GetObject')));
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).policies).toMatchObject({ inventoryComplete: true, documentsComplete: true });
  });
});

describe('R-2: managed policy attachments', () => {
  it('a current listing attaching m and a fresh NoSuchEntity of GetPolicy conflict', () => {
    const w = base('inline');
    const list = w.managedListing(G('g'), [P('m')]);
    const gone = w.policy(P('m'), pid(1), 'v1', { outcome: 'not-found' });
    const r = review(w);
    expect(listingConflicts(r.evidence).map((c) => c.values)).toEqual([
      [
        { value: `listing attaches managed policy ${P('m')}`, evidence: [list] },
        { value: `managed policy ${P('m')} not found`, evidence: [gone] },
      ],
    ]);
    const g = groupReview(r, G('g'));
    expect(g.policies.managed.state).toBe('conflicting');
    expect(g.policies.inventoryComplete).toBe(false);
    expect(blockerCodes(g)).toEqual(expect.arrayContaining(['managed-policy-unresolved', 'policy-inventory-conflict']));
  });

  it('stale NoSuchEntity of GetPolicy is not a contradiction', () => {
    const w = base('inline');
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v1', { outcome: 'not-found', at: STALE });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).policies.managed.state).toBe('complete-non-empty');
  });

  it('an acquisition failure of GetPolicy is not a contradiction', () => {
    const w = base('inline');
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v1', { outcome: 'access-denied' });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
  });

  it('a policy deleted and recreated (current incarnation observed) is not a contradiction', () => {
    const w = base('inline');
    w.managedListing(G('g'), [P('m')], { at: FRESH_LATER });
    w.policy(P('m'), pid(1), 'v1', { at: STALE });
    w.policy(P('m'), pid(1), 'v1', { outcome: 'not-found', at: FRESH });
    w.policy(P('m'), pid(2), 'v1', { at: FRESH_LATER });
    const r = review(w);
    expect(listingConflicts(r.evidence)).toEqual([]);
    expect(groupReview(r, G('g')).policies.managed.items[0]?.policyId).toBe(pid(2));
  });
});

describe('R-2: property', () => {
  it('a contradiction exists exactly when a current listing names the policy and only fresh NoSuchEntity answers it', () => {
    const listing = fc.constantFrom('complete', 'partial', 'stale', 'none');
    const direct = fc.constantFrom('fresh-not-found', 'stale-not-found', 'denied', 'fresh-ok', 'none');
    fc.assert(
      fc.property(listing, direct, (l, d) => {
        const w = base('managed');
        if (l !== 'none') w.inlineListing(G('g'), ['p'], l === 'stale' ? { at: STALE } : l === 'partial' ? { truncated: true } : {});
        if (d === 'fresh-not-found') w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found' });
        if (d === 'stale-not-found') w.inlinePolicy(G('g'), 'p', null, { outcome: 'not-found', at: STALE });
        if (d === 'denied') w.inlinePolicy(G('g'), 'p', null, { outcome: 'access-denied' });
        if (d === 'fresh-ok') w.inlinePolicy(G('g'), 'p', w.doc('p.json', POLICY_DOC('s3:GetObject')));
        const r = review(w);
        const contradiction = (l === 'complete' || l === 'partial') && d === 'fresh-not-found';
        expect(listingConflicts(r.evidence).length > 0).toBe(contradiction);
        const g = groupReview(r, G('g'));
        if (contradiction) expect(g.policies.inline.state).toBe('conflicting');
        // Never a complete inventory with a contradicted item.
        if (g.policies.inline.state.startsWith('complete')) expect(listingConflicts(r.evidence)).toEqual([]);
      }),
    );
  });
});
