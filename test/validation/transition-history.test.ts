// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transition histories (M4a; FR15): bindings between steps, principal and
 * session, persistent constraints of sessions, request order and variables,
 * unknown and unsupported steps, substituted and reordered steps, replay and
 * bounds. Synthetic histories written by hand; nothing is searched or executed.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { TRANSITION_HISTORY_LIMITS } from '../../src/domain/index.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { checkTransitionHistory, readTransitionHistory, type HistoryOutcome, type HistoryResult } from '../../src/validation/index.js';
import { ANON, APP, BOB, GHOST, M1, M1_OTHER_STATE, OLD, claimDoc } from './operation-world.js';
import { idOf } from '../evidence/environment-world.js';
import { CTX, HENV, HW, LONG_TERM, O, S1, SENV, SF, assumeStep, historyDoc, opClaim, opStep, straight } from './history-world.js';

const check = (h: unknown, ctx = CTX): HistoryResult => checkTransitionHistory(h, ctx);
const ok = (r: HistoryResult): HistoryOutcome => {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};
const codes = (r: HistoryResult): string[] => (r.ok ? [] : r.issues.map((i) => i.code));
const clone = <T>(v: T): T => structuredClone(v);
const stepsOf = (h: Record<string, unknown>): Record<string, unknown>[] => h['steps'] as Record<string, unknown>[];
const withSteps = (h: Record<string, unknown>, steps: unknown[]): Record<string, unknown> => ({ ...h, steps });

describe('a history of documented steps', () => {
  it('is consistent, with every binding, the final principal and the final overlay', () => {
    const v = ok(check(straight()));
    expect(v.outcome).toBe('consistent');
    if (v.outcome !== 'consistent') return;
    expect(v.steps.map((s) => s.kind)).toEqual(['assume-role', 'operation', 'operation', 'operation']);
    const ops = v.steps.filter((s) => s.kind === 'operation');
    expect(ops.map((s) => [s.preOverlay, s.postOverlay])).toEqual([0, 1, 2].map((i) => [O[i]?.overlayDigest, O[i + 1]?.overlayDigest]));
    expect(v.final.overlayDigest).toBe(O[3]?.overlayDigest);
    expect(v.final.principal).toEqual({ identityId: APP, session: 's1', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false });
    expect(v.authority).toBe('hypothetical');
    // Every slot is in the state opposite to its post-state before its operation: the prior state is documented.
    expect(v.undischarged).toEqual(['authorization', 'call-succeeds', 'visibility']);
    expect(Object.isFrozen(v) && Object.isFrozen(v.steps) && Object.isFrozen(v.final.principal)).toBe(true);
  });

  it('may act with the long-term credentials of its user, without any role assumption', () => {
    const v = ok(check(historyDoc([opStep('o1', LONG_TERM(BOB), opClaim(1))])));
    expect(v.outcome).toBe('consistent');
    if (v.outcome === 'consistent') expect(v.final.principal).toMatchObject({ identityId: BOB, session: null });
  });

  it('is replayed to the same result, digest included, and survives serialization', () => {
    const a = ok(check(straight()));
    const b = ok(check(straight()));
    expect(b).toEqual(a);
    const bytes = canonicalBytes(straight());
    if (!bytes.ok) throw new Error('bytes');
    expect(ok(readTransitionHistory(bytes.value, CTX))).toEqual(a);
    expect(a.historyDigest).toMatch(/^[0-9a-f]{64}$/);
    const other = ok(check({ ...straight(), historyId: 'h-2' }));
    expect(other.historyDigest).not.toBe(a.historyDigest);
  });
});

describe('bindings between steps', () => {
  it('refuse an operation that does not start from the post-state of the one before it', () => {
    const h = straight();
    const s = stepsOf(h);
    // Operation 3 over the overlay operation 2 starts from: a skipped step.
    const skipped = withSteps(h, [s[0], s[1], opStep('o3', S1, opClaim(3, 3, O[1]))]);
    expect(codes(check(skipped))).toEqual(['claim-invalid']);
    // Operation 2 dropped: operation 3 does not start from the post-state of operation 1.
    expect(codes(check(withSteps(h, [s[0], s[1], s[3]])))).toEqual(['binding-mismatch']);
    // The first operation must start from the history's pre-state.
    expect(codes(check(withSteps(h, [s[0], s[2]])))).toEqual(['binding-mismatch']);
  });

  it('refuse reordered operations and a substituted claim', () => {
    const h = straight();
    const s = stepsOf(h);
    expect(codes(check(withSteps(h, [s[0], s[2], s[1], s[3]])))).toEqual(['binding-mismatch']);
    expect(codes(check(withSteps(h, [s[0], s[1], s[3], s[2]])))).toEqual(['binding-mismatch']);
    // A substituted claim: another policy name in place of the documented one.
    const sub = clone(s[2] as Record<string, unknown>);
    (sub['claim'] as Record<string, unknown>)['parameters'] = { PolicyArn: 'arn:aws:iam::111111111111:policy/Other' };
    expect(codes(check(withSteps(h, [s[0], s[1], sub, s[3]])))).toEqual(['claim-invalid']);
    const r = check(withSteps(h, [s[0], s[1], sub, s[3]]));
    if (!r.ok) expect(r.issues[0]?.claimCode).toBe('effect-mismatch');
  });

  it('refuse an operation at a request that is not later than the one before it', () => {
    const h = straight();
    const s = stepsOf(h);
    // Operation 2 written at request 1, over the post-state of operation 1: the request's overlay is not that one.
    expect(codes(check(withSteps(h, [s[0], s[1], opStep('o2', S1, opClaim(2, 1, O[1])), s[3]])))).toEqual(['claim-invalid']);
  });

  it('refuse another environment and a step named twice', () => {
    const h = straight();
    expect(codes(check({ ...h, pre: { ...(h['pre'] as object), environmentDigest: 'a'.repeat(64) } }))).toEqual(['pre-mismatch']);
    const s = stepsOf(h);
    const twice = clone(s[2] as Record<string, unknown>);
    twice['stepId'] = 'o1';
    expect(codes(check(withSteps(h, [s[0], s[1], twice, s[3]])))).toEqual(['duplicate-step']);
  });

  it('refuse a starting overlay the environment does not name, and an M1 output of another evidence state', () => {
    const start = (overlayDigest: string, steps: unknown[] = [assumeStep('s1', LONG_TERM(BOB))]) => ({ ...historyDoc(steps), pre: { environmentDigest: HENV.environmentDigest, overlayDigest } });
    expect(codes(check(start('b'.repeat(64))))).toEqual(['pre-mismatch']);
    // O[3] is a validated overlay of the support, but no request of the environment is over it.
    expect(codes(check(start((O[3] as { overlayDigest: string }).overlayDigest)))).toEqual(['pre-mismatch']);
    for (const point of [HENV.root.overlay, ...HENV.steps.map((x) => x.overlay)]) expect(ok(check(start(point.overlayDigest)))).toMatchObject({ outcome: 'consistent', final: { overlayDigest: point.overlayDigest } });
    // Identities read from the M1 output of another evidence state: refused before any step, with or without operations.
    expect(codes(check(start(HENV.root.overlay.overlayDigest), { ...CTX, m1: M1_OTHER_STATE }))).toEqual(['pre-mismatch']);
    expect(codes(check(straight(), { ...CTX, m1: M1_OTHER_STATE }))).toEqual(['pre-mismatch']);
  });
});

describe('principal and session', () => {
  it('refuse a step that acts as another principal or another session', () => {
    const h = straight();
    const s = stepsOf(h);
    expect(codes(check(withSteps(h, [s[0], opStep('o1', LONG_TERM(APP), opClaim(1)), s[2], s[3]])))).toEqual(['actor-mismatch']);
    expect(codes(check(withSteps(h, [s[0], opStep('o1', { identityId: APP, session: 's0' }, opClaim(1)), s[2], s[3]])))).toEqual(['actor-mismatch']);
    expect(codes(check(withSteps(h, [s[0], opStep('o1', { identityId: BOB, session: 's1' }, opClaim(1)), s[2], s[3]])))).toEqual(['actor-mismatch']);
    // The first step acts as the initial principal with long-term credentials.
    expect(codes(check(historyDoc([assumeStep('s1', { identityId: BOB, session: 'x' })])))).toEqual(['actor-mismatch']);
    expect(codes(check(historyDoc([assumeStep('s1', LONG_TERM(APP))])))).toEqual(['actor-mismatch']);
  });

  it('make a session of the target role current after a role assumption, chained or not', () => {
    const v = ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB)), assumeStep('s2', S1), opStep('o1', { identityId: APP, session: 's2' }, opClaim(1))])));
    expect(v.outcome).toBe('consistent');
    const chained = v.steps.flatMap((s) => (s.kind === 'assume-role' ? [s.chained] : []));
    expect(chained).toEqual([false, true]);
  });

  it('refuse a target that is not a role, and an initial principal that is not a user, of the adapter output', () => {
    // A role acts only in a session: it is never the initial principal.
    expect(codes(check(historyDoc([opStep('o1', LONG_TERM(APP), opClaim(1))], APP)))).toEqual(['target-invalid']);
    expect(codes(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: BOB })])))).toEqual(['target-invalid']);
    expect(codes(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: 'aws:aws:111111111111::role:nobody#x' })])))).toEqual(['target-invalid']);
    expect(codes(check(historyDoc([assumeStep('s1', LONG_TERM('nobody'))], 'nobody')))).toEqual(['target-invalid']);
  });

  it('keep a principal that is not established unknown, never consistent', () => {
    for (const [who, why] of [[OLD, 'not-current'], [ANON, 'without-unique-id'], [GHOST, 'unresolved']] as const) {
      const v = ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: who }), opStep('o1', { identityId: who, session: 's1' }, opClaim(1))])));
      expect(v.outcome).toBe('unknown');
      if (v.outcome === 'unknown') {
        expect(v.reasons).toEqual([{ stepId: 's1', reason: 'principal-not-established', detail: [why] }]);
        expect(v.unchecked).toEqual(['o1']);
      }
    }
    // An owner M1 could not resolve is unknown as the initial principal too.
    const initial = ok(check(historyDoc([assumeStep('s1', LONG_TERM(GHOST))], GHOST)));
    expect(initial.outcome).toBe('unknown');
    if (initial.outcome === 'unknown') {
      expect(initial.reasons).toEqual([{ stepId: null, reason: 'principal-not-established', detail: ['unresolved'] }]);
      expect(initial.unchecked).toEqual(['s1']);
    }
  });
});

describe('persistent constraints of sessions', () => {
  const chain = (first: Parameters<typeof assumeStep>[2], second: Parameters<typeof assumeStep>[2]) => historyDoc([assumeStep('s1', LONG_TERM(BOB), first), assumeStep('s2', S1, second)]);

  it('keep a source identity across chained sessions, set or not by the chained call', () => {
    for (const second of [{}, { sourceIdentity: 'alice' }]) {
      const v = ok(check(chain({ sourceIdentity: 'alice' }, second)));
      expect(v.outcome).toBe('consistent');
      if (v.outcome === 'consistent') expect(v.final.principal.sourceIdentity).toBe('alice');
    }
  });

  it('report a chained call with another source identity as a violated constraint', () => {
    const v = ok(check(chain({ sourceIdentity: 'alice' }, { sourceIdentity: 'mallory' })));
    expect(v.outcome).toBe('constraint-violated');
    if (v.outcome === 'constraint-violated') {
      expect(v.violation).toEqual({ stepId: 's2', constraint: 'source-identity', inherited: 'alice', requested: 'mallory', sources: ['IAM-SI', 'STS-AR'] });
      expect(v.unchecked).toEqual([]);
    }
  });

  it('keep a source identity differing only by case unknown, and never inherit across a new chain', () => {
    const v = ok(check(chain({ sourceIdentity: 'alice' }, { sourceIdentity: 'Alice' })));
    expect(v.outcome).toBe('unknown');
    if (v.outcome === 'unknown') expect(v.reasons.map((r) => r.reason)).toEqual(['source-identity-case']);
    // A first assumption from long-term credentials inherits nothing.
    const fresh = ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' })])));
    expect(fresh.outcome).toBe('consistent');
  });

  it('inherit transitive tag keys and refuse a session tag with an inherited key, whatever its case', () => {
    const v = ok(check(chain({ sessionTags: ['Project', 'Cost'], transitiveTagKeys: ['Project'] }, { sessionTags: ['Cost'], transitiveTagKeys: ['Cost'] })));
    expect(v.outcome).toBe('consistent');
    if (v.outcome === 'consistent') expect(v.final.principal.transitiveTagKeys).toEqual(['Cost', 'Project']);
    for (const key of ['Project', 'project', 'PROJECT']) {
      const c = ok(check(chain({ sessionTags: ['Project'], transitiveTagKeys: ['Project'] }, { sessionTags: [key] })));
      expect(c.outcome).toBe('constraint-violated');
      if (c.outcome === 'constraint-violated') expect(c.violation).toMatchObject({ stepId: 's2', constraint: 'transitive-tag-key', inherited: 'Project', requested: key });
    }
    // Keys that are not transitive are not inherited.
    expect(ok(check(chain({ sessionTags: ['Project'] }, { sessionTags: ['Project'] }))).outcome).toBe('consistent');
  });

  it('keep chained sessions after session policies unknown, and stop before later steps', () => {
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB), { sessionPolicy: true }), assumeStep('s2', S1), assumeStep('s3', { identityId: APP, session: 's2' }), assumeStep('s4', { identityId: APP, session: 's3' })]);
    const v = ok(check(h));
    expect(v.outcome).toBe('unknown');
    if (v.outcome === 'unknown') {
      expect(v.reasons.map((r) => [r.stepId, r.reason])).toEqual([['s2', 'session-policy-persistence'], ['s3', 'session-policy-persistence'], ['s4', 'session-policy-persistence']]);
      expect(v.steps).toHaveLength(4);
    }
    // Without a chained assumption, a session policy leaves the history consistent.
    expect(ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sessionPolicy: true })]))).outcome).toBe('consistent');
    // One chained assumption is enough, and the steps after it are still checked.
    const one = ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sessionPolicy: true }), assumeStep('s2', S1), opStep('o1', { identityId: APP, session: 's2' }, opClaim(1))])));
    expect(one.outcome).toBe('unknown');
    if (one.outcome === 'unknown') expect([one.reasons.map((r) => r.stepId), one.steps.map((x) => x.stepId), one.unchecked]).toEqual([['s2'], ['s1', 's2', 'o1'], []]);
  });

  it('report the first violated constraint and list the steps left unchecked', () => {
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { sourceIdentity: 'mallory' }), opStep('o1', { identityId: APP, session: 's2' }, opClaim(1))]);
    const v = ok(check(h));
    expect(v.outcome).toBe('constraint-violated');
    if (v.outcome === 'constraint-violated') expect(v.unchecked).toEqual(['o1']);
  });
});

describe('unknown and unsupported steps', () => {
  it('stop at an operation that is not modelled, and list the steps after it', () => {
    const h = straight();
    const s = stepsOf(h);
    const unsupported = opStep('o2', S1, claimDoc('iam:AddUserToGroup', APP, {}, {}, null, { claimId: 'c-x' }));
    const v = ok(check(withSteps(h, [s[0], s[1], unsupported, s[3]])));
    expect(v.outcome).toBe('unknown');
    if (v.outcome === 'unknown') {
      expect(v.reasons[0]).toMatchObject({ stepId: 'o2', reason: 'operation-unsupported' });
      expect(v.unchecked).toEqual(['o3']);
      expect(v.steps.map((x) => x.stepId)).toEqual(['s1', 'o1']);
    }
  });

  it('stop at an operation whose value is not known at its request', () => {
    const h = straight();
    const s = stepsOf(h);
    const unknownOp = clone(s[1] as Record<string, unknown>);
    const effect = ((unknownOp['claim'] as Record<string, unknown>)['transition'] as { effects: Record<string, unknown>[] }).effects[0] as Record<string, unknown>;
    // The document variable of request 1 is in force at request 1; a variable never declared is refused by the checker.
    effect['variableId'] = 'x'.repeat(64);
    expect(codes(check(withSteps(h, [s[0], unknownOp, s[2], s[3]])))).toEqual(['claim-invalid']);
  });

  it('keep a per-request variable out of another request, and read a shared one there', () => {
    const at2 = (variable: string) => historyDoc([opStep('o1', LONG_TERM(BOB), opClaim(1, 2, O[0], SENV, variable))], BOB, {}, SENV);
    const sctx = { ...CTX, environment: SENV };
    const own = checkTransitionHistory(at2(idOf(HW, SENV, 1, SF.own)), sctx);
    expect(codes(own)).toEqual(['claim-invalid']);
    if (!own.ok) expect(own.issues[0]?.claimCode).toBe('transition-invalid');
    expect(ok(checkTransitionHistory(at2(idOf(HW, SENV, 1, SF.shared)), sctx)).outcome).toBe('consistent');
    // A history-scoped value of an open domain is never determined: the transition has no write set and the history is unknown.
    const undetermined = at2(idOf(HW, SENV, 1, SF.open));
    const t = ((stepsOf(undetermined)[0] as { claim: { transition: Record<string, unknown> } }).claim.transition);
    t['writeSet'] = null;
    t['post'] = null;
    const open = ok(checkTransitionHistory(undetermined, sctx));
    expect(open.outcome).toBe('unknown');
    if (open.outcome === 'unknown') expect(open.reasons).toEqual([{ stepId: 'o1', reason: 'operation-unknown', detail: ['value-undetermined'] }]);
  });
});

describe('form and bounds', () => {
  it('refuse malformed histories and steps with controlled issues', () => {
    expect(codes(check(null))).toEqual(['malformed']);
    expect(codes(check({ ...straight(), extra: 1 }))).toEqual(['malformed']);
    expect(codes(check({ ...straight(), steps: [] }))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ kind: 'jump', stepId: 'j' }])))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ ...assumeStep('s1', LONG_TERM(BOB)), sessionName: 'x' }])))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ ...assumeStep('s1', LONG_TERM(BOB)), sourceIdentity: 'aws:alice' }])))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ ...assumeStep('s1', LONG_TERM(BOB)), sourceIdentity: 'a' }])))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ ...assumeStep('s1', LONG_TERM(BOB)), sessionTags: Array.from({ length: 51 }, (_, i) => `k${String(i)}`) }])))).toEqual(['malformed']);
    expect(codes(check(withSteps(straight(), [{ ...assumeStep('s1', LONG_TERM(BOB)), sessionTags: ['bad key!'] }])))).toEqual(['malformed']);
  });

  it('refuse versions it does not support, and more steps than its bound', () => {
    expect(codes(check({ ...straight(), schema: 'stratovigil.transition-history/v9' }))).toEqual(['unsupported-version']);
    expect(codes(check({ ...straight(), contractVersion: '9.0.0' }))).toEqual(['unsupported-version']);
    const many = Array.from({ length: TRANSITION_HISTORY_LIMITS.maxSteps + 1 }, (_, i) => assumeStep(`s${String(i)}`, LONG_TERM(BOB)));
    expect(codes(check(withSteps(straight(), many)))).toEqual(['bounds']);
    const at = Array.from({ length: TRANSITION_HISTORY_LIMITS.maxSteps }, (_, i) => assumeStep(`s${String(i)}`, i === 0 ? LONG_TERM(BOB) : { identityId: APP, session: `s${String(i - 1)}` }));
    expect(ok(check(withSteps(straight(), at))).outcome).toBe('consistent');
    expect(codes(readTransitionHistory(new TextEncoder().encode('{'), CTX))).toEqual(['decode']);
    expect(codes(readTransitionHistory(new Uint8Array(TRANSITION_HISTORY_LIMITS.maxSerializedBytes + 1).fill(32), CTX))).toEqual(['bounds']);
  });

  it('refuse evidence its modules did not validate, also when no step reads it (checker 0.3.0)', () => {
    const assumed = historyDoc([assumeStep('s1', LONG_TERM(BOB))]);
    expect(check(assumed, CTX).ok).toBe(true);
    for (const context of [
      { ...CTX, m1: { ...M1 } },
      { ...CTX, support: { ...HW.support, state: { ...HW.state } } },
      { ...CTX, support: { ...HW.support, assessment: { ...HW.assessment } } },
      { ...CTX, support: { ...HW.support, overlays: [] } },
      { ...CTX, support: { ...HW.support, overlays: HW.support.overlays.slice(0, 1) } },
      { ...CTX, support: { ...HW.support, overlays: HW.support.overlays.map((o) => ({ ...o })) } },
    ]) for (const h of [assumed, straight()]) expect(codes(check(h, context))).toEqual(['unvalidated-support']);
    // An assessment is optional: nothing here reads one.
    expect(check(assumed, { ...CTX, support: { ...HW.support, assessment: null } }).ok).toBe(true);
  });

  it('refuse support that is not the environment of the claims', () => {
    // An environment with the right digest that its module did not validate is refused before any step.
    expect(codes(check(straight(), { ...CTX, environment: { ...HENV } }))).toEqual(['pre-mismatch']);
    expect(HENV.environmentDigest).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('properties', () => {
  it('a permutation of the operations is consistent only in the documented order', () => {
    const h = straight();
    const s = stepsOf(h);
    const ops = [s[1], s[2], s[3]];
    fc.assert(
      fc.property(fc.shuffledSubarray([0, 1, 2], { minLength: 1, maxLength: 3 }), (order) => {
        const r = check(withSteps(h, [s[0], ...order.map((i) => ops[i])]));
        const documentedPrefix = order.every((x, i) => x === i);
        expect(r.ok && r.value.outcome === 'consistent').toBe(documentedPrefix);
      }),
      { numRuns: 60 },
    );
  });

  it('the constraint result depends only on the inherited and requested values', () => {
    const key = fc.constantFrom('Project', 'project', 'Cost', 'Team');
    fc.assert(
      fc.property(fc.option(fc.constantFrom('alice', 'Alice', 'bob'), { nil: null }), fc.option(fc.constantFrom('alice', 'Alice', 'bob'), { nil: null }), fc.uniqueArray(key, { maxLength: 3 }), fc.uniqueArray(key, { maxLength: 3 }), (a, b, transitive, tags) => {
        const v = ok(check(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: a, sessionTags: transitive, transitiveTagKeys: transitive }), assumeStep('s2', S1, { sourceIdentity: b, sessionTags: tags })])));
        const sourceClash = a !== null && b !== null && a !== b;
        const caseOnly = sourceClash && a.toLowerCase() === b.toLowerCase();
        const tagClash = tags.some((t) => transitive.some((x) => x.toLowerCase() === t.toLowerCase()));
        const want = sourceClash ? (caseOnly ? 'unknown' : 'constraint-violated') : tagClash ? 'constraint-violated' : 'consistent';
        expect(v.outcome).toBe(want);
      }),
      { numRuns: 200 },
    );
  });
});
