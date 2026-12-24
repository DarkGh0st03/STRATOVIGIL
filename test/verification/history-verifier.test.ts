// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of transition history records (M4a; MC4).
 * Written before the verifier: every edit of a record, substitution of a
 * history, artifact of another environment and omitted uncertainty must
 * FAIL; missing or unvalidated evidence and unreadable input must be
 * INCONCLUSIVE; only the honest record of a history is VERIFIED.
 */
import fc from 'fast-check';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { TRANSITION_HISTORY_RECORD_LIMITS, type TransitionHistoryRecord } from '../../src/domain/index.js';
import { canonicalBytes, canonicalDigest } from '../../src/foundation/index.js';
import { recordTransitionHistory } from '../../src/validation/index.js';
import { HISTORY_VERIFIER_VERSION, verifyTransitionHistoryRecord, verifyTransitionHistoryRecordBytes, type HistoryVerification } from '../../src/verification/index.js';
import { ANON, APP, BOB, GHOST, M1, M1_OTHER_STATE, OLD, SPECS, TWIN, TWIN_OLD, claimDoc, documented, removeOf, slotOf, transitionDoc } from '../validation/operation-world.js';
import { created } from '../evidence/environment-world.js';
import { assess } from '../evidence/freshness-world.js';
import { CTX, HENV, HW, LONG_TERM, O, S1, assumeStep, historyDoc, opClaim, opStep, straight } from '../validation/history-world.js';

type Mutable = Record<string, unknown>;
type Path = readonly (string | number)[];
/** The value at a path of a parsed JSON value. */
const get = (v: unknown, path: Path): unknown => path.reduce<unknown>((at, k) => (at as Record<string | number, unknown>)[k], v);
/** Sets the value at a path of a parsed JSON value. */
const set = (v: unknown, path: Path, value: unknown): void => {
  (get(v, path.slice(0, -1)) as Record<string | number, unknown>)[path[path.length - 1] as string | number] = value;
};
const clone = <T>(v: T): T => structuredClone(v);
const verify = (record: unknown, history: unknown, context = CTX): HistoryVerification => verifyTransitionHistoryRecord({ record, history, context });
const status = (record: unknown, history: unknown, context = CTX): string => verify(record, history, context).status;

/** A record edited and sealed again: its own digest is right, its content is not. */
function reseal(record: TransitionHistoryRecord, edit: (r: Mutable) => void): Mutable {
  const r = clone(record) as Mutable;
  edit(r);
  delete r['recordDigest'];
  const d = canonicalDigest(r);
  if (!d.ok) throw new Error(d.error);
  return { ...r, recordDigest: d.value };
}

const chained = (second: Parameters<typeof assumeStep>[2]) => historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice', transitiveTagKeys: ['Project'], sessionPolicy: second?.sessionPolicy === undefined ? false : true }), assumeStep('s2', S1, second)]);
const withSteps = (h: Record<string, unknown>, steps: unknown[]): Record<string, unknown> => ({ ...h, steps });
const stepsOf = (h: Record<string, unknown>): unknown[] => h['steps'] as unknown[];
/** The first operation of the straight history, edited. */
const firstOp = (edit: Record<string, unknown>): Record<string, unknown> => withSteps(straight(), [stepsOf(straight())[0], opStep('o1', S1, { ...opClaim(1), ...edit })]);
/** A documented PutRolePolicy on another role, as the first operation. */
const putOn = (owner: string): Record<string, unknown> => {
  const put = SPECS.find((x) => x.operation === 'iam:PutRolePolicy');
  if (put === undefined) throw new Error('no PutRolePolicy spec');
  return withSteps(straight(), [stepsOf(straight())[0], opStep('o1', S1, documented(put, HENV, owner))]);
};

const HISTORIES: Readonly<Record<string, () => Record<string, unknown>>> = {
  consistent: straight,
  'source identity violated': () => chained({ sourceIdentity: 'carol' }),
  'transitive tag violated': () => chained({ sessionTags: ['project'] }),
  'source identity case unknown': () => chained({ sourceIdentity: 'ALICE' }),
  'session policy unknown': () => chained({ sessionPolicy: true }),
  'unsupported operation': () => withSteps(straight(), [stepsOf(straight())[0], opStep('o1', S1, claimDoc('iam:AddUserToGroup', APP, {}, {}, null, { claimId: 'c-x' }))]),
  'assumed role not established': () => historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: OLD })]),
  'refused: initial principal a role': () => historyDoc([assumeStep('s1', LONG_TERM(OLD))], OLD),
  'refused: actor mismatch': () => withSteps(straight(), [stepsOf(straight())[0], opStep('o1', LONG_TERM(BOB), opClaim(1))]),
  'refused: binding mismatch': () => withSteps(straight(), [stepsOf(straight())[0], opStep('o2', S1, opClaim(2))]),
  'refused: claim invalid': () => withSteps(straight(), [stepsOf(straight())[0], opStep('o1', S1, { ...opClaim(1), operation: 'iam:PutUserPolicy' })]),
  'refused: another session of the principal': () => withSteps(straight(), [stepsOf(straight())[0], opStep('o1', { identityId: APP, session: 's9' }, opClaim(1))]),
  'refused: a step named twice': () => {
    const s = stepsOf(straight());
    return withSteps(straight(), [s[0], s[1], { ...(s[2] as Record<string, unknown>), stepId: 'o1' }, s[3]]);
  },
  'refused: another environment': () => ({ ...straight(), pre: { ...(straight()['pre'] as object), environmentDigest: 'a'.repeat(64) } }),
  'refused: an effect other than the documented one': () => firstOp({ parameters: { PolicyName: 'other' } }),
  'refused: parameters not documented': () => firstOp({ parameters: {} }),
  'unknown: operation on a target not current': () => putOn(OLD),
  'unknown: operation on a target without unique id': () => putOn(ANON),
  'unknown: initial principal not resolved': () => historyDoc([assumeStep('s1', LONG_TERM(GHOST))], GHOST),
  'unknown: operation on a superseded incarnation': () => putOn(TWIN_OLD),
  'unknown: superseded incarnation assumed': () => historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: TWIN_OLD })]),
  'consistent: operation on the current incarnation of a recreated role': () => putOn(TWIN),
  'consistent: current incarnation of a recreated role assumed': () => historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: TWIN })]),
};

describe('the honest record of a history', () => {
  it.each(Object.keys(HISTORIES))('is VERIFIED: %s', (name) => {
    const h = (HISTORIES[name] as () => Record<string, unknown>)();
    const record = recordTransitionHistory(h, CTX);
    const v = verify(record, h);
    expect(v.status).toBe('VERIFIED');
    expect(v.verifierVersion).toBe(HISTORY_VERIFIER_VERSION);
    expect(v.checks.length).toBeGreaterThan(0);
    expect(v.checks.every((c) => c.status === 'pass')).toBe(true);
    expect(Object.isFrozen(v) && Object.isFrozen(v.checks)).toBe(true);
  });

  it('covers every outcome of the engine', () => {
    const outcomes = Object.values(HISTORIES).map((h) => recordTransitionHistory(h(), CTX).conclusion.outcome);
    expect(new Set(outcomes)).toEqual(new Set(['consistent', 'constraint-violated', 'unknown', 'refused']));
  });

  it('covers the refusal codes and uncertainty reasons the verifier reconstructs', () => {
    const conclusions = Object.values(HISTORIES).map((h) => recordTransitionHistory(h(), CTX).conclusion);
    const codes = conclusions.flatMap((c) => (c.outcome === 'refused' ? c.codes : []));
    expect(new Set(codes)).toEqual(new Set(['actor-mismatch', 'binding-mismatch', 'claim-invalid:identity-type-mismatch', 'claim-invalid:effect-mismatch', 'claim-invalid:parameter-invalid', 'duplicate-step', 'pre-mismatch', 'target-invalid']));
    const reasons = conclusions.flatMap((c) => (c.outcome === 'unknown' ? c.reasons.map((r) => `${r.reason}:${r.detail.join(',')}`) : []));
    expect(reasons).toEqual(expect.arrayContaining(['principal-not-established:unresolved', 'principal-not-established:not-current', 'operation-unknown:identity-not-current', 'operation-unknown:identity-without-unique-id']));
  });

  it('is VERIFIED from its bytes too', () => {
    const h = straight();
    const bytes = (v: unknown): Uint8Array => {
      const b = canonicalBytes(v);
      if (!b.ok) throw new Error(b.error);
      return b.value;
    };
    expect(verifyTransitionHistoryRecordBytes(bytes(recordTransitionHistory(h, CTX)), bytes(h), CTX).status).toBe('VERIFIED');
  });
});

describe('an edited record FAILS', () => {
  const honest = recordTransitionHistory(straight(), CTX);

  it('when its own digest is not recomputed', () => {
    expect(status({ ...clone(honest), recordDigest: 'f'.repeat(64) }, straight())).toBe('FAILED');
    const edited = clone(honest) as Mutable;
    set(edited, ['conclusion', 'undischarged'], ['visibility']);
    expect(status(edited, straight())).toBe('FAILED');
  });

  it.each([
    ['a post-overlay', (r: Mutable) => { set(r, ['conclusion', 'steps', 1, 'postOverlay'], 'a'.repeat(64)); }],
    ['a pre-overlay', (r: Mutable) => { set(r, ['conclusion', 'steps', 2, 'preOverlay'], 'a'.repeat(64)); }],
    ['the final overlay', (r: Mutable) => { set(r, ['conclusion', 'final', 'overlayDigest'], 'a'.repeat(64)); }],
    ['the final principal', (r: Mutable) => { set(r, ['conclusion', 'final', 'principal', 'identityId'], BOB); }],
    ['the final session', (r: Mutable) => { set(r, ['conclusion', 'final', 'principal', 'session'], null); }],
    ['a dropped undischarged precondition', (r: Mutable) => { set(r, ['conclusion', 'undischarged'], ['visibility']); }],
    ['a dropped step', (r: Mutable) => { set(r, ['conclusion', 'steps'], (get(r, ['conclusion', 'steps']) as unknown[]).slice(0, 3)); }],
    ['an operation renamed', (r: Mutable) => { set(r, ['conclusion', 'steps', 1, 'operation'], 'iam:PutUserPolicy'); }],
    ['the request of a step', (r: Mutable) => { set(r, ['conclusion', 'steps', 1, 'request'], 'r9'); }],
    ['a chained flag', (r: Mutable) => { set(r, ['conclusion', 'steps', 0, 'chained'], true); }],
    ['the history id', (r: Mutable) => { set(r, ['conclusion', 'historyId'], 'h-2'); }],
  ])('%s', (_name, edit) => {
    expect(status(reseal(honest, edit), straight())).toBe('FAILED');
  });

  it('when it binds another environment, evidence state, history or catalog', () => {
    expect(status(reseal(honest, (r) => { set(r, ['environmentDigest'], 'e'.repeat(64)); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['m1StateDigest'], 'e'.repeat(64)); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['historyDigest'], 'e'.repeat(64)); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['versions', 'catalog'], '0.2.0'); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['versions', 'checker'], '0.7.0'); }), straight())).toBe('FAILED');
  });

  it('when uncertainty is omitted: an unknown or violated history recorded as consistent', () => {
    const consistentConclusion = honest.conclusion;
    for (const name of ['source identity violated', 'transitive tag violated', 'source identity case unknown', 'session policy unknown', 'unsupported operation', 'assumed role not established']) {
      const h = (HISTORIES[name] as () => Record<string, unknown>)();
      const own = recordTransitionHistory(h, CTX);
      expect([name, status(reseal(own, (r) => { set(r, ['conclusion'], clone(consistentConclusion)); }), h)]).toEqual([name, 'FAILED']);
      if (own.conclusion.outcome === 'unknown') {
        expect(status(reseal(own, (r) => { set(r, ['conclusion', 'reasons'], [...(get(r, ['conclusion', 'reasons']) as unknown[]).slice(1), { stepId: null, reason: 'operation-unknown', detail: [] }]); }), h)).toBe('FAILED');
        expect(status(reseal(own, (r) => { set(r, ['conclusion', 'reasons', 0, 'detail'], []); }), h)).toBe('FAILED');
        expect(status(reseal(own, (r) => { set(r, ['conclusion', 'unchecked'], ['zz']); }), h)).toBe('FAILED');
      }
      if (own.conclusion.outcome === 'constraint-violated') expect(status(reseal(own, (r) => { set(r, ['conclusion', 'violation', 'requested'], 'x'); }), h)).toBe('FAILED');
    }
  });

  it('when a refused history is recorded with other codes, or as accepted', () => {
    const h = (HISTORIES['refused: actor mismatch'] as () => Record<string, unknown>)();
    const own = recordTransitionHistory(h, CTX);
    expect(status(reseal(own, (r) => { set(r, ['conclusion', 'codes'], ['binding-mismatch']); }), h)).toBe('FAILED');
    expect(status(reseal(own, (r) => { set(r, ['conclusion'], clone(honest.conclusion)); }), h)).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['conclusion'], { outcome: 'refused', codes: ['actor-mismatch'] }); }), straight())).toBe('FAILED');
  });

  it('under any single edit of the conclusion (property)', () => {
    const paths: readonly (readonly (string | number)[])[] = [
      ['conclusion', 'steps', 0, 'principal', 'sourceIdentity'],
      ['conclusion', 'steps', 0, 'principal', 'sessionPolicy'],
      ['conclusion', 'steps', 3, 'postOverlay'],
      ['conclusion', 'final', 'principal', 'transitiveTagKeys'],
      ['conclusion', 'undischarged'],
      ['conclusion', 'authority'],
    ];
    const values = fc.constantFrom<unknown>('alice', true, false, [], ['k'], 'b'.repeat(64), null, 'proven');
    fc.assert(
      fc.property(fc.constantFrom(...paths), values, (path, value) => {
        const edited = reseal(honest, (r) => {
          let at: Mutable = r;
          for (const k of path.slice(0, -1)) at = at[k] as Mutable;
          at[path[path.length - 1] as string] = value;
        });
        const same = JSON.stringify(get(edited, ['conclusion'])) === JSON.stringify(honest.conclusion);
        // Never VERIFIED unless the conclusion is the honest one; an ill-typed edit does not parse (INCONCLUSIVE).
        const got = status(edited, straight());
        if (same) expect(got).toBe('VERIFIED');
        else expect(got).not.toBe('VERIFIED');
      }),
      { numRuns: 120 },
    );
  });
});

describe('a recreated identity: the current incarnation binds, the superseded one does not', () => {
  it('the world has both incarnations under one name, with their existence', () => {
    const existence = (owner: string) => M1.subjects.find((x) => x.owner === owner)?.existence;
    expect([existence(TWIN_OLD), existence(TWIN)]).toEqual(['superseded', 'current']);
    expect(TWIN_OLD.split('#')[0]).toBe(TWIN.split('#')[0]);
  });

  it('the engine stops at the superseded incarnation, and the verifier reconstructs why', () => {
    const op = recordTransitionHistory(putOn(TWIN_OLD), CTX).conclusion;
    const assumed = recordTransitionHistory(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: TWIN_OLD })]), CTX).conclusion;
    expect(op).toMatchObject({ outcome: 'unknown', reasons: [{ stepId: 'o1', reason: 'operation-unknown', detail: ['identity-not-current'] }] });
    expect(assumed).toMatchObject({ outcome: 'unknown', reasons: [{ stepId: 's1', reason: 'principal-not-established', detail: ['not-current'] }] });
    expect(recordTransitionHistory(putOn(TWIN), CTX).conclusion.outcome).toBe('consistent');
  });

  it('a record that treats the superseded incarnation as current FAILS', () => {
    const current = recordTransitionHistory(putOn(TWIN), CTX);
    for (const h of [putOn(TWIN_OLD), historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: TWIN_OLD })])]) {
      const own = recordTransitionHistory(h, CTX);
      expect(status(reseal(own, (r) => { set(r, ['conclusion'], clone(current.conclusion)); }), h)).toBe('FAILED');
      expect(status(reseal(own, (r) => { set(r, ['conclusion', 'reasons', 0, 'detail'], []); }), h)).toBe('FAILED');
    }
  });

  it('a reference to one incarnation does not stand for the other', () => {
    // The honest record of the current incarnation, offered for a history that names the superseded one, and back.
    expect(status(recordTransitionHistory(putOn(TWIN), CTX), putOn(TWIN_OLD))).toBe('FAILED');
    expect(status(recordTransitionHistory(putOn(TWIN_OLD), CTX), putOn(TWIN))).toBe('FAILED');
  });
});

describe('the evidence state and the starting overlay of a history are those of its environment', () => {
  const assumeOnly = (overlayDigest: string): Record<string, unknown> => {
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB))]);
    return { ...h, pre: { ...(h['pre'] as object), overlayDigest } };
  };
  /** The conclusion a checker without these rules gave: the assumption, from the claimed overlay. */
  const asBefore = (record: TransitionHistoryRecord, overlayDigest: string): Mutable =>
    reseal(record, (r) => {
      const principal = { identityId: APP, session: 's1', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
      set(r, ['conclusion'], { outcome: 'consistent', historyId: 'h-1', steps: [{ stepId: 's1', kind: 'assume-role', principal, chained: false }], final: { principal, overlayDigest }, undischarged: ['authorization', 'call-succeeds'], authority: 'hypothetical' });
    });

  it('a starting overlay outside the environment is refused, and a record that accepts it FAILS', () => {
    const h = assumeOnly('b'.repeat(64));
    const honest = recordTransitionHistory(h, CTX);
    expect(honest.conclusion).toEqual({ outcome: 'refused', codes: ['pre-mismatch'] });
    expect(status(honest, h)).toBe('VERIFIED');
    expect(status(asBefore(honest, 'b'.repeat(64)), h)).toBe('FAILED');
    // An overlay the support holds but the environment does not name is outside it too.
    const beyond = assumeOnly((O[3] as { overlayDigest: string }).overlayDigest);
    expect(recordTransitionHistory(beyond, CTX).conclusion).toEqual({ outcome: 'refused', codes: ['pre-mismatch'] });
    expect(status(recordTransitionHistory(beyond, CTX), beyond)).toBe('VERIFIED');
  });

  it('any overlay the environment names is a starting point', () => {
    for (const point of [HENV.root.overlay, ...HENV.steps.map((s) => s.overlay)]) {
      const h = assumeOnly(point.overlayDigest);
      const r = recordTransitionHistory(h, CTX);
      expect(r.conclusion).toMatchObject({ outcome: 'consistent', final: { overlayDigest: point.overlayDigest } });
      expect(status(r, h)).toBe('VERIFIED');
    }
    // An environment without requests names its root overlay only.
    const bare = created(HW);
    const ctx = { ...CTX, environment: bare };
    const at = (overlayDigest: string) => ({ ...historyDoc([assumeStep('s1', LONG_TERM(BOB))], BOB, {}, bare), pre: { environmentDigest: bare.environmentDigest, overlayDigest } });
    const root = recordTransitionHistory(at(bare.root.overlay.overlayDigest), ctx);
    expect(root.conclusion).toMatchObject({ outcome: 'consistent', final: { overlayDigest: bare.root.overlay.overlayDigest } });
    expect(status(root, at(bare.root.overlay.overlayDigest), ctx)).toBe('VERIFIED');
    const later = recordTransitionHistory(at((O[1] as { overlayDigest: string }).overlayDigest), ctx);
    expect(later.conclusion).toEqual({ outcome: 'refused', codes: ['pre-mismatch'] });
    expect(status(later, at((O[1] as { overlayDigest: string }).overlayDigest), ctx)).toBe('VERIFIED');
  });

  it('an M1 output of another evidence state is refused, and a record that accepts it FAILS', () => {
    expect(M1_OTHER_STATE.state.stateDigest).not.toBe(HENV.root.base.stateDigest);
    const ctx = { ...CTX, m1: M1_OTHER_STATE };
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB))]);
    const honest = recordTransitionHistory(h, ctx);
    expect(honest.conclusion).toEqual({ outcome: 'refused', codes: ['pre-mismatch'] });
    expect(honest.m1StateDigest).toBe(M1_OTHER_STATE.state.stateDigest);
    expect(status(honest, h, ctx)).toBe('VERIFIED');
    expect(status(asBefore(honest, HENV.root.overlay.overlayDigest), h, ctx)).toBe('FAILED');
    // The same history over the M1 output of the environment's state is consistent.
    expect(recordTransitionHistory(h, CTX).conclusion.outcome).toBe('consistent');
  });

  it('the prior state is read from fresh evidence only, on both sides', () => {
    // Without the first write the detached policy is known only from evidence.
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB)), opStep('o1', S1, opClaim(1)), opStep('o2', S1, opClaim(2))]);
    const stale = { ...CTX, support: { ...HW.support, assessment: assess(HW.state, { defaultMaxAgeSeconds: 1 }) } };
    const silent = (r: TransitionHistoryRecord) => r.conclusion.outcome === 'consistent' && r.conclusion.undischarged.includes('prior-state-undocumented');
    const [fresh, expired] = [recordTransitionHistory(h, CTX), recordTransitionHistory(h, stale)];
    expect([silent(fresh), silent(expired)]).toEqual([false, true]);
    expect([status(fresh, h), status(expired, h, stale), status(expired, h), status(fresh, h, stale)]).toEqual(['VERIFIED', 'VERIFIED', 'FAILED', 'FAILED']);
  });

  it('a prior state the history itself wrote is known, whatever the evidence says', () => {
    // The policy that the first operation puts is in no evidence, and the second one removes it.
    const added = slotOf(APP, 'identity-inline', { by: 'name', name: 'added' });
    const t = transitionDoc(HENV, [removeOf('e-1', added)], [{ op: 'remove', slot: added }], O[1], 2, 't-2');
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB)), opStep('o1', S1, opClaim(1)), opStep('o2', S1, claimDoc('iam:DeleteRolePolicy', APP, { PolicyName: 'added' }, {}, t, { claimId: 'c-2' }))]);
    const honest = recordTransitionHistory(h, CTX);
    expect(honest.conclusion).toMatchObject({ outcome: 'consistent', undischarged: ['authorization', 'call-succeeds', 'visibility'] });
    expect(status(honest, h)).toBe('VERIFIED');
  });

  it('a record of the earlier checker is INCONCLUSIVE, an unknown checker FAILS', () => {
    const honest = recordTransitionHistory(straight(), CTX);
    expect(honest.versions.checker).toBe('0.6.0');
    expect(honest.versions.interpreter).toBe('0.2.0');
    // The interpreter of those checkers read a prior state from evidence that had expired.
    for (const checker of ['0.1.0', '0.2.0', '0.3.0']) {
      const earlier = verify(reseal(honest, (r) => { set(r, ['versions', 'checker'], checker); set(r, ['versions', 'interpreter'], '0.1.0'); }), straight());
      expect([checker, earlier.status]).toEqual([checker, 'INCONCLUSIVE']);
      expect(earlier.checks.find((c) => c.id === 'binding:versions')?.status).toBe('inconclusive');
    }
    expect(status(reseal(honest, (r) => { set(r, ['versions', 'checker'], '0.2.0'); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['versions', 'checker'], '0.1.0'); set(r, ['versions', 'interpreter'], '0.0.9'); }), straight())).toBe('FAILED');
    expect(status(reseal(honest, (r) => { set(r, ['versions', 'checker'], '9.0.0'); }), straight())).toBe('FAILED');
  });
});

describe('a substituted history FAILS', () => {
  const honest = recordTransitionHistory(straight(), CTX);
  it.each([
    ['steps reordered', () => withSteps(straight(), [stepsOf(straight())[0], stepsOf(straight())[2], stepsOf(straight())[1], stepsOf(straight())[3]])],
    ['a step removed', () => withSteps(straight(), stepsOf(straight()).slice(0, 3))],
    ['a claim edited', () => withSteps(straight(), [stepsOf(straight())[0], stepsOf(straight())[1], stepsOf(straight())[2], opStep('o3', S1, { ...opClaim(3), claimId: 'c-other' })])],
    ['another initial principal', () => ({ ...straight(), initial: { identityId: OLD } })],
    ['another history id', () => ({ ...straight(), historyId: 'h-2' })],
  ])('%s', (_name, h) => {
    expect(status(honest, h())).toBe('FAILED');
  });
});

describe('missing or unreadable evidence is INCONCLUSIVE, never VERIFIED', () => {
  const h = straight();
  const honest = recordTransitionHistory(h, CTX);
  it('an environment, support or M1 output not validated by its module', () => {
    expect(status(honest, h, { ...CTX, environment: { ...CTX.environment } })).toBe('INCONCLUSIVE');
    expect(status(honest, h, { ...CTX, m1: { ...CTX.m1 } })).toBe('INCONCLUSIVE');
    const assumed = historyDoc([assumeStep('s1', LONG_TERM(BOB))]);
    for (const support of [{ ...HW.support, state: { ...HW.state } }, { ...HW.support, assessment: { ...HW.assessment } }, { ...HW.support, overlays: [] }]) {
      for (const x of [h, assumed]) expect(status(recordTransitionHistory(x, CTX), x, { ...CTX, support })).toBe('INCONCLUSIVE');
    }
  });
  it('a failure is never hidden by missing evidence: FAILED, not INCONCLUSIVE', () => {
    const edited = { ...clone(honest), recordDigest: 'f'.repeat(64) };
    expect(status(edited, h, { ...CTX, environment: { ...CTX.environment } })).toBe('FAILED');
  });
  it('a malformed record or history', () => {
    expect(status(null, h)).toBe('INCONCLUSIVE');
    expect(status({ ...clone(honest), extra: 1 }, h)).toBe('INCONCLUSIVE');
    expect(status(honest, null)).toBe('INCONCLUSIVE');
    expect(status(honest, { ...h, steps: [] })).toBe('INCONCLUSIVE');
  });
  it('bytes that do not decode or are past the bounds', () => {
    const enc = new TextEncoder();
    expect(verifyTransitionHistoryRecordBytes(enc.encode('{'), enc.encode('{}'), CTX).status).toBe('INCONCLUSIVE');
    const big = new Uint8Array(TRANSITION_HISTORY_RECORD_LIMITS.maxSerializedBytes + 1).fill(32);
    expect(verifyTransitionHistoryRecordBytes(big, enc.encode('{}'), CTX).status).toBe('INCONCLUSIVE');
  });
});

describe('independence', () => {
  it('the verifier imports no engine code', () => {
    const source = readFileSync(new URL('../../src/verification/history-verifier.ts', import.meta.url), 'utf8');
    const imports = [...source.matchAll(/from '([^']+)'/gu)].map((m) => m[1]);
    expect(imports.filter((p) => p !== undefined && /validation|graph|application/u.test(p))).toEqual([]);
  });
});

describe('agreement', () => {
  it('the honest record of any generated chain of assumptions is VERIFIED, whatever its outcome', () => {
    const key = fc.constantFrom('Project', 'project', 'Team', 'cost');
    const assumption = fc.record({ sourceIdentity: fc.constantFrom<string | null>(null, 'alice', 'ALICE', 'carol'), sessionTags: fc.uniqueArray(key, { maxLength: 2 }), transitiveTagKeys: fc.uniqueArray(key, { maxLength: 2 }), sessionPolicy: fc.boolean() });
    fc.assert(
      fc.property(fc.array(assumption, { minLength: 1, maxLength: 5 }), fc.boolean(), (chain, withOps) => {
        const steps: unknown[] = chain.map((a, i) => assumeStep(`s${String(i + 1)}`, i === 0 ? LONG_TERM(BOB) : { identityId: APP, session: `s${String(i)}` }, a));
        const last = { identityId: APP, session: `s${String(chain.length)}` };
        if (withOps) steps.push(opStep('o1', last, opClaim(1)), opStep('o2', last, opClaim(2)));
        const h = historyDoc(steps);
        const record = recordTransitionHistory(h, CTX);
        expect([record.conclusion.outcome, status(record, h)]).toEqual([record.conclusion.outcome, 'VERIFIED']);
      }),
      { numRuns: 150 },
    );
  });
});
