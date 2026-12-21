// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * State freshness (M4a): the policy contract, the classification of records
 * at its boundaries, assessments as claims that are computed again, and the
 * time-aware view of one key. Generic synthetic records only.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { EVIDENCE_STATE_LIMITS, IngestConfig, STATE_FRESHNESS_LIMITS, StateFreshnessAssessment, StateViewAsOf, type EvidenceState, type ObservedRecord } from '../../src/domain/index.js';
import {
  assessStateFreshness,
  createStateFreshnessPolicy,
  freshness as m1Freshness,
  isComputedStateFreshness,
  readStateFreshness,
  readStateFreshnessPolicy,
  serializeEvidenceState,
  serializeStateFreshness,
  validateStateFreshness,
  viewKey,
  viewKeyAsOf,
} from '../../src/evidence/index.js';
import { HOUR, MS, ago, assess, classes, got, policyDoc, refused, resealed, type Copy, type PolicyParts } from './freshness-world.js';
import { config } from './helpers.js';
import { AT, SCOPE, absent, ann, must, present, rec, seed, unavailable, update } from './state-world.js';

const enc = (text: string): Uint8Array => new TextEncoder().encode(text);
const at = (id: string, time: string, value: ObservedRecord['observation'] = present('red'), source = 'src-a'): ObservedRecord => rec(id, 'a', 'colour', value, { at: time, source });
const KEY = { subjectKind: 'item', subject: 'a', attribute: 'colour' };
const view = (s: EvidenceState, parts: PolicyParts = {}): StateViewAsOf => got(viewKeyAsOf(s, assess(s, parts), KEY));

/** An array element that fails the test when anything reads it. */
const untouchable = new Proxy(
  {},
  {
    get: () => {
      throw new Error('an element was read');
    },
  },
);

describe('state freshness: policy', () => {
  it('accepts the times and durations of the ingest configuration, and no others', () => {
    const m1 = IngestConfig.shape;
    for (const d of [0, 1, 31_536_000, 31_536_001, -1, 1.5, '60', null, Number.NaN, Number.POSITIVE_INFINITY]) {
      const accepted = m1.freshness.shape.defaultMaxAgeSeconds.safeParse(d).success;
      expect(createStateFreshnessPolicy(policyDoc({ defaultMaxAgeSeconds: d })).ok, String(d)).toBe(accepted);
      expect(createStateFreshnessPolicy(policyDoc({ perSource: [{ sourceId: 'src-a', maxAgeSeconds: d }] })).ok, String(d)).toBe(accepted);
    }
    for (const w of [0, 86_400, 86_401, -1, 0.5]) expect(createStateFreshnessPolicy(policyDoc({ futureToleranceSeconds: w })).ok, String(w)).toBe(m1.consistencyWindowSeconds.safeParse(w).success);
    // Negative zero would become another number in the canonical form.
    expect(refused(createStateFreshnessPolicy(policyDoc({ defaultMaxAgeSeconds: -0 })))).toEqual(['malformed']);
    expect(refused(createStateFreshnessPolicy(policyDoc({ futureToleranceSeconds: -0 })))).toEqual(['malformed']);
    for (const asOf of ['unknown', '2026-12-01', '2026-02-30T00:00:00Z', '2026-12-01T00:00:00+01:00', '2026-12-01T00:00:00.0000Z', 1, undefined]) {
      expect(refused(createStateFreshnessPolicy(policyDoc({ asOf }))), String(asOf)).toEqual(['malformed']);
    }
    expect(refused(createStateFreshnessPolicy(policyDoc({ policyVersion: 'a b' })))).toEqual(['malformed']);
    expect(refused(createStateFreshnessPolicy({ ...policyDoc(), extra: 1 }))).toEqual(['malformed']);
    for (const v of [null, 'x', [], 7, undefined]) expect(refused(createStateFreshnessPolicy(v))).toEqual(['malformed']);
  });

  it('names unsupported versions, duplicate overrides and overrides of unknown sources', () => {
    expect(refused(createStateFreshnessPolicy(policyDoc({ schema: 'stratovigil.state-freshness-policy/v0.2' })))).toEqual(['unsupported-version']);
    expect(refused(createStateFreshnessPolicy(policyDoc({ contractVersion: '0.2.0' })))).toEqual(['unsupported-version']);
    expect(refused(createStateFreshnessPolicy(policyDoc({ schema: 'something-else' })))).toEqual(['malformed']);
    const one = { sourceId: 'src-a', maxAgeSeconds: 1 };
    expect(createStateFreshnessPolicy(policyDoc({ perSource: [one, one] }))).toMatchObject({ ok: false, issues: [{ code: 'duplicate-source', pointer: '/perSource/1/sourceId' }] });
    const s = seed([at('r1', AT)]);
    expect(refused(assessStateFreshness(s, policyDoc({ perSource: [{ sourceId: 'src-z', maxAgeSeconds: 1 }] })))).toEqual(['unknown-source']);
    expect(refused(assessStateFreshness(s, policyDoc({ asOf: 'now' })))).toEqual(['malformed']);
  });

  it('has one identity for one content: override order is not content, everything else is', () => {
    const a = { sourceId: 'src-a', maxAgeSeconds: 5 };
    const b = { sourceId: 'src-b', maxAgeSeconds: 6 };
    const id = (parts: PolicyParts): string => got(createStateFreshnessPolicy(policyDoc({ perSource: [a, b], ...parts }))).policyDigest;
    expect(id({ perSource: [b, a] })).toBe(id({}));
    expect(got(createStateFreshnessPolicy(policyDoc({ perSource: [b, a] }))).policy.perSource).toEqual([a, b]);
    const others = [
      id({ perSource: [a] }),
      id({ perSource: [a, { ...b, maxAgeSeconds: 7 }] }),
      id({ asOf: ago(1) }),
      // The same instant in another text: another document with the same judgement.
      id({ asOf: '2026-12-01T00:00:00.000Z' }),
      id({ defaultMaxAgeSeconds: 1 }),
      id({ futureToleranceSeconds: 1 }),
      id({ policyVersion: 'test-2' }),
    ];
    expect(new Set([id({}), ...others]).size).toBe(others.length + 1);
  });

  it('bounds the overrides and the bytes before looking at them', () => {
    const max = STATE_FRESHNESS_LIMITS.maxSourceOverrides;
    expect(max).toBe(EVIDENCE_STATE_LIMITS.maxSources);
    const overrides = Array.from({ length: max }, (_, i) => ({ sourceId: `s${String(i)}`, maxAgeSeconds: 1 }));
    expect(createStateFreshnessPolicy(policyDoc({ perSource: overrides })).ok).toBe(true);
    expect(createStateFreshnessPolicy(policyDoc({ perSource: [...overrides, untouchable] }))).toMatchObject({ ok: false, issues: [{ code: 'bounds', pointer: '/perSource' }] });
    const padded = (size: number): Uint8Array => enc(JSON.stringify(policyDoc()).padEnd(size, ' '));
    expect(got(readStateFreshnessPolicy(padded(STATE_FRESHNESS_LIMITS.maxPolicyBytes)))).toEqual(got(createStateFreshnessPolicy(policyDoc())));
    expect(refused(readStateFreshnessPolicy(padded(STATE_FRESHNESS_LIMITS.maxPolicyBytes + 1)))).toEqual(['bounds']);
    expect(refused(readStateFreshnessPolicy(enc('{')))).toEqual(['decode']);
    expect(refused(readStateFreshnessPolicy(enc('{"a":1,"a":2}')))).toEqual(['decode']);
  });

  it('bounds its diagnostics', () => {
    const r = createStateFreshnessPolicy(policyDoc({ perSource: Array.from({ length: 200 }, () => ({ sourceId: '', maxAgeSeconds: -1 })) }));
    if (r.ok) throw new Error('expected a rejection');
    expect(r.issues).toHaveLength(STATE_FRESHNESS_LIMITS.maxIssues);
    expect(r.issues.at(-1)?.code).toBe('bounds');
  });
});

describe('state freshness: classification', () => {
  it('is inclusive at the maximum age, to the millisecond', () => {
    const s = seed([at('r0', AT), at('r1', ago(HOUR)), at('r2', ago(HOUR + MS)), at('r3', ago(HOUR + 1)), at('r4', ago(HOUR - 1))]);
    expect(classes(assess(s))).toEqual({ r0: 'fresh', r1: 'fresh', r2: 'stale', r3: 'stale', r4: 'fresh' });
  });

  it('is inclusive at the future tolerance, to the millisecond', () => {
    const s = seed([at('r1', ago(-60)), at('r2', ago(-60 - MS)), at('r3', ago(-61)), at('r4', ago(-59))]);
    expect(classes(assess(s))).toEqual({ r1: 'fresh', r2: 'after-analysis-time', r3: 'after-analysis-time', r4: 'fresh' });
    expect(classes(assess(seed([at('r1', AT), at('r2', ago(-MS))]), { futureToleranceSeconds: 0 }))).toEqual({ r1: 'fresh', r2: 'after-analysis-time' });
  });

  it('with maximum age zero accepts only the analysis time and what the tolerance admits after it', () => {
    const s = seed([at('r1', AT), at('r2', ago(MS)), at('r3', ago(-60)), at('r4', ago(-61))]);
    expect(classes(assess(s, { defaultMaxAgeSeconds: 0 }))).toEqual({ r1: 'fresh', r2: 'stale', r3: 'fresh', r4: 'after-analysis-time' });
  });

  it('never makes an unknown time fresh', () => {
    expect(classes(assess(seed([at('r1', 'unknown')]), { defaultMaxAgeSeconds: 31_536_000, futureToleranceSeconds: 86_400 }))).toEqual({ r1: 'time-unknown' });
  });

  it('applies the override of a source instead of the default, longer or shorter, and records which', () => {
    const old = ago(2 * HOUR);
    const s = seed([at('r1', old, present('red'), 'src-a'), at('r2', old, present('red'), 'src-b'), at('r3', AT, present('red'), 'src-b')]);
    expect(assess(s, { perSource: [{ sourceId: 'src-b', maxAgeSeconds: 2 * HOUR }] }).records).toEqual([
      { recordId: 'r1', sourceId: 'src-a', observedAt: old, maxAgeSeconds: HOUR, maxAgeOrigin: 'default', freshness: 'stale' },
      { recordId: 'r2', sourceId: 'src-b', observedAt: old, maxAgeSeconds: 2 * HOUR, maxAgeOrigin: 'source', freshness: 'fresh' },
      { recordId: 'r3', sourceId: 'src-b', observedAt: AT, maxAgeSeconds: 2 * HOUR, maxAgeOrigin: 'source', freshness: 'fresh' },
    ]);
    expect(classes(assess(s, { defaultMaxAgeSeconds: 3 * HOUR, perSource: [{ sourceId: 'src-b', maxAgeSeconds: 0 }] }))).toEqual({ r1: 'fresh', r2: 'stale', r3: 'fresh' });
  });

  it('agrees with the M1 rule on every combination of boundary times and durations', () => {
    const times = ['unknown', AT, ago(1), ago(MS), ago(-MS), ago(-300), ago(-300 - MS), ago(HOUR), ago(HOUR + MS), ago(7 * 86_400), ago(400 * 86_400)];
    const s = seed(times.map((t, i) => at(`r${String(i).padStart(2, '0')}`, t)));
    for (const maxAge of [0, 1, HOUR, 7 * 86_400, 31_536_000]) {
      for (const window of [0, 300, 86_400]) {
        const m1 = config({ analysisAsOf: AT, freshness: { policyVersion: 't', defaultMaxAgeSeconds: maxAge, perClass: [] }, consistencyWindowSeconds: window });
        const a = assess(s, { defaultMaxAgeSeconds: maxAge, futureToleranceSeconds: window });
        expect(a.records.map((r) => r.freshness)).toEqual(times.map((t) => m1Freshness(m1, 'principal', t)));
      }
    }
  });

  it('keeps freshness apart from availability: an unavailable record is classified and stays unavailable', () => {
    const s = seed([at('r1', AT, unavailable()), at('r2', ago(2 * HOUR), unavailable())]);
    expect(classes(assess(s))).toEqual({ r1: 'fresh', r2: 'stale' });
    const unavailableRecords = [{ recordId: 'r1', freshness: 'fresh' }, { recordId: 'r2', freshness: 'stale' }];
    expect(view(s)).toMatchObject({ status: 'unknown', value: null, unknownReason: 'unavailable', records: [], excluded: [], unavailable: unavailableRecords });
  });
});

describe('state freshness: assessments', () => {
  const s = seed([at('r1', AT), at('r2', ago(2 * HOUR), present('blue')), at('r3', 'unknown', unavailable())], [ann('n1', 'a', 'colour', present('red'))]);
  const a = assess(s);
  const check = (v: unknown, state = s, parts: PolicyParts = {}): string[] => refused(validateStateFreshness(v, state, policyDoc(parts)));
  const forged = (change: (c: Copy) => void): string[] => check(resealed(a, change));
  const setIn = (i: number, name: string, value: unknown) => (c: Copy): void => {
    c.records[i] = { ...c.records[i], [name]: value };
  };

  it('holds one entry for each record, sorted, bound to the state and the policy', () => {
    expect(StateFreshnessAssessment.parse(a)).toEqual(a);
    expect(a.records.map((r) => r.recordId)).toEqual(s.records.map((r) => r.recordId));
    expect(a.state).toEqual({ stateDigest: s.stateDigest, observedDigest: s.observedDigest });
    expect(a.policyDigest).toBe(got(createStateFreshnessPolicy(policyDoc())).policyDigest);
  });

  it('is deterministic, reads no clock and changes neither the state nor the policy document', () => {
    const before = must(serializeEvidenceState(s));
    const doc = policyDoc({ perSource: [{ sourceId: 'src-b', maxAgeSeconds: 1 }, { sourceId: 'src-a', maxAgeSeconds: 2 }] });
    const text = JSON.stringify(doc);
    const now = vi.spyOn(Date, 'now').mockImplementation(() => {
      throw new Error('the clock was read');
    });
    try {
      const first = got(assessStateFreshness(s, doc));
      const second = got(assessStateFreshness(s, doc));
      expect(got(serializeStateFreshness(second))).toEqual(got(serializeStateFreshness(first)));
      for (const part of [first, first.records, first.records[0], first.policy, first.policy.perSource]) expect(Object.isFrozen(part)).toBe(true);
    } finally {
      now.mockRestore();
    }
    expect(JSON.stringify(doc)).toBe(text);
    expect(must(serializeEvidenceState(s))).toEqual(before);
  });

  it('has another identity for another time, another age or another state', () => {
    const child = update(s, { records: [at('r9', AT)] });
    const ids = [a, assess(s, { asOf: ago(1) }), assess(s, { defaultMaxAgeSeconds: HOUR + 1 }), assess(child)].map((x) => x.assessmentDigest);
    expect(new Set(ids).size).toBe(4);
  });

  it('round-trips through its bytes and gives a computed assessment', () => {
    const bytes = got(serializeStateFreshness(a));
    const back = got(readStateFreshness(bytes, s, policyDoc()));
    expect(back).toEqual(a);
    expect(isComputedStateFreshness(back)).toBe(true);
    const copy: unknown = JSON.parse(new TextDecoder().decode(bytes));
    expect(isComputedStateFreshness(copy)).toBe(false);
    expect(got(validateStateFreshness(copy, s, policyDoc()))).toEqual(a);
  });

  it('rejects an assessment of another state or under another policy, also when it is relabelled', () => {
    const other = seed([at('r1', AT), at('r2', AT, present('blue')), at('r3', 'unknown', unavailable())]);
    expect(check(assess(other))).toEqual(['state-mismatch']);
    expect(check(assess(s, { asOf: ago(1) }))).toEqual(['policy-mismatch']);
    expect(check(a, s, { defaultMaxAgeSeconds: 3 * HOUR })).toEqual(['policy-mismatch']);
    const relabelledState = resealed(assess(other), (c) => {
      c.state = { ...a.state };
    });
    expect(check(relabelledState)).toEqual(['integrity-mismatch']);
    const relabelledPolicy = resealed(assess(s, { defaultMaxAgeSeconds: 3 * HOUR }), (c) => {
      c.policy = JSON.parse(JSON.stringify(a.policy)) as Record<string, unknown>;
      c['policyDigest'] = a.policyDigest;
    });
    expect(check(relabelledPolicy)).toEqual(['integrity-mismatch']);
    // An annotation changes the state and not the observations: it is still another state.
    expect(check(assess(update(s, { withdraw: ['n1'] })))).toEqual(['state-mismatch']);
  });

  it('rejects forged, missing, duplicate and reordered entries, also with the digest computed again', () => {
    expect(got(validateStateFreshness(resealed(a, () => undefined), s, policyDoc()))).toEqual(a);
    const cases: ((c: Copy) => void)[] = [
      setIn(1, 'freshness', 'fresh'),
      setIn(1, 'maxAgeSeconds', 3 * HOUR),
      setIn(1, 'maxAgeOrigin', 'source'),
      setIn(1, 'observedAt', AT),
      setIn(1, 'sourceId', 'src-b'),
      (c) => c.records.pop(),
      (c) => c.records.push({ ...c.records[0] }),
      (c) => {
        c.records[2] = { ...c.records[1] };
      },
      (c) => c.records.reverse(),
      (c) => {
        c['policyDigest'] = 'f'.repeat(64);
      },
    ];
    for (const [i, change] of cases.entries()) expect(forged(change), String(i)).toEqual(['integrity-mismatch']);
    expect(check({ ...a, assessmentDigest: 'f'.repeat(64) })).toEqual(['integrity-mismatch']);
    expect(validateStateFreshness(resealed(a, setIn(1, 'freshness', 'fresh')), s, policyDoc())).toMatchObject({ ok: false, issues: [{ pointer: '/records/1' }] });
  });

  it('rejects malformed documents, other versions, and overrides that are not in canonical order', () => {
    expect(check({ ...a, schema: 'stratovigil.state-freshness-assessment/v0.9' })).toEqual(['unsupported-version']);
    expect(check({ ...a, contractVersion: '9.0.0' })).toEqual(['unsupported-version']);
    expect(check({ ...a, extra: true })).toEqual(['malformed']);
    expect(check(null)).toEqual(['malformed']);
    expect(refused(readStateFreshness(enc('{'), s, policyDoc()))).toEqual(['decode']);
    const perSource = [{ sourceId: 'src-a', maxAgeSeconds: 1 }, { sourceId: 'src-b', maxAgeSeconds: 2 }];
    const reordered = resealed(assess(s, { perSource }), (c) => {
      c.policy['perSource'] = [...perSource].reverse();
    });
    expect(check(reordered, s, { perSource })).toEqual(['integrity-mismatch']);
  });

  it('accepts only a validated state and a computed assessment of that state', () => {
    const copy = JSON.parse(JSON.stringify(s)) as EvidenceState;
    expect(refused(assessStateFreshness(copy, policyDoc()))).toEqual(['unvalidated-state']);
    for (const x of [copy, null as unknown as EvidenceState]) expect(refused(viewKeyAsOf(x, a, KEY))).toEqual(['unvalidated-state']);
    // Well typed and consistent with its own digest, and still not a computed assessment.
    const claim = resealed(a, setIn(1, 'freshness', 'fresh')) as unknown as StateFreshnessAssessment;
    for (const x of [claim, { ...a }, null as unknown as StateFreshnessAssessment, undefined as unknown as StateFreshnessAssessment]) {
      expect(refused(viewKeyAsOf(s, x, KEY))).toEqual(['unvalidated-assessment']);
      expect(refused(serializeStateFreshness(x))).toEqual(['unvalidated-assessment']);
    }
    expect(refused(viewKeyAsOf(update(s, { withdraw: ['n1'] }), a, KEY))).toEqual(['state-mismatch']);
    expect(refused(viewKeyAsOf(s, a, { ...KEY, subject: '' }))).toEqual(['malformed']);
  });

  it('fits its bounds with the largest state and policy, and refuses more before reading entries', { timeout: 60_000 }, () => {
    const long = (p: string, i: number): string => `${p}${String(i).padStart(5, '0')}`.padEnd(128, 'x');
    const sources = Array.from({ length: STATE_FRESHNESS_LIMITS.maxSourceOverrides }, (_, i) => long('s', i));
    const records = Array.from({ length: STATE_FRESHNESS_LIMITS.maxRecords }, (_, i) => rec(long('r', i), 'a', `k${String(i)}`, present(1), { at: '2026-12-31T00:00:00.000Z', source: sources[i % sources.length] ?? '' }));
    const big = seed(records, [], { ...SCOPE, sources, reviewers: [] });
    const parts = { perSource: sources.map((sourceId) => ({ sourceId, maxAgeSeconds: 31_536_000 })), policyVersion: 'v'.repeat(64) };
    const whole = assess(big, parts);
    const bytes = got(serializeStateFreshness(whole));
    expect(bytes.byteLength).toBeLessThanOrEqual(STATE_FRESHNESS_LIMITS.maxAssessmentBytes);
    expect(got(readStateFreshness(bytes, big, policyDoc(parts))).assessmentDigest).toBe(whole.assessmentDigest);
    expect(refused(validateStateFreshness({ ...whole, records: [...whole.records, untouchable] }, big, policyDoc(parts)))).toEqual(['bounds']);
    expect(refused(validateStateFreshness({ ...whole, policy: { ...whole.policy, perSource: [...whole.policy.perSource, untouchable] } }, big, policyDoc(parts)))).toEqual(['bounds']);
    expect(refused(readStateFreshness(new Uint8Array(STATE_FRESHNESS_LIMITS.maxAssessmentBytes + 1).fill(32), big, policyDoc(parts)))).toEqual(['bounds']);
  });
});

describe('state freshness: the view of a key', () => {
  it('is unknown without observations, with only unavailable ones and with only expired ones, each with its reason', () => {
    expect(view(seed([rec('z', 'b', 'colour', present(1))]))).toMatchObject({ status: 'unknown', value: null, unknownReason: 'no-observation', records: [], excluded: [], unavailable: [], conflict: null, originalConflict: null });
    expect(view(seed([at('r1', AT, unavailable())])).unknownReason).toBe('unavailable');
    for (const [time, freshness] of [[ago(2 * HOUR), 'stale'], ['unknown', 'time-unknown'], [ago(-61), 'after-analysis-time']] as const) {
      const v = view(seed([at('r1', time), at('r2', AT, unavailable())]));
      expect(v).toMatchObject({ status: 'unknown', value: null, unknownReason: 'not-fresh', records: [], excluded: [{ recordId: 'r1', freshness }], unavailable: [{ recordId: 'r2', freshness: 'fresh' }] });
    }
  });

  it('holds a fresh presence and a fresh absence, and turns neither into the other when it expires', () => {
    expect(view(seed([at('r1', AT)]))).toMatchObject({ status: 'observed', value: present('red'), unknownReason: null, records: ['r1'] });
    expect(view(seed([at('r1', AT, absent)]))).toMatchObject({ status: 'observed', value: absent, unknownReason: null, records: ['r1'] });
    expect(view(seed([at('r1', ago(2 * HOUR))]))).toMatchObject({ status: 'unknown', value: null });
    expect(view(seed([at('r1', ago(2 * HOUR), absent)]))).toMatchObject({ status: 'unknown', value: null });
    // Another fresh record supports the absence again.
    expect(view(seed([at('r1', ago(2 * HOUR), absent), at('r2', AT, absent, 'src-b')]))).toMatchObject({ status: 'observed', value: absent, records: ['r2'], excluded: [{ recordId: 'r1', freshness: 'stale' }] });
  });

  it('takes the current result from fresh evidence and keeps the recorded conflict with the stale one', () => {
    const s = seed([at('r1', ago(2 * HOUR), present('red')), at('r2', AT, present('blue'), 'src-b')]);
    const v = view(s);
    expect(v).toMatchObject({ status: 'observed', value: present('blue'), records: ['r2'], excluded: [{ recordId: 'r1', freshness: 'stale' }], conflict: null });
    expect(v.originalConflict).toEqual(s.conflicts[0]);
    expect(v.observed).toEqual(must(viewKey(s, KEY)));
    expect(v.observed.status).toBe('conflicting');
    expect(StateViewAsOf.parse(v)).toEqual(v);
    // The state still records the conflict. With a longer maximum age the view is conflicting too: its status is not monotone in the admitted records.
    expect(s.conflicts).toHaveLength(1);
    expect(view(s, { defaultMaxAgeSeconds: 2 * HOUR })).toMatchObject({ status: 'conflicting', value: null, unknownReason: null, records: ['r1', 'r2'], excluded: [] });
  });

  it('keeps two fresh observations that disagree as a conflict, also from one source and when one is later', () => {
    const v = view(seed([at('r1', ago(60), present('red')), at('r2', AT, present('blue')), at('r3', ago(2 * HOUR), present('green'))]));
    expect(v).toMatchObject({ status: 'conflicting', value: null, unknownReason: null, records: ['r1', 'r2'], excluded: [{ recordId: 'r3', freshness: 'stale' }] });
    expect(v.conflict?.values.map((x) => x.records)).toEqual([['r2'], ['r1']]);
    expect(v.originalConflict?.values).toHaveLength(3);
    expect(view(seed([at('r1', ago(60), present('red')), at('r2', AT, absent)])).status).toBe('conflicting');
  });

  it('names every fresh observation of one source that agrees', () => {
    expect(view(seed([at('r1', ago(10)), at('r2', AT), at('r3', ago(2 * HOUR))]))).toMatchObject({ status: 'observed', records: ['r1', 'r2'], excluded: [{ recordId: 'r3', freshness: 'stale' }], conflict: null, originalConflict: null });
  });

  it('names what it was computed from, is frozen, and shows hypotheses in the untimed view only', () => {
    const s = seed([at('r1', ago(2 * HOUR))], [ann('n1', 'a', 'colour', present('red'), ['r1'])]);
    const a = assess(s);
    const v = got(viewKeyAsOf(s, a, KEY));
    expect(v.assessment).toEqual({ assessmentDigest: a.assessmentDigest, stateDigest: s.stateDigest, policyDigest: a.policyDigest, asOf: AT });
    expect(v.status).toBe('unknown');
    expect(v.observed.hypotheses).toHaveLength(1);
    for (const part of [v, v.excluded, v.excluded[0], v.assessment]) expect(Object.isFrozen(part)).toBe(true);
  });

  it('lists every record of a key, beyond the bound of the untimed view', () => {
    const n = EVIDENCE_STATE_LIMITS.maxViewRecords + 1;
    const v = view(seed(Array.from({ length: n }, (_, i) => at(`r${String(i).padStart(4, '0')}`, i % 2 === 0 ? AT : ago(2 * HOUR)))));
    expect(v.observed.truncated).toBe(true);
    expect(v.records.length + v.excluded.length).toBe(n);
  });
});

describe('state freshness: module boundary', () => {
  it('uses no clock, no randomness, no file, process or network access', () => {
    for (const f of ['domain/state-freshness.ts', 'evidence/state-freshness.ts', 'evidence/adapter-freshness.ts', 'application/adapter-freshness.ts']) {
      const code = readFileSync(new URL(`../../src/${f}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
      expect(code, f).not.toMatch(/Date\.now|new Date|performance\.|Math\.random|node:|process\.|fetch\(/);
    }
  });
});
