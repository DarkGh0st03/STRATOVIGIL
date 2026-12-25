// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier of history classifications (M4c, MC4): what the positions of
 * supplied histories give, the negative corpus, and an oracle that builds
 * the changed state as evidence of its own instead of projecting it.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { HistoryClassification, PositionRequest, RequestSpec } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { classifyHistory, classifyRequest, evaluateRequest, fragmentProfile, fragmentProfileDigest, projectPosition } from '../../src/validation/index.js';
import { verifyHistoryClassification, type HistoryClassificationVerdict } from '../../src/verification/index.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, OUTSIDE, buildWorld } from '../validation/world.js';
import { APP_SESSION, BOB_ARN, establishedCase, historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, trusts } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const PROFILE = fragmentProfileDigest(fragmentProfile());
type Over = Partial<Parameters<typeof verifyHistoryClassification>[0]>;
const verify = (classification: unknown, input: HistoryInput, over: Over = {}): Promise<HistoryClassificationVerdict> =>
  verifyHistoryClassification({
    ...input,
    classification,
    profileDigest: PROFILE,
    read: async (ref) => {
      const r = await input.store.read(ref);
      return r.ok ? r.value : null;
    },
    ...over,
  });
const classify = (c: HistoryCase, limits?: { maxCells: number }): ReturnType<typeof classifyInput> => classifyInput(historyCase(c, evaluator), limits);
async function classifyInput(input: HistoryInput, limits?: { maxCells: number }): Promise<{ input: HistoryInput; claim: HistoryClassification }> {
  const r = await classifyHistory({ ...input, ...(limits === undefined ? {} : { limits }) });
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
}
const failing = (v: HistoryClassificationVerdict): string[] => [v.status, v.outcome, ...v.checks.filter((c) => c.status !== 'pass').map((c) => c.id)];
const engine = (c: HistoryClassification): unknown[] => [c.engineStatus, c.decidedBy];
const why = (c: HistoryClassification): string[] => c.positions.map((p) => p.reasons[0]?.code ?? p.classification?.engineStatus ?? '');

/** The session removes the policy that let it assume the target. */
const REMOVED: HistoryCase = { changes: [{ op: 'delete', name: 'ask' }] };
/** It writes a policy that denies it. */
const DENIED: HistoryCase = { changes: [{ op: 'put', name: 'stop', document: doc(deny()) }] };

describe('a request is asked in the state before its own step', () => {
  it('a denial that a change of the history causes is REJECTED at its step', async () => {
    for (const c of [REMOVED, DENIED]) {
      const { input, claim } = await classify(c);
      expect(input.conclusion.outcome).toBe('consistent');
      expect(engine(claim)).toEqual(['denied-at-a-position', 's2']);
      const v = await verify(claim, input);
      expect(failing(v)).toEqual(['VERIFIED', 'REJECTED']);
      expect(v.positions.at(-1)).toMatchObject({ stepId: 's2', status: 'VERIFIED', outcome: 'REJECTED' });
    }
  });

  it('without the change the same request is not denied, and what is not verified is not allowed', async () => {
    const { input, claim } = await classify({});
    expect(claim.positions.at(-1)?.classification?.engineStatus).toBe('allowed-in-every-region');
    const v = await verify(claim, input);
    expect(v.outcome).not.toBe('REJECTED');
    expect(v.positions.at(-1)).toMatchObject({ status: 'VERIFIED', outcome: 'VALIDATED' });
  });

  it('a later change overrides an earlier one, and a change after the request does not reach it', async () => {
    const back = await classify({ changes: [{ op: 'delete', name: 'ask' }, { op: 'put', name: 'ask', document: doc(allow()) }] });
    expect(back.claim.positions.at(-1)?.classification?.engineStatus).toBe('allowed-in-every-region');
    expect((await verify(back.claim, back.input)).positions.at(-1)?.outcome).toBe('VALIDATED');
    const digests = back.claim.positions.map((p) => p.classification?.binding.snapshotDigest);
    expect(new Set(digests).size).toBe(digests.length);
  });

  it('agrees with evidence that already holds the change', async () => {
    const after: readonly [HistoryCase, Record<string, object>][] = [
      [{}, { ask: doc(allow()) }],
      [REMOVED, {}],
      [DENIED, { ask: doc(allow()), stop: doc(deny()) }],
      [{ inline: {}, changes: [{ op: 'put', name: 'new', document: doc(allow()) }] }, { new: doc(allow()) }],
      [{ changes: [{ op: 'put', name: 'ask', document: doc(allow({ StringEquals: { 'aws:PrincipalAccount': OUTSIDE } })) }] }, { ask: doc(allow({ StringEquals: { 'aws:PrincipalAccount': OUTSIDE } })) }],
    ];
    for (const [c, inline] of after) {
      const { claim, input } = await classify(c);
      const w = buildWorld({
        accounts: [{ id: MEMBER, membership: 'not-member' }],
        principals: [
          { arn: CALLER, type: 'role', trust: doc(trusts()), inline, boundary: null },
          { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
        ],
        sessions: [{ arn: APP_SESSION, roleArn: CALLER, sessionName: 'session-s1' }],
      });
      const spec = input.requests.find((r) => (r as { stepId: string }).stepId === 's2') as { spec: RequestSpec };
      const real = await evaluateRequest({ snapshot: w.snapshot, spec: spec.spec, store: MemoryStore.of(w.files), evaluator });
      const decision = real.kind === 'concluded' ? (real.conclusion.result as { conclusion?: string }).conclusion : real.kind;
      expect([decision, claim.positions.at(-1)?.classification?.engineStatus]).toEqual(decision === 'ALLOW' ? ['ALLOW', 'allowed-in-every-region'] : ['DENY', 'denied-in-every-region']);
    }
  });
});

describe('what cannot be established stays UNKNOWN', () => {
  const DECLARED = { state: 'declared', document: { raw: { kind: 'raw', sha256: 'e'.repeat(64), size: 2 }, canonical: { kind: 'canonical', sha256: 'e'.repeat(64), size: 2 } }, assumptionId: 'policy' } satisfies RequestSpec['sessionPolicy'];
  const unknown: Readonly<Record<string, readonly [HistoryCase, string, string]>> = {
    'a step without a request': [{ requests: { s2: null } }, 's2', 'no-request'],
    'a malformed request': [{ requests: { s2: { action: 7 as never } } }, 's2', 'request-malformed'],
    'another principal': [{ requests: { s2: { principalArn: BOB_ARN } } }, 's2', 'request-mismatch'],
    'another resource': [{ requests: { s2: { resourceArn: CALLER } } }, 's2', 'request-mismatch'],
    'another action': [{ requests: { s2: { action: 'sts:TagSession' } } }, 's2', 'request-mismatch'],
    'no session policy where the history has one': [{ first: { sessionPolicy: true }, changes: [{ op: 'delete', name: 'ask' }], last: null }, 'o1', 'request-mismatch'],
    'another source identity than that of the session': [{ first: { sourceIdentity: 'alice' }, requests: { s2: { declaredContext: [assumed('aws:SourceIdentity', 'carol')] } } }, 's2', 'request-mismatch'],
    'another session name': [{ requests: { s2: { declaredContext: [assumed('sts:RoleSessionName', 'other')] } } }, 's2', 'request-mismatch'],
    'a source identity the step does not pass': [{ requests: { s2: { declaredContext: [assumed('sts:SourceIdentity', 'other')] } } }, 's2', 'request-mismatch'],
    'a session policy where the history has none': [{ requests: { s2: { sessionPolicy: DECLARED } } }, 's2', 'request-mismatch'],
    'fewer tag keys than the step passes': [{ last: { sessionTags: ['a', 'b'] }, requests: { s2: { declaredContext: [assumed('aws:TagKeys', ['a'])] } } }, 's2', 'request-mismatch'],
    'more tag keys than the step passes': [{ last: { sessionTags: ['a'] }, requests: { s2: { declaredContext: [assumed('aws:TagKeys', ['a', 'b'])] } } }, 's2', 'request-mismatch'],
    'as many tag keys as the step passes, with another name': [{ last: { sessionTags: ['a', 'b'] }, requests: { s2: { declaredContext: [assumed('aws:TagKeys', ['a', 'c'])] } } }, 's2', 'request-mismatch'],
    'other transitive tag keys': [{ requests: { s2: { declaredContext: [assumed('sts:TransitiveTagKeys', ['team'])] } } }, 's2', 'request-mismatch'],
    'tag keys the step does not pass': [{ requests: { s2: { declaredContext: [assumed('aws:TagKeys', ['team'])] } } }, 's2', 'request-mismatch'],
    'a session the evidence already holds': [{ world: { sessions: [{ arn: APP_SESSION, roleArn: CALLER, sessionName: 'session-s1' }] } }, 's2', 'state-not-projected'],
  };
  const mismatches = Object.entries(unknown).filter(([, [, , code]]) => code === 'request-mismatch');

  it.each(mismatches)('a classification of that request is refused: %s', async (_name, [c, stepId]) => {
    // The engine makes no such claim: it is written here, true of the state and of the request.
    const { input, claim } = await classify(c);
    const i = claim.positions.findIndex((p) => p.stepId === stepId);
    const app = input.snapshot.identities.find((x) => x.arn === CALLER)?.identityId ?? '';
    const state = projectPosition({ snapshot: input.snapshot, m1: input.m1, overlay: input.m1.overlay, keys: [], documents: [], caller: { identityId: app, session: { stepId: 's1', sessionName: 'session-s1' } } });
    const request = input.requests.find((r) => (r as PositionRequest).stepId === stepId) as PositionRequest;
    if (!state.ok) throw new Error(state.reason);
    const r = await classifyRequest({ snapshot: state.snapshot, spec: request.spec, domains: [], store: input.store, evaluator });
    if (!r.ok) throw new Error(r.issues.join('; '));
    claim.positions[i] = { stepId, kind: claim.positions[i]?.kind ?? 'operation', classification: r.value, reasons: [] };
    claim.cells += r.value.cells.length;
    if (r.value.engineStatus === 'denied-in-every-region') Object.assign(claim, { engineStatus: 'denied-at-a-position', decidedBy: stepId, reasons: [] });
    const v = await verify(claim, input);
    expect(failing(v)).toEqual(['FAILED', 'UNKNOWN', 'position:states']);
    expect(v.positions[i]).toEqual({ stepId, status: 'FAILED', outcome: 'UNKNOWN', detail: 'the request is not the act of the step' });
  });

  it.each(Object.entries(unknown))('%s', async (_name, [c, stepId, code]) => {
    const { input, claim } = await classify(c);
    expect(engine(claim)).toEqual(['unknown', null]);
    expect(claim.positions.find((p) => p.stepId === stepId)?.reasons[0]?.code).toBe(code);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'UNKNOWN']);
  });

  it('a written document that is not supplied', async () => {
    const { input, claim } = await classify({ changes: [{ op: 'put', name: 'stop', document: doc(deny()), supplied: false }] });
    expect(claim.positions.at(-1)?.classification?.engineStatus).toBe('unknown');
    expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
  });

  it('a lower budget loses positions and never concludes more', async () => {
    const full = await classify(REMOVED);
    for (let n = 1; n < full.claim.cells; n++) {
      const { input, claim } = await classify(REMOVED, { maxCells: n });
      expect(claim.cells).toBeLessThanOrEqual(n);
      expect(claim.engineStatus).toBe('unknown');
      expect(why(claim)).toContain('history-cell-budget');
      expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
    }
  });

  it('a session policy of unknown content', async () => {
    // The history itself does not say what a chained session keeps of a session policy.
    const { input, claim } = await classify({ first: { sessionPolicy: true }, requests: { s2: { sessionPolicy: { state: 'unknown' } } } });
    expect([...engine(claim), claim.reasons.map((r) => [r.code, r.subject]), claim.positions]).toEqual(['unknown', null, [['history-not-established', 'unknown'], ['history:session-policy-persistence', 's2']], []]);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'UNKNOWN']);
  });
});

describe('the record of the history is what the classification rests on', () => {
  it('a violated constraint is REJECTED without positions', async () => {
    const { input, claim } = await classify({ first: { sourceIdentity: 'alice' }, last: { sourceIdentity: 'carol' } });
    expect(input.conclusion.outcome).toBe('constraint-violated');
    expect([...engine(claim), claim.positions]).toEqual(['constraint-violated', 's2', []]);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    expect(failing(await verify({ ...claim, decidedBy: 's1' }, input))).toEqual(['FAILED', 'UNKNOWN', 'status']);
    expect(failing(await verify({ ...claim, engineStatus: 'depends-on-context' }, input))).toEqual(['FAILED', 'UNKNOWN', 'status']);
    expect(claim.reasons.map((r) => r.code)).toEqual(['constraint-violated']);
    for (const reasons of [[], [...claim.reasons, ...claim.reasons], claim.reasons.map((r) => ({ ...r, code: 'position-unknown' }))]) expect(failing(await verify({ ...claim, reasons }, input))).toEqual(['FAILED', 'UNKNOWN', 'reasons']);
    const position = { stepId: 's1', kind: 'assume-role', classification: null, reasons: claim.reasons };
    expect(failing(await verify({ ...claim, positions: [position] }, input))).toEqual(['FAILED', 'UNKNOWN', 'positions']);
  });

  it('refuses malformed input instead of concluding', async () => {
    const input = historyCase({}, evaluator);
    const issues = async (over: Partial<HistoryInput> & { limits?: { maxCells: number } }): Promise<string> => {
      const r = await classifyHistory({ ...input, ...over });
      return r.ok ? 'ok' : (r.issues[0] ?? '');
    };
    expect(await issues({ limits: { maxCells: 0 } })).toContain('limits');
    expect(await issues({ limits: { maxCells: 4097 } })).toContain('limits');
    expect(await issues({ requests: [{ stepId: 's1' }] })).toContain('requests');
    expect(await issues({ requests: [...input.requests, input.requests[0]] })).toContain('two requests');
    expect(await issues({ requests: [{ stepId: 'zz', spec: {}, domains: [] }] })).toContain('no step zz');
    expect(await issues({ documents: [{}] })).toContain('documents');
    expect(await issues({ snapshot: { ...input.snapshot, policySlots: [] } })).toContain('snapshot');
  });
});

describe('an altered history classification is never VERIFIED', () => {
  type Change = (c: HistoryClassification) => void;
  const last = (c: HistoryClassification) => c.positions.at(-1) as HistoryClassification['positions'][number];
  const corpus: Readonly<Record<string, readonly [Change, readonly string[]]>> = {
    'an omitted position': [(c) => { const p = c.positions.shift(); c.cells -= p?.classification?.cells.length ?? 0; }, ['positions']],
    'positions in another order': [(c) => c.positions.reverse(), ['positions']],
    'a position of another kind': [(c) => (last(c).kind = 'operation'), ['positions']],
    'a wrong number of cells': [(c) => (c.cells += 1), ['cells']],
    'a hidden bound': [(c) => (c.limits.maxCells = 1), ['cells']],
    'a stronger status': [(c) => { c.engineStatus = 'allowed-at-every-position'; c.decidedBy = null; }, ['status']],
    'another deciding step': [(c) => (c.decidedBy = 's1'), ['status']],
    'a violation nobody recorded': [(c) => (c.engineStatus = 'constraint-violated'), ['status']],
    'an invented reason': [(c) => c.reasons.push({ code: 'position-unknown', subject: 's1', source: 'x', stage: 'evaluation' }), ['reasons']],
    'the classification of another state': [(c) => { const p = last(c).classification; if (p !== null) p.binding.snapshotDigest = c.positions[0]?.classification?.binding.snapshotDigest ?? ''; }, ['position:states']],
    'a changed decision': [(c) => { const x = last(c).classification?.cells[0]; if (x !== undefined) { x.decision = 'allow'; x.basis = null; } }, ['position:states']],
    'another history': [(c) => (c.binding.suppliedHistory.sha256 = 'c'.repeat(64)), ['binding:history']],
    'another verification record': [(c) => (c.binding.historyVerification.sha256 = 'c'.repeat(64)), ['binding:history']],
    'another snapshot': [(c) => (c.binding.snapshotDigest = 'c'.repeat(64)), ['binding:snapshot']],
    'other requests': [(c) => (c.binding.requestsDigest = 'c'.repeat(64)), ['binding:requests']],
    'other documents': [(c) => (c.binding.documentsDigest = 'c'.repeat(64)), ['binding:requests']],
    'another profile': [(c) => (c.binding.profileDigest = 'c'.repeat(64)), ['binding:profile']],
    'an authorization': [(c) => (c.authorization = 'established' as never), ['structure']],
    'an unknown field': [(c) => Object.assign(c, { note: 'verified' }), ['structure']],
  };

  it('every entry of the corpus is FAILED, by the check that is about it', async () => {
    const { input, claim } = await classify(DENIED);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    for (const [name, [change, ids]] of Object.entries(corpus)) {
      const altered = structuredClone(claim);
      change(altered);
      expect([name, ...failing(await verify(altered, input))]).toEqual([name, 'FAILED', 'UNKNOWN', ...ids]);
    }
  });

  it('a true classification over other inputs is not VERIFIED', async () => {
    const { input, claim } = await classify(DENIED);
    const other = historyCase(REMOVED, evaluator);
    expect(failing(await verify(claim, input, { snapshot: { ...input.snapshot, policySlots: [] } }))).toEqual(['FAILED', 'UNKNOWN', 'binding:snapshot']);
    expect(failing(await verify(claim, input, { requests: input.requests.slice(1) }))).toEqual(['FAILED', 'UNKNOWN', 'binding:requests']);
    expect(failing(await verify(claim, input, { documents: [] }))).toEqual(['FAILED', 'UNKNOWN', 'binding:requests']);
    expect(failing(await verify(claim, input, { profileDigest: 'd'.repeat(64) }))).toEqual(['FAILED', 'UNKNOWN', 'binding:profile']);
    expect(failing(await verify(claim, input, { m1: { ...input.m1, input: { ...input.m1.input, snapshotDigest: 'd'.repeat(64) } } }))).toEqual(['FAILED', 'UNKNOWN', 'binding:snapshot']);
    expect((await verify(claim, input, { overlays: [input.m1.overlay] })).status).toBe('FAILED');
    expect((await verify(claim, input, { history: other.history })).status).not.toBe('VERIFIED');
    expect(failing(await verify({ ...claim, classifier: '9.9.9' }, input))).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'version']);
    expect((await verify(claim, input, { read: () => Promise.resolve(null) })).outcome).toBe('UNKNOWN');
  });

  it('a record that does not fit the history is INCONCLUSIVE', async () => {
    const { input, claim } = await classify(REMOVED);
    const { conclusion } = input;
    if (conclusion.outcome !== 'consistent') throw new Error(conclusion.outcome);
    const recorded = conclusion.steps;
    const with_ = (change: (steps: typeof recorded) => unknown): Over => {
      const steps = structuredClone(recorded);
      change(steps);
      return { conclusion: { ...conclusion, steps } };
    };
    for (const over of [
      with_((s) => s.pop()),
      with_((s) => Object.assign(s[0] ?? {}, { stepId: 'x' })),
      with_((s) => Object.assign(s[1] ?? {}, { stepId: 'x' })),
      with_((s) => Object.assign(s[1] ?? {}, { operation: 'iam:PutRolePolicy' })),
    ]) expect(failing(await verify(claim, input, over)), JSON.stringify(over).slice(0, 200)).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'positions']);
  });

  it('a hidden unknown position does not become a permission', async () => {
    const { input, claim } = await classify({ requests: { s2: null } });
    const altered = structuredClone(claim);
    altered.engineStatus = 'allowed-at-every-position';
    altered.reasons = [];
    expect(failing(await verify(altered, input))).toEqual(['FAILED', 'UNKNOWN', 'status']);
  });
});

describe('what established positions give together', () => {
  const ip = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
  const varies = { declaredContext: [environment('aws:SourceIp', 'network')] };
  /** The evaluator, without an answer about one principal. */
  const failingFor = (principal: string): Evaluator => ({ dispose: () => Promise.resolve(), evaluate: async (call) => ({ ...(await evaluator.evaluate(call)), ...(call.request.principal.includes(principal) ? { observation: { kind: 'operational-error', code: 'timeout', message: '' } as const } : {}) }) });
  const run = async (c: Parameters<typeof establishedCase>[0]): Promise<{ input: HistoryInput; claim: HistoryClassification; v: HistoryClassificationVerdict }> => {
    const r = await classifyInput(establishedCase(c, evaluator));
    return { ...r, v: await verify(r.claim, r.input) };
  };

  it('all allowed is VALIDATED, one dependence is CONDITIONAL on its key, two are UNKNOWN', async () => {
    const all = await run({ steps: 2 });
    expect([...engine(all.claim), ...failing(all.v), all.v.dependsOn]).toEqual(['allowed-at-every-position', null, 'VERIFIED', 'VALIDATED', null]);
    const one = await run({ steps: 2, trust: doc(trusts(ip)), requests: { s2: varies } });
    expect([...engine(one.claim), ...failing(one.v), one.v.dependsOn]).toEqual(['depends-on-context', 's2', 'VERIFIED', 'CONDITIONAL', 'aws:sourceip']);
    const two = await run({ steps: 2, trust: doc(trusts(ip)), back: ip, requests: { s2: varies, s3: varies } });
    expect(two.claim.positions.map((p) => p.classification?.engineStatus)).toEqual(['depends-on-context', 'depends-on-context']);
    expect([...engine(two.claim), two.claim.reasons.map((r) => [r.code, r.subject]), ...failing(two.v)]).toEqual(['unknown', null, [['several-positions-depend', 's2'], ['several-positions-depend', 's3']], 'VERIFIED', 'UNKNOWN']);
    const open = structuredClone(one.claim);
    open.engineStatus = 'allowed-at-every-position';
    open.decidedBy = null;
    expect(failing(await verify(open, one.input))).toEqual(['FAILED', 'UNKNOWN', 'status']);
  });

  it('the caller is the session opened last', async () => {
    const three = await run({ steps: 3 });
    expect([...engine(three.claim), ...failing(three.v)]).toEqual(['allowed-at-every-position', null, 'VERIFIED', 'VALIDATED']);
  });

  it('the bound is what is left of the whole, not of one position', async () => {
    const team = (value: string) => ({ 'aws:PrincipalTag/team': value });
    const inline = { a: doc(allow({ StringEquals: team('blue') }), allow({ StringNotEquals: team('blue') })) };
    const input = establishedCase({ steps: 1, inline }, evaluator);
    expect([(await classifyInput(input)).claim.cells, engine((await classifyInput(input, { maxCells: 3 })).claim)]).toEqual([3, ['allowed-at-every-position', null]]);
    const { claim } = await classifyInput(input, { maxCells: 2 });
    expect([...engine(claim), claim.cells]).toEqual(['unknown', null, 0]);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'UNKNOWN']);
  });

  it('a denial stands when another position cannot be verified', async () => {
    const { input, claim, v } = await run({ steps: 2, trust: doc(trusts(), { ...deny(), Resource: undefined, Principal: '*' }) });
    expect([...engine(claim), ...failing(v)]).toEqual(['denied-at-a-position', 's2', 'VERIFIED', 'REJECTED']);
    const partly = await verify(claim, input, { evaluator: failingFor('assumed-role/target') });
    expect([...failing(partly), partly.positions.map((p) => p.status)]).toEqual(['VERIFIED', 'REJECTED', ['VERIFIED', 'INCONCLUSIVE']]);
  });

  it('one position that cannot be verified keeps a permission INCONCLUSIVE', async () => {
    const { input, claim } = await run({ steps: 2 });
    const v = await verify(claim, input, { evaluator: failingFor('assumed-role/target') });
    expect([v.status, v.outcome]).toEqual(['INCONCLUSIVE', 'UNKNOWN']);
  });
});
