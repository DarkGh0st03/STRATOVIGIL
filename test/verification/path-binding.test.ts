// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The binding of a declared candidate path to a supplied history and to its
 * requests. The candidates are written by hand from the histories of
 * `history-classification-world.ts`. Every single change has the difference
 * it makes written next to it; the engine and the verifier each have to name
 * it, and a claim that hides it has to fail. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { PathBinding} from '../../src/domain/index.js';
import { LONG_TERM_CAPABILITY, PathBindingVerification, type CandidatePath, type HistoryContextBinding, type PositionRequest, type RequestSpec } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { bindPath, classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyPathBinding, type PathBindingVerdict } from '../../src/verification/index.js';
import { MEMBER, MEMBER2 } from '../validation/world.js';
import { groupsOf } from './group-request-world.js';
import { BOB_ARN, historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, allow, deny, doc, trusts } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

type Mutable<T> = T extends readonly (infer E)[] ? Mutable<E>[] : T extends object ? { -readonly [K in keyof T]: Mutable<T[K]> } : T;
type Candidate = Mutable<CandidatePath>;
const principal = (arn: string) => ({ kind: 'principal' as const, arn });

/** `bob` assumes `app`, and its session assumes `target`. */
const chain = (): Candidate => ({
  candidateId: 'bob-to-target',
  initialState: { foothold: principal(BOB_ARN), capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
  goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal(TARGET) },
  transitions: [
    { step: 1, family: 'assume-role', actor: principal(BOB_ARN), target: principal(CALLER), parameters: [{ name: 'RoleSessionName', value: 'session-s1' }] },
    { step: 2, family: 'assume-role', actor: principal(CALLER), target: principal(TARGET), parameters: [{ name: 'RoleSessionName', value: 'session-s2' }] },
  ],
  controlledParameters: [],
  assumptions: ['no-endpoint', 'no-session-policy'].map((assumptionId) => ({ assumptionId, statement: 'declared by the test' })),
  domain: { accountIds: [MEMBER], regions: [], services: ['sts'] },
  bounds: { maxSteps: 2, maxBranches: 1, maxEvaluations: 2 },
});
/** The same with an inline policy of `app` deleted in between. */
const withDelete = (): Candidate => {
  const c = chain();
  const [first, second] = c.transitions;
  if (first === undefined || second === undefined) throw new Error('no steps');
  return { ...c, transitions: [first, { step: 2, family: 'modify-iam-policy', actor: principal(CALLER), target: principal(CALLER), parameters: [{ name: 'PolicyName', value: 'old' }] }, { ...second, step: 3 }], domain: { ...c.domain, services: ['sts', 'iam'] }, bounds: { ...c.bounds, maxSteps: 3 } };
};

const GROUPS = groupsOf({}, 'AIDAEXAMPLEEXAMPLE01');
const REF = { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const;
interface Bound {
  readonly claim: PathBinding;
  readonly verify: (claim: unknown, over?: { readonly candidate?: unknown; readonly requests?: readonly unknown[]; readonly outcome?: PathBindingVerdict['outcome']; readonly dependsOn?: string }) => PathBindingVerdict;
}
function bind(candidate: unknown, h: Pick<HistoryInput, 'history' | 'snapshot' | 'requests' | 'm1'> & Partial<Pick<HistoryInput, 'documents'>>, start?: HistoryContextBinding['startOverlay']): Bound {
  const startOverlay = start ?? { overlayDigest: h.m1.overlay.overlayDigest, generation: 0 };
  const common = { candidate, history: h.history, suppliedHistory: REF, startOverlay, snapshot: h.snapshot, requests: h.requests, documents: h.documents ?? [] };
  const r = bindPath(common);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return {
    claim: r.value,
    verify: (claim, over = {}) =>
      verifyPathBinding({
        ...common,
        ...(over.candidate === undefined ? {} : { candidate: over.candidate }),
        ...(over.requests === undefined ? {} : { requests: over.requests }),
        binding: claim,
        seedOverlayDigest: h.m1.overlay.overlayDigest,
        classified: { outcome: over.outcome ?? 'VALIDATED', dependsOn: over.dependsOn ?? null },
      }),
  };
}
const named = (b: PathBinding): string[] => [...new Set(b.issues.map((i) => `${i.code}${i.stepId === null ? '' : ` ${i.stepId}`}`))].sort();
const wellFormed = (v: PathBindingVerdict): boolean =>
  PathBindingVerification.safeParse({ schema: 'stratovigil.path-binding-verification/v0.1', bindingDigest: 'a'.repeat(64), classificationDigest: 'a'.repeat(64), verifierVersion: '0.1.0', ...v, authorization: 'not-established' }).success;

/** Both sides name exactly these differences, and hiding them fails. */
function expectDifferences(candidate: unknown, h: Pick<HistoryInput, 'history' | 'snapshot' | 'requests' | 'm1' | 'documents'>, differences: readonly string[], start?: HistoryContextBinding['startOverlay']): void {
  const b = bind(candidate, h, start);
  expect(named(b.claim)).toEqual([...differences].sort());
  const v = b.verify(b.claim);
  expect([v.verificationStatus, v.bound, v.outcome, wellFormed(v)]).toEqual(['VERIFIED', differences.length === 0, differences.length === 0 ? 'VALIDATED' : 'UNKNOWN', true]);
  if (differences.length === 0) return;
  const hidden = b.verify({ ...b.claim, bound: true, issues: [] });
  expect([hidden.verificationStatus, hidden.bound, hidden.outcome, wellFormed(hidden)]).toEqual(['FAILED', false, 'UNKNOWN', true]);
}

const two: HistoryCase = {};
const three: HistoryCase = { inline: { ask: doc(allow()), old: doc(allow()) }, changes: [{ op: 'delete', name: 'old' }] };

describe('a candidate that is the path of the history', () => {
  it('is bound, step by step', () => {
    expectDifferences(chain(), historyCase(two, evaluator), []);
    expectDifferences(withDelete(), historyCase(three, evaluator), []);
    const b = bind(withDelete(), historyCase(three, evaluator)).claim;
    expect(b.steps).toEqual([{ stepId: 's1', family: 'assume-role' }, { stepId: 'o1', family: 'modify-iam-policy' }, { stepId: 's2', family: 'assume-role' }]);
  });

  it('may declare more assumptions, accounts, services and steps than the path uses', () => {
    const c = chain();
    c.assumptions.push({ assumptionId: 'unused', statement: 'not used' });
    c.domain.accountIds.push('999999999999');
    c.domain.services.push('s3');
    c.bounds.maxSteps = 9;
    expectDifferences(c, historyCase(two, evaluator), []);
  });

  it('names an external identifier that the request states, and only then', () => {
    const external = (value: string): Partial<RequestSpec> => ({ declaredContext: [{ key: 'sts:ExternalId', value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
    const c = chain();
    c.transitions[1]?.parameters.push({ name: 'ExternalId', value: 'x-1' });
    expectDifferences(c, historyCase({ requests: { s2: external('x-1') } }, evaluator), []);
    expectDifferences(c, historyCase({ requests: { s2: external('x-2') } }, evaluator), ['parameter s2']);
    expectDifferences(c, historyCase(two, evaluator), ['parameter s2']);
    expectDifferences(chain(), historyCase({ requests: { s2: external('x-1') } }, evaluator), ['parameter s2']);
  });

  it('names an external identifier the request gives in any other form, and never compares it', () => {
    type Stated = Partial<RequestSpec>['declaredContext'];
    type Domain = NonNullable<HistoryCase['domains']>[string][number];
    const declared = (key: string, value: NonNullable<Stated>[number]['value']): NonNullable<Stated> => [{ key, value, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }];
    const domain = (values: string[], key = 'sts:ExternalId', absent = false): Domain => ({ key, valued: 'single', absent, empty: false, values, assumptionId: 'no-endpoint' });
    const said = chain();
    said.transitions[1]?.parameters.push({ name: 'ExternalId', value: 'x-1' });
    const twice = structuredClone(said);
    twice.transitions[1]?.parameters.push({ name: 'ExternalId', value: 'x-1' });
    const forms: readonly (readonly [context: NonNullable<Stated>, domains: readonly Domain[]])[] = [
      [[], [domain(['x-1'])]],
      [[], [domain(['x-1', 'x-2'])]],
      [[], [domain([], 'sts:ExternalId', true)]],
      [[], [domain(['x-1'], 'STS:externalID')]],
      [[{ key: 'sts:ExternalId', value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'v', scope: 'per-request' } }], [domain(['x-1'])]],
      [declared('sts:ExternalId', { state: 'present', value: ['x-1'] }), []],
      [[...declared('sts:ExternalId', { state: 'present', value: 'x-1' }), ...declared('sts:externalid', { state: 'present', value: 'x-1' })], []],
      [[...declared('sts:ExternalId', { state: 'known-absent' }), ...declared('sts:externalid', { state: 'present', value: 'x-1' })], []],
      [[...declared('sts:ExternalId', { state: 'known-absent' }), ...declared('sts:externalid', { state: 'known-absent' })], []],
    ];
    for (const [declaredContext, domains] of forms) for (const c of [chain(), said, twice]) expectDifferences(c, historyCase({ requests: { s2: { declaredContext } }, domains: { s2: domains } }, evaluator), ['parameter s2']);
    // One text in other letters of the key is the same statement, and that there is none is no parameter.
    expectDifferences(said, historyCase({ requests: { s2: { declaredContext: declared('STS:externalID', { state: 'present', value: 'x-1' }) } } }, evaluator), []);
    expectDifferences(chain(), historyCase({ requests: { s2: { declaredContext: declared('sts:ExternalId', { state: 'known-absent' }) } } }, evaluator), []);
    // On a step that is no role assumption the key is no parameter of the call.
    expectDifferences(withDelete(), historyCase({ ...three, requests: { o1: { declaredContext: declared('sts:ExternalId', { state: 'present', value: 'x-1' }) } } }, evaluator), []);
  });

  it('may remove the boundary of a role, and attach or detach a policy', () => {
    const policyArn = `arn:aws:iam::${MEMBER}:policy/limit`;
    const by = (family: string, parameters: { name: string; value: string }[]): Candidate => {
      const c = withDelete();
      const t = c.transitions[1];
      if (t === undefined) throw new Error('no step');
      Object.assign(t, { family, parameters });
      return c;
    };
    const attached = [{ name: 'PolicyArn', value: policyArn }];
    expectDifferences(by('remove-permissions-boundary', []), historyCase({ changes: [{ op: 'unlimit' }] }, evaluator), []);
    expectDifferences(by('modify-iam-policy', []), historyCase({ changes: [{ op: 'unlimit' }] }, evaluator), ['family o1']);
    expectDifferences(by('modify-iam-policy', attached), historyCase({ changes: [{ op: 'detach', policyArn }] }, evaluator), []);
    expectDifferences(by('remove-permissions-boundary', attached), historyCase({ changes: [{ op: 'detach', policyArn }] }, evaluator), ['family o1']);
  });

  it('names every account on its way', () => {
    const FAR = `arn:aws:iam::${MEMBER2}:role/far`;
    const h = historyCase(two, evaluator);
    // The same history, with the last role in another account.
    const snapshot = { ...h.snapshot, identities: h.snapshot.identities.map((i) => (i.arn === TARGET ? { ...i, arn: FAR } : i)) };
    const c = chain();
    const last = c.transitions[1];
    if (last === undefined) throw new Error('no step');
    last.target = principal(FAR);
    c.goal.resource = principal(FAR);
    expectDifferences(c, { ...h, snapshot }, ['domain']);
    c.domain.accountIds.push(MEMBER2);
    expectDifferences(c, { ...h, snapshot }, []);
    c.domain.accountIds.shift();
    expectDifferences(c, { ...h, snapshot }, ['domain']);
  });

  it('names every region a request says, alone, in a list and in a domain', () => {
    const c = chain();
    c.domain.regions = ['eu-west-1'];
    const inRegion = (value: string | string[]): HistoryCase => ({ requests: { s1: { declaredContext: [{ key: 'aws:RequestedRegion', value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] } } });
    const inDomain = (values: string[]): HistoryCase => ({ domains: { s2: [{ key: 'AWS:requestedregion', valued: 'single', absent: true, empty: false, values, assumptionId: 'no-endpoint' }] } });
    for (const h of [inRegion('eu-west-1'), inRegion(['eu-west-1']), inDomain(['eu-west-1'])]) {
      expectDifferences(c, historyCase(h, evaluator), []);
      expectDifferences(chain(), historyCase(h, evaluator), ['domain']);
    }
    for (const h of [inRegion('us-east-1'), inRegion(['eu-west-1', 'us-east-1']), inDomain(['eu-west-1', 'us-east-1'])]) expectDifferences(c, historyCase(h, evaluator), ['domain']);
  });
});

describe('one change of the candidate', () => {
  type Change = readonly [name: string, change: (c: Candidate) => void, differences: readonly string[]];
  const step = (c: Candidate, i: number): Candidate['transitions'][number] => {
    const t = c.transitions[i];
    if (t === undefined) throw new Error('no such step');
    return t;
  };
  const changes: Change[] = [
    ['another foothold', (c) => void (c.initialState.foothold = principal(CALLER)), ['foothold']],
    ['a foothold that is no principal', (c) => void (c.initialState.foothold = { kind: 'resource', arn: BOB_ARN }), ['foothold']],
    ['no capability', (c) => void (c.initialState.capabilities = []), ['foothold']],
    ['one capability more', (c) => void c.initialState.capabilities.push('role-session'), ['foothold']],
    ['abstract state', (c) => void c.initialState.abstractState.push({ name: 'mfa', value: 'yes' }), ['initial-state']],
    ['a free parameter', (c) => void c.controlledParameters.push({ name: 'RoleSessionName', domain: ['session-s1'] }), ['free-parameter']],
    ['swapped targets', (c) => void ([step(c, 0).target, step(c, 1).target] = [step(c, 1).target, step(c, 0).target]), ['target s1', 'target s2']],
    ['swapped steps', (c) => void c.transitions.reverse(), ['actor s1', 'actor s2', 'parameter s1', 'parameter s2', 'steps', 'target s1', 'target s2']],
    ['steps numbered from 2', (c) => { c.transitions.forEach((t) => (t.step += 1)); }, ['steps']],
    ['a missing step', (c) => void c.transitions.pop(), ['steps']],
    ['a step more', (c) => void c.transitions.push({ ...step(c, 1), step: 3 }), ['steps']],
    ['another family', (c) => void (step(c, 1).family = 'instance-credentials'), ['family s2']],
    ['another actor', (c) => void (step(c, 1).actor = principal(BOB_ARN)), ['actor s2']],
    ['the session as actor', (c) => void (step(c, 1).actor = principal(`arn:aws:sts::${MEMBER}:assumed-role/app/session-s1`)), ['actor s2']],
    ['a target that is no principal', (c) => void (step(c, 1).target = { kind: 'resource', arn: TARGET }), ['target s2']],
    ['another session name', (c) => void (step(c, 0).parameters = [{ name: 'RoleSessionName', value: 'other' }]), ['parameter s1']],
    ['no session name', (c) => void (step(c, 0).parameters = []), ['parameter s1']],
    ['a repeated parameter', (c) => void step(c, 0).parameters.push({ name: 'RoleSessionName', value: 'session-s1' }), ['parameter s1']],
    ['a parameter the history does not have', (c) => void step(c, 1).parameters.push({ name: 'DurationSeconds', value: '900' }), ['parameter s2']],
    ['a source identity the history does not have', (c) => void step(c, 1).parameters.push({ name: 'SourceIdentity', value: 'bob' }), ['parameter s2']],
    ['another goal action', (c) => void (c.goal.action = 's3:GetObject'), ['goal']],
    ['another goal resource', (c) => void (c.goal.resource = principal(CALLER)), ['goal']],
    ['a goal that is no principal', (c) => void (c.goal.resource = { kind: 'resource', arn: TARGET }), ['goal']],
    ['an undeclared assumption', (c) => void c.assumptions.shift(), ['assumption s1', 'assumption s2']],
    ['an assumption declared twice', (c) => void c.assumptions.push({ assumptionId: 'no-endpoint', statement: 'the opposite' }), ['assumption']],
    ['another account', (c) => void (c.domain.accountIds = ['999999999999']), ['domain']],
    ['another service', (c) => void (c.domain.services = ['iam']), ['domain']],
    ['no service', (c) => void (c.domain.services = []), ['domain']],
    ['too small a bound', (c) => void (c.bounds.maxSteps = 1), ['domain']],
  ];
  it.each(changes)('%s', (_name, change, differences) => {
    const c = chain();
    change(c);
    expectDifferences(c, historyCase(two, evaluator), differences);
  });

  it('any of them together: the path is bound only without a change', () => {
    const h = historyCase(two, evaluator);
    fc.assert(
      fc.property(fc.subarray(changes, { maxLength: 4 }), (some) => {
        const c = chain();
        let applied = 0;
        for (const [, change] of some) {
          try {
            change(c);
            applied += 1;
          } catch {
            // The change is about a step an earlier one removed.
          }
        }
        // Two swaps can undo each other; what counts is whether the candidate is the original one.
        const same = canonicalDigest(c).ok && JSON.stringify(canonicalDigest(c)) === JSON.stringify(canonicalDigest(chain()));
        const b = bind(c, h);
        const v = b.verify(b.claim);
        expect(applied === 0 ? b.claim.bound : true).toBe(true);
        expect([b.claim.bound, v.verificationStatus, v.bound]).toEqual([same, 'VERIFIED', same]);
      }),
      { numRuns: 300, seed: 20261223 },
    );
  });
});

describe('one change of the history or of its requests', () => {
  const requestsOf = (h: HistoryInput): PositionRequest[] => structuredClone(h.requests) as PositionRequest[];
  it('a missing, a doubled, a stray and an unreadable request', () => {
    const h = historyCase(two, evaluator);
    const [r1, r2] = requestsOf(h);
    if (r1 === undefined || r2 === undefined) throw new Error('no requests');
    expectDifferences(chain(), { ...h, requests: [r1] }, ['request s2']);
    expectDifferences(chain(), { ...h, requests: [r1, r1, r2] }, ['request s1']);
    expectDifferences(chain(), { ...h, requests: [r1, r2, { ...r2, stepId: 's9' }] }, ['request']);
    expectDifferences(chain(), { ...h, requests: [r1, { ...r2, spec: { ...(r2.spec as RequestSpec), action: 7 } }] }, ['request s2']);
    expectDifferences(chain(), { ...h, requests: [r1, { ...r2, domains: [{}] }] }, ['request s2']);
  });

  it('what a role assumption passes and the candidate does not say', () => {
    const beside = { 's2.set-source-identity': {} };
    const tags = { 's2.tag-session': {} };
    for (const last of [{ sessionTags: ['team'] }, { transitiveTagKeys: ['team'] }, { sessionTags: ['team'], transitiveTagKeys: ['team'] }]) expectDifferences(chain(), historyCase({ last, requests: tags }, evaluator), ['parameter s2']);
    expectDifferences(chain(), historyCase({ last: { sourceIdentity: 'bob' }, requests: beside }, evaluator), ['parameter s2']);
    expectDifferences(chain(), historyCase({ last: { sessionPolicy: true } }, evaluator), ['parameter s2']);
    const c = chain();
    c.transitions[1]?.parameters.push({ name: 'SourceIdentity', value: 'bob' });
    expectDifferences(c, historyCase({ last: { sourceIdentity: 'bob' }, requests: beside }, evaluator), []);
    // The values of tags are not in a history: they cannot be compared.
    const tagged = chain();
    tagged.transitions[1]?.parameters.push({ name: 'Tags', value: 'team=red' });
    expectDifferences(tagged, historyCase({ last: { sessionTags: ['team'] }, requests: tags }, evaluator), ['parameter s2']);
  });

  it('the request of a permission that a step needs beside its action', () => {
    const c = chain();
    c.transitions[1]?.parameters.push({ name: 'SourceIdentity', value: 'bob' });
    const last = { sourceIdentity: 'bob' };
    const id = 's2.set-source-identity';
    expectDifferences(c, historyCase({ last }, evaluator), ['request s2']);
    expectDifferences(c, historyCase({ last, requests: { [id]: {}, 's2.tag-session': {} } }, evaluator), ['request']);
    expectDifferences(chain(), historyCase({ requests: { [id]: {} } }, evaluator), ['request']);
    const said = (key: string, value: string, assumptionId = 'no-endpoint'): Partial<RequestSpec> => ({ declaredContext: [{ key, value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId } }] });
    expectDifferences(c, historyCase({ last, requests: { [id]: said('aws:SourceIp', '10.0.0.1', 'elsewhere') } }, evaluator), ['assumption s2']);
    expectDifferences(c, historyCase({ last, requests: { [id]: said('aws:RequestedRegion', 'eu-west-1') } }, evaluator), ['domain']);
    const two = historyCase({ last, requests: { [id]: {} } }, evaluator);
    expectDifferences(c, { ...two, requests: [...two.requests, two.requests.at(-1)] }, ['request s2']);
    // A source identity goes on with the session; tags that are not transitive do not.
    const first = chain();
    first.transitions[0]?.parameters.push({ name: 'SourceIdentity', value: 'bob' });
    expectDifferences(first, historyCase({ first: last, requests: { 's1.set-source-identity': {}, [id]: {} } }, evaluator), []);
    expectDifferences(first, historyCase({ first: last, requests: { 's1.set-source-identity': {} } }, evaluator), ['request s2']);
    expectDifferences(chain(), historyCase({ first: { sessionTags: ['team'] }, requests: { 's1.tag-session': {} } }, evaluator), ['parameter s1']);
    expectDifferences(chain(), historyCase({ first: { transitiveTagKeys: ['team'] }, requests: { 's1.tag-session': {} } }, evaluator), ['parameter s1', 'request s2']);
  });

  it('a name and its value are two texts, also where one has the sign between them', () => {
    const plain = historyCase(two, evaluator);
    const h = { ...plain, history: { ...plain.history, steps: plain.history.steps.map((x, i) => (i === 1 ? { ...(x as object), sessionName: 'ab=cd' } : x)) } };
    const c = chain();
    const step = c.transitions[1];
    if (step === undefined) throw new Error('no step');
    step.parameters = [{ name: 'RoleSessionName', value: 'ab=cd' }];
    expectDifferences(c, h, []);
    step.parameters = [{ name: 'RoleSessionName=ab', value: 'cd' }];
    expectDifferences(c, h, ['parameter s2']);
  });

  it('an assumption only one declared key, or a session policy, rests on', () => {
    const context: Partial<RequestSpec> = { declaredContext: [{ key: 'aws:SecureTransport', value: { state: 'present', value: 'true' }, justification: { kind: 'declared-assumption', assumptionId: 'tls' } }] };
    expectDifferences(chain(), historyCase({ requests: { s2: context } }, evaluator), ['assumption s2']);
    expectDifferences(chain(), historyCase({ requests: { s2: { sessionPolicy: { state: 'none', assumptionId: 'other' } } } }, evaluator), ['assumption s2']);
  });

  it('an assumption only a declared domain rests on', () => {
    expectDifferences(chain(), historyCase({ domains: { s2: [{ key: 'aws:MultiFactorAuthPresent', valued: 'single', absent: true, empty: false, values: [], assumptionId: 'mfa' }] } }, evaluator), ['assumption s2']);
  });

  it('the document a step writes, unless the candidate says its text', () => {
    const h = historyCase({ changes: [{ op: 'put', name: 'old', document: doc(allow()) }] }, evaluator);
    expectDifferences(withDelete(), h, ['parameter o1']);
    const says = (...texts: string[]): CandidatePath => {
      const c = withDelete();
      for (const value of texts) c.transitions[1]?.parameters.push({ name: 'PolicyDocument', value });
      return c;
    };
    const text = JSON.stringify(doc(allow()));
    expectDifferences(says(text), h, []);
    // Another text, also of the same document; the text twice; no document supplied, or another one.
    for (const c of [says(JSON.stringify(doc(deny()))), says(` ${text}`), says(text, text)]) expectDifferences(c, h, ['parameter o1']);
    const other = historyCase({ changes: [{ op: 'put', name: 'old', document: doc(deny()) }] }, evaluator);
    for (const documents of [[], other.documents]) expectDifferences(says(text), { ...h, documents }, ['parameter o1']);
    // The text of a document that is supplied and that the step does not write.
    expectDifferences(says(JSON.stringify(doc(deny()))), { ...h, documents: [...h.documents, ...other.documents] }, ['parameter o1']);
  });

  it('a history that starts after a change is not the path of the snapshot', () => {
    expectDifferences(chain(), historyCase(two, evaluator), ['initial-state'], { overlayDigest: 'b'.repeat(64), generation: 1 });
    // The two sides look at the start in two ways: a start that only one of them accepts is not verified.
    const b = bind(chain(), historyCase(two, evaluator), { overlayDigest: 'b'.repeat(64), generation: 0 });
    expect([b.claim.bound, b.verify(b.claim).verificationStatus, b.verify(b.claim).outcome]).toEqual([true, 'FAILED', 'UNKNOWN']);
  });
});

describe('a claim that is not the one of these inputs', () => {
  it('fails the check of what is not its own', () => {
    const h = historyCase(two, evaluator);
    const b = bind(chain(), h);
    const fails = (claim: unknown, over?: Parameters<Bound['verify']>[1]): string[] => {
      const v = b.verify(claim, over);
      expect([v.verificationStatus, v.bound, v.outcome]).toEqual(['FAILED', false, 'UNKNOWN']);
      return v.checks.filter((c) => c.status === 'fail').map((c) => c.id);
    };
    const { claim } = b;
    const other = { ...chain(), candidateId: 'other' };
    expect(fails(claim, { candidate: other })).toEqual(['binding:candidate']);
    expect(fails({ ...claim, candidateId: 'other' })).toEqual(['binding:candidate']);
    // The same identifier, the same path and another statement: not the candidate the binding was made for.
    expect(fails(claim, { candidate: { ...chain(), assumptions: chain().assumptions.map((x) => ({ ...x, statement: 'another' })) } })).toEqual(['binding:candidate']);
    expect(fails({ ...claim, suppliedHistory: { ...REF, sha256: 'c'.repeat(64) } })).toEqual(['binding:history']);
    expect(fails({ ...claim, snapshotDigest: 'c'.repeat(64) })).toEqual(['binding:history']);
    expect(fails({ ...claim, requestsDigest: 'c'.repeat(64) })).toEqual(['binding:requests']);
    expect(fails({ ...claim, steps: claim.steps.slice(0, 1) })).toEqual(['steps']);
    expect(fails({ ...claim, steps: [...claim.steps].reverse() })).toEqual(['steps']);
    expect(fails({ ...claim, bound: false, issues: [{ code: 'goal', stepId: null, subject: 'invented' }] })).toEqual(['bound', 'issues']);
    expect(fails({ ...claim, bound: false })).toEqual(['structure']);
    // Another difference than the one there is.
    const c = chain();
    c.goal.action = 's3:GetObject';
    const wrong = bind(c, h);
    const v = wrong.verify({ ...wrong.claim, issues: [{ code: 'steps', stepId: null, subject: 'not this one' }] });
    expect(v.checks.filter((x) => x.status === 'fail').map((x) => x.id)).toEqual(['issues']);
    // The right difference at another step.
    const t = chain();
    (t.transitions[1] as Candidate['transitions'][number]).family = 'instance-credentials';
    const placed = bind(t, h);
    expect(placed.verify({ ...placed.claim, issues: placed.claim.issues.map((i) => ({ ...i, stepId: 's1' })) }).verificationStatus).toBe('FAILED');
  });

  it('what does not follow its contract is refused, and nothing is thrown', () => {
    const h = historyCase(two, evaluator);
    const common = { history: h.history, suppliedHistory: REF, startOverlay: { overlayDigest: h.m1.overlay.overlayDigest, generation: 0 }, snapshot: h.snapshot, documents: [] };
    expect(bindPath({ ...common, documents: [{}], candidate: chain(), requests: [] })).toMatchObject({ ok: false });
    expect(bindPath({ ...common, candidate: {}, requests: [] })).toMatchObject({ ok: false });
    expect(bindPath({ ...common, candidate: chain(), requests: [{}] })).toMatchObject({ ok: false });
    expect(bind(chain(), h).verify(null).checks).toEqual([{ id: 'structure', status: 'fail', detail: 'the binding, the candidate and the requests follow their contracts' }]);
  });
});

describe('the outcome of a path', () => {
  const PROFILE = fragmentProfileDigest(fragmentProfile());
  const outcomeOf = async (c: HistoryCase, candidate: Candidate): Promise<readonly [history: string, path: string, dependsOn: string | null]> => {
    const input = historyCase({ groups: GROUPS, ...c }, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    const read = async (ref: Parameters<typeof input.store.read>[0]): Promise<Uint8Array | null> => {
      const got = await input.store.read(ref);
      return got.ok ? got.value : null;
    };
    const h = await verifyHistoryClassification({ ...input, classification: r.value, profileDigest: PROFILE, read });
    expect(h.status).toBe('VERIFIED');
    const b = bind(candidate, input);
    const v = b.verify(b.claim, { outcome: h.outcome, ...(h.dependsOn === null ? {} : { dependsOn: h.dependsOn }) });
    expect([v.verificationStatus, wellFormed(v)]).toEqual(['VERIFIED', true]);
    return [h.outcome, v.outcome, v.dependsOn];
  };
  const other = (): Candidate => ({ ...chain(), goal: { ...chain().goal, action: 's3:GetObject' } });
  const agent: HistoryCase = {
    inline: { ask: doc(allow({ StringEquals: { 'aws:UserAgent': 'console' } })) },
    requests: { s2: { declaredContext: [{ key: 'aws:UserAgent', value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'agent', scope: 'per-request' } }] } },
    domains: { s2: [{ key: 'aws:UserAgent', valued: 'single', absent: false, empty: false, values: ['console', 'other'], assumptionId: 'no-endpoint' }] },
  };

  it.each([
    ['every step allowed', {}, 'VALIDATED', null],
    ['the second step denied', { inline: { ask: doc(allow(), deny()) } }, 'REJECTED', null],
    ['the second step on one key', agent, 'CONDITIONAL', 'aws:useragent'],
    ['a step without a known answer', { groups: groupsOf({ groupsTruncated: true }, 'AIDAEXAMPLEEXAMPLE01') }, 'UNKNOWN', null],
  ] as const)('%s: the outcome of the whole history, and only when the path is bound', async (_name, c, outcome, dependsOn) => {
    expect(await outcomeOf(c, chain())).toEqual([outcome, outcome, dependsOn]);
    expect(await outcomeOf(c, other())).toEqual([outcome, 'UNKNOWN', null]);
  });

  it.each([
    ['StringEquals', 'VALIDATED', 'REJECTED'],
    ['StringNotEquals', 'REJECTED', 'VALIDATED'],
  ] as const)('a trust policy with %s on the external identifier: a path without one has no outcome where the request gives one', async (operator, given, without) => {
    const trust = doc(trusts({ [operator]: { 'sts:ExternalId': 'x-1' } }));
    const domains: HistoryCase['domains'] = { s2: [{ key: 'sts:ExternalId', valued: 'single', absent: false, empty: false, values: ['x-1'], assumptionId: 'no-endpoint' }] };
    expect(await outcomeOf({ trust, domains }, chain())).toEqual([given, 'UNKNOWN', null]);
    const none: Partial<RequestSpec> = { declaredContext: [{ key: 'sts:ExternalId', value: { state: 'known-absent' }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] };
    expect(await outcomeOf({ trust, requests: { s2: none } }, chain())).toEqual([without, without, null]);
  });
});
