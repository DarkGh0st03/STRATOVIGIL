// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A step of a history that reads an object: who acts, what its request has to
 * be, and that nothing changes after it. The engine and each verifier are
 * asked alone, and a claim about another step has to fail. Synthetic evidence
 * only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { ReadObjectStep, SESSION_CAPABILITY, type CandidatePath, type HistoryClassification, type InitialSession, type RequestSpec } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { bindPath, checkTransitionHistory, classifyHistory, fragmentProfile, fragmentProfileDigest, recordTransitionHistory } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyPathBinding, verifyTransitionHistoryRecord } from '../../src/verification/index.js';
import { CTX, assumeStep, historyDoc, opClaim, opStep } from '../validation/history-world.js';
import { APP, BOB } from '../validation/operation-world.js';
import { MEMBER, MEMBER2 } from '../validation/world.js';
import { BUCKET, ENCRYPTED, KEY, OBJECT, PLAIN, PROFILE, historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, assumed, doc, environment } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const read = (over: object = {}): object => ({ kind: 'read-object', stepId: 'r1', actor: { identityId: BOB, session: null }, objectArn: OBJECT, encryption: PLAIN, ...over });

describe('the contract of the step', () => {
  it.each<[string, object, boolean]>([
    ['one object', {}, true],
    ['a key with spaces and slashes', { objectArn: `${BUCKET}/a b/c=d/è.txt` }, true],
    ['another partition', { objectArn: OBJECT.replace('arn:aws:', 'arn:aws-us-gov:') }, true],
    ['a bucket', { objectArn: BUCKET }, false],
    ['no key', { objectArn: `${BUCKET}/` }, false],
    ['a pattern', { objectArn: `${BUCKET}/*` }, false],
    ['a pattern of one character', { objectArn: `${BUCKET}/a?` }, false],
    ['an access point', { objectArn: `arn:aws:s3:eu-west-1:${MEMBER}:accesspoint/a/object/b` }, false],
    ['a role', { objectArn: CALLER }, false],
    ['an object with a key of KMS', { encryption: ENCRYPTED }, true],
    ['a key without a name', { encryption: { state: 'kms', assumptionId: 'k' } }, false],
    ['an alias of a key', { encryption: { ...ENCRYPTED, keyArn: `arn:aws:kms:eu-west-1:${MEMBER}:alias/data` } }, false],
    ['a key that nobody answers for', { encryption: { state: 'kms', keyArn: KEY } }, false],
    ['a key beside the assumption that there is none', { encryption: { ...PLAIN, keyArn: KEY } }, false],
    ['an encryption nobody answers for', { encryption: { state: 'without-kms' } }, false],
    ['no encryption', { encryption: undefined }, false],
    ['more than it says', { version: 'v1' }, false],
  ])('takes %s or refuses it', (_name, over, parses) => {
    expect(ReadObjectStep.safeParse(read(over)).success).toBe(parses);
  });
});

describe('the check of a history with the step', () => {
  const actor = { identityId: BOB, session: null };
  const says = (h: unknown): unknown => {
    const r = checkTransitionHistory(h, CTX);
    return r.ok ? r.value.outcome : [...new Set(r.issues.map((i) => i.code))].join();
  };
  const verified = (h: unknown, record: unknown): string => verifyTransitionHistoryRecord({ record, history: h, context: CTX }).status;
  const AFTER = { identityId: APP, session: 's1' };

  it.each<[string, unknown[], string]>([
    ['it is the only step', [read()], 'consistent'],
    ['the same caller goes on', [read(), assumeStep('s1', actor)], 'consistent'],
    ['a session reads and goes on', [assumeStep('s1', actor), read({ actor: AFTER }), opStep('o1', AFTER, opClaim(1))], 'consistent'],
    ['another reads', [assumeStep('s1', actor), read()], 'actor-mismatch'],
    ['it is taken for a session', [read(), assumeStep('s1', { identityId: BOB, session: 'r1' })], 'actor-mismatch'],
    ['two steps have its name', [read(), assumeStep('r1', actor)], 'duplicate-step'],
    ['it has the name of an earlier step', [read(), read()], 'duplicate-step'],
    ['it is not a whole one', [read({ encryption: { state: 'kms', assumptionId: 'k' } })], 'malformed'],
  ])('when %s', (_name, steps, expected) => {
    const h = historyDoc(steps);
    expect(says(h)).toBe(expected);
    expect(verified(h, recordTransitionHistory(h, CTX))).toBe('VERIFIED');
  });

  it('nothing changes, and what the call needs stays open', () => {
    const h = historyDoc([read()]);
    const record = recordTransitionHistory(h, CTX);
    expect(record.conclusion).toMatchObject({ outcome: 'consistent', steps: [{ stepId: 'r1', kind: 'read-object' }], final: { principal: { identityId: BOB, session: null } }, undischarged: ['authorization', 'call-succeeds'] });
    const forged = (edit: (c: { steps: unknown[]; undischarged: string[] }) => void): unknown => {
      const r = structuredClone(record) as unknown as { recordDigest?: string; conclusion: { steps: unknown[]; undischarged: string[] } };
      edit(r.conclusion);
      delete r.recordDigest;
      const d = canonicalDigest(r);
      return { ...r, recordDigest: d.ok ? d.value : '' };
    };
    expect(verified(h, forged(() => undefined))).toBe('VERIFIED');
    expect(verified(h, forged((c) => { c.undischarged = []; }))).toBe('FAILED');
    expect(verified(h, forged((c) => { c.undischarged = ['authorization']; }))).toBe('FAILED');
    expect(verified(h, forged((c) => { c.steps = []; }))).toBe('FAILED');
  });
});

const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
const held: InitialSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
const get = (Condition?: object, Effect = 'Allow'): object => ({ Effect, Action: 's3:GetObject', Resource: `${BUCKET}/*`, ...(Condition === undefined ? {} : { Condition }) });
/** A session of `app` assumes `target`, whose session reads the object. */
const base: HistoryCase = { begins: held, reads: { own: doc(get()) } };

const classify = async (c: HistoryCase): Promise<{ readonly input: HistoryInput; readonly claim: HistoryClassification }> => {
  const input = historyCase(c, evaluator);
  expect(input.conclusion.outcome).toBe('consistent');
  const r = await classifyHistory(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
};
const verify = (claim: unknown, i: HistoryInput) =>
  verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE_DIGEST, read: async (ref) => {
    const r = await i.store.read(ref);
    return r.ok ? r.value : null;
  } });
const outcome = async (c: HistoryCase): Promise<unknown[]> => {
  const { input, claim } = await classify(c);
  const v = await verify(claim, input);
  return [v.status, v.outcome, claim.decidedBy];
};
const reasons = (claim: HistoryClassification): string[] => claim.positions.flatMap((p) => p.reasons.map((r) => `${p.stepId} ${r.code}`));
const borrowed = async (from: HistoryCase, to: HistoryCase) => {
  const [donor, own] = [await classify(from), await classify(to)];
  return verify({ ...structuredClone(donor.claim), binding: own.claim.binding }, own.input);
};
const at = (...declaredContext: RequestSpec['declaredContext']): NonNullable<HistoryCase['requests']> => ({ r1: { declaredContext } });

describe('the request of the step', () => {
  it('has one position, of the caller that the steps before it leave', async () => {
    const { input, claim } = await classify(base);
    expect(claim.positions.map((p) => [p.stepId, p.kind])).toEqual([['s2', 'assume-role'], ['r1', 'read-object']]);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', 'VALIDATED']);
  });

  it.each<[string, HistoryCase, unknown[]]>([
    ['the first caller reads', { ...base, last: null, inline: { get: doc(get()) } }, ['VERIFIED', 'VALIDATED', null]],
    ['the caller goes on after it', { ...base, returns: true }, ['VERIFIED', 'VALIDATED', null]],
    ['a policy that a step wrote allows it', { begins: held, last: null, reads: {}, changes: [{ op: 'put', name: 'later', document: doc(get()) }] }, ['VERIFIED', 'VALIDATED', null]],
    ['a policy that a step took away allowed it', { begins: held, last: null, reads: {}, inline: { gone: doc(get()) }, changes: [{ op: 'delete', name: 'gone' }] }, ['VERIFIED', 'REJECTED', 'r1']],
    ['nothing allows it', { ...base, reads: {} }, ['VERIFIED', 'REJECTED', 'r1']],
    ['the bucket denies it', { ...base, reads: { own: doc(get()), bucket: doc({ ...get(undefined, 'Deny'), Principal: '*' }) } }, ['VERIFIED', 'REJECTED', 'r1']],
    ['the bucket allows it', { ...base, reads: { bucket: doc({ ...get(), Principal: { AWS: TARGET } }) } }, ['VERIFIED', 'VALIDATED', null]],
    ['nobody says who owns the object', { ...base, requests: { r1: { objectOwner: undefined } } }, ['VERIFIED', 'UNKNOWN', null]],
    ['it has no request', { ...base, requests: { r1: null } }, ['VERIFIED', 'UNKNOWN', null]],
    ['it depends on one key', { ...base, reads: { own: doc(get({ IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } })) }, requests: at(environment('aws:SourceIp')) }, ['VERIFIED', 'CONDITIONAL', 'r1']],
  ])('when %s', async (_name, c, expected) => {
    expect(await outcome(c)).toEqual(expected);
  });

  it('can be made with the credentials of an instance that a step launches', async () => {
    const c: HistoryCase = { ...base, launch: {}, inline: { ask: doc({ Effect: 'Allow', Action: ['iam:PassRole', 'ec2:RunInstances'], Resource: '*' }) }, trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) };
    expect(PROFILE.arn).toContain('instance-profile/target');
    expect(await outcome(c)).toEqual(['VERIFIED', 'VALIDATED', null]);
    // Nobody knows the name of its session, so a statement about one session decides nothing.
    const one = { ...get(undefined, 'Deny'), Principal: { AWS: `arn:aws:sts::${MEMBER}:assumed-role/target/i-0123456789abcdef0` } };
    expect((await outcome({ ...c, reads: { own: doc(get()), bucket: doc(one) } }))[1]).toBe('UNKNOWN');
    expect(await outcome({ ...base, reads: { own: doc(get()), bucket: doc(one) } })).toEqual(['VERIFIED', 'VALIDATED', null]);
  });

  it.each<[string, Partial<HistoryCase>]>([
    ['another object', { requests: { r1: { resourceArn: `${BUCKET}/other` } } }],
    ['another call', { requests: { r1: { action: 's3:GetObjectVersion' } } }],
    ['the caller before', { requests: { r1: { principalArn: `arn:aws:sts::${MEMBER}:assumed-role/app/at-work` } } }],
    ['another source identity', { requests: at(assumed('aws:SourceIdentity', 'alice')) }],
    ['credentials of another origin', { requests: at(assumed('lambda:SourceFunctionArn', 'x')) }],
  ])('is not one that says %s', async (_name, change) => {
    const c = { ...base, ...change };
    const { claim, input } = await classify(c);
    expect(reasons(claim)).toEqual(['r1 request-mismatch']);
    expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
    const f = await borrowed(base, c);
    expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the request is not the act of the step']);
  });

  it('is one for the step: a request for a part of it is refused', async () => {
    const input = historyCase(base, evaluator);
    const [first] = input.requests as { stepId: string }[];
    const r = await classifyHistory({ ...input, requests: [...input.requests, { ...first, stepId: 'r1.set-source-identity' }] });
    expect(r.ok ? [] : r.issues).toEqual(['requests: the history has no step r1.set-source-identity']);
  });
});

describe('a candidate that ends with the step', () => {
  const principal = (arn: string) => ({ kind: 'principal' as const, arn });
  const object = (arn: string) => ({ kind: 'resource' as const, arn });
  const SAID = ['no-endpoint', 'no-session-policy', 'no-acls', PLAIN.assumptionId];
  const assumptions = (ids: readonly string[]) => ids.map((assumptionId) => ({ assumptionId, statement: 'declared by the test' }));
  const c: HistoryCase = { ...base, last: null, inline: { get: doc(get()) } };
  const DOMAIN = { accountIds: [MEMBER], regions: [], services: ['s3'] };
  const candidate = (over: Partial<CandidatePath> = {}, transition: object = {}): unknown => ({
    candidateId: 'reads-an-object',
    initialState: { foothold: principal(CALLER), capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }] },
    goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: object(OBJECT) },
    transitions: [{ step: 1, family: 's3-get-object', actor: principal(CALLER), target: object(OBJECT), parameters: [], ...transition }],
    controlledParameters: [],
    assumptions: assumptions(SAID),
    domain: DOMAIN,
    bounds: { maxSteps: 2, maxBranches: 1, maxEvaluations: 1 },
    ...over,
  });
  const about = (what: unknown, input: HistoryInput) => ({ candidate: what, history: input.history, suppliedHistory: { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const, startOverlay: { overlayDigest: input.m1.overlay.overlayDigest, parent: null, generation: 0 }, snapshot: input.snapshot, requests: input.requests, documents: input.documents });
  const bind = (what: unknown, input: HistoryInput, claimed?: unknown): [string, string] => {
    const b = bindPath(about(what, input));
    if (!b.ok) throw new Error(b.issues.join('; '));
    const v = verifyPathBinding({ ...about(what, input), binding: claimed ?? b.value, seedOverlayDigest: input.m1.overlay.overlayDigest, classified: { outcome: 'VALIDATED', dependsOn: null } });
    return [b.value.issues.map((i) => i.code).join(), `${v.verificationStatus} ${v.outcome}`];
  };

  it.each<[string, unknown, string]>([
    ['the path of the history', candidate(), ''],
    ['another family', candidate({}, { family: 'assume-role' }), 'family'],
    ['another caller', candidate({}, { actor: principal(TARGET) }), 'actor'],
    ['another object', candidate({}, { target: object(`${BUCKET}/other`) }), 'target'],
    ['the object as a principal', candidate({}, { target: principal(OBJECT) }), 'target'],
    ['a parameter', candidate({}, { parameters: [{ name: 'VersionId', value: '1' }] }), 'parameter'],
    ['no word of the encryption', candidate({ assumptions: assumptions(SAID.slice(0, 3)) }), 'assumption'],
    ['no word of the owner', candidate({ assumptions: assumptions([...SAID.slice(0, 2), PLAIN.assumptionId]) }), 'assumption'],
    ['a domain without Amazon S3', candidate({ domain: { ...DOMAIN, services: ['sts'] } }), 'domain'],
    ['a goal that is the bucket', candidate({ goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: object(BUCKET) } }), 'goal'],
    ['a goal that is a principal', candidate({ goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: principal(OBJECT) } }), 'goal'],
    ['another goal', candidate({ goal: { kind: 'action-on-resource', action: 's3:PutObject', resource: object(OBJECT) } }), 'goal'],
  ])('says %s', (_name, what, codes) => {
    const input = historyCase(c, evaluator);
    expect(bind(what, input)).toEqual([codes, codes === '' ? 'VERIFIED VALIDATED' : 'VERIFIED UNKNOWN']);
    if (codes === '') return;
    const clean = bindPath(about(candidate(), input));
    const d = canonicalDigest(what);
    expect(bind(what, input, clean.ok ? { ...clean.value, candidateDigest: d.ok ? d.value : '' } : null)[1]).toBe('FAILED UNKNOWN');
  });

  it('has the account of the bucket in its domain', () => {
    const input = historyCase({ ...c, requests: { r1: { resourceAccountId: MEMBER2 } } }, evaluator);
    expect(bind(candidate(), input)).toEqual(['domain', 'VERIFIED UNKNOWN']);
    expect(bind(candidate({ domain: { ...DOMAIN, accountIds: [MEMBER, MEMBER2] } }), input)[0]).toBe('');
  });

  it('takes no object where a step is about a role', () => {
    const input = historyCase({ begins: held }, evaluator);
    const what = candidate({ goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: object(TARGET) }, domain: { ...DOMAIN, services: ['sts'] } }, { family: 'assume-role', target: object(TARGET), parameters: [{ name: 'RoleSessionName', value: 'session-s2' }] });
    expect(bind(what, input)).toEqual(['target,goal', 'VERIFIED UNKNOWN']);
  });
});
