// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A step that reads an object which a key of AWS KMS encrypts: the permission
 * on the key has a request and a position of its own, made by Amazon S3 for
 * the same caller. The engine and each verifier are asked alone. Synthetic
 * evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { SESSION_CAPABILITY, type CandidatePath, type DeclaredKeyDomain, type HistoryClassification, type InitialSession } from '../../src/domain/index.js';
import { bindPath, classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyPathBinding } from '../../src/verification/index.js';
import { MEMBER, MEMBER2 } from '../validation/world.js';
import { BUCKET, ENCRYPTED, KEY, OBJECT, historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { FROM_SUBNET, NO_ROUTE, network, type Network } from './network-world.js';
import { CALLER, assumed, doc, environment } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
const held: InitialSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
const GET = { Effect: 'Allow', Action: 's3:GetObject', Resource: `${BUCKET}/*` };
const USE = { Effect: 'Allow', Action: 'kms:Decrypt', Resource: KEY };
/** What AWS writes for a new key: the account decides with its own policies. */
const ACCOUNT = { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' };
const PART = 'r1.decrypt';
const CONTEXT = 'kms:EncryptionContext:aws:s3:arn';
const reading = (key: object = doc(ACCOUNT), own: object = doc(GET, USE)): HistoryCase => ({ begins: held, reads: { own, key, step: { encryption: ENCRYPTED } } });
const base = reading();
const asks = (part: NonNullable<HistoryCase['requests']>[string], read?: NonNullable<HistoryCase['requests']>[string]): HistoryCase => ({ ...base, requests: { [PART]: part, ...(read === undefined ? {} : { r1: read }) } });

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
const reasons = (claim: HistoryClassification): string[] => claim.positions.flatMap((p) => p.reasons.map((r) => `${p.stepId} ${r.code}: ${r.source}`));
const borrowed = async (from: HistoryCase, to: HistoryCase) => {
  const [donor, own] = [await classify(from), await classify(to)];
  return verify({ ...structuredClone(donor.claim), binding: own.claim.binding }, own.input);
};
const VALIDATED = ['VERIFIED', 'VALIDATED', null];

describe('the permission on the key', () => {
  it('has a position of its own, after that of the step', async () => {
    const { input, claim } = await classify(base);
    expect(claim.positions.map((p) => [p.stepId, p.kind])).toEqual([['s2', 'assume-role'], ['r1', 'read-object'], [PART, 'part']]);
    expect((await verify(claim, input)).outcome).toBe('VALIDATED');
    // A claim that leaves it out is not one about this history.
    expect((await verify({ ...claim, positions: claim.positions.slice(0, 2), cells: 2 }, input)).status).toBe('FAILED');
  });

  it.each<[string, HistoryCase, unknown[]]>([
    ['the key names the role', reading(doc({ ...ACCOUNT, Principal: { AWS: `arn:aws:iam::${MEMBER}:role/target` } }), doc(GET)), VALIDATED],
    ['no policy of the caller allows it', reading(undefined, doc(GET)), ['VERIFIED', 'REJECTED', PART]],
    ['the key allows somebody else', reading(doc({ ...ACCOUNT, Principal: { AWS: CALLER } })), ['VERIFIED', 'REJECTED', PART]],
    ['the object is denied, and the key is not', reading(undefined, doc(USE)), ['VERIFIED', 'REJECTED', 'r1']],
    ['the policy asks for Amazon S3', reading(doc({ ...ACCOUNT, Condition: { StringEquals: { 'kms:ViaService': 's3.eu-west-1.amazonaws.com' } } })), VALIDATED],
    ['it has no request', asks(null), ['VERIFIED', 'UNKNOWN', null]],
    ['a grant may be there', { ...reading(undefined, doc(GET)), requests: { [PART]: { keyGrants: undefined } } }, ['VERIFIED', 'UNKNOWN', null]],
  ])('when %s', async (_name, c, expected) => {
    expect(await outcome(c)).toEqual(expected);
  });

  it('is asked with the encryption context of the object or of its bucket', async () => {
    const key = (arn: string): HistoryCase => reading(doc({ ...ACCOUNT, Condition: { StringEquals: { [CONTEXT]: arn } } }));
    for (const arn of [OBJECT, BUCKET]) expect(await outcome({ ...key(arn), requests: { [PART]: { declaredContext: [assumed(CONTEXT, arn)] } } })).toEqual(VALIDATED);
    expect(await outcome({ ...key(OBJECT), requests: { [PART]: { declaredContext: [assumed(CONTEXT, BUCKET)] } } })).toEqual(['VERIFIED', 'REJECTED', PART]);
    const either: DeclaredKeyDomain = { key: CONTEXT, valued: 'single', values: [OBJECT, BUCKET], absent: false, empty: false, assumptionId: 'bucket-key-or-not' };
    expect(await outcome({ ...key(OBJECT), domains: { [PART]: [either] } })).toEqual(['VERIFIED', 'CONDITIONAL', PART]);
    const wrong = 'the encryption context is not that of the object or of its bucket';
    const others: HistoryCase[] = [
      ...[assumed(CONTEXT, `${BUCKET}/other`), assumed(CONTEXT, null), assumed(CONTEXT, [OBJECT]), { ...assumed(CONTEXT, OBJECT), justification: environment(CONTEXT).justification }].map((d) => ({ ...base, requests: { [PART]: { declaredContext: [d] } } })),
      ...[{ ...either, values: [OBJECT, `${BUCKET}/other`] }, { ...either, absent: true }, { ...either, valued: 'multi' as const, empty: true }].map((d) => ({ ...base, domains: { [PART]: [d] } })),
    ];
    for (const c of others) {
      expect(reasons((await classify(c)).claim), JSON.stringify([c.requests, c.domains])).toEqual([`${PART} request-mismatch: ${wrong}`]);
      const f = await borrowed(base, c);
      expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the request is not the act of the step']);
    }
  });

  it.each<[string, HistoryCase, string, string]>([
    ['the caller itself', asks({ network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' } }), 'the call with the key is not said to be made by Amazon S3', 'the request is not the act of the step'],
    ['another key', asks({ resourceArn: KEY.replace('1234abcd', 'ffffabcd') }), 'the resource is not the target of the step', 'the request is not the act of the step'],
    ['another call', asks({ action: 'kms:Encrypt' }), 'the action is not that of the step', 'the request is not the act of the step'],
    ['another session policy', asks({ sessionPolicy: { state: 'none', assumptionId: 'other' } }), 'the session policy or the network is not that of the other request of the step', 'the requests of the step are not about one call'],
    ['another age of the credentials', asks({ declaredContext: [assumed('aws:TokenIssueTime', '2026-01-01T00:00:00Z')] }, { declaredContext: [assumed('aws:TokenIssueTime', '2026-01-02T00:00:00Z')] }), 'aws:tokenissuetime is not declared as in the other request of the step', 'the credentials are not issued when the step gives them'],
  ])('is not one of %s', async (_name, c, why, detail) => {
    const { claim, input } = await classify(c);
    expect(reasons(claim)).toEqual([`${PART} request-mismatch: ${why}`]);
    expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
    const f = await borrowed(base, c);
    expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', detail]);
  });

  it('comes to AWS KMS in its own way: the two requests can differ in it', async () => {
    const [mine, its] = [assumed('aws:UserAgent', 'aws-cli/2.0'), assumed('aws:UserAgent', 'another')];
    expect(await outcome(asks({ declaredContext: [mine] }, { declaredContext: [its] }))).toEqual(VALIDATED);
    const endpoint = { state: 'via-vpc-endpoint', assumptionId: 'our-endpoint', endpointId: 'vpce-0a1b', policy: JSON.stringify(doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' })) } as const;
    expect(await outcome(asks({}, { network: endpoint }))).toEqual(VALIDATED);
  });

  it('is asked for only when the object is read over TLS', async () => {
    const TLS = 'aws:SecureTransport';
    const read = (...declaredContext: ReturnType<typeof assumed>[]): HistoryCase => asks({}, { declaredContext });
    const range = (...values: string[]): HistoryCase => ({ ...base, domains: { r1: [{ key: TLS, valued: 'single', values, absent: false, empty: false, assumptionId: 'one-of-these' }] } });
    expect(await outcome(read(assumed(TLS, 'true')))).toEqual(VALIDATED);
    for (const c of [read(assumed(TLS, 'false')), read(environment(TLS)), range('true'), range('true', 'false')]) {
      const { claim, input } = await classify(c);
      expect(reasons(claim)).toEqual([expect.stringMatching(/^r1 request-mismatch: /u)]);
      expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
      const f = await borrowed(base, c);
      expect([f.status, f.positions.find((p) => p.stepId === 'r1')?.detail]).toEqual(['FAILED', 'the request is not the act of the step']);
    }
    // An object that no key of AWS KMS encrypts can be read without it.
    expect(await outcome({ begins: held, last: null, reads: {}, inline: { ask: doc(GET) }, requests: { r1: { declaredContext: [assumed(TLS, 'false')] } } })).toEqual(VALIDATED);
  });

  it('keeps the source address of a request to a public endpoint', async () => {
    const at = (key: string, ip: string | null) => assumed(key, ip);
    const [here, there] = ['198.51.100.7', '203.0.113.7'];
    const from = (cidr: string): object => doc({ ...ACCOUNT, Condition: { IpAddress: { 'aws:SourceIp': cidr } } });
    const c = (part: ReturnType<typeof at>[], read: ReturnType<typeof at>[], key: object = from('198.51.100.0/24'), own?: object): HistoryCase => ({ ...reading(key, own), requests: { [PART]: { declaredContext: part }, r1: { declaredContext: read } } });
    const same = at('aws:SourceIp', here);
    expect(await outcome(c([same], [same]))).toEqual(VALIDATED);
    expect(await outcome(c([same], [same], from('203.0.113.0/24')))).toEqual(['VERIFIED', 'REJECTED', PART]);
    const varies = environment('aws:SourceIp');
    const range: DeclaredKeyDomain = { key: 'aws:SourceIp', valued: 'single', values: [here], absent: false, empty: false, assumptionId: 'one-of-these' };
    const why = 'the source address is not that of the request before it';
    for (const other of [
      c([at('aws:SourceIp', there)], [same]),
      c([at('aws:SourceIp', null)], [same]),
      c([at('aws:SourceIp', null)], []),
      c([varies], [varies]),
      ...[{ ...same, justification: varies.justification }].map((d) => c([d], [d])),
      { ...c([], [same]), domains: { [PART]: [range] } },
      { ...c([], []), domains: { [PART]: [{ ...range, absent: true }] } },
    ]) {
      expect(reasons((await classify(other)).claim), JSON.stringify([other.requests, other.domains])).toEqual([`${PART} request-mismatch: ${why}`]);
      const f = await borrowed(base, other);
      expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the requests of the step are not about one call']);
    }
    expect(await outcome({ ...c([], []), domains: { [PART]: [range], r1: [range] } })).toEqual(VALIDATED);
    // After a request through an endpoint nothing is known of it.
    const endpoint = { state: 'via-vpc-endpoint', assumptionId: 'our-endpoint', endpointId: 'vpce-0a1b', policy: JSON.stringify(doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' })) } as const;
    expect(await outcome({ ...c([same], []), requests: { [PART]: { declaredContext: [same] }, r1: { network: endpoint } } })).toEqual(VALIDATED);
    expect(await outcome({ ...base, requests: { [PART]: { declaredContext: [at('aws:SourceIp', null)] }, r1: { network: endpoint } } })).toEqual(VALIDATED);
  });

  it('keeps it too after a request from a subnet, whose way the evidence gives', async () => {
    const same = assumed('aws:SourceIp', '198.51.100.7');
    const c = (net: Network, part: (typeof same)[], read: (typeof same)[]): HistoryCase => ({ ...base, reads: { ...base.reads, from: network({ policy: doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }), ...net }) }, requests: { [PART]: { declaredContext: part }, r1: { network: FROM_SUBNET, declaredContext: read } } });
    expect(await outcome(c({}, [], []))).toEqual(VALIDATED);
    expect(await outcome(c({ table: NO_ROUTE }, [same], [same]))).toEqual(VALIDATED);
    // After one through an endpoint nothing is known of it, and it may be absent.
    expect(await outcome(c({}, [assumed('aws:SourceIp', null)], []))).toEqual(VALIDATED);
    expect(await outcome(c({}, [same], []))).toEqual(VALIDATED);
    const without = c({ table: NO_ROUTE }, [assumed('aws:SourceIp', null)], []);
    for (const other of [without, c({ table: NO_ROUTE }, [assumed('aws:SourceIp', '203.0.113.7')], [same])]) {
      const { input, claim } = await classify(other);
      expect(reasons(claim)).toEqual([`${PART} request-mismatch: the source address is not that of the request before it`]);
      const donor = await classify(c({ table: NO_ROUTE }, [], []));
      const f = await verify({ ...structuredClone(donor.claim), binding: claim.binding }, input);
      expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the requests of the step are not about one call']);
    }
  });

  it('is in the region of the subnet that the reading leaves', async () => {
    const everything = doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' });
    const elsewhere = KEY.replace('eu-west-1', 'us-east-1');
    for (const net of [{ policy: everything }, { policy: everything, table: NO_ROUTE }]) {
      const c = (keyArn: string): HistoryCase => ({
        ...base,
        reads: { own: doc(GET, { ...USE, Resource: '*' }), key: doc(ACCOUNT), step: { encryption: { ...ENCRYPTED, keyArn } }, from: [...network(net), { arn: elsewhere, type: 'key', account: MEMBER, policy: doc(ACCOUNT) }] },
        requests: { r1: { network: FROM_SUBNET } },
      });
      expect(await outcome(c(KEY))).toEqual(VALIDATED);
      expect(reasons((await classify(c(elsewhere))).claim)).toEqual(['r1 request-mismatch: the region of the subnet is not that of the step']);
      const f = await borrowed({ ...c(elsewhere), requests: {} }, c(elsewhere));
      expect([f.status, f.positions.find((p) => p.stepId === 'r1')?.detail]).toEqual(['FAILED', 'the request is not the act of the step']);
    }
  });

  it('follows a request that the caller makes, and at one time', async () => {
    const mismatch = async (c: HistoryCase, why: string): Promise<void> => {
      expect(reasons((await classify(c)).claim), JSON.stringify([c.requests, c.domains])).toEqual([`${PART} request-mismatch: ${why}`]);
      const f = await borrowed(base, c);
      expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the requests of the step are not about one call']);
    };
    const served = 'the request before it is said to come from a service';
    for (const d of [assumed('aws:ViaAWSService', 'true'), environment('aws:ViaAWSService'), assumed('aws:CalledViaFirst', 'athena.amazonaws.com'), assumed('aws:CalledVia', ['athena.amazonaws.com'])]) await mismatch(asks({}, { declaredContext: [d] }), served);
    await mismatch({ ...base, domains: { r1: [{ key: 'aws:CalledViaLast', valued: 'single', values: ['athena.amazonaws.com'], absent: true, empty: false, assumptionId: 'one-of-these' }] } }, served);
    expect(await outcome(asks({}, { declaredContext: [assumed('aws:ViaAWSService', 'false'), assumed('aws:CalledVia', null)] }))).toEqual(VALIDATED);
    // The time has two names.
    const [date, epoch] = [assumed('aws:CurrentTime', '2026-12-01T00:00:00Z'), assumed('aws:EpochTime', '1')];
    await mismatch(asks({ declaredContext: [date] }, { declaredContext: [epoch] }), 'aws:currenttime is not declared as in the other request of the step');
    expect(await outcome(asks({ declaredContext: [date] }, { declaredContext: [date] }))).toEqual(VALIDATED);
  });

  it('is not one of a step that names no key', async () => {
    const plain = historyCase({ begins: held, reads: { own: doc(GET) } }, evaluator);
    const { requests } = historyCase(base, evaluator);
    const r = await classifyHistory({ ...plain, requests });
    expect(r.ok ? [] : r.issues).toEqual([`requests: the history has no step ${PART}`]);
  });
});

describe('a candidate that reads the object', () => {
  const c: HistoryCase = { ...base, last: null, inline: { get: doc(GET, USE) } };
  const SAID = ['no-endpoint', 'no-session-policy', 'no-acls', 'read-from-s3', 'no-grants', ENCRYPTED.assumptionId];
  const DOMAIN = { accountIds: [MEMBER], regions: ['eu-west-1'], services: ['s3', 'kms'] };
  const object = { kind: 'resource' as const, arn: OBJECT };
  const candidate = (over: Partial<CandidatePath> = {}, parameters: readonly object[] = [{ name: 'KmsKeyArn', value: KEY }]): unknown => ({
    candidateId: 'reads-an-object',
    initialState: { foothold: { kind: 'principal', arn: CALLER }, capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }] },
    goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: object },
    transitions: [{ step: 1, family: 's3-get-object', actor: { kind: 'principal', arn: CALLER }, target: object, parameters }],
    controlledParameters: [],
    assumptions: SAID.map((assumptionId) => ({ assumptionId, statement: 'declared by the test' })),
    domain: DOMAIN,
    bounds: { maxSteps: 2, maxBranches: 1, maxEvaluations: 1 },
    ...over,
  });
  const bind = (what: unknown, input: HistoryInput): [string, string] => {
    const about = { candidate: what, history: input.history, suppliedHistory: { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const, startOverlay: { overlayDigest: input.m1.overlay.overlayDigest, parent: null, generation: 0 }, snapshot: input.snapshot, requests: input.requests, documents: input.documents };
    const b = bindPath(about);
    if (!b.ok) throw new Error(b.issues.join('; '));
    const v = verifyPathBinding({ ...about, binding: b.value, seedOverlayDigest: input.m1.overlay.overlayDigest, classified: { outcome: 'VALIDATED', dependsOn: null } });
    return [[...new Set(b.value.issues.map((i) => i.code))].join(), `${v.verificationStatus} ${v.outcome}`];
  };
  const without = (id: string): unknown => candidate({ assumptions: SAID.filter((x) => x !== id).map((assumptionId) => ({ assumptionId, statement: 'declared by the test' })) });

  it.each<[string, unknown, string]>([
    ['the path of the history', candidate(), ''],
    ['no key', candidate({}, []), 'parameter'],
    ['another key', candidate({}, [{ name: 'KmsKeyArn', value: KEY.replace('1234abcd', 'ffffabcd') }]), 'parameter'],
    ['no word of the encryption', without(ENCRYPTED.assumptionId), 'assumption'],
    ['no word of the grants', without('no-grants'), 'assumption'],
    ['no word of who calls', without('read-from-s3'), 'assumption'],
    ['a domain without AWS KMS', candidate({ domain: { ...DOMAIN, services: ['s3'] } }), 'domain'],
    ['a domain without the region of the key', candidate({ domain: { ...DOMAIN, regions: ['us-east-1'] } }), 'domain'],
  ])('says %s', (_name, what, codes) => {
    expect(bind(what, historyCase(c, evaluator))).toEqual([codes, codes === '' ? 'VERIFIED VALIDATED' : 'VERIFIED UNKNOWN']);
  });

  it('has the account of the key in its domain, and a request for it', () => {
    const elsewhere = { ...ENCRYPTED, keyArn: KEY.replace(MEMBER, MEMBER2) };
    const input = historyCase({ ...c, reads: { ...c.reads, step: { encryption: elsewhere } } }, evaluator);
    const what = (accountIds: string[]): unknown => candidate({ domain: { ...DOMAIN, accountIds } }, [{ name: 'KmsKeyArn', value: elsewhere.keyArn }]);
    expect(bind(what([MEMBER]), input)[0]).toBe('domain');
    expect(bind(what([MEMBER, MEMBER2]), input)[0]).toBe('');
    expect(bind(candidate(), historyCase({ ...c, requests: { [PART]: null } }, evaluator))).toEqual(['request', 'VERIFIED UNKNOWN']);
  });
});
