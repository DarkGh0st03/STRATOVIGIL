// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * One declared path of several steps from a file to a report (M4d, M5),
 * through the command line: what is published for it, what `verify` obtains
 * again and what a reader sees. Synthetic evidence, real evaluator.
 */
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { runCli } from '../../src/application/cli.js';
import { classify } from '../../src/application/classify.js';
import { classifyPath } from '../../src/application/classify-path.js';
import { suppliedHistoryOf } from '../../src/application/classification-use.js';
import { exposePath } from '../../src/application/path-exposure.js';
import { classificationCheckConfiguration } from '../../src/application/classification-record-binding.js';
import { resultView } from '../../src/application/result-view.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { ClassificationRunManifest, LAUNCHED_SESSION_NAME, LONG_TERM_CAPABILITY, OperationRecord, PATH_SPEC_LIMITS, PATH_SPEC_SCHEMA, REQUEST_SPEC_SCHEMA, RESULT_VIEW_TEXTS, SESSION_CAPABILITY, STATE_FRESHNESS_POLICY_SCHEMA, Snapshot, UNCERTAINTY_LIMITS, type CanonicalRef, type ResultView } from '../../src/domain/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { A1 } from '../evidence/helpers.js';
import { BOUNDARY_ARN, M1_EVIDENCE, POLICY_ARN } from '../validation/operation-world.js';
import { thenReads } from '../benchmark/path-world.js';
import { MEMBER } from '../validation/world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { SCRATCH, groupRun, ingested, printed, saved, tree, worldRun, type At, type Json } from './classify-world.js';
import { requireBuild, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});

const SET = 'sts:SetSourceIdentity';
interface Ran {
  readonly code: number;
  readonly out: Json;
  readonly error: string;
}
async function run(...args: readonly string[]): Promise<Ran> {
  const out: string[] = [];
  const error: string[] = [];
  const code = await runCli(args, { out: (l) => { out.push(l); }, error: (l) => { error.push(l); } });
  const text = out.join('\n');
  return { code, out: text.startsWith('{') ? (JSON.parse(text) as Json) : {}, error: error.join('\n') };
}

const principal = (arn: string) => ({ kind: 'principal', arn });
const named = (account: string) => (name: string): string => `arn:aws:iam::${account}:${name}`;
/** A path as its caller writes it: every step said by the candidate and by the history, each with its request. */
interface Move {
  readonly id: string;
  readonly from: string;
  readonly to: string;
  readonly operation?: string;
  readonly family?: string;
  readonly parameters?: Readonly<Record<string, string>>;
  /** The session that asks, when it is one. */
  readonly session?: string;
}
const actionOf = (m: Move): string => m.operation ?? 'sts:AssumeRole';
function pathSpec(account: string, start: string, moves: readonly Move[], over: Json = {}): Json {
  const last = moves.at(-1) as Move;
  return {
    schema: PATH_SPEC_SCHEMA,
    historyId: 'h-1',
    candidate: {
      candidateId: 'declared-1',
      initialState: { foothold: principal(start), capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
      goal: { kind: 'action-on-resource', action: actionOf(last), resource: principal(last.to) },
      transitions: moves.map((m, i) => ({
        step: i + 1,
        family: m.family ?? 'assume-role',
        actor: principal(m.from),
        target: principal(m.to),
        parameters: m.operation === undefined ? [{ name: 'RoleSessionName', value: `session-${m.id}` }] : Object.entries(m.parameters ?? {}).map(([name, value]) => ({ name, value })),
      })),
      controlledParameters: [],
      assumptions: [{ assumptionId: 'no-endpoint', statement: 'nothing else is on the network' }, { assumptionId: 'no-session-policy', statement: 'declared by the test' }],
      domain: { accountIds: [account], regions: [], services: [...new Set(moves.map((m) => actionOf(m).split(':')[0]))] },
      bounds: { maxSteps: 4, maxBranches: 1, maxEvaluations: 8 },
    },
    start,
    steps: moves.map((m) =>
      m.operation === undefined
        ? { kind: 'assume-role', stepId: m.id, roleArn: m.to, sessionName: `session-${m.id}`, sourceIdentity: null, sessionTags: [], transitiveTagKeys: [], sessionPolicy: false }
        : { kind: 'operation', stepId: m.id, operation: m.operation, targetArn: m.to, parameters: m.parameters ?? {} },
    ),
    requests: moves.map((m) => ({
      stepId: m.id,
      spec: { schema: REQUEST_SPEC_SCHEMA, requestId: `req-${m.id}`, principalArn: m.session ?? m.from, action: actionOf(m), resourceArn: m.to, resourceAccountId: account, sessionPolicy: m.session !== undefined ? { state: 'none', assumptionId: 'no-session-policy' } : { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [] },
      domains: [],
    })),
    ...over,
  };
}

const of = named(MEMBER);
const [APP, OTHER, STRONG, NAMED, MARKED, UNMARKED] = [of('role/app'), of('role/other'), of('role/strong'), of('role/named'), of('role/marked'), of('role/unmarked')];
const [LAUNCHER, WORKER, CLOSED] = [of('role/launcher'), of('role/worker'), of('role/closed')];
const SESSION = `arn:aws:sts::${MEMBER}:assumed-role/target/session-s1`;
const [KEY, CLOSED_KEY] = ['1234abcd', '5678abcd'].map((id) => `arn:aws:kms:eu-west-1:${MEMBER}:key/${id}`) as [string, string];
/** A user allowed by its one group assumes a role, and the session of that role assumes another. */
const CHAIN: readonly Move[] = [{ id: 's1', from: BOB, to: TARGET }, { id: 's2', from: TARGET, to: APP, session: SESSION }];
const inA1 = named(A1);
const change = (operation: string, family: string, parameters: Readonly<Record<string, string>> = {}): readonly Move[] => [{ id: 'o1', from: inA1('user/bob'), to: inA1('role/app'), operation, family, parameters }];
const DETACH = change('iam:DetachRolePolicy', 'modify-iam-policy', { PolicyArn: POLICY_ARN });

let groups: { readonly fixture: string; readonly config: string };
let at: At;
let operations: At;
let operationsFixture: string;
beforeAll(async () => {
  requireBuild();
  ({ groups } = await groupRun());
  const role = (arn: string, uniqueId: string, inline: Readonly<Record<string, object>>, condition?: object) => ({ arn, type: 'role' as const, uniqueId, trust: doc(trusts(condition)), inline, boundary: null });
  at = await worldRun({
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      role(TARGET, 'AROATARGETTARGETTAR1', { ask: doc(allow(undefined, { Resource: [APP, STRONG, NAMED] }), allow(undefined, { Action: ['sts:AssumeRole', SET], Resource: [MARKED, UNMARKED] }), deny(undefined, { Resource: OTHER }), allow(undefined, { Action: 's3:GetObject', Resource: 'arn:aws:s3:::data-1/open/*' }), allow(undefined, { Action: 'kms:Decrypt', Resource: KEY })) }),
      role(APP, 'AROAAPPAPPAPPAPPAPP1', {}),
      role(OTHER, 'AROAOTHEROTHEROTHER1', {}),
      role(STRONG, 'AROASTRONGSTRONGSTR1', {}, { StringEquals: { 'aws:UserAgent': 'console' } }),
      { ...role(MARKED, 'AROAMARKEDMARKEDMAR1', {}), trust: doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: ['sts:AssumeRole', SET] }) },
      role(UNMARKED, 'AROAUNMARKEDUNMARKE1', {}),
      role(NAMED, 'AROANAMEDNAMEDNAMED1', {}, { StringEquals: { 'sts:ExternalId': 'x-1' } }),
      role(LAUNCHER, 'AROALAUNCHERLAUNCHE1', { ask: doc(allow(undefined, { Action: 'iam:PassRole', Resource: [WORKER, CLOSED] }), allow(undefined, { Action: 'ec2:RunInstances', Resource: '*' })) }),
      { ...role(WORKER, 'AROAWORKERWORKERWOR1', { ask: doc(allow(undefined, { Resource: APP })) }), trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) },
      role(CLOSED, 'AROACLOSEDCLOSEDCLO1', { ask: doc(allow(undefined, { Resource: APP })) }),
    ],
    resources: [
      { arn: 'arn:aws:s3:::data-1', type: 'bucket', account: MEMBER, region: null, policy: null },
      { arn: KEY, type: 'key', account: MEMBER, policy: doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' }) },
      { arn: CLOSED_KEY, type: 'key', account: MEMBER, policy: doc({ Effect: 'Allow', Principal: { AWS: BOB }, Action: 'kms:*', Resource: '*' }) },
    ],
  });
  operationsFixture = SCRATCH.fresh('operations');
  mkdirSync(operationsFixture);
  writeFileSync(path.join(operationsFixture, 'bundle.json'), M1_EVIDENCE.bundleBytes);
  for (const [file, bytes] of M1_EVIDENCE.documents) writeFileSync(path.join(operationsFixture, file), bytes);
  writeFileSync(path.join(operationsFixture, 'ingest-config.json'), JSON.stringify(M1_EVIDENCE.config));
  operations = await ingested(operationsFixture);
});
const classified = (where: At, spec: unknown, given: typeof groups | null = where === at ? groups : null): Promise<CommandOutcome> => classifyPath({ ...where, path: saved('path.json', spec), groups: given, evaluatorFactory: workerFactory });
const verified = async (where: At, runId: unknown): Promise<Json> => printed(await verifyRun({ workspace: where.workspace, run: runId as string, evaluatorFactory: workerFactory }));
const viewed = async (where: At, runId: unknown, verification: unknown = null): Promise<ResultView> => {
  const store = await FsArtifactStore.openReadOnly(where.workspace);
  try {
    return await resultView({ store, run: runId as string, verification: verification as string | null });
  } finally {
    await store.dispose();
  }
};
/** The issues of a refusal, and that nothing was published by it. */
const refusal = async (where: At, spec: unknown): Promise<string[]> => {
  const o = await classified(where, spec);
  if (o.kind === 'published') throw new Error('published');
  return o.issues.map((i) => `${o.stage}: ${(i as { code: string }).code}`);
};
const candidateOf = (spec: Json): Json => spec['candidate'] as Json;

describe('one declared path of several steps', () => {
  it('has the outcome of the requests of its steps, which verify obtains again', async () => {
    const r = printed(await classified(at, pathSpec(MEMBER, BOB, CHAIN)));
    expect(r).toMatchObject({ command: 'classify-path', candidate: 'declared-1', steps: 2, groupEvidence: true, bound: true, differences: [], outcome: 'VALIDATED', dependsOn: null, authorization: 'not-established' });
    const v = await verified(at, r['runId']);
    expect(v).toMatchObject({ kind: 'path', verificationStatus: 'VERIFIED', outcome: 'VALIDATED', failed: [], inconclusive: [] });
    const view = await viewed(at, r['runId'], v['runId']);
    expect(view.outcome.exposed).toEqual({ label: 'VALIDATED', provisional: false, blocker: null });
    expect(view.subject).toMatchObject({ kind: 'declared-path', ids: [{ role: 'candidate', id: 'declared-1' }, { role: 'history', id: 'h-1' }, { role: 'request', id: 'req-s1' }, { role: 'request', id: 'req-s2' }] });
    expect(view.scope.statement).toBe(RESULT_VIEW_TEXTS.declaredPathScope);
    expect(view.uncertainty.filter((u) => u.bearing === 'blocks')).toEqual([]);
    expect(view.assumptions.map((a) => a.assumptionId)).toEqual(expect.arrayContaining(['no-endpoint', 'no-session-policy']));
    expect(JSON.stringify(view)).toContain('nothing else is on the network');
    const met = (id: string, kind: string): unknown => ({ id, kind, status: 'satisfied' });
    expect(view.transitions.map((t) => t.preconditions)).toEqual(Array(2).fill([met('request-is-of-the-principal-of-the-step', 'state'), met('role-exists', 'state'), met('authorization', 'iam-decision'), { id: 'call-succeeds', kind: 'operation', status: 'unknown' }]));
    // No step of this path changes a policy.
    expect(new Set(view.transitions.flatMap((t) => [t.stateBefore, t.stateAfter])).size).toBe(1);
    // Without a record that counts, no label of the model is shown.
    const unverified = await viewed(at, r['runId']);
    expect(unverified.outcome.exposed.label).toBe('UNKNOWN');
    expect(new Set(unverified.transitions.flatMap((t) => t.preconditions.map((c) => c.status)))).toEqual(new Set(['unknown']));
  });

  it('is refuted by the step that is denied', async () => {
    const r = printed(await classified(at, pathSpec(MEMBER, BOB, [CHAIN[0] as Move, { id: 's2', from: TARGET, to: OTHER, session: SESSION }])));
    expect([r['bound'], r['outcome']]).toEqual([true, 'REJECTED']);
    const v = await verified(at, r['runId']);
    expect(v['outcome']).toBe('REJECTED');
    const view = await viewed(at, r['runId'], v['runId']);
    expect(view.outcome.exposed.label).toBe('REJECTED');
    expect(view.scope.limitations).toContain(RESULT_VIEW_TEXTS.refutationScope);
    expect(view.transitions.map((t) => t.preconditions.find((c) => c.id === 'authorization')?.status)).toEqual(['satisfied', 'not-satisfied']);
  });

  it('is UNKNOWN when the candidate is about another path, and says where they differ', async () => {
    const spec = pathSpec(MEMBER, BOB, CHAIN);
    (candidateOf(spec)['transitions'] as Json[])[1] = { ...(candidateOf(spec)['transitions'] as Json[])[1], parameters: [{ name: 'RoleSessionName', value: 'a-secret-name' }] };
    const r = printed(await classified(at, spec));
    expect([r['bound'], r['outcome'], r['differences']]).toEqual([false, 'UNKNOWN', [{ code: 'parameter', stepId: 's2', subject: 'RoleSessionName' }]]);
    const v = await verified(at, r['runId']);
    expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'UNKNOWN']);
    const view = await viewed(at, r['runId'], v['runId']);
    expect(view.outcome).toMatchObject({ exposed: { label: 'UNKNOWN' }, verificationStatus: 'VERIFIED', notBound: [] });
    expect(view.uncertainty.filter((u) => u.bearing === 'blocks')).toEqual([{ class: 'input-mismatch', code: 'path-parameter', stage: 'path', stepId: 's2', bearing: 'blocks', subject: 'RoleSessionName', source: 'the candidate, the history and its requests' }]);
    expect(JSON.stringify(view)).not.toContain('a-secret-name');
  });

  /** The chain that ends at another role, with what the request of its last step declares. */
  const ending = (to: string, declared: Json): Json => {
    const spec = pathSpec(MEMBER, BOB, [CHAIN[0] as Move, { id: 's2', from: TARGET, to, session: SESSION }]);
    const last = (spec['requests'] as Json[])[1] as Json;
    Object.assign(last, { domains: declared['domains'] ?? [], spec: { ...(last['spec'] as Json), declaredContext: declared['context'] ?? [] } });
    return spec;
  };
  const domain = (key: string, values: readonly string[]): Json => ({ key, valued: 'single', absent: false, empty: false, values, assumptionId: 'no-endpoint' });

  it('depends on the one key that decides, from the command to the view', async () => {
    const key = 'aws:UserAgent';
    const context = [{ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'agent', scope: 'per-request' } }];
    const r = printed(await classified(at, ending(STRONG, { context, domains: [domain(key, ['console', 'other'])] })));
    expect([r['bound'], r['outcome'], r['dependsOn']]).toEqual([true, 'CONDITIONAL', key.toLowerCase()]);
    const v = await verified(at, r['runId']);
    expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'CONDITIONAL']);
    expect((await viewed(at, r['runId'], v['runId'])).outcome.exposed.label).toBe('CONDITIONAL');
  });

  it('is UNKNOWN when a request gives an external identifier the path does not name', async () => {
    const key = 'sts:ExternalId';
    const declared = (value: Json): Json => ({ context: [{ key, value, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
    for (const form of [{ domains: [domain(key, ['x-1'])] }, declared({ state: 'present', value: 'x-1' }), declared({ state: 'present', value: ['x-1'] })]) {
      const r = printed(await classified(at, ending(NAMED, form)));
      expect([r['bound'], r['outcome'], r['differences']]).toEqual([false, 'UNKNOWN', [{ code: 'parameter', stepId: 's2', subject: 'ExternalId' }]]);
      expect((await verified(at, r['runId']))['outcome']).toBe('UNKNOWN');
    }
    const without = printed(await classified(at, ending(NAMED, declared({ state: 'known-absent' }))));
    expect([without['bound'], without['outcome'], (await verified(at, without['runId']))['outcome']]).toEqual([true, 'REJECTED', 'REJECTED']);
  });

  it('is about the present role of a name, not an earlier one', async () => {
    const r = printed(await classified(operations, pathSpec(A1, inA1('user/bob'), [{ id: 's1', from: inA1('user/bob'), to: inA1('role/twin') }])));
    expect([r['bound'], r['differences']]).toEqual([true, []]);
  });

  it('is UNKNOWN when it does not start with a user', async () => {
    const r = printed(await classified(at, pathSpec(MEMBER, TARGET, [{ id: 's1', from: TARGET, to: APP }])));
    expect(r['outcome']).toBe('UNKNOWN');
  });

  it('with a source identity asks for the permission to set it as well', async () => {
    const spec = (to: string, beside: boolean, value = 'carol'): Json => {
      const s = pathSpec(MEMBER, BOB, [CHAIN[0] as Move, { id: 's2', from: TARGET, to, session: SESSION }]);
      const [first, last] = s['steps'] as [Json, Json];
      const requests = s['requests'] as Json[];
      const own = requests[1] as { spec: Json };
      const candidate = candidateOf(s);
      const [one, two] = candidate['transitions'] as [Json, Json];
      const part = { stepId: 's2.set-source-identity', spec: { ...own.spec, requestId: 'req-part', action: SET }, domains: [] };
      return { ...s, steps: [first, { ...last, sourceIdentity: value }], requests: beside ? [...requests, part] : requests, candidate: { ...candidate, transitions: [one, { ...two, parameters: [{ name: 'RoleSessionName', value: 'session-s2' }, { name: 'SourceIdentity', value: 'carol' }] }] } };
    };
    const outcome = async (s: Json): Promise<Json> => {
      const r = printed(await classified(at, s));
      expect(await verified(at, r['runId'])).toMatchObject({ verificationStatus: 'VERIFIED', outcome: r['outcome'] });
      return r;
    };
    const both = await outcome(spec(MARKED, true));
    expect(both['outcome']).toBe('VALIDATED');
    expect((await outcome(spec(UNMARKED, true)))['outcome']).toBe('REJECTED');
    expect((await outcome(spec(MARKED, false)))['outcome']).toBe('UNKNOWN');
    expect((await outcome(spec(MARKED, true, 'dan')))['outcome']).toBe('UNKNOWN');
    // The report shows three decisions for two steps.
    const { transitions } = await viewed(at, both['runId']);
    expect(transitions.map((t) => t.step)).toEqual([1, 2, 2]);
    // The permission beside the second has its authorisation, and neither a role nor a state of its own.
    expect(transitions.map((t) => [t.preconditions.length, t.stateBefore === null])).toEqual([[4, false], [4, false], [1, true]]);
  });

  describe('from a session that somebody holds', () => {
    const INSTANCE = 'i-0123456789abcdef0';
    const ARN = `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${INSTANCE}`;
    const held = { origin: { kind: 'assume-role' }, sessionName: 'session-s1', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
    const from = (startSession: Json, to: string, said: readonly Json[]): Json => {
      const spec = pathSpec(MEMBER, TARGET, [{ id: 's2', from: TARGET, to, session: `arn:aws:sts::${MEMBER}:assumed-role/target/${String(startSession['sessionName'])}` }], { startSession });
      candidateOf(spec)['initialState'] = { foothold: principal(TARGET), capabilities: [SESSION_CAPABILITY], abstractState: said };
      return spec;
    };
    const name = (value: string): Json => ({ name: 'RoleSessionName', value });

    it('needs no user and no group evidence', async () => {
      for (const [to, expected] of [[APP, 'VALIDATED'], [OTHER, 'REJECTED']] as const) {
        const r = printed(await classified(at, from(held, to, [name('session-s1')]), null));
        expect([to, r['bound'], r['differences'], r['outcome'], r['groupEvidence']]).toEqual([to, true, [], expected, false]);
        const v = await verified(at, r['runId']);
        expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', expected]);
        expect((await viewed(at, r['runId'], v['runId'])).outcome.exposed.label).toBe(expected);
      }
    });

    it('is the one of an instance when both sides say so', async () => {
      const session = { ...held, origin: { kind: 'ec2-instance', instanceArn: ARN }, sessionName: INSTANCE };
      const said = [name(INSTANCE), { name: 'InstanceArn', value: ARN }];
      const r = printed(await classified(at, from(session, APP, said), null));
      expect([r['bound'], r['outcome'], (await verified(at, r['runId']))['outcome']]).toEqual([true, 'VALIDATED', 'VALIDATED']);
      const silent = printed(await classified(at, from(session, APP, said.slice(0, 1)), null));
      expect([silent['bound'], silent['outcome'], silent['differences']]).toEqual([false, 'UNKNOWN', [{ code: 'initial-state', stepId: null, subject: 'abstract state InstanceArn' }]]);
      expect(await refusal(at, from({ ...session, sessionName: 'another' }, APP, said))).toEqual(['path: malformed-path']);
    });

    it('is not the one of a user', async () => {
      const r = printed(await classified(at, pathSpec(MEMBER, BOB, [CHAIN[0] as Move], { startSession: held })));
      expect(r['outcome']).toBe('UNKNOWN');
    });
  });

  describe('with a step that launches an instance', () => {
    const profile = { arn: of('instance-profile/work'), assumptionId: 'profile-holds-role' };
    const LAUNCH = ['image/ami-1', 'instance/*', 'volume/*', 'subnet/subnet-1', 'security-group/sg-1', 'network-interface/*'].map((r) => `arn:aws:ec2:eu-west-1:${r.startsWith('image/') ? '' : MEMBER}:${r}`);
    const launching = (role: string, asked = LAUNCH.length, holds = true): Json => {
      const startSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
      const spec = pathSpec(MEMBER, LAUNCHER, [
        { id: 's1', from: LAUNCHER, to: role, session: `arn:aws:sts::${MEMBER}:assumed-role/launcher/at-work` },
        { id: 's2', from: role, to: APP, session: `arn:aws:sts::${MEMBER}:assumed-role/${role.split('/')[1] ?? ''}/${LAUNCHED_SESSION_NAME}` },
      ], { startSession });
      const [one, two] = spec['requests'] as [{ spec: Json }, Json];
      const parts = LAUNCH.slice(0, asked).map((resourceArn, i) => ({ stepId: `s1.resource-${String(i + 1)}`, spec: { ...one.spec, requestId: `req-part-${String(i + 1)}`, action: 'ec2:RunInstances', resourceArn }, domains: [] }));
      const candidate = candidateOf(spec);
      const [first, second] = candidate['transitions'] as [Json, Json];
      const parameters = [{ name: 'InstanceProfileArn', value: profile.arn }, ...LAUNCH.map((value, i) => ({ name: `Resource.${String(i + 1)}`, value }))];
      return {
        ...spec,
        steps: [{ kind: 'launch-instance', stepId: 's1', roleArn: role, instanceProfile: profile, resources: LAUNCH }, (spec['steps'] as Json[])[1]],
        requests: [{ ...one, spec: { ...one.spec, action: 'iam:PassRole' } }, ...parts, two],
        candidate: {
          ...candidate,
          initialState: { foothold: principal(LAUNCHER), capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }] },
          transitions: [{ ...first, family: 'pass-role-run-instances', parameters }, second],
          assumptions: [...(candidate['assumptions'] as Json[]), ...(holds ? [{ assumptionId: profile.assumptionId, statement: 'the profile holds the role' }] : [])],
          domain: { accountIds: [MEMBER], regions: ['eu-west-1'], services: ['iam', 'ec2', 'sts'] },
        },
      };
    };

    it('goes on with the credentials of the instance', async () => {
      const r = printed(await classified(at, launching(WORKER), null));
      expect([r['bound'], r['differences'], r['outcome']]).toEqual([true, [], 'VALIDATED']);
      const v = await verified(at, r['runId']);
      expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'VALIDATED']);
      const { transitions } = await viewed(at, r['runId'], v['runId']);
      expect(transitions.map((t) => t.step)).toEqual([...Array<number>(7).fill(1), 2]);
      expect(transitions[0]?.preconditions.map((c) => c.id)).toEqual(['request-is-of-the-principal-of-the-step', 'role-exists', 'service-can-assume-the-role', 'instance-profile-holds-the-role', 'authorization', 'call-succeeds']);
    });

    it('is UNKNOWN when the role is not known to be one that the service can assume, a request is missing or nobody answers for the profile', async () => {
      for (const [spec, bound, code] of [[launching(CLOSED), true, 'service-trust-not-established'], [launching(WORKER, 5), false, 'no-request'], [launching(WORKER, 6, false), false, null]] as const) {
        const r = printed(await classified(at, spec, null));
        expect([code, r['bound'], r['outcome']]).toEqual([code, bound, 'UNKNOWN']);
        const v = await verified(at, r['runId']);
        expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'UNKNOWN']);
        const text = JSON.stringify(await viewed(at, r['runId'], v['runId']));
        if (code !== null) expect(text).toContain(code);
      }
    });
  });

  it('is UNKNOWN without the evidence or the request of one step', async () => {
    const spec = pathSpec(MEMBER, BOB, CHAIN);
    expect(printed(await classified(at, spec, null))).toMatchObject({ bound: true, outcome: 'UNKNOWN', groupEvidence: false });
    expect(printed(await classified(at, { ...spec, requests: (spec['requests'] as unknown[]).slice(0, 1) }))).toMatchObject({ bound: false, outcome: 'UNKNOWN', differences: [{ code: 'request', stepId: 's2' }] });
  });
});

describe('a path that ends with the reading of an object', () => {
  const reads = (key: string): Json => thenReads(pathSpec(MEMBER, BOB, CHAIN.slice(0, 1)), `arn:aws:s3:::data-1/${key}`, { from: TARGET, session: SESSION });

  it.each([['open/a.txt', 'VALIDATED'], ['closed/a.txt', 'REJECTED']])('for %s is %s, which verify obtains again', async (key, expected) => {
    const r = printed(await classified(at, reads(key)));
    expect([r['bound'], r['differences'], r['outcome']]).toEqual([true, [], expected]);
    const v = await verified(at, r['runId']);
    expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', expected]);
    const view = await viewed(at, r['runId'], v['runId']);
    expect(view.transitions.at(-1)?.step).toBe(2);
    expect(view.transitions.at(-1)?.preconditions.map((c) => c.id)).toEqual(['request-is-of-the-principal-of-the-step', 'authorization', 'call-succeeds']);
    expect(JSON.stringify(view)).toContain('the account of the bucket owns the object, and the bucket has ACLs disabled');
  });

  it('may go through a VPC endpoint, whose policy the request gives', async () => {
    const through = (Resource: string, said: Json[]): Json => {
      const spec = reads('open/a.txt');
      const requests = spec['requests'] as { spec: Json }[];
      const network = { state: 'via-vpc-endpoint', assumptionId: 'our-endpoint', endpointId: 'vpce-0a1b', policy: JSON.stringify(doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource })) };
      const candidate = spec['candidate'] as Json;
      return { ...spec, candidate: { ...candidate, assumptions: [...(candidate['assumptions'] as Json[]), ...said] }, requests: requests.map((x, i) => (i < requests.length - 1 ? x : { ...x, spec: { ...x.spec, network } })) };
    };
    const said = [{ assumptionId: 'our-endpoint', statement: 'the endpoint of the subnet and its policy' }];
    for (const [resource, expected] of [['*', 'VALIDATED'], ['arn:aws:s3:::other/*', 'REJECTED']] as const) {
      const r = printed(await classified(at, through(resource, said)));
      expect([r['bound'], r['outcome']]).toEqual([true, expected]);
      const v = await verified(at, r['runId']);
      expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', expected]);
    }
    expect(printed(await classified(at, through('*', [])))['bound']).toBe(false);
  });

  it.each([[KEY, 'VALIDATED'], [CLOSED_KEY, 'REJECTED']])('with the key %s is %s, which verify obtains again', async (keyArn, expected) => {
    const spec = thenReads(pathSpec(MEMBER, BOB, CHAIN.slice(0, 1)), 'arn:aws:s3:::data-1/open/a.txt', { from: TARGET, session: SESSION, keyArn });
    const r = printed(await classified(at, spec));
    expect([r['bound'], r['differences'], r['outcome']]).toEqual([true, [], expected]);
    const v = await verified(at, r['runId']);
    expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', expected]);
    expect(JSON.stringify(await viewed(at, r['runId'], v['runId']))).toContain('the key has no grants');
    // Without the request for the key nothing is concluded.
    const open = printed(await classified(at, { ...spec, requests: (spec['requests'] as Json[]).slice(0, -1) }));
    expect([open['bound'], open['outcome']]).toEqual([false, 'UNKNOWN']);
  });

  it('takes no key without its ARN', async () => {
    const spec = reads('open/a.txt');
    const [first, last] = spec['steps'] as [Json, Json];
    expect(await refusal(at, { ...spec, steps: [first, { ...last, encryption: { state: 'kms', assumptionId: 'no-kms-key' } }] })).toEqual(['path: malformed-path']);
  });
});

describe('a declared operation in a path', () => {
  it.each([
    ['iam:DetachRolePolicy', DETACH],
    ['iam:AttachRolePolicy', change('iam:AttachRolePolicy', 'modify-iam-policy', { PolicyArn: BOUNDARY_ARN })],
    ['iam:DeleteRolePolicy', change('iam:DeleteRolePolicy', 'modify-iam-policy', { PolicyName: 'keep' })],
    ['iam:DeleteRolePermissionsBoundary', change('iam:DeleteRolePermissionsBoundary', 'remove-permissions-boundary')],
  ])('%s is bound to its history, and its request stays UNKNOWN where the policies of the caller are not known', async (_, moves) => {
    const r = printed(await classified(operations, pathSpec(A1, inA1('user/bob'), moves)));
    expect([r['bound'], r['differences'], r['outcome']]).toEqual([true, [], 'UNKNOWN']);
    const v = await verified(operations, r['runId']);
    expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'UNKNOWN']);
    const view = await viewed(operations, r['runId'], v['runId']);
    expect(view.uncertainty.map((u) => [u.code, u.stepId])).toContainEqual(['source-not-complete', 'o1']);
    const [step] = view.transitions;
    expect(step?.stateAfter).not.toBe(step?.stateBefore);
  });

  it('by the user that begins has no second factor, whatever its request says', async () => {
    const where = await worldRun({
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: { ask: doc({ Effect: 'Allow', Action: 'iam:DeleteRolePermissionsBoundary', Resource: '*' }) }, boundary: null },
        { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), inline: {}, boundary: of('policy/limit') },
      ],
      managedPolicies: [{ arn: of('policy/limit'), doc: doc(allow()) }],
    });
    const outcome = async (declaredContext: readonly Json[], domains: readonly Json[] = []): Promise<unknown[]> => {
      const spec = pathSpec(MEMBER, BOB, [{ id: 'o1', from: BOB, to: APP, operation: 'iam:DeleteRolePermissionsBoundary', family: 'remove-permissions-boundary' }]);
      const only = (spec['requests'] as Json[])[0] as Json;
      Object.assign(only, { domains, spec: { ...(only['spec'] as Json), declaredContext } });
      const r = printed(await classified(where, spec, groups));
      return [r['bound'], r['outcome'], (await verified(where, r['runId']))['verificationStatus']];
    };
    const said = (key: string, value: Json): Json => ({ key, value, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } });
    expect(await outcome([])).toEqual([true, 'VALIDATED', 'VERIFIED']);
    expect(await outcome([said('aws:MultiFactorAuthPresent', { state: 'known-absent' })])).toEqual([true, 'VALIDATED', 'VERIFIED']);
    expect((await outcome([said('aws:MultiFactorAuthPresent', { state: 'present', value: 'true' })]))[1]).toBe('UNKNOWN');
    expect((await outcome([said('aws:MultiFactorAuthAge', { state: 'present', value: '10' })]))[1]).toBe('UNKNOWN');
    expect((await outcome([], [{ key: 'aws:MultiFactorAuthPresent', valued: 'single', absent: true, empty: false, values: ['true'], assumptionId: 'no-endpoint' }]))[1]).toBe('UNKNOWN');
  });

  describe('by a role that may change itself', () => {
    const LIMIT = of('policy/limit');
    const SELF = `arn:aws:sts::${MEMBER}:assumed-role/target/session-s1`;
    const START = CHAIN[0] as Move;
    const LAST = { ...(CHAIN[1] as Move), session: SELF };
    const itself = (operation: string, family: string, parameters: Readonly<Record<string, string>> = {}): Move => ({ id: 'o1', from: TARGET, to: TARGET, session: SELF, operation, family, parameters });
    const FREES = itself('iam:DeleteRolePermissionsBoundary', 'remove-permissions-boundary');
    /** `target` has a boundary that lets it change itself and not go on, and policies of its own as given. */
    const world = (...own: readonly object[]): Promise<At> => worldRun({
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
        { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), inline: { ask: doc(...own) }, boundary: LIMIT },
        { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), inline: {}, boundary: null },
      ],
      managedPolicies: [{ arn: LIMIT, doc: doc({ Effect: 'Allow', Action: 'iam:*', Resource: '*' }) }],
    });
    const next = allow(undefined, { Resource: APP });
    const free = (extra: object = {}): object => ({ Effect: 'Allow', Action: 'iam:*', Resource: TARGET, ...extra });
    const both = async (where: At, spec: Json): Promise<unknown[]> => {
      const r = printed(await classified(where, spec, groups));
      const v = await verified(where, r['runId']);
      return [r['bound'], r['outcome'], v['verificationStatus'], v['outcome']];
    };

    it('the next step is allowed after the change and denied without it', async () => {
      const where = await world(next, free());
      expect(await both(where, pathSpec(MEMBER, BOB, [START, FREES, LAST]))).toEqual([true, 'VALIDATED', 'VERIFIED', 'VALIDATED']);
      expect(await both(where, pathSpec(MEMBER, BOB, [START, LAST]))).toEqual([true, 'REJECTED', 'VERIFIED', 'REJECTED']);
    });

    it('a change that the role may not make refutes the path', async () => {
      expect(await both(await world(next, free({ Action: 'iam:AttachRolePolicy' })), pathSpec(MEMBER, BOB, [START, FREES, LAST]))).toEqual([true, 'REJECTED', 'VERIFIED', 'REJECTED']);
    });

    it('the policy that a step writes takes the place of the one of that name', async () => {
      const where = await worldRun({
        principals: [
          { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
          { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), inline: { ask: doc(next, free()), stop: doc(deny(undefined, { Resource: APP })) }, boundary: null },
          { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), inline: {}, boundary: null },
        ],
      });
      const put = (name: string, document: object): Json => pathSpec(MEMBER, BOB, [START, itself('iam:PutRolePolicy', 'modify-iam-policy', { PolicyName: name, PolicyDocument: JSON.stringify(document) }), LAST]);
      const harmless = doc({ Effect: 'Deny', Action: 's3:*', Resource: '*' });
      expect(await both(where, put('stop', harmless))).toEqual([true, 'VALIDATED', 'VERIFIED', 'VALIDATED']);
      expect(await both(where, put('other', harmless))).toEqual([true, 'REJECTED', 'VERIFIED', 'REJECTED']);
      const said = put('stop', harmless);
      const [, step] = candidateOf(said)['transitions'] as { parameters: { name: string; value: string }[] }[];
      for (const p of step?.parameters ?? []) if (p.name === 'PolicyDocument') p.value = JSON.stringify(doc({ Effect: 'Deny', Action: 'sqs:*', Resource: '*' }));
      const r = printed(await classified(where, said, groups));
      expect([r['bound'], r['outcome'], r['differences']]).toEqual([false, 'UNKNOWN', [{ code: 'parameter', stepId: 'o1', subject: 'PolicyDocument' }]]);
      const v = await verified(where, r['runId']);
      expect([v['verificationStatus'], v['outcome']]).toEqual(['VERIFIED', 'UNKNOWN']);
      // A document that is JSON and no policy decides nothing.
      expect((await both(where, put('stop', { a: 1 })))[1]).toBe('UNKNOWN');
    });

    it('the policy that the request declares is the one that the step names, or the path is not bound', async () => {
      const where = await world(next, free({ Condition: { ArnEquals: { 'iam:PolicyARN': LIMIT } } }));
      const attach = itself('iam:AttachRolePolicy', 'modify-iam-policy', { PolicyArn: LIMIT });
      const said = (context: readonly Json[], domains: readonly Json[] = []): Json => {
        const spec = pathSpec(MEMBER, BOB, [START, attach]);
        const last = (spec['requests'] as Json[])[1] as Json;
        Object.assign(last, { domains, spec: { ...(last['spec'] as Json), declaredContext: context } });
        return spec;
      };
      const key = (name: string, value: Json): Json => ({ key: name, value, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } });
      const policy = (value: unknown): Json => key('iam:PolicyARN', { state: 'present', value });
      expect(await both(where, said([policy(LIMIT)]))).toEqual([true, 'VALIDATED', 'VERIFIED', 'VALIDATED']);
      expect(await both(where, said([]))).toEqual([true, 'UNKNOWN', 'VERIFIED', 'UNKNOWN']);
      const choice = { key: 'iam:PolicyARN', valued: 'single', absent: false, empty: false, values: [LIMIT], assumptionId: 'no-endpoint' };
      for (const [context, domains, subject] of [
        [[policy(`${LIMIT}-other`)], [], 'iam:PolicyARN'],
        [[policy([LIMIT])], [], 'iam:PolicyARN'],
        [[key('iam:PolicyARN', { state: 'known-absent' })], [], 'iam:PolicyARN'],
        [[], [choice], 'iam:PolicyARN'],
        [[policy(LIMIT), key('iam:PermissionsBoundary', { state: 'present', value: LIMIT })], [], 'iam:PermissionsBoundary'],
      ] as const) {
        const spec = said(context, domains);
        expect(await both(where, spec), JSON.stringify([context, domains])).toEqual([false, 'UNKNOWN', 'VERIFIED', 'UNKNOWN']);
        expect(printed(await classified(where, spec, groups))['differences']).toEqual([{ code: 'parameter', stepId: 'o1', subject }]);
      }
    });
  });

  it('two in a row each start from the state that the one before left', async () => {
    const second = { ...(change('iam:DeleteRolePermissionsBoundary', 'remove-permissions-boundary')[0] as Move), id: 'o2' };
    const r = printed(await classified(operations, pathSpec(A1, inA1('user/bob'), [...DETACH, second])));
    expect([r['bound'], r['outcome']]).toEqual([true, 'UNKNOWN']);
    const v = await verified(operations, r['runId']);
    const view = await viewed(operations, r['runId'], v['runId']);
    const [a, b] = view.transitions;
    expect(b?.stateBefore).toBe(a?.stateAfter);
    // The history of both is established: what is missing is about their requests.
    expect(view.uncertainty.map((u) => u.code)).not.toContain('history-not-established');
  });

  it('rests on the shortest age that the ingest run allows for any class', async () => {
    const config = { ...M1_EVIDENCE.config, freshness: { ...M1_EVIDENCE.config.freshness, perClass: [{ evidenceClass: 'principal', maxAgeSeconds: 6 * 86_400 }] } };
    const short = await ingested(operationsFixture, saved('config.json', config));
    printed(await classified(short, pathSpec(A1, inA1('user/bob'), DETACH), null));
    const objects = path.join(short.workspace, 'objects', 'canonical', 'sha256');
    const policies = readdirSync(objects).flatMap((d) => readdirSync(path.join(objects, d)).map((f) => JSON.parse(readFileSync(path.join(objects, d, f), 'utf8')) as Json)).filter((o) => o['schema'] === STATE_FRESHNESS_POLICY_SCHEMA);
    expect(policies.map((o) => o['defaultMaxAgeSeconds'])).toEqual([6 * 86_400]);
  });

  it('is refused when its effect is not documented, its policy cannot be read or its parameters are not its own', async () => {
    const of1 = (moves: readonly Move[]) => refusal(operations, pathSpec(A1, inA1('user/bob'), moves));
    expect(await of1(change('iam:CreateRole', 'modify-iam-policy'))).toEqual(['path: unsupported-operation']);
    for (const text of ['{', '{"a":1,"a":2}']) expect(await of1(change('iam:PutRolePolicy', 'modify-iam-policy', { PolicyName: 'x', PolicyDocument: text }))).toEqual(['path: policy-document']);
    expect(await of1(change('iam:PutRolePolicy', 'modify-iam-policy', { PolicyName: 'x' }))).toEqual(['path: parameters']);
    expect(await of1(change('iam:DetachRolePolicy', 'modify-iam-policy'))).toEqual(['path: parameters']);
    expect(await of1(change('iam:DetachRolePolicy', 'modify-iam-policy', { PolicyArn: POLICY_ARN, PolicyName: 'x' }))).toEqual(['path: parameters']);
    expect(await of1(change('iam:DetachRolePolicy', 'modify-iam-policy', { PolicyArn: 'not an arn' }))).toEqual(['path: parameters']);
  });
});

describe('what is not a path', () => {
  it('is refused, and publishes no run', async () => {
    const spec = pathSpec(MEMBER, BOB, CHAIN);
    const before = readdirSync(path.join(at.workspace, 'runs')).length;
    expect(await refusal(at, { ...spec, start: of('user/nobody') })).toEqual(['path: unknown-principal']);
    expect(await refusal(operations, pathSpec(A1, inA1('user/bob'), [{ id: 's1', from: inA1('user/bob'), to: inA1('role/ghost') }]))).toEqual(['path: unknown-principal']);
    expect(await refusal(at, { ...spec, steps: [] })).toEqual(['path: malformed-path']);
    const steps = spec['steps'] as Json[];
    expect(await refusal(at, { ...spec, steps: [steps[0], { ...steps[1], stepId: 's1' }] })).toEqual(['path: malformed-path']);
    expect(await refusal(at, { ...spec, steps: Array.from({ length: PATH_SPEC_LIMITS.maxSteps + 1 }, (_, i) => ({ ...steps[0], stepId: `s${String(i)}` })) })).toEqual(['path: malformed-path']);
    expect(await refusal(at, { ...spec, note: 'x' })).toEqual(['path: malformed-path']);
    expect(await refusal(at, spec['candidate'])).toContain('path: malformed-path');
    expect(readdirSync(path.join(at.workspace, 'runs')).length).toBe(before);
  });
});

describe('a run of a declared path that was altered', () => {
  type Semantic = Json & { outcome: string; inputs: { role: string; ref: CanonicalRef }[]; outputs: { role: string; ref: CanonicalRef }[] };
  let honest: string;
  let unbound: string;
  beforeAll(async () => {
    honest = printed(await classified(at, pathSpec(MEMBER, BOB, CHAIN)))['runId'] as string;
    const other = pathSpec(MEMBER, BOB, CHAIN);
    candidateOf(other)['candidateId'] = 'declared-2';
    ((candidateOf(other)['transitions'] as Json[])[0] as Json)['family'] = 's3-get-object';
    unbound = printed(await classified(at, other))['runId'] as string;
  });
  const inStore = async <T>(work: (store: FsArtifactStore) => Promise<T>): Promise<T> => {
    const store = await FsArtifactStore.open(at.workspace);
    try {
      return await work(store);
    } finally {
      await store.dispose();
    }
  };
  const semanticOf = (store: FsArtifactStore, id: string) =>
    store.readRun(id).then((r) => {
      if (!r.ok) throw new Error(r.error.message);
      return structuredClone(r.value.manifest) as unknown as { semanticDigest: string; semantic: Semantic };
    });
  /** The honest run with a part changed, published like an honest one. */
  const altered = (edit: (s: Semantic, other: Semantic, put: (role: string, change: (v: Json) => void) => Promise<CanonicalRef>, store: FsArtifactStore) => Promise<void> | void, from = honest): Promise<string> =>
    inStore(async (store) => {
      const m = await semanticOf(store, from);
      const { semantic: other } = await semanticOf(store, unbound);
      await edit(m.semantic, other, async (role, change) => {
        const bytes = await store.read(refOf(m.semantic, role));
        if (!bytes.ok) throw new Error(role);
        const value = JSON.parse(new TextDecoder().decode(bytes.value)) as Json;
        change(value);
        const put = await store.putCanonical(value);
        if (!put.ok) throw new Error(put.error.message);
        return put.value;
      }, store);
      const digest = canonicalDigest(m.semantic);
      if (!digest.ok) throw new Error(digest.error);
      m.semanticDigest = digest.value;
      const published = await store.publishRun(m as never);
      if (!published.ok) throw new Error(published.error.message);
      return published.value.runId;
    });
  const all = (s: Semantic) => [...s.inputs, ...s.outputs];
  const refOf = (s: Semantic, role: string): CanonicalRef => {
    const found = all(s).find((x) => x.role === role);
    if (found === undefined) throw new Error(role);
    return found.ref;
  };
  const swap = (s: Semantic, role: string, ref: CanonicalRef): void => {
    const found = all(s).find((x) => x.role === role);
    if (found === undefined) throw new Error(role);
    found.ref = ref;
  };

  it('does not have the outcome that it says', async () => {
    const cases: Record<string, Parameters<typeof altered>[0]> = {
      outcome: (s) => { s.outcome = 'REJECTED'; },
      candidate: (s, other) => { swap(s, 'candidate', refOf(other, 'candidate')); },
      binding: (s, other) => { swap(s, 'path-binding', refOf(other, 'path-binding')); },
      verification: (s, other) => { swap(s, 'path-verification', refOf(other, 'path-verification')); },
      'every part of the path': (s, other) => { for (const role of ['candidate', 'path-binding', 'path-verification']) swap(s, role, refOf(other, role)); },
      'a verification that says another outcome': async (s, _other, put) => { swap(s, 'path-verification', await put('path-verification', (v) => { v['outcome'] = 'REJECTED'; })); },
    };
    for (const [name, edit] of Object.entries(cases)) {
      const id = await altered(edit);
      const v = await verified(at, id);
      expect([name, v['verificationStatus'], v['outcome'], v['failed']]).toEqual([name, 'FAILED', 'UNKNOWN', ['path']]);
      expect([name, (await viewed(at, id, v['runId'])).outcome.exposed.label]).toEqual([name, 'UNKNOWN']);
    }
  });

  it('is not shown with an outcome when its binding says it is not bound, whatever a record says', async () => {
    const id = await altered((s, other) => { swap(s, 'path-binding', refOf(other, 'path-binding')); });
    const { semanticDigest } = await inStore((store) => semanticOf(store, id));
    const build = (await viewed(at, honest)).provenance.build;
    const record = await altered(async (s, _other, put, store) => {
      swap(s, 'classification-check', await put('classification-check', (v) => { v['classifyRunSemantic'] = semanticDigest; }));
      const configuration = await store.putCanonical(classificationCheckConfiguration(semanticDigest, build));
      if (!configuration.ok) throw new Error(configuration.error.message);
      const dependsOn = (s as unknown as { dependsOn: { role: string }[] }).dependsOn.map((d) => (d.role === 'classify-run' ? { ...d, semanticDigest } : d));
      Object.assign(s, { configuration: configuration.value, semanticConfigDigest: configuration.value.sha256, dependsOn });
    }, (await verified(at, honest))['runId'] as string);
    expect((await viewed(at, id, record)).outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'UNKNOWN' }, notBound: ['malformed-record'] });
  });

  it('is not verified by a run that admits that its binding fails', async () => {
    const id = await altered(async (s, other, _put, store) => {
      const object = async (ref: CanonicalRef): Promise<unknown> => {
        const bytes = await store.read(ref);
        if (!bytes.ok) throw new Error(bytes.error.message);
        return JSON.parse(new TextDecoder().decode(bytes.value));
      };
      const m = ClassificationRunManifest.parse(await object(refOf(s, 'classification')));
      const snapshot = Snapshot.parse(await object(refOf(s, 'snapshot')));
      const evaluator = workerFactory(10_000);
      try {
        // The very record that the verifier makes of this binding, and the outcome that goes with it.
        const e = await exposePath(await object(refOf(other, 'path-binding')), await object(m.classification), { ...(await suppliedHistoryOf(store, m, snapshot, evaluator)), candidate: await object(refOf(s, 'candidate')) });
        if (!e.ok) throw new Error(e.issues.join());
        expect(e.value.verification.verificationStatus).toBe('FAILED');
        const record = await store.putCanonical(e.value.verification);
        if (!record.ok) throw new Error(record.error.message);
        swap(s, 'path-binding', refOf(other, 'path-binding'));
        swap(s, 'path-verification', record.value);
        s.outcome = 'UNKNOWN';
      } finally {
        await evaluator.dispose();
      }
    });
    const v = await verified(at, id);
    expect([v['verificationStatus'], v['failed']]).toEqual(['FAILED', ['path']]);
  });

  it('is not confirmed when the verifier cannot conclude, at whatever call the evaluator stops', async () => {
    let calls = 0;
    const stopping = (after: number, times: number) => (deadlineMs: number): Evaluator => {
      const inner = workerFactory(deadlineMs);
      return {
        evaluate: async (call) => {
          calls += 1;
          const run = await inner.evaluate(call);
          return calls <= after || calls > after + times ? run : { ...run, observation: { kind: 'operational-error', code: 'timeout', message: 'stopped' } };
        },
        dispose: () => inner.dispose(),
      };
    };
    const answer = async (after: number, times = Infinity): Promise<Json> => {
      calls = 0;
      return printed(await verifyRun({ workspace: at.workspace, run: honest, evaluatorFactory: stopping(after, times) }));
    };
    expect((await answer(Infinity))['verificationStatus']).toBe('VERIFIED');
    const needed = calls;
    // The history is verified once by itself and once more for the path.
    expect(needed).toBeGreaterThan(3);
    for (let after = 0; after < needed; after++) {
      const v = await answer(after);
      expect([after, v['verificationStatus'], v['outcome'], v['failed']]).toEqual([after, 'INCONCLUSIVE', 'UNKNOWN', []]);
      expect(v['inconclusive']).toContain('path');
    }
    // One call that stops in the first verification of the history: the second one succeeds, and the path is still not confirmed.
    const once = await answer(0, 1);
    expect([once['verificationStatus'], once['outcome']]).toEqual(['INCONCLUSIVE', 'UNKNOWN']);
    expect(once['inconclusive']).toContain('path');
  });

  it('is not shown with an outcome that its history does not have, whatever the records say', async () => {
    const id = await altered(async (s, _other, put) => {
      s.outcome = 'REJECTED';
      swap(s, 'path-verification', await put('path-verification', (v) => { v['outcome'] = 'REJECTED'; }));
    });
    const { semanticDigest } = await inStore((store) => semanticOf(store, id));
    const build = (await viewed(at, honest)).provenance.build;
    const record = await altered(async (s, _other, put, store) => {
      swap(s, 'classification-check', await put('classification-check', (v) => { Object.assign(v, { classifyRunSemantic: semanticDigest, outcome: 'REJECTED' }); }));
      const configuration = await store.putCanonical(classificationCheckConfiguration(semanticDigest, build));
      if (!configuration.ok) throw new Error(configuration.error.message);
      const dependsOn = (s as unknown as { dependsOn: { role: string }[] }).dependsOn.map((d) => (d.role === 'classify-run' ? { ...d, semanticDigest } : d));
      Object.assign(s, { configuration: configuration.value, semanticConfigDigest: configuration.value.sha256, dependsOn });
    }, (await verified(at, honest))['runId'] as string);
    expect((await viewed(at, id, record)).outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'UNKNOWN' }, notBound: ['malformed-record'] });
  });

  it('is not shown as verified by a record of another path verifier', async () => {
    const record = await altered((s) => {
      const versions = s['versions'] as { name: string; value: string }[];
      expect(versions.map((v) => v.name)).toContain('path-binding-verifier');
      s['versions'] = versions.map((v) => (v.name === 'path-binding-verifier' ? { ...v, value: '0.0.1' } : v));
    }, (await verified(at, honest))['runId'] as string);
    expect((await viewed(at, honest, record)).outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'UNKNOWN' }, notBound: ['other-components'] });
    const without = await altered((s) => { s['versions'] = (s['versions'] as { name: string }[]).filter((v) => v.name !== 'path-binding-verifier'); }, (await verified(at, honest))['runId'] as string);
    expect((await viewed(at, honest, without)).outcome.notBound).toEqual(['other-components']);
  });

  it('counts the uncertainties and the differences that a view leaves out', async () => {
    const id = await altered(async (s, _other, put, store) => {
      const manifest = await store.read(refOf(s, 'classification'));
      if (!manifest.ok) throw new Error(manifest.error.message);
      const report = await store.read((JSON.parse(new TextDecoder().decode(manifest.value)) as { uncertainty: CanonicalRef }).uncertainty);
      if (!report.ok) throw new Error(report.error.message);
      const entry = { class: 'unclassified', code: 'x', subject: '', source: '', stage: 'x', stepId: null, bearing: 'recorded' };
      const long = await store.putCanonical({ ...(JSON.parse(new TextDecoder().decode(report.value)) as Json), entries: Array.from({ length: UNCERTAINTY_LIMITS.maxEntries }, () => entry), total: UNCERTAINTY_LIMITS.maxEntries + 7 });
      if (!long.ok) throw new Error(long.error.message);
      swap(s, 'classification', await put('classification', (c) => { c['uncertainty'] = long.value; }));
    }, unbound);
    const view = await viewed(at, id);
    // One difference of the path takes the place of one entry.
    expect([view.uncertainty.length, view.omitted.uncertainty]).toEqual([UNCERTAINTY_LIMITS.maxEntries, 8]);
  });

  it('is refused when it names something more', async () => {
    const id = await altered((s) => { s.outputs = [...s.outputs, { role: 'zz-more', ref: refOf(s, 'classification') }]; });
    const o = await verifyRun({ workspace: at.workspace, run: id, evaluatorFactory: workerFactory });
    expect([o.kind, 'issues' in o ? (o.issues as { code: string }[])[0]?.code : null]).toEqual(['input-error', 'no-classification']);
  });

  it('is refused when it names a part of a path only', async () => {
    const without = (roles: readonly string[]) => altered((s) => { s.inputs = s.inputs.filter((x) => !roles.includes(x.role)); s.outputs = s.outputs.filter((x) => !roles.includes(x.role)); });
    for (const role of [['candidate'], ['path-binding'], ['path-verification'], ['path-binding', 'path-verification'], ['classification']]) {
      const id = await without(role);
      const o = await verifyRun({ workspace: at.workspace, run: id, evaluatorFactory: workerFactory });
      expect([role, o.kind, 'issues' in o ? (o.issues as { code: string }[])[0]?.code : null]).toEqual([role, 'input-error', 'no-classification']);
      await expect(viewed(at, id)).rejects.toThrow();
    }
  });

  it('a run of one request cannot take the path of another', async () => {
    const plain = printed(await classify({ ...at, request: saved('request.json', (pathSpec(MEMBER, BOB, CHAIN)['requests'] as { spec: Json }[])[0]?.spec), domains: null, groups, output: 'run', evaluatorFactory: workerFactory }));
    const id = await inStore(async (store) => {
      const m = await semanticOf(store, plain['runId'] as string);
      const { semantic: from } = await semanticOf(store, honest);
      m.semantic.inputs = [...m.semantic.inputs, ...from.inputs.filter((x) => x.role === 'candidate')].sort((a, b) => (a.role < b.role ? -1 : 1));
      m.semantic.outputs = [...m.semantic.outputs, ...from.outputs.filter((x) => x.role !== 'classification')];
      const digest = canonicalDigest(m.semantic);
      m.semanticDigest = digest.ok ? digest.value : '';
      const p = await store.publishRun(m as never);
      return p.ok ? p.value.runId : p.error.message;
    });
    const v = await verified(at, id);
    expect([v['verificationStatus'], v['outcome'], v['failed']]).toEqual(['FAILED', 'UNKNOWN', expect.arrayContaining(['path'])]);
  });
});

describe('classify-path on the command line', () => {
  it('publishes one run and the record of the operation, with the digest of the file', async () => {
    const file = saved('path.json', pathSpec(A1, inA1('user/bob'), DETACH));
    const into = SCRATCH.fresh('into');
    const before = tree(operations.workspace);
    const r = await run('classify-path', '--base', operations.workspace, '--into', into, '--run', operations.run, '--path', file);
    expect([r.code, r.error, r.out['command'], r.out['bound']]).toEqual([0, '', 'classify-path', true]);
    expect(tree(operations.workspace)).toBe(before);
    const records = readdirSync(path.join(into, 'operations')).map((n) => OperationRecord.parse(JSON.parse(readFileSync(path.join(into, 'operations', n), 'utf8'))));
    expect(records.map((x) => x.command)).toEqual(['classify-path', 'classify-path']);
    expect(JSON.stringify(records)).toContain(sha256Hex(readFileSync(file)));
  });

  it('needs a run and a path, and takes no other flag', async () => {
    const located = ['--workspace', operations.workspace];
    for (const args of [[...located, '--run', operations.run], [...located, '--path', 'x'], [...located, '--run', operations.run, '--path', 'x', '--request', 'y'], [...located, '--run', operations.run, '--path', 'x', '--group-config', 'y']]) expect((await run('classify-path', ...args)).code).toBe(64);
  });
});
