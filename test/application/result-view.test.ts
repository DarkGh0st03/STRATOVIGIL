// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The view of a stored run (M5; FR21, FR22, FR39, FR40, MC8a, ST06): what it
 * shows is what was verified, for this build, and nothing in it repeats a
 * policy, a condition or a value. Synthetic evidence, real evaluator.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { analysisVersions, classifyConfiguration, envelopeInputs, profileUse, publishAnalysisRun } from '../../src/application/analysis-run.js';
import { classify } from '../../src/application/classify.js';
import { bindClassificationRecord, classificationCheckConfiguration, recordAgrees } from '../../src/application/classification-record-binding.js';
import { publishHistoryClassification } from '../../src/application/classification-run.js';
import { classificationBuildIdentity, trustedModules } from '../../src/application/build-info.js';
import { inspect } from '../../src/application/inspect.js';
import { CommandFailure } from '../../src/application/path-common.js';
import { evidenceCoverage, resultView, type ResultViewRequest } from '../../src/application/result-view.js';
import { verify } from '../../src/application/verify.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { NETWORK_CONDITION_KEYS, PATH_LIMITS, REQUEST_SPEC_SCHEMA, RESULT_VIEW_LIMITS, RESULT_VIEW_TEXTS, ResultView, UNCERTAINTY_LIMITS, type CanonicalRef, type RequestSpec } from '../../src/domain/index.js';
import { canonicalBytes, canonicalDigest } from '../../src/foundation/index.js';
import { A1 } from '../evidence/helpers.js';
import { LONG_TERM, S1, assumeStep, historyDoc, straight } from '../validation/history-world.js';
import { BOB, M1_EVIDENCE, TWIN } from '../validation/operation-world.js';
import { CALLER, TARGET, allow, deny, doc, environment, trusts } from '../verification/request-world.js';
import { SCRATCH, options, printed, request, saved, worldRun, type Json } from './classify-world.js';
import { ROOT, SCENARIOS, Scratch, expectedOutcomes, fixtureCopy, ingestAndValidate, requireBuild, summaryOf, workerFactory, type FixtureEdit, type Scenario } from './m3-world.js';
import { BUILD as HISTORY_BUILD, PROFILE, storeHistory, storedHistoryWorld } from './stored-history-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
const PATHS = new Scratch('view');
beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  SCRATCH.dispose();
  PATHS.dispose();
});

const inStore = async <T>(workspace: string, work: (store: FsArtifactStore) => Promise<T>): Promise<T> => {
  const store = await FsArtifactStore.open(workspace);
  try {
    return await work(store);
  } finally {
    await store.dispose();
  }
};
const view = (workspace: string, run: string, verification: string | null = null, over: Partial<ResultViewRequest> = {}): Promise<ResultView> => inStore(workspace, (store) => resultView({ store, run, verification, ...over }));
const refused = async (workspace: string, run: string, verification: string | null = null): Promise<unknown> => {
  try {
    await view(workspace, run, verification);
  } catch (e) {
    if (e instanceof CommandFailure) return (e.issues[0] as { code: string }).code;
    throw e;
  }
  return 'shown';
};
/** The run with other content under one of its outputs, published like an honest one. */
async function altered(workspace: string, run: string, change: (m: Json & { semantic: Json & { outputs: { role: string; ref: CanonicalRef }[] } }, object: (role: string, edit: (v: Json) => void) => Promise<void>) => Promise<void> | void): Promise<string> {
  return inStore(workspace, async (store) => {
    const r = await store.readRun(run);
    if (!r.ok) throw new Error(r.error.message);
    const m = structuredClone(r.value.manifest) as never as Json & { semantic: Json & { outputs: { role: string; ref: CanonicalRef }[] } };
    await change(m, async (role, edit) => {
      const output = m.semantic.outputs.find((o) => o.role === role);
      const bytes = output === undefined ? null : await store.read(output.ref);
      if (output === undefined || bytes?.ok !== true) throw new Error(role);
      const value = JSON.parse(new TextDecoder().decode(bytes.value)) as Json;
      edit(value);
      const put = await store.putCanonical(value);
      if (!put.ok) throw new Error(put.error.message);
      output.ref = put.value;
    });
    const digest = canonicalDigest(m.semantic);
    if (!digest.ok) throw new Error(digest.error);
    m['semanticDigest'] = digest.value;
    const published = await store.publishRun(m as never);
    if (!published.ok) throw new Error(published.error.message);
    return published.value.runId;
  });
}

interface Done {
  readonly workspace: string;
  readonly run: string;
  readonly verification: string;
}
async function pathRun(scenario: Scenario, edit: FixtureEdit = {}): Promise<Done> {
  const v = await ingestAndValidate(PATHS, fixtureCopy(PATHS, scenario, edit));
  const { runId } = summaryOf(v.outcome);
  const checked = summaryOf(await verify({ workspace: v.workspace, run: runId, evaluatorFactory: workerFactory }));
  return { workspace: v.workspace, run: runId, verification: checked.runId };
}
async function classified(world: Parameters<typeof worldRun>[0], over: Parameters<typeof options>[1] = {}): Promise<Done> {
  const at = await worldRun(world);
  const run = printed(await classify(options(at, { output: 'run', ...over })))['runId'] as string;
  const verification = printed(await verifyRun({ workspace: at.workspace, run, evaluatorFactory: workerFactory }))['runId'] as string;
  return { workspace: at.workspace, run, verification };
}
const IP = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
const caller = (inline: Record<string, object>, trust: object = doc(trusts())): Parameters<typeof worldRun>[0] => ({
  principals: [
    { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline, boundary: null },
    { arn: TARGET, type: 'role', trust, boundary: null },
  ],
});

describe('a path of one step', () => {
  it.each(SCENARIOS)('%s is shown as inspect shows it, before and after its verification', async (scenario) => {
    const expected = expectedOutcomes()[scenario];
    const p = await pathRun(scenario);
    const before = await view(p.workspace, p.run);
    expect(before.outcome).toMatchObject({ engineLabel: expected.engineLabel, verificationStatus: 'PENDING', exposed: expected.exposedBeforeVerification, content: 'claimed', verification: 'none', notBound: ['no-record'] });
    const after = await view(p.workspace, p.run, p.verification);
    expect(after.outcome).toMatchObject({ engineLabel: expected.engineLabel, verificationStatus: expected.verificationStatus, exposed: expected.exposedAfterVerification, content: expected.verificationStatus === 'VERIFIED' ? 'verified' : 'claimed', verification: 'stored-record', notBound: [], refutation: expected.certificate?.refutation ?? null });
    const inspected = await inspect({ workspace: p.workspace, run: p.run, verification: p.verification });
    expect(after.outcome.exposed).toEqual((inspected as { summary: Json }).summary['exposed']);
    // Only the outcome, the keys of the network and the run that verified it tell the two views apart.
    expect(before.coverage.network.flatMap((n) => n.keys).every((k) => k.status === 'unknown')).toBe(true);
    const rest = ({ provenance, coverage, ...v }: ResultView): unknown => ({ ...v, outcome: null, coverage: { ...coverage, network: coverage.network.map((n) => ({ ...n, keys: null })) }, provenance: { ...provenance, verificationRunId: null } });
    expect(rest(after)).toEqual(rest(before));
    // The same input gives the same bytes.
    expect(canonicalBytes(await view(p.workspace, p.run, p.verification))).toEqual(canonicalBytes(after));
  });

  it('names who, what, on which assumptions and by which rules', async () => {
    const p = await pathRun('t1a');
    const v = await view(p.workspace, p.run, p.verification);
    expect(v.subject).toEqual({
      kind: 'path',
      ids: [{ role: 'candidate', id: 't1a-assume-target' }, { role: 'specification', id: 't1a' }],
      accountIds: ['111111111111'],
      arns: ['arn:aws:iam::111111111111:role/t1-caller', 'arn:aws:iam::111111111111:role/t1-target', 'arn:aws:sts::111111111111:assumed-role/t1-caller/t1-initial'],
      uniqueIds: expect.arrayContaining(['AROAT1CALLER00000001']) as unknown,
    });
    expect(v.assumptions.map((a) => [a.assumptionId, a.usedFor, a.initialPossession])).toEqual([
      ['A-NETWORK', ['network path of the request'], false],
      ['A-POSSESSION', ['possession of the initial session'], true],
      ['A-S0-ATTRIBUTES', ['attributes of the initial session'], false],
      ['A-SYN', ['evidence: run'], false],
    ]);
    expect(v.assumptions.every((a) => (a.statement ?? '').length > 20)).toBe(true);
    const [step] = v.transitions;
    expect(step).toMatchObject({ step: 1, action: 'sts:AssumeRole', resource: 'arn:aws:iam::111111111111:role/t1-target', effect: 'assume-role/create-role-session' });
    expect(step?.stateBefore).not.toBe(step?.stateAfter);
    expect(new Set(step?.preconditions.map((c) => c.status))).toEqual(new Set(['satisfied']));
    expect(v.rules.decisive.length).toBeGreaterThan(0);
    expect(v.rules.decisive.every((d) => d.documentSha256 !== null)).toBe(true);
    expect([v.rules.registry.map((r) => r.entryId), v.rules.catalog.map((c) => c.familyId)]).toEqual([['sts-assume-role'], ['assume-role']]);
    expect([v.scope.authorization, v.conditional, v.configuration.nonDefault, v.uncertainty]).toEqual(['not-established', null, [], []]);
    expect(v.configuration).toMatchObject({ analysisAsOf: '2026-12-01T00:00:00Z', profile: { state: 'not-used' }, freshness: { policyVersion: 'm3-t1-1', defaultMaxAgeSeconds: 604_800 } });
  });

  it('shows every limit, and what differs from its default', async () => {
    const fixture = fixtureCopy(PATHS, 't1a');
    const file = path.join(fixture, 'ingest-config.json');
    const config = JSON.parse(readFileSync(file, 'utf8')) as Json & { freshness: Json };
    config.freshness['perClass'] = [{ evidenceClass: 'principal', maxAgeSeconds: 604_000 }];
    config['consistencyWindowSeconds'] = 301;
    writeFileSync(file, JSON.stringify(config));
    const v = await ingestAndValidate(PATHS, fixture);
    const { configuration } = await view(v.workspace, summaryOf(v.outcome).runId);
    expect(Object.fromEntries(configuration.budgets.map((b) => [b.name, b.value]))).toEqual({ ...PATH_LIMITS, evaluationDeadlineMs: 10_000 });
    expect([configuration.consistencyWindowSeconds, configuration.nonDefault]).toEqual([301, [{ name: 'freshness.principal', value: 604_000, default: 604_800 }]]);
  });

  it('a refutation speaks of this candidate only, and an unknown says why', async () => {
    let [refuted, unknown] = [0, 0];
    for (const s of SCENARIOS) {
      const p = await pathRun(s);
      const v = await view(p.workspace, p.run, p.verification);
      expect(v.scope.limitations.includes(RESULT_VIEW_TEXTS.refutationScope)).toBe(v.outcome.engineLabel === 'REJECTED');
      if (v.outcome.engineLabel === 'REJECTED') refuted += 1;
      if (v.outcome.engineLabel !== 'UNKNOWN') continue;
      unknown += 1;
      expect(v.uncertainty.length).toBeGreaterThan(0);
      expect(v.uncertainty.map((u) => u.class)).not.toContain('unclassified');
      expect(v.uncertainty.map((u) => u.code)).not.toContain('request-unknown');
      expect(v.coverage.policySources.some((c) => c.completeness !== 'complete' && c.completeness !== 'not-applicable') || v.uncertainty.some((u) => u.class !== 'incomplete-evidence')).toBe(true);
    }
    expect([refuted > 0, unknown > 0]).toEqual([true, true]);
  });

  it('shows the network that its request declares, and what is known of the keys that the policies compare', async () => {
    const plain = await pathRun('t1a');
    const { coverage } = await view(plain.workspace, plain.run, plain.verification);
    expect(coverage.network).toEqual([{ stepId: null, state: 'not-via-vpc-endpoint', assumptionId: expect.any(String) as unknown, keys: NETWORK_CONDITION_KEYS.map((key) => ({ key, status: 'not-referenced' })) }]);
    const silent = await pathRun('t1a', { spec: (s) => void ((s['transition'] as Json)['network'] = { state: 'unknown' }) });
    expect((await view(silent.workspace, silent.run)).coverage.network[0]).toMatchObject({ state: 'unknown', assumptionId: null });
  });

  it('an input error is none of the four labels', async () => {
    const p = await pathRun('t1a', { spec: (s) => void ((s['transition'] as { request: { parameters: unknown[] } }).request.parameters = [{ name: 'DurationSeconds', value: '900' }]) });
    const v = await view(p.workspace, p.run, p.verification);
    expect(v.outcome).toMatchObject({ engineLabel: 'INPUT_ERROR', inputError: true, exposed: { label: 'INPUT_ERROR' } });
    expect(v.uncertainty.map((u) => [u.code, u.class, u.subject])).toEqual([['candidate-binding', 'input-mismatch', null], ['invalid-fixed-request', 'input-mismatch', null]]);
  });
});

describe('a classification of a request', () => {
  it('has its verified outcome, and none without a record', async () => {
    for (const [label, world] of [['VALIDATED', caller({ ask: doc(allow()) })], ['REJECTED', caller({ ask: doc(allow(), deny()) })]] as const) {
      const p = await classified(world);
      const before = await view(p.workspace, p.run);
      expect(before.outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'UNKNOWN', provisional: false, blocker: 'verification-pending' }, content: 'claimed', notBound: ['no-record'] });
      const v = await view(p.workspace, p.run, p.verification);
      expect(v.outcome).toMatchObject({ verificationStatus: 'VERIFIED', exposed: { label, provisional: false, blocker: null }, content: 'verified', notBound: [] });
      expect([before, v].map((x) => [...new Set(x.coverage.network.flatMap((n) => n.keys.map((k) => k.status)))])).toEqual([['unknown'], ['not-referenced']]);
      expect(v.subject).toMatchObject({ kind: 'request', ids: [{ role: 'request', id: 'req-1' }] });
      expect(v.transitions).toEqual([{ step: 1, stepId: null, actor: CALLER, action: 'sts:AssumeRole', resource: TARGET, preconditions: [], effect: null, stateBefore: null, stateAfter: null, outcome: null }]);
      expect(v.rules.decisive.map((d) => d.policyClass)).toEqual(label === 'VALIDATED' ? expect.arrayContaining(['identity', 'trust']) : ['identity']);
      expect(v.configuration.profile.state).toBe('used');
      expect(v.coverage.policySources.map((c) => c.policyClass)).toContain('identity');
    }
  });

  it('that depends on the context tells the key and the fixed statement, and no state, value or deciding policy', async () => {
    const world = caller({ ask: doc(allow(IP)) }, doc(trusts(IP)));
    const p = await classified(world, { request: saved('request.json', request({ declaredContext: [environment('aws:SourceIp', 'network')] })) });
    const v = await view(p.workspace, p.run, p.verification);
    expect(v.outcome).toMatchObject({ exposed: { label: 'CONDITIONAL', provisional: false } });
    expect(v.conditional).toMatchObject({ dependsOn: 'aws:sourceip', authorization: 'not-established' });
    expect(v.coverage.network).toEqual([{ stepId: null, state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint', keys: NETWORK_CONDITION_KEYS.map((key) => ({ key, status: key === 'aws:SourceIp' ? 'declared' : 'not-referenced' })) }]);
    expect(v.rules.decisive).toEqual([]);
    expect(v.omitted.rules).toBeGreaterThan(0);
    expect(JSON.stringify(v)).not.toContain('203.0.');
    expect((await view(p.workspace, p.run)).conditional).toBeNull();
  });

  it('repeats no value of the request, of the evidence or of a policy', async () => {
    const [value, sid] = ['canary-value-7731', 'CanarySid7731'];
    const domains = saved('domains.json', [{ key: 'aws:PrincipalTag/team', valued: 'single', absent: false, empty: false, values: [value], assumptionId: 'team' }]);
    const world = caller({ ask: doc({ ...allow({ StringEquals: { 'aws:PrincipalTag/team': value } }), Sid: sid }) });
    const p = await classified(world, { domains });
    const v = await view(p.workspace, p.run, p.verification);
    expect(JSON.stringify(v)).not.toMatch(new RegExp(`${value}|${sid}`, 'u'));
    expect(v.configuration.domains).toEqual([expect.objectContaining({ key: 'aws:PrincipalTag/team', assumptionId: 'team', values: 1, absent: false })]);
    // A declaration against the evidence: its message holds the evidenced value.
    const against = await classified(caller({ ask: doc(allow({ StringEquals: { 'aws:PrincipalAccount': value } })) }), { request: saved('request.json', request({ declaredContext: [{ key: 'aws:PrincipalAccount', value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'acc' } }] })) });
    const w = await view(against.workspace, against.run, against.verification);
    expect(w.outcome.exposed.label).toBe('UNKNOWN');
    expect(w.uncertainty.find((u) => u.code === 'context-inconsistent-with-evidence')).toMatchObject({ class: 'contradictory-observations', subject: null, source: null });
    expect(JSON.stringify(w)).not.toContain(value);
  });
});

describe('a classification of a history', () => {
  it('is shown step by step, on hypothetical states, without the values its sessions carry', async () => {
    const w = await storedHistoryWorld(SCRATCH.fresh('history'));
    const violated = historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice-7731' }), assumeStep('s2', S1, { target: TWIN, sourceIdentity: 'carol-7731' })]);
    const spec: RequestSpec = { schema: REQUEST_SPEC_SCHEMA, requestId: 'req-s1', principalArn: `arn:aws:iam::${A1}:user/bob`, action: 'sts:AssumeRole', resourceArn: `arn:aws:iam::${A1}:role/app`, resourceAccountId: A1, sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [] };
    const shownRun = async (history: Record<string, unknown>, requests: readonly unknown[]): Promise<ResultView> => {
      const h = await storeHistory(w, history);
      const run = await inStore(w.ws, async (store) => {
        const evaluator = workerFactory(10_000);
        const r = await publishHistoryClassification({ store, ...h, profile: PROFILE, build: HISTORY_BUILD, classificationBuild: await classificationBuildIdentity(), snapshot: M1_EVIDENCE.snapshot, requests: requests, documents: [], evaluator });
        await evaluator.dispose();
        if (!r.ok) throw new Error(r.issue.message);
        const { ref, manifest } = r.value;
        const ingest = await store.readRun(w.runId);
        const configured = ingest.ok ? await store.putCanonical(classifyConfiguration(ingest.value.manifest.semantic.semanticConfigDigest)) : ingest;
        if (!ingest.ok || !configured.ok) throw new Error('store');
        return publishAnalysisRun(store, { command: 'classify', inputs: envelopeInputs(manifest.inputs, null), configuration: configured.value, profile: profileUse(manifest.profile), versions: analysisVersions(), outputs: [{ role: 'classification', ref }], outcome: manifest.outcome }, [{ role: 'ingest-run', runId: w.runId, semanticDigest: ingest.value.manifest.semanticDigest }], new Date());
      });
      const before = await view(w.ws, run.runId);
      expect([before.outcome.exposed.label, before.transitions.map((t) => t.outcome)]).toEqual(['UNKNOWN', before.transitions.map(() => null)]);
      const verified = printed(await verifyRun({ workspace: w.ws, run: run.runId, evaluatorFactory: workerFactory }));
      return view(w.ws, run.runId, verified['runId'] as string);
    };

    const open = await shownRun(straight(), [{ stepId: 's1', spec, domains: [] }]);
    expect(open.outcome).toMatchObject({ engineLabel: 'unknown', verificationStatus: 'VERIFIED', exposed: { label: 'UNKNOWN', blocker: null }, content: 'claimed' });
    expect(open.subject).toMatchObject({ kind: 'history', ids: [{ role: 'history' }, { role: 'request', id: 'req-s1' }], arns: [spec.resourceArn, spec.principalArn] });
    expect(open.transitions.map((t) => [t.step, t.stepId, t.actor, t.effect, t.stateBefore !== t.stateAfter])).toEqual([
      [1, 's1', spec.principalArn, 'hypothetical', false],
      [2, 'o1', null, 'hypothetical', true],
      [3, 'o2', null, 'hypothetical', true],
      [4, 'o3', null, 'hypothetical', true],
    ]);
    // The state after an operation is the one before the next.
    expect(open.transitions[1]?.stateAfter).toBe(open.transitions[2]?.stateBefore);
    // A role assumption changes no policy: the first operation begins where the history does.
    expect(open.transitions[0]?.stateBefore).toMatch(/^[0-9a-f]{64}$/u);
    expect(open.transitions[0]?.stateBefore).toBe(open.transitions[1]?.stateBefore);
    expect(open.transitions.slice(0, 2).map((t) => t.preconditions.map((c) => [c.id, c.kind, c.status]))).toEqual([
      [['request-is-of-the-principal-of-the-step', 'state', 'satisfied'], ['role-exists', 'state', 'satisfied'], ['authorization', 'iam-decision', 'unknown'], ['call-succeeds', 'operation', 'unknown']],
      [['request-is-of-the-principal-of-the-step', 'state', 'unknown'], ['authorization', 'iam-decision', 'unknown'], ['call-succeeds', 'operation', 'unknown'], ['visibility', 'operation', 'unknown']],
    ]);
    // Each step has the network of its own request, and nothing is known of a step without one.
    expect(open.coverage.network.map((n) => [n.stepId, n.state, n.assumptionId])).toEqual([['s1', 'not-via-vpc-endpoint', 'no-endpoint'], ['o1', null, null], ['o2', null, null], ['o3', null, null]]);
    expect(open.coverage.network.slice(1).every((n) => n.keys.every((k) => k.status === 'unknown'))).toBe(true);
    expect(open.uncertainty.filter((u) => u.code === 'no-request').map((u) => u.stepId)).toEqual(['o1', 'o2', 'o3']);
    expect(open.scope.limitations).toContain(RESULT_VIEW_TEXTS.hypotheticalSteps);

    const against = await shownRun(violated, []);
    expect(against.outcome).toMatchObject({ engineLabel: 'constraint-violated', exposed: { label: 'REJECTED' } });
    expect(against.uncertainty.map((u) => [u.code, u.subject])).toContainEqual(['constraint-violated', null]);
    expect(JSON.stringify(against)).not.toMatch(/(alice|carol)-7731/u);
  });
});

describe('a record that does not count', () => {
  it('of a path: another run, another build, or changed', async () => {
    const [a, b] = [await pathRun('t1a'), await pathRun('t1a', { spec: (s) => void (s['specId'] = 'another') })];
    const build = (await view(a.workspace, a.run)).provenance.build;
    const other = await view(a.workspace, a.run, a.verification, { build: { ...build, distributionSha256: 'c'.repeat(64) } });
    expect(other.outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'VALIDATED', provisional: true }, verification: 'stored-record', notBound: ['other-build'] });
    const reasons = async (change: Parameters<typeof altered>[2]): Promise<unknown> => (await view(a.workspace, a.run, await altered(a.workspace, a.verification, change))).outcome.notBound;
    expect(await reasons((_m, o) => o('verification-record', (r) => void (r['schema'] = 'stratovigil.verification-record/v9.9')))).toEqual(['unsupported-version']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void (r['engineLabel'] = 'NONE')))).toEqual(['malformed-record']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void (r['checks'] as unknown[]).splice(0, 3)))).toEqual(['malformed-record']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void (r['validateRunSemantic'] = 'c'.repeat(64))))).toEqual(['other-result']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void ((r['components'] as Json)['catalog'] = '9.9.9')))).toEqual(['other-components']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void ((r['bindings'] as Json)['validateSemanticConfigDigest'] = 'c'.repeat(64))))).toEqual(['other-configuration']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void ((r['bindings'] as { snapshot: Json }).snapshot['sha256'] = 'c'.repeat(64))))).toEqual(['other-snapshot']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void ((r['bindings'] as { spec: Json }).spec['sha256'] = 'c'.repeat(64))))).toEqual(['other-specification']);
    expect(await reasons((_m, o) => o('verification-record', (r) => void ((r['certificate'] as Json)['sha256'] = 'c'.repeat(64))))).toEqual(['other-certificate']);
    expect(await reasons((m) => void (m.semantic.outputs = []))).toEqual(['no-record']);
    expect(await refused(a.workspace, a.run, a.run)).toBe('wrong-run-kind');
    expect(await refused(a.workspace, a.run, b.verification)).not.toBe('shown');
  });

  it('of a classification: every part of the question', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    const build = (await view(p.workspace, p.run)).provenance.build;
    const other = await view(p.workspace, p.run, p.verification, { build: { ...build, distributionSha256: 'c'.repeat(64) } });
    expect(other.outcome).toMatchObject({ verificationStatus: 'PENDING', exposed: { label: 'UNKNOWN', blocker: 'verification-pending' }, notBound: ['other-build'] });
    const reasons = async (change: Parameters<typeof altered>[2]): Promise<unknown> => (await view(p.workspace, p.run, await altered(p.workspace, p.verification, change))).outcome.notBound;
    const record = (edit: (r: Json) => void): Promise<unknown> => reasons((_m, o) => o('classification-check', edit));
    expect(await record((r) => void (r['schema'] = 'stratovigil.classification-check/v9.9'))).toEqual(['unsupported-version']);
    expect(await record((r) => void (r['schema'] = 'another'))).toEqual(['malformed-record']);
    expect(await record((r) => void (r['classifyRunSemantic'] = 'c'.repeat(64)))).toEqual(['other-result']);
    expect(await record((r) => void ((r['classification'] as Json)['sha256'] = 'c'.repeat(64)))).toEqual(['other-result']);
    // VERIFIED as another outcome than the one of the classification.
    expect(await record((r) => void (r['outcome'] = 'REJECTED'))).toEqual(['malformed-record']);
    expect(await reasons((m) => void (m.semantic['outcome'] = 'FAILED'))).toEqual(['malformed-record']);
    expect(await reasons((m) => void (m.semantic['versions'] = [{ name: 'product', value: 'another' }]))).toEqual(['other-components']);
    expect(await reasons((m) => void (m.semantic['profile'] = { state: 'not-used', reason: 'none' }))).toEqual(['other-profile']);
    expect(await reasons((m) => void (m.semantic['dependsOn'] as Json[]).pop())).toEqual(['other-snapshot']);
    expect(await reasons((m) => void (m.semantic.outputs = []))).toEqual(['no-record']);
    // A run whose configuration is another one, with its own record.
    const moved = await altered(p.workspace, p.run, (m) => void Object.assign(m.semantic, { configuration: m.semantic.outputs[0]?.ref, semanticConfigDigest: m.semantic.outputs[0]?.ref.sha256 }));
    expect((await view(p.workspace, moved, p.verification)).outcome.notBound).toEqual(['other-result', 'other-configuration']);
    // One part at a time.
    const depends = (role: string) => (m: { semantic: Json }): void => {
      for (const d of m.semantic['dependsOn'] as { role: string; semanticDigest: string }[]) if (d.role === role) d.semanticDigest = 'c'.repeat(64);
    };
    expect(await reasons(depends('classify-run'))).toEqual(['other-result']);
    expect(await reasons(depends('ingest-run'))).toEqual(['other-snapshot']);
    expect(await reasons((m) => void (m.semantic['semanticConfigDigest'] = 'c'.repeat(64)))).toEqual(['other-configuration']);
    expect(await reasons((m) => void (m.semantic['configuration'] = m.semantic.outputs[0]?.ref))).toEqual(['other-configuration']);
    expect(await record((r) => void ((r['build'] as Json)['distributionSha256'] = 'c'.repeat(64)))).toEqual(['other-configuration', 'other-build']);
  });

  it('of a classification that says something else than the record, or names other versions', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    type Edit = (m: Json, classification: Json, put: (v: unknown) => Promise<CanonicalRef>, read: (ref: unknown) => Promise<Json>) => Promise<void> | void;
    /** The run changed, and a record that says everything of it was verified. */
    const invented = async (edit: Edit, outcome = 'VALIDATED'): Promise<ResultView> => {
      const run = await inStore(p.workspace, async (store) => {
        const put = async (v: unknown): Promise<CanonicalRef> => {
          const r = await store.putCanonical(v);
          if (!r.ok) throw new Error(r.error.message);
          return r.value;
        };
        const read = async (ref: unknown): Promise<Json> => {
          const r = await store.read(ref as CanonicalRef);
          if (!r.ok) throw new Error(r.error.message);
          return JSON.parse(new TextDecoder().decode(r.value)) as Json;
        };
        const r = await store.readRun(p.run);
        if (!r.ok) throw new Error(r.error.message);
        const m = structuredClone(r.value.manifest) as unknown as Json & { semantic: Json & { outputs: { ref: CanonicalRef }[] } };
        const c = await read(m.semantic.outputs[0]?.ref);
        await edit(m.semantic, c, put, read);
        (m.semantic.outputs[0] as { ref: CanonicalRef }).ref = await put(c);
        const digest = canonicalDigest(m.semantic);
        if (!digest.ok) throw new Error(digest.error);
        m['semanticDigest'] = digest.value;
        const published = await store.publishRun(m as never);
        if (!published.ok) throw new Error(published.error.message);
        return { id: published.value.runId, digest: digest.value, ref: m.semantic.outputs[0]?.ref };
      });
      const build = (await view(p.workspace, p.run)).provenance.build;
      const record = await altered(p.workspace, p.verification, async (m, object) => {
        await object('classification-check', (r) => void Object.assign(r, { classifyRunSemantic: run.digest, classification: run.ref, outcome }));
        for (const d of m.semantic['dependsOn'] as { role: string; semanticDigest: string }[]) if (d.role === 'classify-run') d.semanticDigest = run.digest;
        const configuration = await inStore(p.workspace, (store) => store.putCanonical(classificationCheckConfiguration(run.digest, build)));
        if (!configuration.ok) throw new Error(configuration.error.message);
        Object.assign(m.semantic, { configuration: configuration.value, semanticConfigDigest: configuration.value.sha256 });
      });
      return view(p.workspace, run.id, record);
    };
    // Nothing changed but the time it is read: such a record counts, and that is the limit of a stored one.
    expect((await invented(() => undefined)).outcome).toMatchObject({ verificationStatus: 'VERIFIED', exposed: { label: 'VALIDATED' }, content: 'verified', notBound: [] });
    const versions = await invented((m) => void (m['versions'] = [{ name: 'product', value: '99.0.0' }, { name: 'audited-by', value: 'somebody' }]));
    expect(versions.outcome).toMatchObject({ exposed: { label: 'UNKNOWN' }, content: 'claimed', notBound: ['other-components'] });

    // The claim denies, and everything else says VALIDATED.
    const refusedRun = printed(await classify(options({ workspace: p.workspace, run: (await view(p.workspace, p.run)).provenance.ingestRunId }, { output: 'run', request: saved('request.json', request({ resourceArn: CALLER })) })))['runId'] as string;
    const other = await inStore(p.workspace, async (store) => {
      const r = await store.readRun(refusedRun);
      const c = r.ok ? await store.read((r.value.manifest.semantic.outputs[0] as { ref: CanonicalRef }).ref) : r;
      if (!c.ok) throw new Error(c.error.message);
      return JSON.parse(new TextDecoder().decode(c.value)) as Json;
    });
    const denied: Edit = async (_m, c, put, read) => {
      c['classification'] = other['classification'];
      c['verification'] = await put({ ...(await read(other['verification'])), outcome: 'VALIDATED' });
    };
    const against = await invented(denied);
    expect(against.outcome).toMatchObject({ engineLabel: 'denied-in-every-region', exposed: { label: 'UNKNOWN' }, content: 'claimed', notBound: ['malformed-record'] });
    // The stored verification is of another claim, or has another end.
    for (const change of [{ classificationDigest: 'c'.repeat(64) }, { engineStatus: 'unknown' }, { outcome: 'UNKNOWN' }, { verificationStatus: 'FAILED', outcome: 'UNKNOWN', checks: [{ id: 'x', status: 'fail', detail: '' }] }]) {
      const v = await invented(async (_m, c, put, read) => void (c['verification'] = await put({ ...(await read(c['verification'])), ...change })));
      expect(v.outcome.notBound, JSON.stringify(change)).toEqual(['malformed-record']);
    }
  });

  it('of a history: a step has no other outcome than its claim', () => {
    const question = (outcome: string, engineStatus: string | null, steps = 's1', status: 'VERIFIED' | 'FAILED' | 'INCONCLUSIVE' = 'VERIFIED', end: 'VALIDATED' | 'UNKNOWN' = 'VALIDATED'): unknown => {
      const digest = 'a'.repeat(64);
      return recordAgrees({ engineStatus: 'allowed-at-every-position', positions: [{ stepId: 's1', engineStatus: engineStatus as never }] }, { classificationDigest: digest, engineStatus: 'allowed-at-every-position', verificationStatus: status, outcome: end, positions: [{ stepId: steps, status: 'VERIFIED', outcome: outcome as never, detail: '' }] }, digest, end);
    };
    expect([question('VALIDATED', 'allowed-in-every-region'), question('UNKNOWN', 'allowed-in-every-region'), question('UNKNOWN', null)]).toEqual([true, true, true]);
    expect([question('VALIDATED', 'denied-in-every-region'), question('VALIDATED', null), question('REJECTED', 'depends-on-context'), question('VALIDATED', 'allowed-in-every-region', 's2')]).toEqual([false, false, false, false]);
    // With every outcome unknown only the status of the stored verification tells them apart.
    expect((['VERIFIED', 'FAILED', 'INCONCLUSIVE'] as const).map((status) => question('UNKNOWN', null, 's1', status, 'UNKNOWN'))).toEqual([true, false, false]);
    expect(bindClassificationRecord({} as never, null)).toEqual({ state: 'pending', reasons: ['malformed-record'] });
  });

  it('a failed verification shows no conclusion', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    const changed = await altered(p.workspace, p.run, (m) => void (m.semantic['outcome'] = 'REJECTED'));
    const failed = printed(await verifyRun({ workspace: p.workspace, run: changed, evaluatorFactory: workerFactory }));
    const v = await view(p.workspace, changed, failed['runId'] as string);
    expect(v.outcome).toMatchObject({ verificationStatus: 'FAILED', exposed: { label: 'UNKNOWN', blocker: 'verification-failed' }, content: 'claimed', notPassed: ['envelope'] });
  });
});

describe('what is left out', () => {
  it('of the evidence is counted, and evidence that is old or not complete is missing', () => {
    const cell = { evidenceClass: 'principal', accountId: null, region: null, selector: 'all', status: 'ok', completeness: 'complete', freshness: 'fresh' };
    const missing = (over: object, times = 1): [number, number] => {
      const r = evidenceCoverage({ coverage: [cell, ...Array.from({ length: times }, () => ({ ...cell, ...over }))] as never });
      return [r.missing.length, r.omitted];
    };
    expect(missing({})).toEqual([0, 0]);
    for (const over of [{ freshness: 'stale' }, { freshness: 'time-unknown' }, { freshness: 'after-analysis-time' }, { completeness: 'incomplete' }, { completeness: 'unknown' }, { status: 'access-denied' }]) expect(missing(over), JSON.stringify(over)).toEqual([1, 0]);
    expect(missing({ freshness: 'stale' }, RESULT_VIEW_LIMITS.maxMissing + 3)).toEqual([RESULT_VIEW_LIMITS.maxMissing, 3]);
  });

  it('of the uncertainties is counted', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    const run = await inStore(p.workspace, async (store) => {
      const r = await store.readRun(p.run);
      if (!r.ok) throw new Error(r.error.message);
      const c = await store.read((r.value.manifest.semantic.outputs[0] as { ref: CanonicalRef }).ref);
      if (!c.ok) throw new Error(c.error.message);
      const u = await store.read((JSON.parse(new TextDecoder().decode(c.value)) as { uncertainty: CanonicalRef }).uncertainty);
      if (!u.ok) throw new Error(u.error.message);
      const entry = { class: 'unclassified', code: 'x', subject: '', source: '', stage: 'x', stepId: null, bearing: 'recorded' };
      const long = await store.putCanonical({ ...(JSON.parse(new TextDecoder().decode(u.value)) as Json), entries: Array.from({ length: UNCERTAINTY_LIMITS.maxEntries }, () => entry), total: UNCERTAINTY_LIMITS.maxEntries + 7 });
      if (!long.ok) throw new Error(long.error.message);
      return long.value;
    });
    const cut = await altered(p.workspace, p.run, (_m, object) => object('classification', (c) => void (c['uncertainty'] = run)));
    const v = await view(p.workspace, cut);
    expect([v.uncertainty.length, v.omitted.uncertainty]).toEqual([UNCERTAINTY_LIMITS.maxEntries, 7]);
  });
});

describe('what cannot be shown', () => {
  it('is refused: another kind of run, another ingest run, an object that is not one', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    expect(await refused(p.workspace, p.verification)).toBe('wrong-run-kind');
    expect(await refused(p.workspace, 'c'.repeat(64))).not.toBe('shown');
    const elsewhere = await altered(p.workspace, p.run, (m) => void (m.semantic['dependsOn'] = [{ role: 'ingest-run', semanticDigest: 'c'.repeat(64) }]));
    expect(await refused(p.workspace, elsewhere)).toBe('other-ingest-run');
    expect(await refused(p.workspace, await altered(p.workspace, p.run, (_m, o) => o('classification', (c) => void (c['outcome'] = 'SAFE'))))).toBe('malformed-object');
    const { ingestRunId } = (await view(p.workspace, p.run)).provenance;
    expect(await refused(p.workspace, ingestRunId)).toBe('wrong-run-kind');
  });

  it('the contract has no unverified conclusion, no unknown without a reason and no statement without its outcome', async () => {
    const p = await classified(caller({ ask: doc(allow()) }));
    const v = await view(p.workspace, p.run, p.verification);
    const ok = (outcome: Partial<ResultView['outcome']>, over: Partial<ResultView> = {}): boolean => ResultView.safeParse({ ...v, outcome: { ...v.outcome, ...outcome }, ...over }).success;
    const exposed = (label: ResultView['outcome']['exposed']['label'], provisional = false, blocker: ResultView['outcome']['exposed']['blocker'] = null): Partial<ResultView['outcome']> => ({ exposed: { label, provisional, blocker } });
    const pending: Partial<ResultView['outcome']> = { verificationStatus: 'PENDING', content: 'claimed', notBound: ['other-build'] };
    expect(ok({})).toBe(true);
    expect(ok({ ...pending, ...exposed('UNKNOWN', false, 'verification-pending') })).toBe(true);
    expect(ok({ ...pending, ...exposed('VALIDATED') })).toBe(false);
    expect(ok({ ...pending, ...exposed('VALIDATED', true) })).toBe(true);
    expect(ok({ ...pending, ...exposed('REJECTED', true) })).toBe(false);
    expect(ok({ ...pending, notBound: [], ...exposed('UNKNOWN', false, 'verification-pending') })).toBe(false);
    expect(ok({ verificationStatus: 'FAILED', content: 'claimed', ...exposed('VALIDATED', true) })).toBe(false);
    expect(ok({ content: 'claimed' })).toBe(false);
    // Of an unknown nothing but its inputs was verified.
    expect([ok({ engineLabel: 'unknown', content: 'verified' }), ok({ engineLabel: 'unknown', content: 'claimed' })]).toEqual([false, true]);
    expect(ok({ inputError: true })).toBe(false);
    expect(ok(exposed('UNKNOWN'))).toBe(false);
    expect(ok(exposed('CONDITIONAL'))).toBe(false);
    expect(ok({}, { omitted: { evidence: 1, rules: 0, uncertainty: 0 } })).toBe(false);
  });
});

describe('the words', () => {
  it('of a view promise nothing', () => {
    for (const text of Object.values(RESULT_VIEW_TEXTS)) expect(text).not.toMatch(/\b(?:allowed|possible|exploitable|safe|secure|verified)\b/iu);
  });
  it('and the view reaches neither the engine nor an evaluation', async () => {
    const modules = (await trustedModules(ROOT, [path.posix.join('application', 'result-view.js')])) ?? [];
    expect(modules.length).toBeGreaterThan(10);
    expect(modules.filter((m) => m.startsWith('validation/'))).toEqual([]);
  });
});
