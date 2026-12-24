// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M3.3/M3.4 independent verifier, `verify` and `inspect` (MC4, MC8a, TB8).
 *
 * Genuine runs: the frozen T1 verification statuses and exposed labels.
 * Forgeries: internally consistent validate runs (every reference
 * recomputed) whose claim is wrong; the verifier must catch them from its own
 * reconstruction, not from a broken reference. Also versions, build identity,
 * evaluator failures, record binding (no replay against changed input) and
 * determinism, and the import boundary of the verifier.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADAPTER_NAME, ADAPTER_VERSION, EVALUATOR_NAME, EVALUATOR_VERSION } from '../../src/adapters/index.js';
import { buildIdentity } from '../../src/application/build-info.js';
import { inspect } from '../../src/application/inspect.js';
import { componentVersions } from '../../src/application/path-common.js';
import { validate } from '../../src/application/validate.js';
import { verify } from '../../src/application/verify.js';
import { EVALUATOR_RUN_SCHEMA, exposedLabelOf, type EvaluatorObservation } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { verifyPath } from '../../src/verification/index.js';
import { ROOT, SCENARIOS, expectedOutcomes, fixtureCopy, ingestAndValidate, ingestFixture, requireBuild, summaryOf, workerFactory, type Scenario } from '../application/m3-world.js';
import { Scratch, baseline, canonical, check, forge, refOfBytes, substitute, type Baseline } from './verify-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });

const scratch = new Scratch('m3-verify');
const bases = new Map<Scenario, Baseline>();
beforeAll(async () => {
  requireBuild();
  for (const s of SCENARIOS) bases.set(s, await baseline(scratch, s));
});
afterAll(() => {
  scratch.dispose();
});

const base = (s: Scenario): Baseline => {
  const b = bases.get(s);
  if (b === undefined) throw new Error(`no baseline ${s}`);
  return b;
};
const failed = (record: { checks: { checkId: string; status: string }[] }): string[] => record.checks.filter((c) => c.status === 'fail').map((c) => c.checkId);
const inconclusive = (record: { checks: { checkId: string; status: string }[] }): string[] => record.checks.filter((c) => c.status === 'inconclusive').map((c) => c.checkId);
type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => v as Obj;
const arr = (v: unknown): Obj[] => v as Obj[];

describe('T1 verification against the frozen expectations (verify + inspect)', () => {
  const expected = expectedOutcomes();
  it.each(SCENARIOS)('%s', async (scenario) => {
    const e = expected[scenario];
    const b = base(scenario);
    const before = summaryOf(await inspect({ workspace: b.workspace, run: b.validateRun, verification: null }));
    expect(before['exposed']).toEqual(e.exposedBeforeVerification);
    expect(before['verificationStatus']).toBe('PENDING');
    const v = summaryOf(await verify({ workspace: b.workspace, run: b.validateRun, evaluatorFactory: workerFactory }));
    expect(v['verificationStatus'], JSON.stringify({ failed: v['failed'], inconclusive: v['inconclusive'] })).toBe(e.verificationStatus);
    expect(v['exposed']).toEqual(e.exposedAfterVerification);
    const after = summaryOf(await inspect({ workspace: b.workspace, run: b.validateRun, verification: v.runId }));
    expect(after['recordBound']).toBe(true);
    expect(after['verificationStatus']).toBe(e.verificationStatus);
    expect(after['exposed']).toEqual(e.exposedAfterVerification);
  });

  it('T1c has no certificate: INCONCLUSIVE, never VERIFIED', async () => {
    const record = await check(verifyPath, base('t1c').inputs);
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(record)).toContain('certificate:present');
  });
});

describe('consistent forgeries are FAILED by independent reconstruction', () => {
  it('proof substitution: the T1d refutation inside the T1a run', async () => {
    const t1dCert = base('t1d').inputs.artefacts.get('certificate');
    if (t1dCert === undefined) throw new Error('no certificate');
    const record = await check(verifyPath, substitute(base('t1a').inputs, 'certificate', t1dCert));
    expect(record.verificationStatus).toBe('FAILED');
  });

  it('label substitution: a witness relabelled REJECTED', async () => {
    const forged = forge(base('t1a').inputs, (a) => {
      const r = obj(a['path-result']);
      r['engineLabel'] = 'REJECTED';
      r['exposed'] = exposedLabelOf('REJECTED', 'PENDING');
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('result:label');
  });

  it('context forgery: T1b with an organisation id the evidence does not give the caller', async () => {
    const forged = forge(base('t1b').inputs, (a) => {
      const call = obj(obj(a['evaluation-record'])['call']);
      const request = obj(call['request']);
      request['context'] = [{ key: 'aws:PrincipalOrgID', value: 'o-lab0001000' }, ...arr(request['context'])];
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('evaluation:context');
  });

  it('policy omission: T1d with its explicit Deny removed from the recorded call', async () => {
    const forged = forge(base('t1d').inputs, (a) => {
      const policies = obj(obj(obj(a['evaluation-record'])['call'])['policies']);
      policies['identity'] = arr(policies['identity']).filter((p) => p['name'] !== 'identity:inline:deny-assume');
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('evaluation:policy-set');
  });

  it('refutation kind substitution: the T1b implicit denial claimed as an explicit Deny', async () => {
    const forged = forge(base('t1b').inputs, (a) => {
      obj(obj(a['certificate'])['refutation'])['kind'] = 'robust-explicit-deny';
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('refutation');
  });

  it('attribution forgery: the T1d decisive Deny moved to an Allow statement', async () => {
    const forged = forge(base('t1d').inputs, (a) => {
      const refutation = obj(obj(a['certificate'])['refutation']);
      refutation['decisive'] = [{ policyClass: 'scp', policyName: 'scp:0:p-FullAWSAccess', level: 'r-lab0', statementId: null, statementIndex: 0 }];
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('attribution');
  });

  it('initial state forgery: s0 bound to another role incarnation', async () => {
    const forged = forge(base('t1a').inputs, (a) => {
      obj(arr(obj(a['initial-state'])['sessions'])[0])['roleUniqueId'] = 'AROAT1CALLER00000099';
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('state:initial');
  });

  it('final state forgery: a longer session than the fixed DurationSeconds', async () => {
    const forged = forge(base('t1a').inputs, (a) => {
      obj(obj(arr(obj(a['final-state'])['sessions'])[1])['validity'])['expiresAt'] = '2026-12-01T01:00:00Z';
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('state:final');
  });

  it('condition forgery: a declared assumption dropped from the certificate', async () => {
    const forged = forge(base('t1a').inputs, (a) => {
      const c = obj(obj(a['certificate'])['conditions']);
      c['assumptions'] = (c['assumptions'] as string[]).filter((x) => x !== 'A-NETWORK');
      obj(a['path-result'])['conditions'] = c;
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('conditions');
  });

  it('snapshot substitution: the result bound to another snapshot', async () => {
    const other = base('t1b').inputs.ingest.snapshot;
    const forged = forge(base('t1a').inputs, (a) => {
      obj(obj(a['path-result'])['bindings'])['snapshot'] = other;
      obj(a['certificate'])['snapshot'] = other;
    });
    const record = await check(verifyPath, forged);
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('binding:snapshot');
  });

  it('altered ingest binding and altered specification bytes', async () => {
    const a = await check(verifyPath, { ...base('t1a').inputs, ingest: { ...base('t1a').inputs.ingest, semanticDigest: 'a'.repeat(64) } });
    expect(a.verificationStatus).toBe('FAILED');
    expect(failed(a)).toContain('binding:ingest-run');
    const spec = JSON.parse(Buffer.from(base('t1a').inputs.spec.bytes).toString('utf8')) as Obj;
    spec['specId'] = 't1a-altered';
    const bytes = new TextEncoder().encode(JSON.stringify(spec));
    const b = await check(verifyPath, { ...base('t1a').inputs, spec: { ref: { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength }, bytes } });
    expect(b.verificationStatus).toBe('FAILED');
    expect(failed(b)).toContain('binding:spec');
  });

  it('an altered manifest output reference (not re-sealed) is FAILED', async () => {
    const inputs = base('t1a').inputs;
    const outputs = inputs.manifest.semantic.outputs.map((o) => (o.role === 'certificate' ? { role: o.role, ref: refOfBytes(canonical({ x: 1 })) } : o));
    const record = await check(verifyPath, { ...inputs, manifest: { ...inputs.manifest, semantic: { ...inputs.manifest.semantic, outputs } } });
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('binding:manifest');
  });
});

describe('versions, build and evaluator', () => {
  it('a certificate of other component versions is INCONCLUSIVE', async () => {
    const record = await check(verifyPath, base('t1a').inputs, { components: { ...componentVersions(), catalog: '9.9.9' } });
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(record)).toContain('versions');
  });

  const fake = (observation: EvaluatorObservation): Evaluator => ({
    evaluate: () => Promise.resolve({ schema: EVALUATOR_RUN_SCHEMA, evaluator: { name: EVALUATOR_NAME, version: EVALUATOR_VERSION }, adapter: { name: ADAPTER_NAME, version: ADAPTER_VERSION }, mode: 'Strict', callDigest: null, observation }),
    dispose: () => Promise.resolve(),
  });

  it('an initial session the verifier cannot establish from the evidence is INCONCLUSIVE, not FAILED', async () => {
    const inputs = base('t1a').inputs;
    const sessionArn = 'arn:aws:sts::111111111111:assumed-role/t1-caller/t1-initial';
    const snapshot = { ...inputs.snapshot, aliases: inputs.snapshot.aliases.filter((a) => !a.alias.endsWith(`:session:${sessionArn}`)) };
    expect(snapshot.aliases.length).toBe(inputs.snapshot.aliases.length - 1);
    const record = await check(verifyPath, inputs, { snapshot });
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(record)).toContain('state:initial');
    expect(failed(record)).toEqual([]);
  });

  it('a target role incarnation the verifier cannot establish is INCONCLUSIVE, not FAILED', async () => {
    const inputs = base('t1d').inputs;
    const target = 'arn:aws:iam::111111111111:role/t1-target';
    const snapshot = { ...inputs.snapshot, identities: inputs.snapshot.identities.map((i) => (i.nativeId === target ? { ...i, uniqueId: 'unknown' as const } : i)) };
    const record = await check(verifyPath, inputs, { snapshot });
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(record)).toContain('preconditions:target');
    expect(failed(record)).toEqual([]);
  });

  it.each([
    ['permissions-boundary', { by: 'singleton' }, 'a permissions boundary that is set'],
    ['identity-managed-attachment', { by: 'policy-arn', policyArn: 'arn:aws:iam::111111111111:policy/t1-managed' }, 'managed policy attachments'],
  ] as const)('a caller with a %s, which this verification does not read, is INCONCLUSIVE, not FAILED', async (slotClass, slotKey, what) => {
    const { inputs } = base('t1a');
    const caller = 'arn:aws:iam::111111111111:role/t1-caller#';
    const none = inputs.snapshot.policySlots.find((x) => x.slotClass === 'permissions-boundary' && x.owner.includes(caller));
    if (none === undefined) throw new Error('no slot of the boundary');
    const content = { state: 'attached-policy', target: { by: 'policy-arn', policyArn: 'arn:aws:iam::111111111111:policy/t1-managed' } } as const;
    const set = { ...none, slotId: `slot:${none.owner}:${slotClass}:${JSON.stringify(slotKey)}`, slotClass, slotKey, status: 'present' as const, content, absenceJustification: null };
    const snapshot = { ...inputs.snapshot, policySlots: [...inputs.snapshot.policySlots.filter((x) => x.slotId !== set.slotId), set] };
    const record = await check(verifyPath, inputs, { snapshot });
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(JSON.stringify(record.checks.filter((c) => c.status === 'inconclusive'))).toContain(`${what} `);
    expect(failed(record)).toEqual([]);
  });

  it('a replay timeout is INCONCLUSIVE, never VERIFIED', async () => {
    const record = await check(verifyPath, base('t1d').inputs, { evaluator: fake({ kind: 'operational-error', code: 'timeout', message: 'deadline' }) });
    expect(record.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(record)).toContain('replay');
  });

  it('a replay that contradicts the certificate is FAILED (the verifier really replays)', async () => {
    const allowed: EvaluatorObservation = { kind: 'evaluated', decision: 'Allowed', sameAccount: true, ignoredContextKeys: [], grants: [], explicitDenials: [], implicitDenials: [], residualConditions: false, ignoredConditions: false, ignoredRoleSessionName: false };
    const record = await check(verifyPath, base('t1d').inputs, { evaluator: fake(allowed) });
    expect(record.verificationStatus).toBe('FAILED');
    expect(failed(record)).toContain('replay:decision');
  });
});

describe('record binding (inspect) and determinism', () => {
  it('a record is not replayable against another validate run or another build', async () => {
    const fixture = fixtureCopy(scratch, 't1a');
    const workspace = scratch.fresh('ws-replay');
    const ingestRun = await ingestFixture(fixture, workspace);
    const v1 = summaryOf(await validate({ workspace, run: ingestRun, spec: path.join(fixture, 'validation-spec.json'), evaluatorFactory: workerFactory }));
    const variant = fixtureCopy(scratch, 't1a', { spec: (s) => ((s['bounds'] as Obj)['evaluationDeadlineMs'] = 5000) });
    const v2 = summaryOf(await validate({ workspace, run: ingestRun, spec: path.join(variant, 'validation-spec.json'), evaluatorFactory: workerFactory }));
    expect(v2.semanticDigest).not.toBe(v1.semanticDigest);
    const r1 = summaryOf(await verify({ workspace, run: v1.runId, evaluatorFactory: workerFactory }));
    expect(r1['verificationStatus']).toBe('VERIFIED');
    const replay = summaryOf(await inspect({ workspace, run: v2.runId, verification: r1.runId }));
    expect(replay['recordBound']).toBe(false);
    expect(replay['verificationStatus']).toBe('PENDING');
    expect(replay['exposed']).toEqual({ label: 'VALIDATED', provisional: true, blocker: null });
    expect(replay['notBoundReasons']).toContain('validate run differs');
    const otherBuild = summaryOf(await inspect({ workspace, run: v1.runId, verification: r1.runId, build: { ...(await buildIdentity()), distributionSha256: 'b'.repeat(64) } }));
    expect(otherBuild['verificationStatus']).toBe('PENDING');
    expect(otherBuild['notBoundReasons']).toContain('build identity differs');
  });

  it('the same verification record across runs and workspaces', async () => {
    const one = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1d'));
    const two = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1d'));
    const a = summaryOf(await verify({ workspace: one.workspace, run: summaryOf(one.outcome).runId, evaluatorFactory: workerFactory }));
    const b = summaryOf(await verify({ workspace: two.workspace, run: summaryOf(two.outcome).runId, evaluatorFactory: workerFactory }));
    const c = summaryOf(await verify({ workspace: one.workspace, run: summaryOf(one.outcome).runId, evaluatorFactory: workerFactory }));
    expect(b['record']).toBe(a['record']);
    expect(c['record']).toBe(a['record']);
    expect(b.semanticDigest).toBe(a.semanticDigest);
  });
});

describe('independence of the verifier (MC4)', () => {
  it('imports nothing from validation, graph or application', () => {
    const dir = path.join(ROOT, 'src', 'verification');
    for (const name of readdirSync(dir).filter((n) => n.endsWith('.ts'))) {
      const text = readFileSync(path.join(dir, name), 'utf8');
      const imports = [...text.matchAll(/from\s+'([^']+)'/g)].map((m) => m[1] ?? '');
      expect(imports.filter((i) => /\/(validation|graph|application)\//.test(i) || /^\.\.\/(validation|graph|application)/.test(i)), name).toEqual([]);
    }
  });

  it('neither engine nor verifier has access to the frozen labels (no grading access)', () => {
    const sources = [
      ...readdirSync(path.join(ROOT, 'src', 'verification')).map((n) => path.join('src', 'verification', n)),
      ...readdirSync(path.join(ROOT, 'src', 'validation')).map((n) => path.join('src', 'validation', n)),
      ...['validate.ts', 'verify.ts', 'inspect.ts', 'cli.ts'].map((n) => path.join('src', 'application', n)),
    ].filter((p) => p.endsWith('.ts'));
    for (const p of sources) {
      const text = readFileSync(path.join(ROOT, p), 'utf8');
      expect(/expected-outcomes|T1_REFERENCE_LABELS|fixtures[\\/]m3|scoring\//.test(text), p).toBe(false);
    }
  });
});
