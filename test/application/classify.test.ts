// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The commands `classify` and `verify-classification`: the frozen T1
 * fixtures and synthetic requests, through files, a real ingest run and the
 * production evaluator. They write nothing, look for no request, and print
 * only what is verified now.
 */
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { trustedModules } from '../../src/application/build-info.js';
import { OUTCOME_MEANING } from '../../src/application/classification-summary.js';
import { classify, type ClassifyOptions } from '../../src/application/classify.js';
import { EXIT_DATAERR, EXIT_IOERR, EXIT_OK, EXIT_USAGE, runCli } from '../../src/application/cli.js';
import { ingest, type IngestOutcome } from '../../src/application/ingest.js';
import { verifyClassification } from '../../src/application/verify-classification.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { ConditionalStatement, REQUEST_SPEC_SCHEMA, RequestClassification, UncertaintyReport, type DeclaredKeyDomain } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { CONFIG } from '../evidence/group-world.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { MEMBER, buildWorld, type WorldSpec } from '../validation/world.js';
import { BOB, BOB_ID, groupWorld } from '../verification/group-request-world.js';
import { CALLER, TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { M3_FIXTURES, ROOT, SCENARIOS, Scratch, expectedOutcomes, requireBuild, workerFactory, type Scenario } from './m3-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const scratch = new Scratch('classify');
beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  scratch.dispose();
});

type Json = Record<string, unknown>;
const saved = (name: string, value: unknown): string => {
  const file = scratch.fresh(name);
  writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return file;
};
const printed = (o: CommandOutcome | IngestOutcome): Json => {
  if (o.kind !== 'published') throw new Error(JSON.stringify(o));
  return JSON.parse(JSON.stringify(o.summary)) as Json;
};
const request = (over: Json = {}): Json => ({
  schema: REQUEST_SPEC_SCHEMA,
  requestId: 'req-1',
  principalArn: CALLER,
  action: 'sts:AssumeRole',
  resourceArn: TARGET,
  resourceAccountId: MEMBER,
  sessionPolicy: { state: 'unknown' },
  network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
  declaredContext: [],
  ...over,
});

async function ingested(fixture: string, config = path.join(fixture, 'ingest-config.json')): Promise<Pick<ClassifyOptions, 'workspace' | 'run'>> {
  const workspace = scratch.fresh('ws');
  const r = printed(await ingest({ fixture, config, candidates: null, workspace }));
  return { workspace, run: r['runId'] as string };
}
/** The bundle, the configuration and the documents of a synthetic world as files, ingested. */
async function worldRun(spec: Partial<WorldSpec>): Promise<Pick<ClassifyOptions, 'workspace' | 'run'>> {
  const w = buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [
      { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { ask: doc(allow()) }, boundary: null },
      { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
    ],
    ...spec,
  });
  const dir = scratch.fresh('fixture');
  mkdirSync(dir);
  for (const [name, content] of Object.entries(w.files)) writeFileSync(path.join(dir, name), content);
  writeFileSync(path.join(dir, 'bundle.json'), m1World(w.observations, w.files, w.config).bundleBytes);
  writeFileSync(path.join(dir, 'ingest-config.json'), JSON.stringify(w.config));
  return ingested(dir);
}
const options = (at: Pick<ClassifyOptions, 'workspace' | 'run'>, over: Partial<ClassifyOptions> = {}): ClassifyOptions => ({ ...at, request: saved('request.json', request()), domains: null, groups: null, output: 'summary', evaluatorFactory: workerFactory, ...over });

/** Every path below a directory with its content, so that any write shows. */
function tree(dir: string): string {
  const h = createHash('sha256');
  const walk = (at: string): void => {
    for (const name of readdirSync(at).sort()) {
      const file = path.join(at, name);
      const info = lstatSync(file);
      h.update(`${path.relative(dir, file)} ${String(info.mtimeMs)}\n`);
      if (info.isDirectory()) walk(file);
      else h.update(readFileSync(file));
    }
  };
  walk(dir);
  return h.digest('hex');
}

const MFA: DeclaredKeyDomain = { key: 'aws:MultiFactorAuthPresent', valued: 'single', absent: false, empty: false, values: ['true', 'false'], assumptionId: 'mfa-domain' };
const MFA_ENV = [{ key: 'aws:MultiFactorAuthPresent', value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'mfa', scope: 'per-request' } }];

describe('classify', () => {
  const OUTCOME = { ALLOW: 'VALIDATED', DENY: 'REJECTED', UNKNOWN: 'UNKNOWN' } as const;
  it.each(SCENARIOS)('agrees with the frozen request conclusion of %s, and changes nothing in the workspace', async (scenario: Scenario) => {
    const fixture = path.join(M3_FIXTURES, scenario);
    const spec = JSON.parse(readFileSync(path.join(fixture, 'validation-spec.json'), 'utf8')) as { initialState: { session: { roleArn: string } }; goal: { roleArn: string } };
    const at = await ingested(fixture);
    const before = tree(at.workspace);
    const r = printed(await classify(options(at, { request: saved('request.json', request({ principalArn: spec.initialState.session.roleArn, resourceArn: spec.goal.roleArn })) })));
    expect(r['outcome']).toBe(OUTCOME[expectedOutcomes()[scenario].requestConclusion as keyof typeof OUTCOME]);
    expect(r).toMatchObject({ result: 'classification', command: 'classify', published: false, authorization: 'not-established', verificationStatus: 'VERIFIED', ingestRun: at.run, failed: [], inconclusive: [] });
    expect(r['meaning']).toBe(OUTCOME_MEANING[r['outcome'] as keyof typeof OUTCOME_MEANING]);
    expect(UncertaintyReport.safeParse(r['uncertainty']).success).toBe(true);
    expect((r['uncertainty'] as UncertaintyReport).entries.length > 0).toBe(r['outcome'] === 'UNKNOWN');
    expect(tree(at.workspace)).toBe(before);
  });

  it('gives the statement of a conditional outcome, and no state, value or policy', async () => {
    const at = await worldRun({
      principals: [
        { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { ask: doc(allow({ Bool: { 'aws:MultiFactorAuthPresent': 'true' } })) }, boundary: null },
        { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
      ],
    });
    const given = { request: saved('request.json', request({ declaredContext: MFA_ENV })), domains: saved('domains.json', [MFA]) };
    const r = printed(await classify(options(at, given)));
    expect(r).toMatchObject({ outcome: 'CONDITIONAL', dependsOn: 'aws:multifactorauthpresent', domains: 1 });
    expect(ConditionalStatement.parse(r['conditionalStatement'])).toMatchObject({ dependsOn: 'aws:multifactorauthpresent', classificationDigest: r['classificationDigest'] });
    expect(JSON.stringify(r)).not.toMatch(/witness|"cells":\[|"regions"|"true"|"false"|"Statement"/u);
    // The outcome names the declaration it rests on, and only when it was given.
    const declared = (x: Json): boolean => (x['assumptions'] as { assumptionId: string }[]).some((a) => a.assumptionId === MFA.assumptionId);
    const without = printed(await classify(options(at, { ...given, domains: null })));
    expect([declared(r), declared(without), without['domains']]).toEqual([true, false, 0]);
  });

  it('uses the policies of the groups of a user only when their evidence is given', async () => {
    const at = await worldRun({
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
        { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
      ],
    });
    const w = groupWorld({ ops: { ask: doc(allow()) } });
    const fixture = scratch.fresh('groups');
    mkdirSync(fixture);
    for (const [name, bytes] of w.documents) writeFileSync(path.join(fixture, name), bytes);
    writeFileSync(path.join(fixture, 'group-bundle.json'), JSON.stringify(w.bundle()));
    const byBob = saved('request.json', request({ principalArn: BOB }));
    const config = { ...CONFIG, scope: { partition: 'aws', accountIds: [MEMBER] } };
    const groups = { fixture, config: saved('group-config.json', config) };
    const before = tree(at.workspace);

    expect(printed(await classify(options(at, { request: byBob })))).toMatchObject({ outcome: 'UNKNOWN', groupEvidence: false });
    expect(printed(await classify(options(at, { request: byBob, groups })))).toMatchObject({ outcome: 'VALIDATED', groupEvidence: true, verificationStatus: 'VERIFIED' });
    const claim = saved('claim.json', printed(await classify(options(at, { request: byBob, groups, output: 'claim' }))));
    expect(printed(await verifyClassification({ ...options(at, { request: byBob, groups }), classification: claim }))).toMatchObject({ outcome: 'VALIDATED', verificationStatus: 'VERIFIED' });
    // The same claim without the evidence it was made from.
    expect(printed(await verifyClassification({ ...options(at, { request: byBob }), classification: claim }))).toMatchObject({ outcome: 'UNKNOWN', verificationStatus: 'FAILED' });
    // Evidence for another analysis time does not belong to the run.
    const late = { fixture, config: saved('group-config.json', { ...config, analysisAsOf: '2026-12-01T01:00:00Z' }) };
    expect(await classify(options(at, { request: byBob, groups: late }))).toMatchObject({ kind: 'input-error', stage: 'groups' });
    expect(tree(at.workspace)).toBe(before);
  });

  it('does not give the outcome of a claim the verification does not support, and releases the evaluator', async () => {
    const at = await worldRun({});
    let [calls, disposed] = [0, 0];
    // The engine is answered first; the verifier gets another answer.
    const unsteady = (deadlineMs: number): Evaluator => {
      const real = workerFactory(deadlineMs);
      return {
        evaluate: async (call) => {
          calls += 1;
          const run = await real.evaluate(call);
          return calls === 1 || run.observation.kind !== 'evaluated' ? run : { ...run, observation: { ...run.observation, decision: 'ImplicitlyDenied', grants: [] } };
        },
        dispose: async () => {
          disposed += 1;
          await real.dispose();
        },
      };
    };
    const r = printed(await classify(options(at, { evaluatorFactory: unsteady })));
    expect(calls).toBeGreaterThan(1);
    expect(r['outcome']).toBe('UNKNOWN');
    expect(r['verificationStatus']).not.toBe('VERIFIED');
    expect(r['engineStatus']).toBe('allowed-in-every-region');
    expect(r['meaning']).toBe(OUTCOME_MEANING.UNKNOWN);
    expect(disposed).toBe(1);
  });
});

describe('verify-classification', () => {
  it('prints for a saved claim what classify printed, and never what an altered claim says', async () => {
    const at = await worldRun({});
    const o = options(at);
    const summary = printed(await classify(o));
    const claim = RequestClassification.parse(printed(await classify({ ...o, output: 'claim' })));
    const before = tree(at.workspace);
    const check = async (value: unknown, over: Partial<ClassifyOptions> = {}): Promise<CommandOutcome> => verifyClassification({ ...o, ...over, classification: saved('claim.json', value) });

    expect(printed(await check(claim))).toEqual({ ...summary, command: 'verify-classification' });
    expect(summary['outcome']).toBe('VALIDATED');

    const denied = { ...claim, engineStatus: 'denied-in-every-region', cells: claim.cells.map((c) => ({ ...c, decision: 'deny', basis: 'explicit-deny' })) };
    const [r] = [printed(await check(denied))];
    expect(r).toMatchObject({ outcome: 'UNKNOWN', verificationStatus: 'FAILED', engineStatus: 'denied-in-every-region' });
    expect(r['failed']).not.toEqual([]);
    // The claim of one request for another request.
    expect(printed(await check(claim, { request: saved('request.json', request({ requestId: 'req-2' })) }))).toMatchObject({ outcome: 'UNKNOWN', verificationStatus: 'FAILED' });
    // What classify prints is not a claim.
    expect(await check(summary)).toMatchObject({ kind: 'input-error', stage: 'classification', issues: expect.arrayContaining([expect.objectContaining({ path: 'schema' })]) as unknown });
    expect(await check('{')).toMatchObject({ kind: 'input-error', stage: 'classification' });
    expect(tree(at.workspace)).toBe(before);
  });

  it('does not support a claim made from other evidence', async () => {
    const allowed = await worldRun({});
    const refused = await worldRun({
      principals: [
        { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { ask: doc(allow(), deny()) }, boundary: null },
        { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
      ],
    });
    const classification = saved('claim.json', printed(await classify(options(allowed, { output: 'claim' }))));
    expect(printed(await classify(options(refused)))['outcome']).toBe('REJECTED');
    expect(printed(await verifyClassification({ ...options(refused), classification }))).toMatchObject({ outcome: 'UNKNOWN', verificationStatus: 'FAILED' });
  });

  it('does not reach the engine, and classify does', async () => {
    const engine = async (entry: string): Promise<number> => ((await trustedModules(ROOT, [entry])) ?? ['validation/none']).filter((m) => m.startsWith('validation/')).length;
    expect(await engine('application/verify-classification.js')).toBe(0);
    expect(await engine('application/classify.js')).toBeGreaterThan(0);
  });
});

describe('the command line', () => {
  const cli = async (args: string[]): Promise<{ code: number; out: string; err: string }> => {
    const [out, err]: [string[], string[]] = [[], []];
    const code = await runCli(args, { out: (l) => out.push(l), error: (l) => err.push(l) });
    return { code, out: out.join('\n'), err: err.join('\n') };
  };

  it('takes one supplied request and has no option that looks for one', async () => {
    const base = ['--workspace', 'w', '--run', 'r', '--request', 'q'];
    for (const args of [
      ['classify'],
      ['classify', '--workspace', 'w', '--run', 'r'],
      ['classify', ...base, '--output', 'all'],
      ['classify', ...base, '--group-fixture', 'g'],
      ['classify', ...base, '--group-config', 'g'],
      ['classify', ...base, '--request', 'q2'],
      ['classify', ...base, '--classification', 'c'],
      ['classify', ...base, '--search', 'x'],
      ['classify', ...base, '--principal', 'x'],
      ['classify', ...base, '--action', 'x'],
      ['verify-classification', ...base],
      ['verify-classification', ...base, '--classification', 'c', '--output', 'claim'],
      ['verify-classification', ...base, '--classification', 'c', '--group-fixture', 'g'],
    ]) {
      const r = await cli(args);
      expect([r.code, r.out], args.join(' ')).toEqual([EXIT_USAGE, '']);
    }
    const help = (await cli(['--help'])).out;
    for (const command of ['classify', 'verify-classification']) expect(help).toContain(`  ${command} --workspace`);
  });

  it('says that a request is allowed only of the model', () => {
    for (const text of Object.values(OUTCOME_MEANING)) {
      if (/allow/iu.test(text)) expect(text).toMatch(/\bmodel\b/iu);
      if (/is allowed/iu.test(text)) expect(text).toMatch(/not an authorization/u);
    }
    expect(OUTCOME_MEANING.UNKNOWN).toContain('neither an allowance nor a denial');
  });

  it('refuses what it cannot read, and creates no workspace', async () => {
    const missing = scratch.fresh('no-workspace');
    const q = saved('request.json', request());
    expect((await cli(['classify', '--workspace', missing, '--run', 'a'.repeat(64), '--request', q])).code).toBe(EXIT_IOERR);
    expect(existsSync(missing)).toBe(false);
    const empty = scratch.fresh('empty');
    mkdirSync(empty);
    expect((await cli(['classify', '--workspace', empty, '--run', 'a'.repeat(64), '--request', q])).code).toBe(EXIT_IOERR);
    expect(readdirSync(empty)).toEqual([]);

    const at = await worldRun({});
    const base = ['classify', '--workspace', at.workspace, '--run', at.run, '--request'];
    expect((await cli(['classify', '--workspace', at.workspace, '--run', 'a'.repeat(64), '--request', q])).code).toBe(EXIT_IOERR);
    for (const [file, stage] of [
      [scratch.fresh('none.json'), 'request'],
      [saved('bad.json', '{"a":1,"a":2}'), 'request'],
      [saved('bad.json', request({ action: 'nonsense' })), 'classification'],
      [saved('bad.json', { ...request(), extra: true }), 'classification'],
    ] as const) {
      const r = await cli([...base, file]);
      expect([r.code, r.out]).toEqual([EXIT_DATAERR, '']);
      expect(JSON.parse(r.err)).toMatchObject({ result: 'input-error', stage, published: false });
    }
    const domains = await cli([...base, q, '--domains', saved('bad.json', { key: 'x' })]);
    expect([domains.code, (JSON.parse(domains.err) as Json)['stage']]).toEqual([EXIT_DATAERR, 'domains']);
    expect(EXIT_OK).toBe(0);
  });
});
