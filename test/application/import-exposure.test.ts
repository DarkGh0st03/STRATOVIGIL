// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `import-exposure`, and what `report` and `explain` repeat of it: it is bound
 * to one ingest run, no command that gives an outcome takes it, and no
 * outcome differs with it in the store. Synthetic evidence, real evaluator.
 */
import { cpSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { baseline } from '../../src/application/benchmark/baseline.js';
import { classify } from '../../src/application/classify.js';
import { classifyPath } from '../../src/application/classify-path.js';
import { runCli } from '../../src/application/cli.js';
import { verifyClassification } from '../../src/application/verify-classification.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { ExposureRecord, ExposureRunManifest, LONG_TERM_CAPABILITY, PATH_SPEC_SCHEMA, Report, type AnyRunManifest } from '../../src/domain/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { MEMBER } from '../validation/world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, doc, trusts } from '../verification/request-world.js';
import { SCRATCH, groupRun, options, printed, request, saved, tree, worldRun, type At, type Json } from './classify-world.js';
import { ROOT, requireBuild, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });

const [KNOWN, SILENT] = ['arn:aws:s3:::known-bucket', 'arn:aws:s3:::silent-bucket'];
const BUCKET = (arn: string) => ({ arn, type: 'AWS::S3::Bucket', account: MEMBER, policy: null });
const claim = (claimId: string, resourceArn: string, value: string, observedAt = '2026-12-01T00:00:00Z'): Json => ({ claimId, resourceArn, claim: value, observedAt });
const evidence = (claims: readonly Json[], over: Json = {}): Json => ({ schema: 'stratovigil.exposure-evidence/v0.1', evidenceId: 'e-1', origin: 'synthetic', source: { tool: 'some-scanner', toolVersion: '4.2', method: 'active-probe' }, claims, ...over });

interface Ran {
  readonly code: number;
  readonly out: string;
  readonly error: string;
}
async function cli(...args: string[]): Promise<Ran> {
  const [out, error]: [string[], string[]] = [[], []];
  const code = await runCli(args, { out: (l) => out.push(l), error: (l) => error.push(l) });
  return { code, out: out.join('\n'), error: error.join('\n') };
}
const json = (r: Ran): Json => {
  if (r.code !== 0) throw new Error(r.error);
  return JSON.parse(r.out) as Json;
};
const failed = (r: Ran): unknown => {
  if (r.error === '') return [r.code, 'nothing failed'];
  const e = JSON.parse(r.error) as { stage: string; issues: { code: string }[] };
  return [r.code, r.out, e.stage, e.issues[0]?.code];
};

let AT: At;
let CLASSIFIED: string;
let VERIFIED: string;
const over = (at: At, ...more: string[]): string[] => ['--workspace', at.workspace, '--run', at.run, ...more];
const load = async (at: At, value: unknown): Promise<Json> => json(await cli('import-exposure', ...over(at, '--exposure', saved('exposure.json', value))));
/** The same workspace in another place, so that a test may add to it. */
function copied(at: At): At {
  const workspace = SCRATCH.fresh('copy');
  cpSync(at.workspace, workspace, { recursive: true });
  return { ...at, workspace };
}
const SHOWN = [claim('c-1', KNOWN, 'exposed'), claim('c-2', 'arn:aws:s3:::elsewhere', 'not-exposed'), claim('c-3', TARGET, 'exposed'), claim('c-4', TARGET, 'undetermined'), claim('c-5', KNOWN, 'not-exposed', 'unknown')];

beforeAll(async () => {
  requireBuild();
  AT = await worldRun({ resources: [BUCKET(KNOWN), BUCKET(SILENT)] });
  CLASSIFIED = String(printed(await classify(options(AT, { output: 'run' })))['runId']);
  VERIFIED = String(printed(await verifyRun({ workspace: AT.workspace, run: CLASSIFIED, evaluatorFactory: workerFactory }))['runId']);
});
afterAll(() => {
  SCRATCH.dispose();
});

async function stored(at: At, run: string): Promise<{ readonly manifest: AnyRunManifest; readonly read: (sha256: string, kind: 'raw' | 'canonical', size: number) => Promise<Uint8Array> }> {
  const store = await FsArtifactStore.open(at.workspace);
  const found = await store.readRun(run);
  if (!found.ok) throw new Error(found.error.message);
  return {
    manifest: found.value.manifest,
    read: async (sha256, kind, size) => {
      const bytes = await store.read({ kind, sha256, size });
      if (!bytes.ok) throw new Error(bytes.error.message);
      return bytes.value;
    },
  };
}

describe('import-exposure', () => {
  it('stores the bytes it was given and the record made from them, bound to the ingest run', async () => {
    const at = copied(AT);
    const text = `${JSON.stringify(evidence(SHOWN), null, 3)}\n`;
    const r = await load(at, text);
    expect(r).toEqual({
      result: 'run-published',
      command: 'import-exposure',
      note: 'imported as the source reported it; nothing was checked and no outcome depends on it',
      runId: expect.any(String) as unknown,
      semanticDigest: expect.any(String) as unknown,
      validation: 'not-validated-by-stratovigil',
      evidenceId: 'e-1',
      resources: { 'reported-not-exposed': 1, unknown: 2 },
      notInSnapshot: 1,
      coverage: { snapshotResources: 2, withClaim: 1, withoutClaim: 1 },
    });
    const { manifest, read } = await stored(at, String(r['runId']));
    const { semantic, provenance } = ExposureRunManifest.parse(manifest);
    const ingest = (await stored(at, at.run)).manifest;
    expect(new TextDecoder().decode(await read(semantic.inputs[0].ref.sha256, 'raw', semantic.inputs[0].ref.size))).toBe(text);
    expect(semantic.dependsOn).toEqual([{ role: 'ingest-run', semanticDigest: ingest.semanticDigest }]);
    expect(provenance.dependsOnRuns).toEqual([{ role: 'ingest-run', runId: at.run }]);
    expect(semantic.semanticConfigDigest).toBe(ingest.semantic.semanticConfigDigest);
    const { ref } = semantic.outputs[0];
    expect(ExposureRecord.parse(JSON.parse(new TextDecoder().decode(await read(ref.sha256, 'canonical', ref.size)))).coverage.listed).toEqual([SILENT]);
    // The same evidence gives the same semantic digest, and the command left its two records.
    expect((await load(at, text))['semanticDigest']).toBe(r['semanticDigest']);
    const operations = readdirSync(path.join(at.workspace, 'operations')).sort().map((f) => JSON.parse(readFileSync(path.join(at.workspace, 'operations', f), 'utf8')) as Json).filter((o) => o['command'] === 'import-exposure');
    expect(operations.map((o) => [o['state'], o['run'], o['files']])).toEqual(['ended', 'started', 'ended', 'started'].map((s) => [s, at.run, [{ role: 'exposure', sha256: sha256Hex(new TextEncoder().encode(text)) }]]));
  });

  it('writes apart from a workspace that it only reads', async () => {
    const [before, into] = [tree(AT.workspace), SCRATCH.fresh('into')];
    const file = saved('exposure.json', evidence(SHOWN));
    const r = json(await cli('import-exposure', '--base', AT.workspace, '--into', into, '--run', AT.run, '--exposure', file));
    expect(tree(AT.workspace)).toBe(before);
    expect(r['completeWith']).toBe('the bases it was made over');
    const text = await cli('explain', '--base', AT.workspace, '--base', into, '--run', CLASSIFIED, '--exposure', String(r['runId']));
    expect([text.code, text.error]).toEqual([0, '']);
  });

  it.each<[string, () => string, string]>([
    ['is not JSON', () => saved('x.json', '{'), 'unexpected-end'],
    ['has a member twice', () => saved('x.json', JSON.stringify(evidence([])).replace('"origin"', '"origin":"synthetic","origin"')), 'duplicate-key'],
    ['does not follow the contract', () => saved('x.json', evidence([], { note: 'x' })), 'malformed-evidence'],
    ['is larger than the bound', () => saved('x.json', `${JSON.stringify(evidence([]))}${' '.repeat(8 * 1024 * 1024)}`), 'file-over-bound'],
    ['is not there', () => SCRATCH.fresh('none.json'), 'file-missing'],
  ])('publishes nothing from a file that %s', async (_name, file, code) => {
    const at = copied(AT);
    const runs = readdirSync(path.join(at.workspace, 'runs')).length;
    const r = await cli('import-exposure', ...over(at, '--exposure', file()));
    const [exit, out, stage, found] = failed(r) as [number, string, string, string];
    expect([exit, out, stage]).toEqual([65, '', 'exposure']);
    expect(code === 'unexpected-end' || code === 'duplicate-key' ? found.length > 0 : found === code).toBe(true);
    expect(readdirSync(path.join(at.workspace, 'runs'))).toHaveLength(runs);
  });

  it('takes an ingest run only, and all of its arguments', async () => {
    const file = saved('exposure.json', evidence([]));
    expect(failed(await cli('import-exposure', '--workspace', AT.workspace, '--run', CLASSIFIED, '--exposure', file))).toEqual([65, '', 'ingest-run-integrity', 'not-an-ingest-run']);
    expect((await cli('import-exposure', ...over(AT))).code).toBe(64);
    expect((await cli('import-exposure', '--workspace', AT.workspace, '--exposure', file)).code).toBe(64);
    expect((await cli('import-exposure', ...over(AT, '--exposure', file, '--request', file))).code).toBe(64);
  });
});

describe('no outcome depends on it', () => {
  type Grouped = Pick<Awaited<ReturnType<typeof groupRun>>, 'at' | 'groups'>;
  /** One step by a user whose group allows it. */
  const spec = (): Json => ({
    schema: PATH_SPEC_SCHEMA,
    historyId: 'h-1',
    start: BOB,
    candidate: {
      candidateId: 'declared-1',
      initialState: { foothold: { kind: 'principal', arn: BOB }, capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
      goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: { kind: 'principal', arn: TARGET } },
      transitions: [{ step: 1, family: 'assume-role', actor: { kind: 'principal', arn: BOB }, target: { kind: 'principal', arn: TARGET }, parameters: [{ name: 'RoleSessionName', value: 'session-s1' }] }],
      controlledParameters: [],
      assumptions: [{ assumptionId: 'no-endpoint', statement: 'nothing else is on the network' }],
      domain: { accountIds: [MEMBER], regions: [], services: ['sts'] },
      bounds: { maxSteps: 4, maxBranches: 1, maxEvaluations: 8 },
    },
    steps: [{ kind: 'assume-role', stepId: 's1', roleArn: TARGET, sessionName: 'session-s1', sourceIdentity: null, sessionTags: [], transitiveTagKeys: [], sessionPolicy: false }],
    requests: [{ stepId: 's1', spec: request({ principalArn: BOB }), domains: [] }],
  });

  /** Everything the commands with an outcome give, without the parts of a run that hold times. */
  async function outcomes({ at, groups }: Grouped): Promise<unknown> {
    const [asked, declared, output] = [options(at, { request: saved('request.json', request({ principalArn: BOB })), groups }), saved('path.json', spec()), SCRATCH.fresh('baseline.json')];
    const claim = printed(await classify({ ...asked, output: 'claim' }));
    const runs = [];
    for (const r of [printed(await classify({ ...asked, output: 'run' })), printed(await classifyPath({ ...at, path: declared, groups, evaluatorFactory: workerFactory }))]) {
      const v = printed(await verifyRun({ workspace: at.workspace, run: String(r['runId']), evaluatorFactory: workerFactory }));
      runs.push([r['semanticDigest'], r['outcome'], v['semanticDigest'], v['verificationStatus'], v['outcome']]);
    }
    const checked = printed(await verifyClassification({ ...asked, classification: saved('claim.json', claim) }));
    const isolated = printed(await baseline({ ...at, path: declared, groups, output, evaluatorFactory: workerFactory }));
    return { claim, summary: printed(await classify(asked)), checked, runs, isolated, baseline: readFileSync(output, 'utf8') };
  }

  it('whatever is claimed about the resources and roles in question, in the same store', async () => {
    const { groups } = await groupRun();
    const first = await worldRun({
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
        { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), boundary: null },
      ],
      resources: [BUCKET(KNOWN)],
    });
    const before = await outcomes({ at: copied(first), groups });
    const each = [expect.any(String), 'VALIDATED', expect.any(String), 'VERIFIED', 'VALIDATED'];
    expect(before).toMatchObject({ summary: { outcome: 'VALIDATED' }, checked: { outcome: 'VALIDATED' }, runs: [each, each] });
    for (const claims of [
      [claim('c', TARGET, 'exposed'), claim('d', BOB, 'exposed'), claim('e', KNOWN, 'exposed')],
      [claim('c', TARGET, 'not-exposed'), claim('d', BOB, 'not-exposed')],
      [claim('c', TARGET, 'exposed'), claim('d', TARGET, 'not-exposed')],
    ]) {
      const at = copied(first);
      await load(at, evidence(claims));
      expect(await outcomes({ at, groups })).toEqual(before);
    }
  });

  it('and every command that takes a run refuses it by its kind', async () => {
    const at = copied(AT);
    const run = String((await load(at, evidence(SHOWN)))['runId']);
    const own = ['--workspace', at.workspace, '--run', run];
    const [asked, declared] = [saved('request.json', request()), saved('path.json', spec())];
    const kinds: Readonly<Record<string, readonly string[]>> = {
      validate: ['--spec', saved('spec.json', '{}')],
      verify: [],
      inspect: [],
      classify: ['--request', asked],
      'classify-path': ['--path', declared],
      baseline: ['--path', declared, '--output', SCRATCH.fresh('b.json')],
      'verify-classification': ['--request', asked, '--classification', saved('claim.json', '{}')],
      'import-exposure': ['--exposure', saved('exposure.json', evidence([]))],
      report: ['--format', 'json', '--output', SCRATCH.fresh('r.json')],
      explain: [],
    };
    for (const [command, more] of Object.entries(kinds)) {
      const [exit, out, , code] = failed(await cli(command, ...own, ...more)) as [number, string, string, string];
      expect([command, exit, out, ['wrong-run-kind', 'not-an-ingest-run'].includes(code)]).toEqual([command, 65, '', true]);
      if (!['report', 'explain', 'import-exposure'].includes(command)) expect([command, (await cli(command, ...over(at, ...more, '--exposure', run))).code]).toEqual([command, 64]);
    }
    // As the record of a verification it counts for nothing.
    expect(failed(await cli('explain', '--workspace', at.workspace, '--run', CLASSIFIED, '--verification', run))).toMatchObject([65, '', 'verify-classification-run', 'wrong-run-kind']);
  });

  it('because no module that decides, draws the graph, measures or scores names it', () => {
    const source = path.join(ROOT, 'src');
    const naming = readdirSync(source, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts') && /Exposure(?:Evidence|Record|State|Run|Source)\b|exposure(?:Record|View)|EXPOSURE_|import-exposure|exposure-(?:evidence|view)/u.test(readFileSync(path.join(source, f), 'utf8')));
    expect(naming.sort()).toEqual([
      'application/cli.ts', 'application/confinement/command.ts', 'application/exposure-view.ts', 'application/import-exposure.ts', 'application/result-view.ts',
      'domain/exposure-evidence.ts', 'domain/index.ts', 'domain/operation-record.ts', 'domain/result-view.ts', 'domain/run-manifest.ts',
      'evidence/exposure.ts', 'evidence/index.ts', 'reporting/document.ts', 'reporting/words.ts',
    ]);
  });
});

describe('a report', () => {
  const report = async (at: At, ...more: string[]): Promise<{ readonly bytes: string; readonly view: Report['view'] }> => {
    const output = SCRATCH.fresh('report.json');
    json(await cli('report', '--workspace', at.workspace, '--run', CLASSIFIED, '--verification', VERIFIED, '--format', 'json', '--output', output, ...more));
    const bytes = readFileSync(output, 'utf8');
    return { bytes, view: Report.parse(JSON.parse(bytes)).view };
  };

  it('repeats the claims next to the result, and changes nothing else', async () => {
    const at = copied(AT);
    const plain = await report(at);
    const run = String((await load(at, evidence(SHOWN)))['runId']);
    expect((await report(at)).bytes).toBe(plain.bytes);
    expect(plain.bytes).not.toContain('xposure');
    const { exposure, ...rest } = (await report(at, '--exposure', run)).view;
    expect(rest).toEqual(plain.view);
    const none = { exposed: 0, notExposed: 0, undetermined: 0 };
    expect(exposure).toEqual({
      validation: 'not-validated-by-stratovigil',
      runId: run,
      evidenceId: 'e-1',
      evidenceSha256: sha256Hex(new TextEncoder().encode(JSON.stringify(evidence(SHOWN)))),
      source: { tool: 'some-scanner', toolVersion: '4.2', method: 'active-probe' },
      // What the result names comes first. Every claim is seen also where the state is unknown.
      resources: [
        { arn: TARGET, inResult: true, inSnapshot: true, state: 'unknown', current: { exposed: 1, notExposed: 0, undetermined: 1 }, notCurrent: none },
        { arn: 'arn:aws:s3:::elsewhere', inResult: false, inSnapshot: false, state: 'reported-not-exposed', current: { ...none, notExposed: 1 }, notCurrent: none },
        { arn: KNOWN, inResult: false, inSnapshot: true, state: 'unknown', current: { ...none, exposed: 1 }, notCurrent: { ...none, notExposed: 1 } },
      ],
      omitted: 0,
      coverage: { snapshotResources: 2, withClaim: 1, withoutClaim: 1 },
    });
  });

  it('counts the resources over its bound, and keeps the one that the result names', async () => {
    const at = copied(AT);
    const run = String((await load(at, evidence([claim('t', TARGET, 'exposed'), ...Array.from({ length: 300 }, (_, i) => claim(`c${String(i)}`, `arn:aws:ec2:eu-west-1:${MEMBER}:instance/i-${String(i)}`, 'exposed'))])))['runId']);
    const { exposure } = (await report(at, '--exposure', run)).view;
    expect([exposure?.resources.length, exposure?.omitted, exposure?.resources[0]?.arn]).toEqual([256, 45, TARGET]);
  });

  it('says first that nothing was validated, also in the text', async () => {
    const at = copied(AT);
    const run = String((await load(at, evidence(SHOWN)))['runId']);
    const { out } = await cli('explain', '--workspace', at.workspace, '--run', CLASSIFIED, '--exposure', run);
    const [, part = ''] = out.split('\nInternet exposure reported by another tool\n');
    expect(part.split('\n').slice(1, 4).join('\n')).toContain('STRATOVIGIL did not validate this. It repeats what the named source reported, tested no connection, and the outcome does not depend on it.');
    expect(part).toContain('The source calls itself: "some-scanner", version "4.2"\nIt calls its method: "active-probe"\nIt calls the evidence: "e-1"\n');
    expect((await cli('explain', '--workspace', at.workspace, '--run', CLASSIFIED)).out).not.toContain('Internet exposure');
  });

  it('refuses an import for another ingest run, another kind of run and one that does not say what its evidence gives', async () => {
    const other = await worldRun({ resources: [BUCKET(KNOWN)] });
    const foreign = String((await load(other, evidence(SHOWN)))['runId']);
    const at = copied(AT);
    cpSync(other.workspace, at.workspace, { recursive: true });
    const shown = async (run: string): Promise<unknown> => failed(await cli('explain', '--workspace', at.workspace, '--run', CLASSIFIED, '--exposure', run));
    expect(await shown(foreign)).toEqual([65, '', 'exposure-run', 'other-ingest-run']);
    expect(await shown(VERIFIED)).toEqual([65, '', 'exposure-run', 'wrong-run-kind']);
    expect(await shown('0'.repeat(64))).toEqual([74, '', 'exposure-run', 'missing']);

    const own = String((await load(at, evidence(SHOWN)))['runId']);
    const manifest = ExposureRunManifest.parse((await stored(at, own)).manifest);
    const store = await FsArtifactStore.open(at.workspace);
    const { ref } = manifest.semantic.outputs[0];
    const bytes = await store.read(ref);
    if (!bytes.ok) throw new Error(bytes.error.message);
    const record = ExposureRecord.parse(JSON.parse(new TextDecoder().decode(bytes.value)));
    const forged = await store.putCanonical({ ...record, resources: record.resources.map((r) => ({ ...r, state: 'reported-not-exposed' })) });
    if (!forged.ok) throw new Error(forged.error.message);
    const { semantic, provenance } = manifest;
    const altered = async (change: Partial<ExposureRunManifest['semantic']>, from = provenance): Promise<unknown> => {
      const changed = { ...semantic, ...change };
      const digest = canonicalDigest(changed);
      const published = await store.publishRun({ ...manifest, semantic: changed, semanticDigest: digest.ok ? digest.value : '', provenance: from });
      return shown(published.ok ? published.value.runId : '');
    };
    const unlike = [65, '', 'exposure-run', 'not-reproducible'];
    expect(await altered({ outputs: [{ role: 'exposure-record', ref: forged.value }] })).toEqual(unlike);
    expect(await altered({ configuration: ref })).toEqual(unlike);
    expect(await altered({ versions: [] })).toEqual(unlike);
    expect(await altered({ inputs: [semantic.inputs[0], { role: 'snapshot', ref }] })).toEqual(unlike);
    expect(await altered({}, { dependsOnRuns: [{ role: 'ingest-run', runId: VERIFIED }] })).toEqual([65, '', 'exposure-run', 'other-ingest-run']);
    expect(await altered({})).toEqual([0, 'nothing failed']);
  });
});
