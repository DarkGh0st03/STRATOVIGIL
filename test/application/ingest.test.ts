// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * End-to-end ingestion (M1d): synthetic fixture -> raw store -> snapshot and
 * coverage -> graph -> candidate records -> run manifest. Also the initial
 * ST11 checks (semantic configuration binding) and the input-error paths.
 * Every test uses its own temporary workspace outside the source tree.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { EXIT_DATAERR, EXIT_OK, runCli } from '../../src/application/cli.js';
import { ingest, type IngestOptions, type IngestOutcome } from '../../src/application/ingest.js';
import { CandidateRecords, Snapshot } from '../../src/domain/index.js';

// End-to-end ingests on the real file system: an explicit bound instead of the 5 s default, which a loaded host can exceed.
vi.setConfig({ testTimeout: 30_000, hookTimeout: 60_000 });

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FIXTURE = path.join(root, 'test', 'fixtures', 'm1', 'basic');
const CONFIG = path.join(FIXTURE, 'ingest-config.json');
const CANDIDATES = path.join(FIXTURE, 'candidates.json');

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-m1d-'));
let counter = 0;
function fresh(name: string): string {
  counter += 1;
  return path.join(scratch, `${String(counter)}-${name}`);
}

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

function options(overrides: Partial<IngestOptions> = {}): IngestOptions {
  return { fixture: FIXTURE, config: CONFIG, workspace: fresh('ws'), candidates: CANDIDATES, ...overrides };
}

interface Summary {
  runId: string;
  semanticDigest: string;
  semanticConfigDigest: string;
  outcome: string;
  outputs: Record<string, string>;
  counts: { candidates: Record<string, number> | null; policySlots: Record<string, number> };
  blockers: string[];
}

function published(outcome: IngestOutcome): Summary {
  if (outcome.kind !== 'published') throw new Error(`expected a published run, got ${JSON.stringify(outcome)}`);
  return outcome.summary as unknown as Summary;
}

function copyFixture(): string {
  const dir = fresh('fixture');
  cpSync(FIXTURE, dir, { recursive: true });
  return dir;
}

function editJson(file: string, edit: (value: Record<string, unknown>) => void): void {
  const value = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  edit(value);
  writeFileSync(file, JSON.stringify(value, null, 2));
}

function configVariant(edit: (value: Record<string, unknown>) => void): string {
  const file = path.join(fresh('config'), 'ingest-config.json');
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, readFileSync(CONFIG));
  editJson(file, edit);
  return file;
}

async function readCanonical(workspace: string, sha256: string): Promise<unknown> {
  const store = await FsArtifactStore.open(workspace);
  try {
    const listed = await store.listRuns();
    if (!listed.ok) throw new Error(listed.error.message);
    const run = await store.readRun(listed.value[0] ?? '');
    if (!run.ok) throw new Error(run.error.message);
    const output = run.value.manifest.semantic.outputs.find((o) => o.ref.sha256 === sha256);
    if (output === undefined) throw new Error(`no output ${sha256}`);
    const bytes = await store.read(output.ref);
    if (!bytes.ok) throw new Error(bytes.error.message);
    return JSON.parse(new TextDecoder().decode(bytes.value)) as unknown;
  } finally {
    await store.dispose();
  }
}

async function runIds(workspace: string): Promise<readonly string[]> {
  const store = await FsArtifactStore.open(workspace);
  try {
    const listed = await store.listRuns();
    if (!listed.ok) throw new Error(listed.error.message);
    return listed.value;
  } finally {
    await store.dispose();
  }
}

describe('ingest: published run', () => {
  it('publishes a verifiable run with snapshot, manifest, graph and candidate records', async () => {
    const opts = options();
    const summary = published(await ingest(opts));
    expect(summary.outcome).toBe('snapshot-published-with-gaps');
    expect(Object.keys(summary.outputs).sort()).toEqual(['candidate-records', 'graph', 'snapshot', 'snapshot-manifest']);

    const store = await FsArtifactStore.open(opts.workspace);
    try {
      expect(await store.listRuns()).toEqual({ ok: true, value: [summary.runId] });
      const run = await store.readRun(summary.runId);
      expect(run.ok).toBe(true);
      if (!run.ok) return;
      expect(run.value.manifest.semanticDigest).toBe(summary.semanticDigest);
      expect(run.value.manifest.semantic.inputs.map((i) => i.role)).toEqual(
        expect.arrayContaining(['ingest-config', 'fixture-bundle', 'policy-document', 'candidate-set']),
      );
      if (run.value.manifest.schema !== 'stratovigil.run-manifest/v0.1') throw new Error('not an ingest run');
      expect(run.value.manifest.semantic.validityGates).toEqual([expect.objectContaining({ status: 'not-run' })]);
    } finally {
      await store.dispose();
    }

    const snapshot = Snapshot.parse(await readCanonical(opts.workspace, summary.outputs['snapshot'] ?? ''));
    expect(snapshot.semanticConfigDigest).toBe(summary.semanticConfigDigest);
    const records = CandidateRecords.parse(await readCanonical(opts.workspace, summary.outputs['candidate-records'] ?? ''));
    expect(new Set(records.records.map((r) => r.outcome))).toEqual(new Set(['UNKNOWN', 'INPUT_ERROR']));
  });

  it('keeps the gaps of the fixture visible instead of hiding them', async () => {
    const summary = published(await ingest(options()));
    expect(summary.blockers).toEqual(
      expect.arrayContaining(['collection-access-denied', 'emulator-gap', 'evidence-not-fresh', 'rejected-document', 'scope-gap', 'slot-unknown']),
    );
    expect(summary.counts.policySlots['unknown']).toBeGreaterThan(0);
    expect(summary.counts.policySlots['present-content-unknown']).toBeGreaterThan(0);
  });

  it('retains the ERR-10 duplicate-key bytes as a rejected document, never as normalised content', async () => {
    const opts = options();
    const summary = published(await ingest(opts));
    const snapshot = Snapshot.parse(await readCanonical(opts.workspace, summary.outputs['snapshot'] ?? ''));
    const slot = snapshot.policySlots.find((s) => s.content.state === 'document' && s.content.document.file === 'policies/dup-statement.json');
    expect(slot?.status).toBe('present-content-unknown');
    expect(slot?.content).toMatchObject({ document: { state: 'rejected', category: 'duplicate-key', pointer: '/Statement/0' } });
  });

  it('produces no verdict field anywhere in the summary', async () => {
    const summary = published(await ingest(options()));
    const text = JSON.stringify(summary);
    for (const word of ['ACCEPTED', 'REJECTED', 'ALLOW', 'DENY', '"verdict"']) expect(text).not.toContain(word);
  });
});

describe('ingest: reproducibility', () => {
  it('replays into another workspace with identical semantic digest and outputs', async () => {
    const first = published(await ingest(options()));
    const second = published(await ingest(options()));
    expect(second.semanticDigest).toBe(first.semanticDigest);
    expect(second.outputs).toEqual(first.outputs);
    expect(second.semanticConfigDigest).toBe(first.semanticConfigDigest);
  });

  it('replays into the same workspace without overwriting objects', async () => {
    const workspace = fresh('ws');
    const first = published(await ingest(options({ workspace })));
    const second = published(await ingest(options({ workspace })));
    expect(second.semanticDigest).toBe(first.semanticDigest);
    const ids = await runIds(workspace);
    // Execution metadata (timestamps, RSS) differs, so each run has its own id.
    expect(new Set(ids)).toEqual(new Set([first.runId, second.runId]));
  });
});

describe('ingest: semantic configuration binding (ST11 initial)', () => {
  const variants: [string, (c: Record<string, unknown>) => void][] = [
    ['analysis time', (c) => { c['analysisAsOf'] = '2026-12-02T00:00:00Z'; }],
    ['assumptions', (c) => { c['assumptions'] = [{ assumptionId: 'A-SYN-2', statement: 'changed', scope: 'run' }]; }],
    ['freshness policy', (c) => { (c['freshness'] as Record<string, unknown>)['defaultMaxAgeSeconds'] = 86400; }],
    ['freshness policy version', (c) => { (c['freshness'] as Record<string, unknown>)['policyVersion'] = 'm1-demo-2'; }],
    ['scope regions', (c) => { (c['scope'] as Record<string, unknown>)['regions'] = ['us-east-1', 'eu-west-1']; }],
    ['scope accounts', (c) => { (c['scope'] as Record<string, unknown>)['accountIds'] = ['111111111111']; }],
    ['consistency window', (c) => { c['consistencyWindowSeconds'] = 0; }],
    ['source precedence', (c) => { c['sourcePrecedence'] = ['emu', 'api']; }],
  ];

  it.each(variants)('a change to the %s changes the semantic configuration digest', async (_name, edit) => {
    const base = published(await ingest(options({ candidates: null })));
    const changed = published(await ingest(options({ config: configVariant(edit), candidates: null })));
    expect(changed.semanticConfigDigest).not.toBe(base.semanticConfigDigest);
    expect(changed.semanticDigest).not.toBe(base.semanticDigest);
    expect(changed.outputs['snapshot']).not.toBe(base.outputs['snapshot']);
  });

  it('reformatting the configuration file (whitespace, member order) does not change the digest', async () => {
    const base = published(await ingest(options({ candidates: null })));
    const file = path.join(fresh('config'), 'ingest-config.json');
    mkdirSync(path.dirname(file), { recursive: true });
    const value = JSON.parse(readFileSync(CONFIG, 'utf8')) as Record<string, unknown>;
    const reordered = Object.fromEntries(Object.entries(value).reverse());
    writeFileSync(file, JSON.stringify(reordered));
    const reformatted = published(await ingest(options({ config: file, candidates: null })));
    expect(reformatted.semanticConfigDigest).toBe(base.semanticConfigDigest);
    expect(reformatted.outputs['snapshot']).toBe(base.outputs['snapshot']);
    // The raw configuration bytes are still recorded as an input, so the run differs.
    expect(reformatted.semanticDigest).not.toBe(base.semanticDigest);
  });
});

describe('ingest: input errors publish no run', () => {
  async function expectInputError(opts: IngestOptions, stage: string): Promise<void> {
    const outcome = await ingest(opts);
    expect(outcome).toMatchObject({ kind: 'input-error', stage });
    expect(await runIds(opts.workspace).catch(() => [])).toEqual([]);
  }

  it('rejects a bundle with a duplicate key', async () => {
    const dir = copyFixture();
    const file = path.join(dir, 'bundle.json');
    const text = readFileSync(file, 'utf8');
    writeFileSync(file, text.replace('"bundleId": "m1-basic",', '"bundleId": "m1-basic", "bundleId": "other",'));
    await expectInputError(options({ fixture: dir }), 'bundle');
  });

  it('rejects a bundle with an unknown member', async () => {
    const dir = copyFixture();
    editJson(path.join(dir, 'bundle.json'), (b) => { b['verdict'] = 'ACCEPTED'; });
    await expectInputError(options({ fixture: dir }), 'bundle');
  });

  it('rejects a missing or malformed configuration', async () => {
    await expectInputError(options({ config: path.join(fresh('none'), 'missing.json') }), 'config');
    await expectInputError(options({ config: configVariant((c) => { c['scope'] = 'everything'; }) }), 'config');
  });

  it('rejects a malformed candidate set file as a whole', async () => {
    const file = path.join(fresh('cands'), 'candidates.json');
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({ schema: 'stratovigil.candidate-set/v0.1', candidates: [] }));
    await expectInputError(options({ candidates: file }), 'candidates');
  });

  it('refuses a workspace inside the source tree, except under .stratovigil/', async () => {
    const outcome = await ingest(options({ workspace: path.join(root, 'src', 'workspace-here') }));
    expect(outcome).toMatchObject({ kind: 'input-error', stage: 'workspace' });
    const upper = await ingest(options({ workspace: path.join(root.toUpperCase(), 'docs', 'ws') }));
    expect(upper.kind === 'input-error' || process.platform !== 'win32').toBe(true);
  });

  it('exits 65 from the CLI with a structured error and no run', async () => {
    const dir = copyFixture();
    writeFileSync(path.join(dir, 'bundle.json'), '{"schema": ');
    const workspace = fresh('ws');
    const error: string[] = [];
    const code = await runCli(['ingest', '--fixture', dir, '--config', CONFIG, '--workspace', workspace], { out: () => undefined, error: (l) => error.push(l) });
    expect(code).toBe(EXIT_DATAERR);
    expect(JSON.parse(error.join('\n'))).toMatchObject({ result: 'input-error', stage: 'bundle', published: false });
    expect(await runIds(workspace)).toEqual([]);
  });
});

describe('ingest: untrusted document paths and sizes', () => {
  async function documentOf(opts: IngestOptions, file: string): Promise<unknown> {
    const summary = published(await ingest(opts));
    const snapshot = Snapshot.parse(await readCanonical(opts.workspace, summary.outputs['snapshot'] ?? ''));
    const slot = snapshot.policySlots.find((s) => s.content.state === 'document' && s.content.document.file === file);
    return slot === undefined ? undefined : { status: slot.status, content: slot.content };
  }

  /** The observation naming `file` and the slot it describes (M1-R3: rejected paths are acquisition failures). */
  async function acquisitionOf(opts: IngestOptions, file: string): Promise<{ observation: unknown; slotStatus: string | undefined }> {
    const summary = published(await ingest(opts));
    const snapshot = Snapshot.parse(await readCanonical(opts.workspace, summary.outputs['snapshot'] ?? ''));
    const observation = snapshot.observations.find((o) => o.documents.some((d) => d.file === file));
    const slot = snapshot.policySlots.find((s) => s.evidence.includes(observation?.observationId ?? ''));
    return { observation: observation === undefined ? undefined : { status: observation.status, reason: observation.reason, documents: observation.documents }, slotStatus: slot?.status };
  }

  it('rejects a lexical traversal as an input error before any file is read (no run published)', async () => {
    const dir = copyFixture();
    writeFileSync(path.join(path.dirname(dir), 'outside.json'), '{"Version":"2012-10-17","Statement":[]}');
    const file = path.join(dir, 'bundle.json');
    writeFileSync(file, readFileSync(file, 'utf8').replace('"policies/app-inline.json"', '"../outside.json"'));
    const opts = options({ fixture: dir });
    const outcome = await ingest(opts);
    expect(outcome).toMatchObject({ kind: 'input-error', stage: 'bundle', issues: [{ code: 'document-path' }] });
    const store = await FsArtifactStore.open(opts.workspace);
    expect(await store.listRuns()).toEqual({ ok: true, value: [] });
    await store.dispose();
  });

  it('records a junction escaping the fixture as an acquisition failure, never as usable evidence', async () => {
    const dir = copyFixture();
    const outside = fresh('outside');
    cpSync(path.join(dir, 'policies'), outside, { recursive: true });
    rmSync(path.join(dir, 'policies'), { recursive: true, force: true });
    symlinkSync(outside, path.join(dir, 'policies'), 'junction');
    const result = await acquisitionOf(options({ fixture: dir }), 'policies/app-inline.json');
    expect(result.observation).toMatchObject({
      status: 'error',
      reason: expect.stringContaining('document-acquisition-failed: policies/app-inline.json (path-refused)') as unknown,
      documents: [{ state: 'not-retained', reason: 'path-refused' }],
    });
    expect(result.slotStatus).not.toBe('present');
  });

  it('records an oversized document as not retained with its observed size', async () => {
    const dir = copyFixture();
    const big = `{"Version":"2012-10-17","Statement":[],"Padding":"${'x'.repeat(300_000)}"}`;
    writeFileSync(path.join(dir, 'policies', 'app-inline.json'), big);
    expect(await documentOf(options({ fixture: dir }), 'policies/app-inline.json')).toMatchObject({
      status: 'present-content-unknown',
      content: { document: { state: 'not-retained', reason: 'over-retention-bound', observedSize: Buffer.byteLength(big) } },
    });
  });

  it('records a missing document file as an acquisition failure, never as an empty policy', async () => {
    const dir = copyFixture();
    rmSync(path.join(dir, 'policies', 'app-inline.json'));
    const result = await acquisitionOf(options({ fixture: dir }), 'policies/app-inline.json');
    expect(result.observation).toMatchObject({
      status: 'error',
      reason: expect.stringContaining('(missing-file)') as unknown,
      documents: [{ state: 'not-retained', reason: 'missing-file' }],
    });
    expect(result.slotStatus).not.toBe('present');
    expect(result.slotStatus).not.toBe('known-absent');
  });

  it('runs the CLI end to end with exit 0', async () => {
    const out: string[] = [];
    const code = await runCli(['ingest', '--fixture', FIXTURE, '--config', CONFIG, '--workspace', fresh('ws'), '--candidates', CANDIDATES], {
      out: (l) => out.push(l),
      error: () => undefined,
    });
    expect(code).toBe(EXIT_OK);
    expect(JSON.parse(out.join('\n'))).toMatchObject({ result: 'run-published' });
  });
});
