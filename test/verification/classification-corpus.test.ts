// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MC4 mutation corpus runner for classifications (M4c).
 *
 * Every entry is a real claim of the engine with one corruption, given to the
 * independent verifier with the true inputs. The answer must be the expected
 * verdict, the outcome UNKNOWN, and the named check must be among those that
 * do not pass.
 *
 * Controls: the committed valid claims are byte-identical to those of a fresh
 * run and are VERIFIED with their outcome; every committed entry is
 * byte-identical to its derivation; a checker that accepts everything, and one
 * that repeats the status of the claim, are reported for every entry.
 *
 * With STRATOVIGIL_WRITE_CORPUS=1 the files and their manifest entries are
 * written first. Review that change like any other.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { SuppliedRequestInput } from '../../src/application/request-classification.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { classifyHistory, classifyRequest, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import type { MemoryStore } from '../validation/memory-store.js';
import { BASES, CORRUPTIONS, HISTORY_BASE, HISTORY_BASES, REQUEST_BASES, WALK_BASE, entryPath, validPath, type Base, type RequestBase } from './classification-corpus.js';
import type { CorpusEntry, CorpusManifest } from './corpus-rules.js';
import { establishedCase, historyCase, type HistoryInput } from './history-classification-world.js';
import { supplied } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
const corpusDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'mutation-corpus');
const manifestPath = path.join(corpusDir, 'manifest.json');
const PROFILE = fragmentProfileDigest(fragmentProfile());

interface Verdict {
  readonly status: string;
  readonly outcome: string;
  readonly checks: readonly { readonly id: string; readonly status: string }[];
}
type Checker = (base: Base, claim: unknown) => Promise<Verdict>;

let evaluator: WorkerEvaluator;
const requests = new Map<Base, SuppliedRequestInput>();
const histories = new Map<Base, HistoryInput>();
const fresh = new Map<Base, unknown>();

const encoded = (value: unknown): Uint8Array => {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error('not canonical');
  return bytes.value;
};
const file = (name: string): Uint8Array => new Uint8Array(readFileSync(path.join(corpusDir, name)));
const same = (a: Uint8Array, b: Uint8Array): boolean => Buffer.from(a).equals(Buffer.from(b));
const reader = (store: { read: MemoryStore['read'] }) => async (ref: Parameters<MemoryStore['read']>[0]) => {
  const r = await store.read(ref);
  return r.ok ? r.value : null;
};
/** The claim without the label of a review round that two messages of the engine begin with: the corpus holds no labels, and the message of a reason decides nothing. */
const unlabelled = (claim: unknown): unknown => JSON.parse(JSON.stringify(claim).replaceAll(/"subject":"M2b-[^:"]*: /gu, '"subject":"')) as unknown;
const derived = (c: (typeof CORRUPTIONS)[number]): Uint8Array => {
  const claim = structuredClone(fresh.get(c.base));
  c.change(claim as never);
  return encoded(claim);
};
const entryOf = (c: (typeof CORRUPTIONS)[number]): CorpusEntry => ({ id: `mc4-${c.id}`, category: c.category, artefact: entryPath(c), expectedVerdict: c.verdict, description: c.description, check: c.check });
const manifest = (): CorpusManifest => JSON.parse(readFileSync(manifestPath, 'utf8')) as CorpusManifest;
const entries = (): CorpusEntry[] => manifest().entries.filter((e) => e.artefact.startsWith('classification/'));

const real: Checker = async (base, classification) => {
  const history = histories.get(base);
  if (history !== undefined) return verifyHistoryClassification({ ...history, classification, profileDigest: PROFILE, read: reader(history.store) });
  const input = requests.get(base);
  if (input === undefined) throw new Error(`no base ${base}`);
  return verifyRequestClassification({ classification, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store) });
};

beforeAll(async () => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
  for (const base of Object.keys(REQUEST_BASES) as RequestBase[]) {
    const input = supplied(REQUEST_BASES[base], evaluator);
    const r = await classifyRequest(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    requests.set(base, input);
    fresh.set(base, unlabelled(r.value));
  }
  for (const base of HISTORY_BASES) {
    const input = base === 'walk' ? establishedCase(WALK_BASE, evaluator) : historyCase(HISTORY_BASE, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    histories.set(base, input);
    fresh.set(base, unlabelled(r.value));
  }
  if (process.env['STRATOVIGIL_WRITE_CORPUS'] === '1') write();
});
afterAll(async () => {
  await evaluator.dispose();
});

function write(): void {
  rmSync(path.join(corpusDir, 'classification'), { recursive: true, force: true });
  for (const base of BASES) writeFileSync(path.join(corpusDir, validPath(base)), encoded(fresh.get(base)));
  for (const c of CORRUPTIONS) {
    mkdirSync(path.dirname(path.join(corpusDir, entryPath(c))), { recursive: true });
    writeFileSync(path.join(corpusDir, entryPath(c)), derived(c));
  }
  const m = manifest();
  m.entries = [...m.entries.filter((e) => !e.artefact.startsWith('classification/')), ...CORRUPTIONS.map(entryOf)];
  writeFileSync(manifestPath, `${JSON.stringify(m, null, 2)}\n`);
}

interface Outcome {
  readonly id: string;
  readonly verdict: string;
  readonly outcome: string;
  readonly noticed: readonly string[];
  readonly matches: boolean;
}

/** The runner: gives the bytes of every entry to a checker and compares its answer with the entry. */
async function runCorpus(checker: Checker): Promise<Outcome[]> {
  const out: Outcome[] = [];
  for (const e of entries()) {
    const v = await checker(e.artefact.split('/')[1] as Base, JSON.parse(Buffer.from(file(e.artefact)).toString('utf8')));
    const noticed = v.checks.filter((c) => c.status !== 'pass').map((c) => c.id);
    out.push({ id: e.id, verdict: v.status, outcome: v.outcome, noticed, matches: v.status === e.expectedVerdict && v.outcome === 'UNKNOWN' && e.check !== undefined && noticed.includes(e.check) });
  }
  return out;
}

describe('classification corpus (real verifier)', () => {
  it('control: the committed valid claims are those of a fresh run, and are VERIFIED', async () => {
    const outcomes: unknown[] = [];
    for (const base of BASES) {
      expect(same(file(validPath(base)), encoded(fresh.get(base))), base).toBe(true);
      const v = await real(base, JSON.parse(Buffer.from(file(validPath(base))).toString('utf8')));
      outcomes.push([base, v.status, v.outcome]);
    }
    expect(outcomes).toEqual([
      ['allowed', 'VERIFIED', 'VALIDATED'],
      ['denied', 'VERIFIED', 'REJECTED'],
      ['refused', 'VERIFIED', 'REJECTED'],
      ['tagged', 'VERIFIED', 'UNKNOWN'],
      ['loose', 'VERIFIED', 'UNKNOWN'],
      ['excluded', 'VERIFIED', 'UNKNOWN'],
      ['depends', 'VERIFIED', 'CONDITIONAL'],
      ['taggable', 'VERIFIED', 'UNKNOWN'],
      ['sourced', 'VERIFIED', 'UNKNOWN'],
      ['bounded', 'VERIFIED', 'REJECTED'],
      ['history', 'VERIFIED', 'REJECTED'],
      ['walk', 'VERIFIED', 'VALIDATED'],
    ]);
  });

  it('the committed entries are the derived ones, each with a corruption of its own', () => {
    expect(entries()).toEqual(CORRUPTIONS.map(entryOf));
    const seen = new Set(BASES.map((b) => Buffer.from(encoded(fresh.get(b))).toString('hex')));
    for (const c of CORRUPTIONS) {
      const bytes = derived(c);
      expect(same(file(entryPath(c)), bytes), c.id).toBe(true);
      const hex = Buffer.from(bytes).toString('hex');
      expect(seen.has(hex), c.id).toBe(false);
      seen.add(hex);
    }
    const files = (dir: string): string[] => readdirSync(path.join(corpusDir, dir), { recursive: true, withFileTypes: true }).filter((d) => d.isFile()).map((d) => d.name);
    expect(files('classification')).toHaveLength(CORRUPTIONS.length);
  });

  it('every entry has its verdict, by the check that has to notice it, and no outcome', async () => {
    expect((await runCorpus(real)).filter((o) => !o.matches)).toEqual([]);
  });
});

describe('the runner fails on defective checkers', () => {
  it('a checker that accepts everything, one that believes the claim, and one that refuses without a reason', async () => {
    const acceptAll: Checker = () => Promise.resolve({ status: 'VERIFIED', outcome: 'UNKNOWN', checks: [] });
    const believes: Checker = (_base, claim) => Promise.resolve({ status: 'FAILED', outcome: (claim as { engineStatus: string }).engineStatus, checks: CORRUPTIONS.map((c) => ({ id: c.check, status: 'fail' })) });
    const mute: Checker = () => Promise.resolve({ status: 'FAILED', outcome: 'UNKNOWN', checks: [] });
    for (const checker of [acceptAll, believes, mute]) {
      const outcomes = await runCorpus(checker);
      expect(outcomes).toHaveLength(CORRUPTIONS.length);
      expect(outcomes.filter((o) => o.matches)).toEqual([]);
    }
  });
});
