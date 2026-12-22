// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MC4 mutation corpus runner for path certificates (M3.3, category
 * malformed-structure). classification-corpus.test.ts runs the entries for
 * classifications.
 *
 * Each entry's bytes replace one artefact of a real validate run (T1a or
 * T1d, built here with the production worker); every reference to it is
 * re-forged, so the corruption is the only defect. The independent verifier
 * must answer the entry's expected verdict (never VERIFIED) with a failing
 * structure check of that artefact.
 *
 * Controls: the committed valid artefacts are byte-identical to the ones a
 * fresh run produces, and the untouched baseline VERIFIES. Defective
 * checkers (accept-all; a checker that falls back to the engine's artefact
 * when it cannot read one) are run through the same runner: it must report a
 * mismatch for every entry, which shows that these tests fail on a defective
 * checker.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { VERIFICATION_RECORD_SCHEMA, exposedLabelOf, type VerificationRecord } from '../../src/domain/index.js';
import { verifyPath, type VerifyPathInput } from '../../src/verification/index.js';
import { requireBuild } from '../application/m3-world.js';
import { Scratch, baseline, check, substitute, type Baseline, type Checker } from './verify-world.js';
import type { CorpusManifest } from './corpus-rules.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });

const corpusDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'mutation-corpus');
const manifest = JSON.parse(readFileSync(path.join(corpusDir, 'manifest.json'), 'utf8')) as CorpusManifest;
const scratch = new Scratch('m3-corpus');
const bases = new Map<string, Baseline>();

beforeAll(async () => {
  requireBuild();
  bases.set('t1a', await baseline(scratch, 't1a'));
  bases.set('t1d', await baseline(scratch, 't1d'));
});
afterAll(() => {
  scratch.dispose();
});

interface Located {
  readonly id: string;
  readonly base: string;
  readonly role: string;
  readonly bytes: Uint8Array;
  readonly expectedVerdict: string;
}

function entries(): Located[] {
  return manifest.entries
    .filter((e) => e.artefact.startsWith('malformed/'))
    .map((e) => {
      const [, base, role] = e.artefact.split('/');
      if (base === undefined || role === undefined) throw new Error(`entry ${e.id}: artefact path must be malformed/<base>/<role>/<file>`);
      return { id: e.id, base, role, bytes: new Uint8Array(readFileSync(path.join(corpusDir, e.artefact))), expectedVerdict: e.expectedVerdict };
    });
}

interface Outcome {
  readonly id: string;
  readonly verdict: string;
  readonly structureFailed: boolean;
  readonly matches: boolean;
}

/** The runner: feeds every entry to a checker and compares the verdict and the failing check. */
async function runCorpus(checker: Checker): Promise<Outcome[]> {
  const out: Outcome[] = [];
  for (const e of entries()) {
    const base = bases.get(e.base);
    if (base === undefined) throw new Error(`no baseline ${e.base}`);
    const record = await check(checker, substitute(base.inputs, e.role, e.bytes));
    const structureFailed = record.checks.some((c) => c.status === 'fail' && c.checkId === `structure:${e.role}`);
    out.push({ id: e.id, verdict: record.verificationStatus, structureFailed, matches: record.verificationStatus === e.expectedVerdict && structureFailed });
  }
  return out;
}

describe('malformed-structure corpus (real verifier)', () => {
  it('has entries for the certificate and the path result of both refutation and witness', () => {
    const list = entries();
    expect(list.length).toBeGreaterThanOrEqual(20);
    expect(new Set(list.map((e) => `${e.base}/${e.role}`))).toEqual(new Set(['t1a/certificate', 't1d/certificate', 't1a/path-result', 't1d/path-result']));
    expect(list.every((e) => e.expectedVerdict === 'FAILED')).toBe(true);
  });

  it('control: the committed valid artefacts are what a fresh run produces, and the baseline VERIFIES', async () => {
    for (const [scenario, base] of bases) {
      for (const role of ['certificate', 'path-result']) {
        const committed = new Uint8Array(readFileSync(path.join(corpusDir, 'valid', `${scenario}-${role}.json`)));
        expect(Buffer.from(base.inputs.artefacts.get(role) ?? new Uint8Array()).equals(Buffer.from(committed)), `${scenario} ${role}`).toBe(true);
      }
      const record = await check(verifyPath, base.inputs);
      expect(record.verificationStatus, scenario).toBe('VERIFIED');
    }
  });

  it('every entry is FAILED by the verifier, with a failing structure check of the corrupted artefact', async () => {
    const outcomes = await runCorpus(verifyPath);
    expect(outcomes.filter((o) => !o.matches)).toEqual([]);
    expect(outcomes.some((o) => o.verdict === 'VERIFIED')).toBe(false);
  });
});

describe('the runner fails on defective checkers', () => {
  it('accept-all checker: every entry mismatches', async () => {
    const acceptAll: Checker = (input: VerifyPathInput) =>
      Promise.resolve({
        schema: VERIFICATION_RECORD_SCHEMA,
        validateRunSemantic: input.manifest.semanticDigest,
        result: input.manifest.semantic.outputs[0]?.ref ?? input.ingest.snapshot,
        certificate: null,
        bindings: { ingestRunSemantic: input.ingest.semanticDigest, snapshot: input.ingest.snapshot, spec: input.spec.ref, candidate: null, validateSemanticConfigDigest: input.manifest.semantic.semanticConfigDigest, ingestSemanticConfigDigest: input.ingest.semanticConfigDigest },
        components: input.components,
        build: input.build,
        engineLabel: 'VALIDATED',
        verificationStatus: 'VERIFIED',
        exposed: exposedLabelOf('VALIDATED', 'VERIFIED'),
        checks: [{ checkId: 'accept-all', status: 'pass', detail: 'defective' }],
        counters: { evaluatorCalls: 0 },
      } satisfies VerificationRecord);
    const outcomes = await runCorpus(acceptAll);
    expect(outcomes.every((o) => !o.matches)).toBe(true);
  });

  it('a checker that trusts the engine when it cannot read an artefact: every entry mismatches', async () => {
    const lenient: Checker = async (input) => {
      const original = (role: string): Uint8Array | undefined => {
        const scenario = input.manifest.semantic.outcome === 'VALIDATED' ? 't1a' : 't1d';
        return bases.get(scenario)?.inputs.artefacts.get(role);
      };
      let repaired = input;
      for (const role of ['certificate', 'path-result']) {
        const bytes = repaired.artefacts.get(role);
        const before = original(role);
        if (bytes === undefined || before === undefined) continue;
        if (!Buffer.from(bytes).equals(Buffer.from(before))) {
          const base = bases.get(input.manifest.semantic.outcome === 'VALIDATED' ? 't1a' : 't1d');
          if (base !== undefined) repaired = { ...input, ...base.inputs };
        }
      }
      return verifyPath(repaired);
    };
    const outcomes = await runCorpus(lenient);
    expect(outcomes.every((o) => !o.matches)).toBe(true);
  });
});
