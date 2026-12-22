// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structure checks for the MC4 verifier mutation corpus.
 *
 * These tests validate the corpus manifest only. Categories become mandatory
 * progressively (M0-R3, rules in ./corpus-rules.ts). Since M3 the verifier
 * exists and malformed-structure is REQUIRED; the other five became mandatory
 * with the classifications, earlier than their ceiling. The runners that feed
 * each artefact to a verifier and compare the verdict are
 * mutation-runner.test.ts and classification-corpus.test.ts.
 */
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { checkEnvelope, parseSchemaId } from '../../src/foundation/index.js';
import {
  CANONICAL_MILESTONE_ORDER,
  categoryStates,
  evaluateCorpus,
  LATEST_REQUIRED_FROM,
  type CorpusContext,
  type CorpusManifest,
} from './corpus-rules.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const corpusDir = path.join(here, 'mutation-corpus');

const raw: unknown = JSON.parse(readFileSync(path.join(corpusDir, 'manifest.json'), 'utf8'));
const manifest = raw as CorpusManifest;

function verifierHasSource(): boolean {
  const dir = path.join(root, 'src', 'verification');
  const walk = (d: string): boolean =>
    readdirSync(d).some((name) => {
      const full = path.join(d, name);
      if (statSync(full).isDirectory()) return walk(full);
      return /\.(c|m)?ts$/.test(name) && !name.endsWith('.d.ts');
    });
  return existsSync(dir) && walk(dir);
}

/** Upper bound on the size of one corpus artefact (the largest entry is a few KiB). */
const MAX_ARTEFACT_BYTES = 1024 * 1024;

/**
 * A corpus artefact must be a relative POSIX path without `.` or `..`
 * segments, resolve inside the corpus directory with no link anywhere on the
 * way (real path equal to the lexical path), and name a regular file of at
 * most MAX_ARTEFACT_BYTES.
 */
function artefactFileOk(dir: string, artefact: string): boolean {
  if (artefact.length === 0 || artefact.includes('\\') || path.posix.isAbsolute(artefact) || path.win32.isAbsolute(artefact)) return false;
  if (artefact.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')) return false;
  const base = realpathSync(dir);
  const resolved = path.join(base, ...artefact.split('/'));
  if (!resolved.startsWith(base + path.sep) || !existsSync(resolved)) return false;
  const st = lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_ARTEFACT_BYTES) return false;
  return realpathSync(resolved) === resolved;
}

const artefactExists = (artefact: string): boolean => artefactFileOk(corpusDir, artefact);

const realContext: CorpusContext = { verifierHasSource: verifierHasSource(), artefactExists };

/** A deep copy of the committed manifest, to build negative cases. */
function copy(): CorpusManifest {
  return JSON.parse(JSON.stringify(manifest)) as CorpusManifest;
}

/** A copy in which every category is mandatory only from the latest approved milestone. */
function latest(): CorpusManifest {
  const m = copy();
  for (const c of m.categories) c.requiredFrom = LATEST_REQUIRED_FROM[c.id] ?? c.requiredFrom;
  const states = categoryStates(m);
  for (const c of m.categories) c.status = states[c.id] ?? 'NOT_RUN';
  return m;
}

function category(m: CorpusManifest, id: string) {
  const c = m.categories.find((x) => x.id === id);
  if (c === undefined) throw new Error(`no category ${id}`);
  return c;
}

/** Moves the manifest to a milestone and sets every status consistently. */
function at(milestone: string, m: CorpusManifest = latest()): CorpusManifest {
  m.currentMilestone = milestone;
  const states = categoryStates(m);
  for (const c of m.categories) c.status = states[c.id] ?? 'NOT_RUN';
  return m;
}

const always: CorpusContext = { verifierHasSource: true, artefactExists: () => true };

describe('MC4 mutation corpus manifest (committed state)', () => {
  it('carries a readable schema identifier', () => {
    const reader = parseSchemaId('stratovigil.mutation-corpus/v0.2');
    expect(reader.ok).toBe(true);
    if (!reader.ok) return;
    expect(checkEnvelope(raw, reader.value).ok).toBe(true);
  });

  it('satisfies every corpus rule for the current milestone', () => {
    expect(evaluateCorpus(manifest, realContext)).toEqual([]);
  });

  it('shows every category REQUIRED with entries, before the milestone that requires the last five', () => {
    expect(manifest.currentMilestone).toBe('M3');
    expect(Object.values(categoryStates(manifest))).toEqual(Array(6).fill('REQUIRED'));
    expect(manifest.categories.map((c) => c.status)).toEqual(Array(6).fill('REQUIRED'));
    const of = (id: string): number => manifest.entries.filter((e) => e.category === id).length;
    expect(of('malformed-structure')).toBeGreaterThanOrEqual(25);
    for (const c of manifest.categories) expect(of(c.id), c.id).toBeGreaterThanOrEqual(5);
    // An entry for a path certificate is about its structure; the others name the check that has to notice them.
    for (const e of manifest.entries) expect(e.artefact.startsWith('malformed/') ? e.category === 'malformed-structure' && e.check === undefined : e.artefact.startsWith('classification/') && e.check !== undefined, e.id).toBe(true);
  });
});

describe('progressive activation rules (M0-R3)', () => {
  it('activates malformed-structure at M3 and the other categories at M4c', () => {
    expect(categoryStates(at('M2b'))).toEqual(Object.fromEntries(Object.keys(LATEST_REQUIRED_FROM).map((k) => [k, 'NOT_RUN'])));
    const m3 = categoryStates(at('M3'));
    expect(m3['malformed-structure']).toBe('REQUIRED');
    expect(Object.values(m3).filter((s) => s === 'REQUIRED')).toHaveLength(1);
    expect(Object.values(categoryStates(at('M4c')))).toEqual(Array(6).fill('REQUIRED'));
  });

  it('fails when a mandatory category has no entry', () => {
    const m = at('M3');
    m.entries = [];
    expect(evaluateCorpus(m, always)).toEqual([
      'malformed-structure: mandatory since M3 but has no corpus entry',
    ]);
  });

  it('passes once each mandatory category has an existing artefact', () => {
    const m = at('M3');
    m.entries = [];
    m.entries.push({
      id: 'mc4-malformed-001',
      category: 'malformed-structure',
      artefact: 'malformed/001.json',
      expectedVerdict: 'FAILED',
      description: 'truncated JSON',
    });
    expect(evaluateCorpus(m, always)).toEqual([]);
    expect(evaluateCorpus(m, { ...always, artefactExists: () => false })).toEqual([
      'mc4-malformed-001: artefact malformed/001.json missing or outside the corpus',
    ]);
  });

  it('cannot postpone a category beyond its approved milestone', () => {
    const m = copy();
    category(m, 'omitted-region').requiredFrom = 'M5';
    expect(evaluateCorpus(m, realContext)).toContain('omitted-region: requiredFrom M5 is later than the approved M4c');
  });

  it('allows making a category mandatory earlier', () => {
    const m = latest();
    category(m, 'omitted-region').requiredFrom = 'M4a';
    expect(evaluateCorpus(m, realContext)).toEqual([]);
  });

  it('rejects a status inconsistent with the milestone, in both directions', () => {
    const active = at('M3');
    category(active, 'malformed-structure').status = 'NOT_RUN';
    expect(evaluateCorpus(active, always)).toContain(
      'malformed-structure: status NOT_RUN but the category is REQUIRED at M3',
    );
    const inactive = latest();
    category(inactive, 'hidden-truncation').status = 'REQUIRED';
    expect(evaluateCorpus(inactive, realContext)).toContain(
      'hidden-truncation: status REQUIRED but the category is NOT_RUN at M3',
    );
  });

  it('refuses to stay at an early milestone once verifier code exists', () => {
    expect(evaluateCorpus(at('M0'), always)).toContain('verifier source exists but currentMilestone "M0" precedes M3');
  });

  it('rejects reordered milestones, unknown milestones and dropped categories', () => {
    const reordered = copy();
    reordered.milestoneOrder = [...CANONICAL_MILESTONE_ORDER].reverse();
    expect(evaluateCorpus(reordered, realContext)).toContain('milestoneOrder differs from the roadmap core path');
    expect(evaluateCorpus(at('M9'), realContext)).toContain('unknown currentMilestone "M9"');
    const dropped = copy();
    dropped.categories = dropped.categories.filter((c) => c.id !== 'dc-without-coverage');
    expect(evaluateCorpus(dropped, realContext).some((p) => p.startsWith('categories must be exactly'))).toBe(true);
  });

  it('never accepts VERIFIED as an expected verdict', () => {
    const m = copy();
    m.allowedExpectedVerdicts.push('VERIFIED');
    m.entries.push({ id: 'e1', category: 'omitted-region', artefact: 'a.json', expectedVerdict: 'VERIFIED', description: 'x' });
    const problems = evaluateCorpus(m, always);
    expect(problems).toContain('allowedExpectedVerdicts must be exactly FAILED and INCONCLUSIVE');
    expect(problems).toContain('e1: expected verdict VERIFIED is not allowed');
  });

  it('keeps artefacts inside the corpus directory', () => {
    expect(artefactExists('../../package.json')).toBe(false);
    expect(artefactExists('README.md')).toBe(true);
  });

  it('accepts only bounded regular files reached without links', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-corpus-'));
    try {
      mkdirSync(path.join(dir, 'sub'));
      writeFileSync(path.join(dir, 'sub', 'ok.json'), '{}');
      writeFileSync(path.join(dir, 'empty.json'), '');
      writeFileSync(path.join(dir, 'big.json'), Buffer.alloc(MAX_ARTEFACT_BYTES + 1, 0x20));
      mkdirSync(path.join(dir, 'adir.json'));
      expect(artefactFileOk(dir, 'sub/ok.json')).toBe(true);
      expect(artefactFileOk(dir, 'empty.json')).toBe(true);
      expect(artefactFileOk(dir, 'big.json')).toBe(false);
      expect(artefactFileOk(dir, 'adir.json')).toBe(false);
      expect(artefactFileOk(dir, 'missing.json')).toBe(false);
      expect(artefactFileOk(dir, 'sub/../sub/ok.json')).toBe(false);
      expect(artefactFileOk(dir, './sub/ok.json')).toBe(false);
      expect(artefactFileOk(dir, 'sub//ok.json')).toBe(false);
      expect(artefactFileOk(dir, 'sub\\ok.json')).toBe(false);
      expect(artefactFileOk(dir, path.join(dir, 'sub', 'ok.json'))).toBe(false);
      expect(artefactFileOk(dir, '/etc/passwd')).toBe(false);
      // A directory link (a junction on Windows, which needs no privilege; a symbolic link elsewhere).
      symlinkSync(path.join(dir, 'sub'), path.join(dir, 'linkdir'), 'junction');
      expect(artefactFileOk(dir, 'linkdir/ok.json')).toBe(false);
      // A file symbolic link needs a privilege on some Windows hosts: checked where it can be created.
      let fileLink = true;
      try {
        symlinkSync(path.join(dir, 'sub', 'ok.json'), path.join(dir, 'link.json'), 'file');
      } catch {
        fileLink = false;
      }
      if (fileLink) expect(artefactFileOk(dir, 'link.json')).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('every committed corpus artefact is a bounded regular file inside the corpus', () => {
    for (const e of manifest.entries) expect(artefactExists(e.artefact), e.id).toBe(true);
  });
});
