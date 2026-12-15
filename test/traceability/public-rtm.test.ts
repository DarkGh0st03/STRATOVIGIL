// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Public traceability.
 *
 * Validates traceability/rtm.json against the public requirement catalogue and
 * the public evidence committed in this repository, then exercises the
 * validator on synthetic repositories. What the checks establish, and what
 * they do not, is documented in docs/TRACEABILITY.md.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';
import {
  CATALOGUE_SCHEMA,
  EVIDENCE_SCHEMA,
  GENERATOR,
  REQUIRED_CHECKS,
  RTM_SCHEMA,
  TEST_REPORT_SCHEMA,
  validatePublicTraceability,
} from '../../tools/traceability/public-rtm.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// The synthetic repositories are real Git repositories and the validator runs git
// for each evidence directory; process start-up is slow on some hosts.
vi.setConfig({ testTimeout: 60_000 });

describe('public traceability matrix', () => {
  it('is consistent with the public catalogue, tests and evidence of this repository', () => {
    // Bound to source commits whenever the checkout has Git history (as in CI).
    expect(validatePublicTraceability(root, { git: existsSync(path.join(root, '.git')) })).toEqual([]);
  });
});

// --- Self-tests of the validator on synthetic repositories -------------------

type Pins = { node: string; npm: string };
const PIN: Pins = { node: '26.14.0', npm: '11.21.3' };
const scratch: string[] = [];
afterAll(() => {
  for (const dir of scratch) rmSync(dir, { recursive: true, force: true });
});

/** Git with a fixed identity and fixed dates: the same tree always gives the same commit SHA. */
const git = (cwd: string, ...args: string[]) =>
  spawnSync(
    'git',
    ['-c', 'user.name=synthetic', '-c', 'user.email=synthetic@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args],
    {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z', GIT_COMMITTER_DATE: '2026-01-01T00:00:00Z' },
    },
  );

const write = (dir: string, relative: string, text: string): void => {
  mkdirSync(path.dirname(path.join(dir, relative)), { recursive: true });
  writeFileSync(path.join(dir, relative), text);
};

/** The pinned toolchain configuration files of a synthetic repository. */
function writePins(dir: string, pins: Pins): void {
  write(dir, 'package.json', JSON.stringify({ packageManager: `npm@${pins.npm}`, scripts: { lint: 'eslint .', test: 'vitest run' } }));
  write(dir, '.nvmrc', `${pins.node}\n`);
}

/** A synthetic Git repository with one commit holding the pins and two test files; returns its directory and HEAD. */
function repository(pins: Pins = PIN): { dir: string; head: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'stratovigil-rtm-'));
  scratch.push(dir);
  const ok = (r: ReturnType<typeof git>) => {
    if (r.status !== 0) throw new Error(`git failed: ${r.stderr}`);
    return r.stdout.trim();
  };
  ok(git(dir, 'init', '-q'));
  writePins(dir, pins);
  write(dir, 'test/a.test.ts', '// synthetic\n');
  write(dir, 'test/b.test.ts', '// synthetic\n');
  ok(git(dir, 'add', '-A'));
  ok(git(dir, 'commit', '-q', '-m', 'synthetic'));
  return { dir, head: ok(git(dir, 'rev-parse', 'HEAD')) };
}

const readText = (file: string): string => readFileSync(file, 'utf8');

/** Template repository with the default pins; fixtures copy it (faster than new commits, same SHA). */
const TEMPLATE = repository();
/** The (deterministic) commit of every default synthetic repository. */
const C = TEMPLATE.head;

function copyOfTemplate(): { dir: string; head: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'stratovigil-rtm-'));
  scratch.push(dir);
  cpSync(TEMPLATE.dir, dir, { recursive: true });
  return { dir, head: C };
}

type Json = Record<string, unknown>;

interface Artefacts {
  manifest: Json;
  report: Json;
  identity: Json;
}

function artefacts(commit: string): Artefacts {
  return {
    manifest: {
      schema: EVIDENCE_SCHEMA,
      sourceCommit: commit,
      generator: { ...GENERATOR },
      toolchain: { node: PIN.node, npm: PIN.npm, pinnedNode: PIN.node, pinnedNpm: PIN.npm },
      platform: 'linux-x64',
      class: 'promotion',
      checks: REQUIRED_CHECKS.map((command) => ({ command, exitCode: 0 })),
    },
    report: {
      schema: TEST_REPORT_SCHEMA,
      sourceCommit: commit,
      runner: { name: 'vitest', version: '4.0.0' },
      totals: { files: 2, tests: 5, passed: 4, failed: 0, skipped: 1 },
      files: [
        { path: 'test/a.test.ts', status: 'passed', tests: 3, passed: 3, failed: 0, skipped: 0 },
        { path: 'test/b.test.ts', status: 'passed', tests: 2, passed: 1, failed: 0, skipped: 1 },
      ],
    },
    identity: {
      product: 'synthetic',
      verifierVersion: '0.1.1',
      lockfileSha256: '1'.repeat(64),
      evaluatorIntegrity: `sha512-${'A'.repeat(86)}==`,
      distributionSha256: '2'.repeat(64),
    },
  };
}

interface Fixture {
  /** Commit the evidence is recorded for (default: HEAD of the new repository). */
  commit?: string;
  /** Pinned toolchain committed in the repository. */
  pins?: Pins;
  edit?: (a: Artefacts) => void;
  /** Applied to the file map after the checksums are computed. */
  files?: (f: Record<string, string>) => void;
  sums?: (lines: string[]) => string[];
}

/** Creates a synthetic Git repository with evidence of one commit; every artefact is valid unless a hook breaks it. */
function synthetic(options: Fixture = {}): string {
  const { dir, head } = options.pins === undefined ? copyOfTemplate() : repository(options.pins);
  const commit = options.commit ?? head;
  const a = artefacts(commit);
  options.edit?.(a);
  const files: Record<string, string> = {
    'build-identity.json': `${JSON.stringify(a.identity, null, 2)}\n`,
    'manifest.json': `${JSON.stringify(a.manifest, null, 2)}\n`,
    'test-report.json': `${JSON.stringify(a.report, null, 2)}\n`,
  };
  let sums = Object.entries(files).map(([name, text]) => `${createHash('sha256').update(text).digest('hex')}  ${name}`);
  if (options.sums !== undefined) sums = options.sums(sums);
  files['SHA256SUMS'] = `${sums.join('\n')}\n`;
  options.files?.(files);
  for (const [name, text] of Object.entries(files)) write(dir, `evidence/${commit}/${name}`, text);
  return dir;
}

const catalogue = (ids: string[] = ['FR02']) => ({
  schema: CATALOGUE_SCHEMA,
  requirements: ids.map((id) => ({ id, kind: id.replace(/\d+$/, ''), title: 't', statement: 's' })),
});

const entry = (overrides: Json = {}): Json => ({
  id: 'FR02',
  status: 'PARTIAL',
  commit: C,
  tests: ['test/a.test.ts', 'npm run lint'],
  evidence: [`evidence/${C}/test-report.json`],
  notes: 'Tested scope: synthetic fixture only.',
  ...overrides,
});

const notRun = (overrides: Json = {}): Json => entry({ status: 'NOT_RUN', commit: null, evidence: [], notes: null, ...overrides });

const matrix = (...entries: Json[]) => ({ schema: RTM_SCHEMA, entries });

const check = (dir: string, m: unknown, options: { catalogue?: unknown; markers?: string[]; git?: boolean } = {}) =>
  validatePublicTraceability(dir, {
    catalogue: options.catalogue ?? catalogue(),
    matrix: m,
    markers: options.markers ?? [],
    git: options.git ?? true,
  });

const manifestOf = (a: Artefacts) => a.manifest as { toolchain: Json; checks: Json[] } & Json;
const reportOf = (a: Artefacts) => a.report as { totals: Json; files: Json[] } & Json;

describe('public traceability validator: statuses and bindings', () => {
  it('accepts a status bound to valid promotion evidence that records the cited tests as passing', () => {
    expect(check(synthetic(), matrix(entry()))).toEqual([]);
  });

  it('accepts NOT_RUN without commit or evidence, and rejects NOT_RUN that cites either', () => {
    expect(check(synthetic(), matrix(notRun()))).toEqual([]);
    expect(check(synthetic(), matrix(entry({ status: 'NOT_RUN' })))).not.toEqual([]);
  });

  it('requires a justification for NOT_APPLICABLE', () => {
    expect(check(synthetic(), matrix(notRun({ status: 'NOT_APPLICABLE', notes: 'Not in the published scope.' })))).toEqual([]);
    expect(check(synthetic(), matrix(notRun({ status: 'NOT_APPLICABLE' })))).not.toEqual([]);
  });

  it('rejects a result without a full source commit, or with evidence of another commit', () => {
    expect(check(synthetic(), matrix(entry({ commit: null })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ commit: 'abc1234' })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ commit: 'b'.repeat(40) })))).not.toEqual([]);
  });

  it('rejects a cited test file or npm check that did not pass at the commit', () => {
    const failedFile = synthetic({
      edit: (a) => {
        const r = reportOf(a);
        r.files[0] = { path: 'test/a.test.ts', status: 'failed', tests: 3, passed: 2, failed: 1, skipped: 0 };
        r.totals = { files: 2, tests: 5, passed: 3, failed: 1, skipped: 1 };
        const m = manifestOf(a);
        m.checks = m.checks.map((c) => (c['command'] === 'npm run test' ? { ...c, exitCode: 1 } : c));
      },
    });
    expect(check(failedFile, matrix(entry()))).not.toEqual([]);
    const failedLint = synthetic({
      edit: (a) => {
        const m = manifestOf(a);
        m.checks = m.checks.map((c) => (c['command'] === 'npm run lint' ? { ...c, exitCode: 1 } : c));
      },
    });
    expect(check(failedLint, matrix(entry()))).not.toEqual([]);
  });

  it('rejects unknown tests, tests not recorded, artefacts outside the evidence set and a missing scope', () => {
    expect(check(synthetic(), matrix(entry({ tests: ['test/missing.test.ts'] })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ tests: ['npm run unknown'] })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ evidence: ['evidence/other.json'] })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ evidence: [`evidence/${C}/SHA256SUMS`] })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ notes: 'no statement of extent' })))).not.toEqual([]);
  });

  it('requires the matrix to list exactly the catalogue identifiers, once each', () => {
    expect(check(synthetic(), matrix(entry()), { catalogue: catalogue(['FR02', 'FR03']) })).not.toEqual([]);
    expect(check(synthetic(), matrix(entry(), entry()))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ id: 'ST01' })), { catalogue: catalogue(['ST01']) })).not.toEqual([]);
  });

  it('rejects matrix entries and catalogue requirements with unexpected or malformed fields', () => {
    expect(check(synthetic(), matrix({ ...entry(), extra: 1 }))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ tests: 'test/a.test.ts' })))).not.toEqual([]);
    const c = catalogue();
    expect(check(synthetic(), matrix(entry()), { catalogue: { ...c, requirements: [{ ...c.requirements[0], extra: 1 }] } })).not.toEqual([]);
  });
});

describe('public traceability validator: toolchain conformance (diagnostic versus promotion evidence)', () => {
  const mismatchedNpm = (a: Artefacts) => {
    manifestOf(a).toolchain = { node: PIN.node, npm: '10.9.2', pinnedNode: PIN.node, pinnedNpm: PIN.npm };
  };

  it('rejects evidence produced with a nonconforming toolchain even when it claims promotion', () => {
    const dir = synthetic({ edit: mismatchedNpm });
    expect(check(dir, matrix(entry())).some((p) => p.includes('diagnostic'))).toBe(true);
  });

  it('rejects committed diagnostic evidence even when no entry cites it', () => {
    const dir = synthetic({
      edit: (a) => {
        mismatchedNpm(a);
        manifestOf(a)['class'] = 'diagnostic';
      },
    });
    expect(check(dir, matrix(notRun()))).not.toEqual([]);
  });

  it('rejects evidence whose toolchain check failed even when the recorded versions match', () => {
    const dir = synthetic({
      edit: (a) => {
        const m = manifestOf(a);
        m.checks = m.checks.map((c) => (c['command'] === 'npm run check:toolchain' ? { ...c, exitCode: 1 } : c));
      },
    });
    expect(check(dir, matrix(entry()))).not.toEqual([]);
  });

  it('rejects a Node mismatch, a declared class that contradicts the toolchain, and an unknown class', () => {
    const node = synthetic({ edit: (a) => (manifestOf(a).toolchain = { node: '22.0.0', npm: PIN.npm, pinnedNode: PIN.node, pinnedNpm: PIN.npm }) });
    expect(check(node, matrix(entry()))).not.toEqual([]);
    const declared = synthetic({ edit: (a) => (manifestOf(a)['class'] = 'diagnostic') });
    expect(check(declared, matrix(entry()))).not.toEqual([]);
    const unknown = synthetic({ edit: (a) => (manifestOf(a)['class'] = 'trusted') });
    expect(check(unknown, matrix(entry()))).not.toEqual([]);
  });
});

describe('public traceability validator: evidence contracts', () => {
  const rejects = (fixture: Fixture): void => {
    expect(check(synthetic(fixture), matrix(notRun()))).not.toEqual([]);
  };

  it('accepts uncited valid evidence next to a NOT_RUN matrix', () => {
    expect(check(synthetic(), matrix(notRun()))).toEqual([]);
  });

  it('requires exactly the expected artefacts, including the build identity', () => {
    rejects({ files: (f) => delete f['build-identity.json'] });
    rejects({ files: (f) => delete f['SHA256SUMS'] });
    rejects({ files: (f) => (f['notes.txt'] = 'extra\n') });
  });

  it('requires SHA256SUMS to list each artefact exactly once with a matching digest', () => {
    rejects({ files: (f) => (f['test-report.json'] = `${f['test-report.json'] ?? ''} `) });
    rejects({ sums: (l) => l.slice(1) });
    rejects({ sums: (l) => [...l, l[0] ?? ''] });
    rejects({ sums: (l) => [...l, `${'0'.repeat(64)}  notes.txt`] });
    rejects({ sums: (l) => [...l].reverse() });
    rejects({ sums: (l) => l.map((x) => x.replace('  ', ' ')) });
  });

  it('rejects malformed JSON and schema violations', () => {
    rejects({ files: (f) => (f['manifest.json'] = '{') });
    rejects({ edit: (a) => (a.manifest['schema'] = 'other') });
    rejects({ edit: (a) => (a.manifest['extra'] = true) });
    rejects({ edit: (a) => (a.report['schema'] = 'other') });
    rejects({ edit: (a) => (a.manifest['generator'] = { path: GENERATOR.path, version: '9.9.9' }) });
    rejects({ edit: (a) => (a.manifest['platform'] = '') });
  });

  it('rejects artefacts that name another commit', () => {
    rejects({ edit: (a) => (a.manifest['sourceCommit'] = 'b'.repeat(40)) });
    rejects({ edit: (a) => (a.report['sourceCommit'] = 'b'.repeat(40)) });
  });

  it('requires every required check once, in order', () => {
    rejects({ edit: (a) => (manifestOf(a).checks = manifestOf(a).checks.slice(1)) });
    rejects({ edit: (a) => (manifestOf(a).checks = [...manifestOf(a).checks].reverse()) });
    rejects({ edit: (a) => manifestOf(a).checks.push({ command: 'npm run lint', exitCode: 0 }) });
    rejects({ edit: (a) => (manifestOf(a).checks[0] = { command: 'npm run check:toolchain', exitCode: '0' }) });
  });

  it('rejects inconsistent test counts, totals and statuses', () => {
    rejects({ edit: (a) => (reportOf(a).totals = { files: 2, tests: 6, passed: 4, failed: 0, skipped: 1 }) });
    rejects({ edit: (a) => (reportOf(a).files[0] = { path: 'test/a.test.ts', status: 'passed', tests: 4, passed: 3, failed: 0, skipped: 0 }) });
    rejects({ edit: (a) => (reportOf(a).files[0] = { path: 'test/a.test.ts', status: 'unknown', tests: 3, passed: 3, failed: 0, skipped: 0 }) });
    rejects({ edit: (a) => (reportOf(a).files[1] = { ...reportOf(a).files[0] }) });
    rejects({ edit: (a) => (reportOf(a).files = [...reportOf(a).files].reverse()) });
    rejects({ edit: (a) => (reportOf(a).files[0] = { path: '/abs/a.test.ts', status: 'passed', tests: 3, passed: 3, failed: 0, skipped: 0 }) });
    rejects({ edit: (a) => (reportOf(a).files = []) });
  });

  it('rejects a test exit code that contradicts the report', () => {
    rejects({
      edit: (a) => (manifestOf(a).checks = manifestOf(a).checks.map((c) => (c['command'] === 'npm run test' ? { ...c, exitCode: 1 } : c))),
    });
  });

  it('rejects a malformed or incomplete build identity, or one recorded after a failed build', () => {
    rejects({ edit: (a) => delete a.identity['distributionSha256'] });
    rejects({ edit: (a) => (a.identity['lockfileSha256'] = 'xyz') });
    rejects({ edit: (a) => (a.identity['evaluatorIntegrity'] = 'sha256-abc') });
    rejects({ edit: (a) => (a.identity['extra'] = 1) });
    rejects({
      edit: (a) => (manifestOf(a).checks = manifestOf(a).checks.map((c) => (c['command'] === 'npm run build' ? { ...c, exitCode: 2 } : c))),
    });
  });

  it('rejects an evidence directory not named by a full commit SHA', () => {
    const dir = synthetic();
    mkdirSync(path.join(dir, 'evidence', 'latest'));
    expect(check(dir, matrix(notRun()))).not.toEqual([]);
  });
});

describe('public traceability validator: references and disclosure markers', () => {
  it('rejects dangling references and references outside the repository', () => {
    expect(check(synthetic(), matrix(entry({ notes: 'Scope: see docs/missing.md' })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ notes: 'Scope: C:\\work\\x' })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ notes: 'Scope: /home/user/x' })))).not.toEqual([]);
    expect(check(synthetic(), matrix(entry({ notes: 'Scope: ../elsewhere/x' })))).not.toEqual([]);
  });

  it('rejects text containing a supplied marker and accepts it without markers', () => {
    const notes = 'Scope: synthetic, see EXAMPLE-MARKER-7f3 records.';
    expect(check(synthetic(), matrix(entry({ notes })))).toEqual([]);
    expect(check(synthetic(), matrix(entry({ notes })), { markers: ['example-marker-7f3'] })).not.toEqual([]);
  });
});

describe('public traceability validator: binding to the source commit (--git)', () => {
  const recorded = (pins: Pins) => (a: Artefacts) => {
    manifestOf(a).toolchain = { node: pins.node, npm: pins.npm, pinnedNode: pins.node, pinnedNpm: pins.npm };
  };
  const OTHER: Pins = { node: '26.13.0', npm: '11.20.0' };

  it('rejects internally consistent evidence whose recorded toolchain is not the pinned toolchain of the source commit', () => {
    // Actual and recorded pinned versions agree with each other and check:toolchain exited 0,
    // but the source commit pins 26.14.0 / 11.21.3.
    const dir = synthetic({ edit: recorded(OTHER) });
    const problems = check(dir, matrix(notRun()));
    expect(problems.some((p) => p.includes('differ from the source commit'))).toBe(true);
    expect(check(dir, matrix(entry())).some((p) => p.includes('needs valid promotion evidence'))).toBe(true);
  });

  it('takes the pins from the source commit, not from the checked-out tree', () => {
    const { dir, head } = copyOfTemplate();
    for (const [pins, accepted] of [
      [OTHER, false],
      [PIN, true],
    ] as const) {
      const run = synthetic({ commit: head, edit: recorded(pins) });
      // Move the evidence into the repository whose working tree pins OTHER (uncommitted change).
      rmSync(path.join(dir, 'evidence'), { recursive: true, force: true });
      for (const name of ['SHA256SUMS', 'build-identity.json', 'manifest.json', 'test-report.json']) {
        write(dir, `evidence/${head}/${name}`, readText(path.join(run, 'evidence', head, name)));
      }
      writePins(dir, OTHER);
      const problems = check(dir, matrix(entry({ commit: head, evidence: [`evidence/${head}/test-report.json`] })));
      expect(problems.length === 0).toBe(accepted);
    }
  });

  it('rejects uncited evidence of a commit unknown to the history', () => {
    const dir = synthetic({ commit: 'b'.repeat(40) });
    expect(check(dir, matrix(notRun())).some((p) => p.includes('not a commit of the local Git history'))).toBe(true);
    // Without --git the provenance is not checked: the same tree passes the structural checks only.
    expect(check(dir, matrix(notRun()), { git: false })).toEqual([]);
  });

  it('rejects uncited evidence of a commit that is not an ancestor of HEAD', () => {
    const { dir, head } = repository();
    expect(git(dir, 'checkout', '-q', '-b', 'side').status).toBe(0);
    write(dir, 'side.txt', 'side\n');
    expect(git(dir, 'add', 'side.txt').status).toBe(0);
    expect(git(dir, 'commit', '-q', '-m', 'side').status).toBe(0);
    const side = git(dir, 'rev-parse', 'HEAD').stdout.trim();
    expect(git(dir, 'checkout', '-q', head).status).toBe(0);
    const run = synthetic({ commit: side });
    for (const name of ['SHA256SUMS', 'build-identity.json', 'manifest.json', 'test-report.json']) {
      write(dir, `evidence/${side}/${name}`, readText(path.join(run, 'evidence', side, name)));
    }
    expect(check(dir, matrix(notRun())).some((p) => p.includes('not an ancestor of HEAD'))).toBe(true);
  });

  it('does not let evidence back a status without --git', () => {
    const dir = synthetic();
    expect(check(dir, matrix(entry()))).toEqual([]);
    expect(check(dir, matrix(entry()), { git: false }).some((p) => p.includes('requires --git'))).toBe(true);
  });

  it('checks uncited evidence against the checked-out tree without --git', () => {
    expect(check(synthetic({ edit: recorded(OTHER) }), matrix(notRun()), { git: false })).not.toEqual([]);
  });
});
