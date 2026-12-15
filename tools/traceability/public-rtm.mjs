// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
/**
 * Public traceability validator.
 *
 * Checks traceability/rtm.json against the public requirement catalogue
 * (traceability/public-requirements.json) and against the public evidence
 * committed under evidence/<source-commit>/, using only files of this
 * repository. See docs/TRACEABILITY.md for what each check establishes and
 * what it does not.
 *
 * Usage:
 *   node tools/traceability/public-rtm.mjs [--git] [--markers <file>]
 *     --git      bind every evidence directory to its source commit in the
 *                local Git history: the commit exists and is an ancestor of
 *                HEAD, and the pinned toolchain of that commit (.nvmrc,
 *                package.json "packageManager") is the one the evidence must
 *                match. Required for any status other than NOT_RUN or
 *                NOT_APPLICABLE.
 *     --markers  file with additional forbidden literal markers, one per line
 *                (supplied by the maintainers' own disclosure tooling)
 * Exit code: 0 when no problem is found, 1 otherwise.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { expectedNode, expectedNpm } from '../toolchain/check-toolchain.mjs';

export const CATALOGUE_FILE = 'traceability/public-requirements.json';
export const RTM_FILE = 'traceability/rtm.json';
export const EVIDENCE_DIR = 'evidence';
export const CATALOGUE_SCHEMA = 'stratovigil.public-requirements/v0.1';
export const RTM_SCHEMA = 'stratovigil.public-traceability/v0.1';
export const EVIDENCE_SCHEMA = 'stratovigil.public-evidence/v0.1';
export const TEST_REPORT_SCHEMA = 'stratovigil.public-test-report/v0.1';
export const GENERATOR = Object.freeze({ path: 'tools/evidence/public-evidence.mjs', version: '0.1.0' });
export const STATUSES = Object.freeze(['PASS', 'FAIL', 'PARTIAL', 'NOT_RUN', 'NOT_APPLICABLE']);
export const KINDS = Object.freeze(['FR', 'NFR', 'SEC', 'AC']);
/** The files of one evidence directory: exactly these, nothing else. */
export const EVIDENCE_FILES = Object.freeze(['SHA256SUMS', 'build-identity.json', 'manifest.json', 'test-report.json']);
/** Checks every evidence manifest records, each exactly once and in this order. */
export const REQUIRED_CHECKS = Object.freeze([
  'npm run check:toolchain',
  'npm run lint',
  'npm run typecheck',
  'npm run build',
  'npm run check:boundaries',
  'npm run check:licences',
  'npm run test:conformance',
  'npm run test:mutation-corpus',
  'npm run test',
]);
/** Evidence classes. Only `promotion` evidence can back a status other than NOT_RUN or NOT_APPLICABLE. */
export const EVIDENCE_CLASSES = Object.freeze(['promotion', 'diagnostic']);

const SHA_PATTERN = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const VERSION = /^\d+\.\d+\.\d+$/;
const ID_PATTERN = /^(FR|NFR|SEC|AC)\d{2}$/;
const NPM_SCRIPT = /^npm run ([\w:-]+)$/;
const TEST_FILE = /^test\/[A-Za-z0-9_./-]+\.test\.ts$/;
const FILE_STATUSES = ['passed', 'failed', 'skipped'];
/** Repository-relative paths quoted in free text must exist (no dangling references). */
const QUOTED_PATH = /\b(?:docs|src|test|tools|evidence|traceability)\/[A-Za-z0-9_./-]*[A-Za-z0-9_-]/g;
/** Text that points outside the repository: absolute or parent-relative paths. */
const OUTSIDE_PATH = [/[A-Za-z]:[\\/]/, /(?:^|[\s(`'"])\/(?:home|Users|tmp|mnt|var)\//, /\.\.[\\/]/];

const REQUIREMENT_KEYS = ['id', 'kind', 'statement', 'title'];
const ENTRY_KEYS = ['commit', 'evidence', 'id', 'notes', 'status', 'tests'];
const MANIFEST_KEYS = ['checks', 'class', 'generator', 'platform', 'schema', 'sourceCommit', 'toolchain'];
const TOOLCHAIN_KEYS = ['node', 'npm', 'pinnedNode', 'pinnedNpm'];
const REPORT_KEYS = ['files', 'runner', 'schema', 'sourceCommit', 'totals'];
const COUNT_KEYS = ['failed', 'passed', 'skipped', 'tests'];
const IDENTITY_KEYS = ['distributionSha256', 'evaluatorIntegrity', 'lockfileSha256', 'product', 'verifierVersion'];

/**
 * @typedef {{ id: string, kind: string, title: string, statement: string }} Requirement
 * @typedef {{ id: string, status: string, commit: string | null, tests: string[], evidence: string[], notes: string | null }} Entry
 * @typedef {{ commit: string, class: string, bound: boolean, files: Map<string, string>, checks: Map<string, number>, artefacts: Set<string> }} Evidence
 */

/** @param {unknown} v @returns {v is Record<string, unknown>} */
function isRecord(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** @param {unknown} v @returns {v is string[]} */
function isStringArray(v) {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

/** @param {unknown} v @returns {v is number} */
function isCount(v) {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

/** @param {Record<string, unknown>} r @param {readonly string[]} keys */
function hasExactKeys(r, keys) {
  return Object.keys(r).sort().join() === [...keys].sort().join();
}

/** @param {string} relative */
function isSafeRelative(relative) {
  return relative.length > 0 && !relative.includes('..') && !path.isAbsolute(relative) && !relative.includes('\\');
}

/** @param {string} root @param {string} relative */
function isFile(root, relative) {
  const full = path.join(root, relative);
  return isSafeRelative(relative) && existsSync(full) && statSync(full).isFile();
}

/**
 * Parses a JSON file; a parse failure is a problem, not an exception.
 * @param {string} root @param {string} relative @param {string[]} problems
 * @returns {unknown}
 */
function readJson(root, relative, problems) {
  try {
    return JSON.parse(readFileSync(path.join(root, relative), 'utf8'));
  } catch {
    problems.push(`${relative}: not readable JSON`);
    return undefined;
  }
}

/**
 * The pinned toolchain of the checked-out tree (.nvmrc and package.json "packageManager").
 * @param {string} root
 * @returns {{ node: string, npm: string } | null}
 */
export function pinnedToolchain(root) {
  try {
    return {
      node: expectedNode(readFileSync(path.join(root, '.nvmrc'), 'utf8')),
      npm: expectedNpm(JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'))),
    };
  } catch {
    return null;
  }
}

/**
 * The pinned toolchain recorded in a commit of the local Git history: the
 * authoritative configuration for evidence of that commit.
 * @param {string} root
 * @param {string} commit full commit SHA
 * @returns {{ node: string, npm: string } | null}
 */
export function pinnedToolchainAt(root, commit) {
  const show = (/** @type {string} */ file) => spawnSync('git', ['show', `${commit}:${file}`], { cwd: root, encoding: 'utf8' });
  const nvmrc = show('.nvmrc');
  const manifest = show('package.json');
  if (nvmrc.status !== 0 || manifest.status !== 0) return null;
  try {
    return { node: expectedNode(nvmrc.stdout), npm: expectedNpm(JSON.parse(manifest.stdout)) };
  } catch {
    return null;
  }
}

/**
 * Structural check of the public catalogue.
 * @param {unknown} doc @param {string[]} problems
 * @returns {Requirement[]}
 */
export function readCatalogue(doc, problems) {
  if (!isRecord(doc) || doc['schema'] !== CATALOGUE_SCHEMA || !Array.isArray(doc['requirements'])) {
    problems.push(`${CATALOGUE_FILE}: expected schema ${CATALOGUE_SCHEMA} with a requirements array`);
    return [];
  }
  /** @type {Requirement[]} */
  const list = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const r of /** @type {unknown[]} */ (doc['requirements'])) {
    if (!isRecord(r) || !hasExactKeys(r, REQUIREMENT_KEYS)) {
      problems.push(`${CATALOGUE_FILE}: requirement with unexpected fields: ${JSON.stringify(r).slice(0, 80)}`);
      continue;
    }
    const { id, kind, title, statement } = r;
    if (typeof id !== 'string' || typeof kind !== 'string' || typeof title !== 'string' || typeof statement !== 'string') {
      problems.push(`${CATALOGUE_FILE}: requirement fields must be strings`);
      continue;
    }
    if (!ID_PATTERN.test(id)) problems.push(`${id}: identifier outside the public vocabulary`);
    if (!KINDS.includes(kind) || id.replace(/\d+$/, '') !== kind) problems.push(`${id}: kind ${kind} does not match the identifier`);
    if (title.trim() === '' || statement.trim() === '') problems.push(`${id}: title and statement are required`);
    if (seen.has(id)) problems.push(`${id}: listed twice in the catalogue`);
    seen.add(id);
    list.push({ id, kind, title, statement });
  }
  return list;
}

/**
 * Structural check of the public matrix.
 * @param {unknown} doc @param {string[]} problems
 * @returns {Entry[]}
 */
export function readMatrix(doc, problems) {
  if (!isRecord(doc) || doc['schema'] !== RTM_SCHEMA || !Array.isArray(doc['entries'])) {
    problems.push(`${RTM_FILE}: expected schema ${RTM_SCHEMA} with an entries array`);
    return [];
  }
  /** @type {Entry[]} */
  const list = [];
  for (const e of /** @type {unknown[]} */ (doc['entries'])) {
    if (!isRecord(e) || !hasExactKeys(e, ENTRY_KEYS)) {
      problems.push(`${RTM_FILE}: entry with unexpected fields: ${JSON.stringify(e).slice(0, 80)}`);
      continue;
    }
    const { id, status, commit, tests, evidence, notes } = e;
    if (
      typeof id !== 'string' || typeof status !== 'string' || !(commit === null || typeof commit === 'string') ||
      !isStringArray(tests) || !isStringArray(evidence) || !(notes === null || typeof notes === 'string')
    ) {
      problems.push(`${RTM_FILE}: entry with malformed field types: ${JSON.stringify(e).slice(0, 80)}`);
      continue;
    }
    list.push({ id, status, commit, tests, evidence, notes });
  }
  return list;
}

/**
 * Reads and checks one evidence directory: exact artefact set, checksums,
 * schemas, internal consistency and toolchain conformance. Returns null when
 * the evidence is unusable; problems are appended.
 *
 * Toolchain conformance is decided against an authoritative pinned toolchain,
 * never against the pins the evidence records about itself. With `git`, the
 * authority is the source commit (after its provenance is established);
 * without, it is the checked-out tree, and the evidence is not `bound`: it can
 * be checked but cannot back a status.
 * @param {string} root
 * @param {string} commit
 * @param {string[]} problems
 * @param {boolean} [git] bind to the source commit in the local Git history
 * @returns {Evidence | null}
 */
export function readEvidence(root, commit, problems, git = false) {
  const dir = `${EVIDENCE_DIR}/${commit}`;
  const before = problems.length;
  if (!SHA_PATTERN.test(commit)) {
    problems.push(`${dir}: evidence directory must be named by a full 40-character commit SHA`);
    return null;
  }
  const full = path.join(root, dir);
  if (!existsSync(full) || !statSync(full).isDirectory()) {
    problems.push(`${dir}: missing evidence directory`);
    return null;
  }
  // 0. Provenance and the authoritative toolchain.
  if (git) {
    const provenance = checkProvenance(root, commit);
    if (provenance !== null) {
      problems.push(`${dir}: ${provenance}`);
      return null;
    }
  }
  const authority = git ? pinnedToolchainAt(root, commit) : pinnedToolchain(root);
  const authorityName = git ? `source commit ${commit}` : 'checked-out tree';
  if (authority === null) problems.push(`${dir}: pinned toolchain of the ${authorityName} is unreadable`);

  // 1. Exact artefact set: no missing, no extra, no subdirectory.
  const present = readdirSync(full).sort();
  const missing = EVIDENCE_FILES.filter((f) => !present.includes(f));
  const extra = present.filter((f) => !EVIDENCE_FILES.includes(f) || !statSync(path.join(full, f)).isFile());
  if (missing.length > 0) problems.push(`${dir}: missing ${missing.join(', ')}`);
  if (extra.length > 0) problems.push(`${dir}: unexpected ${extra.join(', ')}`);
  if (missing.length > 0) return null;

  // 2. Content integrity: SHA256SUMS lists exactly the other artefacts, sorted, each once, and the digests match.
  const sumsText = readFileSync(path.join(full, 'SHA256SUMS'), 'utf8');
  const expectedNames = EVIDENCE_FILES.filter((f) => f !== 'SHA256SUMS');
  const lines = sumsText.endsWith('\n') ? sumsText.slice(0, -1).split('\n') : [];
  const names = [];
  for (const line of lines) {
    const m = /^([0-9a-f]{64}) {2}([A-Za-z0-9._-]+)$/.exec(line);
    if (m === null) {
      problems.push(`${dir}/SHA256SUMS: malformed line ${JSON.stringify(line.slice(0, 80))}`);
      continue;
    }
    const [, digest = '', name = ''] = m;
    names.push(name);
    if (!expectedNames.includes(name)) continue;
    const actual = createHash('sha256').update(readFileSync(path.join(full, name))).digest('hex');
    if (actual !== digest) problems.push(`${dir}/SHA256SUMS: digest mismatch for ${name}`);
  }
  if (names.join() !== expectedNames.join()) {
    problems.push(`${dir}/SHA256SUMS: must list exactly ${expectedNames.join(', ')} once each, sorted, LF-terminated`);
  }

  // 3. Schemas and internal consistency.
  const manifest = readJson(root, `${dir}/manifest.json`, problems);
  const report = readJson(root, `${dir}/test-report.json`, problems);
  const identity = readJson(root, `${dir}/build-identity.json`, problems);

  /** @type {Map<string, number>} */
  const checks = new Map();
  let declaredClass = '';
  let toolchainConforms = false;
  if (!isRecord(manifest) || !hasExactKeys(manifest, MANIFEST_KEYS) || manifest['schema'] !== EVIDENCE_SCHEMA) {
    problems.push(`${dir}/manifest.json: expected schema ${EVIDENCE_SCHEMA} with exactly the fields ${MANIFEST_KEYS.join(', ')}`);
  } else {
    if (manifest['sourceCommit'] !== commit) problems.push(`${dir}/manifest.json: sourceCommit does not name ${commit}`);
    const gen = manifest['generator'];
    if (!isRecord(gen) || !hasExactKeys(gen, ['path', 'version']) || gen['path'] !== GENERATOR.path || gen['version'] !== GENERATOR.version) {
      problems.push(`${dir}/manifest.json: generator must be ${GENERATOR.path} ${GENERATOR.version}`);
    }
    if (typeof manifest['platform'] !== 'string' || manifest['platform'] === '') problems.push(`${dir}/manifest.json: platform is required`);
    const list = manifest['checks'];
    const commands = [];
    if (Array.isArray(list)) {
      for (const c of /** @type {unknown[]} */ (list)) {
        if (!isRecord(c) || !hasExactKeys(c, ['command', 'exitCode']) || typeof c['command'] !== 'string' || !Number.isSafeInteger(c['exitCode'])) {
          problems.push(`${dir}/manifest.json: malformed check ${JSON.stringify(c).slice(0, 60)}`);
          continue;
        }
        commands.push(c['command']);
        checks.set(c['command'], /** @type {number} */ (c['exitCode']));
      }
    }
    if (commands.join('\n') !== REQUIRED_CHECKS.join('\n')) {
      problems.push(`${dir}/manifest.json: checks must be exactly ${REQUIRED_CHECKS.join(', ')}, once each, in this order`);
    }
    const tc = manifest['toolchain'];
    if (!isRecord(tc) || !hasExactKeys(tc, TOOLCHAIN_KEYS) || !TOOLCHAIN_KEYS.every((k) => typeof tc[k] === 'string' && VERSION.test(tc[k]))) {
      problems.push(`${dir}/manifest.json: toolchain must hold exact versions for ${TOOLCHAIN_KEYS.join(', ')}`);
    } else {
      if (authority !== null && (tc['pinnedNode'] !== authority.node || tc['pinnedNpm'] !== authority.npm)) {
        problems.push(
          `${dir}/manifest.json: recorded pins ${String(tc['pinnedNode'])}/${String(tc['pinnedNpm'])} differ from the ${authorityName} (${authority.node}/${authority.npm})`,
        );
      }
      toolchainConforms =
        authority !== null &&
        tc['node'] === authority.node &&
        tc['npm'] === authority.npm &&
        tc['pinnedNode'] === authority.node &&
        tc['pinnedNpm'] === authority.npm &&
        checks.get('npm run check:toolchain') === 0;
    }
    declaredClass = typeof manifest['class'] === 'string' ? manifest['class'] : '';
    if (!EVIDENCE_CLASSES.includes(declaredClass)) problems.push(`${dir}/manifest.json: class must be one of ${EVIDENCE_CLASSES.join(', ')}`);
  }
  const computedClass = toolchainConforms ? 'promotion' : 'diagnostic';
  if (declaredClass !== '' && EVIDENCE_CLASSES.includes(declaredClass) && declaredClass !== computedClass) {
    problems.push(`${dir}/manifest.json: declared class ${declaredClass} contradicts the recorded toolchain (${computedClass})`);
  }
  if (computedClass === 'diagnostic') {
    problems.push(`${dir}: diagnostic evidence (nonconforming toolchain) must not be committed under ${EVIDENCE_DIR}/`);
  }

  /** @type {Map<string, string>} */
  const files = new Map();
  if (!isRecord(report) || !hasExactKeys(report, REPORT_KEYS) || report['schema'] !== TEST_REPORT_SCHEMA) {
    problems.push(`${dir}/test-report.json: expected schema ${TEST_REPORT_SCHEMA} with exactly the fields ${REPORT_KEYS.join(', ')}`);
  } else {
    if (report['sourceCommit'] !== commit) problems.push(`${dir}/test-report.json: sourceCommit does not name ${commit}`);
    const runner = report['runner'];
    if (!isRecord(runner) || !hasExactKeys(runner, ['name', 'version']) || runner['name'] !== 'vitest' || !VERSION.test(String(runner['version']))) {
      problems.push(`${dir}/test-report.json: runner must be vitest with an exact version`);
    }
    const sum = { tests: 0, passed: 0, failed: 0, skipped: 0 };
    const paths = [];
    for (const f of Array.isArray(report['files']) ? /** @type {unknown[]} */ (report['files']) : []) {
      if (
        !isRecord(f) || !hasExactKeys(f, ['path', 'status', ...COUNT_KEYS]) || typeof f['path'] !== 'string' ||
        typeof f['status'] !== 'string' || !COUNT_KEYS.every((k) => isCount(f[k]))
      ) {
        problems.push(`${dir}/test-report.json: malformed file entry ${JSON.stringify(f).slice(0, 60)}`);
        continue;
      }
      const p = f['path'];
      const s = f['status'];
      const tests = /** @type {number} */ (f['tests']);
      const passed = /** @type {number} */ (f['passed']);
      const failed = /** @type {number} */ (f['failed']);
      const skipped = /** @type {number} */ (f['skipped']);
      if (!TEST_FILE.test(p)) problems.push(`${dir}/test-report.json: ${p} is not a repository test file path`);
      if (!FILE_STATUSES.includes(s)) problems.push(`${dir}/test-report.json: ${p} has unknown status ${s}`);
      if (tests !== passed + failed + skipped) problems.push(`${dir}/test-report.json: ${p} counts do not add up`);
      if (s === 'passed' && (failed !== 0 || passed === 0)) problems.push(`${dir}/test-report.json: ${p} is passed with ${String(failed)} failed and ${String(passed)} passed tests`);
      if (s === 'skipped' && (failed !== 0 || passed !== 0)) problems.push(`${dir}/test-report.json: ${p} is skipped but ran tests`);
      if (s === 'failed' && failed === 0 && tests !== 0) problems.push(`${dir}/test-report.json: ${p} is failed without a failed test`);
      paths.push(p);
      files.set(p, s);
      sum.tests += tests; sum.passed += passed; sum.failed += failed; sum.skipped += skipped;
    }
    if (paths.length === 0) problems.push(`${dir}/test-report.json: no test files`);
    if (new Set(paths).size !== paths.length || [...paths].sort().join() !== paths.join()) {
      problems.push(`${dir}/test-report.json: file paths must be unique and sorted`);
    }
    const totals = report['totals'];
    if (
      !isRecord(totals) || !hasExactKeys(totals, ['files', ...COUNT_KEYS]) || totals['files'] !== paths.length ||
      COUNT_KEYS.some((k) => totals[k] !== sum[/** @type {'tests' | 'passed' | 'failed' | 'skipped'} */ (k)])
    ) {
      problems.push(`${dir}/test-report.json: totals do not match the file entries`);
    }
    const anyFailed = sum.failed > 0 || [...files.values()].includes('failed');
    const testExit = checks.get('npm run test');
    if (testExit !== undefined && (testExit === 0) === anyFailed) {
      problems.push(`${dir}: npm run test exit code ${String(testExit)} contradicts the test report`);
    }
  }

  if (!isRecord(identity) || !hasExactKeys(identity, IDENTITY_KEYS)) {
    problems.push(`${dir}/build-identity.json: expected exactly the fields ${IDENTITY_KEYS.join(', ')}`);
  } else if (
    typeof identity['product'] !== 'string' || identity['product'] === '' || !VERSION.test(String(identity['verifierVersion'])) ||
    !HEX64.test(String(identity['lockfileSha256'])) || !HEX64.test(String(identity['distributionSha256'])) ||
    !/^sha512-[A-Za-z0-9+/]{86}==$/.test(String(identity['evaluatorIntegrity']))
  ) {
    problems.push(`${dir}/build-identity.json: malformed build identity`);
  }
  if (checks.get('npm run build') !== 0 && checks.size > 0) problems.push(`${dir}: build identity recorded although npm run build failed`);

  if (problems.length > before) return null;
  return { commit, class: computedClass, bound: git, files, checks, artefacts: new Set(expectedNames.map((n) => `${dir}/${n}`)) };
}

/**
 * Source-commit provenance against the local Git history: the commit exists and
 * is an ancestor of HEAD. Needs a full clone; reported as a problem otherwise.
 * @param {string} root @param {string} commit
 * @returns {string | null} a problem, or null
 */
export function checkProvenance(root, commit) {
  const git = (/** @type {string[]} */ ...args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  if (git('cat-file', '-e', `${commit}^{commit}`).status !== 0) return `${commit}: not a commit of the local Git history`;
  if (git('merge-base', '--is-ancestor', commit, 'HEAD').status !== 0) return `${commit}: not an ancestor of HEAD`;
  return null;
}

/**
 * Validates the public catalogue, matrix and evidence of the repository at root.
 * @param {string} root
 * @param {{ catalogue?: unknown, matrix?: unknown, markers?: readonly string[], git?: boolean }} [options]
 *   in-memory catalogue and matrix (tests), extra forbidden markers, Git provenance check
 * @returns {string[]} problems; empty when everything is consistent
 */
export function validatePublicTraceability(root, options = {}) {
  /** @type {string[]} */
  const problems = [];
  const catalogue = readCatalogue(options.catalogue ?? readJson(root, CATALOGUE_FILE, problems), problems);
  const entries = readMatrix(options.matrix ?? readJson(root, RTM_FILE, problems), problems);
  const manifest = readJson(root, 'package.json', problems);
  const scripts = isRecord(manifest) && isRecord(manifest['scripts']) ? manifest['scripts'] : {};
  const markers = (options.markers ?? []).filter((m) => m.trim() !== '');
  if (pinnedToolchain(root) === null) problems.push('pinned toolchain unreadable (.nvmrc, package.json packageManager)');
  const git = options.git === true;

  const catalogueIds = catalogue.map((r) => r.id).sort();
  const listed = entries.map((e) => e.id);
  if (new Set(listed).size !== listed.length) problems.push(`${RTM_FILE}: an identifier is listed more than once`);
  if ([...listed].sort().join() !== catalogueIds.join()) {
    const missing = catalogueIds.filter((id) => !listed.includes(id));
    const extra = listed.filter((id) => !catalogueIds.includes(id));
    problems.push(`${RTM_FILE}: must list exactly the catalogue identifiers (missing: ${missing.join(' ') || '-'}; not in catalogue: ${extra.join(' ') || '-'})`);
  }

  // Every committed evidence directory must be valid promotion evidence, cited or not; with --git, each is
  // also bound to its source commit (provenance and pinned toolchain of that commit).
  /** @type {Map<string, Evidence | null>} */
  const evidence = new Map();
  const evidenceRoot = path.join(root, EVIDENCE_DIR);
  if (existsSync(evidenceRoot)) {
    for (const name of readdirSync(evidenceRoot).sort()) evidence.set(name, readEvidence(root, name, problems, git));
  }

  const texts = [...catalogue.flatMap((r) => [r.title, r.statement]), ...entries.flatMap((e) => [e.notes ?? '', ...e.tests, ...e.evidence])];
  for (const text of texts) {
    for (const re of OUTSIDE_PATH) if (re.test(text)) problems.push(`reference outside the repository: ${text.slice(0, 60)}`);
    for (const m of markers) if (text.toLowerCase().includes(m.toLowerCase())) problems.push(`forbidden marker in: ${text.slice(0, 40)}`);
    for (const quoted of text.match(QUOTED_PATH) ?? []) {
      if (!isSafeRelative(quoted) || !existsSync(path.join(root, quoted))) problems.push(`dangling reference ${quoted}`);
    }
  }

  for (const e of entries) {
    if (!STATUSES.includes(e.status)) problems.push(`${e.id}: unknown status ${e.status}`);
    for (const t of e.tests) {
      const script = NPM_SCRIPT.exec(t);
      const known = script !== null ? Object.hasOwn(scripts, script[1] ?? '') : TEST_FILE.test(t) && isFile(root, t);
      if (!known) problems.push(`${e.id}: unknown test reference ${t}`);
    }
    if (e.status === 'NOT_RUN') {
      if (e.commit !== null || e.evidence.length > 0) problems.push(`${e.id}: NOT_RUN must cite neither a commit nor evidence`);
      continue;
    }
    if (e.status === 'NOT_APPLICABLE') {
      if (e.commit !== null || e.evidence.length > 0) problems.push(`${e.id}: NOT_APPLICABLE must cite neither a commit nor evidence`);
      if ((e.notes ?? '').trim() === '') problems.push(`${e.id}: NOT_APPLICABLE needs a justification`);
      continue;
    }
    // PASS, PARTIAL, FAIL: bound to a commit and to promotion evidence of that commit.
    if (e.commit === null || !SHA_PATTERN.test(e.commit)) {
      problems.push(`${e.id}: ${e.status} needs a full source commit SHA`);
      continue;
    }
    if (e.tests.length === 0) problems.push(`${e.id}: ${e.status} needs at least one test`);
    if (e.evidence.length === 0) problems.push(`${e.id}: ${e.status} needs evidence`);
    if (!/scope/i.test(e.notes ?? '')) problems.push(`${e.id}: ${e.status} must state its tested scope`);
    const ev = evidence.get(e.commit);
    if (ev === undefined || ev === null || ev.class !== 'promotion') {
      problems.push(`${e.id}: ${e.status} needs valid promotion evidence of commit ${e.commit}`);
      continue;
    }
    for (const file of e.evidence) {
      if (!ev.artefacts.has(file)) problems.push(`${e.id}: ${file} is not an artefact of the evidence of ${e.commit}`);
    }
    if (!ev.bound) {
      problems.push(`${e.id}: ${e.status} requires --git: evidence eligibility is bound to the history and toolchain of commit ${e.commit}`);
    }
    for (const t of e.tests) {
      const recorded = NPM_SCRIPT.test(t) ? ev.checks.get(t) : ev.files.get(t);
      if (recorded === undefined) {
        problems.push(`${e.id}: ${t} is not recorded in the evidence of ${e.commit}`);
      } else if (e.status !== 'FAIL' && recorded !== 0 && recorded !== 'passed') {
        problems.push(`${e.id}: ${t} is not recorded as passing at ${e.commit}`);
      }
    }
  }
  return problems;
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const args = process.argv.slice(2);
  const markerIndex = args.indexOf('--markers');
  const markerFile = markerIndex >= 0 ? args[markerIndex + 1] : undefined;
  const markers = markerFile !== undefined ? readFileSync(markerFile, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#')) : [];
  const problems = validatePublicTraceability(root, { markers, git: args.includes('--git') });
  for (const p of problems) process.stdout.write(`${p}\n`);
  process.stdout.write(`public traceability: ${String(problems.length)} problem(s)${args.includes('--git') ? ', bound to source commits (--git)' : ', not bound to source commits (use --git)'}\n`);
  process.exitCode = problems.length === 0 ? 0 : 1;
}
