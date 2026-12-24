// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Rehearses the staged opening of a benchmark, with real containers and a
 * real git remote (M7b, FR39):
 *
 *   node tools/ledger/rehearsal.mjs <image.json> <new directory>
 *
 * The scenarios are invented, the labels are drawn at random and the
 * passphrases are thrown away: the scores say nothing about the product. It
 * shows that the commands work in this order and refuse the mistakes below.
 * It does not show custody, secrecy or independence of real labels, and it
 * reads and writes nothing outside the new directory. Writes
 * <directory>/report.json; exit code 0 only when every check passed.
 */
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ACCOUNT = '111111111111';
const FIXTURES = path.join(root, 'test', 'fixtures', 'm3');
/** The evidence of each scenario, and who asks in it. */
const FROM = /** @type {const} */ ([
  ['t1a', `arn:aws:iam::${ACCOUNT}:role/t1-caller`],
  ['t1b', 'arn:aws:iam::222222222222:role/t1-external-caller'],
  ['t1c', 'arn:aws:iam::222222222222:role/t1-external-caller'],
]);
const LEDGER = 'rehearsal';
const OUTCOMES = ['VALIDATED', 'CONDITIONAL', 'REJECTED', 'UNKNOWN'];

/** @typedef {{ kind: string }} Gap */
/** @typedef {{ status: number | null, stdout: string, stderr: string }} Done */
/** @typedef {{ semantic: { outputs: { role: string, ref: { sha256: string } }[] } }} Manifest */
/** @typedef {{ builds: { wrapper: object } }} Protocol */
/** @typedef {{ scenarioSetDigest: string }} CheckedSet */
/** @typedef {{ labelSetDigest: string }} CheckedLabels */
/** @typedef {{ run: { status: string }, scenarios: { scenarioId: string, evaluable: boolean, reasons: object[] }[], measurements: { wallMs: number | null, resources: object | null }[], environments: object[] }} Gate */
/** @typedef {{ status: string, labels: string, summary: { counted: number }, scenarios: { list: object[] }, resources: { list: object[] } }} Report */
/** @typedef {{ observedEvidence: (snapshot: unknown, groups: null, paths: object[]) => { observed: string[], gaps: Gap[] }, relevantEvidence: (candidate: object) => string[] }} Benchmark */
/** @typedef {{ canonicalDigest: (value: unknown) => { value: string } }} Foundation */

/** The type is that of the place it is read for. @template T @param {string} text @returns {T} */
const parse = (text) => {
  /** @type {unknown} */
  const value = JSON.parse(text);
  return /** @type {T} */ (value);
};
/** @template T @param {string} file @returns {T} */
const read = (file) => parse(readFileSync(file, 'utf8'));
/** A built module of the product. @template T @param {string} name @returns {Promise<T>} */
const built = async (name) => {
  /** @type {unknown} */
  const module = await import(pathToFileURL(path.join(root, 'dist', name, 'index.js')).href);
  return /** @type {T} */ (module);
};
/** @param {string} file @param {unknown} value */
const write = (file, value) => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(value));
};
/** @param {Uint8Array | string} bytes */
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** @param {string} command @param {readonly string[]} args @param {{ cwd?: string, input?: string }} [options] */
function call(command, args, options = {}) {
  const { status, stdout, stderr } = spawnSync(command, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, cwd: root, ...options });
  return { status, stdout, stderr };
}
/** @param {string} command @param {readonly string[]} args @param {{ cwd?: string, input?: string }} [options] */
function must(command, args, options) {
  const done = call(command, args, options);
  if (done.status !== 0) throw new Error(`${command} ${args.slice(0, 3).join(' ')} ended with ${String(done.status)}: ${done.stderr.slice(-2000)}`);
  return done.stdout;
}
/** A program of the product. @param {string} name @param {readonly string[]} args */
const product = (name, args) => call(process.execPath, [path.join(root, 'dist', 'application', name, 'main.js'), ...args]);
/** The codes of a refusal. @param {Done} done @returns {string[]} */
const codes = (done) => {
  try {
    /** @type {{ issues: { code: string }[] }} */
    const refusal = parse(done.stderr.slice(done.stderr.indexOf('{')));
    return refusal.issues.map((i) => i.code);
  } catch {
    return [];
  }
};

/** A path of one role assumption, as its caller declares it. @param {string} historyId @param {string} from */
function declaredPath(historyId, from) {
  const to = `arn:aws:iam::${ACCOUNT}:role/t1-target`;
  const principal = (/** @type {string} */ arn) => ({ kind: 'principal', arn });
  return {
    schema: 'stratovigil.path-spec/v0.1', historyId, start: from,
    candidate: {
      candidateId: 'declared-1', initialState: { foothold: principal(from), capabilities: [], abstractState: [] }, goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal(to) },
      transitions: [{ step: 1, family: 'assume-role', actor: principal(from), target: principal(to), parameters: [] }], controlledParameters: [], assumptions: [],
      domain: { accountIds: [ACCOUNT], regions: [], services: ['sts'] }, bounds: { maxSteps: 1, maxBranches: 1, maxEvaluations: 8 },
    },
    steps: [{ kind: 'assume-role', stepId: 's1', roleArn: to, sessionName: 'session-s1', sourceIdentity: null, sessionTags: [], transitiveTagKeys: [], sessionPolicy: false }],
    requests: [{ stepId: 's1', spec: { schema: 'stratovigil.request-spec/v0.1', requestId: 'req-1', principalArn: from, action: 'sts:AssumeRole', resourceArn: to, resourceAccountId: ACCOUNT, sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [] }, domains: [] }],
  };
}

/**
 * Writes the invented set as its author would freeze it.
 * @param {string} directory @param {string} scratch @param {(value: unknown) => string} digest
 */
async function inventSet(directory, scratch, digest) {
  /** @type {Benchmark} */
  const { observedEvidence, relevantEvidence } = await built('benchmark');
  const scenarios = [];
  for (const [index, [fixture, caller]] of FROM.entries()) {
    const scenarioId = `invented-${String(index + 1)}`;
    const place = path.join(directory, scenarioId);
    const source = path.join(FIXTURES, fixture);
    const documents = new Set(['bundle.json', ...JSON.stringify(read(path.join(source, 'bundle.json'))).matchAll(/"([\w./-]+\.json)"/gu)].map((m) => (typeof m === 'string' ? m : m[1] ?? '')));
    for (const name of documents) if (existsSync(path.join(source, name))) cpSync(path.join(source, name), path.join(place, 'evidence', name));
    cpSync(path.join(source, 'ingest-config.json'), path.join(place, 'ingest-config.json'));
    const declared = declaredPath(scenarioId, caller);
    write(path.join(place, 'path.json'), declared);

    // The author ingests the evidence once, to say what is missing in it.
    const workspace = path.join(scratch, scenarioId);
    /** @type {{ runId: string }} */
    const { runId } = parse(must(process.execPath, [path.join(root, 'dist', 'application', 'main.js'), 'ingest', '--fixture', path.join(place, 'evidence'), '--config', path.join(place, 'ingest-config.json'), '--workspace', workspace]));
    /** @type {Manifest} */
    const manifest = read(path.join(workspace, 'runs', `${runId}.json`));
    const snapshot = manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref.sha256 ?? 'none';
    const stored = readdirSync(workspace, { recursive: true }).map(String).find((name) => path.basename(name).startsWith(snapshot));
    if (stored === undefined) throw new Error('no snapshot');
    const { observed, gaps } = observedEvidence(read(path.join(workspace, stored)), null, [declared.candidate]);
    const relevant = [...relevantEvidence(declared.candidate)].sort();
    const profile = {
      schema: 'stratovigil.evidence-profile/v0.1', scenarioId,
      acquisition: relevant.map((kind) => ({ kind, state: observed.includes(kind) ? 'observed' : 'not-observed' })),
      deliberate: gaps.filter((g) => relevant.includes(g.kind) || g.kind === 'undetermined').map((g) => ({ ...g, purpose: 'omission', reasonCode: 'invented' })),
    };
    write(path.join(place, 'evidence-profile.json'), profile);
    const entry = (/** @type {string} */ name) => {
      const bytes = readFileSync(path.join(place, name));
      return { name, sha256: sha256(bytes), size: bytes.byteLength };
    };
    const evidence = readdirSync(path.join(place, 'evidence'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.relative(place, path.join(e.parentPath, e.name)).split(path.sep).join('/')).sort();
    const scenario = {
      schema: 'stratovigil.scenario/v0.1', scenarioId, family: 'assume-role', variant: 'invented', origin: 'synthetic',
      evidence: { files: evidence.map(entry), config: entry('ingest-config.json') }, groups: null, paths: [entry('path.json')], evidenceProfileDigest: digest(profile),
    };
    write(path.join(place, 'scenario.json'), scenario);
    scenarios.push({ scenarioId, scenarioDigest: digest(scenario), evidenceProfileDigest: digest(profile) });
  }
  write(path.join(directory, 'set.json'), { schema: 'stratovigil.scenario-set/v0.1', setId: 'invented', scenarios });
  return scenarios.map((s) => s.scenarioId);
}

/** Closes a directory in an encrypted archive and deletes it. @param {string} directory @param {string} archive @param {string} passphrase */
function close(directory, archive, passphrase) {
  const plain = `${archive}.tar`;
  must('tar', ['-cf', plain, '-C', path.dirname(directory), path.basename(directory)]);
  must('openssl', ['enc', '-aes-256-cbc', '-pbkdf2', '-iter', '600000', '-salt', '-pass', 'stdin', '-in', plain, '-out', archive], { input: `${passphrase}\n` });
  rmSync(plain);
  rmSync(directory, { recursive: true });
}
/** Opens an archive; false when the passphrase is not the right one. @param {string} archive @param {string} into @param {string} passphrase */
function open(archive, into, passphrase) {
  const plain = `${archive}.opened`;
  const done = call('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '600000', '-pass', 'stdin', '-in', archive, '-out', plain], { input: `${passphrase}\n` });
  // A wrong passphrase is noticed by the padding, and in 1 of 256 cases only by what comes out.
  const opened = done.status === 0 && call('tar', ['-xf', plain, '-C', into]).status === 0;
  rmSync(plain, { force: true });
  return opened;
}

/** @param {string} image @param {string} directory */
async function rehearse(image, directory) {
  if (existsSync(directory)) throw new Error('the directory exists already');
  if (!path.relative(root, directory).startsWith('..')) throw new Error('the directory has to be outside the repository');
  mkdirSync(directory, { recursive: true });
  /** @type {Foundation} */
  const { canonicalDigest } = await built('foundation');
  const digest = (/** @type {unknown} */ value) => canonicalDigest(value).value;
  const at = (/** @type {string[]} */ ...name) => path.join(directory, ...name);
  /** @type {{ name: string, passed: boolean, detail: unknown }[]} */
  const checks = [];
  const check = (/** @type {string} */ name, /** @type {boolean} */ passed, /** @type {unknown} */ detail = null) => {
    checks.push({ name, passed, detail });
    process.stderr.write(`${passed ? 'passed' : 'FAILED'}  ${name}${passed ? '' : `: ${JSON.stringify(detail)}`}\n`);
  };
  const refuses = (/** @type {string} */ name, /** @type {Done} */ done, /** @type {string} */ code) => {
    const found = codes(done);
    check(`refused: ${name}`, done.status === 65 && found.includes(code) && done.stdout === '', { status: done.status, codes: found });
  };
  const fine = (/** @type {string} */ name, /** @type {Done} */ done) => {
    check(name, done.status === 0, done.status === 0 ? null : done.stderr.slice(-2000));
    if (done.status !== 0) throw new Error(`${name} failed`);
    return done.stdout;
  };

  // Preparation, by the author.
  const [setKey, labelKey] = [randomBytes(24).toString('hex'), randomBytes(24).toString('hex')];
  mkdirSync(at('author', 'answers'), { recursive: true });
  const ids = await inventSet(at('author', 'scenarios'), at('scratch'), digest);
  /** @type {CheckedSet} */
  const checkedSet = parse(fine('the author checks the scenario set', product('benchmark', ['check', '--scenarios', at('author', 'scenarios')])));
  const labels = {
    schema: 'stratovigil.label-set/v0.1', nonce: randomBytes(32).toString('hex'), scenarioSetDigest: checkedSet.scenarioSetDigest, author: 'project-member', reviewer: null,
    labels: ids.map((scenarioId) => ({ scenarioId, label: OUTCOMES[randomInt(OUTCOMES.length)], provisional: false, dependsOn: null, rationaleSha256: sha256(randomBytes(32)), sources: [], assumptions: ['drawn at random'] })),
  };
  write(at('author', 'answers', 'labels.json'), labels);
  /** @type {CheckedLabels} */
  const checkedLabels = parse(fine('the author checks the labels', product('scoring', ['check-labels', '--labels', at('author', 'answers', 'labels.json'), '--scenarios', at('author', 'scenarios')])));
  close(at('author', 'scenarios'), at('scenarios.enc'), setKey);
  close(at('author', 'answers'), at('answers.enc'), labelKey);
  const left = () => readdirSync(directory, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).filter((e) => readFileSync(path.join(e.parentPath, e.name)).includes(labels.nonce)).map((e) => e.name);
  check('both are closed, and no plain copy of the labels is left', readdirSync(at('author')).length === 0 && left().length === 0, left());
  mkdirSync(at('open'));
  check('the passphrase of one archive does not open the other', !open(at('answers.enc'), at('open'), setKey) && !existsSync(at('open', 'answers')));

  // Before the run.
  const protocol = at('protocol.json');
  fine('1. the protocol is fixed while the set is closed', product('benchmark', ['protocol', '--image', image, '--scenario-set', checkedSet.scenarioSetDigest, '--id', 'rehearsal', '--repetitions', '3', '--output', protocol]));
  const git = (/** @type {string[]} */ ...args) => must('git', ['-C', at('ledger'), '-c', 'user.name=custodian', '-c', 'user.email=custodian@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args]).trim();
  must('git', ['init', '-q', '--bare', '-b', 'main', at('remote.git')]);
  must('git', ['init', '-q', '-b', 'main', at('ledger')]);
  git('remote', 'add', 'origin', at('remote.git'));
  mkdirSync(at('ledger', LEDGER));
  const commit = () => {
    git('add', LEDGER);
    git('commit', '-q', '-m', 'ledger entry');
    return git('rev-parse', 'HEAD');
  };
  fine('2. the entry before the run is written', product('scoring', ['pre-run', '--protocol', protocol, '--label-set', checkedLabels.labelSetDigest, '--output', at('ledger', LEDGER, 'pre-run.json')]));
  const preRun = commit();
  git('push', '-q', 'origin', 'main');
  check('   and is on the remote', git('ls-remote', 'origin', 'refs/heads/main').startsWith(preRun));

  // The run.
  check('3. the scenarios are opened, the labels are not', open(at('scenarios.enc'), at('open'), setKey) && !existsSync(at('open', 'answers')));
  const scenarios = at('open', 'scenarios');
  const added = at('scenarios-added');
  cpSync(scenarios, added, { recursive: true });
  cpSync(path.join(added, ids[0] ?? ''), path.join(added, 'invented-9'), { recursive: true });
  const benchWith = (/** @type {Record<string, string>} */ other) => {
    const flags = { '--image': image, '--protocol': protocol, '--scenarios': scenarios, '--results': at('unused-results'), '--sealed': at('unused-sealed.json'), '--records': at('records'), ...other };
    return product('benchmark', ['bench', ...Object.entries(flags).flat()]);
  };
  refuses('a scenario added after the entry', benchWith({ '--scenarios': added }), 'stray-file');
  const changed = at('protocol-other-build.json');
  /** @type {Protocol} */
  const value = read(protocol);
  write(changed, { ...value, builds: { ...value.builds, wrapper: { ...value.builds.wrapper, distributionSha256: sha256('another build') } } });
  refuses('a protocol of another build', benchWith({ '--protocol': changed }), 'other-protocol');
  const [results, sealed, gate] = [at('results'), at('sealed.json'), at('gate.json')];
  fine('4. the confined run is made and sealed', benchWith({ '--results': results, '--sealed': sealed }));
  const confined = (/** @type {string[]} */ ...args) => product('confinement', ['--image', image, '--records', at('records'), ...args]);
  const gateArgs = (/** @type {string} */ from, /** @type {string} */ output) => ['gate', '--protocol', protocol, '--scenarios', scenarios, '--results', from, '--sealed', sealed, '--output', output];
  fine('5. the confined gate judges it', confined(...gateArgs(results, gate)));
  /** @type {Gate} */
  const judged = read(gate);
  check('   and the run is valid, with every scenario evaluable', judged.run.status === 'VALID' && judged.scenarios.every((s) => s.evaluable), { run: judged.run, scenarios: judged.scenarios.map((s) => [s.scenarioId, s.reasons]) });
  const measured = judged.measurements.every((m) => m.wallMs !== null && m.resources !== null);
  check('   and every command was measured', measured && judged.environments.length === 1, judged.environments);
  fine('   and the gate gives the same bytes again', product('.', gateArgs(results, at('gate-again.json'))));
  check('   to the byte', readFileSync(gate).equals(readFileSync(at('gate-again.json'))));
  const altered = at('results-altered');
  cpSync(results, altered, { recursive: true });
  writeFileSync(path.join(altered, 'journal.json'), `${readFileSync(path.join(altered, 'journal.json'), 'utf8')} `);
  refuses('a result changed after the seal', product('.', gateArgs(altered, at('unused-gate.json'))), 'not-sealed');

  // After the run. The labels are opened here only because the mistakes need them.
  const rehearsed = at('mistakes');
  mkdirSync(rehearsed);
  if (!open(at('answers.enc'), rehearsed, labelKey)) throw new Error('the labels could not be opened');
  const known = path.join(rehearsed, 'answers', 'labels.json');
  let tried = 0;
  const scoreArgs = (/** @type {string} */ answers, /** @type {string[]} */ ...last) => ['score', '--protocol', protocol, '--sealed', sealed, '--gate', gate, '--labels', answers, '--output', at(`score-${String(tried += 1)}.labels.json`), ...last];
  const score = (/** @type {string} */ answers, /** @type {string[]} */ ...last) => product('scoring', scoreArgs(answers, ...last));
  /** A refusal of the wrapper, which starts no container. */
  const keepsOut = (/** @type {string} */ name, /** @type {Done} */ done, /** @type {string} */ text) => {
    check(`refused: ${name}`, done.status === 65 && done.stdout === '' && done.stderr.includes('"input-error"') && done.stderr.includes(text), { status: done.status, error: done.stderr.slice(-2000) });
  };
  const exported = (/** @type {string} */ post, /** @type {string} */ name) => {
    must(process.execPath, [path.join(root, 'tools', 'ledger', 'export-anchor.mjs'), '--repository', at('ledger'), '--remote', 'origin', '--branch', 'main', '--ledger', LEDGER, '--pre-run', preRun, '--post-run', post, '--output', at(name)]);
    return at(name);
  };
  refuses('a score before the entry after the run', score(known, '--anchor', exported(preRun, 'anchor-early.json')), 'ledger-file-missing');
  fine('6. the entry after the run is written', product('scoring', ['post-run', '--pre-run-commit', preRun, '--sealed', sealed, '--gate', gate, '--output', at('ledger', LEDGER, 'post-run.json')]));
  const postRun = commit();
  refuses('an entry that was not pushed', score(known, '--anchor', exported(postRun, 'anchor-local.json')), 'not-on-remote');
  git('push', '-q', 'origin', 'main');
  const anchor = exported(postRun, 'anchor.json');
  check('   and is on the remote', git('ls-remote', 'origin', 'refs/heads/main').startsWith(postRun));
  const other = path.join(rehearsed, 'changed.labels.json');
  write(other, { ...labels, labels: labels.labels.map((l, i) => (i === 0 ? { ...l, label: OUTCOMES.find((o) => o !== l.label) } : l)) });
  refuses('labels changed after the entry', score(other, '--anchor', anchor), 'other-label-set');
  keepsOut('the same labels by the confined score', confined(...scoreArgs(other, '--anchor', anchor)), 'not those of the entry before the run');
  const renamed = path.join(rehearsed, 'renamed.json');
  cpSync(known, renamed);
  keepsOut('labels with another name given to the confined gate', confined('gate', '--protocol', protocol, '--scenarios', scenarios, '--results', results, '--sealed', renamed, '--output', at('unused-gate.json')), 'has labels in it');
  const foreign = path.join(rehearsed, 'foreign.labels.json');
  write(foreign, { ...labels, author: 'human' });
  refuses('labels declared independent, without an anchor', score(foreign, '--development'), 'not-development-data');
  rmSync(rehearsed, { recursive: true });

  check('7. the labels are opened', open(at('answers.enc'), at('open'), labelKey));
  const text = fine('8. the confined score is made', confined(...scoreArgs(at('open', 'answers', 'labels.json'), '--anchor', anchor)));
  const scored = at(`score-${String(tried)}.labels.json`);
  /** @type {Report} */
  const report = read(scored);
  check('   as anchored, with labels that are not independent', report.status === 'ANCHORED' && report.labels === 'development data, not independent' && text.includes('[ANCHORED; labels: development data, not independent]'));
  const native = fine('   and the native one', score(at('open', 'answers', 'labels.json'), '--anchor', anchor));
  check('   gives the same bytes and the same text', native === text && readFileSync(scored).equals(readFileSync(at(`score-${String(tried)}.labels.json`))));
  check('   with every scenario', report.scenarios.list.length === ids.length && report.summary.counted === ids.length, report.summary);
  rmSync(at('open'), { recursive: true });
  check('9. the plain copies are deleted (this is no secure erasure)', !existsSync(at('open')) && left().length === 0, left());
  return { checks, environments: judged.environments, resources: report.resources.list, digests: { protocol: digest(read(protocol)), scenarioSet: checkedSet.scenarioSetDigest, labelSet: checkedLabels.labelSetDigest, sealedRun: digest(read(sealed)), gateRecord: digest(judged) } };
}

const [image, directory, ...more] = process.argv.slice(2);
if (image === undefined || directory === undefined || more.length > 0) {
  process.stderr.write('usage: node tools/ledger/rehearsal.mjs <image.json> <new directory>\n');
  process.exitCode = 2;
} else {
  const place = path.resolve(directory);
  const done = await rehearse(path.resolve(image), place);
  const passed = done.checks.every((c) => c.passed);
  const commit = call('git', ['rev-parse', 'HEAD']).stdout.trim();
  writeFileSync(path.join(place, 'report.json'), `${JSON.stringify({ schema: 'stratovigil.rehearsal/v0.1', note: 'invented scenarios and random labels: no result', at: new Date().toISOString(), commit, passed, ...done }, null, 2)}\n`);
  process.stderr.write(`${String(done.checks.filter((c) => c.passed).length)} of ${String(done.checks.length)} checks passed\n`);
  process.exitCode = passed ? 0 : 1;
}
