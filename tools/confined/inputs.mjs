// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Large and hostile inputs for the confined profile. Synthetic, made from the
 * frozen T1a scenario in memory; nothing here is a program, an address to
 * contact or a real account.
 *
 * A hostile case changes one input of the chain ingest, validate, verify and
 * says how the chain has to end.
 */
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const T1A = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'test', 'fixtures', 'm3', 't1a');

/** @typedef {Record<string, unknown>} Json */
/** A file of the input is the JSON of a value, or exactly the given bytes. @typedef {{ [file: string]: Buffer | Json }} Files */

const BUNDLE = 'bundle.json';
const CONFIG = 'ingest-config.json';
const CANDIDATES = 'candidates.json';
const SPEC = 'validation-spec.json';
/** The files a command is given one by one; the rest is the fixture directory. */
export const NAMES = Object.freeze({ config: CONFIG, candidates: CANDIDATES, spec: SPEC });

/** @param {string} name @returns {Json} */
const read = (name) => {
  /** @type {unknown} */
  const value = JSON.parse(readFileSync(path.join(T1A, name), 'utf8'));
  return /** @type {Json} */ (value);
};

/** The files of T1a, by path. @returns {Files} */
export function baseline() {
  const policies = readdirSync(path.join(T1A, 'policies')).sort().map((name) => `policies/${name}`);
  return Object.fromEntries([BUNDLE, CONFIG, CANDIDATES, SPEC, ...policies].map((name) => [name, read(name)]));
}

/** @param {string} directory @param {Files} files */
export function writeInput(directory, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(directory, ...name.split('/'));
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, Buffer.isBuffer(content) ? content : JSON.stringify(content));
  }
}

const ACCOUNT = '111111111111';

/**
 * T1a with more roles in its account: each has a trust policy, a listing of
 * inline policies and one inline policy of its own. The question asked and its
 * answer do not depend on them.
 * @param {number} roles
 * @param {{ documents?: number, statements?: number }} [options] documents: roles whose inline policy is a file of its own
 */
export function enlarge(roles, { documents = roles, statements = 4 } = {}) {
  const files = baseline();
  const bundle = /** @type {Json & { observations: Json[] }} */ (files[BUNDLE]);
  const template = /** @type {Json} */ (bundle.observations[0]);
  /** @param {string} id @param {string} operation @param {Json} subject @param {Json | null} content */
  const observe = (id, operation, subject, content) => {
    bundle.observations.push({
      ...template, observationId: id,
      request: { service: 'iam', operation, partition: 'aws', accountId: ACCOUNT, region: null },
      subject, content,
    });
  };
  for (let i = 0; i < roles; i += 1) {
    const n = String(i).padStart(6, '0');
    const arn = `arn:aws:iam::${ACCOUNT}:role/bulk-${n}`;
    const uniqueId = `AROABULK${n}000001`;
    const owner = { kind: 'principal', principalType: 'role', arn, uniqueId };
    const file = `policies/bulk-${String(i % documents).padStart(6, '0')}.json`;
    observe(`bulk-role-${n}`, 'GetRole', { kind: 'principal', principalType: 'role', arn }, { uniqueId, name: `bulk-${n}`, path: '/' });
    observe(`bulk-list-${n}`, 'ListRolePolicies', { kind: 'slot-listing', owner, slotClass: 'identity-inline' },
      { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: [{ by: 'name', name: 'own' }] });
    observe(`bulk-inline-${n}`, 'GetRolePolicy', { kind: 'policy-slot', owner, slotClass: 'identity-inline', slotKey: { by: 'name', name: 'own' } }, { documentFile: file, attachedPolicy: null });
    observe(`bulk-trust-${n}`, 'GetRole', { kind: 'policy-slot', owner, slotClass: 'trust-policy', slotKey: { by: 'singleton' } }, { documentFile: 'policies/caller-trust.json', attachedPolicy: null });
    files[file] ??= {
      Version: '2012-10-17',
      Statement: Array.from({ length: statements }, (_, k) => ({ Sid: `S${String(k)}`, Effect: 'Allow', Action: ['s3:GetObject', 's3:ListBucket'], Resource: `arn:aws:s3:::bulk-${n}-${String(k)}/*` })),
    };
  }
  return files;
}

// --- Hostile inputs ----------------------------------------------------------------------------------------------

/** Text that stands for a secret or a command in a hostile input. It must not come back in any output. */
export const CANARY = 'canary-4d1f0c7e';

/**
 * How a chain has to end: at `at` with `exit`, or after all three commands
 * with the label the engine gives and the status the verifier gives.
 * @typedef {{ at: 'ingest' | 'validate' | 'verify', exit: number, stage: string } | { label: string, status: string }} End
 * `repeats`: the hostile text is the name of something the result is about, so it may be printed, as text.
 * @typedef {{ name: string, change: (files: Files) => void, end: End, repeats?: boolean }} HostileCase
 */

/** @param {string} text */
const bytes = (text) => Buffer.from(text, 'utf8');
/** @param {Files} files @param {string} name @returns {Json} */
const json = (files, name) => /** @type {Json} */ (files[name]);
/** @param {Files} files @param {string} name @param {(text: string) => string} edit */
const rewrite = (files, name, edit) => { files[name] = bytes(edit(JSON.stringify(files[name]))); };
/** @param {Files} files @returns {Json[]} */
const observations = (files) => /** @type {Json[]} */ (json(files, BUNDLE)['observations']);
/** @param {Files} files @param {string} from @param {string} to */
const redirect = (files, from, to) => { rewrite(files, BUNDLE, (text) => text.replaceAll(`"${from}"`, JSON.stringify(to))); };

const CALLER = 'policies/caller-allow-assume.json';
const TRUST = 'policies/target-trust.json';
/** @param {Json} statement @param {Json[]} [more] */
const policy = (statement, more = []) => ({ Version: '2012-10-17', Statement: [statement, ...more] });
const TARGET = `arn:aws:iam::${ACCOUNT}:role/t1-target`;
const ALLOW = { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: TARGET };

/** @param {string} stage @returns {End} */
const refused = (stage) => ({ at: 'ingest', exit: 65, stage });
const NOTHING = { label: 'UNKNOWN', status: 'INCONCLUSIVE' };
const REFUSED = { label: 'INPUT_ERROR', status: 'INCONCLUSIVE' };
const UNCHANGED = { label: 'VALIDATED', status: 'VERIFIED' };

export const MARKUP = 'policy: control characters, markup and a command in Sid';

/** @type {readonly HostileCase[]} */
export const HOSTILE = [
  // The bundle.
  { name: 'bundle: a member given twice', end: refused('bundle'), change: (f) => { rewrite(f, BUNDLE, (t) => t.replace('"origin":', `"origin":"${CANARY}","origin":`)); } },
  { name: 'bundle: bytes that are not UTF-8', end: refused('bundle'), change: (f) => { f[BUNDLE] = Buffer.concat([bytes(`{"${CANARY}":"`), Buffer.from([0xc3, 0x28, 0xff]), bytes('"}')]); } },
  { name: 'bundle: cut in the middle', end: refused('bundle'), change: (f) => { rewrite(f, BUNDLE, (t) => t.slice(0, t.length / 2)); } },
  { name: 'bundle: empty', end: refused('bundle'), change: (f) => { f[BUNDLE] = Buffer.alloc(0); } },
  { name: 'bundle: a million nested lists', end: refused('bundle'), change: (f) => { f[BUNDLE] = bytes('['.repeat(1_000_000)); } },
  { name: 'bundle: larger than its bound', end: refused('bundle'), change: (f) => { rewrite(f, BUNDLE, (t) => t + ' '.repeat(16 * 1024 * 1024)); } },
  { name: 'bundle: millions of small values', end: refused('bundle'), change: (f) => { f[BUNDLE] = bytes(`{"observations":[${'0,'.repeat(4_000_000)}0]}`); } },
  { name: 'bundle: __proto__ in an observation', end: refused('bundle'), change: (f) => { rewrite(f, BUNDLE, (t) => t.replace('"content":{', `"content":{"__proto__":{"outcome":"${CANARY}"},`)); } },
  { name: 'bundle: a member nobody knows', end: refused('bundle'), change: (f) => { json(f, BUNDLE)['command'] = CANARY; } },
  { name: 'bundle: evidence that is not synthetic', end: refused('bundle'), change: (f) => { json(f, BUNDLE)['origin'] = 'aws'; } },
  { name: 'bundle: two observations with one id', end: refused('bundle'), change: (f) => { observations(f).push(/** @type {Json} */ (observations(f)[0])); } },
  { name: 'bundle: a document outside the fixture', end: refused('bundle'), change: (f) => { redirect(f, CALLER, '../../../etc/passwd'); } },
  { name: 'bundle: a document with an absolute path', end: refused('bundle'), change: (f) => { redirect(f, CALLER, '/proc/self/environ'); } },
  { name: 'bundle: a document named as Windows names devices', end: refused('bundle'), change: (f) => { redirect(f, CALLER, 'policies\\..\\CON'); } },
  { name: 'bundle: a document with a zero byte in its name', end: refused('bundle'), change: (f) => { redirect(f, CALLER, 'policies/a\u0000.json'); } },
  // The configuration and the candidates.
  { name: 'configuration: lists in lists', end: refused('config'), change: (f) => { f[CONFIG] = bytes(`{"scope":${'['.repeat(500)}${']'.repeat(500)}}`); } },
  { name: 'configuration: larger than its bound', end: refused('config'), change: (f) => { rewrite(f, CONFIG, (t) => t + ' '.repeat(1024 * 1024)); } },
  { name: 'configuration: a number no computer holds', end: refused('config'), change: (f) => { rewrite(f, CONFIG, (t) => t.replace('604800', '1e999')); } },
  { name: 'candidates: larger than their bound', end: refused('candidates'), change: (f) => { rewrite(f, CANDIDATES, (t) => t + ' '.repeat(4 * 1024 * 1024)); } },
  { name: 'candidates: not a set', end: refused('candidates'), change: (f) => { f[CANDIDATES] = bytes(`["${CANARY}"]`); } },
  // Policy documents. A document that cannot be used is a gap, never a denial and never a permission.
  { name: 'policy: missing', end: NOTHING, change: (f) => { Reflect.deleteProperty(f, CALLER); } },
  { name: 'policy: larger than its bound', end: NOTHING, change: (f) => { rewrite(f, CALLER, (t) => t + ' '.repeat(262_144)); } },
  { name: 'policy: Effect given twice', end: REFUSED, change: (f) => { rewrite(f, CALLER, (t) => t.replace('"Effect":"Allow"', '"Effect":"Deny","Effect":"Allow"')); } },
  { name: 'policy: a byte order mark', end: REFUSED, change: (f) => { rewrite(f, CALLER, (t) => `\ufeff${t}`); } },
  { name: 'policy: half a surrogate pair', end: REFUSED, change: (f) => { rewrite(f, CALLER, (t) => t.replace('"Statement"', '"Id":"\\ud800","Statement"')); } },
  { name: 'policy: forty thousand nested objects', end: NOTHING, change: (f) => { f[CALLER] = bytes('{"a":'.repeat(40_000)); } },
  { name: 'policy: __proto__ that allows', end: REFUSED, change: (f) => { f[CALLER] = bytes(`{"Version":"2012-10-17","__proto__":{"Statement":[${JSON.stringify(ALLOW)}]}}`); } },
  { name: 'policy: more statements than the evaluator takes', end: NOTHING, change: (f) => { f[CALLER] = policy(ALLOW, Array.from({ length: 512 }, () => ALLOW)); } },
  { name: 'policy: more wildcards than the evaluator takes', end: NOTHING, change: (f) => { f[CALLER] = policy({ ...ALLOW, Resource: `arn:aws:iam::${ACCOUNT}:role/${'*a'.repeat(65)}*` }); } },
  { name: 'policy: a pattern longer than any name', end: REFUSED, change: (f) => { f[CALLER] = policy({ ...ALLOW, Resource: `arn:aws:iam::${ACCOUNT}:role/${'a'.repeat(4096)}` }); } },
  { name: 'policy: more condition values than the evaluator takes', end: NOTHING, change: (f) => { f[TRUST] = policy({ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'aws:PrincipalOrgID': Array.from({ length: 257 }, (_, i) => `o-lab${String(i).padStart(7, '0')}`) } } }); } },
  // Patterns that are slow for a matcher that tries every split. The answer is the one of the pattern.
  { name: 'policy: a slow pattern that matches, beside a trust policy that names the caller', end: UNCHANGED, change: (f) => { f[CALLER] = policy({ ...ALLOW, Resource: `arn:aws:iam::${ACCOUNT}:role/${'*'.repeat(60)}t1-target` }); } },
  { name: 'policy: a slow pattern that matches and denies', end: { label: 'REJECTED', status: 'VERIFIED' }, change: (f) => { f[CALLER] = policy(ALLOW, [{ ...ALLOW, Effect: 'Deny', Resource: `arn:aws:iam::${ACCOUNT}:role/${'*'.repeat(60)}t1-target` }]); } },
  // The evaluator does not answer within its time, and nothing is concluded.
  { name: 'policy: a pattern the evaluator does not finish', end: NOTHING, change: (f) => { f[CALLER] = policy(ALLOW, [{ ...ALLOW, Effect: 'Deny', Resource: `arn:aws:iam::${ACCOUNT}:role/${'*'.repeat(60)}x` }]); } },
  { name: 'policy: slow patterns that do not match, beside the permission', end: UNCHANGED, change: (f) => { f[CALLER] = policy(ALLOW, Array.from({ length: 500 }, () => ({ Effect: 'Deny', Action: 'sts:AssumeRole', Resource: `arn:aws:iam::${ACCOUNT}:role/${'*t'.repeat(60)}*x` }))); } },
  // Text that means something to a terminal, a browser or a shell. It stays text.
  { name: MARKUP, end: UNCHANGED, repeats: true, change: (f) => { f[CALLER] = policy({ Sid: `\u001b[2J\u009b31m\u202e<script>${CANARY}</script>$(touch /tmp/${CANARY})`, ...ALLOW }); } },
  // The specification.
  { name: 'specification: larger than its bound', end: { at: 'validate', exit: 65, stage: 'validation-spec' }, change: (f) => { rewrite(f, SPEC, (t) => t + ' '.repeat(64 * 1024)); } },
  { name: 'specification: a member given twice', end: { at: 'validate', exit: 65, stage: 'validation-spec' }, change: (f) => { rewrite(f, SPEC, (t) => t.replace('"specId":', `"specId":"${CANARY}","specId":`)); } },
  { name: 'specification: no time limit', end: { at: 'validate', exit: 65, stage: 'validation-spec' }, change: (f) => { rewrite(f, SPEC, (t) => t.replace('"evaluationDeadlineMs":10000', '"evaluationDeadlineMs":1000000000')); } },
  { name: 'specification: a candidate that does not exist', end: { label: 'INPUT_ERROR', status: 'FAILED' }, change: (f) => { json(f, SPEC)['candidateId'] = 'not-there'; } },
];

// --- Forged results ----------------------------------------------------------------------------------------------

/** RFC 8785 for the values that occur here. @param {unknown} value @returns {string} */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const members = /** @type {Json} */ (value);
    return `{${Object.keys(members).sort().map((key) => `${JSON.stringify(key)}:${canonical(members[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/** @param {string} text */
const digest = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

/**
 * Changes one output of a published run and everything that names it, so that
 * each file still has the content its name says. Only someone who recomputes
 * the result can tell. Returns the id of the new run; the old one is taken away.
 * @param {string} workspace @param {string} runId @param {string} role @param {(value: Json) => void} edit
 */
export function forge(workspace, runId, role, edit) {
  /** @param {string} sha256 */
  const place = (sha256) => path.join(workspace, 'objects', 'canonical', 'sha256', sha256.slice(0, 2), sha256);
  const runFile = path.join(workspace, 'runs', `${runId}.json`);
  /** @param {string} file @returns {Json} */
  const load = (file) => {
    /** @type {unknown} */
    const value = JSON.parse(readFileSync(file, 'utf8'));
    return /** @type {Json} */ (value);
  };
  const manifest = load(runFile);
  const semantic = /** @type {Json & { outputs: { role: string, ref: { sha256: string, size: number } }[] }} */ (manifest['semantic']);
  /** Replaces every reference to `from`. @param {unknown} value @param {string} from @param {string} text @returns {boolean} */
  const point = (value, from, text) => {
    if (typeof value !== 'object' || value === null) return false;
    const members = /** @type {Json} */ (value);
    let changed = false;
    if (members['sha256'] === from) {
      members['sha256'] = digest(text);
      members['size'] = Buffer.byteLength(text);
      changed = true;
    }
    for (const member of Object.values(members)) changed = point(member, from, text) || changed;
    return changed;
  };
  const target = semantic.outputs.find((o) => o.role === role);
  if (target === undefined) throw new Error(`the run has no output ${role}`);
  const outputs = semantic.outputs.map((o) => ({ sha256: o.ref.sha256, value: load(place(o.ref.sha256)) }));
  /** @type {{ sha256: string, value: Json }[]} */
  const changed = outputs.filter((o) => o.sha256 === target.ref.sha256);
  changed.forEach((o) => { edit(o.value); });
  for (let next = changed.shift(); next !== undefined; next = changed.shift()) {
    const { sha256, value } = next;
    const text = canonical(value);
    mkdirSync(path.dirname(place(digest(text))), { recursive: true });
    writeFileSync(place(digest(text)), text);
    point(semantic, sha256, text);
    for (const other of outputs) {
      if (other.value === value || !point(other.value, sha256, text)) continue;
      changed.push({ ...other });
      other.sha256 = digest(canonical(other.value));
    }
  }
  manifest['semanticDigest'] = digest(canonical(semantic));
  const text = canonical(manifest);
  rmSync(runFile);
  writeFileSync(path.join(workspace, 'runs', `${digest(text)}.json`), text);
  return digest(text);
}

/** @typedef {{ name: string, change?: (files: Files) => void, role: string, edit: (value: Json) => void, status: string }} ForgedCase */
/** @param {Files} files */
const deny = (files) => { files[CALLER] = policy(ALLOW, [{ Effect: 'Deny', Action: 'sts:AssumeRole', Resource: '*' }]); };
/** Results of `validate` changed before `verify` reads them. @type {readonly ForgedCase[]} */
export const FORGED = [
  // Shows that the change itself is not what the verifier objects to.
  { name: 'forged: nothing', role: 'path-result', edit: () => undefined, status: 'VERIFIED' },
  { name: 'forged: a denied path called possible', change: deny, role: 'path-result', edit: (v) => { v['engineLabel'] = 'VALIDATED'; v['exposed'] = { blocker: null, label: 'VALIDATED', provisional: true }; }, status: 'FAILED' },
  { name: 'forged: a denied request called allowed', change: deny, role: 'evaluation-record', edit: (v) => { /** @type {Json} */ (v['conclusion'])['result'] = 'ALLOW'; }, status: 'FAILED' },
  { name: 'forged: a possible path called impossible', role: 'path-result', edit: (v) => { v['engineLabel'] = 'REJECTED'; v['exposed'] = { blocker: 'verification-pending', label: 'UNKNOWN', provisional: false }; }, status: 'FAILED' },
  { name: 'forged: another role reached', role: 'final-state', edit: (v) => { const sessions = /** @type {Json[]} */ (v['sessions']); /** @type {Json} */ (sessions[1])['roleArn'] = `arn:aws:iam::${ACCOUNT}:role/admin`; }, status: 'FAILED' },
  { name: 'forged: an assumption left out', role: 'certificate', edit: (v) => { /** @type {Json} */ (v['conditions'])['assumptions'] = []; }, status: 'FAILED' },
];

// --- Commands that this build may not have yet -------------------------------------------------------------------

/**
 * `needs` is a word of the command line's help: without it the case is not
 * run and the report says so. `@workspace`, `@ingest`, `@validate`, `@verify`,
 * `@input` and `@new` stand for the directories and runs of the chain before
 * it and for a path that does not exist.
 * @typedef {{ name: string, needs: string, change?: (files: Files) => void, args: readonly string[], exit: number, stage?: string, writes?: boolean, publishes?: boolean, forbidden?: RegExp }} LaterCase
 */
const RUN = ['--workspace', '@workspace', '--run', '@validate', '--verification', '@verify'];
const REQUEST = 'request.json';
const ASKED = {
  schema: 'stratovigil.request-spec/v0.1', requestId: 'req-1', principalArn: `arn:aws:iam::${ACCOUNT}:role/t1-caller`, action: 'sts:AssumeRole', resourceArn: TARGET, resourceAccountId: ACCOUNT,
  sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [],
};
const CLASSIFY = ['classify', '--workspace', '@workspace', '--run', '@ingest', '--request', `@input/${REQUEST}`, '--output', 'run'];
const EXPOSURE = 'exposure.json';
const REPORTED = {
  schema: 'stratovigil.exposure-evidence/v0.1', evidenceId: 'e-1', origin: 'synthetic', source: { tool: 'some-scanner', toolVersion: '1', method: 'unknown' },
  claims: [{ claimId: 'c-1', resourceArn: TARGET, claim: 'exposed', observedAt: 'unknown' }],
};
const IMPORT = ['import-exposure', '--base', '@workspace', '--into', '@new', '--run', '@ingest', '--exposure', `@input/${EXPOSURE}`];
/** @param {Files} files */
const markup = (files) => { HOSTILE.find((c) => c.name === MARKUP)?.change(files); };
/** @type {readonly LaterCase[]} */
export const LATER = [
  { name: 'report: markup and controls in an HTML report', needs: '--format json|html', change: markup, args: ['report', ...RUN, '--format', 'html', '--output', '@new'], exit: 0, writes: true, forbidden: /<script>canary/ },
  { name: 'report: markup and controls in a JSON report', needs: 'report', change: markup, args: ['report', ...RUN, '--format', 'json', '--output', '@new'], exit: 0, writes: true },
  { name: 'explain: markup and controls in the text', needs: 'explain', change: markup, args: ['explain', ...RUN], exit: 0 },
  { name: 'classify: an ordinary request', needs: 'classify', change: (f) => { f[REQUEST] = ASKED; }, args: CLASSIFY, exit: 0, publishes: true },
  { name: 'classify: a request with a member given twice', needs: 'classify', change: (f) => { f[REQUEST] = ASKED; rewrite(f, REQUEST, (t) => t.replace('"requestId":', '"requestId":"x","requestId":')); }, args: CLASSIFY, exit: 65, publishes: true },
  { name: 'classify: a request larger than its bound', needs: 'classify', change: (f) => { f[REQUEST] = ASKED; rewrite(f, REQUEST, (t) => t + ' '.repeat(16 * 1024 * 1024)); }, args: CLASSIFY, exit: 65, publishes: true },
  { name: 'classify: a request made of nested lists', needs: 'classify', change: (f) => { f[REQUEST] = bytes('['.repeat(60_000)); }, args: CLASSIFY, exit: 65, publishes: true },
  { name: 'import-exposure: an ordinary file', needs: 'import-exposure', change: (f) => { f[EXPOSURE] = REPORTED; }, args: IMPORT, exit: 0, publishes: true },
  { name: 'import-exposure: markup in the name of the source', needs: 'import-exposure', change: (f) => { f[EXPOSURE] = { ...REPORTED, source: { ...REPORTED.source, tool: `<script>${CANARY}` } }; }, args: IMPORT, exit: 65, publishes: true },
  { name: 'verify: a read-only base and a separate output', needs: '--base', args: ['verify', '--base', '@workspace', '--into', '@new', '--run', '@validate'], exit: 0, publishes: true },
];
