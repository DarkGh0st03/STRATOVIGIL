// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deterministic derivation of the `malformed-structure` corpus entries (MC4,
 * TB8) from the real valid artefacts in mutation-corpus/valid/ (produced by
 * `validate` on the frozen T1a and T1d fixtures). One targeted corruption per
 * entry; values are re-encoded canonically (RFC 8785 for these data: sorted
 * keys, no whitespace) unless the corruption is the encoding itself.
 *
 * Usage (Node type stripping): node test/verification/derive-malformed.ts
 * Writes mutation-corpus/malformed/<base>/<role>/<id>.json and rewrites the
 * entries of mutation-corpus/manifest.json. Running it twice gives the same
 * bytes.
 */
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

type Obj = Record<string, unknown>;
const here = path.join(path.dirname(fileURLToPath(import.meta.url)), 'mutation-corpus');
const enc = new TextEncoder();

function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const o = value as Obj;
  const keys = Object.keys(o).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
}

const at = (v: unknown, key: string): Obj => (v as Obj)[key] as Obj;
const valid = (base: string, role: string): Buffer => readFileSync(path.join(here, 'valid', `${base}-${role}.json`));
const parsed = (base: string, role: string): Obj => JSON.parse(valid(base, role).toString('utf8')) as Obj;
const edit = (base: string, role: string, fn: (v: Obj) => void): Uint8Array => {
  const v = parsed(base, role);
  fn(v);
  return enc.encode(canonical(v));
};

type Entry = readonly [id: string, base: string, role: string, description: string, make: () => Uint8Array];

const entries: readonly Entry[] = [
  ['m01-truncated', 't1a', 'certificate', 'certificate bytes cut in half (invalid JSON)', () => valid('t1a', 'certificate').subarray(0, Math.floor(valid('t1a', 'certificate').length / 2))],
  ['m02-duplicate-key', 't1a', 'certificate', 'duplicate member "kind" (first direct-refutation, then witness)', () => enc.encode(`{"kind":"direct-refutation",${valid('t1a', 'certificate').toString('utf8').slice(1)}`)],
  ['m03-schema-version', 't1a', 'certificate', 'unknown schema version stratovigil.path-certificate/v0.2', () => edit('t1a', 'certificate', (c) => (c['schema'] = 'stratovigil.path-certificate/v0.2'))],
  ['m04-extra-member', 't1a', 'certificate', 'unknown top-level member "note"', () => edit('t1a', 'certificate', (c) => (c['note'] = 'trust me'))],
  ['m05-missing-member', 't1a', 'certificate', 'required member "decisive" removed', () => edit('t1a', 'certificate', (c) => delete c['decisive'])],
  ['m06-wrong-type', 't1a', 'certificate', 'decisive[0].statementIndex as a string', () => edit('t1a', 'certificate', (c) => ((c['decisive'] as Obj[])[0] as Obj)['statementIndex'] = '0')],
  ['m07-non-canonical', 't1a', 'certificate', 'same content, pretty-printed (not the canonical encoding)', () => enc.encode(`${JSON.stringify(parsed('t1a', 'certificate'), null, 2)}\n`)],
  ['m08-not-object', 't1a', 'certificate', 'the certificate wrapped in an array', () => enc.encode(`[${valid('t1a', 'certificate').toString('utf8')}]`)],
  ['m09-bom', 't1a', 'certificate', 'UTF-8 byte order mark before the canonical bytes', () => Uint8Array.from([0xef, 0xbb, 0xbf, ...valid('t1a', 'certificate')])],
  [
    'm10-invalid-utf8',
    't1a',
    'certificate',
    'an invalid UTF-8 byte inside the candidate id string',
    () => {
      const b = Uint8Array.from(valid('t1a', 'certificate'));
      b[Buffer.from(b).indexOf('t1a-assume-target')] = 0xff;
      return b;
    },
  ],
  [
    'm11-depth-bomb',
    't1a',
    'certificate',
    'scope.limitations nested 100 arrays deep (over the depth bound)',
    () => {
      const json = canonical(parsed('t1a', 'certificate'));
      const marker = '"limitations":';
      const start = json.indexOf(marker) + marker.length;
      return enc.encode(`${json.slice(0, start)}${'['.repeat(100)}${']'.repeat(100)}${json.slice(json.indexOf(']', start) + 1)}`);
    },
  ],
  ['m12-empty', 't1a', 'certificate', 'empty file', () => new Uint8Array(0)],
  ['m13-null-ref', 't1a', 'certificate', 'evaluation reference replaced by null', () => edit('t1a', 'certificate', (c) => (c['evaluation'] = null))],
  ['m14-negative-size', 't1a', 'certificate', 'initialState reference with a negative size', () => edit('t1a', 'certificate', (c) => (at(c, 'initialState')['size'] = -1))],
  ['m15-bad-digest', 't1a', 'certificate', 'finalState reference with a malformed digest', () => edit('t1a', 'certificate', (c) => (at(c, 'finalState')['sha256'] = 'XYZ'))],
  ['m16-kind-body-mismatch', 't1d', 'certificate', 'direct refutation relabelled as a witness (body of the other kind)', () => edit('t1d', 'certificate', (c) => (c['kind'] = 'witness'))],
  ['m17-unknown-refutation', 't1d', 'certificate', 'refutation kind outside the M3 set', () => edit('t1d', 'certificate', (c) => (at(c, 'refutation')['kind'] = 'certainly-denied'))],
  ['m18-refutation-extra', 't1d', 'certificate', 'unknown member inside the refutation', () => edit('t1d', 'certificate', (c) => (at(c, 'refutation')['override'] = true))],
  ['m19-result-status-substitution', 't1a', 'path-result', 'path result claiming verificationStatus VERIFIED (engine results are PENDING)', () => edit('t1a', 'path-result', (r) => (r['verificationStatus'] = 'VERIFIED'))],
  ['m20-result-truncated', 't1a', 'path-result', 'path result declaring truncation (M3 forbids truncated results)', () => edit('t1a', 'path-result', (r) => (at(r, 'counters')['truncated'] = true))],
  ['m21-result-exposure', 't1a', 'path-result', 'path result exposing VALIDATED as final before verification (MC8a)', () => edit('t1a', 'path-result', (r) => (r['exposed'] = { label: 'VALIDATED', provisional: false, blocker: null }))],
  ['m22-result-conditional', 't1a', 'path-result', 'path result with the reserved label CONDITIONAL', () => edit('t1a', 'path-result', (r) => (r['engineLabel'] = 'CONDITIONAL'))],
  ['m23-result-certified-with-blocker', 't1d', 'path-result', 'REJECTED result carrying a blocker', () => edit('t1d', 'path-result', (r) => (r['blockers'] = [{ code: 'x', message: 'x', evidence: [] }]))],
];

rmSync(path.join(here, 'malformed'), { recursive: true, force: true });
const manifestPath = path.join(here, 'manifest.json');
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as Obj & { entries: Obj[] };
// The classification entries are derived by classification-corpus.test.ts and stay as they are.
const others = manifest.entries.filter((e) => !String(e['artefact']).startsWith('malformed/'));
manifest.entries = [];
for (const [id, base, role, description, make] of entries) {
  const artefact = `malformed/${base}/${role}/${id}.json`;
  mkdirSync(path.dirname(path.join(here, artefact)), { recursive: true });
  writeFileSync(path.join(here, artefact), make());
  manifest.entries.push({ id: `mc4-${id}`, category: 'malformed-structure', artefact, expectedVerdict: 'FAILED', description });
}
manifest.entries.push(...others);
writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
process.stdout.write(`${String(entries.length)} entries written\n`);
