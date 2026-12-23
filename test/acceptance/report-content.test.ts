// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a report must not repeat and must not hide, with the command line that
 * a user has (M5; FR23, SEC03, SEC04, NFR03). Synthetic evidence, real
 * evaluator; nothing here is a secret.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { runCli } from '../../src/application/cli.js';
import type { ResultView } from '../../src/domain/index.js';
import { visible } from '../../src/reporting/index.js';
import { SCRATCH, request, type Json } from '../application/classify-world.js';
import { requireBuild } from '../application/m3-world.js';
import { allow, doc } from '../verification/request-world.js';
import { cli, named, pathCase, requestCase, viewOf, world, written, type Case } from './cli-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

let T1A: Case;
beforeAll(() => {
  requireBuild();
  T1A = pathCase('t1a');
});
afterAll(() => {
  SCRATCH.dispose();
});

describe('what no form and no message repeats', () => {
  it('a value of a policy, of the request, of a declaration or of the environment of the process', async () => {
    const secret = { policy: 'canary-policy-7731', other: 'canary-other-7731', sid: 'CanarySid7731' };
    const domains = [{ key: 'aws:PrincipalTag/team', valued: 'single', absent: false, empty: false, values: [secret.policy, secret.other], assumptionId: 'team' }];
    const c = await requestCase(world({ ask: doc({ ...allow({ StringEquals: { 'aws:PrincipalTag/team': secret.policy } }), Sid: secret.sid }) }), request(), domains);
    const said = [written(c, 'json').toString('utf8'), written(c, 'html').toString('utf8'), ...[['explain', ...named(c)], ['explain', ...named(c), '--step', '9'], ['verify', '--workspace', c.workspace, '--run', c.run], ['report', ...named(c), '--format', 'json', '--output', path.join(c.workspace, 'x')]].map((a) => {
      const r = cli(...a);
      return r.out + r.error;
    })];
    for (const file of readdirSync(path.join(c.workspace, 'runs'))) said.push(readFileSync(path.join(c.workspace, 'runs', file), 'utf8'));
    said.push(readdirSync(c.workspace, { recursive: true, encoding: 'utf8' }).join('\n'));
    for (const s of said) expect(s).not.toMatch(/canary/iu);
    // The canaries were there to be found.
    const stored = readdirSync(c.workspace, { recursive: true, encoding: 'utf8' }).filter((f) => f.startsWith(path.join('objects', 'raw'))).map((f) => path.join(c.workspace, f));
    expect(stored.some((f) => path.basename(f).length === 64 && readFileSync(f, 'utf8').includes(secret.policy))).toBe(true);
  });
});

describe('what the outcome depends on is seen in the report', () => {
  const base = (): ResultView => viewOf(T1A);
  const digests = (v: ResultView): string => v.provenance.runSemanticDigest;
  it('an assumption, a limit of freshness, the time of analysis and the window', () => {
    const changes: readonly (readonly [string, Case, (v: ResultView) => unknown])[] = [
      ['assumption', pathCase('t1a', { spec: (s) => void ((s['assumptions'] as Json[])[0] = { assumptionId: 'A-POSSESSION', statement: 'Other words.' }) }), (v) => v.assumptions],
      ['freshness', pathCase('t1a', {}, (c) => void ((c['freshness'] as Json)['defaultMaxAgeSeconds'] = 604_801)), (v) => v.configuration.freshness],
      ['freshness of a class', pathCase('t1a', {}, (c) => void ((c['freshness'] as Json)['perClass'] = [{ evidenceClass: 'principal', maxAgeSeconds: 604_000 }])), (v) => v.configuration.nonDefault],
      ['window', pathCase('t1a', {}, (c) => void (c['consistencyWindowSeconds'] = 301)), (v) => v.configuration.consistencyWindowSeconds],
      ['deadline', pathCase('t1a', { spec: (s) => void ((s['bounds'] as Json)['evaluationDeadlineMs'] = 9999) }), (v) => v.configuration.budgets],
    ];
    for (const [what, c, part] of changes) {
      const v = viewOf(c);
      expect(digests(v), what).not.toBe(digests(base()));
      expect(part(v), what).not.toEqual(part(base()));
    }
  });
  it('a declared domain', async () => {
    const tag = (values: string[]): Promise<Case> => requestCase(world({ ask: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'a' } })) }), request(), [{ key: 'aws:PrincipalTag/team', valued: 'single', absent: false, empty: false, values, assumptionId: 'team' }]);
    const [one, two] = [viewOf(await tag(['a'])), viewOf(await tag(['a', 'b']))];
    expect(digests(one)).not.toBe(digests(two));
    expect(one.configuration.domains).not.toEqual(two.configuration.domains);
  });
  it('every limit of the stored configuration of a path is in the report', () => {
    const c = T1A;
    const v = base();
    const file = path.join(c.workspace, 'objects', 'canonical', 'sha256', v.configuration.semanticConfigDigest.slice(0, 2), v.configuration.semanticConfigDigest);
    const limits = (JSON.parse(readFileSync(file, 'utf8')) as { limits: Record<string, number> }).limits;
    const shown = Object.fromEntries(v.configuration.budgets.map((b) => [b.name, b.value]));
    expect(Object.keys(limits).length).toBeGreaterThan(3);
    expect(shown).toMatchObject(limits);
  });
});

describe('for any input', () => {
  it('the text form can be read back: nothing is lost and no two texts look the same', () => {
    const back = (s: string): string => s.replace(/\\u\{([0-9a-f]+)\}/gu, (_m, hex: string) => String.fromCodePoint(Number.parseInt(hex, 16)));
    fc.assert(fc.property(fc.oneof(fc.string({ unit: 'binary' }), fc.string({ unit: fc.constantFrom('\\', 'u', '{', '}', '1', 'b', '\u001b', '\u202e') })), (s) => {
      expect(back(visible(s))).toBe(s);
    }), { numRuns: 2000 });
  });
  it('the command line ends with a documented exit code and never throws', async () => {
    const word = fc.constantFrom('report', 'explain', 'verify', 'inspect', '--workspace', '--run', '--verification', '--format', '--output', '--step', 'json', 'html', '1', '', '/nowhere/at/all', 'c'.repeat(64), '\u0000', '--', '-h');
    await fc.assert(fc.asyncProperty(fc.array(word, { maxLength: 9 }), async (args) => {
      expect([0, 64, 65, 74]).toContain(await runCli(args, { out: () => undefined, error: () => undefined }));
    }), { numRuns: 300 });
  });
});
