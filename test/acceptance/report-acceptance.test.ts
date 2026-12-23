// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * From evidence to a report with the command line that a user has (M5; AC08,
 * AC09, AC13, FR21, FR22, FR24, FR38): repeated, followed back to its
 * evidence, and checked again from a copy without a network. Synthetic
 * evidence, real evaluator.
 */
import { cpSync, existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { ResultView } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH } from '../application/classify-world.js';
import { SCENARIOS, expectedOutcomes, requireBuild, type Scenario } from '../application/m3-world.js';
import { allow, deny, doc, trusts } from '../verification/request-world.js';
import { IP, MAIN, OFFLINE, byIp, cli, done, idOf, named, node, pathCase, requestCase, viewOf, world, written, type Case } from './cli-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
let BY_IP = '';
const CASES = new Map<string, Case>();
const at = (name: string): Case => {
  const c = CASES.get(name);
  if (c === undefined) throw new Error(name);
  return c;
};
beforeAll(async () => {
  requireBuild();
  for (const s of SCENARIOS) CASES.set(s, pathCase(s));
  CASES.set('granted', await requestCase(world({ ask: doc(allow()) })));
  CASES.set('denied', await requestCase(world({ ask: doc(allow(), deny()) })));
  BY_IP = world({ ask: doc(allow(IP)) }, doc(trusts(IP)));
  CASES.set('by context', await byIp(BY_IP));
});
afterAll(() => {
  SCRATCH.dispose();
});
const LABELS = { granted: 'VALIDATED', denied: 'REJECTED', 'by context': 'CONDITIONAL' } as const;

describe('the same input again', () => {
  /** Everything but the ids of the runs, which hash their times. */
  const lasting = (v: ResultView): unknown => ({ ...v, provenance: { ...v.provenance, runId: null, ingestRunId: null, verificationRunId: null } });
  it('in another workspace gives an equal report but for the ids of the runs', async () => {
    for (const [name, again] of [['t1a', pathCase('t1a')], ['t1b', pathCase('t1b')], ['by context', await byIp(BY_IP)]] as const) {
      const [first, second] = [viewOf(at(name)), viewOf(again)];
      expect(lasting(second)).toEqual(lasting(first));
      expect(second.provenance.runSemanticDigest).toBe(first.provenance.runSemanticDigest);
    }
  });
  it('and of the same run equal bytes, wherever the workspace is', () => {
    const c = at('t1a');
    const moved = { ...c, workspace: SCRATCH.fresh('moved') };
    cpSync(c.workspace, moved.workspace, { recursive: true });
    for (const f of ['json', 'html'] as const) expect(written(moved, f).equals(written(c, f))).toBe(true);
    expect(cli('explain', ...named(moved)).out).toBe(cli('explain', ...named(c)).out);
  });
});

describe('from the report back', () => {
  const object = (c: Case, digest: string): Buffer | null => {
    for (const kind of ['raw', 'canonical']) {
      const file = path.join(c.workspace, 'objects', kind, 'sha256', digest.slice(0, 2), digest);
      if (existsSync(file)) return readFileSync(file);
    }
    return null;
  };
  it('every input, output and document is in the workspace, with the statement that is named', () => {
    let statements = 0;
    for (const [name, c] of CASES) {
      const v = viewOf(c);
      for (const { role, sha256 } of [...v.provenance.inputs, ...v.provenance.outputs]) {
        const bytes = object(c, sha256);
        expect(bytes === null ? null : sha256Hex(bytes), `${name}: ${role}`).toBe(sha256);
      }
      for (const id of [v.provenance.runId, v.provenance.ingestRunId, v.provenance.verificationRunId ?? '']) expect(readdirSync(path.join(c.workspace, 'runs')).some((f) => f.startsWith(id)), name).toBe(true);
      expect(object(c, v.configuration.semanticConfigDigest)).not.toBeNull();
      for (const d of v.rules.decisive) {
        const policy = JSON.parse((object(c, d.documentSha256 ?? '') ?? '{}').toString('utf8')) as { Statement: unknown };
        const statement = [policy.Statement].flat()[d.statement] as { Sid?: string; Effect: string } | undefined;
        expect(statement?.Effect, name).toBe(v.outcome.exposed.label === 'REJECTED' ? 'Deny' : 'Allow');
        statements += 1;
      }
      // Each step names who, what and on what, and each rule the page that states it.
      for (const t of v.transitions) expect([t.actor, t.action, t.resource]).not.toContain(null);
      expect([...v.rules.registry, ...v.rules.catalog].flatMap((r) => r.citations).length, name).toBeGreaterThan(0);
      expect(v.scope.limitations.length).toBeGreaterThan(0);
    }
    expect(statements).toBeGreaterThan(5);
  });
});

describe('a copy of the workspace, without a network', () => {
  it('is enough to check again each kind of outcome and to explain it', () => {
    const seen = new Set<string>();
    for (const [name, c] of CASES) {
      const workspace = SCRATCH.fresh('copy');
      cpSync(c.workspace, workspace, { recursive: true });
      const again = done(node([...OFFLINE, MAIN, 'verify', '--workspace', workspace, '--run', c.run]));
      const shown = node([...OFFLINE, MAIN, 'explain', '--workspace', workspace, '--run', c.run, '--verification', idOf(again)]);
      expect([shown.code, shown.error]).toEqual([0, '']);
      const label = shown.out.split('\n')[0] ?? '';
      expect(label).toBe((SCENARIOS as readonly string[]).includes(name) ? expectedOutcomes()[name as Scenario].exposedAfterVerification.label : LABELS[name as keyof typeof LABELS]);
      expect(viewOf({ ...c, workspace, verification: idOf(again) }).outcome).toEqual(viewOf(c).outcome);
      seen.add(label);
    }
    expect([...seen].sort()).toEqual(['CONDITIONAL', 'REJECTED', 'UNKNOWN', 'VALIDATED']);
  });
  it('and an attempt to use one would have been seen', () => {
    for (const code of ["fetch('http://127.0.0.1:18080').catch(() => undefined)", "import('node:net').then((n) => n.connect(18080, '127.0.0.1')).catch(() => undefined)", "import('node:dns/promises').then((d) => d.lookup('localhost')).catch(() => undefined)", "const { Worker } = require('node:worker_threads'); new Worker(new URL('data:text/javascript,fetch(%22http://127.0.0.1:18080%22).catch(()=>0)'), { stderr: true })"]) expect(node([...OFFLINE, '-e', code]).error).toContain('was tried');
  });
  it('explaining needs nothing but to read', () => {
    const c = at('t1a');
    const r = node(['--permission', '--allow-fs-read=*', MAIN, 'explain', ...named(c)]);
    expect([r.code, r.out]).toEqual([0, cli('explain', ...named(c)).out]);
  });
});
