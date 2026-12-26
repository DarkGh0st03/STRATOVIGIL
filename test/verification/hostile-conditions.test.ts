// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Policies made to take up time or to stop the analysis (NFR03, SEC05): they
 * get an outcome, or `UNKNOWN`, in a time that follows their size. The limits
 * of time are many times what the cases need, and far below what they took.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { RequestClassification } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { AUTOMATON_WORK_BUDGET, AutomatonBudgetExceeded, accepts, classifyRequest, complementAutomaton, extractAtoms, fragmentProfile, fragmentProfileDigest, globAutomaton, partitionRequest, productAutomaton, residualsOf, withinWork, type Dfa } from '../../src/validation/index.js';
import { readConditions, valueHolds, verifyRequestClassification, type RequestVerification } from '../../src/verification/index.js';
import { policy } from './region-proof-world.js';
import { allow, deny, doc, environment, supplied, trusts, type Case } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const verify = (classification: RequestClassification, input: SuppliedRequestInput): Promise<RequestVerification> =>
  verifyRequestClassification({
    classification,
    spec: input.spec,
    domains: input.domains,
    snapshot: input.snapshot,
    profileDigest: fragmentProfileDigest(fragmentProfile()),
    read: async (ref) => {
      const r = await input.store.read(ref);
      return r.ok ? r.value : null;
    },
    evaluator: input.evaluator,
  });
async function asked(c: Case, by: Evaluator = evaluator): Promise<{ readonly claim: RequestClassification; readonly verified: RequestVerification; readonly ms: number }> {
  const input = supplied(c, by);
  const start = performance.now();
  const r = await classifyRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const verified = await verify(r.value, input);
  return { claim: r.value, verified, ms: performance.now() - start };
}
const timed = <T>(f: () => T): { readonly value: T; readonly ms: number } => {
  const start = performance.now();
  const value = f();
  return { value, ms: performance.now() - start };
};
/** A text of `n` characters where few repeat after the same one. */
const text = (n: number, k = 0): string => Array.from({ length: n }, (_, i) => String.fromCharCode(97 + ((i * 7 + k * 13 + Math.floor(i / 26) * 5) % 26))).join('');
const tag = (name: string | number): string => `aws:PrincipalTag/${String(name)}`;

describe('long values of conditions', () => {
  it('are decided in a time that follows their length', async () => {
    const one = await asked({ inline: { a: doc(allow({ StringLike: { [tag('t')]: `*${text(2000)}*` } })) } });
    expect([one.claim.engineStatus, one.claim.cells.map((c) => c.decision), one.verified.status]).toEqual(['depends-on-context', ['allow', 'deny', 'deny'], 'VERIFIED']);
    expect(one.ms).toBeLessThan(15_000);
    const eight = await asked({ inline: { a: doc(allow({ StringLike: Object.fromEntries(Array.from({ length: 8 }, (_, k) => [tag(k), `*${text(500, k)}`])) })) } });
    expect(eight.verified.status).toBe('VERIFIED');
    expect(eight.ms).toBeLessThan(30_000);
  });

  it('with many wildcards are compared by the verifier without trying every division', () => {
    const read = (pattern: string) => {
      const [t] = readConditions([policy({ StringLike: { k: pattern } })]).tests;
      if (t === undefined) throw new Error('not read');
      return t;
    };
    const many = read(`${'*a'.repeat(2000)}*b`);
    const { value, ms } = timed(() => [valueHolds(many, 'a'.repeat(20_000)), valueHolds(many, `${'a'.repeat(20_000)}b`)]);
    expect(value).toEqual([false, true]);
    expect(ms).toBeLessThan(10_000);
  });

  it('are compared by the verifier as by a matcher written here', () => {
    const glob = (p: string, s: string): boolean => {
      if (p === '') return s === '';
      if (p.startsWith('*')) return glob(p.slice(1), s) || (s !== '' && glob(p, s.slice(1)));
      return s !== '' && (p.startsWith('?') || p.charAt(0) === s.charAt(0)) && glob(p.slice(1), s.slice(1));
    };
    fc.assert(
      fc.property(fc.string({ unit: fc.constantFrom('a', 'b', '*', '?'), minLength: 1, maxLength: 8 }), fc.string({ unit: fc.constantFrom('a', 'b', 'c'), maxLength: 9 }), (p, s) => {
        const [t] = readConditions([policy({ StringLike: { k: p } })]).tests;
        expect(t !== undefined && valueHolds(t, s)).toBe(glob(p, s));
      }),
      { numRuns: 1500 },
    );
  });
});

describe('the work on automata', () => {
  /** The number of states that some text tells apart, by marking pairs. */
  const classes = (a: Dfa): number => {
    const n = a.accept.length;
    const apart = new Set<number>();
    const id = (p: number, q: number): number => Math.min(p, q) * n + Math.max(p, q);
    for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) if (a.accept[p] !== a.accept[q]) apart.add(id(p, q));
    for (let before = -1; before !== apart.size; ) {
      before = apart.size;
      for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) if (!apart.has(id(p, q)) && a.next[p]?.some((r, c) => apart.has(id(r, a.next[q]?.[c] ?? 0)) && r !== a.next[q]?.[c]) === true) apart.add(id(p, q));
    }
    let count = 0;
    for (let q = 0; q < n; q++) if (!Array.from({ length: q }, (_, p) => p).some((p) => !apart.has(id(p, q)))) count++;
    return count;
  };

  it('leaves minimal automata of the language', () => {
    const pattern = fc.string({ unit: fc.constantFrom('a', 'b', '*', '?'), maxLength: 6 });
    const words = ['', 'a', 'b', 'c', 'ab', 'ba', 'aab', 'abab', 'bbaa', 'cab', 'abcab'];
    fc.assert(
      fc.property(pattern, pattern, pattern, (p, q, r) => {
        const [a, b, c] = [globAutomaton(p), globAutomaton(q), globAutomaton(r)];
        const both = productAutomaton(productAutomaton(a, b, (x, y) => x && !y), complementAutomaton(c), (x, y) => x || y);
        for (const w of words) expect(accepts(both, w)).toBe((accepts(a, w) && !accepts(b, w)) || !accepts(c, w));
        expect(classes(both)).toBe(both.accept.length);
      }),
      { numRuns: 300 },
    );
  });

  it('is counted, so that it stops at one place, and is not carried over', () => {
    const build = (n: number) => () => globAutomaton(`*${text(n)}*`).accept.length;
    const need = (n: number): number => {
      let [low, high] = [0, 1_000_000];
      while (low < high) {
        const middle = Math.floor((low + high) / 2);
        try {
          withinWork(build(n), middle);
          high = middle;
        } catch (e) {
          if (!(e instanceof AutomatonBudgetExceeded)) throw e;
          low = middle + 1;
        }
      }
      return low;
    };
    const at = need(40);
    // The same on every machine; another number is another budget, and needs another version of the partitions.
    expect(at).toBe(13_446);
    // Two of them take twice the work of one, also when each asks for a bound of its own.
    const twice = () => [withinWork(build(40)), withinWork(build(40))];
    expect(() => withinWork(twice, 2 * at - 1)).toThrow(AutomatonBudgetExceeded);
    expect(withinWork(twice, 2 * at)).toHaveLength(2);
    expect(withinWork(build(40), at)).toBe(41);
  });

  it('past the budget leaves the key incomplete and the request unknown', { timeout: 240_000 }, async () => {
    const far = Object.fromEntries(Array.from({ length: 12 }, (_, k) => [tag(k), `*${String.fromCodePoint(...Array.from({ length: 1900 }, (_x, i) => 0x4e00 + i + 2000 * k))}`]));
    const { value, ms } = timed(() => partitionRequest([extractAtoms({ Statement: { Effect: 'Allow', Condition: { StringLike: far } } })], {}));
    expect(AUTOMATON_WORK_BUDGET).toBe(32_000_000);
    expect(value.completeness).toBe('incomplete');
    const open = value.keys.filter((k) => k.status === 'incomplete');
    expect(open.length).toBeGreaterThan(0);
    for (const k of open) expect(k).toMatchObject({ budget: 'automaton-states' });
    expect(ms).toBeLessThan(60_000);
    // The statements of one policy share the bound.
    const statements = residualsOf({ Statement: Object.entries(far).slice(0, 4).map(([key, v]) => ({ Effect: 'Allow', Condition: { StringLike: { [key]: v } } })) }, {});
    expect(statements.ok && statements.residuals.map((s) => s.completeness)).toEqual(['complete', 'incomplete', 'incomplete', 'incomplete']);
    const whole = await asked({ inline: { a: doc(allow({ StringLike: far })) } });
    expect([whole.claim.engineStatus, whole.verified.outcome]).toEqual(['unknown', 'UNKNOWN']);
  });
});

describe('condition keys that no context can hold', () => {
  it.each([['a space', tag('Cost Center')], ['a letter outside ASCII', tag('città')], ['no character', ''], ['300 characters', tag('k'.repeat(300))]])('leave the request unknown: %s', async (_name, key) => {
    const Condition = { StringEquals: { [key]: 'v' } };
    const cases: Case[] = [{ inline: { a: doc(allow(), allow(Condition)) } }, { inline: { a: doc(allow(), deny(Condition)) } }, { trust: doc(trusts(), trusts(Condition)) }];
    for (const c of cases) {
      const { claim, verified } = await asked(c);
      expect([claim.engineStatus, verified.status, verified.outcome]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    }
  });

  it('are thousands: the record of the request names some of them', async () => {
    const { claim, verified, ms } = await asked({ inline: { a: doc(allow({ StringEquals: Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [tag(`number-${String(i)}`), 'v'])) })) } });
    expect(claim.engineStatus).toBe('unknown');
    expect(claim.reasons.map((r) => r.code)).toContain('context-bound');
    expect(verified.outcome).toBe('UNKNOWN');
    expect(ms).toBeLessThan(30_000);
  });
});

describe('more policies than a request may have', () => {
  it.each([65, 600])('are an input error of the request, also when no record can list them: %i', async (n) => {
    const { claim, verified } = await asked({ inline: Object.fromEntries(Array.from({ length: n }, (_, i) => [`p${String(i)}`, doc(allow())])) });
    expect([claim.engineStatus, claim.reasons.map((r) => r.code), verified.outcome]).toEqual(['unknown', ['input:policy-count-bound'], 'UNKNOWN']);
  });
});

describe('an evaluator that gives no reply in time', () => {
  const EIGHT: Case = { inline: { a: doc(allow({ Null: { [tag('a')]: 'true' } }), allow({ StringEquals: { [tag('b')]: 'x', [tag('c')]: 'y' } })) }, spec: { declaredContext: [environment(tag('a')), environment(tag('b'), 'b'), environment(tag('c'), 'c')] } };
  const counting = (code: 'timeout' | 'worker-crash', from: number): { readonly by: Evaluator; readonly calls: () => number } => {
    let calls = 0;
    return {
      calls: () => calls,
      by: {
        dispose: () => Promise.resolve(),
        evaluate: async (call) => {
          calls += 1;
          const run = await evaluator.evaluate(call);
          return calls < from ? run : { ...run, observation: { kind: 'operational-error', code, message: 'no reply' } };
        },
      },
    };
  };

  it('is asked nothing more by the engine', async () => {
    const answered = counting('timeout', 1_000);
    const whole = await classifyRequest(supplied(EIGHT, answered.by));
    if (!whole.ok) throw new Error('not classified');
    const cells = whole.value.cells.length;
    expect(cells).toBeGreaterThan(4);
    expect(answered.calls()).toBe(cells);
    const third = counting('timeout', 3);
    const r = await classifyRequest(supplied(EIGHT, third.by));
    if (!r.ok) throw new Error('not classified');
    expect(third.calls()).toBe(3);
    expect(r.value.engineStatus).toBe('unknown');
    // Every cell is still listed: the first two as they were, and nothing said of the rest.
    expect(r.value.cells.map((c) => c.regions)).toEqual(whole.value.cells.map((c) => c.regions));
    expect(r.value.cells.slice(0, 2)).toEqual(whole.value.cells.slice(0, 2));
    expect(new Set(r.value.cells.slice(2).map((c) => c.decision))).toEqual(new Set(['unknown']));
    expect(r.value.reasons.map((x) => x.code)).toContain('operational:timeout');
    // A worker that fails at once is asked again.
    const failing = counting('worker-crash', 1);
    await classifyRequest(supplied(EIGHT, failing.by));
    expect(failing.calls()).toBe(cells);
  });

  it('is asked nothing more by the verifier, and nothing is confirmed', async () => {
    const input = supplied(EIGHT, evaluator);
    const r = await classifyRequest(input);
    if (!r.ok) throw new Error('not classified');
    const answered = counting('timeout', 1_000);
    expect((await verify(r.value, { ...input, evaluator: answered.by })).status).toBe('VERIFIED');
    expect(answered.calls()).toBeGreaterThan(2);
    const second = counting('timeout', 2);
    const v = await verify(r.value, { ...input, evaluator: second.by });
    expect(second.calls()).toBe(2);
    expect([v.status, v.outcome]).toEqual(['INCONCLUSIVE', 'UNKNOWN']);
  });
});
