// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Properties of transition checking over generated effects: an applied
 * transition changes exactly its targets; a transition with an unidentified
 * effect or a value without a value never gives a post-state; any change to
 * the write set of an applied transition is refused.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { ABSTRACT_TRANSITION_CONTRACT_VERSION, ABSTRACT_TRANSITION_SCHEMA, type SlotRef, type SlotWrite } from '../../src/domain/index.js';
import { applyWriteSet, checkAbstractTransition, viewSlot } from '../../src/evidence/index.js';
import { A, V, after, envWorld, fact, finite, idOf, open, opening, point, req, run, step, val } from './environment-world.js';
import { named, writeSetDoc } from './overlay-world.js';

const w = envWorld();
const NAMES = ['x', 'y', 'z', 'w', 'q', 'r'];
const VALUES = ['amber', 'ochre', 'plum'];
const slotOf = (name: string): SlotRef => named('a', 'label', name);

/** One chosen variable per value, one open choice and one environmental variable. */
const env0 = run(w, opening(w.o0, 'one', [...VALUES.map((v, i) => A(fact(`f-${String(i)}`), finite(VALUES.map(val)), null, undefined, v)), A(fact('f-open'), finite([val(1)])), V(fact('f-env'), open())]));
const env = after(w, env0, step(w.o0, { choices: VALUES.map((v, i) => ({ variableId: idOf(w, env0, 1, fact(`f-${String(i)}`)), value: val(v) })) }));
const chosenId = (i: number): string => idOf(w, env, 1, fact(`f-${String(i)}`));

type Gen = { readonly name: string; readonly kind: 'set' | 'remove'; readonly value: number };
const effectsArb = fc.uniqueArray(fc.record({ name: fc.constantFrom(...NAMES), kind: fc.constantFrom('set' as const, 'remove' as const), value: fc.integer({ min: 0, max: VALUES.length - 1 }) }), { minLength: 1, maxLength: 5, selector: (e) => e.name });

const effectOf = (e: Gen, i: number) => (e.kind === 'set' ? { effectId: `e-${String(i)}`, kind: 'set', target: slotOf(e.name), variableId: chosenId(e.value) } : { effectId: `e-${String(i)}`, kind: 'remove', target: slotOf(e.name) });
const writeOf = (e: Gen): SlotWrite => (e.kind === 'set' ? { op: 'put', slot: slotOf(e.name), value: VALUES[e.value] ?? '' } : { op: 'remove', slot: slotOf(e.name) });

function transition(effects: readonly unknown[], writes: readonly SlotWrite[] | null): Record<string, unknown> {
  const ws = writes === null ? null : writeSetDoc(w.o0.overlayDigest, 'ws-p', [...writes]);
  const applied = ws === null ? null : applyWriteSet(w.o0, ws);
  return {
    schema: ABSTRACT_TRANSITION_SCHEMA,
    contractVersion: ABSTRACT_TRANSITION_CONTRACT_VERSION,
    transitionId: 't-p',
    pre: { environmentDigest: env.environmentDigest, request: req(env, 1), overlay: point(w.o0) },
    effects: [...effects],
    writeSet: ws,
    post: applied === null ? null : { overlayDigest: applied.ok ? applied.value.overlayDigest : 'f'.repeat(64) },
  };
}
const check = (t: unknown) => checkAbstractTransition(t, { environment: env, support: w.support });
const resolvedOf = (o: Parameters<typeof viewSlot>[0], name: string): unknown => {
  const v = viewSlot(o, w.state, slotOf(name));
  return v.ok ? v.value.resolved : null;
};

describe('transition properties', () => {
  it('an applied transition changes exactly its targets, to the values of its effects', () => {
    fc.assert(
      fc.property(effectsArb, (gen) => {
        const r = check(transition(gen.map(effectOf), gen.map(writeOf)));
        if (!r.ok || r.value.outcome !== 'applied') throw new Error(JSON.stringify(r));
        const post = r.value.post;
        const targets = new Set(gen.map((e) => e.name));
        for (const name of NAMES) {
          if (!targets.has(name)) expect(resolvedOf(post, name)).toEqual(resolvedOf(w.o0, name));
        }
        for (const e of gen) expect(resolvedOf(post, e.name)).toMatchObject(e.kind === 'set' ? { status: 'present', value: VALUES[e.value], origin: 'modelled' } : { status: 'known-absent', origin: 'modelled' });
      }),
      { numRuns: 60 },
    );
  });

  it('never gives a post-state with an unidentified effect or a value without a value', () => {
    fc.assert(
      fc.property(effectsArb, fc.constantFrom('unidentified', 'open', 'environmental'), fc.nat(), (gen, extra, at) => {
        const effects: unknown[] = gen.map(effectOf);
        const target = slotOf('extra');
        const added =
          extra === 'unidentified'
            ? { effectId: 'e-x', kind: 'unidentified', target: null, reason: 'not identified' }
            : { effectId: 'e-x', kind: 'set', target, variableId: idOf(w, env, 1, fact(extra === 'open' ? 'f-open' : 'f-env')) };
        effects.splice(at % (effects.length + 1), 0, added);
        const r = check(transition(effects, null));
        if (!r.ok) throw new Error(JSON.stringify(r.issues));
        expect(r.value.outcome).toBe(extra === 'unidentified' ? 'unknown-effect' : 'value-undetermined');
        expect('post' in r.value).toBe(false);
      }),
      { numRuns: 60 },
    );
  });

  it('refuses any change to the write set of an applied transition', () => {
    fc.assert(
      fc.property(effectsArb, fc.constantFrom('drop', 'add', 'alter', 'swap-op'), fc.nat(), (gen, change, at) => {
        const writes = gen.map(writeOf);
        const i = at % writes.length;
        const w0 = writes[i];
        if (w0 === undefined) throw new Error('index');
        const free = NAMES.find((n) => !gen.some((e) => e.name === n)) ?? 'extra';
        const changed =
          change === 'drop'
            ? writes.filter((_, j) => j !== i)
            : change === 'add'
              ? [...writes, { op: 'put' as const, slot: slotOf(free), value: 'added' }]
              : change === 'alter'
                ? writes.map((x, j) => (j === i ? { op: 'put' as const, slot: x.slot, value: 'altered' } : x))
                : writes.map((x, j) => (j === i ? (x.op === 'put' ? { op: 'remove' as const, slot: x.slot } : { op: 'put' as const, slot: x.slot, value: 'amber' }) : x));
        const r = check(transition(gen.map(effectOf), changed));
        expect(r.ok).toBe(false);
      }),
      { numRuns: 60 },
    );
  });
});
