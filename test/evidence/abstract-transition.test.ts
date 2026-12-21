// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checking supplied abstract transitions: pre-state, targets, supported and
 * unidentified effects, values from variables in force, write set and frame,
 * post-state, preserved choices and isolated branches. Abstract facts and
 * generic slots only: no effect names an operation.
 */
import { describe, expect, it } from 'vitest';
import { ABSTRACT_TRANSITION_CONTRACT_VERSION, ABSTRACT_TRANSITION_LIMITS, ABSTRACT_TRANSITION_SCHEMA, type SlotRef, type StateOverlay, type VariableEnvironment } from '../../src/domain/index.js';
import { applyWriteSet, checkAbstractTransition, readAbstractTransition, readSubject, serializeStateOverlay, serializeVariableEnvironment, viewSlot, type TransitionResult } from '../../src/evidence/index.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { A, D, J, U, V, after, envWorld, fact, finite, got, idOf, open, opening, point, req, run, step, val } from './environment-world.js';
import { named, put, remove, writeSetDoc } from './overlay-world.js';

const w = envWorld();
const [F1, F2, F3] = [fact('f-1'), fact('f-2'), fact('f-3')];
const X = named('a', 'label', 'x');
const Y = named('a', 'label', 'y');
const Q = named('a', 'label', 'q');

/** Request 1 over o0: f-1 chosen 'amber', f-2 determined 'teal', f-3 environmental and conditioned 'plum'. */
function chosen(): VariableEnvironment {
  const env = run(w, opening(w.o0, 'one', [A(F1, finite([val('amber'), val('ochre')])), D(F2, val('teal')), V(F3, open([val('plum')]))]));
  return after(w, env, step(w.o0, { choices: [{ variableId: idOf(w, env, 1, F1), value: val('amber') }], conditions: [{ variableId: idOf(w, env, 1, F3), request: req(env, 1), value: val('plum'), assumptionId: 'as-c' }] }));
}

const setOf = (effectId: string, target: SlotRef, variableId: string) => ({ effectId, kind: 'set', target, variableId });
const removeOf = (effectId: string, target: SlotRef) => ({ effectId, kind: 'remove', target });

interface Parts {
  readonly env: VariableEnvironment;
  readonly effects: readonly unknown[];
  readonly writes?: readonly unknown[] | null;
  readonly base?: StateOverlay;
  readonly ordinal?: number;
  readonly writer?: string;
  readonly post?: string | null;
  readonly extra?: Record<string, unknown>;
}

/** A transition document; the write set and post-state default to those of `writes`, applied to the overlay of the request. */
function transition(p: Parts): Record<string, unknown> {
  const base = p.base ?? w.o0;
  const writes = p.writes === undefined ? [] : p.writes;
  const ws = writes === null ? null : writeSetDoc(base.overlayDigest, 'ws-t', [...writes], p.writer ?? 'model-1');
  let post: string | null = null;
  if (p.post !== undefined) post = p.post;
  else if (ws !== null) {
    const r = applyWriteSet(base, ws);
    post = r.ok ? r.value.overlayDigest : 'f'.repeat(64);
  }
  return {
    schema: ABSTRACT_TRANSITION_SCHEMA,
    contractVersion: ABSTRACT_TRANSITION_CONTRACT_VERSION,
    transitionId: 't-1',
    pre: { environmentDigest: p.env.environmentDigest, request: req(p.env, p.ordinal ?? 1), overlay: point(base) },
    effects: [...p.effects],
    writeSet: ws,
    post: post === null ? null : { overlayDigest: post },
    ...p.extra,
  };
}

const check = (t: unknown, env: VariableEnvironment, support = w.support): TransitionResult => checkAbstractTransition(t, { environment: env, support });
function outcome(r: TransitionResult): Extract<TransitionResult, { ok: true }>['value'] {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues)}`);
  return r.value;
}
function codes(r: TransitionResult): string[] {
  if (r.ok) throw new Error(`expected a refusal, got ${r.value.outcome}`);
  return [...new Set(r.issues.map((i) => i.code))].sort();
}
const bytes = (v: unknown): Uint8Array => {
  const b = canonicalBytes(v);
  if (!b.ok) throw new Error(b.error);
  return b.value;
};

describe('an applied transition', () => {
  it('writes the values of variables in force and gives the claimed post-state', () => {
    const env = chosen();
    const [a, d, v] = [idOf(w, env, 1, F1), idOf(w, env, 1, F2), idOf(w, env, 1, F3)];
    const t = transition({ env, effects: [setOf('e-1', X, a), setOf('e-2', named('a', 'label', 'w'), d), setOf('e-3', Q, v), removeOf('e-4', Y)], writes: [put(X, 'amber'), put(named('a', 'label', 'w'), 'teal'), put(Q, 'plum'), remove(Y)] });
    const r = outcome(check(t, env));
    if (r.outcome !== 'applied') throw new Error(r.outcome);
    expect(r).toMatchObject({ transitionId: 't-1', writes: 4, variablesRead: [a, d, v].sort() });
    expect(got2(viewSlot(r.post, w.state, X)).resolved).toMatchObject({ status: 'present', value: 'amber', origin: 'modelled' });
    expect(got2(viewSlot(r.post, w.state, Y)).resolved).toMatchObject({ status: 'known-absent', origin: 'modelled' });
    expect(r.post.parent).toBe(w.o0.overlayDigest);
    expect(Object.isFrozen(r)).toBe(true);
    // Serialized and read back, the same outcome.
    expect(outcome(readAbstractTransition(bytes(t), { environment: env, support: w.support }))).toEqual(r);
  });

  it('writes an absent member as a removal', () => {
    const env0 = run(w, opening(w.o0, 'one', [A(F1, finite([val('amber'), { kind: 'absent' }]))]));
    const env = after(w, env0, step(w.o0, { choices: [{ variableId: idOf(w, env0, 1, F1), value: { kind: 'absent' } }] }));
    const a = idOf(w, env, 1, F1);
    expect(outcome(check(transition({ env, effects: [setOf('e-1', X, a)], writes: [remove(X)] }), env)).outcome).toBe('applied');
    expect(codes(check(transition({ env, effects: [setOf('e-1', X, a)], writes: [put(X, 'amber')] }), env))).toEqual(['write-set-mismatch']);
  });

  it('checks a transition at a later request in the overlay of that request', () => {
    const env = after(w, chosen(), opening(w.o1, 'two'));
    const a = idOf(w, env, 2, F1);
    expect(outcome(check(transition({ env, ordinal: 2, base: w.o1, effects: [setOf('e-1', X, a)], writes: [put(X, 'amber')] }), env)).outcome).toBe('applied');
    expect(codes(check(transition({ env, ordinal: 2, base: w.o0, effects: [setOf('e-1', X, a)], writes: [put(X, 'amber')] }), env))).toEqual(['pre-mismatch']);
  });
});

function got2<T>(r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: unknown }): T {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}

describe('effects that are not identified or not supported', () => {
  it('stops at an unidentified effect with no post-state, and invents nothing in its place', () => {
    const env = chosen();
    const a = idOf(w, env, 1, F1);
    const effects = [setOf('e-1', X, a), { effectId: 'e-2', kind: 'unidentified', target: null, reason: 'something else changes' }, { effectId: 'e-3', kind: 'rotate', target: Y }];
    expect(outcome(check(transition({ env, effects, writes: null }), env))).toEqual({ outcome: 'unknown-effect', transitionId: 't-1', unidentified: ['e-2'], unsupported: ['e-3'] });
    // Claiming a post-state for it is refused, whatever the write set says.
    expect(codes(check(transition({ env, effects, writes: [put(X, 'amber')] }), env))).toEqual(['post-mismatch']);
    expect(codes(check(transition({ env, effects, writes: null, post: 'a'.repeat(64) }), env))).toEqual(['post-mismatch']);
  });

  it('reports a kind it does not support as unsupported, never as applied', () => {
    const env = chosen();
    expect(outcome(check(transition({ env, effects: [{ effectId: 'e-1', kind: 'grant', anything: [1, 2] }], writes: null }), env))).toEqual({ outcome: 'unsupported-effect', transitionId: 't-1', unsupported: ['e-1'] });
  });

  it('stops at a value that is not known: an open choice, an environmental value, an unknown and a state without known content', () => {
    const env = run(w, opening(w.o0, 'one', [A(F1, finite([val(1), val(2)])), V(F2, open()), U(F3), D({ kind: 'slot', slot: named('a', 'label', 'z') }, null, J.state)]));
    const ids = [idOf(w, env, 1, F1), idOf(w, env, 1, F2), idOf(w, env, 1, F3), idOf(w, env, 1, { kind: 'slot', slot: named('a', 'label', 'z') })];
    const effects = ids.map((id, i) => setOf(`e-${String(i)}`, named('a', 'label', `t${String(i)}`), id));
    const r = outcome(check(transition({ env, effects, writes: null }), env));
    expect(r).toEqual({
      outcome: 'value-undetermined',
      transitionId: 't-1',
      undetermined: [
        { effectId: 'e-0', variableId: ids[0], status: 'choice-open', unknownReason: null },
        { effectId: 'e-1', variableId: ids[1], status: 'environmental', unknownReason: null },
        { effectId: 'e-2', variableId: ids[2], status: 'unknown', unknownReason: 'declared-unknown' },
        { effectId: 'e-3', variableId: ids[3], status: 'unknown', unknownReason: 'state-unknown' },
      ],
    });
    // The environment is not changed: the choice stays open.
    expect(got(readSubject(env, w.support, { request: req(env, 1), subject: F1 })).status).toBe('choice-open');
  });
});

describe('values come from variables in force at the request', () => {
  it('refuses an unknown variable, one of another request and one that was replaced', () => {
    const env = after(w, chosen(), opening(w.o0, 'two', [V(F3, open([val('plum')]))]));
    const v1 = idOf(w, env, 1, F3);
    expect(codes(check(transition({ env, effects: [setOf('e-1', X, 'c'.repeat(64))], writes: [put(X, 'amber')] }), env))).toEqual(['variable-unknown']);
    // The per-request variable of request 1 is not in force at request 2.
    expect(codes(check(transition({ env, ordinal: 2, effects: [setOf('e-1', X, v1)], writes: [put(X, 'plum')] }), env))).toEqual(['variable-not-in-force']);
    const base = run(w, opening(w.o0, 'one', [A(F1, open([val(1)]))]), opening(w.o0, 'two'));
    const old = idOf(w, base, 1, F1);
    const replaced = after(w, base, step(w.o0, { declarations: [A(F1, open([val(1)]), { variableId: old, rule: 'r' })] }));
    expect(codes(check(transition({ env: replaced, ordinal: 2, effects: [setOf('e-1', X, old)], writes: [put(X, 1)] }), replaced))).toEqual(['variable-not-in-force']);
  });
});

describe('targets, write set, frame and post-state', () => {
  const env = chosen();
  const a = idOf(w, env, 1, F1);

  it('refuses unknown and repeated targets and repeated effect ids', () => {
    expect(codes(check(transition({ env, effects: [setOf('e-1', named('a', 'nothing', 'x'), a)], writes: [] }), env))).toEqual(['target-unknown']);
    expect(codes(check(transition({ env, effects: [setOf('e-1', X, a), removeOf('e-2', X)], writes: [put(X, 'amber')] }), env))).toEqual(['duplicate-target']);
    expect(codes(check(transition({ env, effects: [setOf('e-1', X, a), removeOf('e-1', Y)], writes: [] }), env))).toEqual(['duplicate-effect']);
  });

  it('requires exactly the writes of the effects, on the overlay of the request', () => {
    const one = [setOf('e-1', X, a)];
    expect(codes(check(transition({ env, effects: one, writes: [put(X, 'amber'), put(Y, 'extra')] }), env))).toEqual(['frame-violation']);
    expect(codes(check(transition({ env, effects: [...one, removeOf('e-2', Y)], writes: [put(X, 'amber')] }), env))).toEqual(['missing-write']);
    expect(codes(check(transition({ env, effects: one, writes: [put(X, 'ochre')] }), env))).toEqual(['write-set-mismatch']);
    expect(codes(check(transition({ env, effects: one, writes: [remove(X)] }), env))).toEqual(['write-set-mismatch']);
    expect(codes(check(transition({ env, effects: one, writes: [put(X, 'amber'), put(X, 'amber')] }), env))).toEqual(['write-set-mismatch']);
    expect(codes(check(transition({ env, effects: one, writes: null }), env))).toEqual(['missing-write']);
    const t = transition({ env, effects: one, writes: [put(X, 'amber')] });
    expect(codes(check({ ...t, writeSet: { ...(t['writeSet'] as Record<string, unknown>), base: w.o1.overlayDigest } }, env))).toEqual(['write-set-mismatch']);
    expect(codes(check({ ...t, writeSet: { ...(t['writeSet'] as Record<string, unknown>), writes: 'x' } }, env))).toEqual(['write-set-mismatch']);
    // A value that is not JSON is refused, not thrown.
    expect(codes(check({ ...t, writeSet: { ...(t['writeSet'] as Record<string, unknown>), writes: [{ op: 'put', slot: X, value: Number.NaN }] } }, env))).toEqual(['write-set-mismatch']);
    expect(codes(check({ ...t, writeSet: { ...(t['writeSet'] as Record<string, unknown>), writes: [{ op: 'put', slot: { bad: Number.NaN }, value: 'amber' }] } }, env))).toEqual(['missing-write', 'write-set-mismatch']);
  });

  it('applies the write set only through the overlay module, within its scope, and compares the post-state', () => {
    const one = [setOf('e-1', X, a)];
    expect(codes(check(transition({ env, effects: one, writes: [put(X, 'amber')], writer: 'stranger' }), env))).toEqual(['write-set-mismatch']);
    expect(codes(check(transition({ env, effects: one, writes: [put(X, 'amber')], post: w.o1.overlayDigest }), env))).toEqual(['post-mismatch']);
  });
});

describe('pre-state and support', () => {
  const env = chosen();
  const a = idOf(w, env, 1, F1);
  const t = transition({ env, effects: [setOf('e-1', X, a)], writes: [put(X, 'amber')] });

  it('refuses another environment, request or overlay, and support that is missing or not validated', () => {
    expect(codes(check({ ...t, pre: { ...(t['pre'] as Record<string, unknown>), environmentDigest: 'd'.repeat(64) } }, env))).toEqual(['pre-mismatch']);
    expect(codes(check({ ...t, pre: { ...(t['pre'] as Record<string, unknown>), request: 'e'.repeat(64) } }, env))).toEqual(['request-unknown']);
    expect(codes(check({ ...t, pre: { ...(t['pre'] as Record<string, unknown>), overlay: point(w.o1) } }, env))).toEqual(['pre-mismatch']);
    expect(codes(check({ ...t, pre: { ...(t['pre'] as Record<string, unknown>), overlay: { ...point(w.o0), generation: 3 } } }, env))).toEqual(['pre-mismatch']);
    expect(codes(check({ ...t, pre: { ...(t['pre'] as Record<string, unknown>), overlay: { ...point(w.o0), parent: w.o1.overlayDigest } } }, env))).toEqual(['pre-mismatch']);
    expect(codes(check(t, env, { ...w.support, overlays: [w.o1] }))).toEqual(['support-missing']);
    expect(codes(check(t, env, { ...w.support, overlays: [{ ...w.o0 }] }))).toEqual(['support-missing']);
    expect(codes(check(t, { ...env }))).toEqual(['unvalidated-support']);
    expect(codes(check(t, env, { ...w.support, state: { ...w.state } }))).toEqual(['unvalidated-support']);
  });

  it('names other versions, bounds and malformed documents', () => {
    expect(codes(check({ ...t, schema: 'stratovigil.abstract-transition/v0.2' }, env))).toEqual(['unsupported-version']);
    expect(codes(check({ ...t, contractVersion: '0.2.0' }, env))).toEqual(['unsupported-version']);
    expect(codes(check({ ...t, effects: Array.from({ length: ABSTRACT_TRANSITION_LIMITS.maxEffects + 1 }, (_, i) => removeOf(`e-${String(i)}`, Y)) }, env))).toEqual(['bounds']);
    expect(codes(check({ ...t, effects: [] }, env))).toEqual(['malformed']);
    expect(codes(check({ ...t, effects: [{ effectId: 'e-1', kind: 'set', target: X }] }, env))).toEqual(['malformed']);
    expect(codes(check({ ...t, effects: [{ effectId: 'e-1', kind: 'unidentified', target: null }] }, env))).toEqual(['malformed']);
    expect(codes(check({ ...t, extra: 1 }, env))).toEqual(['malformed']);
    expect(codes(readAbstractTransition(new TextEncoder().encode('{'), { environment: env, support: w.support }))).toEqual(['decode']);
    let deep: unknown = 1;
    for (let i = 0; i < 20; i++) deep = [deep];
    expect(codes(readAbstractTransition(bytes({ ...t, deep }), { environment: env, support: w.support }))).toEqual(['bounds']);
  });
});

describe('branches', () => {
  it('checks two transitions from one pre-state apart, and changes neither the environment nor the overlays', () => {
    const env = chosen();
    const [a, d] = [idOf(w, env, 1, F1), idOf(w, env, 1, F2)];
    const envBytes = got(serializeVariableEnvironment(env));
    const o0Bytes = got2(serializeStateOverlay(w.o0));
    const left = transition({ env, effects: [setOf('e-1', X, a)], writes: [put(X, 'amber')] });
    const right = { ...transition({ env, effects: [setOf('e-1', X, d)], writes: [put(X, 'teal')] }), transitionId: 't-2' };
    const l = outcome(check(left, env));
    const r = outcome(check(right, env));
    if (l.outcome !== 'applied' || r.outcome !== 'applied') throw new Error('not applied');
    expect(l.post.overlayDigest).not.toBe(r.post.overlayDigest);
    expect(l.post.parent).toBe(r.post.parent);
    expect(outcome(check(left, env))).toEqual(l);
    expect(got(serializeVariableEnvironment(env))).toEqual(envBytes);
    expect(got2(serializeStateOverlay(w.o0))).toEqual(o0Bytes);
    expect(got(readSubject(env, w.support, { request: req(env, 1), subject: F1 })).value).toEqual(val('amber'));
  });
});
