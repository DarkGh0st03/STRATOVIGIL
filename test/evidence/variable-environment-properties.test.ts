// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Generated histories of small abstract worlds (M4a): the seven
 * properties of the variable environment, each checked against what the
 * history accepted, step by step. Opaque facts and generic slots only.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import type { DomainMember, SubjectReading, VariableDeclaration, VariableDomain, VariableEnvironment, VariableScope } from '../../src/domain/index.js';
import { applyEnvironmentStep, assessEntityCoverage, listRequests, listSlots, readSubject, readVariableEnvironment, serializeVariableEnvironment, viewSlotClassAsOf, viewVariable, type EnvironmentSupport } from '../../src/evidence/index.js';
import { A, D, J, U, V, created, envWorld, fact, finite, got, open, opening, step, val } from './environment-world.js';
import { assess } from './freshness-world.js';
import { named, put, write } from './overlay-world.js';

vi.setConfig({ testTimeout: 120_000 });

const w = envWorld();
const support: EnvironmentSupport = w.support;
const FACTS = [fact('f-0'), fact('f-1'), fact('f-2')];
const VALUES: DomainMember[] = [val(0), val(1), val(2), { kind: 'absent' }, val('x')];

type DomainKind = 'complete' | 'incomplete' | 'open' | 'unsupported';
type ScopeKind = 'none' | 'per-request' | 'shared' | 'unshared' | 'non-decreasing' | 'unsupported-order';
type Action =
  | { readonly k: 'open'; readonly child: boolean }
  | { readonly k: 'decl'; readonly cls: 'D' | 'A' | 'V' | 'U'; readonly fact: number; readonly justified: boolean; readonly domain: DomainKind; readonly scope: ScopeKind; readonly replaces: boolean; readonly value: number }
  | { readonly k: 'choose'; readonly pick: number; readonly value: number }
  | { readonly k: 'cond'; readonly pick: number; readonly req: number; readonly value: number };

const action: fc.Arbitrary<Action> = fc.oneof(
  { weight: 2, arbitrary: fc.record({ k: fc.constant('open' as const), child: fc.boolean() }) },
  {
    weight: 4,
    arbitrary: fc.record({
      k: fc.constant('decl' as const),
      cls: fc.constantFrom('D' as const, 'A' as const, 'V' as const, 'U' as const),
      fact: fc.nat(2),
      justified: fc.boolean(),
      domain: fc.constantFrom<DomainKind>('complete', 'incomplete', 'open', 'unsupported'),
      scope: fc.constantFrom<ScopeKind>('none', 'per-request', 'shared', 'unshared', 'non-decreasing', 'unsupported-order'),
      replaces: fc.boolean(),
      value: fc.nat(4),
    }),
  },
  { weight: 3, arbitrary: fc.record({ k: fc.constant('choose' as const), pick: fc.nat(7), value: fc.nat(4) }) },
  { weight: 3, arbitrary: fc.record({ k: fc.constant('cond' as const), pick: fc.nat(7), req: fc.nat(5), value: fc.nat(4) }) },
);

const domainOf = (kind: DomainKind): VariableDomain =>
  kind === 'complete' ? finite([val(0), val(1), val(2)]) : kind === 'incomplete' ? finite([val(0), val(1)], false) : kind === 'open' ? open([val(0), val(1), val(2), val('x')]) : { kind: 'unsupported', reason: 'not representable' };
const scopeOf = (kind: ScopeKind): VariableScope =>
  kind === 'none'
    ? null
    : kind === 'per-request'
      ? { kind: 'per-request' }
      : kind === 'shared'
        ? { kind: 'history-scoped', sharing: { rule: 'one-session' } }
        : kind === 'unshared'
          ? { kind: 'history-scoped', sharing: null }
          : { kind: 'monotone', evolution: { order: kind === 'non-decreasing' ? 'non-decreasing' : 'unsupported', over: 'number' } };

function must<T>(r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly unknown[] }): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues.slice(0, 5))}`);
  return r.value;
}

const at = (n: number): DomainMember => VALUES[n % VALUES.length] ?? val(0);

/** What the oracle keeps of an accepted history. */
interface Track {
  env: VariableEnvironment;
  overlay: typeof w.o0;
  ids: string[];
  /** The first accepted choice of each variable. */
  choices: Map<string, DomainMember>;
}

const requestIds = (env: VariableEnvironment): string[] => got(listRequests(env)).map((r) => r.request);
const reading = (env: VariableEnvironment, request: string, subject: (typeof FACTS)[number]): SubjectReading => got(readSubject(env, support, { request, subject }));
const everyReading = (env: VariableEnvironment): SubjectReading[] => requestIds(env).flatMap((r) => FACTS.map((f) => reading(env, r, f)));

function declaration(a: Extract<Action, { k: 'decl' }>, env: VariableEnvironment): VariableDeclaration {
  const subject = FACTS[a.fact] ?? FACTS[0] ?? fact('f-0');
  switch (a.cls) {
    case 'D':
      return D(subject, at(a.value), a.justified ? J.assumption : null, a.scope === 'shared' ? { rule: 'stable' } : null);
    case 'A': {
      const rs = requestIds(env);
      const held = rs.length === 0 ? null : reading(env, rs[rs.length - 1] ?? '', subject).variable;
      const replaces = a.replaces && held !== null ? { variableId: held.variableId, rule: 'again' } : null;
      return A(subject, domainOf(a.domain), replaces, a.justified ? J.choice : null);
    }
    case 'V':
      return V(subject, domainOf(a.domain), scopeOf(a.scope), a.justified ? J.env : null);
    case 'U':
      return U(subject, a.justified ? J.blocker : null);
  }
}

/** Applies the actions; a refused step changes nothing. Returns every accepted environment in order. */
function play(actions: readonly Action[]): { track: Track; history: VariableEnvironment[] } {
  const track: Track = { env: created(w), overlay: w.o0, ids: [], choices: new Map() };
  const history = [track.env];
  for (const a of actions) {
    const rs = requestIds(track.env);
    let s;
    if (a.k === 'open') s = opening(a.child && track.overlay === w.o0 ? w.o1 : track.overlay, `r-${String(rs.length)}`);
    else if (a.k === 'decl') s = step(track.overlay, { declarations: [declaration(a, track.env)] });
    else if (a.k === 'choose') s = step(track.overlay, { choices: [{ variableId: track.ids[a.pick % Math.max(1, track.ids.length)] ?? 'f'.repeat(64), value: at(a.value) }] });
    else s = step(track.overlay, { conditions: [{ variableId: track.ids[a.pick % Math.max(1, track.ids.length)] ?? 'f'.repeat(64), request: rs[a.req % Math.max(1, rs.length)] ?? 'f'.repeat(64), value: at(a.value), assumptionId: 'as' }] });
    const before = JSON.stringify(track.env);
    const r = applyEnvironmentStep(track.env, s, support);
    expect(JSON.stringify(track.env)).toBe(before);
    if (!r.ok) continue;
    if (s.open !== null) track.overlay = s.overlay.overlayDigest === w.o1.overlayDigest ? w.o1 : track.overlay;
    if (a.k === 'decl') {
      const last = requestIds(r.value).at(-1) ?? '';
      const v = reading(r.value, last, FACTS[a.fact] ?? fact('f-0')).variable;
      if (v !== null) track.ids.push(v.variableId);
    }
    if (a.k === 'choose') {
      const id = s.choices[0]?.variableId ?? '';
      // Property 1: a variable is chosen once.
      expect(track.choices.has(id)).toBe(false);
      track.choices.set(id, s.choices[0]?.value ?? at(0));
    }
    track.env = r.value;
    history.push(r.value);
  }
  return { track, history };
}

/**
 * Every history starts with a monotone variable of `f-2` whose one instance is
 * conditioned, and a choice variable of `f-0` replaced at a second request,
 * so that a satisfied evolution and a replacement are reached; the rest is
 * generated.
 */
const PREFIX: readonly Action[] = [
  { k: 'open', child: false },
  { k: 'decl', cls: 'V', fact: 2, justified: true, domain: 'complete', scope: 'non-decreasing', replaces: false, value: 0 },
  { k: 'cond', pick: 0, req: 0, value: 1 },
  { k: 'decl', cls: 'A', fact: 0, justified: true, domain: 'complete', scope: 'none', replaces: false, value: 0 },
  { k: 'open', child: false },
  { k: 'decl', cls: 'A', fact: 0, justified: true, domain: 'open', scope: 'none', replaces: true, value: 0 },
];
const actions = fc.array(action, { minLength: 1, maxLength: 14 }).map((xs) => [...PREFIX, ...xs]);

describe('generated histories', () => {
  it('1, 2, 4 and 7: choices stay, instances stay apart, unknowns and unsupported constraints stay undecided', () => {
    const seen = new Set<string>();
    fc.assert(
      fc.property(actions, (xs) => {
        const { track, history } = play(xs);
        for (const env of history) {
          const rs = requestIds(env);
          for (const r of everyReading(env)) {
            const v = r.variable;
            seen.add(r.status === 'unknown' ? `unknown:${String(r.unknownReason)}` : r.status);
            if (v?.evolution) seen.add(`evolution:${v.evolution.status}`);
            if (v?.replacedBy) seen.add('replaced');
            if (v === null) {
              expect(r).toMatchObject({ status: 'unknown', unknownReason: 'not-declared' });
              continue;
            }
            // 4: a declaration read as U is unknown, whatever was written in it.
            if (v.classInEffect === 'U') expect(r.status).toBe('unknown');
            if (v.readAs === 'missing-justification') expect(r).toMatchObject({ status: 'unknown', unknownReason: 'missing-justification' });
            // 1: a chosen variable reads its first choice wherever it holds.
            const chosen = track.choices.get(v.variableId);
            if (chosen !== undefined && history.indexOf(env) === history.length - 1) expect([r.status, r.value]).toEqual(['chosen', chosen]);
            if (r.status === 'chosen') expect(v.choice).toEqual(r.value);
            // 2: an instance per request unless a rule shares it or an order relates it.
            if (v.classInEffect === 'V' && v.scopeInEffect === 'per-request') expect(v.introducedAt.request).toBe(r.request);
            if (r.status === 'conditioned') {
              const own = v.scopeInEffect === 'monotone' ? r.request : v.introducedAt.request;
              expect(v.conditions.find((c) => c.request === own)?.value).toEqual(r.value);
            }
            // 7: an unsupported order or an incomparable condition never gives a satisfied evolution.
            if (v.evolution?.status === 'satisfied') {
              const d = v.declaration;
              expect(d.classification === 'V' && d.scope?.kind === 'monotone' && d.scope.evolution.order !== 'unsupported').toBe(true);
              const later = rs.slice(rs.indexOf(v.introducedAt.request));
              expect(later.every((q) => v.conditions.some((c) => c.request === q && c.value.kind === 'value' && typeof c.value.value === 'number'))).toBe(true);
            }
            const d = v.declaration;
            if ((d.classification === 'A' || d.classification === 'V') && d.domain.kind === 'unsupported') expect(['choice-open', 'environmental', 'unknown']).toContain(r.status);
          }
        }
      }),
      // In about 3 % of seeds, 60 random histories reach no justified D declaration in force, and in about 3 % no justified U declaration; one history always reaches both.
      { numRuns: 60, examples: [[[...PREFIX, { k: 'decl', cls: 'D', fact: 1, justified: true, domain: 'complete', scope: 'none', replaces: false, value: 2 }, { k: 'open', child: false }, { k: 'decl', cls: 'U', fact: 1, justified: true, domain: 'complete', scope: 'none', replaces: false, value: 0 }]]] },
    );
    // The generator reaches every outcome the properties speak of.
    for (const s of ['chosen', 'choice-open', 'conditioned', 'environmental', 'determined', 'unknown:declared-unknown', 'unknown:missing-justification', 'unknown:not-declared', 'evolution:satisfied', 'evolution:undetermined', 'replaced']) expect(seen).toContain(s);
  });

  it('3 and 6: siblings never change each other or their parent, and every evaluation repeats exactly', () => {
    fc.assert(
      fc.property(actions, fc.array(action, { maxLength: 6 }), fc.array(action, { maxLength: 6 }), (xs, left, right) => {
        const parent = play(xs).track.env;
        const before = got(serializeVariableEnvironment(parent));
        const readings = everyReading(parent);
        const grow = (ys: readonly Action[]) => play([...xs, ...ys]).track.env;
        const [l, r] = [grow(left), grow(right)];
        expect(got(serializeVariableEnvironment(parent))).toEqual(before);
        expect(everyReading(parent)).toEqual(readings);
        // The same log gives the same environment, and the stored form reads back to it.
        expect(grow(left)).toEqual(l);
        for (const e of [parent, l, r]) {
          const back = got(readVariableEnvironment(got(serializeVariableEnvironment(e)), support));
          expect(back).toEqual(e);
          expect(everyReading(back)).toEqual(everyReading(e));
          for (const id of requestIds(e).flatMap((q) => FACTS.map((f) => reading(e, q, f).variable?.variableId ?? null)))
            if (id !== null) expect(got(viewVariable(back, support, id))).toEqual(got(viewVariable(e, support, id)));
        }
      }),
      { numRuns: 30 },
    );
  });
});

describe('5: open or incomplete evidence never gives a covered domain', () => {
  const settled = write(w.o0, 'w-z', [put(named('a', 'label', 'z'), 'amber')]);
  const late = assess(w.state, { asOf: '2027-06-01T00:00:00Z', defaultMaxAgeSeconds: 3600 });
  const NAMES = ['x', 'y', 'z', 'w', 'q'];

  it('is structurally supported only for a closed class whose every position has one identified row of known content', () => {
    let supported = 0;
    fc.assert(
      fc.property(
        fc.constantFrom('a', 'b'),
        fc.boolean(),
        fc.boolean(),
        fc.oneof(fc.constant(['x', 'y', 'z']), fc.subarray(NAMES)),
        fc.oneof(fc.constant(['e-1', 'e-2', 'e-3', 'e-4', 'e-5']), fc.array(fc.option(fc.constantFrom('e-1', 'e-2', 'e-3', 'e-4'), { nil: null, freq: 4 }), { minLength: 5, maxLength: 5 })),
        fc.boolean(),
        (owner, useSettled, useLate, rowNames, entities, justified) => {
          const overlay = useSettled ? settled : w.o0;
          const assessment = useLate ? late : w.assessment;
          const correspondence = rowNames.map((name, i) => ({ position: { by: 'name' as const, name }, entity: entities[i] === null || entities[i] === undefined ? { kind: 'unidentified' as const } : { kind: 'entity' as const, id: entities[i] } }));
          const c = assessEntityCoverage(
            { kind: 'entities', owner: { subjectKind: 'item', subject: owner }, slotClass: 'label', binding: { stateDigest: w.state.stateDigest, overlayDigest: overlay.overlayDigest, assessmentDigest: assessment.assessmentDigest }, correspondence, justification: justified ? { assumptionId: 'j' } : null, others: 'excluded' },
            overlay,
            w.state,
            assessment,
          );
          if (c.status !== 'structurally-supported') return;
          supported += 1;
          // Oracle from the overlay itself.
          const cls = must(viewSlotClassAsOf(overlay, w.state, assessment, { owner: { subjectKind: 'item', subject: owner }, slotClass: 'label' }));
          expect(cls.knowledge).toBe('closed');
          expect(justified).toBe(true);
          const positions = must(listSlots(overlay, w.state, { owner: { subjectKind: 'item', subject: owner }, slotClass: 'label', after: null, limit: 256 })).entries.map((e) => (e.slot.slotKey.by === 'name' ? e.slot.slotKey.name : ''));
          expect([...rowNames].sort()).toEqual([...positions].sort());
          expect(correspondence.every((r) => r.entity.kind === 'entity')).toBe(true);
          expect(c.positionComplete && c.valueComplete).toBe(true);
        },
      ),
      // One case known to be covered, so that the outcome is always reached whatever the seed.
      { numRuns: 200, examples: [['a', true, false, ['x', 'y', 'z'], ['e-1', 'e-2', 'e-3', 'e-4', 'e-5'], true]] },
    );
    expect(supported).toBeGreaterThan(0);
  });
});
