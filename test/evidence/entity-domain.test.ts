// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Entity domains (M4a): coverage from a closed class and a
 * justified correspondence, the reasons when it is not established, and the
 * domain of group memberships, which never excludes identities it does not
 * name. Synthetic evidence only.
 */
import { describe, expect, it, vi } from 'vitest';
import { EntityCoverage as CoverageSchema, type VariableDomain } from '../../src/domain/index.js';
import { applyEnvironmentStep, assessAdapterFreshness, assessEntityCoverage, createVariableEnvironment, groupMembershipDomain, viewVariable, type EnvironmentSupport } from '../../src/evidence/index.js';
import { adapted } from './adapted-world.js';
import { A, codes, envWorld, fact, got, idOf, opening, point, run, step, val } from './environment-world.js';
import { assess, policyDoc } from './freshness-world.js';
import { G, U, World, gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';
import { named, put, write } from './overlay-world.js';

vi.setConfig({ testTimeout: 60_000 });

type Entities = Extract<VariableDomain, { kind: 'entities' }>;
const w = envWorld();
const F1 = fact('f-1');
function must<T>(r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly unknown[] }): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues.slice(0, 5))}`);
  return r.value;
}
const pos = (name: string) => ({ by: 'name' as const, name });
const row = (name: string, entity: string | null) => ({ position: pos(name), entity: entity === null ? { kind: 'unidentified' as const } : { kind: 'entity' as const, id: entity } });
/** `z` has two observed contents; a hypothetical write settles it. */
const settled = write(w.o0, 'w-z', [put(named('a', 'label', 'z'), 'amber')]);
const support: EnvironmentSupport = { ...w.support, overlays: [w.o0, w.o1, settled] };

const domainOf = (parts: Partial<Entities> = {}, overlay = settled): Entities => ({
  kind: 'entities',
  owner: { subjectKind: 'item', subject: 'a' },
  slotClass: 'label',
  binding: { stateDigest: w.state.stateDigest, overlayDigest: overlay.overlayDigest, assessmentDigest: w.assessment.assessmentDigest },
  correspondence: [row('x', 'e-x'), row('y', 'e-y'), row('z', 'e-z')],
  justification: { assumptionId: 'one-entity-per-label' },
  others: 'excluded',
  ...parts,
});
const cover = (domain: Entities, overlay = settled, assessment = w.assessment) => {
  const c = assessEntityCoverage(domain, overlay, w.state, assessment);
  expect(CoverageSchema.safeParse(c).success).toBe(true);
  return c;
};

describe('coverage of an entity domain', () => {
  it('is structurally supported for a closed class with one justified row per known position, and never verified', () => {
    const c = cover(domainOf());
    expect(c).toMatchObject({ status: 'structurally-supported', positionComplete: true, valueComplete: true, reasons: [], others: 'excluded', correspondenceVerified: false });
    // `y` is known absent: a position with no entity in it.
    expect(c.members).toEqual([
      { entity: 'e-x', position: pos('x'), hypothetical: false },
      { entity: 'e-z', position: pos('z'), hypothetical: true },
    ]);
  });

  it('names every reason it is not established', () => {
    expect(cover(domainOf(), w.o0).reasons).toEqual(['binding-mismatch', 'content-not-known']);
    const other = assess(w.state, { defaultMaxAgeSeconds: 365 * 86_400, policyVersion: 'other' });
    expect(other.assessmentDigest).not.toBe(w.assessment.assessmentDigest);
    expect(cover(domainOf({ binding: { stateDigest: w.state.stateDigest, overlayDigest: settled.overlayDigest, assessmentDigest: other.assessmentDigest } })).reasons).toEqual(['binding-mismatch']);
    expect(cover(domainOf({ correspondence: [row('x', 'e-x'), row('z', 'e-z')] })).reasons).toEqual(['position-without-row']);
    expect(cover(domainOf({ correspondence: [row('x', 'e-x'), row('y', 'e-y'), row('z', 'e-z'), row('q', 'e-q')] })).reasons).toEqual(['row-without-position']);
    expect(cover(domainOf({ correspondence: [row('x', 'e-x'), row('x', 'e-x'), row('y', 'e-y'), row('z', 'e-z')] })).reasons).toEqual(['duplicate-entity', 'duplicate-row']);
    expect(cover(domainOf({ correspondence: [row('x', null), row('y', 'e-y'), row('z', 'e-z')] })).reasons).toEqual(['unidentified-position']);
    expect(cover(domainOf({ correspondence: [row('x', 'e-x'), row('y', 'e-y'), row('z', 'e-x')] })).reasons).toEqual(['duplicate-entity']);
    expect(cover(domainOf({ justification: null })).reasons).toEqual(['correspondence-not-justified']);
    // More positions than a correspondence may hold: 1022 hypothetical writes besides the three observed positions.
    let big = settled;
    for (let s = 0; s < 4; s++) big = write(big, `w-many-${String(s)}`, Array.from({ length: s < 3 ? 256 : 254 }, (_, i) => put(named('a', 'label', `k-${String(s)}-${String(i)}`), 'v')));
    const many = cover(domainOf({ binding: { stateDigest: w.state.stateDigest, overlayDigest: big.overlayDigest, assessmentDigest: w.assessment.assessmentDigest } }), big);
    expect(many).toMatchObject({ status: 'not-established', reasons: ['too-many-positions'], positionComplete: true, valueComplete: false });
    expect(cover(domainOf({ slotClass: 'nothing' })).reasons).toEqual(['class-not-declared']);
    const b = cover(domainOf({ owner: { subjectKind: 'item', subject: 'b' }, correspondence: [row('x', 'e-x')] }));
    expect(b).toMatchObject({ status: 'not-established', positionComplete: false, valueComplete: false });
    expect(b.reasons).toContain('class-open');
  });

  it('takes the content of a position as its entity when the correspondence says so', () => {
    const content = { kind: 'content' as const };
    const c = cover(domainOf({ correspondence: ['x', 'y', 'z'].map((name) => ({ position: pos(name), entity: content })) }));
    expect(c.status).toBe('structurally-supported');
    expect(c.members).toEqual([
      { entity: 'amber', position: pos('z'), hypothetical: true },
      { entity: 'red', position: pos('x'), hypothetical: false },
    ]);
    // Two positions with one content are one entity named twice.
    const twice = write(settled, 'w-x', [put(named('a', 'label', 'x'), 'amber')]);
    const s2 = cover(domainOf({ correspondence: ['x', 'y', 'z'].map((name) => ({ position: pos(name), entity: content })), binding: { ...domainOf().binding, overlayDigest: twice.overlayDigest } }, twice), twice);
    expect(s2.reasons).toEqual(['duplicate-entity']);
  });

  it('needs a known content in a closed singleton class', () => {
    const singleton = (subject: string) => domainOf({ owner: { subjectKind: 'item', subject }, slotClass: 'primary', correspondence: [{ position: { by: 'singleton' }, entity: { kind: 'content' } }] as Entities['correspondence'] });
    expect(cover(singleton('a'))).toMatchObject({ status: 'structurally-supported', members: [{ entity: 'p1', position: { by: 'singleton' }, hypothetical: false }] });
    const b = cover(singleton('b'));
    expect(b).toMatchObject({ status: 'not-established', positionComplete: true, valueComplete: false });
    expect(b.reasons).toEqual(['content-not-known']);
  });

  it('opens the class again when the basis of its listing is not fresh', () => {
    const late = assess(w.state, { asOf: '2027-06-01T00:00:00Z', defaultMaxAgeSeconds: 3600 });
    const c = cover(domainOf({ binding: { ...domainOf().binding, assessmentDigest: late.assessmentDigest } }), settled, late);
    expect(c).toMatchObject({ status: 'not-established', positionComplete: false });
    expect(c.reasons).toContain('class-open');
  });
});

describe('entity domains in an environment', () => {
  const env = (domain: Entities) => run({ ...w, support }, opening(settled, 'one', [A(F1, domain)]));
  const choose = (domain: Entities, value: ReturnType<typeof val>) => {
    const e = env(domain);
    return applyEnvironmentStep(e, step(settled, { choices: [{ variableId: idOf({ ...w, support }, e, 1, F1), value }] }), support);
  };

  it('accepts an entity of the domain, refuses one outside only when coverage is established and others are excluded', () => {
    expect(got(choose(domainOf(), val('e-z'))).steps).toHaveLength(2);
    expect(codes(choose(domainOf(), val('e-q')))).toEqual(['out-of-domain']);
    expect(codes(choose(domainOf({ others: 'not-excluded' }), val('e-q')))).toEqual(['domain-undetermined']);
    expect(codes(choose(domainOf({ justification: null }), val('e-q')))).toEqual(['domain-undetermined']);
    // `e-y` names a known-absent position: no entity is there.
    expect(codes(choose(domainOf(), val('e-y')))).toEqual(['out-of-domain']);
    expect(codes(applyEnvironmentStep(env(domainOf()), step(settled, { choices: [{ variableId: idOf({ ...w, support }, env(domainOf()), 1, F1), value: val('e-x') }] }), { ...support, assessment: null }))).toEqual(['support-missing']);
  });

  it('shows the coverage in the view of the variable', () => {
    const e = env(domainOf());
    const v = got(viewVariable(e, support, idOf({ ...w, support }, e, 1, F1)));
    expect(v.coverage).toEqual(cover(domainOf()));
  });
});

describe('the domain of group memberships', () => {
  const world = (): World => {
    const x = new World();
    x.group(G('ops'), gid(1));
    x.user(U('erin'), uid(5));
    x.user(U('frank'), uid(6));
    x.members(G('ops'), [{ arn: U('erin'), userId: uid(5) }, { arn: U('frank'), userId: uid(6) }], { groupId: gid(1) });
    return x;
  };
  const OPS = `aws:aws:111111111111:-:group:group/ops#${gid(1)}`;

  it('names the unique ids of the listed members and never excludes others', () => {
    const { output } = adapted(world());
    const f = must(assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 })));
    const domain = must(groupMembershipDomain(output, f.assessment, { observedBy: 'group-membership', owner: OPS, justification: { assumptionId: 'unique-id-is-identity' } }));
    expect(domain.others).toBe('not-excluded');
    expect(domain.correspondence.map((r) => r.entity)).toEqual(expect.arrayContaining([{ kind: 'entity', id: uid(5) }, { kind: 'entity', id: uid(6) }]));
    const c = assessEntityCoverage(domain, output.overlay, output.state, f.assessment);
    expect(c).toMatchObject({ status: 'structurally-supported', others: 'not-excluded', correspondenceVerified: false });
    expect(c.members.map((m) => m.entity)).toEqual([uid(5), uid(6)]);
    // In an environment: a member is accepted, any other id is undetermined, never out of the domain.
    const s: EnvironmentSupport = { state: output.state, overlays: [output.overlay], assessment: f.assessment };
    const root = { historyId: 'h', base: { stateDigest: output.state.stateDigest, observedDigest: output.state.observedDigest }, overlay: point(output.overlay) };
    const e = got(applyEnvironmentStep(got(createVariableEnvironment(root, s)), opening(output.overlay, 'one', [A(F1, domain)]), s));
    const id = idOfEnv(e, s);
    expect(got(applyEnvironmentStep(e, step(output.overlay, { choices: [{ variableId: id, value: val(uid(5)) }] }), s)).steps).toHaveLength(2);
    expect(codes(applyEnvironmentStep(e, step(output.overlay, { choices: [{ variableId: id, value: val(uid(7)) }] }), s))).toEqual(['domain-undetermined']);
  });

  it('leaves a member without a recorded unique id unidentified', () => {
    const x = world();
    x.members(G('ops'), [{ arn: U('erin'), userId: uid(5) }, { arn: U('gail'), userId: 'unknown' }], { groupId: gid(1) });
    const { output } = adapted(x);
    const f = must(assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 })));
    const domain = must(groupMembershipDomain(output, f.assessment, { observedBy: 'group-membership', owner: OPS, justification: { assumptionId: 'unique-id-is-identity' } }));
    const c = assessEntityCoverage(domain, output.overlay, output.state, f.assessment);
    expect(c.status).toBe('not-established');
    expect(c.reasons).toContain('unidentified-position');
  });

  it('refuses an output it did not validate', () => {
    const { output } = adapted(world());
    const f = must(assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 })));
    const r = groupMembershipDomain(JSON.parse(JSON.stringify(output)) as typeof output, f.assessment, { observedBy: 'group-membership', owner: OPS, justification: null });
    expect(r.ok).toBe(false);
  });
});

/** The only variable introduced at the first request of a one-request environment. */
function idOfEnv(e: Parameters<typeof idOf>[1], s: EnvironmentSupport): string {
  return idOf({ ...w, support: s, state: s.state }, e, 1, F1);
}
