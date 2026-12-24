// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Which evidence a declared path may need, and whether a scenario can be
 * evaluated on what was found (M7b, MC7). Synthetic evidence. The bound is
 * tried against the product with the real evaluator.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { classifyPath } from '../../src/application/classify-path.js';
import { boundedFamilies, decideEvidence, observedEvidence, relevantEvidence, type ObservedEvidence } from '../../src/benchmark/index.js';
import { EVIDENCE_KINDS, EVIDENCE_PROFILE_SCHEMA, EvidenceClass, EvidenceGap, EvidenceProfile, FR37_FAMILIES, GroupEvidenceClass, PathSpec, UNDETERMINED_KIND, type CandidatePath } from '../../src/domain/index.js';
import { CATALOG, REGISTRY } from '../../src/transitions/index.js';
import { SCRATCH, groupRun, ingested, printed, saved, type Json } from '../application/classify-world.js';
import { requireBuild, workerFactory } from '../application/m3-world.js';
import { CONFIG, review } from '../evidence/group-world.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { MEMBER, STALE, buildWorld, type World } from '../validation/world.js';
import { BOB, BOB_ID, groupWorld } from '../verification/group-request-world.js';
import { TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { chain, sessionIn, type Assumption } from './path-world.js';

vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});

const role = (name: string): string => `arn:aws:iam::${MEMBER}:role/${name}`;
const [APP, OTHER] = [role('app'), role('other')];
const BUCKET = 'arn:aws:s3:::a-bucket';
type T = CandidatePath['transitions'][number];
const step = (family: string, actor = role('x')): T => ({ step: 1, family, actor: { kind: 'principal', arn: actor }, target: { kind: 'principal', arn: role('y') }, parameters: [] });
const snapshotKinds = EVIDENCE_KINDS.filter((k) => k.startsWith('snapshot:'));
const groupKinds = EVIDENCE_KINDS.filter((k) => k.startsWith('groups:'));
const sorted = (l: readonly string[]): string[] => [...l].sort();

describe('the evidence a path may need', () => {
  it('has a name for every class of the snapshot and of the group evidence', () => {
    expect(EVIDENCE_KINDS).toEqual([...EvidenceClass.options.map((c) => `snapshot:${c}`), ...GroupEvidenceClass.options.map((c) => `groups:${c}`)]);
    expect([snapshotKinds.length, groupKinds.length]).toEqual([EvidenceClass.options.length, GroupEvidenceClass.options.length]);
  });

  it('leaves out what an assumption of a role cannot read, and nothing else', () => {
    const without = snapshotKinds.filter((k) => k !== 'snapshot:resource' && k !== 'snapshot:resource-policy');
    expect(relevantEvidence({ transitions: [step('assume-role')] })).toEqual(sorted(without));
    expect(relevantEvidence({ transitions: [step('assume-role', BOB)] })).toEqual(sorted([...without, ...groupKinds]));
    for (const actor of [{ kind: 'account', accountId: MEMBER }, { kind: 'resource', arn: role('x') }] as const) expect(relevantEvidence({ transitions: [{ ...step('assume-role'), actor }] })).toEqual(sorted([...without, ...groupKinds]));
  });

  it('is everything for a family that is not covered as a whole', () => {
    const bounded = ['assume-role', 'pass-role-run-instances', 'modify-iam-policy', 'remove-permissions-boundary'];
    expect(boundedFamilies()).toEqual(bounded);
    for (const family of [...FR37_FAMILIES.filter((f) => !bounded.includes(f)), 'something-else', 'iam-policy-modification', 'toString']) expect([family, relevantEvidence({ transitions: [step(family)] })]).toEqual([family, sorted(EVIDENCE_KINDS)]);
  });

  it('is everything when the registry has no entry, or one with a source it does not model', () => {
    const transitions = [step('assume-role')];
    const all = sorted(EVIDENCE_KINDS);
    const entry = REGISTRY.find((e) => e.entryId === 'sts-assume-role');
    if (entry === undefined) throw new Error('no entry');
    expect(relevantEvidence({ transitions }, { catalog: CATALOG, registry: [] })).toEqual(all);
    expect(relevantEvidence({ transitions }, { catalog: CATALOG, registry: [{ ...entry, unmodelled: [{ name: 'x', capability: { grant: true, deny: false }, without: 'nothing', reason: 'x', citations: [] }] }] })).toEqual(all);
    expect(relevantEvidence({ transitions }, { catalog: [], registry: REGISTRY })).toEqual(all);
    expect(relevantEvidence({ transitions }, { catalog: CATALOG.map((f) => ({ ...f, requestContexts: [] })), registry: REGISTRY })).toEqual(all);
    expect(relevantEvidence({ transitions }, { catalog: CATALOG.map((f) => ({ ...f, status: 'unsupported' as const })), registry: REGISTRY })).toEqual(all);
  });

  it('is everything when only some of the contexts of a family are covered', () => {
    const transitions = [step('assume-role')];
    const two = (registryEntry: string) => CATALOG.map((f) => ({ ...f, requestContexts: f.requestContexts.flatMap((c) => [c, { ...c, registryEntry }]) }));
    expect(relevantEvidence({ transitions }, { catalog: two('sts-assume-role'), registry: REGISTRY })).toEqual(relevantEvidence({ transitions }));
    expect(relevantEvidence({ transitions }, { catalog: two('no-such-entry'), registry: REGISTRY })).toEqual(sorted(EVIDENCE_KINDS));
  });

  it('has the classes of the groups only for a rule that reads them', () => {
    const registry = REGISTRY.map((e) => ({ ...e, classes: e.classes.filter((c) => c.applicability !== 'identity-group') }));
    const kinds = relevantEvidence({ transitions: [step('assume-role', BOB)] }, { catalog: CATALOG, registry });
    expect(kinds.filter((k) => k.startsWith('groups:'))).toEqual([]);
  });

  it('has what every rule of the registry reads, whatever the catalog lists', () => {
    const bare = CATALOG.map((f) => ({ ...f, requiredEvidence: [] }));
    expect(relevantEvidence({ transitions: [step('assume-role')] }, { catalog: bare, registry: REGISTRY })).toEqual(relevantEvidence({ transitions: [step('assume-role')] }));
  });

  it('never shrinks when a step is added, and does not depend on their order', () => {
    const transition = fc.tuple(fc.constantFrom(...FR37_FAMILIES, 'other'), fc.constantFrom(BOB, role('x'))).map(([f, a]) => step(f, a));
    fc.assert(
      fc.property(fc.array(transition, { minLength: 1, maxLength: 5 }), transition, (list, more) => {
        const [before, after] = [relevantEvidence({ transitions: list }), relevantEvidence({ transitions: [...list, more] })];
        expect(before.every((k) => after.includes(k))).toBe(true);
        expect(relevantEvidence({ transitions: [more, ...list] })).toEqual(after);
      }),
    );
  });
});

/** A world with a bucket beside the roles of the path. */
const rich = (): World =>
  buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), inline: { ask: doc(allow(undefined, { Resource: APP }), deny(undefined, { Resource: OTHER })) }, boundary: null },
      { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), boundary: null },
      { arn: OTHER, type: 'role', uniqueId: 'AROAOTHEROTHEROTHER1', trust: doc(trusts()), boundary: null },
    ],
    resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, policy: doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: BUCKET }) }],
  });
/** Its files, without the observations of some classes. */
function fixture(w: World, without: readonly string[]): string {
  const kinds = new Map(w.snapshot.observations.map((o) => [o.observationId, `snapshot:${o.evidenceClass}`]));
  const kept = w.observations.filter((o) => !without.includes(kinds.get(o['observationId'] as string) ?? ''));
  const dir = SCRATCH.fresh('fixture');
  mkdirSync(dir);
  for (const [name, content] of Object.entries(w.files)) writeFileSync(path.join(dir, name), content);
  writeFileSync(path.join(dir, 'bundle.json'), m1World(kept, w.files, w.config).bundleBytes);
  writeFileSync(path.join(dir, 'ingest-config.json'), JSON.stringify(w.config));
  return dir;
}
const FIRST: Assumption = { id: 's1', from: BOB, to: TARGET };
const second = (to: string): Assumption => ({ id: 's2', from: TARGET, to, session: sessionIn(TARGET, 's1') });

describe('the bound against the product', () => {
  let groups: { readonly fixture: string; readonly config: string };
  beforeAll(async () => {
    requireBuild();
    ({ groups } = await groupRun());
  });

  it('leaves out only what changes no outcome', async () => {
    const w = rich();
    const paths = [chain(BOB, [FIRST, second(APP)]), chain(BOB, [FIRST, second(OTHER)])];
    const outcomes = async (without: readonly string[]): Promise<unknown[]> => {
      const at = await ingested(fixture(w, without));
      const out: unknown[] = [];
      for (const spec of paths) out.push(printed(await classifyPath({ ...at, path: saved('path.json', spec), groups, evaluatorFactory: workerFactory }))['outcome']);
      return out;
    };
    const whole = await outcomes([]);
    expect(whole).toEqual(['VALIDATED', 'REJECTED']);
    const present = [...new Set(w.snapshot.observations.map((o) => `snapshot:${o.evidenceClass}`))];
    const relevant = new Set(paths.flatMap((p) => relevantEvidence(PathSpec.parse(p).candidate)));
    const outside = present.filter((k) => !relevant.has(k));
    expect(sorted(outside)).toEqual(['snapshot:resource', 'snapshot:resource-policy']);
    for (const without of [['snapshot:resource'], ['snapshot:resource-policy'], outside]) expect([without, await outcomes(without)]).toEqual([without, whole]);
    // The comparison can fail: without a class inside the bound the outcomes are others.
    for (const without of ['snapshot:trust-policy', 'snapshot:identity-inline']) expect([without, await outcomes([without])]).not.toEqual([without, whole]);
  });
});

describe('what the evidence does not establish', () => {
  it('is everything that the normalizer lists', () => {
    const w = buildWorld({
      accounts: [{ id: MEMBER, membership: 'unknown' }],
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null, listings: 'truncated' },
        { arn: TARGET, type: 'role', trust: '{"Version":"2012-10-17","Version":"x"}', boundary: null },
        { arn: APP, type: 'role', trust: doc(trusts()), boundary: null, at: STALE },
      ],
    });
    const { observed, gaps } = observedEvidence(w.snapshot, null, []);
    expect(w.snapshot.blockers.map((b) => b.code)).toEqual(expect.arrayContaining(['evidence-not-fresh', 'listing-incomplete', 'rejected-document']));
    for (const b of w.snapshot.blockers) expect([b.code, gaps.filter((g) => g.code === b.code).length > 0]).toEqual([b.code, true]);
    expect(gaps.filter((g) => g.kind === UNDETERMINED_KIND)).toEqual([]);
    expect(gaps.every((g) => EvidenceGap.safeParse(g).success)).toBe(true);
    expect(gaps.filter((g) => g.code === 'rejected-document').map((g) => g.kind)).toEqual(['snapshot:trust-policy']);
    expect(gaps.filter((g) => g.code === 'listing-incomplete').every((g) => g.kind === 'snapshot:slot-listing')).toBe(true);
    expect(observed).toContain('snapshot:principal');
    expect(observed).not.toContain('snapshot:account-membership');
  });

  it('keeps a gap whose class it cannot tell', () => {
    const { snapshot } = rich();
    const { gaps } = observedEvidence({ ...snapshot, blockers: [{ code: 'something-new', message: 'x', evidence: ['nobody-knows-this'] }] }, null, []);
    expect(gaps).toEqual([{ kind: UNDETERMINED_KIND, code: 'something-new', subject: 'nobody-knows-this' }]);
  });

  it('includes a conflict, under the classes of the evidence that disagrees', () => {
    const { snapshot } = rich();
    const assertion = snapshot.assertions[0];
    const observation = snapshot.observations.find((o) => o.observationId === assertion?.evidence[0]);
    if (assertion === undefined || observation === undefined) throw new Error('no assertion');
    const value = { value: { state: 'present', value: 'x' }, assertions: [assertion.assertionId], sources: ['s'] } as const;
    const conflicts = [{ subject: 'someone', predicate: 'iam.path', material: true as const, values: [value, value].map((v) => ({ ...v, assertions: [...v.assertions], sources: [...v.sources] })), resolution: { state: 'unresolved' as const, reason: 'x' } }];
    const { gaps } = observedEvidence({ ...snapshot, conflicts, blockers: [{ code: 'unresolved-conflict', message: 'x', evidence: ['someone iam.path'] }] }, null, []);
    expect(gaps).toEqual([{ kind: `snapshot:${observation.evidenceClass}`, code: 'unresolved-conflict', subject: 'someone iam.path' }]);
  });

  it('includes a class of the declared scope that nobody looked at', () => {
    const { snapshot } = rich();
    const cell = { evidenceClass: 'organization' as const, partition: 'aws' as const, accountId: MEMBER, region: null, selector: '*', status: 'not-attempted' as const, reason: 'x', completeness: 'unknown' as const, freshness: 'not-applicable' as const, observedAt: 'unknown' as const, evidence: [] };
    const { gaps } = observedEvidence({ ...snapshot, coverage: [cell], blockers: [{ code: 'scope-gap', message: 'x', evidence: [`organization:${MEMBER}:-`] }] }, null, []);
    expect(gaps).toEqual([{ kind: 'snapshot:organization', code: 'scope-gap', subject: `${MEMBER}:-` }]);
  });

  it('does not count evidence outside the scope as observed', () => {
    const { snapshot } = rich();
    const out = { ...snapshot, observations: snapshot.observations.map((o) => (o.evidenceClass === 'resource' ? { ...o, scope: { state: 'out-of-scope' as const, reasons: ['x'] } } : o)) };
    expect(observedEvidence(snapshot, null, []).observed).toContain('snapshot:resource');
    expect(observedEvidence(out, null, []).observed).not.toContain('snapshot:resource');
  });

  it('includes the group evidence', () => {
    const w = groupWorld({ ops: { ask: doc(allow()) } });
    const { evidence } = review(w, CONFIG);
    const { observed, gaps } = observedEvidence(rich().snapshot, evidence, []);
    expect(observed.filter((k) => k.startsWith('groups:'))).toEqual(sorted([...new Set(evidence.observations.map((o) => `groups:${o.evidenceClass}`))]));
    for (const b of evidence.blockers) expect(gaps.some((g) => g.code === b.code && g.subject === b.subject && g.kind.startsWith('groups:'))).toBe(true);
    const [first] = evidence.observations;
    const more = observedEvidence(rich().snapshot, { ...evidence, blockers: [{ code: 'collection-access-denied', subject: 'one', message: 'x', evidence: [first?.observationId ?? ''] }, { code: 'collection-access-denied', subject: 'two', message: 'x', evidence: [] }] }, []);
    expect(more.gaps.filter((g) => g.subject === 'one' || g.subject === 'two').map((g) => g.kind)).toEqual([`groups:${first?.evidenceClass ?? ''}`, UNDETERMINED_KIND]);
  });
});

describe('whether a scenario can be evaluated on its evidence', () => {
  const [A, B, C] = ['snapshot:principal', 'snapshot:resource', 'snapshot:trust-policy'] as const;
  const gap = (kind: string, code = 'slot-unknown', subject = 'x'): EvidenceGap => ({ kind, code, subject });
  const profile = (over: Json = {}): EvidenceProfile => EvidenceProfile.parse({ schema: EVIDENCE_PROFILE_SCHEMA, scenarioId: 'dummy', acquisition: [], deliberate: [], ...over });
  const meant = (g: EvidenceGap): Json => ({ ...g, purpose: 'omission', reasonCode: 'on-purpose' });
  const seen = (observed: readonly string[], gaps: readonly EvidenceGap[] = []): ObservedEvidence => ({ observed, gaps });
  const reasons = (p: EvidenceProfile, computed: readonly string[], o: ObservedEvidence): string[] => decideEvidence(p, computed, o).reasons.map((r) => `${r.code} ${r.kind}${r.gap === null ? '' : ` ${r.gap.code}`}`);

  it('needs every relevant class, and every gap in one declared', () => {
    expect(reasons(profile(), [A], seen([A]))).toEqual([]);
    expect(reasons(profile(), [A, C], seen([A]))).toEqual([`unexpected-gap ${C}`]);
    expect(reasons(profile(), [A], seen([A], [gap(A)]))).toEqual([`unexpected-gap ${A} slot-unknown`]);
    expect(reasons(profile({ deliberate: [meant(gap(A))] }), [A], seen([A], [gap(A)]))).toEqual([]);
    for (const other of [gap(A, 'listing-incomplete'), gap(A, 'slot-unknown', 'y')]) expect(reasons(profile({ deliberate: [meant(gap(A))] }), [A], seen([A], [gap(A), other]))).toEqual([`unexpected-gap ${A} ${other.code}`]);
  });

  it('refuses an omission that was not made', () => {
    expect(reasons(profile({ deliberate: [meant(gap(A))] }), [A], seen([A]))).toEqual([`omission-not-applied ${A} slot-unknown`]);
  });

  it('refuses an acquisition other than the declared one, both ways', () => {
    const [yes, no] = [profile({ acquisition: [{ kind: A, state: 'observed' }] }), profile({ acquisition: [{ kind: A, state: 'not-observed' }] })];
    expect([reasons(yes, [A], seen([A])), reasons(no, [A], seen([]))]).toEqual([[], []]);
    expect([reasons(yes, [A], seen([])), reasons(no, [A], seen([A]))]).toEqual([[`coverage-mismatch ${A}`], [`coverage-mismatch ${A}`]]);
  });

  it('lets the author add a class and never take one away', () => {
    const p = profile({ acquisition: [{ kind: B, state: 'observed' }] });
    const d = decideEvidence(p, [A], seen([A, B], [gap(A), gap(B), gap(C)]));
    expect(d).toMatchObject({ evaluable: false, declared: [B], computed: [A], onlyDeclared: [B], onlyComputed: [A], outside: [gap(C)] });
    expect(d.reasons.map((r) => r.kind)).toEqual([A, B]);
  });

  it('tells a gap in other evidence and gives it no weight', () => {
    expect(decideEvidence(profile(), [A], seen([A], [gap(B)]))).toMatchObject({ evaluable: true, reasons: [], outside: [gap(B)] });
  });

  it('counts a gap of no known class for every scenario', () => {
    expect(reasons(profile(), [A], seen([A], [gap(UNDETERMINED_KIND)]))).toEqual([`unexpected-gap ${UNDETERMINED_KIND} slot-unknown`]);
    expect(decideEvidence(profile({ deliberate: [meant(gap(UNDETERMINED_KIND))] }), [A], seen([A], [gap(UNDETERMINED_KIND)]))).toMatchObject({ evaluable: true, declared: [], onlyDeclared: [] });
  });

  it('has a profile that follows its contract', () => {
    for (const over of [{ acquisition: [{ kind: 'principal', state: 'observed' }] }, { acquisition: [{ kind: A, state: 'complete' }] }, { acquisition: [C, A].map((kind) => ({ kind, state: 'observed' })) }, { acquisition: [A, A].map((kind) => ({ kind, state: 'observed' })) }, { deliberate: [{ ...meant(gap(A)), purpose: 'mistake' }] }, { deliberate: [{ ...meant(gap(A)), reasonCode: 'free text here' }] }, { expected: 'VALIDATED' }]) expect(() => profile(over)).toThrow();
  });
});

describe('where the evidence comes from', () => {
  it('has no influence on what is relevant or missing', () => {
    const { snapshot } = rich();
    const other = { ...snapshot, observations: snapshot.observations.map((o) => ({ ...o, sourceId: 'another', sourceKind: o.sourceKind, quality: 'emulated' as const })) };
    expect(observedEvidence(other, null, [])).toEqual(observedEvidence(snapshot, null, []));
  });
});
