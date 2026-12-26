// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Bundles made of many records about one thing (NFR03): reading them takes a
 * time that follows their size, and what they say is unchanged. The limits of
 * time are many times what the cases need, and far below what they took.
 */
import { describe, expect, it, vi } from 'vitest';
import { validateCandidates, buildGraph } from '../../src/graph/index.js';
import { G, P, World, gid, pid, review } from './group-world.js';
import { A1, obs, role, roleOwner, roleSubject, snapshotOf, toJson } from './helpers.js';

vi.setConfig({ testTimeout: 120_000 });
const REF = { kind: 'canonical' as const, sha256: 'd'.repeat(64), size: 1 };
const each = <T>(n: number, f: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => f(i));
const at = (i: number): string => new Date(Date.parse('2026-11-28T00:00:00Z') + i * 1000).toISOString().replace('.000', '');
const uid = (i: number): string => `AROAEXAMPLE${String(i).padStart(9, '0')}`;
const app = (i = 0, when = at(0)) => obs({ subject: roleSubject('app'), at: when, content: { uniqueId: uid(i), name: 'app', path: '/' } });
const slot = (name: string, file: string, when = at(0), id?: string) =>
  obs({ ...(id === undefined ? {} : { id }), subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name } }, at: when, content: { documentFile: file, attachedPolicy: null } });
const listing = (names: readonly string[], id?: string) =>
  obs({
    ...(id === undefined ? {} : { id }),
    subject: { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'identity-inline' },
    at: at(0),
    content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: names.map((name) => ({ by: 'name', name })) },
  });
const FILES = { 'a.json': '{"Version":"2012-10-17","Statement":[]}', 'b.json': '{"Version":"2012-10-17","Statement":[{}]}' };
function timed<T>(f: () => T, limit: number): T {
  const start = performance.now();
  const value = f();
  expect(performance.now() - start).toBeLessThan(limit);
  return value;
}

describe('one role with many policies', () => {
  it('has each listed one, whether seen or not', () => {
    const names = each(6000, (i) => `p${String(i)}`);
    const s = timed(() => snapshotOf([app(), listing(names), slot('p7', 'a.json')], FILES), 15_000);
    expect(s.policySlots).toHaveLength(6000);
    expect(new Set(s.policySlots.map((x) => x.status))).toEqual(new Set(['present', 'present-content-unknown']));
    expect(s.policySlots.filter((x) => x.status === 'present').map((x) => x.slotKey)).toEqual([{ by: 'name', name: 'p7' }]);
  });

  it('contradicts a complete listing with each one that it does not name', () => {
    const s = timed(() => snapshotOf([app(), listing(['p1', 'gone'], 'list'), ...each(3000, (i) => slot(`p${String(i)}`, 'a.json', at(0), `s${String(i)}`)), slot('p5', 'a.json', at(1), 'again')], FILES), 20_000);
    expect(s.listings[0]).toMatchObject({ completeness: 'unknown', reasons: ['contradicted by direct slot evidence'] });
    const [conflict] = s.conflicts.filter((c) => c.predicate === 'listing.completeness');
    expect(conflict?.values).toHaveLength(3000);
    expect(conflict?.values[0]).toMatchObject({ assertions: ['list'] });
    expect(conflict?.values.find((v) => JSON.stringify(v.value).includes('p5\\"'))).toMatchObject({ assertions: ['again', 's5'], sources: ['api'] });
    // Another class or another owner has its own listing.
    expect(s.policySlots.find((x) => JSON.stringify(x.slotKey).includes('"gone"'))).toMatchObject({ status: 'present-content-unknown' });
  });

  it('seen thousands of times with two contents has one conflict, with who saw which', () => {
    const s = timed(() => snapshotOf([app(), ...each(3000, (i) => slot('p', i % 2 === 0 ? 'a.json' : 'b.json', at(i)))], FILES), 20_000);
    const [conflict] = s.conflicts.filter((c) => c.predicate === 'slot.content');
    expect(conflict?.values.map((v) => v.assertions.length)).toEqual([1500, 1500]);
    expect(s.policySlots).toHaveLength(1);
    expect(s.policySlots[0]?.status).toBe('present-content-unknown');
  });

  it('that was deleted and made again gives each policy to the one that was there', () => {
    const lives = 300;
    const life = (i: number) => (i % 2 === 0 ? app(i, at(i)) : obs({ subject: roleSubject('app'), outcome: 'not-found', at: at(i) }));
    const s = snapshotOf([...each(2 * lives - 1, life), slot('first', 'a.json', at(0)), slot('middle', 'a.json', at(100)), slot('between', 'a.json', at(101)), slot('last', 'a.json', at(2 * lives - 2)), slot('after', 'a.json', at(2 * lives))], FILES);
    const owner = (name: string): string | undefined => s.policySlots.find((x) => JSON.stringify(x.slotKey).includes(`"${name}"`))?.owner;
    const idOf = (i: number): string | undefined => s.identities.find((x) => x.uniqueId === uid(i))?.identityId;
    expect([owner('first'), owner('middle'), owner('last'), owner('after')]).toEqual([idOf(0), idOf(100), idOf(2 * lives - 2), idOf(2 * lives - 2)]);
    expect(owner('between')).toMatch(/^unresolved:/u);
  });
});

describe('many policies with a document', () => {
  it('each have the one of their own observations', () => {
    const policy = (i: number) =>
      obs({ id: `m${String(i)}`, subject: { kind: 'managed-policy', arn: `arn:aws:iam::${A1}:policy/p${String(i)}` }, content: { policyId: `ANPAEXAMPLE${String(i).padStart(9, '0')}`, awsManaged: false, defaultVersionId: 'v1', documentFile: 'a.json' } });
    const organization = obs({ id: 'org', service: 'organizations', account: null, subject: { kind: 'org-policy', policyId: 'p-custom01' }, content: { policyType: 'SERVICE_CONTROL_POLICY', name: 'x', awsManaged: false, documentFile: 'b.json' } });
    const s = snapshotOf([...each(1500, policy), organization], FILES);
    const graph = timed(() => buildGraph(s, REF), 15_000);
    const edges = graph.edges.filter((e) => e.edgeType === 'HAS_POLICY_DOCUMENT');
    expect(edges).toHaveLength(1501);
    expect(edges.filter((e) => e.discriminator === 'org-policy-document').map((e) => e.evidence)).toEqual([['org']]);
    const [seventh] = s.identities.filter((i) => i.arn?.endsWith('/p7') === true);
    expect(edges.filter((e) => e.from === seventh?.identityId).map((e) => e.evidence)).toEqual([['m7']]);
  });
});

describe('many candidates over many roles', () => {
  it('are read against one index of the snapshot', () => {
    const s = snapshotOf(each(9000, (i) => obs({ subject: roleSubject(`r${String(i)}`), content: { uniqueId: uid(i), name: `r${String(i)}`, path: '/' } })));
    const one = (i: number) => ({
      candidateId: `c${String(i)}`,
      initialState: { foothold: { kind: 'principal', arn: role(`r${String(i)}`) }, capabilities: ['sts:AssumeRole'], abstractState: [] },
      goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: { kind: 'principal', arn: role('missing') } },
      transitions: [{ step: 1, family: 'assume-role', actor: { kind: 'principal', arn: role('r1') }, target: { kind: 'principal', arn: role('missing') }, parameters: [] }],
      controlledParameters: [],
      assumptions: [],
      domain: { accountIds: [A1], regions: [], services: ['sts'] },
      bounds: { maxSteps: 4, maxBranches: 16, maxEvaluations: 100 },
    });
    const set = toJson({ schema: 'stratovigil.candidate-set/v0.1', origin: 'synthetic', producer: 'test', candidates: each(9000, one) });
    const r = timed(() => validateCandidates(set, s, REF, { kind: 'raw', sha256: 'e'.repeat(64), size: 1 }), 10_000);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value.records.records.map((x) => x.structure)).toEqual(each(9000, () => 'well-formed'));
    expect(r.value.records.records[9]?.references.map((x) => [x.resolution, x.existence])).toEqual([['resolved', 'current'], ['unresolved', 'unresolved'], ['resolved', 'current'], ['unresolved', 'unresolved']]);
  });
});

describe('evidence about groups', () => {
  it('names each inline policy that a complete listing omits', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.group(G('other'), gid(2));
    const list = w.inlineListing(G('ops'), []);
    w.inlineListing(G('other'), []);
    const seen = each(3500, (i) => w.inlinePolicy(G('ops'), `p${String(i)}`, null));
    const { evidence } = timed(() => review(w), 15_000);
    const conflicts = evidence.conflicts.filter((c) => c.predicate === 'policy-listing');
    expect(conflicts).toHaveLength(1);
    expect(conflicts[0]?.values).toHaveLength(7000);
    expect(conflicts[0]?.values.find((v) => v.value === 'inline policy p9 observed directly')?.evidence).toEqual([seen[9]]);
    expect(conflicts[0]?.values.find((v) => v.value === 'complete listing without p9')?.evidence).toEqual([list]);
    const inline = evidence.policyInventories.filter((p) => p.policyClass === 'group-inline').map((p) => [p.completeness, p.inline.length]);
    expect(inline.sort()).toEqual([['complete', 0], ['contradicted', 3500]]);
  });

  it('puts together what is said twice of one listing', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.inlineListing(G('ops'), ['a']);
    const parts = [w.inlineListing(G('ops'), ['b'], { truncated: true }), w.inlineListing(G('ops'), ['b'], { truncated: true })];
    const { evidence } = review(w);
    const [conflict] = evidence.conflicts.filter((c) => c.predicate === 'policy-listing');
    expect(conflict?.values.map((v) => v.evidence.length)).toEqual([1, 2]);
    expect(conflict?.values[1]?.evidence).toEqual(parts);
    const [inline] = evidence.policyInventories.filter((p) => p.policyClass === 'group-inline').map((p) => p.inline);
    expect(inline?.find((i) => i.policyName === 'b')?.evidence).toEqual(parts);
  });

  it('gives every group what is known of the policy that it shares, and its own blockers', () => {
    const w = new World();
    const doc = w.doc('v2.json', FILES['a.json']);
    const groups = each(400, (i) => G(`g${String(i)}`));
    groups.forEach((g, i) => {
      w.group(g, gid(i));
      w.managedListing(g, i === 3 ? [P('shared'), P('unseen')] : [P('shared')]);
    });
    const meta = w.policy(P('shared'), pid(1), 'v2');
    const old = w.version(P('shared'), 'v1', false, null);
    const now = w.version(P('shared'), 'v2', true, doc);
    w.policy(P('unseen'), pid(2), 'v7');
    w.version(P('unseen'), 'v7', true, null);
    const { evidence, summary } = review(w);
    const managed = evidence.policyInventories.flatMap((p) => p.managed).filter((m) => m.policyArn === P('shared'));
    expect(managed).toHaveLength(400);
    for (const m of managed) expect([m.defaultVersion.versionId, m.defaultVersion.evidence, m.document.state, m.document.evidence]).toEqual(['v2', [meta, old, now].sort(), 'accepted', [now]]);
    expect(evidence.policyInventories.flatMap((p) => p.managed).find((m) => m.policyArn === P('unseen'))).toMatchObject({ defaultVersion: { state: 'known', versionId: 'v7' }, document: { state: 'not-observed' } });
    expect(evidence.conflicts).toEqual([]);
    const blockers = new Map(summary.groups.map((g) => [g.arn, g.blockers.filter((b) => b.message.includes('unseen')).length]));
    expect([...blockers].filter(([, n]) => n > 0).map(([arn]) => arn)).toEqual([groups[3]]);
    expect(summary.groups[0]?.policies.managed.items[0]).toMatchObject({ policyId: pid(1), defaultVersionId: 'v2' });
  });
});
