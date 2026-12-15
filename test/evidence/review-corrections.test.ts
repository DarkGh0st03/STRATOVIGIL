// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Regression tests for the M1 targeted code review corrections:
 *  - M1-R1 temporal identity resolution (historical identification versus
 *    current existence; stale, time-unknown and post-analysis evidence);
 *  - M1-R2 listing completeness contradictions and listing metadata;
 *  - M1-R3 scope and reference consistency (bundle validation and
 *    normalisation; graph and candidates are covered in test/graph).
 */
import { describe, expect, it } from 'vitest';
import { currentSlotStatus, validateBundle } from '../../src/evidence/index.js';
import type { Snapshot } from '../../src/domain/index.js';
import { A1, A2, T0, aliasOf, bundle, config, obs, role, roleOwner, roleSubject, snapshotOf, toJson } from './helpers.js';

const POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';
const OLD = 'AROAOLDOLDOLDOLDOLD1';
const NEW = 'AROANEWNEWNEWNEWNEW1';
/** Older than the 7-day freshness bound before AS_OF (2026-12-01). */
const STALE1 = '2026-10-01T00:00:00Z';
const STALE2 = '2026-10-05T00:00:00Z';
const STALE3 = '2026-10-09T00:00:00Z';
/** After AS_OF plus the 300 s consistency window. */
const FUTURE = '2026-12-02T00:00:00Z';

const roleObs = (uniqueId: string, at: string, name = 'app'): Record<string, unknown> =>
  obs({ subject: roleSubject(name), at, content: { uniqueId, name, path: '/' } });
const absent = (at: string, name = 'app'): Record<string, unknown> => obs({ subject: roleSubject(name), outcome: 'not-found', code: 'NoSuchEntity', at });
const inlineSlotObs = (name: string, at: string, owner = roleOwner('app')): Record<string, unknown> =>
  obs({ subject: { kind: 'policy-slot', owner, slotClass: 'identity-inline', slotKey: { by: 'name', name } }, at, content: { documentFile: 'p.json', attachedPolicy: null } });
const deniedSlot = (name: string): Record<string, unknown> =>
  obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name } }, outcome: 'access-denied', code: 'AccessDenied' });
const listing = (items: string[], opts: { truncated?: boolean | 'unknown'; at?: string; pages?: number; source?: string } = {}): Record<string, unknown> =>
  obs({
    ...(opts.source === undefined ? {} : { source: opts.source }),
    subject: { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'identity-inline' },
    at: opts.at ?? T0,
    content: { pagination: { pagesFetched: opts.pages ?? 1, truncated: opts.truncated ?? false }, filters: [], partialResults: false, items: items.map((name) => ({ by: 'name', name })) },
  });

const aliasOfApp = (s: Snapshot): Snapshot['aliases'][number] | undefined => s.aliases.find((a) => a.alias === aliasOf('principal', role('app')));
const slotNamed = (s: Snapshot, name: string): Snapshot['policySlots'] => s.policySlots.filter((p) => p.slotKey.by === 'name' && p.slotKey.name === name);
const codes = (s: Snapshot): string[] => s.blockers.map((b) => b.code);

function issuesOf(observations: Record<string, unknown>[]): string[] {
  const result = validateBundle(toJson(bundle(observations)));
  return result.ok ? [] : result.issues.map((i) => i.code);
}

describe('M1-R1 temporal identity resolution', () => {
  it('stale-only observations identify the entity historically but never establish current existence', () => {
    const s = snapshotOf([roleObs(OLD, STALE1)]);
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'resolved', existence: 'unknown', current: null });
    expect(aliasOfApp(s)?.identified).toContain(OLD);
    expect(s.identities[0]).toMatchObject({ existence: 'unknown', existenceReason: expect.stringContaining('no fresh presence') as unknown });
    expect(s.observations[0]?.freshness).toBe('stale');
    expect(codes(s)).toEqual(expect.arrayContaining(['identity-existence-unknown', 'evidence-not-fresh']));
  });

  it('a stale absence after a stale presence leaves existence unknown, not evidenced absent', () => {
    const s = snapshotOf([roleObs(OLD, STALE1), absent(STALE2)]);
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'resolved', existence: 'unknown', current: null });
    expect(s.identities[0]?.existenceReason).toContain('only stale absence');
  });

  it('only a fresh absence evidences absence; a stale-only absence of an unseen alias is unknown', () => {
    expect(aliasOfApp(snapshotOf([absent(STALE1)]))).toMatchObject({ resolution: 'absent', identified: null, existence: 'unknown' });
    expect(aliasOfApp(snapshotOf([absent(T0)]))).toMatchObject({ resolution: 'absent', identified: null, existence: 'evidenced-absent' });
  });

  it('a historical (stale) absence before fresh presence does not erase the current entity', () => {
    const s = snapshotOf([absent(STALE1), roleObs(OLD, T0)]);
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'resolved', existence: 'current' });
    expect(aliasOfApp(s)?.current).toContain(OLD);
  });

  it('post-analysis observations never establish current existence', () => {
    const s = snapshotOf([roleObs(OLD, FUTURE)]);
    expect(s.observations[0]?.freshness).toBe('after-analysis-time');
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'resolved', existence: 'unknown', current: null });
  });

  it('a post-analysis absence is not applied to the analysis time', () => {
    const s = snapshotOf([roleObs(OLD, T0), absent(FUTURE)]);
    expect(aliasOfApp(s)).toMatchObject({ existence: 'current' });
  });

  it('a post-analysis incarnation cannot be ordered: identification conflicts, nothing is current', () => {
    const s = snapshotOf([roleObs(OLD, T0), roleObs(NEW, FUTURE)]);
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'conflict', identified: null, existence: 'unknown', current: null });
  });

  it('a recreation ordered only by stale evidence identifies the latest incarnation without making it current', () => {
    const s = snapshotOf([roleObs(OLD, STALE1), absent(STALE2), roleObs(NEW, STALE3)]);
    expect(aliasOfApp(s)).toMatchObject({ resolution: 'recreated', existence: 'unknown', current: null });
    expect(aliasOfApp(s)?.identified).toContain(NEW);
    expect(s.identities.find((i) => i.uniqueId === OLD)?.existence).toBe('superseded');
  });

  describe('recreation with slot evidence attributed by time', () => {
    const s = snapshotOf(
      [
        roleObs(OLD, '2026-11-25T00:00:00Z'),
        inlineSlotObs('old-policy', '2026-11-25T12:00:00Z'),
        absent('2026-11-27T00:00:00Z'),
        inlineSlotObs('gap-policy', '2026-11-28T00:00:00Z'),
        roleObs(NEW, '2026-11-29T00:00:00Z'),
        inlineSlotObs('new-policy', '2026-11-30T00:00:00Z'),
        inlineSlotObs('undated-policy', 'unknown'),
      ],
      { 'p.json': POLICY },
    );

    it('keeps the old incarnation as superseded history and the new one as current', () => {
      expect(aliasOfApp(s)).toMatchObject({ resolution: 'recreated', existence: 'current' });
      expect(s.identities.find((i) => i.uniqueId === OLD)).toMatchObject({ existence: 'superseded', lifecycle: 'superseded-by-recreation' });
    });

    it('attributes a slot observed during the old lifetime to the old incarnation, as history only', () => {
      const [slot] = slotNamed(s, 'old-policy');
      expect(slot?.owner).toContain(OLD);
      // Observed presence is kept; it does not apply now (M1-R1.1).
      expect(slot).toMatchObject({ ownerResolution: 'resolved', ownerExistence: 'superseded', status: 'present', applicability: { state: 'historical' } });
      expect(currentSlotStatus(slot as Snapshot['policySlots'][number])).toBe('unknown');
      expect(slot?.evidence).toHaveLength(1);
    });

    it('attributes a slot observed after the recreation to the current incarnation', () => {
      const [slot] = slotNamed(s, 'new-policy');
      expect(slot?.owner).toContain(NEW);
      expect(slot).toMatchObject({ ownerExistence: 'current', status: 'present', applicability: { state: 'current', reason: null } });
    });

    it('leaves a slot observed between deletion and recreation, or at an unknown time, unresolved', () => {
      expect(slotNamed(s, 'gap-policy')[0]).toMatchObject({ ownerResolution: 'unresolved', ownerExistence: 'unresolved' });
      expect(slotNamed(s, 'undated-policy')[0]).toMatchObject({ ownerResolution: 'unresolved', ownerExistence: 'unresolved' });
    });
  });

  it('a reference pinned to a superseded incarnation resolves to it and is reported as historical', () => {
    const s = snapshotOf(
      [roleObs(OLD, '2026-11-25T00:00:00Z'), absent('2026-11-27T00:00:00Z'), roleObs(NEW, '2026-11-29T00:00:00Z'), inlineSlotObs('pinned', T0, roleOwner('app', A1, OLD))],
      { 'p.json': POLICY },
    );
    const [slot] = slotNamed(s, 'pinned');
    expect(slot?.owner).toContain(OLD);
    expect(slot).toMatchObject({ ownerResolution: 'resolved', ownerExistence: 'superseded', status: 'present', applicability: { state: 'historical' } });
  });

  it('a reference pinned to a never-observed unique id stays unresolved', () => {
    const s = snapshotOf([roleObs(OLD, T0), inlineSlotObs('pinned', T0, roleOwner('app', A1, 'AROAOTHEROTHEROTHER1'))], { 'p.json': POLICY });
    expect(slotNamed(s, 'pinned')[0]).toMatchObject({ ownerResolution: 'unresolved', status: 'present' });
  });

  it('slots of an evidenced-absent owner are history, never current state', () => {
    const s = snapshotOf([roleObs(OLD, '2026-11-25T00:00:00Z'), inlineSlotObs('p', '2026-11-26T00:00:00Z'), absent('2026-11-28T00:00:00Z')], { 'p.json': POLICY });
    expect(slotNamed(s, 'p')[0]).toMatchObject({ ownerExistence: 'evidenced-absent', status: 'present', applicability: { state: 'historical' } });
  });
});

describe('M1-R2 listing completeness contradictions', () => {
  it('a complete listing {a} with a fresh partial listing {a, b} is a material contradiction: no completeness, no absence, no lost item', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a']), listing(['a', 'b'], { truncated: true }), deniedSlot('c')]);
    const [l] = s.listings;
    expect(l).toMatchObject({ completeness: 'unknown', reasons: ['items listed outside a complete listing'] });
    expect(l?.items).toEqual([{ by: 'name', name: 'a' }, { by: 'name', name: 'b' }]);
    expect(l?.parts.map((p) => [p.usable, p.completeness, p.itemCount])).toEqual(
      expect.arrayContaining([
        [true, 'complete', 1],
        [true, 'incomplete', 2],
      ]),
    );
    expect(s.conflicts.find((c) => c.predicate === 'listing.items')?.resolution.state).toBe('unresolved');
    expect(slotNamed(s, 'b')[0]?.status).toBe('present-content-unknown');
    expect(slotNamed(s, 'c')[0]?.status).toBe('unknown');
    expect(s.policySlots.some((p) => p.status === 'known-absent')).toBe(false);
    expect(codes(s)).toEqual(expect.arrayContaining(['listing-incomplete', 'unresolved-conflict']));
  });

  it('conflicting complete listings keep every positive item and justify no absence', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a']), listing(['b'], { source: 'api2' }), deniedSlot('c')]);
    const [l] = s.listings;
    expect(l).toMatchObject({ completeness: 'unknown', reasons: ['conflicting complete listings'], pagination: null });
    expect(l?.items.map((i) => (i.by === 'name' ? i.name : ''))).toEqual(['a', 'b']);
    expect(s.conflicts.find((c) => c.predicate === 'listing.items')?.values.map((v) => v.sources)).toEqual([['api'], ['api2']]);
    expect(slotNamed(s, 'a')[0]?.status).toBe('present-content-unknown');
    expect(slotNamed(s, 'b')[0]?.status).toBe('present-content-unknown');
    expect(slotNamed(s, 'c')[0]?.status).toBe('unknown');
  });

  it('agreeing complete listings stay complete and still justify absence of an unlisted identified slot', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a']), listing(['a'], { source: 'api2' }), deniedSlot('c')]);
    expect(s.listings[0]?.completeness).toBe('complete');
    expect(slotNamed(s, 'c')[0]).toMatchObject({ status: 'known-absent', absenceJustification: { kind: 'complete-listing' } });
  });

  it('partial-only listings union their items and stay incomplete', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a'], { truncated: true }), listing(['b'], { truncated: true }), deniedSlot('c')]);
    expect(s.listings[0]).toMatchObject({ completeness: 'incomplete', reasons: ['truncated'], pagination: null });
    expect(s.listings[0]?.items).toHaveLength(2);
    expect(slotNamed(s, 'c')[0]?.status).toBe('unknown');
  });

  it('stale and post-analysis listings are kept as parts but never contradict or complete a fresh listing', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a']), listing(['a', 'b'], { at: STALE1 }), listing(['a', 'z'], { at: FUTURE })]);
    const [l] = s.listings;
    expect(l).toMatchObject({ completeness: 'complete', items: [{ by: 'name', name: 'a' }] });
    expect(l?.parts.filter((p) => !p.usable).map((p) => p.reasons[0])).toEqual(expect.arrayContaining(['not fresh (stale)', 'not fresh (after-analysis-time)']));
    expect(slotNamed(s, 'b')).toEqual([]);
    expect(s.conflicts).toEqual([]);
  });

  it('a listing with only stale parts has unknown completeness and no items', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing(['a'], { at: STALE1 }), deniedSlot('c')]);
    expect(s.listings[0]).toMatchObject({ completeness: 'unknown', items: [], freshness: 'stale' });
    expect(slotNamed(s, 'c')[0]?.status).toBe('unknown');
  });

  it('a truncated listing with no fetched page is valid and incomplete', () => {
    const s = snapshotOf([roleObs(OLD, T0), listing([], { pages: 0, truncated: true })]);
    expect(s.listings[0]).toMatchObject({ completeness: 'incomplete', reasons: ['no page fetched', 'truncated'] });
  });

  describe('malformed listing metadata and item shapes are input errors', () => {
    const owner = roleOwner('app');
    const listingWith = (slotClass: string, items: unknown[], pagination = { pagesFetched: 1, truncated: false }, listingOwner: unknown = owner): Record<string, unknown> =>
      obs({ subject: { kind: 'slot-listing', owner: listingOwner, slotClass }, content: { pagination, filters: [], partialResults: false, items } });

    it.each([
      ['a complete listing with zero fetched pages', listingWith('identity-inline', [], { pagesFetched: 0, truncated: false }), 'listing-metadata'],
      ['items with zero fetched pages', listingWith('identity-inline', [{ by: 'name', name: 'a' }], { pagesFetched: 0, truncated: true }), 'listing-metadata'],
      ['an item of the wrong form for the class', listingWith('identity-inline', [{ by: 'singleton' }]), 'listing-item'],
      ['repeated items', listingWith('identity-inline', [{ by: 'name', name: 'a' }, { by: 'name', name: 'a' }]), 'listing-item'],
      ['several singleton slots', listingWith('permissions-boundary', [{ by: 'singleton' }, { by: 'singleton' }]), 'listing-item'],
      ['a managed attachment listed by name', listingWith('identity-managed-attachment', [{ by: 'name', name: 'a' }]), 'listing-item'],
      ['a resource policy listed on a principal', listingWith('resource-policy', [{ by: 'singleton' }]), 'owner-kind'],
      ['a trust policy listed on a user', listingWith('trust-policy', [], undefined, { kind: 'principal', principalType: 'user', arn: `arn:aws:iam::${A1}:user/u`, uniqueId: 'unknown' }), 'owner-kind'],
      ['an SCP listing on a principal', listingWith('scp-attachment', []), 'owner-kind'],
      ['a listing owner in another account', listingWith('identity-inline', [], undefined, roleOwner('app', A2)), 'scope-mismatch'],
    ])('%s', (_name, observation, code) => {
      expect(issuesOf([observation])).toContain(code);
    });
  });
});

describe('M1-R3 scope and reference consistency', () => {
  describe('bundle validation', () => {
    it.each([
      ['a role subject with a user ARN', obs({ subject: { kind: 'principal', principalType: 'role', arn: `arn:aws:iam::${A1}:user/u` }, content: { uniqueId: OLD, name: 'u', path: '/' } }), 'subject-kind'],
      ['a managed policy with a role ARN', obs({ subject: { kind: 'managed-policy', arn: role('app') }, content: { policyId: 'ANPAEXAMPLEEXAMPLE01', awsManaged: false, defaultVersionId: 'v1', documentFile: null } }), 'subject-kind'],
      ['a session that is not an STS assumed-role ARN', obs({ service: 'sts', subject: { kind: 'session', sessionArn: role('app') }, content: { roleArn: role('app'), sessionName: 'abc' } }), 'subject-kind'],
      [
        'a session whose role is in another account',
        obs({ service: 'sts', subject: { kind: 'session', sessionArn: `arn:aws:sts::${A1}:assumed-role/app/s1` }, content: { roleArn: role('app', A2), sessionName: 's1' } }),
        'scope-mismatch',
      ],
      ['a slot owner in another account than the request', inlineSlotObs('p', T0, roleOwner('app', A2)), 'scope-mismatch'],
      ['a slot key of the wrong form', obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'trust-policy', slotKey: { by: 'name', name: 'x' } }, content: { documentFile: 'p.json', attachedPolicy: null } }), 'slot-shape'],
      [
        'an SCP slot owned by a principal',
        obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'scp-attachment', slotKey: { by: 'org-policy-id', policyId: 'p-abcdefgh' } }, content: { documentFile: null, attachedPolicy: { by: 'org-policy-id', policyId: 'p-abcdefgh' } } }),
        'owner-kind',
      ],
      [
        'a resource whose ARN region differs from the request region',
        obs({ service: 'sqs', region: 'eu-west-1', subject: { kind: 'resource', resourceType: 'AWS::SQS::Queue', arn: `arn:aws:sqs:us-east-1:${A1}:q` }, content: { region: 'us-east-1', attributes: [], networkAssociations: [] } }),
        'scope-mismatch',
      ],
      ['a document path that leaves the fixture', obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'p' } }, content: { documentFile: '../outside.json', attachedPolicy: null } }), 'document-path'],
      ['an absolute document path', obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'p' } }, content: { documentFile: '/etc/passwd', attachedPolicy: null } }), 'document-path'],
    ])('rejects %s', (_name, observation, code) => {
      expect(issuesOf([observation])).toContain(code);
    });
  });

  describe('normalisation', () => {
    const onlyA1 = config({ scope: { partition: 'aws', accountIds: [A1], regions: ['us-east-1'], evidenceClasses: ['principal'] } });

    it('retains out-of-scope evidence explicitly without letting it influence identities, slots, coverage or blockers', () => {
      const s = snapshotOf(
        [
          roleObs(OLD, T0),
          obs({ account: A2, subject: roleSubject('other', A2), at: STALE1, content: { uniqueId: NEW, name: 'other', path: '/' } }),
          obs({ account: A2, subject: { kind: 'policy-slot', owner: roleOwner('other', A2), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'x' } }, content: { documentFile: 'p.json', attachedPolicy: null } }),
        ],
        { 'p.json': POLICY },
        onlyA1,
      );
      const outside = s.observations.filter((o) => o.scope.state === 'out-of-scope');
      expect(outside).toHaveLength(2);
      expect(outside[0]?.scope.reasons).toEqual([`account ${A2} is outside the declared scope`]);
      expect(s.identities.map((i) => i.accountId)).toEqual([A1]);
      expect(s.aliases.some((a) => a.alias.includes(A2))).toBe(false);
      expect(s.policySlots).toEqual([]);
      expect(s.coverage.some((c) => c.accountId === A2)).toBe(false);
      // The stale out-of-scope observation does not raise an evidence-not-fresh blocker.
      expect(codes(s)).not.toContain('evidence-not-fresh');
      expect(s.scope).toEqual(onlyA1.scope);
    });

    it('marks evidence outside the declared regions or partition as out of scope', () => {
      const queue = obs({ service: 'sqs', region: 'eu-west-1', subject: { kind: 'resource', resourceType: 'AWS::SQS::Queue', arn: `arn:aws:sqs:eu-west-1:${A1}:q` }, content: { region: 'eu-west-1', attributes: [], networkAssociations: [] } });
      const cn = roleObs(OLD, T0) as { request: Record<string, unknown>; subject: Record<string, unknown> };
      const china = { ...cn, observationId: 'cn-1', request: { ...cn.request, partition: 'aws-cn' }, subject: { ...cn.subject, arn: `arn:aws-cn:iam::${A1}:role/app` } };
      const s = snapshotOf([queue, china], {}, onlyA1);
      expect(s.observations.map((o) => o.scope.reasons)).toEqual(
        expect.arrayContaining([['partition aws-cn is outside the declared scope'], ['region eu-west-1 is outside the declared scope']]),
      );
      expect(s.identities).toEqual([]);
    });

    it('checks organization-wide subjects on partition only (the management vantage point is not the scope test)', () => {
      const s = snapshotOf(
        [obs({ service: 'organizations', account: A2, subject: { kind: 'org-policy', policyId: 'p-abcdefgh' }, content: { policyType: 'SERVICE_CONTROL_POLICY', name: 'x', awsManaged: false, documentFile: null } })],
        {},
        onlyA1,
      );
      expect(s.observations[0]?.scope.state).toBe('in-scope');
    });

    it('scopes aliases by kind: a resource owner with a role ARN never resolves to the role', () => {
      const s = snapshotOf(
        [
          roleObs(OLD, T0),
          obs({
            subject: { kind: 'policy-slot', owner: { kind: 'resource', resourceType: 'AWS::IAM::Role', arn: role('app') }, slotClass: 'resource-policy', slotKey: { by: 'singleton' } },
            content: { documentFile: 'p.json', attachedPolicy: null },
          }),
        ],
        { 'p.json': POLICY },
      );
      expect(s.policySlots[0]).toMatchObject({ ownerResolution: 'unresolved', owner: `unresolved:${aliasOf('resource', role('app'))}` });
      expect(s.aliases.map((a) => a.alias)).toEqual([aliasOf('principal', role('app'))]);
    });
  });
});
