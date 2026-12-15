// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Normalisation (M1c): acquisition status, missing/partial/stale/conflicting
 * evidence, P3/P4 prerequisites, identities, P6 documents, input errors.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { normalize, validateBundle } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import {
  A1,
  A2,
  AS_OF,
  ORG,
  ROOT,
  T0,
  accountId,
  aliasOf,
  bundle,
  config,
  dispositions,
  effective,
  obs,
  role,
  roleOwner,
  roleSubject,
  snapshotOf,
  toJson,
} from './helpers.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ERR10 = ((): string => {
  const vectors = JSON.parse(readFileSync(path.join(root, 'test/conformance/vectors/iam-conformance-vectors.v0.1.json'), 'utf8')) as {
    vectors: { id: string; policies: { identity: { documentRaw: string }[] } }[];
  };
  return vectors.vectors.find((v) => v.id === 'ERR-10')?.policies.identity[0]?.documentRaw ?? '';
})();
const POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';

const inlineSlot = (name: string, owner = roleOwner('app')): Record<string, unknown> => ({
  kind: 'policy-slot',
  owner,
  slotClass: 'identity-inline',
  slotKey: { by: 'name', name },
});
const inlineListing = (owner = roleOwner('app')): Record<string, unknown> => ({ kind: 'slot-listing', owner, slotClass: 'identity-inline' });
const listingContent = (items: string[], truncated: boolean | 'unknown' = false, partialResults: boolean | 'unknown' = false): Record<string, unknown> => ({
  pagination: { pagesFetched: 1, truncated },
  filters: [],
  partialResults,
  items: items.map((name) => ({ by: 'name', name })),
});
const roleObs = (name = 'app', uniqueId = 'AROAEXAMPLEEXAMPLE01', at = T0): Record<string, unknown> =>
  obs({ subject: roleSubject(name), at, content: { uniqueId, name, path: '/' } });

function slot(snapshot: ReturnType<typeof snapshotOf>, name: string): ReturnType<typeof snapshotOf>['policySlots'][number] | undefined {
  return snapshot.policySlots.find((s) => s.slotKey.by === 'name' && s.slotKey.name === name);
}

describe('acquisition status (FR08)', () => {
  it('maps a collection AccessDenied to access-denied: a coverage gap, never an IAM deny or an empty policy', () => {
    const s = snapshotOf([roleObs(), obs({ subject: inlineSlot('p'), outcome: 'access-denied', code: 'AccessDenied' })]);
    const observation = s.observations.find((o) => o.evidenceClass === 'identity-inline');
    expect(observation?.status).toBe('access-denied');
    expect(observation?.reason).toContain('not an IAM authorisation result');
    expect(slot(s, 'p')).toMatchObject({ status: 'unknown', absenceJustification: null });
    expect(s.blockers.map((b) => b.code)).toContain('collection-access-denied');
  });

  it('maps an emulator gap to error even when the transport says AccessDenied or success', () => {
    for (const outcome of ['access-denied', 'success']) {
      const s = snapshotOf([
        roleObs(),
        obs({
          source: 'emu',
          operation: 'ListRolePolicies',
          subject: inlineListing(),
          outcome,
          code: outcome === 'success' ? null : 'AccessDenied',
          content: outcome === 'success' ? listingContent([]) : null,
        }),
      ]);
      const observation = s.observations.find((o) => o.evidenceClass === 'slot-listing');
      expect(observation?.status, outcome).toBe('error');
      expect(observation?.reason, outcome).toMatch(/^emulator-gap/);
      expect(s.listings[0]?.completeness, outcome).toBe('unknown');
      expect(s.blockers.map((b) => b.code), outcome).toContain('emulator-gap');
    }
  });

  it('distinguishes not-attempted, throttled and errors', () => {
    const s = snapshotOf([
      obs({ subject: roleSubject('a'), outcome: 'not-attempted' }),
      obs({ subject: roleSubject('b'), outcome: 'throttled' }),
      obs({ subject: roleSubject('c'), outcome: 'error' }),
    ]);
    expect(s.observations.map((o) => o.status)).toEqual(['not-attempted', 'error', 'error']);
    expect(s.identities).toEqual([]);
  });
});

describe('missing, empty, null, absent and unknown stay distinct (FR09)', () => {
  it('keeps resource attribute states apart; an unmentioned attribute is not asserted', () => {
    const arn = 'arn:aws:s3:::bucket-a';
    const s = snapshotOf([
      obs({
        service: 's3',
        subject: { kind: 'resource', resourceType: 's3-bucket', arn },
        content: {
          region: 'us-east-1',
          attributes: [
            { name: 'empty', state: 'present', value: '' },
            { name: 'nullish', state: 'present', value: null },
            { name: 'hidden', state: 'present-unknown-value' },
            { name: 'gone', state: 'absent' },
          ],
          networkAssociations: [],
        },
      }),
    ]);
    const value = (name: string): unknown => effective(s, 'aws:aws:', `resource.attr.${name}`)?.value;
    expect(value('empty')).toEqual({ state: 'present', value: '' });
    expect(value('nullish')).toEqual({ state: 'present', value: null });
    expect(value('hidden')).toEqual({ state: 'present-unknown-value' });
    expect(value('gone')).toEqual({ state: 'known-absent', justification: 'absent in the response' });
    expect(value('missing')).toBeUndefined();
  });

  it('an incomplete listing never makes an unlisted slot absent', () => {
    for (const [truncated, partial] of [[true, false], ['unknown', false], [false, true], [false, 'unknown']] as const) {
      const s = snapshotOf([
        roleObs(),
        obs({ operation: 'ListRolePolicies', subject: inlineListing(), content: listingContent(['a'], truncated, partial) }),
        obs({ subject: inlineSlot('b'), outcome: 'access-denied' }),
      ]);
      expect(s.listings[0]?.completeness).not.toBe('complete');
      expect(slot(s, 'b')?.status).toBe('unknown');
      expect(slot(s, 'a')?.status).toBe('present-content-unknown');
    }
  });

  it('a filtered listing is incomplete', () => {
    const s = snapshotOf([
      roleObs(),
      obs({ subject: inlineListing(), content: { ...listingContent(['a']), filters: [{ name: 'PathPrefix', value: '/x/' }] } }),
    ]);
    expect(s.listings[0]).toMatchObject({ completeness: 'incomplete', reasons: ['filtered'] });
  });

  it('a complete listing justifies absence of an unlisted, identified slot', () => {
    const s = snapshotOf([
      roleObs(),
      obs({ id: 'list-1', subject: inlineListing(), content: listingContent(['a']) }),
      obs({ subject: inlineSlot('b'), outcome: 'access-denied' }),
    ]);
    expect(slot(s, 'b')).toMatchObject({ status: 'known-absent', absenceJustification: { kind: 'complete-listing', evidence: ['list-1'] } });
  });

  it('a not-found response for an identified slot is evidenced absence', () => {
    const s = snapshotOf([roleObs(), obs({ id: 'nf', subject: inlineSlot('x'), outcome: 'not-found', code: 'NoSuchEntity' })]);
    expect(slot(s, 'x')).toMatchObject({ status: 'known-absent', absenceJustification: { kind: 'not-found-response', evidence: ['nf'] } });
    expect(s.observations.find((o) => o.observationId === 'nf')?.status).toBe('evidenced-absent');
  });

  it('a slot present per observation but missing from a complete listing is a conflict, not a choice', () => {
    const s = snapshotOf(
      [roleObs(), obs({ subject: inlineListing(), content: listingContent([]) }), obs({ subject: inlineSlot('p'), content: { documentFile: 'p.json', attachedPolicy: null } })],
      { 'p.json': POLICY },
    );
    // M1-R2.1: the direct observation contradicts the listing, which loses its completeness; the slot stays observed present.
    expect(slot(s, 'p')?.status).toBe('present');
    expect(s.listings[0]?.completeness).toBe('unknown');
    expect(s.conflicts.find((c) => c.predicate === 'listing.completeness')?.resolution.state).toBe('unresolved');
  });
});

describe('freshness against the explicit analysis time', () => {
  it('stale and time-unknown evidence is kept but not current', () => {
    const s = snapshotOf([
      obs({ subject: { kind: 'account', accountId: A1 }, at: '2026-01-01T00:00:00Z', content: { displayName: 'x' } }),
      obs({ subject: { kind: 'account', accountId: A2 }, account: A2, at: 'unknown', content: { displayName: 'y' } }),
    ]);
    expect(effective(s, accountId(s, A1), 'account.displayName')).toMatchObject({ basis: 'not-fresh', value: { state: 'unknown-presence' } });
    expect(effective(s, accountId(s, A2), 'account.displayName')).toMatchObject({ basis: 'not-fresh' });
    expect(s.observations.map((o) => o.freshness).sort()).toEqual(['stale', 'time-unknown']);
    expect(s.assertions.filter((a) => a.predicate === 'account.displayName')).toHaveLength(2);
  });

  it('evidence after the analysis time beyond the consistency window is not current', () => {
    const s = snapshotOf([obs({ subject: { kind: 'account', accountId: A1 }, at: '2026-12-01T00:10:00Z', content: { displayName: 'x' } })]);
    expect(s.observations[0]?.freshness).toBe('after-analysis-time');
    const within = snapshotOf([obs({ subject: { kind: 'account', accountId: A1 }, at: '2026-12-01T00:04:00Z', content: { displayName: 'x' } })]);
    expect(within.observations[0]?.freshness).toBe('fresh');
  });

  it('uses the per-class freshness policy', () => {
    const cfg = config({ freshness: { policyVersion: 'p', defaultMaxAgeSeconds: 7 * 86_400, perClass: [{ evidenceClass: 'principal', maxAgeSeconds: 3600 }] } });
    const s = snapshotOf([roleObs()], {}, cfg);
    expect(s.observations[0]?.freshness).toBe('stale');
  });

  it('a stale slot observation leaves the slot unknown', () => {
    const s = snapshotOf([roleObs(), obs({ subject: inlineSlot('p'), at: '2025-01-01T00:00:00Z', content: { documentFile: 'p.json', attachedPolicy: null } })], { 'p.json': POLICY });
    expect(slot(s, 'p')?.status).toBe('unknown');
  });
});

describe('conflicts and source precedence', () => {
  const policyArn = `arn:aws:iam::${A1}:policy/shared`;
  const managed = (source: string, awsManaged: boolean): Record<string, unknown> =>
    obs({
      source,
      subject: { kind: 'managed-policy', arn: policyArn },
      content: { policyId: 'ANPAEXAMPLEEXAMPLE01', awsManaged, defaultVersionId: 'v1', documentFile: null },
    });

  it('preserves an unresolved conflict and makes the value unknown', () => {
    const s = snapshotOf([managed('api', false), managed('api2', true)]);
    expect(effective(s, 'aws:aws:', 'iam.awsManaged')).toMatchObject({ basis: 'conflict-unresolved', value: { state: 'unknown-presence' } });
    expect(s.conflicts.find((c) => c.predicate === 'iam.awsManaged')?.resolution.state).toBe('unresolved');
    expect(s.blockers.map((b) => b.code)).toContain('unresolved-conflict');
  });

  it('applies a declared precedence and still records the conflict', () => {
    const s = snapshotOf([managed('api', false), managed('api2', true)], {}, config({ sourcePrecedence: ['api2', 'api'] }));
    expect(effective(s, 'aws:aws:', 'iam.awsManaged')).toMatchObject({ basis: 'precedence', value: { state: 'present', value: true } });
    expect(s.conflicts.find((c) => c.predicate === 'iam.awsManaged')?.resolution).toEqual({ state: 'precedence', winningSource: 'api2' });
  });

  it('agreeing sources are not a conflict', () => {
    const s = snapshotOf([managed('api', true), managed('api2', true)]);
    expect(s.conflicts).toEqual([]);
    expect(effective(s, 'aws:aws:', 'iam.awsManaged')?.basis).toBe('agreeing');
  });
});

describe('P3/P4 evidence prerequisites', () => {
  const org = (management: string): Record<string, unknown> =>
    obs({
      service: 'organizations',
      account: null,
      subject: { kind: 'organization', organizationId: ORG },
      content: {
        managementAccountId: management,
        rootId: ROOT,
        policyTypes: { listing: 'complete', entries: [{ policyType: 'SERVICE_CONTROL_POLICY', status: 'ENABLED' }] },
      },
    });
  const member = (account: string): Record<string, unknown> =>
    obs({ service: 'organizations', account, subject: { kind: 'account-membership', accountId: account }, content: { state: 'member', organizationId: ORG, parentId: ROOT } });
  const named = (account: string, name: string): Record<string, unknown> =>
    obs({ account, subject: { kind: 'account', accountId: account }, content: { displayName: name } });
  const accountRole = (s: ReturnType<typeof snapshotOf>, account: string): unknown => effective(s, accountId(s, account), 'org.accountRole')?.value;

  it('never infers the management account from a display name', () => {
    const s = snapshotOf([named(A1, 'management'), named(A2, 'Management Account')]);
    expect(accountRole(s, A1)).toEqual({ state: 'unknown-presence', reason: 'organization membership not evidenced' });
    expect(accountRole(s, A2)).toMatchObject({ state: 'unknown-presence' });
  });

  it('derives management and member roles from membership and the organization record', () => {
    const s = snapshotOf([org(A1), member(A1), member(A2)]);
    expect(accountRole(s, A1)).toEqual({ state: 'present', value: 'management' });
    expect(accountRole(s, A2)).toEqual({ state: 'present', value: 'member' });
    const derived = s.assertions.find((a) => a.predicate === 'org.accountRole' && a.subject === accountId(s, A1));
    expect(derived?.origin).toBe('derived');
    expect(derived?.evidence.length).toBeGreaterThan(1);
  });

  it('keeps the role unknown when the management account is unknown or membership is denied', () => {
    const s = snapshotOf([org('unknown'), member(A1), obs({ service: 'organizations', account: A2, subject: { kind: 'account-membership', accountId: A2 }, outcome: 'access-denied' })]);
    expect(accountRole(s, A1)).toMatchObject({ state: 'unknown-presence', reason: 'management account of the organization not evidenced' });
    // A denied membership request creates no account identity and no role.
    expect(accountId(s, A2)).toBe('');
    expect(s.assertions.some((a) => a.subject.includes(A2))).toBe(false);
  });

  it('records standalone accounts only from evidence of non-membership', () => {
    const s = snapshotOf([obs({ service: 'organizations', subject: { kind: 'account-membership', accountId: A1 }, content: { state: 'not-member' } })]);
    expect(accountRole(s, A1)).toEqual({ state: 'present', value: 'standalone' });
  });

  it('policy type state: listed, absent from a complete listing, unknown from an incomplete one', () => {
    const s = snapshotOf([org(A1)]);
    expect(effective(s, 'aws:aws:-:-:organization', 'org.policyType.SERVICE_CONTROL_POLICY')?.value).toEqual({ state: 'present', value: 'ENABLED' });
    expect(effective(s, 'aws:aws:-:-:organization', 'org.policyType.RESOURCE_CONTROL_POLICY')?.value.state).toBe('known-absent');
    const partial = snapshotOf([
      obs({ service: 'organizations', account: null, subject: { kind: 'organization', organizationId: ORG }, content: { managementAccountId: A1, rootId: ROOT, policyTypes: { listing: 'incomplete', entries: [] } } }),
    ]);
    expect(effective(partial, 'aws:aws:-:-:organization', 'org.policyType.RESOURCE_CONTROL_POLICY')?.value.state).toBe('unknown-presence');
  });

  it('identifies Organizations policies by id: same name, different id gives two identities with their own AWS-managed flag', () => {
    const orgPolicy = (policyId: string, awsManaged: boolean | 'unknown'): Record<string, unknown> =>
      obs({ service: 'organizations', account: null, subject: { kind: 'org-policy', policyId }, content: { policyType: 'RESOURCE_CONTROL_POLICY', name: 'RCPFullAWSAccess', awsManaged, documentFile: null } });
    const s = snapshotOf([orgPolicy('p-FullAWSAccess', true), orgPolicy('p-customrcp', false), orgPolicy('p-unknownrcp', 'unknown')]);
    const policies = s.identities.filter((i) => i.entityType === 'org-policy');
    expect(policies.map((p) => p.nativeId)).toEqual(['p-FullAWSAccess', 'p-customrcp', 'p-unknownrcp']);
    expect(effective(s, policies[1]?.identityId ?? '', 'org.awsManaged')?.value).toEqual({ state: 'present', value: false });
    expect(effective(s, policies[2]?.identityId ?? '', 'org.awsManaged')?.value).toEqual({ state: 'present-unknown-value' });
    expect(s.conflicts).toEqual([]);
  });
});

describe('identities (FR05, ST02 subset)', () => {
  const absent = (at: string): Record<string, unknown> => obs({ subject: roleSubject('app'), outcome: 'not-found', code: 'NoSuchEntity', at });

  it('orders a recreation only with deletion evidence between incarnations', () => {
    const s = snapshotOf([
      roleObs('app', 'AROAOLDOLDOLDOLDOLD1', '2026-11-28T00:00:00Z'),
      absent('2026-11-29T00:00:00Z'),
      roleObs('app', 'AROANEWNEWNEWNEWNEW1', '2026-11-30T00:00:00Z'),
    ]);
    const alias = s.aliases.find((a) => a.alias === aliasOf('principal', role('app')));
    expect(alias?.resolution).toBe('recreated');
    expect(alias?.existence).toBe('current');
    expect(alias?.identified).toContain('AROANEWNEWNEWNEWNEW1');
    expect(alias?.current).toContain('AROANEWNEWNEWNEWNEW1');
    const old = s.identities.find((i) => i.uniqueId === 'AROAOLDOLDOLDOLDOLD1');
    expect(old).toMatchObject({ lifecycle: 'superseded-by-recreation', existence: 'superseded' });
    expect(s.identities.find((i) => i.uniqueId === 'AROANEWNEWNEWNEWNEW1')?.existence).toBe('current');
  });

  it('different unique ids without deletion evidence are a conflict; slots owned by the ARN stay unresolved', () => {
    const s = snapshotOf(
      [roleObs('app', 'AROAOLDOLDOLDOLDOLD1'), roleObs('app', 'AROANEWNEWNEWNEWNEW1'), obs({ subject: inlineSlot('p'), content: { documentFile: 'p.json', attachedPolicy: null } })],
      { 'p.json': POLICY },
    );
    expect(s.aliases.find((a) => a.alias === aliasOf('principal', role('app')))).toMatchObject({ resolution: 'conflict', current: null });
    expect(slot(s, 'p')).toMatchObject({ ownerResolution: 'unresolved', ownerExistence: 'unresolved', owner: `unresolved:${aliasOf('principal', role('app'))}` });
    expect(s.blockers.map((b) => b.code)).toContain('identity-unresolved');
  });

  it('a pinned unique id resolves the owner even when the ARN is ambiguous', () => {
    const s = snapshotOf(
      [roleObs('app', 'AROAOLDOLDOLDOLDOLD1'), roleObs('app', 'AROANEWNEWNEWNEWNEW1'), obs({ subject: inlineSlot('p', roleOwner('app', A1, 'AROANEWNEWNEWNEWNEW1')), content: { documentFile: 'p.json', attachedPolicy: null } })],
      { 'p.json': POLICY },
    );
    expect(slot(s, 'p')?.ownerResolution).toBe('resolved');
    expect(slot(s, 'p')?.owner).toContain('AROANEWNEWNEWNEWNEW1');
  });

  it('an observation without unique id is never merged: the ARN becomes ambiguous', () => {
    const s = snapshotOf([roleObs('app', 'AROAOLDOLDOLDOLDOLD1'), roleObs('app', 'unknown')]);
    expect(s.identities.filter((i) => i.arn === role('app'))).toHaveLength(2);
    expect(s.aliases.find((a) => a.alias === aliasOf('principal', role('app')))?.resolution).toBe('ambiguous');
  });

  it('fresh deletion after the last observation: historically identified, evidenced absent now', () => {
    const s = snapshotOf([roleObs('app', 'AROAOLDOLDOLDOLDOLD1', '2026-11-28T00:00:00Z'), absent('2026-11-29T00:00:00Z')]);
    const alias = s.aliases.find((a) => a.alias === aliasOf('principal', role('app')));
    expect(alias).toMatchObject({ resolution: 'resolved', existence: 'evidenced-absent', current: null });
    expect(alias?.identified).toContain('AROAOLDOLDOLDOLDOLD1');
    expect(s.identities[0]).toMatchObject({ existence: 'evidenced-absent', lifecycle: 'observed' });
  });

  it('presence with an unknown time cannot be ordered against an absence: existence unknown', () => {
    const s = snapshotOf([roleObs('app', 'AROAOLDOLDOLDOLDOLD1', 'unknown'), absent('2026-11-29T00:00:00Z')]);
    const alias = s.aliases.find((a) => a.alias === aliasOf('principal', role('app')));
    expect(alias).toMatchObject({ resolution: 'resolved', existence: 'unknown', current: null });
    expect(s.blockers.map((b) => b.code)).toContain('identity-existence-unknown');
  });

  it('identities are scoped by partition, account and type', () => {
    const s = snapshotOf([roleObs(), obs({ account: A2, subject: roleSubject('app', A2), content: { uniqueId: 'AROAEXAMPLEEXAMPLE02', name: 'app', path: '/' } })]);
    expect(s.identities.map((i) => i.identityId)).toEqual([
      `aws:aws:${A1}:-:role:${role('app')}#AROAEXAMPLEEXAMPLE01`,
      `aws:aws:${A2}:-:role:${role('app', A2)}#AROAEXAMPLEEXAMPLE02`,
    ]);
  });
});

describe('policy documents (P6)', () => {
  it('retains rejected ERR-10 bytes with the reason, never as normalised content', () => {
    const s = snapshotOf([roleObs(), obs({ subject: inlineSlot('dup'), content: { documentFile: 'dup.json', attachedPolicy: null } })], { 'dup.json': ERR10 });
    const dup = slot(s, 'dup');
    expect(dup?.status).toBe('present-content-unknown');
    expect(dup?.content).toMatchObject({ state: 'document', document: { state: 'rejected', category: 'duplicate-key', code: 'duplicate-key', pointer: '/Statement/0' } });
    expect(dup?.reason).toBe('document rejected: duplicate-key');
    expect(s.blockers.map((b) => b.code)).toContain('rejected-document');
  });

  it('records an oversized document as not retained', () => {
    const big = new Uint8Array(300_000).fill(0x20);
    const s = snapshotOf([roleObs(), obs({ subject: inlineSlot('big'), content: { documentFile: 'big.json', attachedPolicy: null } })], { 'big.json': big });
    expect(slot(s, 'big')?.content).toMatchObject({ document: { state: 'not-retained', reason: 'over-retention-bound', observedSize: 300_000 } });
    expect(slot(s, 'big')?.status).toBe('present-content-unknown');
  });

  it('keeps __proto__ and constructor policy members as content without pollution', () => {
    const doc = '{"Version":"2012-10-17","__proto__":{"x":1},"constructor":{"prototype":{"x":1}},"Statement":[]}';
    const s = snapshotOf([roleObs(), obs({ subject: inlineSlot('p'), content: { documentFile: 'p.json', attachedPolicy: null } })], { 'p.json': doc });
    expect(slot(s, 'p')?.status).toBe('present');
    expect(Object.prototype).not.toHaveProperty('x');
  });
});

describe('input errors (whole bundle rejected, no snapshot)', () => {
  const reject = (observations: Record<string, unknown>[]): string[] => {
    const result = validateBundle(toJson(bundle(observations)));
    expect(result.ok).toBe(false);
    return result.ok ? [] : result.issues.map((i) => i.code);
  };

  it.each([
    ['content on a failed observation', [obs({ subject: roleSubject('a'), outcome: 'access-denied', content: { uniqueId: 'unknown', name: 'a', path: '/' } })], 'content-forbidden'],
    ['missing content on success', [obs({ subject: roleSubject('a') })], 'content-required'],
    ['unknown source', [obs({ source: 'ghost', subject: roleSubject('a'), outcome: 'error' })], 'unknown-source'],
    ['duplicate observation ids', [obs({ id: 'x', subject: roleSubject('a'), outcome: 'error' }), obs({ id: 'x', subject: roleSubject('b'), outcome: 'error' })], 'duplicate-id'],
    ['account mismatch', [obs({ account: A2, subject: roleSubject('a'), outcome: 'error' })], 'scope-mismatch'],
    ['inline slot without document', [obs({ subject: inlineSlot('a'), content: { documentFile: null, attachedPolicy: null } })], 'slot-shape'],
    ['trust slot keyed by name', [obs({ subject: { kind: 'policy-slot', owner: roleOwner('a'), slotClass: 'trust-policy', slotKey: { by: 'name', name: 'x' } }, outcome: 'error' })], 'slot-shape'],
    ['wrong content kind', [obs({ subject: roleSubject('a'), content: { displayName: 'x' } })], 'schema'],
  ])('%s', (_name, observations, code) => {
    expect(reject(observations)).toContain(code);
  });

  it('rejects __proto__ smuggled into observation content', () => {
    const o = obs({ subject: roleSubject('a'), content: { uniqueId: 'unknown', name: 'a', path: '/' } });
    const text = JSON.stringify(bundle([o])).replace('"uniqueId"', '"__proto__":{"admin":true},"uniqueId"');
    const decoded = toJson(JSON.parse(text));
    expect(validateBundle(decoded).ok).toBe(false);
    expect(Object.prototype).not.toHaveProperty('admin');
  });
});

describe('determinism', () => {
  const fixed = [
    roleObs(),
    obs({ id: 'l', subject: inlineListing(), content: listingContent(['a', 'b']) }),
    obs({ id: 's', subject: inlineSlot('a'), content: { documentFile: 'a.json', attachedPolicy: null } }),
    obs({ id: 'm', service: 'organizations', subject: { kind: 'account-membership', accountId: A1 }, content: { state: 'not-member' } }),
  ];
  const observations = (): Record<string, unknown>[] => structuredClone(fixed);

  it('replays to identical canonical bytes', () => {
    const a = canonicalDigest(snapshotOf(observations(), { 'a.json': POLICY }));
    const b = canonicalDigest(snapshotOf(observations(), { 'a.json': POLICY }));
    expect(a).toEqual(b);
  });

  it('does not depend on observation order (apart from raw pointers)', () => {
    const forward = snapshotOf(observations(), { 'a.json': POLICY });
    const reversed = snapshotOf(observations().reverse(), { 'a.json': POLICY });
    for (const key of ['identities', 'aliases', 'assertions', 'effective', 'policySlots', 'listings', 'conflicts', 'blockers'] as const) {
      expect(canonicalDigest(reversed[key]), key).toEqual(canonicalDigest(forward[key]));
    }
  });

  it('the analysis time is configuration, never the clock', () => {
    const s = snapshotOf(observations(), { 'a.json': POLICY });
    expect(s.analysisAsOf).toBe(AS_OF);
    const later = snapshotOf(observations(), { 'a.json': POLICY }, config({ analysisAsOf: '2027-06-01T00:00:00Z' }));
    expect(later.observations.every((o) => o.freshness === 'stale')).toBe(true);
  });

  it('normalize does not mutate its inputs', () => {
    const validated = validateBundle(toJson(bundle(observations())));
    if (!validated.ok) throw new Error('invalid');
    const before = canonicalDigest(validated.value.bundle);
    normalize({ validated: validated.value, bundleRaw: { kind: 'raw', sha256: 'b'.repeat(64), size: 1 }, config: config(), semanticConfigDigest: 'c'.repeat(64), documents: dispositions({ 'a.json': POLICY }) });
    expect(canonicalDigest(validated.value.bundle)).toEqual(before);
  });
});

describe('coverage', () => {
  it('declares a gap for every declared scope cell without an observation', () => {
    const s = snapshotOf([roleObs()], {}, config({ scope: { partition: 'aws', accountIds: [A1, A2], regions: ['us-east-1'], evidenceClasses: ['principal', 'scp-attachment', 'resource'] } }));
    const gaps = s.coverage.filter((c) => c.selector === '*').map((c) => `${c.evidenceClass}:${c.accountId ?? ''}:${c.region ?? '-'}`);
    expect(gaps.sort()).toEqual([`principal:${A2}:-`, `resource:${A1}:us-east-1`, `resource:${A2}:us-east-1`, `scp-attachment:${A1}:-`, `scp-attachment:${A2}:-`]);
    expect(s.coverage.find((c) => c.evidenceClass === 'principal' && c.accountId === A1)?.status).toBe('ok');
  });
});
