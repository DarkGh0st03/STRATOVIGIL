// SPDX-License-Identifier: AGPL-3.0-or-later
/** Imported internet exposure: the contract of the file, what claims say together, and what nobody claimed. */
import { describe, expect, it } from 'vitest';
import { EXPOSURE_LIMITS, ExposureEvidence, ExposureRecord, type Snapshot } from '../../src/domain/index.js';
import { exposureRecord } from '../../src/evidence/index.js';
import { config } from './helpers.js';

const MAX_AGE = 3 * 86_400;
const CONFIG = config({ freshness: { policyVersion: 'test-1', defaultMaxAgeSeconds: 7 * 86_400, perClass: [{ evidenceClass: 'principal', maxAgeSeconds: 86_400 }, { evidenceClass: 'resource', maxAgeSeconds: MAX_AGE }] } });
const AS_OF = Date.parse(CONFIG.analysisAsOf);
const at = (seconds: number): string => new Date(AS_OF + seconds * 1000).toISOString();
const NOW = CONFIG.analysisAsOf;
const REF = { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const;
const bucket = (name: string): string => `arn:aws:s3:::${name}`;

type Claim = readonly [claim: string, observedAt?: string, arn?: string];
const file = (claims: readonly Claim[], over: object = {}): unknown => ({
  schema: 'stratovigil.exposure-evidence/v0.1',
  evidenceId: 'e-1',
  origin: 'synthetic',
  source: { tool: 'some-scanner', toolVersion: '1.0', method: 'active-probe' },
  claims: claims.map(([claim, observedAt = NOW, resourceArn = bucket('one')], i) => ({ claimId: `c-${String(i)}`, resourceArn, claim, observedAt })),
  ...over,
});
const world = (resources: readonly (readonly [arn: string, existence: string, entityType?: string])[] = []): Snapshot => ({ analysisAsOf: NOW, identities: resources.map(([arn, existence, entityType = 'resource']) => ({ arn, existence, entityType })) }) as unknown as Snapshot;
const record = (claims: readonly Claim[], snapshot = world()): ExposureRecord => ExposureRecord.parse(exposureRecord(ExposureEvidence.parse(file(claims)), snapshot, REF, CONFIG));

describe('what the claims about a resource say together', () => {
  const stale = at(-MAX_AGE - 1);
  it.each<[string, readonly Claim[], string]>([
    ['one exposed', [['exposed']], 'reported-exposed'],
    ['two exposed', [['exposed'], ['exposed']], 'reported-exposed'],
    ['one not exposed', [['not-exposed']], 'reported-not-exposed'],
    ['one that determined nothing', [['undetermined']], 'unknown'],
    ['two that exclude each other', [['exposed'], ['not-exposed']], 'conflicting'],
    ['the same with one that determined nothing', [['exposed'], ['undetermined'], ['not-exposed']], 'conflicting'],
    ['exposed and undetermined', [['exposed'], ['undetermined']], 'unknown'],
    ['not exposed and undetermined', [['not-exposed'], ['undetermined']], 'unknown'],
    ['a stale one', [['exposed', stale]], 'unknown'],
    ['one at the last admitted age', [['exposed', at(-MAX_AGE)]], 'reported-exposed'],
    ['one without a time', [['not-exposed', 'unknown']], 'unknown'],
    ['one after the analysis time', [['exposed', at(CONFIG.consistencyWindowSeconds + 1)]], 'unknown'],
    ['a fresh one against a stale one', [['exposed'], ['not-exposed', stale]], 'unknown'],
    ['a fresh one against one without a time', [['not-exposed'], ['exposed', 'unknown']], 'unknown'],
    ['a fresh one against one after the analysis time', [['not-exposed'], ['exposed', at(CONFIG.consistencyWindowSeconds + 1)]], 'unknown'],
    ['a fresh one with a stale one that agrees', [['not-exposed'], ['not-exposed', stale]], 'reported-not-exposed'],
    ['a fresh one with a stale one that determined nothing', [['exposed'], ['undetermined', stale]], 'reported-exposed'],
  ])('%s', (_name, claims, state) => {
    const [resource, ...others] = record(claims).resources;
    expect([resource?.state, resource?.claims.length, others]).toEqual([state, claims.length, []]);
  });

  it('is kept by resource and in one order, whatever the order of the file', () => {
    const claims: readonly Claim[] = [['exposed', NOW, bucket('b')], ['not-exposed', NOW, bucket('a')], ['exposed', stale, bucket('b')]];
    const one = record(claims);
    expect(one.resources.map((r) => [r.resourceArn, r.state, r.claims.map((c) => [c.claimId, c.freshness])])).toEqual([
      [bucket('a'), 'reported-not-exposed', [['c-1', 'fresh']]],
      [bucket('b'), 'reported-exposed', [['c-0', 'fresh'], ['c-2', 'stale']]],
    ]);
    const evidence = ExposureEvidence.parse(file(claims));
    expect(exposureRecord({ ...evidence, claims: [...evidence.claims].reverse() }, world(), REF, CONFIG)).toEqual(one);
  });
});

describe('coverage', () => {
  it('counts the resources of the snapshot and calls none unexposed for want of a claim', () => {
    const r = record([['exposed', NOW, bucket('a')], ['exposed', NOW, bucket('gone')], ['exposed', NOW, bucket('elsewhere')], ['exposed', NOW, bucket('a-role')]], world([[bucket('a'), 'current'], [bucket('b'), 'unknown'], [bucket('c'), 'current'], [bucket('c'), 'unknown'], [bucket('gone'), 'evidenced-absent'], [bucket('old'), 'superseded'], [bucket('a-role'), 'current', 'role']]));
    expect(r.resources.map((x) => [x.resourceArn, x.inSnapshot])).toEqual([[bucket('a'), true], [bucket('a-role'), true], [bucket('elsewhere'), false], [bucket('gone'), false]]);
    expect(r.coverage).toEqual({ snapshotResources: 3, withClaim: 1, withoutClaim: 2, listed: [bucket('b'), bucket('c')] });
    expect(r.validation).toBe('not-validated-by-stratovigil');
  });

  it('lists up to its bound and counts all', () => {
    const many = Array.from({ length: EXPOSURE_LIMITS.maxListed + 3 }, (_, i) => bucket(`b${String(i).padStart(4, '0')}`));
    const { coverage } = record([], world(many.reverse().map((arn) => [arn, 'current'] as const)));
    expect([coverage.withoutClaim, coverage.listed.length, coverage.listed[0]]).toEqual([many.length, EXPOSURE_LIMITS.maxListed, bucket('b0000')]);
  });
});

describe('the file', () => {
  const claim = { claimId: 'c', resourceArn: bucket('one'), claim: 'exposed', observedAt: NOW };
  const source = { tool: 'some-scanner', toolVersion: '1.0', method: 'manual' };
  it.each<[string, object]>([
    ['another schema', { schema: 'stratovigil.exposure-evidence/v0.2' }],
    ['an origin that is not synthetic', { origin: 'aws' }],
    ['an unknown member', { note: 'x' }],
    ['a claim with an address', { claims: [{ ...claim, address: '192.0.2.1' }] }],
    ['a claim of another kind', { claims: [{ ...claim, claim: 'reachable' }] }],
    ['a claim without a time', { claims: [{ ...claim, observedAt: undefined }] }],
    ['a claim id used twice', { claims: [claim, { ...claim, resourceArn: bucket('two') }] }],
    ['a pattern in place of a resource', { claims: [{ ...claim, resourceArn: bucket('*') }] }],
    ['a pattern of one character', { claims: [{ ...claim, resourceArn: bucket('on?') }] }],
    ['a name that is no ARN', { claims: [{ ...claim, resourceArn: 'bucket-one' }] }],
    ['a method that is not listed', { source: { ...source, method: 'verified' } }],
    ['markup in the name of the tool', { source: { ...source, tool: 'a<script>' } }],
    ['a control character in it', { source: { ...source, tool: 'a\u001b[31m' } }],
    ['a line break at its end', { source: { ...source, tool: 'a\n' } }],
    ['an address in its version', { source: { ...source, toolVersion: 'https://example.invalid/1' } }],
    ['a name that is too long', { source: { ...source, tool: 'a'.repeat(65) } }],
    ['the name of the product', { source: { ...source, tool: 'StratoVigil verified' } }],
    ['the name of the product in the version', { source: { ...source, toolVersion: '1 by strato-vigil' } }],
    ['the name of the product in its id', { evidenceId: 'validated-by-stratovigil' }],
    ['a name that is empty', { source: { ...source, tool: '' } }],
    ['more claims than the bound', { claims: Array.from({ length: EXPOSURE_LIMITS.maxClaims + 1 }, (_, i) => ({ ...claim, claimId: `c${String(i)}` })) }],
  ])('is refused with %s', (_name, over) => {
    expect(ExposureEvidence.safeParse(file([['exposed']])).success).toBe(true);
    expect(ExposureEvidence.safeParse(file([['exposed']], over)).success).toBe(false);
  });

  it('may hold as many claims as the bound', () => {
    expect(ExposureEvidence.safeParse(file([], { claims: Array.from({ length: EXPOSURE_LIMITS.maxClaims }, (_, i) => ({ ...claim, claimId: `c${String(i)}` })) })).success).toBe(true);
  });
});
