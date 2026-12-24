// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `s3:GetObject` on an object of a bucket: the policies of the caller, the
 * policy of the bucket and the declaration of who owns the object. By the
 * engine and by the verifier; synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import { RequestSpec, type ScopedIdentity } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { keyApplicability } from '../../src/transitions/index.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { policySet } from '../../src/verification/reconstruct.js';
import { MEMBER, MEMBER2, ORG_ID, type PrincipalSpec, type ResourceSpec } from '../validation/world.js';
import { CALLER, SESSION, asSession, assumed, doc, environment, inOrganization, supplied, type Case } from './request-world.js';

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

const GET = 's3:GetObject';
const BUCKET = 'arn:aws:s3:::data-1';
const OBJECT = `${BUCKET}/reports/a.txt`;
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const OWNED = { state: 'bucket-owner', assumptionId: 'owned' } as const;
const ENFORCED = { state: 'bucket-owner-enforced', assumptionId: 'no-acls' } as const;
const on = (Effect: 'Allow' | 'Deny', Condition?: object, extra: object = {}): object => ({ Effect, Action: GET, Resource: `${BUCKET}/*`, ...(Condition === undefined ? {} : { Condition }), ...extra });
const says = (Effect: 'Allow' | 'Deny', Principal: unknown, Condition?: object): object => on(Effect, Condition, { Principal });
const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
const NOTHING = doc({ Effect: 'Allow', Action: 'iam:GetRole', Resource: '*' });

interface Setting {
  readonly own?: object;
  readonly bucket?: object | null | 'unknown';
  readonly owner?: RequestSpec['objectOwner'] | null;
  readonly boundary?: object;
  readonly session?: boolean;
  readonly spec?: Case['spec'];
  readonly domains?: Case['domains'];
  readonly world?: Case['world'];
  readonly account?: string;
}
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const account = s.account ?? MEMBER;
  const principals: PrincipalSpec[] = [{ arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: ROOT, Action: 'sts:AssumeRole' }), inline: { own: s.own ?? doc(on('Allow')) }, boundary: s.boundary === undefined ? null : LIMIT }];
  const resources: ResourceSpec[] = [{ arn: BUCKET, type: 'bucket', account, region: null, policy: s.bucket ?? null }];
  return {
    ...(s.domains === undefined ? {} : { domains: s.domains }),
    spec: { ...asked.spec, action: GET, resourceArn: OBJECT, resourceAccountId: account, ...(s.owner === null ? {} : { objectOwner: s.owner ?? OWNED }), ...s.spec },
    world: { ...asked.world, principals, resources, managedPolicies: s.boundary === undefined ? [] : [{ arn: LIMIT, doc: s.boundary }], ...s.world },
  };
}
async function classified(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome, dependsOn, classification: claim, verification } = r.value;
  return { outcome, verification: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), claim };
}
const outcome = (s: Setting) => classified(supplied(setting(s), evaluator));
const short = async (s: Setting): Promise<unknown[]> => {
  const r = await outcome(s);
  return [r.outcome, r.verification, r.reasons];
};
/** What the verifier says of the claim of one setting, given as the claim of another. */
async function borrowed(from: Setting, to: Setting) {
  const { claim } = await outcome(from);
  const input = supplied(setting(to), evaluator);
  const own = (await classified(input)).claim;
  const e = await exposeClassification({ ...claim, binding: own.binding }, input);
  if (!e.ok) throw new Error(e.issues.join('; '));
  return [e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)];
}
const VALIDATED = ['VALIDATED', 'VERIFIED', []];
const REJECTED = ['REJECTED', 'VERIFIED', []];
const open = (...reasons: string[]): unknown[] => ['UNKNOWN', 'VERIFIED', reasons];

describe('an object of a bucket of the account of the caller', () => {
  it('is granted by the policies of the caller or by the policy of the bucket', async () => {
    for (const session of [false, true]) {
      expect(await short({ session })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', { AWS: CALLER })) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', '*')) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })), owner: ENFORCED })).toEqual(REJECTED);
    }
  });

  it('is denied by a Deny of either, by the boundary and by what the organization allows', async () => {
    for (const session of [false, true]) {
      expect(await short({ session, own: doc(on('Allow'), on('Deny')) })).toEqual(REJECTED);
      for (const who of ['*', { AWS: CALLER }]) expect(await short({ session, bucket: doc(says('Deny', who)) }), JSON.stringify(who)).toEqual(REJECTED);
      // The evaluator denies this too, but does not say which statement does.
      expect(await short({ session, bucket: doc(says('Deny', ROOT)) })).toEqual(open('deny-not-robust'));
      expect(await short({ session, bucket: doc(says('Deny', { Service: 'ec2.amazonaws.com' })) })).toEqual(VALIDATED);
      expect(await short({ session, boundary: NOTHING, owner: ENFORCED })).toEqual(REJECTED);
      expect(await short({ session, boundary: doc(on('Allow')) })).toEqual(VALIDATED);
      expect(await short({ session, world: inOrganization({ 'p-noreading1': doc({ Effect: 'Deny', Action: 's3:*', Resource: '*' }) }) })).toEqual(REJECTED);
      const rcp = (Resource: string): Case['world'] => inOrganization({}, { 'p-noreading2': doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource }) });
      expect(await short({ session, world: rcp('*') })).toEqual(REJECTED);
      expect(await short({ session, world: rcp('arn:aws:s3:::other/*') })).toEqual(VALIDATED);
    }
  });

  it('can be granted to a session past its boundary only by a policy that names the session', async () => {
    const past = (AWS: string): Setting => ({ session: true, own: NOTHING, boundary: NOTHING, bucket: doc(says('Allow', { AWS })), owner: ENFORCED });
    expect(await short(past(SESSION))).toEqual(VALIDATED);
    expect(await short(past(CALLER))).toEqual(REJECTED);
  });

  it('is read through a key that a policy names', async () => {
    const other = { StringNotEquals: { 'aws:SourceVpce': 'vpce-1' } };
    expect(await short({ bucket: doc(says('Deny', '*', other)) })).toEqual(open());
    expect(await short({ bucket: doc(says('Deny', '*', { IpAddress: { 'aws:SourceIp': '198.51.100.0/24' } })), spec: { declaredContext: [assumed('aws:SourceIp', '198.51.100.7')] } })).toEqual(REJECTED);
    const varies = await outcome({ bucket: doc(says('Deny', '*', { IpAddress: { 'aws:SourceIp': '198.51.100.0/24' } })), spec: { declaredContext: [environment('aws:SourceIp')] } });
    expect([varies.outcome, varies.dependsOn]).toEqual(['CONDITIONAL', 'aws:sourceip']);
    const tls = { Bool: { 'aws:SecureTransport': 'false' } };
    expect(await short({ bucket: doc(says('Deny', '*', tls)), spec: { declaredContext: [assumed('aws:SecureTransport', 'true')] } })).toEqual(VALIDATED);
    const tag = doc(on('Allow', { StringEquals: { 's3:ExistingObjectTag/kind': 'open' } }));
    expect((await outcome({ own: tag })).outcome).toBe('UNKNOWN');
    expect(['s3:ExistingObjectTag/kind', 's3:prefix'].map((key) => keyApplicability(key, 's3', GET).kind)).toEqual(['may-be-present', 'not-established']);
    expect(await short({ own: tag, spec: { declaredContext: [assumed('s3:ExistingObjectTag/kind', 'open')] } })).toEqual(VALIDATED);
  });

  it('is of the account that the evidence has for its bucket', async () => {
    const world = inOrganization();
    for (const [key, right] of [['aws:ResourceAccount', MEMBER], ['s3:ResourceAccount', MEMBER], ['aws:ResourceOrgID', ORG_ID]] as const) {
      expect(await short({ world, own: doc(on('Allow', { StringEquals: { [key]: right } })) }), key).toEqual(VALIDATED);
      const own = doc(on('Allow', { StringEquals: { [key]: 'another' } }));
      expect(await short({ world, own, owner: ENFORCED }), key).toEqual(REJECTED);
      const said = { world, own, owner: ENFORCED, spec: { declaredContext: [assumed(key, 'another')] } };
      expect((await outcome(said)).reasons, key).toContain('context-inconsistent-with-evidence');
      expect(await borrowed({ world, own: doc(on('Allow')), owner: ENFORCED }, { ...said, own: doc(on('Allow')) }), key).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
    }
  });
});

describe('who owns the object', () => {
  it('has to be declared for an Allow, and not for a Deny', async () => {
    expect(await short({ owner: null })).toEqual(open('object-owner-not-declared'));
    expect(await short({ owner: null, bucket: doc(says('Deny', '*')) })).toEqual(REJECTED);
    expect(await borrowed({}, { owner: null })).toEqual(['UNKNOWN', ['nobody says who owns the object', expect.any(String)]]);
  });

  it('is an assumption of the outcome', async () => {
    const assumptions = async (owner: Setting['owner']) => (await outcome({ owner: owner ?? OWNED })).claim.assumptions;
    expect(await assumptions(OWNED)).toContainEqual({ assumptionId: 'owned', subject: 'the account of the bucket owns the object' });
    expect(await assumptions(ENFORCED)).toContainEqual({ assumptionId: 'no-acls', subject: 'the account of the bucket owns the object, and the bucket has ACLs disabled' });
    expect(await borrowed({ owner: OWNED }, { owner: ENFORCED })).toEqual(['UNKNOWN', ['the listed assumptions, and what each is about, are those the conclusion rests on']]);
  });

  it('without ACLs, what no policy allows is denied; with them it is not known', async () => {
    expect(await short({ own: NOTHING, owner: ENFORCED })).toEqual(REJECTED);
    for (const owner of [OWNED, null]) expect(await short({ own: NOTHING, owner })).toEqual(open('unmodelled-grant-source'));
    const [outcomeOf, details] = await borrowed({ own: NOTHING, owner: ENFORCED }, { own: NOTHING, owner: OWNED });
    expect([outcomeOf, details]).toEqual(['UNKNOWN', ['the evaluator names a missing policy that is there, or an ACL may grant', expect.any(String)]]);
    // A filter of the organization that allows nothing denies whatever an ACL grants.
    const closed = inOrganization({}, {});
    expect((await outcome({ own: NOTHING, owner: OWNED, world: closed })).outcome).toBe('UNKNOWN');
  });

  it('is not a declaration for anything else', async () => {
    const r = await outcome({ spec: { action: 'iam:PassRole', resourceArn: CALLER } });
    expect([r.outcome, r.reasons]).toEqual(['UNKNOWN', ['input:object-owner-not-applicable']]);
    const pass = { own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), owner: null, spec: { action: 'iam:PassRole', resourceArn: CALLER } } as const;
    expect(await short(pass)).toEqual(VALIDATED);
    expect(await borrowed(pass, { ...pass, owner: OWNED })).toEqual(['UNKNOWN', ['an owner is declared for what is not an object']]);
  });

  it.each([[{ state: 'unknown' }], [{ state: 'bucket-owner' }], [{ ...OWNED, more: 1 }], [null]])('has one form: %j is refused', (objectOwner) => {
    const { spec } = supplied(setting({}), evaluator);
    expect(RequestSpec.safeParse(spec).success).toBe(true);
    expect(RequestSpec.safeParse({ ...(spec as object), objectOwner }).success).toBe(false);
  });
});

describe('what stays open', () => {
  const OUTSIDE = { accounts: [{ id: MEMBER, membership: 'not-member' }, { id: MEMBER2, membership: 'not-member' }] } as const;

  it('a bucket of another account: Block Public Access may deny', async () => {
    const granted = { account: MEMBER2, world: OUTSIDE, bucket: doc(says('Allow', { AWS: CALLER })) };
    expect(await short(granted)).toEqual(open('unmodelled-deny-source'));
    expect(await borrowed({ bucket: granted.bucket }, granted)).toEqual(['UNKNOWN', ['the resource is of another account than the caller']]);
  });

  it('a bucket whose account or policy is not known, or that is not there', async () => {
    const same = { bucket: null };
    for (const [to, code, detail] of [
      [{ bucket: 'unknown' }, 'source-not-complete', 'the policy of the bucket is not evidenced'],
      [{ account: MEMBER2, spec: { resourceAccountId: MEMBER }, world: OUTSIDE }, 'resource-account-not-evidenced', 'the bucket is not evidenced in the account of the request'],
      [{ spec: { resourceArn: 'arn:aws:s3:::data-2/a.txt' } }, 'resource-account-not-evidenced', 'the caller or the target is not current'],
    ] as const) {
      expect((await outcome(to)).reasons, code).toContain(code);
      expect((await outcome(to)).outcome, code).toBe('UNKNOWN');
      expect(await borrowed(same, to), code).toEqual(['UNKNOWN', [detail]]);
    }
  });

  it.each<[string, string, string]>([
    ['the bucket', BUCKET, GET],
    ['every object', `${BUCKET}/*`, GET],
    ['objects by a pattern', `${BUCKET}/a?`, GET],
    ['another call', OBJECT, 's3:PutObject'],
    ['a version', OBJECT, 's3:GetObjectVersion'],
    ['an access point', `arn:aws:s3:eu-west-1:${MEMBER}:accesspoint/ap/object/a.txt`, GET],
  ])('a request for %s', async (_name, resourceArn, action) => {
    const to: Setting = { own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), spec: { resourceArn, action } };
    expect((await outcome(to)).outcome).toBe('UNKNOWN');
    const [shown, details] = await borrowed({ own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }) }, to);
    expect([shown, (details as string[]).length]).toEqual(['UNKNOWN', 1]);
    expect((details as string[])[0]).toContain('are in the fragment');
  });

  it('a policy of the bucket that names its principal in another way', async () => {
    const other = `arn:aws:iam::${MEMBER}:role/other`;
    for (const statement of [
      { Effect: 'Deny', NotPrincipal: { AWS: other }, Action: GET, Resource: `${BUCKET}/*` },
      { Effect: 'Deny', NotPrincipal: { AWS: CALLER }, Action: GET, Resource: `${BUCKET}/*` },
      says('Allow', { CanonicalUser: 'a'.repeat(64) }),
      says('Deny', { Federated: 'cognito-identity.amazonaws.com' }),
      says('Deny', { AWS: `arn:aws:iam::${MEMBER}:role/deep/${CALLER.slice(CALLER.lastIndexOf('/') + 1)}` }),
    ]) {
      const input = supplied(setting({ bucket: doc(statement) }), evaluator);
      const r = await classified(input);
      expect(r.outcome, JSON.stringify(statement)).toBe('UNKNOWN');
      const [caller, bucket] = [CALLER, BUCKET].map((arn) => input.snapshot.identities.find((i) => i.arn === arn)) as [ScopedIdentity, ScopedIdentity];
      const read = async (ref: Parameters<typeof input.store.read>[0]) => {
        const got = await input.store.read(ref);
        return got.ok ? got.value : null;
      };
      expect((await policySet(new EvidenceView(input.snapshot), read, caller, bucket, MEMBER, MEMBER, 'read', { trust: false, bucket: true, rcp: true })).ok, JSON.stringify(statement)).toBe(false);
    }
  });

  it('a policy of the bucket whose state in the evidence is open', async () => {
    const { snapshot, store } = supplied(setting({ bucket: doc(says('Deny', '*')) }), evaluator);
    const [caller, bucket] = [CALLER, BUCKET].map((arn) => snapshot.identities.find((i) => i.arn === arn)) as [ScopedIdentity, ScopedIdentity];
    const read = async (ref: Parameters<typeof store.read>[0]) => {
      const got = await store.read(ref);
      return got.ok ? got.value : null;
    };
    const from = (slots: typeof snapshot.policySlots) => policySet(new EvidenceView({ ...snapshot, policySlots: slots }), read, caller, bucket, MEMBER, MEMBER, 'read', { trust: false, bucket: true, rcp: true });
    expect((await from(snapshot.policySlots)).ok).toBe(true);
    const twice = snapshot.policySlots.filter((x) => x.owner === bucket.identityId);
    expect(twice.length).toBe(1);
    expect(await from([...snapshot.policySlots, ...twice])).toEqual({ ok: false, reason: 'the policy of the bucket is not evidenced' });
    expect(await from(snapshot.policySlots.map((x) => (x.owner === bucket.identityId ? { ...x, status: 'present-content-unknown' as const } : x)))).toEqual({ ok: false, reason: 'the policy of the bucket is not established' });
  });

  it('a request through an endpoint', async () => {
    expect((await outcome({ spec: { network: { state: 'unknown' } } })).outcome).toBe('UNKNOWN');
  });

  it('a claim about another object', async () => {
    const digest = canonicalDigest(supplied(setting({}), evaluator).spec);
    expect(digest.ok).toBe(true);
    expect((await borrowed({ own: doc(on('Allow', undefined, { Resource: OBJECT })) }, { own: doc(on('Allow', undefined, { Resource: OBJECT })), owner: ENFORCED, spec: { resourceArn: `${BUCKET}/other` } }))[0]).toBe('UNKNOWN');
  });
});
