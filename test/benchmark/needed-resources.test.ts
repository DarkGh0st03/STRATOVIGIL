// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a declared path needs beside its principals (M7b, MC7): a bucket and a
 * key, the role and the policies that a step puts in place, and the network a
 * request comes from. Invented paths over synthetic evidence. In a world where
 * everything was looked at nothing is missing; without any one observation, or
 * any one attribute of the network, something is.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { classifyPath } from '../../src/application/classify-path.js';
import { NETWORK_DIFFERS, NETWORK_LIST_INCOMPLETE, NETWORK_NOT_READ, NOT_OBSERVED, decideEvidence, neededEvidence, observedEvidence, relevantEvidence, type DeclaredPath } from '../../src/benchmark/index.js';
import { EVIDENCE_PROFILE_SCHEMA, EvidenceProfile, PathSpec, type Snapshot } from '../../src/domain/index.js';
import { SCRATCH, groupRun, ingested, printed, saved, type Json } from '../application/classify-world.js';
import { requireBuild, workerFactory } from '../application/m3-world.js';
import { snapshotOf } from '../evidence/helpers.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { MEMBER, MEMBER2, ORG_ID, OU_ID, buildWorld, standardAttachments, standardOrg, standardOrgPolicies, type ResourceSpec, type World, type WorldSpec } from '../validation/world.js';
import { BUCKET, EC2, FROM_SUBNET, GATEWAY, INTERFACE, LIST, NO_ROUTE, OBJECT, REGION, SUBNET, network, resource, type Network } from '../verification/network-world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, allow, doc, trusts } from '../verification/request-world.js';
import { chain, principal, sessionIn, thenReads } from './path-world.js';

vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});

const APP = `arn:aws:iam::${MEMBER}:role/app`;
const [NEW, UNUSED] = ['new', 'unused'].map((n) => `arn:aws:iam::${MEMBER}:policy/${n}`) as [string, string];
const KEY = `arn:aws:kms:${REGION}:${MEMBER2}:key/1234abcd`;
const ANY = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }] };
const bucket = (more: Partial<ResourceSpec> = {}): ResourceSpec => ({ arn: BUCKET, type: 'bucket', account: MEMBER, region: REGION, policy: null, ...more });
const key: ResourceSpec = { arn: KEY, type: 'key', account: MEMBER2, policy: ANY, attributes: [{ name: 'KeyManager', value: 'CUSTOMER' }] };

/** Two roles of one account, a bucket of it and a key of another account of the organization. */
const whole = (resources: readonly ResourceSpec[] = [bucket(), key], more: Partial<WorldSpec> = {}): World =>
  buildWorld({
    accounts: [MEMBER, MEMBER2].map((id) => ({ id, membership: 'member' as const, parent: OU_ID })),
    org: standardOrg({ ous: [{ id: OU_ID, parent: 'r-root' }] }),
    orgPolicies: standardOrgPolicies(),
    attachments: standardAttachments([OU_ID, MEMBER, MEMBER2]),
    managedPolicies: [NEW, UNUSED].map((arn) => ({ arn, doc: ANY })),
    principals: [TARGET, APP].map((arn, i) => ({ arn, type: 'role' as const, uniqueId: `AROAROLEROLEROLEROL${String(i)}`, trust: doc(trusts()), inline: { ask: doc(allow()) }, boundary: null })),
    resources,
    ...more,
  });
type Observation = World['observations'][number];
const subjectOf = (o: Observation): string => JSON.stringify(o['subject']);
const from = (w: World, change: (o: Observation) => readonly Observation[]): Snapshot => snapshotOf(w.observations.flatMap(change), w.files, w.config);
const without = (w: World, drop: (subject: string) => boolean): Snapshot => from(w, (o) => (drop(subjectOf(o)) ? [] : [o]));
const seen = (path: DeclaredPath, s: Snapshot): string[] => [...new Set(neededEvidence([path], s, null).map((g) => `${g.kind.replace('snapshot:', '')} ${g.code} ${g.subject}`))].sort();
const absent = (kind: string, subject: string): string => `${kind} ${NOT_OBSERVED} ${subject}`;
/** The observations that can be left out of a world without a word of the gate, under the profile that the whole evidence has. Two policies that nobody has are not among them. */
function silent(path: DeclaredPath, w: World): string[] {
  const relevant = relevantEvidence(path.candidate);
  const all = observedEvidence(w.snapshot, null, [path]);
  const profile = EvidenceProfile.parse({ schema: EVIDENCE_PROFILE_SCHEMA, scenarioId: 'dummy', acquisition: relevant.map((kind) => ({ kind, state: all.observed.includes(kind) ? 'observed' : 'not-observed' })), deliberate: all.gaps.map((g) => ({ ...g, purpose: 'omission', reasonCode: 'on-purpose' })) });
  expect(decideEvidence(profile, relevant, all)).toMatchObject({ evaluable: true, reasons: [] });
  return w.observations.map(subjectOf).filter((s) => !s.includes(NEW) && !s.includes(UNUSED) && decideEvidence(profile, relevant, observedEvidence(without(w, (x) => x === s), null, [path])).evaluable);
}

const ASSUMES = chain(TARGET, [{ id: 's1', from: TARGET, to: APP }]);
const reads = (keyArn?: string): Json => thenReads(ASSUMES, OBJECT, { from: APP, session: sessionIn(APP, 's1'), ...(keyArn === undefined ? {} : { keyArn }) });
const PLAIN = PathSpec.parse(reads());
const ENCRYPTED = PathSpec.parse(reads(KEY));
/** The same, and the request for the object comes from a subnet. */
function inSubnet(said: Json): Json {
  const spec = structuredClone(said);
  for (const r of spec['requests'] as { stepId: string; spec: Json }[]) if (r.stepId === 'r1') r.spec['network'] = FROM_SUBNET;
  ((spec['candidate'] as Json)['assumptions'] as Json[]).push({ assumptionId: FROM_SUBNET.assumptionId, statement: 'the caller sends it itself, by the regional name' });
  return spec;
}

describe('what the reading of an object needs', () => {
  it('is all there when everything was looked at, and shows the lack of any single observation', () => {
    const w = whole();
    expect([seen(PLAIN, w.snapshot), seen(ENCRYPTED, w.snapshot)]).toEqual([[], []]);
    // Nobody assumes the role that begins, and nobody asks from the account of the key.
    const [begins, asks] = [`"slotClass":"trust-policy"`, `"slotClass":"scp-attachment"`];
    expect(silent(ENCRYPTED, w).map((s) => [s.includes(TARGET) && s.includes(begins), s.includes(MEMBER2) && s.includes(asks)])).toEqual([[false, true], [true, false]]);
    // Without a key nothing about it is needed, nor about its account.
    expect(silent(PLAIN, w).filter((s) => !s.includes(MEMBER2) && !s.includes(begins))).toEqual([]);
    expect(silent(PLAIN, w).filter((s) => s.includes(KEY) && s.includes('resource-policy'))).toHaveLength(1);
  });

  it('is the bucket and the key, each with its policy and with the account that has it', () => {
    const w = whole();
    expect(seen(PLAIN, without(w, (s) => s.includes(BUCKET)))).toEqual([absent('resource', BUCKET), absent('resource-policy', BUCKET)]);
    expect(seen(PLAIN, without(w, (s) => s.includes('resource-policy')))).toEqual([absent('resource-policy', BUCKET)]);
    expect(seen(ENCRYPTED, without(w, (s) => s.includes('resource-policy')))).toEqual([absent('resource-policy', KEY), absent('resource-policy', BUCKET)]);
    expect(seen(ENCRYPTED, without(w, (s) => s.startsWith('{"kind":"resource"') && s.includes(KEY)))).toEqual([absent('resource', KEY)]);
    const listing = (s: string): boolean => s.includes('rcp-attachment') && s.includes(MEMBER2);
    expect(seen(ENCRYPTED, without(w, listing))).toEqual([absent('slot-listing', `${MEMBER2} rcp-attachment`)]);
    expect(seen(PLAIN, without(w, listing))).toEqual([]);
    const elsewhere = whole([bucket({ account: MEMBER2 })]);
    expect(seen(PLAIN, without(elsewhere, listing))).toEqual([absent('slot-listing', `${MEMBER2} rcp-attachment`)]);
    const nobodys = { ...w.snapshot, identities: w.snapshot.identities.map((i) => (i.arn === BUCKET ? { ...i, accountId: null } : i)) };
    expect(seen(PLAIN, nobodys)).toEqual([absent('resource', `${BUCKET} account`)]);
  });

  it('is for a key in an organization whose key it is, and for an organization what its policies depend on', () => {
    const [w, bare] = [whole(), whole([bucket(), { ...key, attributes: [] }])];
    const change = (kind: string, content: Json, only = ''): string[] => seen(ENCRYPTED, from(w, (o) => [(o['subject'] as Json)['kind'] === kind && subjectOf(o).includes(only) ? { ...o, content: { ...(o['content'] as Json), ...content } } : o]));
    expect(seen(ENCRYPTED, bare.snapshot)).toEqual([absent('resource', `${KEY} KeyManager`)]);
    const alone = (management: string): string[] => seen(ENCRYPTED, buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }, { id: MEMBER2, membership: management === '' ? 'not-member' : 'member', parent: 'r-root' }], org: standardOrg(management === '' ? {} : { management }), resources: [{ ...key, attributes: [] }] }).snapshot).filter((g) => g.includes('KeyManager'));
    expect([alone(''), alone(MEMBER2)]).toEqual([[], []]);
    expect(change('organization', { policyTypes: { listing: 'incomplete', entries: [] } })).toEqual(['RESOURCE', 'SERVICE'].map((t) => absent('organization', `${ORG_ID} policyType.${t}_CONTROL_POLICY`)));
    expect(change('organization', { policyTypes: { listing: 'complete', entries: [] } })).toEqual([]);
    expect(change('organization', { rootId: 'unknown' })).toEqual([absent('organization', `${ORG_ID} rootId`)]);
    expect(seen(ENCRYPTED, without(w, (s) => s.includes('"organizationId"')))).toEqual([absent('organization', ORG_ID)]);
    expect(change('organization', { managementAccountId: 'unknown' })).toEqual([absent('organization', `${ORG_ID} managementAccountId`)]);
    expect(change('account-membership', { parentId: 'unknown' }, MEMBER2)).toEqual([absent('account-membership', `${MEMBER2} parentId`)]);
    expect(change('org-policy', { awsManaged: 'unknown' })).toEqual([absent('org-policy', 'p-RCPFullAWSAccess awsManaged')]);
    expect(change('managed-policy', { defaultVersionId: 'unknown' })).toEqual([]);
    // Several steps and accounts need the same: it is one gap.
    const listed = neededEvidence([ENCRYPTED, ENCRYPTED], without(w, (s) => s.includes(BUCKET)), null).map((g) => JSON.stringify(g));
    expect(listed.length).toBe(new Set(listed).size);
  });

  it('is read from the step and from the candidate, whichever says it', () => {
    const none = without(whole(), (s) => s.includes(BUCKET));
    const other = 'arn:aws:s3:::data-2';
    const step = { ...PLAIN, steps: PLAIN.steps.map((s) => (s.kind === 'read-object' ? { ...s, objectArn: `${other}/x` } : s)) };
    expect(seen(step, none)).toEqual([BUCKET, other].flatMap((b) => [absent('resource', b), absent('resource-policy', b)]).sort());
  });
});

describe('what a launch and a change of the policies need', () => {
  const w = whole();
  const to = (family: string, steps: readonly Json[]): DeclaredPath => {
    const spec = chain(TARGET, [{ id: 's1', from: TARGET, to: APP }]);
    const candidate = spec['candidate'] as Json;
    return PathSpec.parse({ ...spec, candidate: { ...candidate, transitions: [{ step: 1, family, actor: principal(TARGET), target: principal(APP), parameters: [] }] }, steps });
  };
  const LAUNCH = ['image/ami-1', 'instance/*', 'volume/*', 'subnet/subnet-1', 'security-group/sg-1', 'network-interface/*'].map((r) => (r.startsWith('image/') ? `arn:aws:ec2:${REGION}::${r}` : `${EC2}${r}`));
  const launch = to('pass-role-run-instances', [{ kind: 'launch-instance', stepId: 's1', roleArn: APP, instanceProfile: { arn: `arn:aws:iam::${MEMBER}:instance-profile/app`, assumptionId: 'holds' }, resources: LAUNCH }]);
  const change = (operation: string, parameters: Json, family = 'modify-iam-policy'): DeclaredPath => to(family, [{ kind: 'operation', stepId: 's1', operation, targetArn: APP, parameters }]);

  it('is the trust policy of the role that the instance gets', () => {
    expect(seen(launch, w.snapshot)).toEqual([]);
    expect(seen(launch, without(w, (s) => s.includes('trust-policy')))).toEqual([absent('trust-policy', APP)]);
    // Nobody assumes the role whose policies are changed.
    expect(seen(change('iam:DeleteRolePolicy', { PolicyName: 'ask' }), without(w, (s) => s.includes('trust-policy')))).toEqual([]);
  });

  it('is the document of a policy that a step puts in place, and of no other', () => {
    const none = without(w, (s) => s.includes(NEW));
    for (const [operation, name] of [['iam:AttachRolePolicy', 'PolicyArn'], ['iam:AttachUserPolicy', 'PolicyArn'], ['iam:PutRolePermissionsBoundary', 'PermissionsBoundary'], ['iam:PutUserPermissionsBoundary', 'PermissionsBoundary']] as const) {
      expect([operation, seen(change(operation, { [name]: NEW }), w.snapshot), seen(change(operation, { [name]: NEW }), none)]).toEqual([operation, [], [absent('managed-policy', NEW)]]);
    }
    for (const path of [change('iam:DetachRolePolicy', { PolicyArn: NEW }), change('iam:PutRolePolicy', { PolicyName: 'x', PolicyDocument: '{}' }), change('iam:DeleteRolePermissionsBoundary', {}, 'remove-permissions-boundary'), change('iam:AttachRolePolicy', {}), change('iam:Other', { PolicyArn: NEW })]) expect(seen(path, none)).toEqual([]);
    const bare = whole(undefined, { managedPolicies: [{ arn: NEW, doc: null }] });
    expect(seen(change('iam:AttachRolePolicy', { PolicyArn: NEW }), bare.snapshot)).toEqual([absent('managed-policy', NEW)]);
  });
});

describe('what a request from a subnet needs', () => {
  const PATH = PathSpec.parse(inSubnet(reads()));
  const [VPC, TABLE, ENDPOINT, OWN] = ['vpc/vpc-1', 'route-table/rtb-main', `vpc-endpoint/${GATEWAY}`, 'route-table/rtb-own'].map((r) => `${EC2}${r}`) as [string, string, string, string];
  const world = (n: Network = {}, more: Partial<ResourceSpec> = {}): World => whole([bucket(more), ...network({ policy: ANY, ...n })]);
  const of = (n: Network, more?: Partial<ResourceSpec>): string[] => seen(PATH, world(n, more).snapshot);
  const attribute = (arn: string, name: string): string => absent('resource', `${arn} network.${name}`);

  it('is all there when everything was looked at, and shows the lack of any single observation', () => {
    expect(of({})).toEqual([]);
    expect(silent(PATH, world()).filter((s) => !s.includes(MEMBER2) && !s.includes('trust-policy'))).toEqual([]);
    // Another request over the same evidence needs nothing of it.
    expect(seen(PLAIN, without(world(), (s) => s.includes(':ec2:')))).toEqual([]);
  });

  it('is every attribute that the way depends on', () => {
    const w = world();
    const quiet: string[] = [];
    for (const o of w.observations.filter((x) => subjectOf(x).startsWith('{"kind":"resource"') && subjectOf(x).includes(':ec2:'))) {
      const content = o['content'] as { readonly attributes: readonly { readonly name: string }[] };
      for (const { name } of content.attributes) {
        const less = (attributes: readonly object[]): Snapshot => from(w, (x) => [x === o ? { ...x, content: { ...content, attributes } } : x]);
        const [left, unread] = [content.attributes.filter((a) => a.name !== name), content.attributes.map((a) => (a.name === name ? { name, state: 'present-unknown-value' } : a))];
        const [gone, dark] = [seen(PATH, less(left)), seen(PATH, less(unread))];
        if (gone.length === 0) quiet.push(name.replace('network.', ''));
        expect([name, dark]).toEqual([name, [absent('resource', `${(o['subject'] as { arn: string }).arn} ${name}`)]]);
      }
    }
    // An entry that a complete list does not have is no gap: nothing says that it is there. The DynamoDB list is needed only beside a route to one.
    expect(quiet.sort()).toEqual(['dynamodb-prefix-list', 'route-state:0.0.0.0/0', 'route-state:10.0.0.0/16', 'route:0.0.0.0/0', 'route:10.0.0.0/16', `route:${LIST}`, `s3-endpoint:${GATEWAY}`].sort());
    expect(of({ vpc: { 'dns-support': undefined } })).toEqual([attribute(VPC, 'dns-support')]);
  });

  it('follows what the evidence names', () => {
    for (const [id, arn] of [['subnet-1', SUBNET], ['vpc-1', VPC], ['rtb-main', TABLE], [GATEWAY, ENDPOINT]] as const) {
      const found = of({ without: [id] });
      expect(found).toContain(absent('resource', arn));
      expect(found.every((g) => g.endsWith(arn))).toBe(true);
    }
    expect(of({ policy: 'unknown' })).toEqual([absent('resource-policy', ENDPOINT)]);
    const own = { subnet: { 'route-table': 'rtb-own' } };
    expect(of(own)).toEqual([absent('resource', OWN)]);
    // The main route table counts only for a subnet without one of its own.
    expect(of({ ...own, vpc: { 'main-route-table': undefined }, without: ['rtb-main'] })).toEqual([absent('resource', OWN)]);
    expect(of({ vpc: { 'main-route-table': undefined } })).toEqual([attribute(VPC, 'main-route-table')]);
    expect(of({ subnet: { vpc: undefined } })).toEqual([attribute(SUBNET, 'vpc')]);
    // An endpoint that only a route names.
    expect(of({ vpc: { [`s3-endpoint:${GATEWAY}`]: undefined }, without: [GATEWAY] })).toEqual([absent('resource', ENDPOINT)]);
  });

  it('is a complete list, and says when one is not', () => {
    const incomplete = (arn: string, list: string): string => `resource ${NETWORK_LIST_INCOMPLETE} ${arn} network.${list}`;
    expect(of({ vpc: { 's3-endpoints': 'partial' } })).toEqual([incomplete(VPC, 's3-endpoints')]);
    expect(of({ vpc: { 'dns-overrides': null } })).toEqual([incomplete(VPC, 'dns-overrides')]);
    expect(of({ table: { routes: 'partial' } })).toEqual([incomplete(TABLE, 'routes')]);
  });

  it('is of a route what the request uses, and of an endpoint what its type and its use ask for', () => {
    expect(of({ table: { [`route-state:${LIST}`]: undefined } })).toEqual([attribute(TABLE, `route-state:${LIST}`)]);
    expect(of({ table: { 'route-state:0.0.0.0/0': undefined } })).toEqual([]);
    expect(of({ table: { ...NO_ROUTE, 'route-state:0.0.0.0/0': undefined } })).toEqual([attribute(TABLE, 'route-state:0.0.0.0/0')]);
    const unread = (name: string): string[] => seen(PATH, whole([bucket(), ...network({ policy: ANY }).map((x) => (x.arn === TABLE ? { ...x, attributes: (x.attributes ?? []).map((a) => (a.name === `network.${name}` ? { name: a.name, value: null, state: 'present-unknown-value' as const } : a)) } : x))]).snapshot);
    // A value that nobody read can be about anything, also about a route that the request does not use.
    expect([unread(`route:${LIST}`), unread('route:0.0.0.0/0')]).toEqual([[attribute(TABLE, `route:${LIST}`)], [attribute(TABLE, 'route:0.0.0.0/0')]]);
    // What another table says is not said of this one.
    expect(of({ vpc: { 'dynamodb-prefix-list': undefined }, more: [resource('route-table', 'rtb-aside', { vpc: 'vpc-1', routes: 'complete', 'route:pl-2': 'vpce-9' })] })).toEqual([]);
    // An endpoint that no route leads to filters nothing.
    expect(of({ table: NO_ROUTE, policy: 'unknown', endpoint: { state: undefined, 'dns-record-ip-type': undefined } })).toEqual([]);
    expect(of({ table: NO_ROUTE, endpoint: { type: undefined } })).toEqual([attribute(ENDPOINT, 'type')]);
    expect(of({ table: { 'route:pl-2': 'vpce-9', 'route-state:pl-2': 'active' } })).toEqual([]);
    expect(of({ table: { 'route:pl-2': 'vpce-9' }, vpc: { 'dynamodb-prefix-list': undefined } })).toEqual([attribute(VPC, 'dynamodb-prefix-list')]);
    const second = (facts: Json): Network => ({ vpc: { 's3-endpoint:vpce-2': true }, more: [resource('vpc-endpoint', 'vpce-2', { ...INTERFACE, ...facts } as Parameters<typeof resource>[2])] });
    const SECOND = `${EC2}vpc-endpoint/vpce-2`;
    expect(of(second({}))).toEqual([]);
    expect(of(second({ 'private-dns': undefined }))).toEqual([attribute(SECOND, 'private-dns')]);
    expect(of(second({ 'private-dns': true }))).toEqual([attribute(SECOND, 'private-dns-inbound-only')]);
  });

  it('is said in the form that is read, and alike by every fresh observation', () => {
    const not = (arn: string, name: string): string => `resource ${NETWORK_NOT_READ} ${arn} network.${name}`;
    const SECOND = `${EC2}vpc-endpoint/vpce-2`;
    const facts: readonly (readonly [Network, string])[] = [
      [{ vpc: { 'dns-support': 'yes' } }, not(VPC, 'dns-support')],
      [{ vpc: { 'amazon-dns': null } }, not(VPC, 'amazon-dns')],
      [{ vpc: { 's3-prefix-list': 'com.amazonaws' } }, not(VPC, 's3-prefix-list')],
      [{ vpc: { 'dns-override:example.com': 'x' } }, not(VPC, 'dns-override:example.com')],
      [{ vpc: { [`s3-endpoint:${GATEWAY}`]: false } }, not(VPC, `s3-endpoint:${GATEWAY}`)],
      [{ vpc: { 'other-name': 'x' } }, not(VPC, 'other-name')],
      [{ vpc: { 'dns-override:': true } }, not(VPC, 'dns-override:')],
      [{ subnet: { 'zone-type': true } }, not(SUBNET, 'zone-type')],
      [{ subnet: { routes: 'complete' } }, not(SUBNET, 'routes')],
      [{ table: { vpc: null } }, not(TABLE, 'vpc')],
      [{ vpc: { 's3-endpoint:vpce-2': true }, more: [resource('vpc-endpoint', 'vpce-2', { ...INTERFACE, 'private-dns': 'no' })] }, not(SECOND, 'private-dns')],
    ];
    for (const [n, gap] of facts) expect(of(n)).toEqual([gap]);
    expect(of({ vpc: { 'dns-override:example.com': true, 'dns-support': false } })).toEqual([]);
    const w = world();
    const about = (arn: string): Observation => {
      const o = w.observations.find((x) => (x['subject'] as { arn?: string }).arn === arn && (x['subject'] as Json)['kind'] === 'resource');
      if (o === undefined) throw new Error(arn);
      return o;
    };
    const again = (arn: string, change: (attributes: readonly { readonly name: string }[]) => readonly object[], over: Json = {}): string[] => {
      const o = about(arn);
      const content = o['content'] as { readonly attributes: readonly { readonly name: string }[] };
      return seen(PATH, snapshotOf([...w.observations, { ...o, ...over, observationId: 'once-more', content: { ...content, attributes: change(content.attributes) } }], w.files, w.config));
    };
    expect(again(VPC, (a) => a)).toEqual([]);
    for (const less of [(a: readonly { readonly name: string }[]) => a.slice(1), () => []]) expect(again(VPC, less)).toEqual([`resource ${NETWORK_DIFFERS} ${VPC} network`]);
    // An old one says nothing next to a fresh one. Alone it is what there is, and the normalizer lists its age.
    const old = { observedAt: '2020-01-01T00:00:00Z' };
    expect(again(VPC, () => [{ name: 'network.other-name', state: 'present', value: 'x' }], old)).toEqual([]);
    const aged = (more: readonly Observation[]): string[] => seen(PATH, snapshotOf([...w.observations.map((o) => (o === about(VPC) ? { ...o, ...old } : o)), ...more], w.files, w.config));
    expect([aged([]), aged([{ ...about(VPC), ...old, observationId: 'once-more', content: { ...(about(VPC)['content'] as Json), attributes: [{ name: 'network.dns-support', state: 'present', value: false }] } }])]).toEqual([[], []]);
    expect(observedEvidence(snapshotOf(w.observations.map((o) => (o === about(VPC) ? { ...o, ...old } : o)), w.files, w.config), null, [PATH]).gaps).not.toEqual([]);
  });

  it('is the region of the bucket, and the account of the subnet', () => {
    expect(of({}, { region: null })).toEqual([absent('resource', `${BUCKET} region`)]);
    expect(seen(PATH, without(world(), (s) => s.includes(BUCKET)))).toEqual([absent('resource', BUCKET), absent('resource-policy', BUCKET)]);
    const far = structuredClone(PATH) as { requests: { spec: { network: Json } }[] } & DeclaredPath;
    for (const r of far.requests) if (r.spec.network['state'] === 'from-vpc-subnet') r.spec.network['subnetArn'] = SUBNET.replace(MEMBER, MEMBER2);
    const w = world();
    const there = absent('resource', SUBNET.replace(MEMBER, MEMBER2));
    expect(seen(far, w.snapshot)).toEqual([there]);
    const alone = seen(far, without(w, (s) => s.includes(MEMBER2) && !s.includes('slot-listing')));
    expect(alone).toEqual([absent('account', MEMBER2), absent('account-membership', MEMBER2), there].sort());
  });

  it('is nothing for a request that cannot be read', () => {
    const broken = { ...PATH, requests: PATH.requests.map((r) => ({ ...r, spec: { network: FROM_SUBNET } })) };
    expect(seen(broken, without(world(), (s) => s.includes(':ec2:')))).toEqual([]);
  });
});

describe('what the gate lets go, against the product', () => {
  let groups: { readonly fixture: string; readonly config: string };
  beforeAll(async () => {
    requireBuild();
    ({ groups } = await groupRun());
  });
  const BUCKET_ALLOWS = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: `${BUCKET}/*` });
  const KEY_ALLOWS = doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' });
  const w = buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    managedPolicies: [{ arn: UNUSED, doc: ANY }],
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: { ask: doc(allow(undefined, { Resource: APP })) }, boundary: null },
      { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), inline: { reads: doc(allow(undefined, { Action: ['s3:GetObject', 'kms:Decrypt'], Resource: '*' })) }, boundary: null },
      { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), boundary: null },
    ],
    resources: [bucket({ policy: BUCKET_ALLOWS }), { ...key, arn: KEY.replace(MEMBER2, MEMBER), account: MEMBER, policy: KEY_ALLOWS }, ...network({ policy: ANY })],
  });
  const own = KEY.replace(MEMBER2, MEMBER);
  const begins = chain(BOB, [{ id: 's1', from: BOB, to: APP }]);
  const said = (keyArn?: string, subnet = false): Json => {
    const spec = thenReads(begins, OBJECT, { from: APP, session: sessionIn(APP, 's1'), ...(keyArn === undefined ? {} : { keyArn }) });
    return subnet ? inSubnet(spec) : spec;
  };
  async function outcome(spec: Json, observations: readonly Observation[], of: World = w): Promise<unknown> {
    const dir = SCRATCH.fresh('fixture');
    mkdirSync(dir);
    for (const [name, content] of Object.entries(of.files)) writeFileSync(path.join(dir, name), content);
    writeFileSync(path.join(dir, 'bundle.json'), m1World([...observations], of.files, of.config).bundleBytes);
    writeFileSync(path.join(dir, 'ingest-config.json'), JSON.stringify(of.config));
    const r = printed(await classifyPath({ ...(await ingested(dir)), path: saved('path.json', spec), groups, evaluatorFactory: workerFactory }));
    return [r['bound'], r['outcome']];
  }

  it('is, among the values that an observation says it did not read, only what changes no outcome', async () => {
    const inOrganization = buildWorld({
      accounts: [{ id: MEMBER, membership: 'member', parent: OU_ID }],
      org: standardOrg({ ous: [{ id: OU_ID, parent: 'r-root' }] }),
      orgPolicies: standardOrgPolicies(),
      attachments: standardAttachments([OU_ID, MEMBER]),
      managedPolicies: [{ arn: NEW, doc: doc(allow(undefined, { Action: '*', Resource: '*' })) }],
      principals: [
        { arn: BOB, type: 'user', uniqueId: BOB_ID, managed: [NEW], boundary: null },
        { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), managed: [NEW], boundary: NEW },
      ],
      resources: [bucket({ policy: BUCKET_ALLOWS }), { ...key, arn: own, account: MEMBER, policy: KEY_ALLOWS }, ...network({ policy: ANY })],
    });
    const spec = said(own, true);
    const declared = PathSpec.parse(spec);
    expect(observedEvidence(inOrganization.snapshot, null, [declared]).gaps).toEqual([]);
    expect(await outcome(spec, inOrganization.observations, inOrganization)).toEqual([true, 'VALIDATED']);
    const UNREAD: Readonly<Record<string, Json>> = { managementAccountId: { managementAccountId: 'unknown' }, rootId: { rootId: 'unknown' }, policyTypes: { policyTypes: { listing: 'incomplete', entries: [] } }, parentId: { parentId: 'unknown' }, defaultVersionId: { defaultVersionId: 'unknown' }, awsManaged: { awsManaged: 'unknown' }, policyId: { policyId: 'unknown' }, uniqueId: { uniqueId: 'unknown' } };
    const [asked, quiet]: [string[], string[]] = [[], []];
    for (const o of inOrganization.observations) {
      const content = o['content'] as Json | null | undefined;
      if (content === null || content === undefined || (o['subject'] as Json)['kind'] === 'organizational-unit') continue;
      const changes: (readonly [string, Json])[] = Object.keys(content).flatMap((name) => (UNREAD[name] === undefined ? [] : [[name, UNREAD[name]] as const]));
      if ((o['subject'] as Json)['kind'] === 'resource') for (const a of content['attributes'] as { name: string }[]) changes.push([a.name, { attributes: (content['attributes'] as { name: string }[]).map((x) => (x === a ? { name: a.name, state: 'present-unknown-value' } : x)) }]);
      for (const [name, change] of changes) {
        const observations = inOrganization.observations.map((x) => (x === o ? { ...x, content: { ...content, ...change } } : x));
        const { gaps } = observedEvidence(snapshotOf(observations, inOrganization.files, inOrganization.config), null, [declared]);
        const what = `${JSON.stringify((o['subject'] as Json)['policyId'] ?? (o['subject'] as Json)['arn'] ?? (o['subject'] as Json)['kind'])} ${name}`;
        if (gaps.length > 0) asked.push(what);
        else quiet.push(`${what} ${JSON.stringify(await outcome(spec, observations, inOrganization))}`);
      }
    }
    // The two policies of AWS and of the account that let everything be are read the same whoever made them.
    expect(quiet.sort()).toEqual([`"${NEW}" awsManaged [true,"VALIDATED"]`, `"${NEW}" policyId [true,"VALIDATED"]`, '"p-FullAWSAccess" awsManaged [true,"VALIDATED"]'].sort());
    expect(asked.filter((s) => !s.includes(' network.'))).toEqual(['"account-membership" parentId', '"organization" managementAccountId', '"organization" rootId', '"organization" policyTypes', '"p-RCPFullAWSAccess" awsManaged', `"${NEW}" defaultVersionId`, `"${BOB}" uniqueId`, `"${APP}" uniqueId`, `"${own}" KeyManager`]);
    // One by one, against the product: the gate asks for no value in vain here.
    const without = (kind: string, name: string): readonly Observation[] => inOrganization.observations.map((o) => ((o['subject'] as Json)['kind'] === kind && (o['content'] as Json | null)?.[name] !== undefined ? { ...o, content: { ...(o['content'] as Json), ...UNREAD[name] } } : o));
    for (const [kind, name] of [['account-membership', 'parentId'], ['organization', 'policyTypes'], ['org-policy', 'awsManaged'], ['managed-policy', 'defaultVersionId']] as const) expect([name, await outcome(spec, without(kind, name), inOrganization)]).toEqual([name, [true, 'UNKNOWN']]);

  });

  it('is only what changes no outcome', async () => {
    for (const spec of [said(), said(own), said(undefined, true)]) {
      const declared = PathSpec.parse(spec);
      expect(observedEvidence(w.snapshot, null, [declared]).gaps).toEqual([]);
      expect(await outcome(spec, w.observations)).toEqual([true, 'VALIDATED']);
      const quiet = w.observations.filter((o) => observedEvidence(without(w, (s) => s === subjectOf(o)), null, [declared]).gaps.length === 0);
      expect(quiet.length).toBeGreaterThan(2);
      // One by one the comparison is long: together they are less evidence than any of them alone.
      expect(await outcome(spec, w.observations.filter((o) => !quiet.includes(o)))).toEqual([true, 'VALIDATED']);
    }
    // The comparison can fail: what the gate asks for changes the outcome.
    for (const [spec, arn] of [[said(), BUCKET], [said(own), own], [said(undefined, true), SUBNET]] as const) expect(await outcome(spec, w.observations.filter((o) => !subjectOf(o).includes(arn)))).toEqual([true, 'UNKNOWN']);
  });
});
