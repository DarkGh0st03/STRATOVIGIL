// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A user who asks for a role assumption, with evidence about the groups of
 * the account: `bob` is in `ops`, not in `dev`. Every inventory of the world
 * is complete unless the case says otherwise. Synthetic evidence only.
 */
import { REQUEST_SPEC_SCHEMA, type DeclaredKeyDomain, type GroupEvidence, type RequestSpec } from '../../src/domain/index.js';
import type { SuppliedRequestInput } from '../../src/application/request-classification.js';
import { adaptGroupEvidence } from '../../src/evidence/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import type { GroupEvidenceSupply } from '../../src/validation/index.js';
import { CONFIG, G, P, U, World, gid, pid, review, uid } from '../evidence/group-world.js';
import { world as m1World, type World as M1World } from '../evidence/m1-adapter-world.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, buildWorld, type WorldSpec } from '../validation/world.js';
import { TARGET, doc, trusts } from './request-world.js';

export const BOB = U('bob');
export const BOB_ID = uid(7);
/** Descriptions come before the listings: what a listing leaves out was there to be listed. */
export const DESCRIBED = '2026-11-30T00:30:00Z';
export const LISTED = '2026-11-30T12:00:00Z';
export const LATER = '2026-11-30T18:00:00Z';
export const OPS = { arn: G('ops'), groupId: gid(1) };
export const DEV = { arn: G('dev'), groupId: gid(2) };
export const ADMIN = P('Admin');

export interface GroupCase {
  /** Inline policies of `ops` and of `dev`, and the managed policy attached to `ops`. */
  readonly ops?: Readonly<Record<string, object | string>>;
  readonly dev?: Readonly<Record<string, object>>;
  readonly managed?: object;
  /** Inline policies of the user itself. */
  readonly inline?: Readonly<Record<string, object>>;
  readonly trust?: object;
  readonly spec?: Partial<RequestSpec>;
  readonly domains?: readonly DeclaredKeyDomain[];
  readonly world?: Partial<WorldSpec>;
  /** The groups the user's own listing names; null: it was not collected. */
  readonly groups?: readonly { readonly arn: string; readonly groupId: string }[] | null;
  readonly groupsTruncated?: boolean;
  readonly groupsAt?: string;
  /** The members the listings of the groups name; undefined: as the user's own listing says. */
  readonly opsMembers?: readonly { readonly arn: string; readonly userId: string }[];
  readonly devMembers?: readonly { readonly arn: string; readonly userId: string }[];
  readonly devDescribedAt?: string;
  /** The unique identifier of the user in the group evidence. */
  readonly userId?: string;
  readonly inlineTruncated?: boolean;
  readonly managedListing?: 'complete' | 'truncated' | 'missing';
  readonly defaultVersion?: 'known' | 'unknown';
  /** The last word on the bundle. */
  readonly more?: (w: World) => void;
  readonly maxCells?: number;
}

/** The group evidence of a case, with the documents it names. */
export function groupWorld(c: GroupCase): World {
  const w = new World();
  const id = c.userId ?? BOB_ID;
  const me = [{ arn: BOB, userId: id }];
  const at = LISTED;
  w.group(OPS.arn, OPS.groupId, { at: DESCRIBED });
  w.group(DEV.arn, DEV.groupId, { at: c.devDescribedAt ?? DESCRIBED });
  w.user(BOB, id, { at: DESCRIBED });
  if (c.groups !== null) w.userGroups(BOB, c.groups ?? [OPS], { userId: id, at: c.groupsAt ?? at, truncated: c.groupsTruncated ?? false });
  if (c.opsMembers !== undefined || c.groups === undefined) w.members(OPS.arn, c.opsMembers ?? me, { groupId: OPS.groupId, at });
  if (c.devMembers !== undefined || c.groups === undefined) w.members(DEV.arn, c.devMembers ?? [], { groupId: DEV.groupId, at });
  for (const [group, policies] of [[OPS, c.ops ?? {}], [DEV, c.dev ?? {}]] as const) {
    w.inlineListing(group.arn, Object.keys(policies), { groupId: group.groupId, at, truncated: group === OPS && c.inlineTruncated === true });
    for (const [name, d] of Object.entries(policies)) w.inlinePolicy(group.arn, name, w.doc(`${group.groupId}-${name}.json`, typeof d === 'string' ? d : JSON.stringify(d)), { groupId: group.groupId, at });
    if (group === OPS && c.managedListing === 'missing') continue;
    const attached = group === OPS && c.managed !== undefined ? [ADMIN] : [];
    w.managedListing(group.arn, attached, { groupId: group.groupId, at, truncated: group === OPS && c.managedListing === 'truncated' });
  }
  if (c.managed !== undefined) {
    if (c.defaultVersion !== 'unknown') w.policy(ADMIN, pid(1), 'v2', { at });
    w.version(ADMIN, 'v2', c.defaultVersion === 'unknown' ? 'unknown' : true, w.doc('admin-v2.json', JSON.stringify(c.managed)), { at });
  }
  c.more?.(w);
  return w;
}

/** The evidence and the adapter output of a group world, joined to an M1 world. */
export function joined(m1: M1World, w: World): GroupEvidenceSupply & { readonly evidence: GroupEvidence } {
  const config = { ...CONFIG, scope: m1.snapshot.scope };
  const bundle = w.bundle();
  const { evidence } = review(w, { ...config, scope: { partition: config.scope.partition, accountIds: config.scope.accountIds } }, bundle);
  const r = adaptGroupEvidence({ m1, group: { evidence, bundleBytes: new TextEncoder().encode(JSON.stringify(bundle)), config: { ...CONFIG, scope: { partition: config.scope.partition, accountIds: config.scope.accountIds } }, documents: w.documents } });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return { evidence, output: r.value };
}

const textOf = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

/** The evidence about the groups of `bob` for the first position of a history. */
export const groupsOf =
  (c: GroupCase, userId: string) =>
  (m1: M1World): { readonly supply: GroupEvidenceSupply; readonly files: Readonly<Record<string, string>> } => {
    const w = groupWorld({ ...c, userId });
    return { supply: joined(m1, w), files: Object.fromEntries([...w.documents].map(([name, bytes]) => [`group-${name}`, textOf(bytes)])) };
  };

/** The request of the user, with the evidence about its groups. */
export function suppliedByUser(c: GroupCase, evaluator: Evaluator): SuppliedRequestInput & { readonly groupEvidence: ReturnType<typeof joined> } {
  const built = buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: c.inline ?? {}, boundary: null },
      { arn: TARGET, type: 'role', trust: c.trust ?? doc(trusts()), boundary: null },
    ],
    ...c.world,
  });
  const m1 = m1World(built.observations, built.files, built.config);
  const w = groupWorld(c);
  const store = MemoryStore.of({ ...built.files, ...Object.fromEntries([...w.documents].map(([name, bytes]) => [`group-${name}`, textOf(bytes)])) });
  const spec = {
    schema: REQUEST_SPEC_SCHEMA,
    requestId: 'req-1',
    principalArn: BOB,
    action: 'sts:AssumeRole',
    resourceArn: TARGET,
    resourceAccountId: MEMBER,
    sessionPolicy: { state: 'unknown' },
    network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
    declaredContext: [],
    ...c.spec,
  };
  return { snapshot: m1.snapshot, spec, domains: c.domains ?? [], store, evaluator, groupEvidence: joined(m1, w), ...(c.maxCells === undefined ? {} : { limits: { maxCells: c.maxCells } }) };
}
