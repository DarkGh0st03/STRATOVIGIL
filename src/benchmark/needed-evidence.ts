// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The observations that a declared path needs about its principals, the
 * resources it reaches and the network it declares, one by one (M7b, MC7). A class can be observed for somebody else, and the normalizers
 * list only what they were shown: what nobody looked at is in neither. Here it
 * becomes a gap of its own.
 *
 * Only what nobody observed is reported. An observation that was made and is
 * denied, stale, incomplete or rejected is a gap of the normalizer. It does not
 * list three things, which are therefore here: an incomplete list of the groups
 * of a user, a value that an observation says it could not read, and what the
 * network attributes of a resource leave out or say in a form that nobody
 * reads. No result is read. Where the evidence has more than one value, each is
 * followed, so a conflict never makes the need smaller.
 */
import { RequestSpec, type CandidatePath, type EvidenceClass, type EvidenceGap, type GroupEvidence, type GroupEvidenceClass, type PathSpec, type Snapshot } from '../domain/index.js';
import { OPERATION_CATALOG } from '../transitions/index.js';
import { NETWORK_ATTRIBUTES } from '../validation/index.js';

/** The code of a need that no observation in scope answers. */
export const NOT_OBSERVED = 'not-observed';
export const LIST_INCOMPLETE = 'user-groups-incomplete';
export const NETWORK_LIST_INCOMPLETE = 'network-list-incomplete';
/** An attribute with a name that is not read, or a value of another kind than the attribute has. */
export const NETWORK_NOT_READ = 'network-attribute-not-read';
/** Fresh observations of one resource that do not all say the same of its network. */
export const NETWORK_DIFFERS = 'network-observations-differ';

/** What a path says of itself: who acts on what, the steps with their parameters, and the requests. */
export type DeclaredPath = Pick<PathSpec, 'candidate' | 'steps' | 'requests'>;
type Entity = CandidatePath['transitions'][number]['actor'];

const KEY = /^arn:[^:]*:kms:/;
const IAM_USER = /^arn:[^:]*:iam::[^:]*:user\//;
/** Bounds the walk to the root if the evidence has a circle or a very long chain. */
const MAX_LEVELS = 64;

const accountIn = (arn: string): string | null => /^arn:[^:]*:[^:]*:[^:]*:(\d{12}):/.exec(arn)?.[1] ?? null;
const accountOf = (e: Entity): string | null => (e.kind === 'account' ? e.accountId : e.kind === 'principal' ? accountIn(e.arn) : null);
/** What the evidence has for a resource: the bucket for an object of Amazon S3. */
const evidenced = (arn: string): string => /^arn:[^:]*:s3:::[^/]+/.exec(arn)?.[0] ?? arn;

/** The parts of a subject key that name something: the subject itself, or the owner and the class of a slot or a listing. */
function named(subjectKey: string): { readonly name: string; readonly slotClass: string } | null {
  const text = (value: unknown): string | null => (typeof value === 'string' ? value : null);
  const nameOf = (s: Readonly<Record<string, unknown>>): string | null => text(s['arn']) ?? text(s['accountId']) ?? text(s['organizationId']) ?? text(s['ouId']) ?? text(s['rootId']) ?? text(s['policyId']);
  const subject = JSON.parse(subjectKey) as Readonly<Record<string, unknown>>;
  const owner = subject['owner'];
  const name = nameOf(typeof owner === 'object' && owner !== null ? (owner as Readonly<Record<string, unknown>>) : subject);
  return name === null ? null : { name, slotClass: text(subject['slotClass']) ?? '' };
}

/** What was looked at in the scope, by class, name and class of the slot. */
class Looked {
  private readonly seen = new Set<string>();
  /** Policies that were found without a document. */
  private readonly bare = new Set<string>();
  private readonly values = new Map<string, Set<string>>();
  private readonly attached = new Map<string, Set<string>>();
  private readonly networks = new Map<string, NetworkSaid>();
  private readonly snapshot: Snapshot;

  constructor(snapshot: Snapshot) {
    this.snapshot = snapshot;
    for (const o of snapshot.observations) {
      const n = o.scope.state === 'in-scope' ? named(o.subjectKey) : null;
      if (n === null) continue;
      const key = JSON.stringify([o.evidenceClass, n.name, n.slotClass]);
      if (o.status === 'ok' && o.documents.length === 0) this.bare.add(key);
      this.seen.add(key);
    }
    const names = new Map(snapshot.identities.map((i) => [i.identityId, i.arn ?? i.nativeId]));
    const put = (to: Map<string, Set<string>>, key: string, value: string): void => void to.set(key, (to.get(key) ?? new Set()).add(value));
    for (const a of snapshot.assertions) put(this.values, JSON.stringify([names.get(a.subject) ?? a.subject, a.predicate]), a.value.state === 'present' ? String(a.value.value) : a.value.state);
    for (const s of snapshot.policySlots) {
      const key = JSON.stringify([names.get(s.owner) ?? s.owner, s.slotClass]);
      const target = s.content.state === 'attached-policy' ? s.content.target : s.slotKey;
      if (s.status === 'known-absent') continue;
      if (target.by === 'policy-arn') put(this.attached, key, target.policyArn);
      if (target.by === 'org-policy-id') put(this.attached, key, target.policyId);
    }
  }
  has(kind: EvidenceClass, name: string, slotClass = ''): boolean {
    return this.seen.has(JSON.stringify([kind, name, slotClass]));
  }
  /** Whether the policy was looked at, and came with a document if it was found. */
  hasPolicy(kind: 'managed-policy' | 'org-policy', name: string): boolean {
    return this.has(kind, name) && !this.bare.has(JSON.stringify([kind, name, '']));
  }
  valuesOf(name: string, predicate: string): readonly string[] {
    return [...(this.values.get(JSON.stringify([name, predicate])) ?? [])];
  }
  /** Whether an observation says something of it, be it that there is none. */
  tells(name: string, predicate: string): boolean {
    return this.valuesOf(name, predicate).some((v) => !UNSAID.includes(v));
  }
  /** What each observation of a resource says of its network: the fresh ones, or all when none is. */
  networkOf(arn: string): NetworkSaid {
    const known = this.networks.get(arn);
    if (known !== undefined) return known;
    const ids = new Set(this.snapshot.identities.flatMap((i) => (i.arn === arn ? [i.identityId] : [])));
    const own = this.snapshot.assertions.filter((a) => ids.has(a.subject));
    const current = own.filter((a) => a.freshness === 'fresh');
    const by = new Map<string, Map<string, Fact>>();
    for (const { evidence, predicate, value: v } of current.length > 0 ? current : own) {
      for (const observation of evidence) {
        const said = by.get(observation) ?? new Map<string, Fact>();
        by.set(observation, said);
        if (predicate.startsWith(NETWORK)) said.set(predicate.slice(NETWORK.length), v.state === 'known-absent' ? null : v.state === 'present' && (typeof v.value === 'string' || typeof v.value === 'boolean') ? v.value : undefined);
      }
    }
    const found = { fresh: current.length > 0, said: [...by.values()] };
    this.networks.set(arn, found);
    return found;
  }
  /** The accounts or the regions that the evidence has for a resource. */
  placesOf(arn: string, place: 'accountId' | 'region'): readonly string[] {
    return this.snapshot.identities.flatMap((i) => (i.arn === arn ? (i[place] ?? []) : []));
  }
  attachedTo(name: string, slotClass: string): readonly string[] {
    return [...(this.attached.get(JSON.stringify([name, slotClass])) ?? [])];
  }
}

/** The states of a value that say nothing: it is there and was not read, or whether it is there is not known. */
const UNSAID: readonly string[] = ['present-unknown-value', 'unknown-presence'];
const NETWORK = 'resource.attr.network.';
type NetworkKind = keyof typeof NETWORK_ATTRIBUTES;
/** The value of a network attribute: null when it was observed to be absent, undefined when it was not read. */
type Fact = string | boolean | null | undefined;
interface NetworkSaid {
  readonly fresh: boolean;
  readonly said: readonly ReadonlyMap<string, Fact>[];
}

type Missing = (kind: EvidenceClass, subject: string, code?: string) => void;

/** A managed policy with its document, and which version is the default one. */
function policyNeeds(looked: Looked, policy: string, missing: Missing): void {
  if (!looked.hasPolicy('managed-policy', policy)) missing('managed-policy', policy);
  else if (!looked.tells(policy, 'iam.defaultVersionId')) missing('managed-policy', `${policy} defaultVersionId`);
}

function principalNeeds(looked: Looked, arn: string, missing: Missing): void {
  if (!looked.has('principal', arn)) missing('principal', arn);
  for (const c of ['identity-inline', 'identity-managed-attachment'] as const) if (!looked.has('slot-listing', arn, c)) missing('slot-listing', `${arn} ${c}`);
  if (!looked.has('permissions-boundary', arn, 'permissions-boundary')) missing('permissions-boundary', arn);
  for (const c of ['identity-managed-attachment', 'permissions-boundary']) for (const policy of looked.attachedTo(arn, c)) policyNeeds(looked, policy, missing);
}

/** The account from itself up to the root, as far as the evidence tells. */
function levelsOf(looked: Looked, account: string, missing: Missing): readonly string[] {
  const levels = new Set([account]);
  for (const level of levels) {
    if (levels.size > MAX_LEVELS) break;
    if (level === account && !looked.tells(account, 'org.parentId')) missing('account-membership', `${account} parentId`);
    for (const parent of looked.valuesOf(level, 'org.parentId')) {
      if (parent.startsWith('ou-') && !looked.has('organizational-unit', parent)) missing('organizational-unit', parent);
      if (/^(?:ou|r)-/.test(parent)) levels.add(parent);
    }
  }
  return [...levels];
}

const isOnly = (values: readonly string[], value: string): boolean => values.length === 1 && values[0] === value;
const POLICY_TYPE = { 'scp-attachment': 'SERVICE_CONTROL_POLICY', 'rcp-attachment': 'RESOURCE_CONTROL_POLICY' } as const;

/** The membership of an account, and the policies of its organization of one type. */
function accountNeeds(looked: Looked, account: string, slotClass: keyof typeof POLICY_TYPE, missing: Missing): void {
  for (const kind of ['account', 'account-membership'] as const) if (!looked.has(kind, account)) missing(kind, account);
  const organizations = looked.valuesOf(account, 'org.organizationId').filter((o) => o.startsWith('o-'));
  for (const organization of organizations) if (!looked.has('organization', organization)) missing('organization', organization);
  // The management account is under no organization policy; a type that is off has none.
  const type = `org.policyType.${POLICY_TYPE[slotClass]}`;
  const under = organizations.filter((o) => !isOnly(looked.valuesOf(o, 'org.managementAccountId'), account) && !isOnly(looked.valuesOf(o, type), 'known-absent'));
  if (under.length === 0) return;
  for (const o of under) if (looked.has('organization', o)) for (const what of ['org.managementAccountId', 'org.rootId', type]) if (!looked.tells(o, what)) missing('organization', `${o} ${what.slice('org.'.length)}`);
  for (const level of levelsOf(looked, account, missing)) {
    if (!looked.has('slot-listing', level, slotClass)) missing('slot-listing', `${level} ${slotClass}`);
    for (const policy of looked.attachedTo(level, slotClass)) {
      if (!looked.hasPolicy('org-policy', policy)) missing('org-policy', policy);
      // AWS attaches one resource control policy of its own everywhere: which one it is has to be known.
      else if (slotClass === 'rcp-attachment' && !looked.tells(policy, 'org.awsManaged')) missing('org-policy', `${policy} awsManaged`);
    }
  }
}

/** A bucket or a key: the resource, whose it is, its policy and what the organization says about it. */
function resourceNeeds(looked: Looked, asked: string, missing: Missing): void {
  const arn = evidenced(asked);
  const named = accountIn(arn);
  const accounts = named === null ? looked.placesOf(arn, 'accountId') : [named];
  if (!looked.has('resource', arn)) missing('resource', arn);
  else if (accounts.length === 0) missing('resource', `${arn} account`);
  if (!looked.has('resource-policy', arn, 'resource-policy')) missing('resource-policy', arn);
  for (const account of new Set(accounts)) accountNeeds(looked, account, 'rcp-attachment', missing);
  // No resource control policy is about a key of AWS: in an organization it has to be known whose key it is.
  const inOrganization = accounts.some((a) => looked.valuesOf(a, 'org.organizationId').some((o) => o.startsWith('o-') && !isOnly(looked.valuesOf(o, 'org.managementAccountId'), a)));
  if (KEY.test(arn) && looked.has('resource', arn) && inOrganization && !looked.tells(arn, 'resource.attr.KeyManager')) missing('resource', `${arn} KeyManager`);
}

/** The attributes that are true or false. The others are texts, and two of them can be absent. */
const FLAGS: readonly string[] = ['dns-support', 'dns-hostnames', 'amazon-dns', 'private-dns', 'private-dns-inbound-only'];
const MAY_BE_ABSENT: readonly string[] = ['route-table', 'outpost'];
/** The entries of the lists whose only value is that they are there. */
const ENTRY = /^(?:s3-endpoint|dns-override):/u;
/** Whether a value is one that the attribute can have. */
const fits = (name: string, value: Fact): boolean => (value === null ? MAY_BE_ABSENT.includes(name) : typeof value === (FLAGS.includes(name) ? 'boolean' : 'string') && (name !== 's3-prefix-list' || String(value).startsWith('pl-')));
const isAttribute = (kind: NetworkKind, name: string): boolean => NETWORK_ATTRIBUTES[kind].some((n) => (n.endsWith(':') ? name.startsWith(n) && name.length > n.length : name === n));

/** How a request leaves a subnet: the subnet, its VPC, the route table and the endpoints that the evidence names. */
function networkNeeds(looked: Looked, subnet: string, asked: string, missing: Missing): void {
  const home = subnet.slice(0, subnet.lastIndexOf(':') + 1);
  const said = (arn: string, name: string): readonly string[] => looked.networkOf(arn).said.flatMap((o) => { const v = o.get(name); return typeof v === 'string' ? [v] : []; });
  const isTrue = (arn: string, name: string): boolean => looked.networkOf(arn).said.some((o) => o.get(name) === true);
  const entriesOf = (arn: string, prefix: string): readonly string[] => [...new Set(looked.networkOf(arn).said.flatMap((o) => [...o.keys()].flatMap((k) => (k.startsWith(prefix) ? [k.slice(prefix.length)] : []))))];
  const checked = new Set<string>();
  /** What the evidence of a resource says as a whole: a value that nobody read, or an attribute that nobody knows, can be about anything. */
  const whole = (kind: NetworkKind, arn: string): void => {
    if (checked.has(arn)) return;
    checked.add(arn);
    const { fresh, said: all } = looked.networkOf(arn);
    const names = new Set(all.flatMap((o) => [...o.keys()]));
    for (const name of names) {
      if (all.some((o) => o.has(name) && o.get(name) === undefined)) missing('resource', `${arn} network.${name}`);
      else if (!isAttribute(kind, name) || (ENTRY.test(name) && all.some((o) => o.has(name) && o.get(name) !== true))) missing('resource', `${arn} network.${name}`, NETWORK_NOT_READ);
    }
    if (fresh && [...names].some((name) => new Set(all.map((o) => JSON.stringify([o.has(name), o.get(name)]))).size > 1)) missing('resource', `${arn} network`, NETWORK_DIFFERS);
  };
  /** Whether there is evidence of the resource; what it does not say of these attributes is missing, and so is the rest of a list. */
  const read = (kind: NetworkKind, arn: string, names: readonly string[], lists: readonly string[] = []): boolean => {
    if (!looked.has('resource', arn)) {
      missing('resource', arn);
      return false;
    }
    whole(kind, arn);
    const all = looked.networkOf(arn).said;
    for (const name of [...names, ...lists]) {
      const values = all.flatMap((o) => (o.has(name) ? [o.get(name)] : []));
      if (values.length === 0) missing('resource', `${arn} network.${name}`);
      else if (lists.includes(name) && values.some((v) => v !== undefined && v !== 'complete')) missing('resource', `${arn} network.${name}`, NETWORK_LIST_INCOMPLETE);
      else if (!lists.includes(name) && values.some((v) => v !== undefined && !fits(name, v))) missing('resource', `${arn} network.${name}`, NETWORK_NOT_READ);
    }
    return true;
  };
  const bucket = evidenced(asked);
  if (looked.has('resource', bucket) && looked.placesOf(bucket, 'region').length === 0) missing('resource', `${bucket} region`);
  const account = accountIn(subnet);
  if (account !== null) for (const kind of ['account', 'account-membership'] as const) if (!looked.has(kind, account)) missing(kind, account);
  if (!read('subnet', subnet, ['vpc', 'route-table', 'zone-type', 'outpost'])) return;
  const own = said(subnet, 'route-table');
  for (const id of new Set(said(subnet, 'vpc'))) {
    const vpc = `${home}vpc/${id}`;
    const byMain = looked.networkOf(subnet).said.some((o) => o.get('route-table') === null);
    if (!read('vpc', vpc, ['dns-support', 'dns-hostnames', 'amazon-dns', 's3-prefix-list', ...(byMain ? ['main-route-table'] : [])], ['s3-endpoints', 'dns-overrides'])) continue;
    const s3 = said(vpc, 's3-prefix-list');
    const routed = new Set<string>();
    for (const table of new Set([...own, ...(byMain ? said(vpc, 'main-route-table') : [])])) {
      const arn = `${home}route-table/${table}`;
      if (!read('route-table', arn, ['vpc'], ['routes'])) continue;
      const routes = entriesOf(arn, 'route:');
      if (routes.some((d) => d.startsWith('pl-') && !s3.includes(d))) read('vpc', vpc, ['dynamodb-prefix-list']);
      const used = routes.filter((d) => s3.includes(d));
      for (const d of used.length > 0 ? used : routes.filter((x) => x === '0.0.0.0/0')) {
        read('route-table', arn, [`route:${d}`, `route-state:${d}`]);
        for (const to of said(arn, `route:${d}`)) if (to.startsWith('vpce-')) routed.add(to);
      }
    }
    for (const id of new Set([...entriesOf(vpc, 's3-endpoint:'), ...routed])) {
      const endpoint = `${home}vpc-endpoint/${id}`;
      if (!read('vpc-endpoint', endpoint, ['vpc', 'service', 'type'])) continue;
      if (said(endpoint, 'type').includes('Interface')) read('vpc-endpoint', endpoint, ['private-dns', ...(isTrue(endpoint, 'private-dns') ? ['private-dns-inbound-only'] : [])]);
      if (!routed.has(id)) continue;
      read('vpc-endpoint', endpoint, ['state', 'dns-record-ip-type']);
      if (!looked.has('resource-policy', endpoint, 'resource-policy')) missing('resource-policy', endpoint);
    }
  }
}

/** The policy that an operation puts in place, when the policy is one that has an observation of its own. */
function policyPut({ operation, parameters }: Extract<DeclaredPath['steps'][number], { readonly kind: 'operation' }>): string | undefined {
  const entry = OPERATION_CATALOG.find((e) => e.operation === operation);
  return entry === undefined || entry.value === null || entry.slotClass === 'identity-inline' ? undefined : parameters[entry.value.parameter];
}

/** What a step or a request names beside who acts on what. */
function declaredNeeds(looked: Looked, { steps, requests }: DeclaredPath, missing: Missing): void {
  for (const step of steps) {
    if (step.kind === 'read-object') for (const arn of [step.objectArn, ...(step.encryption.state === 'kms' ? [step.encryption.keyArn] : [])]) resourceNeeds(looked, arn, missing);
    if (step.kind !== 'operation') continue;
    const policy = policyPut(step);
    if (policy !== undefined) policyNeeds(looked, policy, missing);
  }
  for (const { spec } of requests) {
    const { success, data } = RequestSpec.safeParse(spec);
    if (success && data.network.state === 'from-vpc-subnet') networkNeeds(looked, data.network.subnetArn, data.resourceArn, missing);
  }
}

/** The families whose target is a role that somebody assumes: whoever acts, or Amazon EC2 for the instance. */
const ASSUMED: readonly string[] = ['assume-role', 'pass-role-run-instances'];

function groupNeeds(groups: GroupEvidence, user: string): EvidenceGap[] {
  const gaps: EvidenceGap[] = [];
  const add = (kind: GroupEvidenceClass, code: string, subject: string): void => void gaps.push({ kind: `groups:${kind}`, code, subject });
  const lists = groups.userGroups.filter((l) => l.owner.arn === user);
  if (lists.length === 0) add('user-groups', NOT_OBSERVED, user);
  for (const l of lists) if (l.state !== 'complete-empty' && l.state !== 'complete-non-empty') add('user-groups', LIST_INCOMPLETE, l.inventoryId);
  const of = new Set([...lists.flatMap((l) => l.groups.map((g) => g.group.arn)), ...groups.memberships.filter((m) => m.members.some((x) => x.user.arn === user)).map((m) => m.owner.arn)]);
  for (const group of of) {
    if (!groups.policyInventories.some((p) => p.policyClass === 'group-inline' && p.owner.arn === group)) add('group-inline-listing', NOT_OBSERVED, group);
    if (!groups.policyInventories.some((p) => p.policyClass === 'group-managed-attachment' && p.owner.arn === group)) add('group-managed-listing', NOT_OBSERVED, group);
  }
  return gaps;
}

/** What the paths need and nobody looked at. */
export function neededEvidence(paths: readonly DeclaredPath[], snapshot: Snapshot, groups: GroupEvidence | null): readonly EvidenceGap[] {
  const looked = new Looked(snapshot);
  const gaps: EvidenceGap[] = [];
  const listed = new Set<string>();
  const missing: Missing = (kind, subject, code = NOT_OBSERVED) => {
    const key = JSON.stringify([kind, subject, code]);
    if (!listed.has(key)) gaps.push({ kind: `snapshot:${kind}`, code, subject });
    listed.add(key);
  };
  for (const path of paths) declaredNeeds(looked, path, missing);
  for (const { family, actor, target } of paths.flatMap((p) => p.candidate.transitions)) {
    for (const e of [actor, target]) if (e.kind === 'principal') principalNeeds(looked, e.arn, missing);
    if (target.kind === 'resource') resourceNeeds(looked, target.arn, missing);
    // A role that is assumed is read through its trust policy.
    if (ASSUMED.includes(family) && target.kind === 'principal' && !looked.has('trust-policy', target.arn, 'trust-policy')) missing('trust-policy', target.arn);
    const [asks, holds] = [accountOf(actor), accountOf(target)];
    if (asks !== null) accountNeeds(looked, asks, 'scp-attachment', missing);
    if (holds !== null) accountNeeds(looked, holds, 'rcp-attachment', missing);
    if (groups !== null && actor.kind === 'principal' && IAM_USER.test(actor.arn)) gaps.push(...groupNeeds(groups, actor.arn));
  }
  return gaps;
}
