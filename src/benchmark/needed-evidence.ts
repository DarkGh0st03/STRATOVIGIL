// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The observations that the principals of a declared path need, one by one
 * (M7b, MC7). A class can be observed for somebody else, and the normalizers
 * list only what they were shown: what nobody looked at is in neither. Here it
 * becomes a gap of its own.
 *
 * Only the absence of an observation is reported. One that was made and is
 * denied, stale, incomplete or rejected is a gap of the normalizer, with one
 * exception: the group evidence does not list an incomplete list of a user's
 * groups. No result is read. Where the evidence has more than one value, each
 * is followed, so a conflict never makes the need smaller.
 */
import type { CandidatePath, EvidenceClass, EvidenceGap, GroupEvidence, GroupEvidenceClass, Snapshot } from '../domain/index.js';

/** The code of a need that no observation in scope answers. */
export const NOT_OBSERVED = 'not-observed';
export const LIST_INCOMPLETE = 'user-groups-incomplete';

type Transitions = Pick<CandidatePath, 'transitions'>;
type Entity = CandidatePath['transitions'][number]['actor'];

const IAM_USER = /^arn:[^:]*:iam::[^:]*:user\//;
/** Bounds the walk to the root if the evidence has a circle or a very long chain. */
const MAX_LEVELS = 64;

const accountOf = (e: Entity): string | null => (e.kind === 'account' ? e.accountId : e.kind === 'principal' ? (/^arn:[^:]*:[^:]*:[^:]*:(\d{12}):/.exec(e.arn)?.[1] ?? null) : null);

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

  constructor(snapshot: Snapshot) {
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
  attachedTo(name: string, slotClass: string): readonly string[] {
    return [...(this.attached.get(JSON.stringify([name, slotClass])) ?? [])];
  }
}

type Missing = (kind: EvidenceClass, subject: string) => void;

function principalNeeds(looked: Looked, arn: string, missing: Missing): void {
  if (!looked.has('principal', arn)) missing('principal', arn);
  for (const c of ['identity-inline', 'identity-managed-attachment'] as const) if (!looked.has('slot-listing', arn, c)) missing('slot-listing', `${arn} ${c}`);
  if (!looked.has('permissions-boundary', arn, 'permissions-boundary')) missing('permissions-boundary', arn);
  for (const c of ['identity-managed-attachment', 'permissions-boundary']) for (const policy of looked.attachedTo(arn, c)) if (!looked.hasPolicy('managed-policy', policy)) missing('managed-policy', policy);
}

/** The account from itself up to the root, as far as the evidence tells. */
function levelsOf(looked: Looked, account: string, missing: Missing): readonly string[] {
  const levels = new Set([account]);
  for (const level of levels) {
    if (levels.size > MAX_LEVELS) break;
    for (const parent of looked.valuesOf(level, 'org.parentId')) {
      if (parent.startsWith('ou-') && !looked.has('organizational-unit', parent)) missing('organizational-unit', parent);
      if (/^(?:ou|r)-/.test(parent)) levels.add(parent);
    }
  }
  return [...levels];
}

const POLICY_TYPE = { 'scp-attachment': 'SERVICE_CONTROL_POLICY', 'rcp-attachment': 'RESOURCE_CONTROL_POLICY' } as const;

/** The membership of an account, and the policies of its organization of one type. */
function accountNeeds(looked: Looked, account: string, slotClass: keyof typeof POLICY_TYPE, missing: Missing): void {
  for (const kind of ['account', 'account-membership'] as const) if (!looked.has(kind, account)) missing(kind, account);
  const organizations = looked.valuesOf(account, 'org.organizationId').filter((o) => o.startsWith('o-'));
  for (const organization of organizations) if (!looked.has('organization', organization)) missing('organization', organization);
  const subject = (o: string): boolean => {
    const types = looked.valuesOf(o, `org.policyType.${POLICY_TYPE[slotClass]}`);
    const managed = looked.valuesOf(o, 'org.managementAccountId');
    // The management account is under no organization policy; a type that is off has none.
    return !(managed.length === 1 && managed[0] === account) && !(types.length === 1 && types[0] === 'known-absent');
  };
  if (!organizations.some(subject)) return;
  for (const level of levelsOf(looked, account, missing)) {
    if (!looked.has('slot-listing', level, slotClass)) missing('slot-listing', `${level} ${slotClass}`);
    for (const policy of looked.attachedTo(level, slotClass)) if (!looked.hasPolicy('org-policy', policy)) missing('org-policy', policy);
  }
}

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

/** What the principals of the paths need and nobody looked at. */
export function neededEvidence(paths: readonly Transitions[], snapshot: Snapshot, groups: GroupEvidence | null): readonly EvidenceGap[] {
  const looked = new Looked(snapshot);
  const gaps: EvidenceGap[] = [];
  const missing: Missing = (kind, subject) => void gaps.push({ kind: `snapshot:${kind}`, code: NOT_OBSERVED, subject });
  for (const { family, actor, target } of paths.flatMap((p) => p.transitions)) {
    for (const e of [actor, target]) if (e.kind === 'principal') principalNeeds(looked, e.arn, missing);
    // A role that is assumed is read through its trust policy.
    if (family === 'assume-role' && target.kind === 'principal' && !looked.has('trust-policy', target.arn, 'trust-policy')) missing('trust-policy', target.arn);
    const [asks, holds] = [accountOf(actor), accountOf(target)];
    if (asks !== null) accountNeeds(looked, asks, 'scp-attachment', missing);
    if (holds !== null) accountNeeds(looked, holds, 'rcp-attachment', missing);
    if (groups !== null && actor.kind === 'principal' && IAM_USER.test(actor.arn)) gaps.push(...groupNeeds(groups, actor.arn));
  }
  return gaps;
}
