// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a validated group adapter output says of the membership of one user in
 * one group (M4a).
 *
 * The overlay answers about exact keys. Under a complete listing, a slot
 * whose key the listing does not hold is `known-absent`, and that is right for
 * the key. It is not yet a statement about an identity: a key is a name and a
 * unique id, so a renamed user has two keys, and a key without a unique id
 * names no particular incarnation. This query reads the exact slot, leaves it
 * as it is, and gives an absence only when the evidence supports one:
 *
 * - an observed slot (`present`, `conflicting`, or absent by its own records)
 *   keeps its meaning;
 * - an absence read from a complete listing stays an absence only when both
 *   parties have a recorded unique id and no current listing, of either
 *   direction, names a membership that may be the same one;
 * - everything else is `unknown`, with the reason and the possible matches.
 *
 * Two parties may be the same when their unique ids are equal, whatever their
 * names, or when a unique id is missing and the names are equal. A possible
 * match is reported and never merged: no alias is inferred, and a possible
 * match never makes a membership `present`. An identity without a recorded
 * unique id under another name is not found this way.
 *
 * Observed evidence only: hypothetical writes are not an input, and the result
 * derives no permission.
 */
import {
  GROUP_ADAPTER_LIMITS,
  GROUP_SUBJECT_KIND,
  GroupMembershipQuery,
  type GroupAdapterIssue,
  type GroupMembershipView,
  type GroupMembershipViewAsOf,
  type GroupOverlayAdapterOutput,
  type MembershipUnknownReason,
  type PossibleMembership,
  type StateFreshnessAssessment,
} from '../domain/index.js';
import { encodeGroupSlotKey, entityOf, isValidatedGroupAdapterOutput, type GroupAdapterResult, type NamedEntity } from './group-adapter.js';
import { encodeM1Subject } from './m1-adapter.js';
import { viewSlot } from './overlay.js';
import { viewSlotAsOf, type StateFreshnessResult } from './state-freshness.js';

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Whether two keys of the same type may be one identity. */
const mayBeSame = (a: NamedEntity, b: NamedEntity): boolean => (a.uniqueId !== null && b.uniqueId !== null ? a.uniqueId === b.uniqueId : a.name === b.name);

const sameKeys = (a: Pick<PossibleMembership, 'group' | 'user'>, b: Pick<PossibleMembership, 'group' | 'user'>): boolean => a.group === b.group && a.user === b.user;

interface Named extends PossibleMembership {
  readonly groupEntity: NamedEntity;
  readonly userEntity: NamedEntity;
}

/** The memberships the current listings of an output name, by what can identify their user. Outputs are frozen: computed once. */
const NAMED = new WeakMap<GroupOverlayAdapterOutput, ReadonlyMap<string, readonly Named[]>>();

const handles = (e: NamedEntity): string[] => [`name\u0000${e.name}`, ...(e.uniqueId === null ? [] : [`id\u0000${e.uniqueId}`])];

function namedIn(output: GroupOverlayAdapterOutput): ReadonlyMap<string, readonly Named[]> {
  const cached = NAMED.get(output);
  if (cached !== undefined) return cached;
  const index = new Map<string, Named[]>();
  const owners = new Map(output.group.subjects.map((s) => [s.subject, s.owner] as const));
  for (const l of output.group.listings) {
    const owner = owners.get(l.subject);
    if (owner === undefined || l.applicability.state !== 'current') continue;
    for (const k of l.members) {
      const pair = k.by === 'member' ? { observedBy: 'group-membership' as const, group: owner, user: k.member } : k.by === 'group' ? { observedBy: 'user-group-membership' as const, group: k.group, user: owner } : null;
      if (pair === null) continue;
      const named: Named = { ...pair, inventoryId: l.inventoryId, groupEntity: entityOf(pair.group), userEntity: entityOf(pair.user) };
      for (const h of handles(named.userEntity)) {
        const list = index.get(h);
        if (list === undefined) index.set(h, [named]);
        else list.push(named);
      }
    }
  }
  NAMED.set(output, index);
  return index;
}

const orderOf = (p: PossibleMembership): string => [p.group, p.user, p.observedBy, p.inventoryId].join('\u0000');

/** The memberships named under other keys that may be the asked one. */
function possibleMatches(output: GroupOverlayAdapterOutput, q: GroupMembershipQuery, group: NamedEntity, user: NamedEntity): PossibleMembership[] {
  const index = namedIn(output);
  const found = new Set(handles(user).flatMap((h) => index.get(h) ?? []));
  return [...found]
    .filter((n) => !sameKeys(n, q) && mayBeSame(n.userEntity, user) && mayBeSame(n.groupEntity, group))
    .map(({ observedBy, group: g, user: u, inventoryId }) => ({ observedBy, group: g, user: u, inventoryId }))
    .sort((a, b) => byText(orderOf(a), orderOf(b)));
}

interface Asked {
  readonly query: GroupMembershipQuery;
  readonly group: NamedEntity;
  readonly user: NamedEntity;
  readonly slot: { readonly subjectKind: string; readonly subject: string; readonly slotClass: string; readonly slotKey: { readonly by: 'name'; readonly name: string } };
}

/** Whether a key reads as an identity id or an `unresolved:` key of the given type. */
const isOfType = (key: string, e: NamedEntity, type: 'group' | 'user'): boolean => (e.attributed || key.startsWith('unresolved:')) && e.name.split(':')[1] === type;

function asked(output: GroupOverlayAdapterOutput, query: unknown): GroupAdapterResult<Asked> {
  if (!isValidatedGroupAdapterOutput(output)) return { ok: false, issues: [{ code: 'unvalidated-output', pointer: '', message: 'the output was not validated by the group adapter module; validate it first' }] };
  const parsed = GroupMembershipQuery.safeParse(query);
  if (!parsed.success) return { ok: false, issues: parsed.error.issues.slice(0, GROUP_ADAPTER_LIMITS.maxIssues).map((i): GroupAdapterIssue => ({ code: i.code === 'too_big' ? 'bounds' : 'malformed', pointer: `/query${i.path.map((p) => `/${String(p)}`).join('')}`.slice(0, 512), message: i.message.slice(0, GROUP_ADAPTER_LIMITS.maxTextLength) })) };
  const q = parsed.data;
  const parties = { group: entityOf(q.group), user: entityOf(q.user) };
  const wrong = (['group', 'user'] as const).filter((type) => !isOfType(q[type], parties[type], type));
  if (wrong.length > 0) return { ok: false, issues: wrong.map((type) => ({ code: 'malformed', pointer: `/query/${type}`, message: `not the identity id or unresolved key of a ${type}` })) };
  const [owner, slotKey] = q.observedBy === 'group-membership' ? [q.group, { by: 'member', member: q.user } as const] : [q.user, { by: 'group', group: q.group } as const];
  return { ok: true, value: { query: q, ...parties, slot: { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(owner), slotClass: q.observedBy, slotKey: { by: 'name', name: encodeGroupSlotKey(slotKey) } } } };
}

type Exact = Pick<GroupMembershipView['slot']['observed'], 'status' | 'origin'>;

/** The meaning of an exact slot for the two identities of the query. */
function interpreted(output: GroupOverlayAdapterOutput, a: Asked, exact: Exact): Omit<GroupMembershipView, 'slot'> {
  const possible = possibleMatches(output, a.query, a.group, a.user);
  let unknownReason: MembershipUnknownReason | null = null;
  if (exact.status === 'unknown') unknownReason = 'slot-unknown';
  else if (exact.origin === 'listing') {
    if (a.group.uniqueId === null || a.user.uniqueId === null || !a.group.attributed || !a.user.attributed) unknownReason = 'party-not-identified';
    else if (possible.length > 0) unknownReason = 'possible-match';
  }
  return { query: a.query, status: unknownReason === null ? exact.status : 'unknown', unknownReason, possible: possible.slice(0, GROUP_ADAPTER_LIMITS.maxPossibleMatches), possibleTotal: possible.length };
}

/**
 * The membership of one user in one group, as the listing of one direction and
 * every current listing of the output support it. The exact slot is returned
 * unchanged next to it.
 */
export function viewGroupMembership(output: GroupOverlayAdapterOutput, query: unknown): GroupAdapterResult<GroupMembershipView> {
  const a = asked(output, query);
  if (!a.ok) return a;
  const slot = viewSlot(output.overlay, output.state, a.value.slot);
  if (!slot.ok) throw new Error(`group membership: no view of a slot of a validated output: ${slot.issues[0]?.message ?? ''}`);
  return { ok: true, value: deepFreeze({ ...interpreted(output, a.value, slot.value.observed), slot: slot.value }) };
}

/**
 * The same at the analysis time of an assessment of the state of the output.
 * A membership that only expired evidence names is still a possible match: age
 * removes support, it does not establish an absence.
 */
export function viewGroupMembershipAsOf(output: GroupOverlayAdapterOutput, assessment: StateFreshnessAssessment, query: unknown): StateFreshnessResult<GroupMembershipViewAsOf> {
  const a = asked(output, query);
  if (!a.ok) return { ok: false, issues: a.issues.map((i) => ({ code: i.code === 'malformed' || i.code === 'bounds' ? i.code : 'adapter-rejected', pointer: i.pointer, message: i.message })) };
  const slot = viewSlotAsOf(output.overlay, output.state, assessment, a.value.slot);
  if (!slot.ok) return slot;
  return { ok: true, value: deepFreeze({ ...interpreted(output, a.value, slot.value.current), slot: slot.value }) };
}
