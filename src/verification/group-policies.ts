// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The group policies of an IAM user, rebuilt from the normalized group
 * evidence (M4c; MC4).
 *
 * The engine reads the views of the group adapter. Here neither the adapter
 * nor its applicability query is used: the inventories of the evidence are
 * read directly, and every condition for a complete set is checked again. The
 * common root is the group normalizer. A set is complete or it is not
 * established: a missing group, a contradiction or a document that cannot be
 * read is a reason, never an empty set.
 */
import { ARTEFACT_JSON_LIMITS, type ArtifactRef, type GroupEvidence, type ScopedIdentity } from '../domain/index.js';
import { GROUP_EVIDENCE_VERSION } from '../evidence/index.js';
import { canonicalDigest, decodeJson, sha256Hex } from '../foundation/index.js';
import type { EvidenceView } from './evidence-view.js';

export interface GroupPolicy {
  readonly group: string;
  /** `inline:` and the name, or `managed:` and the ARN. */
  readonly entry: string;
  readonly document: unknown;
  readonly sha256: string;
}
export type GroupPolicySet = { readonly ok: true; readonly policies: readonly GroupPolicy[] } | { readonly ok: false; readonly reason: string };

type Identity = GroupEvidence['identities'][number];
type Inventory = Pick<GroupEvidence['memberships'][number], 'inventoryId' | 'owner' | 'applicability' | 'parts' | 'completeness' | 'state'>;

/** What stops the reading; caught by `groupPolicies` and nowhere else. */
class NotEstablished extends Error {}
const stop = (reason: string): never => {
  throw new NotEstablished(reason);
};

const complete = (i: Inventory): boolean => i.applicability.state === 'current' && i.completeness === 'complete' && (i.state === 'complete-empty' || i.state === 'complete-non-empty');

class Reading {
  private readonly at = new Map<string, number | null>();
  private readonly byId: ReadonlyMap<string, Identity>;
  private readonly e: GroupEvidence;
  constructor(e: GroupEvidence) {
    this.e = e;
    for (const o of e.observations) this.at.set(o.observationId, o.observedAt === 'unknown' ? null : Date.parse(o.observedAt));
    this.byId = new Map(e.identities.map((i) => [i.identityId, i]));
  }

  /** The incarnation the snapshot knows, as the group evidence describes it. */
  user(who: ScopedIdentity): Identity {
    if (who.uniqueId === 'unknown') return stop('the snapshot records no unique identifier of the user');
    const same = this.e.identities.filter((i) => i.entityType === 'user' && i.arn === who.arn && i.existence === 'current');
    const only = same[0];
    if (same.length !== 1 || only?.uniqueId !== who.uniqueId) return stop('the group evidence does not describe this incarnation of the user');
    return only;
  }

  group(id: string | null): Identity {
    const g = id === null ? undefined : this.byId.get(id);
    if (g?.entityType !== 'group' || g.existence !== 'current' || g.uniqueId === 'unknown') return stop('a group is not one current incarnation with a unique identifier');
    return g;
  }

  /** When a listing was first observed; null when a part has no time. */
  private first(i: Inventory): number | null {
    const times = i.parts.map((p) => this.at.get(p.observationId) ?? null);
    return times.length === 0 || times.includes(null) ? null : Math.min(...times.flatMap((t) => (t === null ? [] : [t])));
  }

  /** Whether what a complete listing leaves out was there to be listed. */
  private leavesOut(i: Inventory, ...parties: readonly Identity[]): boolean {
    const when = this.first(i);
    return complete(i) && when !== null && parties.every((p) => p.existence === 'current' && p.uniqueId !== 'unknown' && p.evidence.some((o) => (this.at.get(o) ?? Infinity) <= when));
  }

  /** The groups of the user: their own listing, not contradicted by any other. */
  groupsOf(user: Identity): Identity[] {
    const own = this.e.userGroups.filter((u) => (u.owner.identity === user.identityId || u.owner.arn === user.arn) && u.applicability.state !== 'historical');
    const listing = own[0];
    if (own.length !== 1 || listing?.owner.identity !== user.identityId || !complete(listing)) return stop('the listing of the groups of the user is missing, or not currently complete');
    const listed = listing.groups.map((entry) => {
      const g = this.group(entry.group.identity);
      if (entry.group.resolution !== 'resolved' || (entry.listedGroupId !== 'unknown' && entry.listedGroupId !== g.uniqueId)) return stop('a listed group is another incarnation');
      return g;
    });
    const mine = new Set(listed.map((g) => g.identityId));
    if (this.e.conflicts.some((c) => (c.predicate === 'group-membership' && c.subject.split('|').includes(user.identityId)) || c.subject === listing.inventoryId)) return stop('the evidence of the membership contradicts itself');

    for (const m of this.e.memberships) {
      if (m.applicability.state === 'historical') continue;
      const names = m.members.some((x) => x.user.identity === user.identityId || x.listedUserId === user.uniqueId || (x.user.arn === user.arn && x.listedUserId === 'unknown'));
      const isMine = m.owner.identity !== null && mine.has(m.owner.identity);
      if (names !== isMine && (names || complete(m))) return stop('the listings of the user and of a group contradict each other');
      if ((names || isMine) && m.completeness === 'contradicted') return stop('the listings of the members of a group contradict each other');
    }
    // A listing says nothing of a group it could not have named.
    if ([...this.e.memberships, ...this.e.policyInventories].some((i) => i.owner.identity === null)) return stop('an inventory belongs to a group that is not identified');
    for (const g of this.e.identities) {
      if (g.entityType !== 'group' || mine.has(g.identityId)) continue;
      const side = this.e.memberships.filter((m) => m.owner.identity === g.identityId);
      if (!this.leavesOut(listing, g, user) && !side.some((m) => this.leavesOut(m, g, user))) return stop('a group may have been created, or joined, after the listing');
    }
    return listed;
  }

  /** The documents of the policies of a group, by raw bytes and canonical digest. */
  policiesOf(group: Identity, ev: EvidenceView): { readonly entry: string; readonly raw: ArtifactRef; readonly sha256: string }[] {
    return (['group-inline', 'group-managed-attachment'] as const).flatMap((policyClass) => {
      const found = this.e.policyInventories.filter((i) => i.owner.identity === group.identityId && i.policyClass === policyClass);
      const inventory = found[0];
      if (found.length !== 1 || inventory === undefined || !complete(inventory)) return stop(`the ${policyClass} policies of a group are not currently complete`);
      for (const p of inventory.inline) if (!p.listed) stop('an inline policy of a group is not in its listing');
      for (const p of inventory.managed) this.agrees(p, ev);
      const named = [...inventory.inline.map((p) => ({ entry: `inline:${p.policyName}`, document: p.document })), ...inventory.managed.map((p) => ({ entry: `managed:${p.policyArn}`, document: p.document }))];
      return named.map(({ entry, document: d }) => {
        const raw = d.raw[0]?.raw;
        return d.state !== 'accepted' || d.canonical === null || raw === undefined ? stop('a policy of a group has no accepted document') : { entry, raw, sha256: d.canonical.sha256 };
      });
    });
  }

  /** A managed policy is one current policy with a known default version, and the snapshot says nothing else of it. */
  private agrees(p: GroupEvidence['policyInventories'][number]['managed'][number], ev: EvidenceView): void {
    const { versionId } = p.defaultVersion;
    if (p.policy.resolution !== 'resolved' || p.policy.existence !== 'current' || p.defaultVersion.state !== 'known' || versionId === null) stop('a managed policy of a group, or its default version, is not established');
    const { snapshot } = ev;
    const alias = snapshot.aliases.find((a) => a.alias === `${snapshot.scope.partition}:managed-policy:${p.policyArn}`);
    if (alias === undefined) return;
    const known = snapshot.identities.find((i) => i.identityId === alias.current);
    const own = this.byId.get(p.policy.identity ?? '')?.uniqueId ?? 'unknown';
    const otherId = known === undefined || (known.uniqueId !== 'unknown' && own !== 'unknown' && known.uniqueId !== own);
    const other = ([['iam.defaultVersionId', versionId], ['policy.document', `sha256:${p.document.canonical?.sha256 ?? ''}`]] as const).some(([predicate, value]) => {
      const v = snapshot.effective.find((x) => x.subject === alias.current && x.predicate === predicate);
      return v?.basis === 'conflict-unresolved' || (v !== undefined && v.basis !== 'not-fresh' && v.value.state === 'present' && v.value.value !== value);
    });
    if (otherId || other) stop('the snapshot and the group evidence disagree about a managed policy');
  }
}

/** Whether the group evidence says something else of a managed policy the caller has itself, whichever group it is attached to. */
export function contradictsManaged(e: GroupEvidence, ev: EvidenceView, policyArns: readonly string[]): boolean {
  return policyArns.some((arn) => {
    const mine = ev.current('managed-policy', arn);
    return e.policyInventories.some((i) =>
      i.managed.some((p) => {
        if (p.policyArn !== arn || p.policy.existence !== 'current') return false;
        const { document: d, defaultVersion: v } = p;
        const id = e.identities.find((x) => x.identityId === p.policy.identity)?.uniqueId ?? 'unknown';
        return (
          mine === null ||
          [v.state, d.state].some((s) => s === 'conflicting' || s === 'mixed') ||
          (id !== 'unknown' && mine.uniqueId !== 'unknown' && id !== mine.uniqueId) ||
          (v.versionId !== null && v.versionId !== ev.text(mine.identityId, 'iam.defaultVersionId')) ||
          (d.canonical !== null && `sha256:${d.canonical.sha256}` !== ev.text(mine.identityId, 'policy.document'))
        );
      }),
    );
  });
}

/** The complete set of group policies of `who`, with their documents, or why it is not established. */
export async function groupPolicies(e: GroupEvidence, ev: EvidenceView, who: ScopedIdentity, read: (ref: ArtifactRef) => Promise<Uint8Array | null>): Promise<GroupPolicySet> {
  try {
    const { scope, analysisAsOf } = ev.snapshot;
    if (e.component.version !== GROUP_EVIDENCE_VERSION) return { ok: false, reason: 'the group evidence is of a version not read here' };
    if (Date.parse(e.analysisAsOf) !== Date.parse(analysisAsOf) || e.scope.partition !== scope.partition || !e.scope.accountIds.some((a) => a === who.accountId)) return { ok: false, reason: 'the group evidence is of another time or scope' };
    const reading = new Reading(e);
    const policies: GroupPolicy[] = [];
    for (const g of reading.groupsOf(reading.user(who))) {
      for (const p of reading.policiesOf(g, ev)) {
        const bytes = await read(p.raw);
        const decoded = bytes === null || sha256Hex(bytes) !== p.raw.sha256 ? null : decodeJson(bytes, ARTEFACT_JSON_LIMITS);
        const digest = decoded?.ok === true ? canonicalDigest(decoded.value) : null;
        if (decoded?.ok !== true || digest?.ok !== true || digest.value !== p.sha256) return { ok: false, reason: 'the document of a group policy cannot be read' };
        policies.push({ group: g.identityId, entry: p.entry, document: decoded.value, sha256: p.sha256 });
      }
    }
    return { ok: true, policies };
  } catch (caught) {
    if (caught instanceof NotEstablished) return { ok: false, reason: caught.message };
    throw caught;
  }
}
