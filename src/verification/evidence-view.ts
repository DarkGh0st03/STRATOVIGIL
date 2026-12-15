// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier's own reading of an M1 snapshot (MC4: independent of the
 * validation resolver). Only current, fresh, non-conflicting evidence is
 * used; anything else is "not established", never a default. The current
 * applicability of slots and listings is read through the evidence module's
 * consumer contract (currentSlotStatus, currentListingCompleteness).
 */
import type { CanonicalRef, PolicySlot, ScopedIdentity, Snapshot } from '../domain/index.js';
import { currentListingCompleteness, currentSlotStatus } from '../evidence/index.js';

export type Value = { readonly state: 'present'; readonly value: string | number | boolean | null } | { readonly state: 'absent' } | { readonly state: 'unknown' };

export interface OrgLevel {
  readonly index: number;
  /** Root id, OU id or account id (the evaluator's level name). */
  readonly target: string;
  /** Identity id of the root, OU or account. */
  readonly owner: string;
}

export const MAX_ORG_DEPTH = 8;

export class EvidenceView {
  readonly snapshot: Snapshot;
  private readonly aliases = new Map<string, Snapshot['aliases'][number]>();
  private readonly identities = new Map<string, ScopedIdentity>();
  private readonly effective = new Map<string, Snapshot['effective'][number]>();
  private readonly observations = new Map<string, Snapshot['observations'][number]>();

  constructor(snapshot: Snapshot) {
    this.snapshot = snapshot;
    for (const a of snapshot.aliases) this.aliases.set(a.alias, a);
    for (const i of snapshot.identities) this.identities.set(i.identityId, i);
    for (const e of snapshot.effective) this.effective.set(`${e.subject}\u0000${e.predicate}`, e);
    for (const o of snapshot.observations) this.observations.set(o.observationId, o);
  }

  /** The current identity an alias resolves to, or null. */
  current(kind: string, nativeId: string): ScopedIdentity | null {
    const alias = this.aliases.get(`${this.snapshot.scope.partition}:${kind}:${nativeId}`);
    if (alias?.current === undefined || alias.current === null || alias.resolution !== 'resolved') return null;
    const identity = this.identities.get(alias.current);
    return identity !== undefined && identity.existence === 'current' ? identity : null;
  }

  value(subject: string, predicate: string): Value {
    const e = this.effective.get(`${subject}\u0000${predicate}`);
    if (e === undefined || e.basis === 'not-fresh' || e.basis === 'conflict-unresolved') return { state: 'unknown' };
    if (e.value.state === 'present') return { state: 'present', value: e.value.value };
    if (e.value.state === 'known-absent') return { state: 'absent' };
    return { state: 'unknown' };
  }

  text(subject: string, predicate: string): string | null {
    const v = this.value(subject, predicate);
    return v.state === 'present' && typeof v.value === 'string' ? v.value : null;
  }

  observedAt(observationId: string): string | null {
    const o = this.observations.get(observationId);
    return o === undefined || o.observedAt === 'unknown' ? null : o.observedAt;
  }

  slots(owner: string, slotClass: string): PolicySlot[] {
    return this.snapshot.policySlots.filter((s) => s.owner === owner && s.slotClass === slotClass);
  }

  slotStatus(slot: PolicySlot): PolicySlot['status'] {
    return currentSlotStatus(slot);
  }

  /** True when exactly one listing of this owner and class exists and is currently complete. */
  listingComplete(owner: string, slotClass: string): boolean {
    const listings = this.snapshot.listings.filter((l) => l.owner === owner && l.slotClass === slotClass);
    const only = listings[0];
    return listings.length === 1 && only !== undefined && currentListingCompleteness(only) === 'complete';
  }

  listingItems(owner: string, slotClass: string): readonly PolicySlot['slotKey'][] {
    return this.snapshot.listings.find((l) => l.owner === owner && l.slotClass === slotClass)?.items ?? [];
  }

  /** Canonical reference of an accepted document with this digest, carried by one of the given observations. */
  acceptedDocument(sha256: string, observationIds: readonly string[]): CanonicalRef | null {
    for (const id of observationIds) {
      const o = this.observations.get(id);
      for (const d of o?.documents ?? []) if (d.state === 'accepted' && d.canonical.sha256 === sha256) return d.canonical;
    }
    return null;
  }

  /**
   * Organisation path of an account, root first: root, OUs, account. Null
   * when any link (membership, organisation, parent, root id) is not
   * established, when the chain leaves the organisation or is too deep.
   */
  orgPath(account: ScopedIdentity, organizationId: string): OrgLevel[] | null {
    const org = this.current('organization', organizationId);
    if (org === null) return null;
    const rootId = this.text(org.identityId, 'org.rootId');
    if (rootId === null) return null;
    const root = this.current('org-root', rootId);
    if (root === null) return null;
    const chain: { target: string; owner: string }[] = [{ target: account.nativeId, owner: account.identityId }];
    let parent = this.text(account.identityId, 'org.parentId');
    for (let depth = 0; parent !== null && depth < MAX_ORG_DEPTH; depth += 1) {
      if (parent === rootId) {
        chain.push({ target: rootId, owner: root.identityId });
        return chain.reverse().map((l, index) => ({ index, ...l }));
      }
      const ou = this.current('organizational-unit', parent);
      if (ou === null || this.text(ou.identityId, 'org.organizationId') !== organizationId) return null;
      chain.push({ target: parent, owner: ou.identityId });
      parent = this.text(ou.identityId, 'org.parentId');
    }
    return null;
  }
}
