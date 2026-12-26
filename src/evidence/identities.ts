// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Scoped identities and alias resolution (M1c; FR05, ST02 subset; M1-R1, M1-R3).
 *
 * Two questions are kept apart:
 *
 *  - identification (historical): which identity an alias (ARN or native id)
 *    denotes. Observations with different IAM unique ids, or with an unknown
 *    one, are never merged. Several incarnations are ordered only by known,
 *    in-time evidence with an evidenced absence between them; otherwise the
 *    alias stays ambiguous or in conflict. Stale evidence is valid history and
 *    takes part in ordering; time-unknown and post-analysis evidence does not.
 *  - existence at the analysis time: `current` only with fresh presence
 *    evidence of the identified incarnation and no later absence; a fresh
 *    later absence gives `evidenced-absent`; stale-only, time-unknown,
 *    post-analysis or unorderable evidence gives `unknown`. Earlier
 *    incarnations are `superseded`.
 *
 * Alias keys are scoped by partition and kind (`<partition>:<kind>:<id>`), so
 * an account id, an Organizations id or an ARN can never match an entity of
 * another partition or kind. Nothing is resolved by taking the first match.
 */
import type { AliasResolution, EntityType, Freshness, Partition, ScopedIdentity, TimeOrUnknown } from '../domain/index.js';

export type AliasKind =
  | 'account'
  | 'organization'
  | 'org-root'
  | 'organizational-unit'
  | 'principal'
  | 'managed-policy'
  | 'org-policy'
  | 'session'
  | 'resource';

export type Existence = AliasResolution['existence'];
export type IdentityExistence = ScopedIdentity['existence'];

/** Scoped alias key: partition and kind are part of the key. */
export function aliasKey(partition: string, kind: AliasKind, nativeId: string): string {
  return `${partition}:${kind}:${nativeId}`;
}

export function identityIdOf(
  partition: string,
  accountId: string | null,
  region: string | null,
  entityType: string,
  nativeId: string,
  uniqueId: string,
): string {
  const base = `aws:${partition}:${accountId ?? '-'}:${region ?? '-'}:${entityType}:${nativeId}`;
  return uniqueId === 'not-applicable' ? base : `${base}#${uniqueId}`;
}

export interface IdentityDraftInput<E extends string = EntityType> {
  readonly partition: Partition;
  readonly accountId: string | null;
  readonly region: string | null;
  readonly entityType: E;
  readonly nativeId: string;
  readonly arn: string | null;
  readonly uniqueId: string;
  /** Scoped alias key (see `aliasKey`). */
  readonly alias: string;
}

interface Event {
  readonly observationId: string;
  readonly at: TimeOrUnknown;
  readonly freshness: Freshness;
}

interface Draft<E extends string> extends IdentityDraftInput<E> {
  readonly identityId: string;
  readonly events: Event[];
}

interface AliasEntry {
  readonly identities: Set<string>;
  readonly absences: Event[];
}

interface Span {
  readonly id: string;
  readonly min: number;
  readonly max: number;
}

interface AliasState {
  readonly resolution: AliasResolution;
  /** Ordered incarnations with in-time spans, when identification is ordered. */
  readonly ordered: readonly Span[] | null;
  readonly superseded: readonly string[];
  readonly existenceReason: string;
  /** The times of the usable absences, in order of observation. */
  readonly absences: readonly number[];
  /** The identities of the alias by unique id. */
  readonly byUniqueId: ReadonlyMap<string, readonly string[]>;
}

export interface Resolved {
  readonly resolution: AliasResolution['resolution'] | 'unresolved';
  readonly identity: string | null;
  readonly existence: IdentityExistence | 'unresolved';
}

/** Known time at or before the analysis time (plus window): usable for ordering. */
function inTime(e: { readonly freshness: Freshness }): boolean {
  return e.freshness === 'fresh' || e.freshness === 'stale';
}

function ms(at: TimeOrUnknown): number {
  if (at === 'unknown') throw new Error('internal: unknown time used for ordering');
  return Date.parse(at);
}

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** A registry identity: a ScopedIdentity whose entity type is `E` (M1 entity types by default). */
export type RegistryIdentity<E extends string = EntityType> = Omit<ScopedIdentity, 'entityType'> & { readonly entityType: E };

/**
 * The entity type parameter only widens the static type (the IAM group
 * evidence extension uses its own entity types); the resolution rules are
 * the same for every instance.
 */
export class IdentityRegistry<E extends string = EntityType> {
  private readonly drafts = new Map<string, Draft<E>>();
  private readonly aliases = new Map<string, AliasEntry>();
  private states: Map<string, AliasState> | null = null;
  /** Existence computed for exactly these states; asked for once for each reference resolved. */
  private existence: { readonly states: Map<string, AliasState>; readonly byId: Map<string, { existence: IdentityExistence; reason: string }> } | null = null;

  private alias(alias: string): AliasEntry {
    let entry = this.aliases.get(alias);
    if (entry === undefined) {
      entry = { identities: new Set(), absences: [] };
      this.aliases.set(alias, entry);
    }
    return entry;
  }

  /** Records an identity observed present by `observationId`. Returns its id. */
  observe(draft: IdentityDraftInput<E>, observationId: string, at: TimeOrUnknown, freshness: Freshness): string {
    const identityId = identityIdOf(draft.partition, draft.accountId, draft.region, draft.entityType, draft.nativeId, draft.uniqueId);
    let existing = this.drafts.get(identityId);
    if (existing === undefined) {
      existing = { ...draft, identityId, events: [] };
      this.drafts.set(identityId, existing);
    }
    existing.events.push({ observationId, at, freshness });
    this.alias(draft.alias).identities.add(identityId);
    this.states = null;
    return identityId;
  }

  /** Records an evidenced absence (not-found) of whatever `alias` names. */
  observeAbsence(alias: string, observationId: string, at: TimeOrUnknown, freshness: Freshness): void {
    this.alias(alias).absences.push({ observationId, at, freshness });
    this.states = null;
  }

  private span(id: string): Span | null {
    const events = (this.drafts.get(id)?.events ?? []).filter(inTime);
    if (events.length === 0) return null;
    const times = events.map((e) => ms(e.at));
    return { id, min: Math.min(...times), max: Math.max(...times) };
  }

  /** Existence of the last ordered incarnation at the analysis time. */
  private existenceAfter(entry: AliasEntry, last: Span): { existence: Existence; reason: string } {
    if (entry.absences.some((a) => a.freshness === 'time-unknown')) {
      return { existence: 'unknown', reason: 'absence evidence with unknown time cannot be ordered' };
    }
    const later = entry.absences.filter((a) => inTime(a) && ms(a.at) > last.max);
    if (later.length > 0) {
      return later.some((a) => a.freshness === 'fresh')
        ? { existence: 'evidenced-absent', reason: 'fresh absence evidence after the last presence' }
        : { existence: 'unknown', reason: 'only stale absence evidence after the last presence' };
    }
    const fresh = (this.drafts.get(last.id)?.events ?? []).some((e) => e.freshness === 'fresh');
    return fresh
      ? { existence: 'current', reason: 'fresh presence evidence and no later absence' }
      : { existence: 'unknown', reason: 'no fresh presence evidence (stale, time-unknown or post-analysis only)' };
  }

  private resolveOne(alias: string, entry: AliasEntry): AliasState {
    const ids = [...entry.identities].sort(compare);
    const evidence = new Set<string>(entry.absences.map((a) => a.observationId));
    for (const id of ids) for (const e of this.drafts.get(id)?.events ?? []) evidence.add(e.observationId);
    const base = { alias, identities: ids, evidence: [...evidence].sort(compare) };
    const absences = entry.absences.filter(inTime).map((a) => ms(a.at));
    const byUniqueId = new Map<string, string[]>();
    for (const id of ids) {
      const uniqueId = this.drafts.get(id)?.uniqueId ?? 'unknown';
      byUniqueId.set(uniqueId, [...(byUniqueId.get(uniqueId) ?? []), id]);
    }
    const state = (
      resolution: AliasResolution['resolution'],
      identified: string | null,
      existence: Existence,
      note: string,
      existenceReason: string,
      ordered: readonly Span[] | null,
      superseded: readonly string[] = [],
    ): AliasState => ({
      resolution: { ...base, resolution, identified, existence, current: existence === 'current' ? identified : null, note },
      ordered,
      superseded,
      existenceReason,
      absences,
      byUniqueId,
    });

    if (ids.length === 0) {
      const fresh = entry.absences.some((a) => a.freshness === 'fresh');
      return fresh
        ? state('absent', null, 'evidenced-absent', 'only evidenced absence', 'fresh absence evidence', null)
        : state('absent', null, 'unknown', 'only evidenced absence', 'only stale, time-unknown or post-analysis absence evidence', null);
    }
    if (ids.length === 1) {
      const only = ids[0] ?? '';
      const s = this.span(only);
      if (s === null) {
        return state('resolved', only, 'unknown', 'single identity', 'no in-time evidence (time-unknown or post-analysis only)', null);
      }
      if (absences.some((t) => t >= s.min && t <= s.max)) {
        return state('resolved', only, 'unknown', 'single identity', 'presence and absence evidence contradict (absence within the observed lifetime)', null);
      }
      const after = this.existenceAfter(entry, s);
      return state('resolved', only, after.existence, 'single identity', after.reason, [s]);
    }
    // Several identities share the alias: accept only a fully ordered recreation.
    const spans = ids.map((id) => this.span(id));
    if (spans.every((s): s is Span => s !== null)) {
      const ordered = [...spans].sort((a, b) => a.min - b.min);
      let chain = true;
      for (let i = 0; i + 1 < ordered.length; i++) {
        const before = ordered[i];
        const after = ordered[i + 1];
        if (before === undefined || after === undefined || !(before.max < after.min) || !absences.some((t) => t > before.max && t < after.min)) {
          chain = false;
          break;
        }
      }
      const last = ordered[ordered.length - 1];
      if (chain && last !== undefined) {
        const after = this.existenceAfter(entry, last);
        return state(
          'recreated',
          last.id,
          after.existence,
          'deletion evidence orders the incarnations',
          after.reason,
          ordered,
          ordered.slice(0, -1).map((s) => s.id),
        );
      }
    }
    const anyUnknown = ids.some((id) => this.drafts.get(id)?.uniqueId === 'unknown');
    return anyUnknown
      ? state('ambiguous', null, 'unknown', 'an observation without unique id may be any incarnation', 'identification ambiguous', null)
      : state('conflict', null, 'unknown', 'different unique ids without ordering deletion evidence', 'identification in conflict', null);
  }

  private allStates(): Map<string, AliasState> {
    if (this.states === null) {
      const out = new Map<string, AliasState>();
      for (const alias of [...this.aliases.keys()].sort(compare)) {
        const entry = this.aliases.get(alias);
        if (entry !== undefined) out.set(alias, this.resolveOne(alias, entry));
      }
      this.states = out;
    }
    return this.states;
  }

  resolutions(): AliasResolution[] {
    return [...this.allStates().values()].map((s) => s.resolution);
  }

  /** Existence of every identity at the analysis time, with its reason. */
  private existenceById(): Map<string, { existence: IdentityExistence; reason: string }> {
    const states = this.allStates();
    if (this.existence?.states === states) return this.existence.byId;
    const out = new Map<string, { existence: IdentityExistence; reason: string }>();
    for (const s of states.values()) {
      for (const id of s.resolution.identities) out.set(id, { existence: 'unknown', reason: s.existenceReason });
      for (const id of s.superseded) out.set(id, { existence: 'superseded', reason: 'a later incarnation is ordered by deletion evidence' });
      const identified = s.resolution.identified;
      if (identified !== null) out.set(identified, { existence: s.resolution.existence, reason: s.existenceReason });
    }
    this.existence = { states, byId: out };
    return out;
  }

  /**
   * Resolves an alias as identified at the analysis time (no time
   * attribution): the identified incarnation, possibly not current.
   */
  resolve(alias: string): Resolved {
    const s = this.allStates().get(alias);
    if (s === undefined || s.resolution.identified === null) {
      return { resolution: s?.resolution.resolution ?? 'unresolved', identity: null, existence: 'unresolved' };
    }
    const existence = this.existenceById().get(s.resolution.identified)?.existence ?? 'unknown';
    return { resolution: s.resolution.resolution, identity: s.resolution.identified, existence };
  }

  /**
   * Resolves a reference made by an observation at time `at`. A pinned unique
   * id selects exactly that incarnation (possibly historical or superseded).
   * Otherwise the incarnation that existed at `at` is chosen when the ordered
   * evidence determines it; between a deletion and the next observed
   * incarnation, or after a final deletion, the reference stays unresolved.
   */
  resolveAt(alias: string, at: TimeOrUnknown, freshness: Freshness, pinnedUniqueId: string | null): Resolved {
    const s = this.allStates().get(alias);
    const existenceOf = (id: string): IdentityExistence => this.existenceById().get(id)?.existence ?? 'unknown';
    if (pinnedUniqueId !== null && pinnedUniqueId !== 'unknown') {
      const matches = s?.byUniqueId.get(pinnedUniqueId) ?? [];
      const only = matches.length === 1 ? matches[0] : undefined;
      return only === undefined ? { resolution: 'unresolved', identity: null, existence: 'unresolved' } : { resolution: 'resolved', identity: only, existence: existenceOf(only) };
    }
    if (s === undefined || s.resolution.identified === null) {
      return { resolution: s?.resolution.resolution ?? 'unresolved', identity: null, existence: 'unresolved' };
    }
    const ordered = s.ordered;
    if (ordered === null || ordered.length === 0) {
      // Unordered single identity: identification is unique, attribution is trivial.
      return { resolution: s.resolution.resolution, identity: s.resolution.identified, existence: existenceOf(s.resolution.identified) };
    }
    if (!inTime({ freshness })) {
      if (ordered.length === 1) {
        return { resolution: s.resolution.resolution, identity: s.resolution.identified, existence: existenceOf(s.resolution.identified) };
      }
      return { resolution: 'unresolved', identity: null, existence: 'unresolved' };
    }
    const t = ms(at);
    const { absences } = s;
    const within = ordered.find((o) => t >= o.min && t <= o.max);
    let chosen: Span | undefined = within;
    if (chosen === undefined) {
      const prev = ordered.findLast((o) => o.max < t);
      const next = ordered.find((o) => o.min > t);
      if (prev !== undefined) {
        // After an incarnation: still that one unless a deletion intervened (then a gap: unresolved).
        if (!absences.some((a) => a > prev.max && a <= t)) chosen = prev;
      } else if (next !== undefined && !absences.some((a) => a >= t && a < next.min)) {
        // Before the first observed incarnation, with no deletion in between.
        chosen = next;
      }
    }
    return chosen === undefined
      ? { resolution: 'unresolved', identity: null, existence: 'unresolved' }
      : { resolution: s.resolution.resolution, identity: chosen.id, existence: existenceOf(chosen.id) };
  }

  has(identityId: string): boolean {
    return this.drafts.has(identityId);
  }

  identities(): RegistryIdentity<E>[] {
    const states = this.allStates();
    const lifecycle = new Map<string, ScopedIdentity['lifecycle']>();
    for (const s of states.values()) {
      for (const id of s.superseded) lifecycle.set(id, 'superseded-by-recreation');
      if (s.resolution.resolution === 'conflict' || s.resolution.resolution === 'ambiguous') {
        for (const id of s.resolution.identities) lifecycle.set(id, 'conflicting');
      }
    }
    const existence = this.existenceById();
    return [...this.drafts.values()]
      .map((d) => ({
        identityId: d.identityId,
        provider: 'aws' as const,
        partition: d.partition,
        accountId: d.accountId,
        region: d.region,
        entityType: d.entityType,
        nativeId: d.nativeId,
        arn: d.arn,
        uniqueId: d.uniqueId,
        lifecycle: lifecycle.get(d.identityId) ?? ('observed' as const),
        existence: existence.get(d.identityId)?.existence ?? ('unknown' as const),
        existenceReason: existence.get(d.identityId)?.reason ?? 'no alias state',
        evidence: [...new Set(d.events.map((e) => e.observationId))].sort(compare),
      }))
      .sort((a, b) => compare(a.identityId, b.identityId));
  }
}
