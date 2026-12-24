// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether a scenario can be evaluated on the evidence that was found (M7b,
 * MC7). A gap in relevant evidence that nobody declared, a declared omission
 * that was not made, or an acquisition other than the declared one keep it
 * out. The decision reads no result: a scenario that ends UNKNOWN is
 * evaluable. It changes nothing about the evidence.
 */
import { UNDETERMINED_KIND, type CandidatePath, type EvidenceGap, type EvidenceProfile, type GroupEvidence, type PolicySlot, type Snapshot } from '../domain/index.js';
import { neededEvidence } from './needed-evidence.js';

export interface ObservedEvidence {
  /** The kinds with at least one observation in scope. */
  readonly observed: readonly string[];
  readonly gaps: readonly EvidenceGap[];
}

const gapKey = (g: EvidenceGap): string => JSON.stringify([g.kind, g.code, g.subject]);
const sortedOnce = (gaps: readonly EvidenceGap[]): EvidenceGap[] => [...new Map(gaps.map((g) => [gapKey(g), g])).entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, g]) => g);

/** The kinds of what the normalizer names in its list of what is not established. */
function namesIn(snapshot: Snapshot): Map<string, { readonly kind: string; readonly subject: string }[]> {
  const names = new Map<string, { kind: string; subject: string }[]>();
  const add = (name: string, kind: string, subject: string): void => void names.set(name, [...(names.get(name) ?? []), { kind: `snapshot:${kind}`, subject }]);
  const observations = new Map(snapshot.observations.map((o) => [o.observationId, o]));
  for (const o of snapshot.observations) {
    add(o.observationId, o.evidenceClass, o.subjectKey);
    for (const d of o.documents) add(`${o.observationId}:${d.file}`, o.evidenceClass, o.subjectKey);
  }
  for (const s of snapshot.policySlots) add(s.slotId, s.slotClass, s.slotId);
  for (const l of snapshot.listings) add(l.listingId, 'slot-listing', l.listingId);
  for (const c of snapshot.coverage) add(`${c.evidenceClass}:${c.accountId ?? '-'}:${c.region ?? '-'}`, c.evidenceClass, `${c.accountId ?? '-'}:${c.region ?? '-'}`);
  const classesOf = (evidence: readonly string[]): string[] => [...new Set(evidence.flatMap((id) => observations.get(id)?.evidenceClass ?? []))];
  for (const i of snapshot.identities) for (const kind of classesOf(i.evidence)) add(i.identityId, kind, i.identityId);
  const assertions = new Map(snapshot.assertions.map((a) => [a.assertionId, a.evidence]));
  for (const c of snapshot.conflicts) {
    const name = `${c.subject} ${c.predicate}`;
    for (const kind of classesOf(c.values.flatMap((v) => v.assertions.flatMap((a) => assertions.get(a) ?? [])))) add(name, kind, name);
  }
  return names;
}

/** The classes whose content is a policy of its own: the slot says only which one is attached. */
const ATTACHMENTS: readonly PolicySlot['slotClass'][] = ['identity-managed-attachment', 'scp-attachment', 'rcp-attachment'];
/** A slot of an attachment that a listing shows. The normalizer calls its content unknown, because the content is an observation of the policy, which is needed by itself. */
const listedAttachment = (s: PolicySlot): boolean => ATTACHMENTS.includes(s.slotClass) && s.status === 'present-content-unknown' && s.applicability.state === 'current';

/**
 * What the evidence has and what it does not establish for these paths: what
 * the normalizers list, and what the principals of the paths need and nobody
 * looked at. Of what they list, only the unknown content of a listed
 * attachment is left out.
 */
export function observedEvidence(snapshot: Snapshot, groups: GroupEvidence | null, paths: readonly Pick<CandidatePath, 'transitions'>[]): ObservedEvidence {
  const names = namesIn(snapshot);
  const listed = new Set(snapshot.policySlots.filter(listedAttachment).map((s) => s.slotId));
  const gaps: EvidenceGap[] = [...neededEvidence(paths, snapshot, groups)];
  for (const b of snapshot.blockers) gaps.push(...b.evidence.filter((name) => b.code !== 'slot-unknown' || !listed.has(name)).flatMap((name) => (names.get(name) ?? [{ kind: UNDETERMINED_KIND, subject: name }]).map((x) => ({ ...x, code: b.code }))));
  const inGroups = new Map(groups?.observations.map((o) => [o.observationId, `groups:${o.evidenceClass}`]));
  for (const b of groups?.blockers ?? []) {
    const kinds = new Set(b.evidence.flatMap((id) => inGroups.get(id) ?? []));
    for (const kind of kinds.size === 0 ? [UNDETERMINED_KIND] : kinds) gaps.push({ kind, code: b.code, subject: b.subject });
  }
  const inScope = (o: { readonly scope: { readonly state: string } }): boolean => o.scope.state === 'in-scope';
  const usable = new Set(snapshot.observations.filter((o) => inScope(o) && o.status === 'ok').map((o) => o.observationId));
  // A listing shows the attachments of its class, also when there are none.
  const shown = snapshot.listings.filter((l) => ATTACHMENTS.includes(l.slotClass) && l.evidence.some((id) => usable.has(id))).map((l) => `snapshot:${l.slotClass}`);
  const observed = [...snapshot.observations.filter(inScope).map((o) => `snapshot:${o.evidenceClass}`), ...shown, ...(groups?.observations ?? []).filter(inScope).map((o) => `groups:${o.evidenceClass}`)];
  return { observed: [...new Set(observed)].sort(), gaps: sortedOnce(gaps) };
}

export const EVIDENCE_REASONS = [
  /** Relevant evidence is missing and the profile does not say so. */
  'unexpected-gap',
  /** The profile declares an omission or an override that the evidence does not show. */
  'omission-not-applied',
  /** A class is observed where the profile says it is not, or the reverse. */
  'coverage-mismatch',
] as const;
export interface EvidenceReason {
  readonly code: (typeof EVIDENCE_REASONS)[number];
  readonly kind: string;
  /** The gap it is about; null for a class as a whole. */
  readonly gap: { readonly code: string; readonly subject: string } | null;
}
export interface EvidenceDecision {
  readonly evaluable: boolean;
  readonly reasons: readonly EvidenceReason[];
  /** The declared and the computed kinds, and where they differ. The union of the two is what counts. */
  readonly declared: readonly string[];
  readonly computed: readonly string[];
  readonly onlyDeclared: readonly string[];
  readonly onlyComputed: readonly string[];
  /** Gaps in evidence that is not relevant: told, and of no weight. */
  readonly outside: readonly EvidenceGap[];
}

export function decideEvidence(profile: EvidenceProfile, computed: readonly string[], { observed, gaps }: ObservedEvidence): EvidenceDecision {
  const declared = [...new Set([...profile.acquisition.map((a) => a.kind), ...profile.deliberate.map((d) => d.kind).filter((k) => k !== UNDETERMINED_KIND)])].sort();
  const relevant = new Set([...declared, ...computed, UNDETERMINED_KIND]);
  const [found, meant] = [new Set(gaps.map(gapKey)), new Set(profile.deliberate.map(({ kind, code, subject }) => gapKey({ kind, code, subject })))];
  const reasons: EvidenceReason[] = [];
  for (const { kind, state } of profile.acquisition) if (observed.includes(kind) !== (state === 'observed')) reasons.push({ code: 'coverage-mismatch', kind, gap: null });
  const said = new Set(profile.acquisition.map((a) => a.kind));
  for (const kind of [...relevant].sort()) if (kind !== UNDETERMINED_KIND && !said.has(kind) && !observed.includes(kind)) reasons.push({ code: 'unexpected-gap', kind, gap: null });
  for (const g of gaps) if (relevant.has(g.kind) && !meant.has(gapKey(g))) reasons.push({ code: 'unexpected-gap', kind: g.kind, gap: { code: g.code, subject: g.subject } });
  for (const { kind, code, subject } of profile.deliberate) if (!found.has(gapKey({ kind, code, subject }))) reasons.push({ code: 'omission-not-applied', kind, gap: { code, subject } });
  return {
    evaluable: reasons.length === 0,
    reasons,
    declared,
    computed: [...computed].sort(),
    onlyDeclared: declared.filter((k) => !computed.includes(k)),
    onlyComputed: [...computed].sort().filter((k) => !declared.includes(k)),
    outside: gaps.filter((g) => !relevant.has(g.kind)),
  };
}
