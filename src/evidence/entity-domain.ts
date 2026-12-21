// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Coverage of entity domains (M4a; see docs/phase-08/m4a/VARIABLE_ENVIRONMENT_MODEL.md).
 *
 * A closed slot class is necessary, not sufficient, for a complete domain of
 * entities. Coverage is `structurally-supported` only when the class is closed
 * at the analysis time, every position has exactly one row of a justified
 * correspondence, every position is identified and has a known content, and
 * no entity is named twice. Otherwise `not-established`, with every reason.
 * The correspondence is declared, never verified here; whether entities that
 * no row names are excluded is a further declaration of the domain.
 */
import {
  GROUP_SUBJECT_KIND,
  VARIABLE_ENVIRONMENT_LIMITS,
  type EntityCoverage,
  type EvidenceState,
  type GroupOverlayAdapterOutput,
  type StateFreshnessAssessment,
  type StateOverlay,
  type VariableDomain,
} from '../domain/index.js';
import { canonicalBytes } from '../foundation/index.js';
import { entityOf, isValidatedGroupAdapterOutput, type GroupAdapterResult } from './group-adapter.js';
import { encodeM1Subject } from './m1-adapter.js';
import { listSlotsAsOf, viewSlotClassAsOf } from './state-freshness.js';

type EntitiesDomain = Extract<VariableDomain, { kind: 'entities' }>;

const keyOf = (value: unknown): string => {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(`entity domain: not canonicalizable: ${b.error}`);
  return new TextDecoder().decode(b.value);
};

/** Coverage of an entity domain in one overlay at the analysis time of one assessment. Pure; never throws on well-formed input. */
export function assessEntityCoverage(domain: EntitiesDomain, overlay: StateOverlay, state: EvidenceState, assessment: StateFreshnessAssessment): EntityCoverage {
  const reasons = new Set<EntityCoverage['reasons'][number]>();
  const members: EntityCoverage['members'][number][] = [];
  const result = (positionComplete: boolean): EntityCoverage => {
    const valueReasons: readonly string[] = ['position-without-row', 'row-without-position', 'duplicate-row', 'unidentified-position', 'content-not-known', 'duplicate-entity', 'too-many-positions'];
    return {
      status: reasons.size === 0 ? 'structurally-supported' : 'not-established',
      positionComplete,
      valueComplete: positionComplete && ![...reasons].some((r) => valueReasons.includes(r)),
      reasons: [...reasons].sort(),
      members,
      others: domain.others,
      correspondenceVerified: false,
    };
  };
  // 1. The state, overlay and assessment the domain names.
  const b = domain.binding;
  if (b.stateDigest !== state.stateDigest || b.overlayDigest !== overlay.overlayDigest || b.assessmentDigest !== assessment.assessmentDigest) reasons.add('binding-mismatch');
  if (domain.justification === null) reasons.add('correspondence-not-justified');
  // 2. A declared class, closed at the analysis time.
  const query = { owner: domain.owner, slotClass: domain.slotClass };
  const cls = viewSlotClassAsOf(overlay, state, assessment, query);
  if (!cls.ok) {
    reasons.add('class-not-declared');
    return result(false);
  }
  const positionComplete = cls.value.knowledge === 'closed';
  if (!positionComplete) reasons.add('class-open');
  // 3 to 6. Rows, identities, contents and entities.
  const rows = new Map<string, EntitiesDomain['correspondence'][number]>();
  for (const row of domain.correspondence) {
    const k = keyOf(row.position);
    if (rows.has(k)) reasons.add('duplicate-row');
    rows.set(k, row);
  }
  const seenPositions = new Set<string>();
  let after: string | null = null;
  do {
    const page = listSlotsAsOf(overlay, state, assessment, { ...query, after, limit: 256 });
    if (!page.ok) {
      reasons.add('class-not-declared');
      return result(false);
    }
    if (page.value.total > VARIABLE_ENVIRONMENT_LIMITS.maxCorrespondence) {
      reasons.add('too-many-positions');
      return result(positionComplete);
    }
    for (const entry of page.value.entries) {
      const k = keyOf(entry.slot.slotKey);
      seenPositions.add(k);
      const row = rows.get(k);
      if (row === undefined) {
        reasons.add('position-without-row');
        continue;
      }
      if (row.entity.kind === 'unidentified') reasons.add('unidentified-position');
      const res = entry.resolved;
      if (res.status !== 'present' && res.status !== 'known-absent') reasons.add('content-not-known');
      if (res.status === 'present') {
        const entity = row.entity.kind === 'entity' ? row.entity.id : row.entity.kind === 'content' && typeof res.value === 'string' ? res.value : null;
        if (row.entity.kind === 'content' && entity === null) reasons.add('content-not-known');
        if (entity !== null) members.push({ entity, position: entry.slot.slotKey, hypothetical: res.origin === 'modelled' });
      }
    }
    after = page.value.nextAfter;
  } while (after !== null);
  for (const k of rows.keys()) if (!seenPositions.has(k)) reasons.add('row-without-position');
  const named = domain.correspondence.flatMap((r) => (r.entity.kind === 'entity' ? [r.entity.id] : []));
  const contentNamed = members.filter((m) => rows.get(keyOf(m.position))?.entity.kind === 'content').map((m) => m.entity);
  const all = [...named, ...contentNamed];
  if (new Set(all).size !== all.length) reasons.add('duplicate-entity');
  members.sort((x, y) => (x.entity < y.entity ? -1 : x.entity > y.entity ? 1 : 0));
  return result(positionComplete);
}

/**
 * The entity domain of the memberships listed for one group (or one user) by
 * a validated group adapter output: the entity of a position is the recorded
 * unique id of the other party; a key without one is `unidentified`. It always
 * declares `others: not-excluded`: a complete listing says nothing of an
 * identity created after it or never described, so a value outside the
 * members is never `out-of-domain`.
 */
export function groupMembershipDomain(
  output: GroupOverlayAdapterOutput,
  assessment: StateFreshnessAssessment,
  query: { readonly observedBy: 'group-membership' | 'user-group-membership'; readonly owner: string; readonly justification: { readonly assumptionId: string } | null },
): GroupAdapterResult<EntitiesDomain> {
  if (!isValidatedGroupAdapterOutput(output)) return { ok: false, issues: [{ code: 'unvalidated-output', pointer: '', message: 'the output was not validated by the group adapter module; validate it first' }] };
  const subject = encodeM1Subject(query.owner);
  const correspondence = output.group.slots
    .filter((s) => s.subject === subject && s.slotClass === query.observedBy)
    .map((s) => {
      const other = s.slotKey.by === 'member' ? s.slotKey.member : s.slotKey.by === 'group' ? s.slotKey.group : null;
      const e = other === null ? null : entityOf(other);
      return { position: { by: 'name' as const, name: s.slotName }, entity: e !== null && e.attributed && e.uniqueId !== null ? { kind: 'entity' as const, id: e.uniqueId } : { kind: 'unidentified' as const } };
    });
  return {
    ok: true,
    value: {
      kind: 'entities',
      owner: { subjectKind: GROUP_SUBJECT_KIND, subject },
      slotClass: query.observedBy,
      binding: { stateDigest: output.state.stateDigest, overlayDigest: output.overlay.overlayDigest, assessmentDigest: assessment.assessmentDigest },
      correspondence,
      justification: query.justification === null ? null : { assumptionId: query.justification.assumptionId },
      others: 'not-excluded',
    },
  };
}
