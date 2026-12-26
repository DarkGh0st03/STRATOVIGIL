// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural validation of declared candidate paths (M1c; FR36, AC15 input
 * part, MC "well-formed unsupported -> UNKNOWN, malformed -> INPUT_ERROR").
 *
 * Each candidate is checked on its own. A malformed candidate gets a
 * structured INPUT_ERROR record; it is never labelled REJECTED. A well-formed
 * candidate is retained with outcome UNKNOWN: M1 has no transition catalog,
 * evaluator, composer or verifier, so every transition is `not-evaluated`
 * (FR37 family) or `unsupported` (other family). References are resolved
 * against snapshot aliases only; an unresolved reference is a blocker, not a
 * guess.
 *
 * M1-R1/R3: references must lie in the snapshot's declared scope (partition,
 * accounts, regions) and match their declared kind; they are resolved through
 * scoped alias keys to the identified incarnation, and its existence at the
 * analysis time is recorded. A reference to an identity that is not current
 * is a blocker.
 */
import { CANDIDATE_RECORDS_SCHEMA, CandidatePath, CandidateSet, FR37_FAMILIES } from '../domain/index.js';
import type {
  CandidateRecord,
  CandidateRecords,
  CanonicalRef,
  EntityRef,
  RawRef,
  ReferenceRecord,
  Snapshot,
  StructuralIssue,
} from '../domain/index.js';
import { canonicalBytes, sha256Hex, type JsonValue } from '../foundation/index.js';
import { aliasKey } from '../evidence/index.js';

export const CANDIDATE_STRUCTURE_RULES = 'candidate-structure/0.2.0';

const FAMILIES: ReadonlySet<string> = new Set(FR37_FAMILIES);

export interface CandidateValidation {
  readonly records: CandidateRecords;
  /** Canonical values of well-formed candidates, to be stored under `records[i].canonical`. */
  readonly canonicalValues: readonly unknown[];
}

export type CandidateSetResult =
  | { readonly ok: true; readonly value: CandidateValidation }
  | { readonly ok: false; readonly issues: readonly StructuralIssue[] };

/** Scoped alias key of a candidate reference. */
function aliasOf(partition: string, ref: EntityRef): string {
  return ref.kind === 'account' ? aliasKey(partition, 'account', ref.accountId) : aliasKey(partition, ref.kind, ref.arn);
}

/** Kind/ARN consistency: a principal is an IAM role or user, a managed policy an IAM policy. */
function kindMismatch(ref: EntityRef): string | null {
  if (ref.kind === 'account' || ref.kind === 'resource') return null;
  const [, , service, , , resource = ''] = ref.arn.split(':');
  if (ref.kind === 'principal' && !(service === 'iam' && (resource.startsWith('role/') || resource.startsWith('user/')))) {
    return 'a principal reference must be an IAM role or user ARN';
  }
  if (ref.kind === 'managed-policy' && !(service === 'iam' && resource.startsWith('policy/'))) {
    return 'a managed-policy reference must be an IAM policy ARN';
  }
  return null;
}

function accountOf(ref: EntityRef): string | null {
  if (ref.kind === 'account') return ref.accountId;
  const account = ref.arn.split(':')[4] ?? '';
  return /^[0-9]{12}$/.test(account) ? account : null;
}

function duplicates(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const dup = new Set<string>();
  for (const v of values) (seen.has(v) ? dup : seen).add(v);
  return [...dup].sort();
}

function checkCandidate(candidate: CandidatePath, scope: Snapshot['scope'], issues: StructuralIssue[]): void {
  const issue = (code: string, message: string, path: string): void => {
    issues.push({ code, message, path });
  };
  candidate.transitions.forEach((t, i) => {
    if (t.step !== i + 1) issue('transition-order', `step ${String(t.step)} at position ${String(i + 1)}; steps must be 1..n in order`, `/transitions/${String(i)}/step`);
    for (const name of duplicates(t.parameters.map((p) => p.name))) issue('duplicate-parameter', `parameter ${name} repeated`, `/transitions/${String(i)}/parameters`);
  });
  if (candidate.bounds.maxSteps < candidate.transitions.length) {
    issue('bounds', 'maxSteps is smaller than the number of declared transitions', '/bounds/maxSteps');
  }
  for (const name of duplicates(candidate.controlledParameters.map((p) => p.name))) issue('duplicate-parameter', `controlled parameter ${name} repeated`, '/controlledParameters');
  for (const id of duplicates(candidate.assumptions.map((a) => a.assumptionId))) issue('duplicate-assumption', `assumption ${id} repeated`, '/assumptions');
  for (const name of duplicates(candidate.initialState.abstractState.map((p) => p.name))) issue('duplicate-state', `state variable ${name} repeated`, '/initialState/abstractState');
  const domain = new Set(candidate.domain.accountIds);
  const refs: [string, EntityRef][] = [
    ['/initialState/foothold', candidate.initialState.foothold],
    ['/goal/resource', candidate.goal.resource],
    ...candidate.transitions.flatMap((t, i): [string, EntityRef][] => [
      [`/transitions/${String(i)}/actor`, t.actor],
      [`/transitions/${String(i)}/target`, t.target],
    ]),
  ];
  for (const [path, ref] of refs) {
    const account = accountOf(ref);
    if (account !== null && !domain.has(account)) issue('outside-domain', `account ${account} is outside the declared domain`, path);
    if (account !== null && !scope.accountIds.includes(account)) issue('outside-scope', `account ${account} is outside the snapshot scope`, path);
    if (ref.kind !== 'account') {
      const partition = ref.arn.split(':')[1] ?? '';
      if (partition !== scope.partition) issue('outside-scope', `partition ${partition} is outside the snapshot scope`, path);
    }
    const mismatch = kindMismatch(ref);
    if (mismatch !== null) issue('reference-kind', mismatch, path);
  }
  candidate.domain.accountIds.forEach((account, i) => {
    if (!scope.accountIds.includes(account)) issue('outside-scope', `domain account ${account} is outside the snapshot scope`, `/domain/accountIds/${String(i)}`);
  });
  if (scope.regions.length > 0) {
    candidate.domain.regions.forEach((region, i) => {
      if (!scope.regions.includes(region)) issue('outside-scope', `domain region ${region} is outside the snapshot scope`, `/domain/regions/${String(i)}`);
    });
  }
  const goalService = candidate.goal.action.split(':')[0] ?? '';
  if (candidate.domain.services.length > 0 && !candidate.domain.services.includes(goalService)) {
    issue('outside-domain', `goal service ${goalService} is outside the declared domain`, '/goal/action');
  }
}

/** What a reference is looked up in, built once for the whole set. */
interface Known {
  readonly partition: string;
  readonly aliases: ReadonlyMap<string, Snapshot['aliases'][number]>;
  readonly existence: ReadonlyMap<string, Snapshot['identities'][number]['existence']>;
}

function references(candidate: CandidatePath, { partition, aliases, existence }: Known): ReferenceRecord[] {
  const refs: [string, EntityRef][] = [
    ['/initialState/foothold', candidate.initialState.foothold],
    ['/goal/resource', candidate.goal.resource],
    ...candidate.transitions.flatMap((t, i): [string, EntityRef][] => [
      [`/transitions/${String(i)}/actor`, t.actor],
      [`/transitions/${String(i)}/target`, t.target],
    ]),
  ];
  return refs.map(([path, ref]): ReferenceRecord => {
    const alias = aliasOf(partition, ref);
    const resolution = aliases.get(alias);
    if (resolution === undefined) return { path, alias, resolution: 'unresolved', identity: null, existence: 'unresolved' };
    const identity = resolution.identified;
    return { path, alias, resolution: resolution.resolution, identity, existence: identity === null ? 'unresolved' : (existence.get(identity) ?? 'unknown') };
  });
}

/** Validates a decoded candidate set against a snapshot. File-level schema errors reject the whole set. */
export function validateCandidates(decoded: JsonValue, snapshot: Snapshot, snapshotRef: CanonicalRef, candidateSetRaw: RawRef): CandidateSetResult {
  const set = CandidateSet.safeParse(decoded);
  if (!set.success) {
    return {
      ok: false,
      issues: set.error.issues.slice(0, 20).map((i) => ({ code: 'schema', message: i.message, path: i.path.map((p) => `/${String(p)}`).join('') })),
    };
  }
  const records: CandidateRecord[] = [];
  const canonicalValues: unknown[] = [];
  const seenIds = new Set<string>();
  const known: Known = {
    partition: snapshot.scope.partition,
    aliases: new Map(snapshot.aliases.map((a) => [a.alias, a])),
    existence: new Map(snapshot.identities.map((i) => [i.identityId, i.existence])),
  };
  set.data.candidates.forEach((raw, index) => {
    const parsed = CandidatePath.safeParse(raw);
    const issues: StructuralIssue[] = [];
    if (!parsed.success) {
      issues.push(...parsed.error.issues.slice(0, 20).map((i) => ({ code: 'schema', message: i.message, path: i.path.map((p) => `/${String(p)}`).join('') })));
      const id = typeof raw === 'object' && raw !== null && Object.hasOwn(raw, 'candidateId') ? (raw as { candidateId: unknown }).candidateId : null;
      records.push({
        index,
        candidateId: typeof id === 'string' ? id.slice(0, 128) : null,
        structure: 'input-error',
        issues,
        references: [],
        transitions: [],
        outcome: 'INPUT_ERROR',
        blockers: ['malformed-candidate'],
        canonical: null,
      });
      return;
    }
    const candidate = parsed.data;
    if (seenIds.has(candidate.candidateId)) issues.push({ code: 'duplicate-id', message: `candidate id ${candidate.candidateId} repeated`, path: '/candidateId' });
    seenIds.add(candidate.candidateId);
    checkCandidate(candidate, snapshot.scope, issues);
    if (issues.length > 0) {
      records.push({ index, candidateId: candidate.candidateId, structure: 'input-error', issues, references: [], transitions: [], outcome: 'INPUT_ERROR', blockers: ['malformed-candidate'], canonical: null });
      return;
    }
    const refs = references(candidate, known);
    const transitions = candidate.transitions.map((t) =>
      FAMILIES.has(t.family)
        ? { step: t.step, family: t.family, status: 'not-evaluated' as const, blocker: 'no-transition-catalog-in-m1' }
        : { step: t.step, family: t.family, status: 'unsupported' as const, blocker: 'family-not-in-fr37-catalog' },
    );
    const blockers = new Set<string>(['semantic-validation-not-implemented-in-m1']);
    if (refs.some((r) => r.identity === null)) blockers.add('unresolved-reference');
    if (refs.some((r) => r.identity !== null && r.existence !== 'current')) blockers.add('reference-not-current');
    if (transitions.some((t) => t.status === 'unsupported')) blockers.add('unsupported-transition');
    const bytes = canonicalBytes(candidate);
    if (!bytes.ok) throw new Error(`internal: ${bytes.error}`);
    const canonical: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
    canonicalValues.push(candidate);
    records.push({
      index,
      candidateId: candidate.candidateId,
      structure: 'well-formed',
      issues: [],
      references: refs,
      transitions,
      outcome: 'UNKNOWN',
      blockers: [...blockers].sort(),
      canonical,
    });
  });
  return {
    ok: true,
    value: {
      records: { schema: CANDIDATE_RECORDS_SCHEMA, candidateSetRaw, snapshot: snapshotRef, structureRules: CANDIDATE_STRUCTURE_RULES, records },
      canonicalValues,
    },
  };
}
