// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier's own reading of the candidate (M3-R1). It does not reuse the
 * engine's candidate binding: it parses the candidate records of the verified
 * ingest run and the candidate object itself, and establishes that the
 * candidate the validate run and its result name is the ingested one, and
 * that the validation specification instantiates exactly that candidate in
 * the M3 singleton fragment.
 *
 * Outcomes per check: `fail` for a contradiction between artefacts (another
 * candidate, other bytes, a specification that does not instantiate the
 * candidate), `inconclusive` when a needed object is not available or the
 * candidate uses something the seed does not model.
 */
import { CandidatePath as CandidatePathSchema, CandidateRecords as CandidateRecordsSchema, type CandidatePath, type CanonicalRef, type ValidationSpec } from '../domain/index.js';
import { matchesRef, parseCanonical, sameJson } from './structure.js';

export interface CandidateInput {
  /** Candidate records of the verified ingest run, as referenced by the ingest run. */
  readonly recordsRef: CanonicalRef;
  readonly recordsBytes: Uint8Array | null;
  /** Snapshot of the verified ingest run. */
  readonly snapshot: CanonicalRef;
  /** Candidate objects by SHA-256. */
  readonly objects: ReadonlyMap<string, Uint8Array>;
  /** The candidate reference the validate run names as its input, and the one its result binds. */
  readonly runCandidate: CanonicalRef | null;
  readonly resultCandidate: CanonicalRef | null;
}

export interface CheckOut {
  readonly checkId: string;
  readonly status: 'pass' | 'fail' | 'inconclusive';
  readonly detail: string;
}

/** Abstract state the M3 fragment models (the name of the declared initial session). */
const MODELLED_ABSTRACT_STATE = new Set(['initial-session-name']);

const accountOf = (arn: string): string => arn.split(':')[4] ?? '';
const pairs = (list: readonly { name: string; value: string }[]): string[] => list.map((p) => `${p.name}=${p.value}`).sort();

/**
 * Membership, identity and structure of the candidate. Returns the parsed
 * candidate when all three are established, with the checks recorded.
 */
export function readCandidate(input: CandidateInput, spec: ValidationSpec): { readonly checks: CheckOut[]; readonly candidate: CandidatePath | null } {
  const checks: CheckOut[] = [];
  const out = (checkId: string, status: CheckOut['status'], detail: string): { checks: CheckOut[]; candidate: null } => {
    checks.push({ checkId, status, detail });
    return { checks, candidate: null };
  };
  if (input.recordsBytes === null) return out('candidate:records', 'inconclusive', 'candidate records of the ingest run not available');
  if (!matchesRef(input.recordsBytes, input.recordsRef)) return out('candidate:records', 'fail', 'candidate record bytes are not the content the ingest run names');
  const records = parseCanonical(input.recordsBytes, CandidateRecordsSchema);
  if (!records.ok) return out('candidate:records', 'fail', `candidate records: ${records.detail}`);
  if (!sameJson(records.value.snapshot, input.snapshot)) return out('candidate:records', 'fail', 'candidate records belong to another snapshot');
  checks.push({ checkId: 'candidate:records', status: 'pass', detail: 'candidate records of the verified ingest run, canonical, bound to its snapshot' });

  const matching = records.value.records.filter((r) => r.candidateId === spec.candidateId);
  const record = matching[0];
  if (matching.length !== 1 || record === undefined) return out('candidate:membership', 'fail', `candidate ${spec.candidateId} occurs ${String(matching.length)} times in the ingested candidate records`);
  if (record.structure !== 'well-formed' || record.canonical === null) return out('candidate:membership', 'fail', `candidate ${spec.candidateId} is not a well-formed ingested candidate`);
  checks.push({ checkId: 'candidate:membership', status: 'pass', detail: `candidate ${spec.candidateId} is a well-formed member of the verified ingest run` });

  const identity: string[] = [];
  if (!sameJson(input.runCandidate, record.canonical)) identity.push('the validate run names another candidate object than the ingested one');
  if (!sameJson(input.resultCandidate, record.canonical)) identity.push('the result binds another candidate object than the ingested one');
  if (identity.length > 0) return out('candidate:identity', 'fail', identity.join('; '));
  const bytes = input.objects.get(record.canonical.sha256);
  if (bytes === undefined) return out('candidate:identity', 'inconclusive', 'the ingested candidate object is not available');
  if (!matchesRef(bytes, record.canonical)) return out('candidate:identity', 'fail', 'candidate bytes are not the ingested candidate object');
  checks.push({ checkId: 'candidate:identity', status: 'pass', detail: 'validate run and result name the ingested candidate object; bytes match' });

  const parsed = parseCanonical(bytes, CandidatePathSchema);
  if (!parsed.ok) return out('structure:candidate', 'fail', parsed.detail);
  if (parsed.value.candidateId !== spec.candidateId) return out('structure:candidate', 'fail', 'the candidate object carries another candidate id');
  checks.push({ checkId: 'structure:candidate', status: 'pass', detail: 'candidate canonical, within bounds, contract satisfied' });
  return { checks, candidate: parsed.value };
}

/**
 * Whether the specification instantiates exactly this candidate in the M3
 * singleton fragment: one AssumeRole step from the foothold's role session to
 * the target, the same fixed parameters, the same goal, no free choice, the
 * request inside the candidate's domain and bounds, and every assumption the
 * certificate rests on declared by the candidate.
 */
export function candidateMatchesSpec(c: CandidatePath, spec: ValidationSpec, certificateAssumptions: readonly string[]): CheckOut {
  const problems: string[] = [];
  const unsupported: string[] = [];
  const roleArn = spec.initialState.session.roleArn;
  const targetArn = spec.transition.request.roleArn;
  if (c.initialState.foothold.kind !== 'principal' || c.initialState.foothold.arn !== roleArn) problems.push('foothold is not the role of the declared initial session');
  if (!c.initialState.capabilities.includes('role-session')) problems.push('the candidate declares no role-session capability');
  for (const s of c.initialState.abstractState) {
    if (!MODELLED_ABSTRACT_STATE.has(s.name)) unsupported.push(`abstract state ${s.name}`);
    else if (s.value !== spec.initialState.session.sessionName) problems.push('initial session name differs from the specification');
  }
  if (c.transitions.length !== 1) problems.push(`${String(c.transitions.length)} transitions, the fragment has exactly one`);
  const t = c.transitions[0];
  if (t !== undefined) {
    if (t.step !== 1) problems.push('the transition is not step 1');
    if (t.family !== spec.transition.family) problems.push(`family ${t.family} is not ${spec.transition.family}`);
    if (t.actor.kind !== 'principal' || t.actor.arn !== roleArn) problems.push('transition actor is not the role of the initial session');
    if (t.target.kind !== 'principal' || t.target.arn !== targetArn) problems.push('transition target is not the requested role');
    const names = t.parameters.map((p) => p.name);
    if (new Set(names).size !== names.length) problems.push('candidate parameter repeated');
    if (JSON.stringify(pairs(t.parameters)) !== JSON.stringify(pairs(spec.transition.request.parameters))) problems.push('fixed parameters differ from the candidate');
  }
  if (c.goal.action !== spec.transition.request.action || c.goal.resource.kind !== 'principal' || c.goal.resource.arn !== spec.goal.roleArn) problems.push('goal differs from the candidate');
  if (c.controlledParameters.length > 0) problems.push('the candidate has free choices (controlled parameters)');
  if (c.bounds.maxSteps < 1 || c.bounds.maxEvaluations < 1 || c.bounds.maxBranches < 1) problems.push('candidate bounds exclude a single step');
  for (const account of [accountOf(roleArn), accountOf(targetArn)]) if (!c.domain.accountIds.includes(account)) problems.push(`account ${account} outside the candidate domain`);
  if (!c.domain.services.includes('sts')) problems.push('service sts outside the candidate domain');
  const declared = new Set(c.assumptions.map((a) => a.assumptionId));
  for (const a of certificateAssumptions) if (!declared.has(a)) problems.push(`assumption ${a} not declared by the candidate`);
  if (problems.length > 0) return { checkId: 'candidate:spec', status: 'fail', detail: problems.join('; ') };
  if (unsupported.length > 0) return { checkId: 'candidate:spec', status: 'inconclusive', detail: `not modelled in M3: ${unsupported.join(', ')}` };
  return { checkId: 'candidate:spec', status: 'pass', detail: 'the specification instantiates this candidate in the singleton fragment (no free choice)' };
}
