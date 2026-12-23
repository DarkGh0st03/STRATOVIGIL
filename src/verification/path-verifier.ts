// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verifier seed (M3.3; MC4, MC8, TB8).
 *
 * Input: the bytes of a published validate run, the ingest snapshot, the
 * validation specification, a document reader and an Evaluator port. The
 * verifier imports nothing from the validation engine (resolver, context
 * builder, conclusion rules, classifier, certificate builder) nor from the
 * graph: it checks the certificate against its own reconstruction.
 *
 * Checks (each pass, fail or inconclusive):
 * - structure of every artefact (TB8) and of the specification;
 * - bindings: manifest seal and outputs, ingest run, snapshot,
 *   specification, candidate, result references and label;
 * - component versions (another version is INCONCLUSIVE);
 * - initial state, request, policy set and context reconstructed from the
 *   evidence and compared with the evaluation record;
 * - a replay of the verifier's own Strict call through the Evaluator port,
 *   whose decision and attribution must support the certificate;
 * - transition preconditions and effect (shared AssumeRole model, declared
 *   TCB), successor state and goal for a witness; the refutation kind and
 *   its decisive statements for a direct refutation;
 * - conditions: exactly the declared assumptions and the fixed parameters;
 * - the stored validate configuration, the singleton scope and the counters
 *   (M3-R2, `consistency.ts`); the ingested candidate (M3-R1, `candidate.ts`).
 *
 * Status: FAILED if any check fails, else INCONCLUSIVE if any check is
 * inconclusive (including a result without certificate) or a mandatory check
 * of the certificate kind is missing, else VERIFIED.
 * Anything the verifier cannot establish is inconclusive, never a pass.
 */
import {
  EvaluationRecord as EvaluationRecordSchema,
  PathCertificate as PathCertificateSchema,
  PathResult as PathResultSchema,
  PathState as PathStateSchema,
  SPEC_JSON_LIMITS,
  TransitionRecord as TransitionRecordSchema,
  VERIFICATION_RECORD_SCHEMA,
  ValidationSpec as ValidationSpecSchema,
  VerificationRecord as VerificationRecordSchema,
  exposedLabelOf,
  type Attribution,
  type BuildIdentity,
  type CandidatePath,
  type CanonicalRef,
  type ComponentVersions,
  type EngineLabel,
  type EvaluationRecord,
  type EvaluatorCall,
  type PathCertificate,
  type PathResult,
  type PathRunManifest,
  type PathState,
  type RawRef,
  type Snapshot,
  type TransitionRecord,
  type ValidationSpec,
  type VerificationCheck,
  type VerificationRecord,
} from '../domain/index.js';
import { canonicalDigest, sha256Hex } from '../foundation/index.js';
import type { Evaluator } from '../ports/index.js';
import { ASSUME_ROLE_EFFECT, CATALOG_VERSION, applyAssumeRoleEffect, checkAssumeRoleRequest, familyById, registryEntryFor } from '../transitions/index.js';
import { candidateMatchesSpec, readCandidate, type CheckOut } from './candidate.js';
import { checkConfiguration, checkCounters, checkScope, mandatoryChecksOf, statusOf } from './consistency.js';
import { EvidenceView } from './evidence-view.js';
import { accountOf, callOf, contextOf, initialState, policySet, requestSpecOf, type PolicySet, type VPolicy } from './reconstruct.js';
import { digestOf, matchesRef, parseCanonical, refOf, sameJson, type Contract, type Parsed } from './structure.js';

export const VERIFIER_VERSION = '0.1.2';

/** Everything the verifier is given; nothing from the validation engine except its published artefacts. */
export interface VerifyPathInput {
  /** The validate run manifest as stored (the store checked its schema and references). */
  readonly manifest: PathRunManifest;
  /** Bytes of each output of the validate run, by role, exactly as read. */
  readonly artefacts: ReadonlyMap<string, Uint8Array>;
  /** The ingest run the validate run names in its provenance, after its integrity check. */
  readonly ingest: { readonly semanticDigest: string; readonly semanticConfigDigest: string; readonly snapshot: CanonicalRef; readonly candidateRecords: CanonicalRef };
  readonly snapshot: Snapshot;
  /** The validation specification bytes, as stored by `validate`. */
  readonly spec: { readonly ref: RawRef; readonly bytes: Uint8Array };
  /** Bytes of the validate run's configuration object (named by its manifest); null when not readable. */
  readonly configuration: Uint8Array | null;
  /** Bytes of the candidate records of the verified ingest run (named by `ingest.candidateRecords`); null when not readable. */
  readonly candidateRecords: Uint8Array | null;
  /** Bytes of candidate objects by SHA-256: those the verified records name and the one the validate run names. */
  readonly candidates: ReadonlyMap<string, Uint8Array>;
  /** Reads a canonical object (policy documents) by reference; null when unavailable. */
  readonly readCanonical: (ref: CanonicalRef) => Promise<Uint8Array | null>;
  readonly evaluator: Evaluator;
  /** Component versions of the running build; a certificate of other versions is INCONCLUSIVE. */
  readonly components: ComponentVersions;
  readonly build: BuildIdentity;
}

const clip = (s: string): string => (s.length <= 1024 ? s : `${s.slice(0, 1021)}...`);

class Checks {
  readonly list: VerificationCheck[] = [];
  /** Mandatory check ids of the certificate kind; null until known (no certificate: never VERIFIED). */
  mandatory: readonly string[] | null = null;
  pass(checkId: string, detail: string): void {
    this.list.push({ checkId, status: 'pass', detail: clip(detail) });
  }
  fail(checkId: string, detail: string): void {
    this.list.push({ checkId, status: 'fail', detail: clip(detail) });
  }
  inconclusive(checkId: string, detail: string): void {
    this.list.push({ checkId, status: 'inconclusive', detail: clip(detail) });
  }
  add(c: CheckOut): void {
    this.list.push({ checkId: c.checkId, status: c.status, detail: clip(c.detail) });
  }
  /** Records one check from a list of problems: pass when empty. */
  expect(checkId: string, problems: readonly string[], ok: string): boolean {
    if (problems.length === 0) this.pass(checkId, ok);
    else this.fail(checkId, problems.join('; '));
    return problems.length === 0;
  }
  hasFailed(): boolean {
    return this.list.some((c) => c.status === 'fail');
  }
}

const REFUTATION_OF_BASIS: Readonly<Record<string, string>> = {
  'robust-explicit-deny': 'robust-explicit-deny',
  'implicit-deny-required-resource-grant': 'required-resource-grant-absent',
  'implicit-deny-complete-filter': 'complete-filter',
  'implicit-deny-complete-grant-sources': 'complete-grant-sources',
};

const OUTPUT_ROLES = ['initial-state', 'transition-record', 'evaluation-record', 'final-state', 'certificate', 'path-result'] as const;

// ---------------------------------------------------------------------------
// Recorded call: its policies as (class, level, digest) entries

interface Entry {
  readonly policyClass: string;
  readonly level: string | null;
  readonly name: string;
  readonly sha256: string;
  readonly document: unknown;
}

function recordedEntries(call: EvaluatorCall): Entry[] {
  const e = (policyClass: string, level: string | null, p: { name: string; document: unknown }): Entry => ({ policyClass, level, name: p.name, sha256: digestOf(p.document), document: p.document });
  return [
    ...call.policies.identity.map((p) => e('identity', null, p)),
    ...call.policies.permissionsBoundary.map((p) => e('permissions-boundary', null, p)),
    ...(call.policies.resource === null ? [] : [e(call.policies.resource.policyClass, null, call.policies.resource.policy)]),
    ...(call.policies.session === null ? [] : [e('session', null, call.policies.session)]),
    ...call.policies.scp.flatMap((l) => l.policies.map((p) => e('scp', l.level, p))),
    ...call.policies.rcp.flatMap((l) => l.policies.map((p) => e('rcp', l.level, p))),
    ...call.policies.vpcEndpoint.map((p) => e('vpc-endpoint', null, p)),
  ];
}

const entryKey = (policyClass: string, level: string | null, sha256: string): string => `${policyClass}|${level ?? ''}|${sha256}`;
const multiset = (keys: readonly string[]): string => JSON.stringify([...keys].sort());

/** The statement an attribution names, resolved to a (class, level, digest) and checked against a document. */
function statementOf(document: unknown, index: number): Record<string, unknown> | null {
  if (typeof document !== 'object' || document === null) return null;
  const raw = (document as Record<string, unknown>)['Statement'];
  const list = Array.isArray(raw) ? (raw as unknown[]) : [raw];
  const st = list[index];
  return typeof st === 'object' && st !== null && !Array.isArray(st) ? (st as Record<string, unknown>) : null;
}

/** Maps attributions to stable keys through the policies of a call; null for an attribution naming no policy. */
function attributionKeys(attributions: readonly Attribution[], entries: readonly Entry[]): (string | null)[] {
  return attributions.map((a) => {
    const entry = entries.find((x) => x.name === a.policyName && (x.policyClass === a.policyClass || (a.policyClass === 'resource' && x.policyClass === 'trust')) && (a.level === null || x.level === a.level));
    return entry === undefined ? null : `${entryKey(entry.policyClass, entry.level, entry.sha256)}#${String(a.statementIndex)}`;
  });
}

// ---------------------------------------------------------------------------

export async function verifyPath(input: VerifyPathInput): Promise<VerificationRecord> {
  const checks = new Checks();
  const m = input.manifest;
  const outputs = new Map(m.semantic.outputs.map((o) => [o.role, o.ref]));
  let evaluatorCalls = 0;

  // Manifest seal and outputs.
  const sealed = canonicalDigest(m.semantic);
  const manifestProblems: string[] = [];
  if (!sealed.ok || sealed.value !== m.semanticDigest) manifestProblems.push('semantic digest does not seal the semantic part');
  if (m.semantic.command !== 'validate') manifestProblems.push('not a validate run');
  if (outputs.size !== m.semantic.outputs.length) manifestProblems.push('output roles repeated');
  for (const o of m.semantic.outputs) {
    if (!(OUTPUT_ROLES as readonly string[]).includes(o.role)) manifestProblems.push(`unexpected output ${o.role}`);
    const bytes = input.artefacts.get(o.role);
    if (bytes === undefined || !matchesRef(bytes, o.ref)) manifestProblems.push(`${o.role}: bytes are not the referenced content`);
  }
  if (!outputs.has('path-result')) manifestProblems.push('no path result');
  checks.expect('binding:manifest', manifestProblems, 'manifest sealed; every output is its referenced content');

  // Structure (TB8).
  const parse = <T>(role: string, schema: Contract<T>): T | null => {
    const bytes = input.artefacts.get(role);
    if (bytes === undefined) return null;
    const p: Parsed<T> = parseCanonical(bytes, schema);
    if (p.ok) checks.pass(`structure:${role}`, 'canonical, within bounds, contract satisfied');
    else checks.fail(`structure:${role}`, p.detail);
    return p.ok ? p.value : null;
  };
  const result: PathResult | null = parse('path-result', PathResultSchema);
  const certificate: PathCertificate | null = parse('certificate', PathCertificateSchema);
  const s0Recorded: PathState | null = parse('initial-state', PathStateSchema);
  const transition: TransitionRecord | null = parse('transition-record', TransitionRecordSchema);
  const evaluation: EvaluationRecord | null = parse('evaluation-record', EvaluationRecordSchema);
  const s1Recorded: PathState | null = parse('final-state', PathStateSchema);
  let spec: ValidationSpec | null = null;
  const specParsed = parseCanonicalSpec(input.spec.bytes);
  if (specParsed.ok) {
    spec = specParsed.value;
    checks.pass('structure:spec', 'validation specification within bounds and contract');
  } else checks.fail('structure:spec', specParsed.detail);

  const engineLabel: EngineLabel = result?.engineLabel ?? labelOf(m.semantic.outcome);

  // Bindings.
  const specProblems: string[] = [];
  if (sha256Hex(input.spec.bytes) !== input.spec.ref.sha256 || input.spec.bytes.byteLength !== input.spec.ref.size) specProblems.push('specification bytes are not their reference');
  if (!sameJson(m.semantic.inputs.find((i) => i.role === 'validation-spec')?.ref ?? null, input.spec.ref)) specProblems.push('the validate run names another specification');
  if (result !== null && !sameJson(result.bindings.spec, input.spec.ref)) specProblems.push('the result is bound to another specification');
  if (result !== null && spec !== null && (result.specId !== spec.specId || result.candidateId !== spec.candidateId)) specProblems.push('result and specification name different candidates');
  checks.expect('binding:spec', specProblems, 'specification bound');

  const ingestProblems: string[] = [];
  if (m.semantic.dependsOn.find((d) => d.role === 'ingest-run')?.semanticDigest !== input.ingest.semanticDigest) ingestProblems.push('the validate run depends on another ingest run');
  if (result !== null && result.bindings.ingestRunSemantic !== input.ingest.semanticDigest) ingestProblems.push('the result is bound to another ingest run');
  if (result !== null && result.bindings.ingestSemanticConfigDigest !== input.ingest.semanticConfigDigest) ingestProblems.push('the result is bound to another ingest configuration');
  if (result !== null && !sameJson(result.bindings.candidateRecords, input.ingest.candidateRecords)) ingestProblems.push('the result is bound to other candidate records');
  if (!sameJson(m.semantic.inputs.find((i) => i.role === 'candidate-records')?.ref ?? null, input.ingest.candidateRecords)) ingestProblems.push('the validate run names other candidate records');
  checks.expect('binding:ingest-run', ingestProblems, 'ingest run bound');

  const snapshotProblems: string[] = [];
  const snap = input.ingest.snapshot;
  if (!sameJson(m.semantic.inputs.find((i) => i.role === 'snapshot')?.ref ?? null, snap)) snapshotProblems.push('the validate run names another snapshot');
  if (result !== null && !sameJson(result.bindings.snapshot, snap)) snapshotProblems.push('the result is bound to another snapshot');
  if (certificate !== null && !sameJson(certificate.snapshot, snap)) snapshotProblems.push('the certificate is bound to another snapshot');
  if (s0Recorded !== null && !sameJson(s0Recorded.snapshot, snap)) snapshotProblems.push('the initial state names another snapshot');
  if (input.snapshot.analysisAsOf !== s0Recorded?.analysisAsOf && s0Recorded !== null) snapshotProblems.push('analysis time differs from the snapshot');
  checks.expect('binding:snapshot', snapshotProblems, 'snapshot bound');

  // Candidate (M3-R1): the verifier's own reading of the ingested candidate, not the engine's binding.
  let candidate: CandidatePath | null = null;
  if (spec !== null && result !== null) {
    const runCandidate = m.semantic.inputs.find((i) => i.role === 'candidate')?.ref ?? null;
    const read = readCandidate(
      {
        recordsRef: input.ingest.candidateRecords,
        recordsBytes: input.candidateRecords,
        snapshot: snap,
        objects: input.candidates,
        runCandidate: runCandidate?.kind === 'canonical' ? runCandidate : null,
        resultCandidate: result.bindings.candidate,
      },
      spec,
    );
    for (const c of read.checks) checks.add(c);
    candidate = read.candidate;
  }

  // Configuration (M3-R2): the stored configuration against the actual specification, ingest binding, versions and limits.
  if (spec !== null) checks.add(checkConfiguration({ bytes: input.configuration, manifest: m, spec, ingest: input.ingest, resultVersions: result?.versions ?? null }));

  if (result !== null) {
    const refProblems: string[] = [];
    if (!sameJson(result.certificate, outputs.get('certificate') ?? null)) refProblems.push('certificate reference');
    const rec = result.records;
    const pairs: [CanonicalRef | null, string][] = [
      [rec.initialState, 'initial-state'],
      [rec.transition, 'transition-record'],
      [rec.evaluation, 'evaluation-record'],
      [rec.finalState, 'final-state'],
    ];
    for (const [ref, role] of pairs) if (!sameJson(ref, outputs.get(role) ?? null)) refProblems.push(`${role} reference`);
    if (certificate !== null) {
      if (!sameJson(certificate.initialState, outputs.get('initial-state') ?? null)) refProblems.push('certificate initial state');
      if (!sameJson(certificate.transition, outputs.get('transition-record') ?? null)) refProblems.push('certificate transition');
      if (!sameJson(certificate.evaluation, outputs.get('evaluation-record') ?? null)) refProblems.push('certificate evaluation');
      if (certificate.kind === 'witness' && !sameJson(certificate.finalState, outputs.get('final-state') ?? null)) refProblems.push('certificate final state');
      if (certificate.candidateId !== result.candidateId || certificate.specId !== result.specId) refProblems.push('certificate candidate');
      if (!sameJson(certificate.conditions, result.conditions) || !sameJson(certificate.scope, result.scope) || !sameJson(certificate.versions, result.versions)) refProblems.push('certificate and result disagree');
    }
    checks.expect('result:references', refProblems, 'result, certificate and records reference each other consistently');
    const labelProblems: string[] = [];
    if (m.semantic.outcome !== result.engineLabel) labelProblems.push('manifest outcome differs from the engine label');
    if (result.engineLabel === 'VALIDATED' && certificate?.kind !== 'witness') labelProblems.push('VALIDATED without a witness');
    if (result.engineLabel === 'REJECTED' && certificate?.kind !== 'direct-refutation') labelProblems.push('REJECTED without a direct refutation');
    if ((result.engineLabel === 'UNKNOWN' || result.engineLabel === 'INPUT_ERROR') && result.certificate !== null) labelProblems.push('an uncertified label with a certificate');
    if (result.engineLabel === 'CONDITIONAL') labelProblems.push('CONDITIONAL is reserved');
    checks.expect('result:label', labelProblems, `engine label ${result.engineLabel} matches the certificate kind`);
    // Scope and counters (M3-R2): what the result claims, against the singleton fragment and the reconstructed proof.
    if (spec !== null) {
      checks.add(checkScope(result, certificate, evaluation, spec));
      checks.add(checkCounters(result, certificate, evaluation));
    }
  }

  if (certificate === null) {
    if (outputs.has('certificate')) checks.fail('certificate:present', 'certificate not readable');
    else checks.inconclusive('certificate:present', `no certificate (engine label ${engineLabel}): nothing to verify`);
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  checks.mandatory = mandatoryChecksOf(certificate);
  if (!sameJson(certificate.versions, input.components)) checks.inconclusive('versions', 'certificate made by other component versions than the running build');
  else checks.pass('versions', 'component versions of the running build');
  // The specification must instantiate exactly the ingested candidate (when it was not established, readCandidate recorded why).
  if (candidate !== null && spec !== null) checks.add(candidateMatchesSpec(candidate, spec, certificate.conditions.assumptions));
  if (checks.hasFailed() || spec === null || result === null || s0Recorded === null || transition === null || evaluation === null) {
    return record(input, checks, engineLabel, evaluatorCalls);
  }

  // Independent reconstruction.
  const ev = new EvidenceView(input.snapshot);
  const init = initialState(ev, spec, snap);
  if (!init.ok) {
    // Not established by the verifier's own reading of the evidence: INCONCLUSIVE, never FAILED and never VERIFIED.
    checks.inconclusive('state:initial', `initial state not established by the evidence: ${init.reason}`);
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  checks.expect('state:initial', digestOf(init.value.state) === digestOf(s0Recorded) ? [] : ['recorded s0 differs from the state reconstructed from the specification and evidence'], 's0 reconstructed');

  const request = checkAssumeRoleRequest(spec.transition.request.parameters, true);
  const family = familyById('assume-role');
  const opProblems = request.preconditions.filter((p) => p.status === 'not-satisfied').map((p) => `${p.preconditionId}: ${p.status}`);
  const opUnknown = request.preconditions.filter((p) => p.status === 'unknown').map((p) => p.preconditionId);
  if (family === null || family.status !== 'request-context') opProblems.push('assume-role family not supported by the catalog');
  const targetArn = spec.transition.request.roleArn;
  const target = ev.current('principal', targetArn);
  checks.expect('preconditions', opProblems, 'operation preconditions of the fixed request satisfied (shared AssumeRole model)');
  const targetEstablished = target !== null && target.uniqueId !== 'unknown' && target.uniqueId !== 'not-applicable' && target.lifecycle === 'observed';
  if (!targetEstablished) checks.inconclusive('preconditions:target', 'target role incarnation not established by the evidence');
  if (opUnknown.length > 0) checks.inconclusive('preconditions:unknown', `preconditions not established: ${opUnknown.join(', ')}`);
  if (request.sessionName === null || request.durationSeconds === null || target === null || !targetEstablished || opUnknown.length > 0 || opProblems.length > 0) return record(input, checks, engineLabel, evaluatorCalls);

  const requestSpec = requestSpecOf(spec, request.sessionName);
  const recordProblems: string[] = [];
  if (!sameJson(evaluation.requestSpec, requestSpec)) recordProblems.push('request specification differs from the fixed request');
  if (evaluation.specDigest !== digestOf(evaluation.requestSpec)) recordProblems.push('request digest');
  if (evaluation.call === null || evaluation.callDigest !== digestOf(evaluation.call)) recordProblems.push('call digest');
  const concluded = evaluation.conclusion.result;
  if (concluded.kind !== 'conclusion') recordProblems.push('the request conclusion is an error');
  else if (certificate.kind === 'witness' && concluded.conclusion !== 'ALLOW') recordProblems.push('a witness over a conclusion that is not ALLOW');
  else if (certificate.kind === 'direct-refutation' && concluded.conclusion !== 'DENY') recordProblems.push('a refutation over a conclusion that is not DENY');
  checks.expect('evaluation:record', recordProblems, 'evaluation record consistent with the fixed request');
  if (evaluation.call === null) return record(input, checks, engineLabel, evaluatorCalls);
  const recordedCall = evaluation.call;

  const callerRole = init.value.role;
  const set = await policySet(ev, input.readCanonical, callerRole, target, accountOf(spec.initialState.session.roleArn), accountOf(targetArn), 'not-read');
  if (!set.ok) {
    checks.inconclusive('coverage', `policy set not established by the verifier: ${set.reason}`);
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  checks.pass('coverage', 'every applicable policy class established from current, complete evidence');
  if (spec.transition.network.state !== 'not-via-vpc-endpoint') {
    checks.inconclusive('coverage:network', 'network path not declared: VPC endpoint policies not established');
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  const recorded = recordedEntries(recordedCall);
  const mine = set.value.policies;
  const policyProblems: string[] = [];
  if (multiset(recorded.map((e) => entryKey(e.policyClass, e.level, e.sha256))) !== multiset(mine.map((p) => entryKey(p.policyClass, p.level?.target ?? null, p.sha256)))) {
    policyProblems.push('the recorded policies differ from the policies the evidence establishes');
  }
  if (JSON.stringify(recordedCall.policies.scp.map((l) => l.level)) !== JSON.stringify(set.value.scpLevels.map((l) => l.target))) policyProblems.push('SCP levels differ');
  const rq = recordedCall.request;
  if (rq.principal !== spec.initialState.session.sessionArn || rq.action !== 'sts:AssumeRole' || rq.resource !== targetArn || rq.resourceAccount !== accountOf(targetArn)) policyProblems.push('request facts differ');
  checks.expect('evaluation:policy-set', policyProblems, 'recorded policy set equals the reconstructed one');

  const context = contextOf(ev, spec, request.sessionName, mine.map((p) => p.document));
  if (!context.ok) {
    checks.inconclusive('context:support', `context not established: unsupported [${context.unsupported.join(', ')}], undetermined [${context.undetermined.join(', ')}]`);
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  const recordedContext = recordedCall.request.context.map((c) => `${c.key.toLowerCase()}=${JSON.stringify(c.value)}`);
  const myContext = [...context.present].map(([k, v]) => `${k}=${JSON.stringify(v)}`);
  checks.expect('evaluation:context', multiset(recordedContext) === multiset(myContext) ? [] : ['the recorded context differs from the context the evidence and the fixed request determine'], 'recorded context equals the reconstructed one');
  if (checks.hasFailed()) return record(input, checks, engineLabel, evaluatorCalls);

  // Replay of the verifier's own call.
  const call = callOf(spec, set.value, context.present);
  evaluatorCalls = 1;
  const run = await input.evaluator.evaluate(call);
  const obs = run.observation;
  if (run.evaluator.name !== input.components.evaluator.name || run.evaluator.version !== input.components.evaluator.version) {
    checks.inconclusive('replay', 'replayed by another evaluator version');
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  if (obs.kind !== 'evaluated') {
    checks.inconclusive('replay', `replay did not evaluate (${obs.kind}${obs.kind === 'operational-error' ? `: ${obs.code}` : ''})`);
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  if (obs.residualConditions || obs.ignoredConditions || obs.ignoredRoleSessionName || obs.ignoredContextKeys.length > 0) {
    checks.inconclusive('replay', 'replay reported residual or ignored conditions or keys');
    return record(input, checks, engineLabel, evaluatorCalls);
  }
  checks.pass('replay', 'replayed in Strict mode with concrete keys only');
  const myEntries: Entry[] = mine.map((p: VPolicy) => ({ policyClass: p.policyClass, level: p.level?.target ?? null, name: p.name, sha256: p.sha256, document: p.document }));

  if (certificate.kind === 'witness') {
    checks.expect('replay:decision', obs.decision === 'Allowed' ? [] : [`replay decision ${obs.decision}, the witness needs Allowed`], 'replay allows the request');
    const certKeys = attributionKeys(certificate.decisive, recorded);
    const grantKeys = new Set(attributionKeys(obs.grants, myEntries));
    const attrProblems: string[] = [];
    if (certKeys.length === 0) attrProblems.push('no decisive Allow statement');
    if (certKeys.some((k) => k === null || !grantKeys.has(k))) attrProblems.push('a decisive statement is not a grant of the replay');
    for (const a of certificate.decisive) {
      const entry = recorded.find((x) => x.name === a.policyName);
      const st = entry === undefined ? null : statementOf(entry.document, a.statementIndex);
      if (st?.['Effect'] !== 'Allow' || (a.statementId !== null && st['Sid'] !== a.statementId)) attrProblems.push(`${a.policyName ?? 'unnamed'}#${String(a.statementIndex)} is not an Allow statement`);
    }
    checks.expect('attribution', attrProblems, 'every decisive statement is an Allow grant of the replay');
    // Effect, successor state and goal.
    const s1 = applyAssumeRoleEffect({
      from: init.value.state,
      actor: init.value.actor,
      target: { roleArn: targetArn, accountId: accountOf(targetArn), roleIdentity: target.identityId, roleUniqueId: target.uniqueId },
      sessionName: request.sessionName,
      durationSeconds: request.durationSeconds,
      partition: input.snapshot.scope.partition,
      sessionRef: 'S1',
      stateId: 's1',
    });
    checks.expect('state:final', s1Recorded !== null && digestOf(s1) === digestOf(s1Recorded) ? [] : ['recorded successor state differs from the effect applied to s0'], 'successor state is the effect applied to s0');
    const created = s1.sessions.find((s) => s.sessionRef === 'S1');
    const goalRole = ev.current('principal', spec.goal.roleArn);
    const goalOk =
      certificate.goal.roleArn === spec.goal.roleArn &&
      certificate.goal.satisfiedBy === 'S1' &&
      created !== undefined &&
      goalRole !== null &&
      created.roleArn === spec.goal.roleArn &&
      created.roleIdentity === goalRole.identityId &&
      created.validity.issuedAt <= input.snapshot.analysisAsOf &&
      input.snapshot.analysisAsOf < created.validity.expiresAt;
    checks.expect('goal', goalOk ? [] : ['the created session does not witness the goal'], 'the created session S1 is a current session of the goal role');
    checkTransition(checks, transition, init.value.state, digestOf(s1), spec, 'applied');
  } else {
    const kind = certificate.refutation.kind;
    const refProblems: string[] = [];
    if (concluded.kind === 'conclusion' && (concluded.denyBasis === null || REFUTATION_OF_BASIS[concluded.denyBasis] !== kind)) refProblems.push(`refutation ${kind} does not match the recorded deny basis ${String(concluded.denyBasis)}`);
    if (kind === 'complete-filter' || kind === 'complete-grant-sources') {
      checks.inconclusive('refutation', `refutation kind ${kind} is outside the M3 verifier seed`);
      return record(input, checks, engineLabel, evaluatorCalls);
    }
    if (kind === 'robust-explicit-deny') {
      checks.expect('replay:decision', obs.decision === 'ExplicitlyDenied' ? [] : [`replay decision ${obs.decision}, an explicit Deny needs ExplicitlyDenied`], 'replay denies explicitly');
      const denyKeys = new Set(attributionKeys(obs.explicitDenials, myEntries));
      const certKeys = attributionKeys(certificate.refutation.decisive, recorded);
      const attrProblems: string[] = [];
      if (certKeys.length === 0) attrProblems.push('no decisive Deny statement');
      if (certKeys.some((k) => k === null || !denyKeys.has(k))) attrProblems.push('a decisive statement is not an explicit denial of the replay');
      for (const a of certificate.refutation.decisive) {
        const entry = recorded.find((x) => x.name === a.policyName);
        const st = entry === undefined ? null : statementOf(entry.document, a.statementIndex);
        if (st?.['Effect'] !== 'Deny' || (a.statementId !== null && st['Sid'] !== a.statementId)) attrProblems.push(`${a.policyName ?? 'unnamed'}#${String(a.statementIndex)} is not a Deny statement`);
      }
      checks.expect('attribution', attrProblems, 'every decisive statement is a Deny of the replay');
    } else {
      // required-resource-grant-absent: AssumeRole needs the trust policy's grant (IAM-ROLEUSER).
      checks.expect('replay:decision', obs.decision === 'ImplicitlyDenied' ? [] : [`replay decision ${obs.decision}, an absent resource grant needs ImplicitlyDenied`], 'replay denies implicitly');
      const trustGrant = obs.grants.some((g) => g.policyClass === 'trust' || g.policyClass === 'resource');
      if (trustGrant) refProblems.push('the replay finds a grant in the trust policy');
      if (obs.explicitDenials.length > 0) refProblems.push('the replay reports an explicit denial');
      if (!certificate.refutation.denyingClasses.includes('trust')) refProblems.push('the trust class is not named as the denying class');
      if (certificate.refutation.decisive.length > 0) refProblems.push('an absent grant has no decisive statement');
      // M3-R3: the basis itself, established directly. An implicit denial alone, or the absence of grants in a denied
      // response (which lists none), does not show that the trust policy cannot grant: the replay must attribute the
      // implicit denial to the trust policy, which the verifier's own policy set contains, and the registry must
      // require that grant for this request.
      checks.add(grantAbsenceBasis(obs.implicitDenials, certificate.refutation.denyingClasses, mine, spec));
    }
    checks.expect('refutation', refProblems, `refutation ${kind} supported by the replay and the evidence`);
    checkTransition(checks, transition, init.value.state, null, spec, 'not-applied');
    checks.expect('state:final', s1Recorded === null ? [] : ['a refutation with a successor state'], 'no successor state');
  }

  // Conditions: exactly the declared assumptions and the fixed parameters.
  const declared = new Set(spec.assumptions.map((a) => a.assumptionId));
  const expectedAssumptions = [...init.value.state.assumptions];
  const condProblems: string[] = [];
  if (JSON.stringify(certificate.conditions.assumptions) !== JSON.stringify(expectedAssumptions)) condProblems.push(`assumptions [${certificate.conditions.assumptions.join(', ')}] are not the declared ones [${expectedAssumptions.join(', ')}]`);
  if (certificate.conditions.assumptions.some((a) => !declared.has(a))) condProblems.push('an assumption is not declared');
  if (concluded.kind === 'conclusion' && evaluation.conclusion.conditions.assumptions.some((a) => !expectedAssumptions.includes(a.assumptionId))) condProblems.push('the request conclusion rests on an assumption outside the certificate');
  const params = [...spec.transition.request.parameters].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  if (!sameJson(certificate.conditions.fixedParameters, params)) condProblems.push('fixed parameters differ from the request');
  checks.expect('conditions', condProblems, 'conditions are the declared assumptions and the fixed parameters');

  return record(input, checks, engineLabel, evaluatorCalls);
}

/** M3-R3: the replay attributes the implicit denial to the trust policy grant condition, and that grant is required. */
function grantAbsenceBasis(implicitDenials: readonly string[], denyingClasses: readonly string[], mine: readonly VPolicy[], spec: ValidationSpec): CheckOut {
  const id = 'refutation:basis';
  const target = spec.transition.request.roleArn;
  const entry = registryEntryFor({ service: 'sts', action: 'sts:AssumeRole', resource: { arn: target, accountId: accountOf(target), service: 'iam', type: 'role' } });
  if (entry === null) return { checkId: id, status: 'inconclusive', detail: 'no registry entry for sts:AssumeRole on the target' };
  const crossAccount = accountOf(spec.initialState.session.roleArn) !== accountOf(target);
  const required = (entry.resourceGrantRequired === 'always' || crossAccount) && !entry.unmodelled.some((u) => u.capability.grant);
  if (!required) return { checkId: id, status: 'inconclusive', detail: 'the registry does not establish that the trust policy grant is required' };
  if (!mine.some((p) => p.policyClass === 'trust')) return { checkId: id, status: 'inconclusive', detail: 'the trust policy is not in the verifier policy set' };
  if (!implicitDenials.includes('trust')) {
    return { checkId: id, status: 'inconclusive', detail: `the replay does not attribute the implicit denial to the trust policy (implicit denials [${implicitDenials.join(', ')}])` };
  }
  const qualified = implicitDenials.filter((d) => d.includes(':'));
  if (qualified.length > 0) return { checkId: id, status: 'inconclusive', detail: `the replay reports an ambiguous implicit denial (${qualified.join(', ')})` };
  const unattributed = denyingClasses.filter((c) => !implicitDenials.includes(c));
  if (unattributed.length > 0) return { checkId: id, status: 'inconclusive', detail: `denying classes not attributed by the replay: ${unattributed.join(', ')}` };
  return { checkId: id, status: 'pass', detail: 'the replay attributes the implicit denial to the trust policy, whose grant the request requires' };
}

function checkTransition(checks: Checks, t: TransitionRecord, s0: PathState, toState: string | null, spec: ValidationSpec, expected: 'applied' | 'not-applied'): void {
  const problems: string[] = [];
  const target = spec.transition.request.roleArn;
  // family 'assume-role' and step 1 are contract literals, already enforced by structure:transition.
  if (t.catalogVersion !== CATALOG_VERSION || t.actor !== 'S0') problems.push('catalog or actor');
  if (t.fromState !== digestOf(s0)) problems.push('from-state digest');
  if (!sameJson(t.request, { action: 'sts:AssumeRole', principalArn: spec.initialState.session.sessionArn, resourceArn: target, resourceAccountId: accountOf(target), parameters: spec.transition.request.parameters })) problems.push('request');
  const unmet = t.preconditions.filter((p) => (p.kind === 'state' || p.kind === 'operation') && p.status !== 'satisfied');
  if (unmet.length > 0) problems.push(`recorded preconditions not satisfied: ${unmet.map((p) => p.preconditionId).join(', ')}`);
  const iam = t.preconditions.filter((p) => p.kind === 'iam-decision');
  if (iam.length !== 1 || iam[0]?.status !== (expected === 'applied' ? 'satisfied' : 'not-satisfied')) problems.push('IAM decision precondition');
  if (expected === 'applied') {
    if (t.effect.state !== 'applied' || t.effect.effect !== ASSUME_ROLE_EFFECT || t.effect.sessionRef !== 'S1' || t.effect.toState !== toState) problems.push('effect');
  } else if (t.effect.state !== 'not-applied') problems.push('an effect applied without a justified ALLOW');
  checks.expect('transition', problems, `transition record consistent (${expected})`);
}

function parseCanonicalSpec(bytes: Uint8Array): Parsed<ValidationSpec> {
  // The specification is an operator file stored raw: decoded within its own bounds and contract, any encoding.
  return parseCanonical(bytes, ValidationSpecSchema, SPEC_JSON_LIMITS, false);
}

function labelOf(outcome: PathRunManifest['semantic']['outcome']): EngineLabel {
  return outcome === 'VALIDATED' || outcome === 'REJECTED' || outcome === 'UNKNOWN' || outcome === 'INPUT_ERROR' || outcome === 'CONDITIONAL' ? outcome : 'UNKNOWN';
}

function record(input: VerifyPathInput, checks: Checks, engineLabel: EngineLabel, evaluatorCalls: number): VerificationRecord {
  const { status, missing } = statusOf(checks.list, checks.mandatory);
  if (checks.mandatory !== null && status === 'VERIFIED') checks.pass('completeness', `all ${String(checks.mandatory.length)} mandatory checks passed`);
  else if (checks.mandatory !== null && missing.length > 0) checks.inconclusive('completeness', `mandatory checks not passed: ${missing.join(', ')}`);
  const outputs = new Map(input.manifest.semantic.outputs.map((o) => [o.role, o.ref]));
  const resultBytes = input.artefacts.get('path-result');
  const candidate = input.manifest.semantic.inputs.find((i) => i.role === 'candidate')?.ref;
  return VerificationRecordSchema.parse({
    schema: VERIFICATION_RECORD_SCHEMA,
    validateRunSemantic: input.manifest.semanticDigest,
    result: outputs.get('path-result') ?? (resultBytes === undefined ? refOf(null) : { kind: 'canonical', sha256: sha256Hex(resultBytes), size: resultBytes.byteLength }),
    certificate: outputs.get('certificate') ?? null,
    bindings: {
      ingestRunSemantic: input.ingest.semanticDigest,
      snapshot: input.ingest.snapshot,
      spec: input.spec.ref,
      candidate: candidate?.kind === 'canonical' ? candidate : null,
      validateSemanticConfigDigest: input.manifest.semantic.semanticConfigDigest,
      ingestSemanticConfigDigest: input.ingest.semanticConfigDigest,
    },
    components: input.components,
    build: input.build,
    engineLabel,
    verificationStatus: status,
    exposed: exposedLabelOf(engineLabel, status),
    checks: checks.list.slice(0, 128),
    counters: { evaluatorCalls },
  } satisfies VerificationRecord);
}

export type { PolicySet };
