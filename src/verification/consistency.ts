// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Configuration, scope, counters and completeness (M3-R2).
 *
 * - `binding:configuration`: the stored validate configuration is read and
 *   checked against the actual specification, the verified ingest binding,
 *   the component versions and the operative limits, not only by digest.
 * - `result:scope`: the result and certificate state exactly the M3
 *   singleton scope (the verifier's own statement for the candidate) and the
 *   limitations derived from the registry entry of the transition.
 * - `result:counters`: the recorded counters match the proof the verifier
 *   reconstructs (one step for a witness, none for a refutation, one
 *   evaluator call for a certified result) and the specification bounds.
 * - completeness: VERIFIED only when every mandatory check of the
 *   certificate kind is present and passed.
 *
 * A contradiction between artefacts fails; a fact the verifier cannot
 * establish, or another supported configuration, is inconclusive.
 */
import {
  PATH_LIMITS,
  PATH_RUN_MANIFEST_SCHEMA,
  ValidateConfiguration as ValidateConfigurationSchema,
  type CanonicalRef,
  type ComponentVersions,
  type EvaluationRecord,
  type PathCertificate,
  type PathResult,
  type PathRunManifest,
  type ValidationSpec,
  type VerificationCheck,
} from '../domain/index.js';
import { sha256Hex } from '../foundation/index.js';
import { ASSUME_ROLE_MODEL_VERSION, registryEntryFor } from '../transitions/index.js';
import type { CheckOut } from './candidate.js';
import { parseCanonical, sameJson } from './structure.js';

const clip = (s: string): string => (s.length <= 1024 ? s : `${s.slice(0, 1021)}...`);
const accountOf = (arn: string): string => arn.split(':')[4] ?? '';

/** Version entries the verifier derives itself from the component versions of the result and its own constants. */
function derivedVersions(v: ComponentVersions): { readonly fromResult: ReadonlyMap<string, string>; readonly constants: ReadonlyMap<string, string> } {
  return {
    fromResult: new Map([
      ['product', v.product],
      ['path-contract', v.pathContract],
      ['evaluation-contract', v.evaluationContract],
      ['transition-catalog', v.catalog],
      ['policy-source-registry', v.registry],
      ['key-applicability', v.keyApplicability],
      ['evaluator', `${v.evaluator.name}@${v.evaluator.version}`],
      ['adapter', `${v.adapter.name}@${v.adapter.version}`],
    ]),
    constants: new Map([
      ['assume-role-model', ASSUME_ROLE_MODEL_VERSION],
      ['canonicalization', 'RFC8785'],
      ['digest', 'SHA-256'],
      ['schema.path-run-manifest', PATH_RUN_MANIFEST_SCHEMA],
    ]),
  };
}

/** Entries recorded for provenance whose value the verifier does not derive (engine components, toolchain). */
const PROVENANCE_ONLY = ['toolchain-required', 'path-engine', 'resolver', 'context-builder', 'conclusion-rules'] as const;

export interface ConfigurationInput {
  readonly bytes: Uint8Array | null;
  readonly manifest: PathRunManifest;
  readonly spec: ValidationSpec;
  readonly ingest: { readonly semanticDigest: string; readonly semanticConfigDigest: string };
  /** Component versions the result records (checked against the running build by the `versions` check). */
  readonly resultVersions: ComponentVersions | null;
}

export function checkConfiguration(input: ConfigurationInput): CheckOut {
  const id = 'binding:configuration';
  const ref: CanonicalRef = input.manifest.semantic.configuration;
  if (ref.sha256 !== input.manifest.semantic.semanticConfigDigest) return { checkId: id, status: 'fail', detail: 'configuration digest of the run is not its configuration object' };
  if (input.bytes === null) return { checkId: id, status: 'inconclusive', detail: 'validate configuration not available' };
  if (sha256Hex(input.bytes) !== ref.sha256 || input.bytes.byteLength !== ref.size) return { checkId: id, status: 'fail', detail: 'configuration bytes are not the referenced content' };
  const parsed = parseCanonical(input.bytes, ValidateConfigurationSchema);
  if (!parsed.ok) return { checkId: id, status: 'fail', detail: `configuration: ${parsed.detail}` };
  const config = parsed.value;

  const fail: string[] = [];
  const unestablished: string[] = [];
  if (!sameJson(config.spec, input.spec)) fail.push('the configuration names another specification than the bound one');
  if (config.ingestRunSemantic !== input.ingest.semanticDigest) fail.push('the configuration names another ingest run');
  if (config.ingestSemanticConfigDigest !== input.ingest.semanticConfigDigest) fail.push('the configuration names another ingest configuration');
  if (!sameJson(config.versions, input.manifest.semantic.versions)) fail.push('configuration versions differ from the run manifest');

  const byName = new Map<string, string>();
  for (const v of config.versions) {
    if (byName.has(v.name)) fail.push(`version ${v.name} recorded twice`);
    byName.set(v.name, v.value);
  }
  if (input.resultVersions === null) unestablished.push('component versions of the result not available');
  else {
    const derived = derivedVersions(input.resultVersions);
    for (const [name, value] of derived.fromResult) {
      const recorded = byName.get(name);
      if (recorded === undefined) unestablished.push(`version ${name} not recorded`);
      else if (recorded !== value) fail.push(`version ${name} ${recorded} differs from the result (${value})`);
    }
    for (const [name, value] of derived.constants) {
      const recorded = byName.get(name);
      if (recorded === undefined) unestablished.push(`version ${name} not recorded`);
      else if (recorded !== value) unestablished.push(`version ${name} ${recorded} is not the supported ${value}`);
    }
    const known = new Set<string>([...derived.fromResult.keys(), ...derived.constants.keys(), ...PROVENANCE_ONLY]);
    for (const name of PROVENANCE_ONLY) if (!byName.has(name)) unestablished.push(`version ${name} not recorded`);
    for (const name of byName.keys()) if (!known.has(name)) unestablished.push(`version ${name} not supported by the verifier`);
  }
  if (!sameJson(config.limits, PATH_LIMITS)) unestablished.push('operative limits differ from the supported limits');

  if (fail.length > 0) return { checkId: id, status: 'fail', detail: clip(fail.join('; ')) };
  if (unestablished.length > 0) return { checkId: id, status: 'inconclusive', detail: clip(unestablished.join('; ')) };
  return { checkId: id, status: 'pass', detail: 'configuration states the bound specification, ingest run, the result versions and the supported limits' };
}

// ---------------------------------------------------------------------------
// Scope

/** The singleton scope statement for a candidate (the M3 fragment: one AssumeRole step, fixed parameters). */
export function singletonScopeStatement(candidateId: string): string {
  return clip(
    `single-step candidate ${candidateId}: one sts:AssumeRole request with the fixed parameters, from the declared initial session, under the listed assumptions; ` +
      'IAM authorization and modelled preconditions only, not the operational success of the API call, and no claim about other paths to the goal',
  );
}

const REQUEST_SCOPE_STATEMENT = 'IAM authorization of this single request under the recorded evidence and conditions; not a statement that the operation succeeds';

/** Limitations of an AssumeRole conclusion, derived from the registry entry of the target (null outside the registry). */
export function assumeRoleLimitations(spec: ValidationSpec): string[] | null {
  const target = spec.transition.request.roleArn;
  const entry = registryEntryFor({ service: 'sts', action: 'sts:AssumeRole', resource: { arn: target, accountId: accountOf(target), service: 'iam', type: 'role' } });
  if (entry === null) return null;
  return [...entry.limitations.map((l) => clip(l.text)), ...entry.unmodelled.map((u) => clip(`${u.name}: ${u.reason}`))].slice(0, 32);
}

export function checkScope(result: PathResult, certificate: PathCertificate | null, evaluation: EvaluationRecord | null, spec: ValidationSpec): CheckOut {
  const id = 'result:scope';
  const fail: string[] = [];
  const statement = singletonScopeStatement(spec.candidateId);
  if (result.scope.statement !== statement) fail.push('the result states another scope than the single-step candidate');
  if (certificate !== null && !sameJson(certificate.scope, result.scope)) fail.push('certificate and result state different scopes');
  const derived = assumeRoleLimitations(spec);
  if (derived === null) return { checkId: id, status: 'inconclusive', detail: 'no registry entry for sts:AssumeRole on the target' };
  if (evaluation !== null) {
    if (!sameJson(result.scope.limitations, derived)) fail.push('result limitations are not those of the registry entry');
    const s = evaluation.conclusion.scope;
    // kind 'iam-authorization' is a contract literal (structure:evaluation-record).
    if (s.statement !== REQUEST_SCOPE_STATEMENT || !sameJson(s.limitations, derived)) fail.push('the request conclusion states another scope');
  } else if (result.scope.limitations.length > 0 && !sameJson(result.scope.limitations, derived)) fail.push('result limitations are not those of the registry entry');
  if (certificate !== null && evaluation === null) fail.push('a certificate without an evaluation');
  return fail.length > 0
    ? { checkId: id, status: 'fail', detail: clip(fail.join('; ')) }
    : { checkId: id, status: 'pass', detail: 'single-step scope of the candidate, with the registry limitations of sts:AssumeRole' };
}

// ---------------------------------------------------------------------------
// Counters

export function checkCounters(result: PathResult, certificate: PathCertificate | null, evaluation: EvaluationRecord | null): CheckOut {
  const c = result.counters;
  const fail: string[] = [];
  const steps = certificate === null ? (result.records.finalState === null ? 0 : 1) : certificate.kind === 'witness' ? 1 : 0;
  if (c.steps !== steps) fail.push(`steps ${String(c.steps)}, the proof has ${String(steps)}`);
  // maxSteps, maxEvaluations (1) and truncated (false) are contract literals of both the result and the specification
  // (structure:path-result, structure:spec): v0.1 has no search, so the bounds are those of the specification.
  const calls = evaluation?.counters.evaluatorCalls ?? 0;
  if (c.evaluations !== calls) fail.push(`evaluations ${String(c.evaluations)}, the evaluation record has ${String(calls)}`);
  if (evaluation !== null && calls !== (evaluation.conclusion.provenance.run === null ? 0 : 1)) fail.push('evaluator calls differ from the evaluation run');
  if (certificate !== null && calls !== 1) fail.push('a certified result needs exactly one evaluator call');
  return fail.length > 0
    ? { checkId: 'result:counters', status: 'fail', detail: clip(fail.join('; ')) }
    : { checkId: 'result:counters', status: 'pass', detail: `counters match the proof (${String(steps)} step, ${String(calls)} evaluator call)` };
}

// ---------------------------------------------------------------------------
// Completeness

const COMMON = [
  'binding:manifest',
  'structure:path-result',
  'structure:certificate',
  'structure:initial-state',
  'structure:transition-record',
  'structure:evaluation-record',
  'structure:spec',
  'binding:spec',
  'binding:ingest-run',
  'binding:snapshot',
  'binding:configuration',
  'candidate:records',
  'candidate:membership',
  'candidate:identity',
  'structure:candidate',
  'candidate:spec',
  'result:references',
  'result:label',
  'result:scope',
  'result:counters',
  'versions',
  'state:initial',
  'preconditions',
  'evaluation:record',
  'coverage',
  'evaluation:policy-set',
  'evaluation:context',
  'replay',
  'replay:decision',
  'transition',
  'state:final',
  'conditions',
] as const;

/** Mandatory checks by certificate kind (refutations by their kind). */
export const MANDATORY_CHECKS: Readonly<Record<string, readonly string[]>> = {
  witness: [...COMMON, 'structure:final-state', 'attribution', 'goal'],
  'robust-explicit-deny': [...COMMON, 'refutation', 'attribution'],
  'required-resource-grant-absent': [...COMMON, 'refutation', 'refutation:basis'],
};

/** The mandatory checks of a certificate; null for a kind outside the seed (never VERIFIED). */
export function mandatoryChecksOf(certificate: PathCertificate): readonly string[] | null {
  return MANDATORY_CHECKS[certificate.kind === 'witness' ? 'witness' : certificate.refutation.kind] ?? null;
}

/**
 * FAILED if any check fails, else INCONCLUSIVE if any check is inconclusive
 * or a mandatory check is missing, else VERIFIED. With no mandatory list
 * (no certificate, or a kind outside the seed) nothing is VERIFIED.
 */
export function statusOf(list: readonly VerificationCheck[], mandatory: readonly string[] | null): { readonly status: 'VERIFIED' | 'FAILED' | 'INCONCLUSIVE'; readonly missing: readonly string[] } {
  if (list.some((c) => c.status === 'fail')) return { status: 'FAILED', missing: [] };
  if (list.some((c) => c.status === 'inconclusive')) return { status: 'INCONCLUSIVE', missing: [] };
  if (mandatory === null) return { status: 'INCONCLUSIVE', missing: ['mandatory checks of the certificate kind'] };
  const passed = new Set(list.filter((c) => c.status === 'pass').map((c) => c.checkId));
  const missing = mandatory.filter((id) => !passed.has(id));
  return { status: missing.length > 0 ? 'INCONCLUSIVE' : 'VERIFIED', missing };
}
