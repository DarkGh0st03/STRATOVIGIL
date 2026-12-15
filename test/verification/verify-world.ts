// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Harness of the verifier tests (M3.3/M3.4): real baselines (ingest +
 * validate with the production worker), byte-level substitution of one
 * artefact with a consistently re-forged manifest, and fully re-forged
 * validate runs in which every reference is consistent and only the claim is
 * wrong. A substitution changes exactly what the test names; everything else
 * stays bound, so a verdict can be traced to that change.
 */
import { FsArtifactStore } from '../../src/adapters/index.js';
import { buildIdentity } from '../../src/application/build-info.js';
import { componentVersions } from '../../src/application/path-common.js';
import { loadVerifyInputs, type VerifyInputs } from '../../src/application/verify.js';
import type { CanonicalRef, PathRunManifest, RawRef, VerificationRecord } from '../../src/domain/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import type { VerifyPathInput } from '../../src/verification/index.js';
import { Scratch, fixtureCopy, ingestAndValidate, summaryOf, workerFactory, type Scenario } from '../application/m3-world.js';

export type Checker = (input: VerifyPathInput) => Promise<VerificationRecord>;

export interface Baseline {
  readonly workspace: string;
  readonly validateRun: string;
  readonly inputs: VerifyInputs;
}

export async function baseline(scratch: Scratch, scenario: Scenario): Promise<Baseline> {
  const fixture = fixtureCopy(scratch, scenario);
  const v = await ingestAndValidate(scratch, fixture);
  const validateRun = summaryOf(v.outcome).runId;
  const store = await FsArtifactStore.open(v.workspace);
  try {
    return { workspace: v.workspace, validateRun, inputs: await loadVerifyInputs(store, validateRun) };
  } finally {
    await store.dispose();
  }
}

export function refOfBytes(bytes: Uint8Array): CanonicalRef {
  return { kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength };
}

export function canonical(value: unknown): Uint8Array {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(b.error);
  return b.value;
}

export function reseal(manifest: PathRunManifest, semantic: PathRunManifest['semantic']): PathRunManifest {
  const d = canonicalDigest(semantic);
  if (!d.ok) throw new Error(d.error);
  return { ...manifest, semantic, semanticDigest: d.value };
}

/**
 * Replaces the bytes of one output role and re-forges every reference to it:
 * the manifest output (and its semantic digest) and, for a certificate, the
 * certificate reference of the path result. Nothing else changes.
 */
export function substitute(inputs: VerifyInputs, role: string, bytes: Uint8Array): VerifyInputs {
  const artefacts = new Map(inputs.artefacts);
  artefacts.set(role, bytes);
  let outputs = inputs.manifest.semantic.outputs.map((o) => (o.role === role ? { role, ref: refOfBytes(bytes) } : o));
  if (role === 'certificate') {
    const resultBytes = artefacts.get('path-result');
    if (resultBytes === undefined) throw new Error('no path result');
    const result = JSON.parse(Buffer.from(resultBytes).toString('utf8')) as Record<string, unknown>;
    result['certificate'] = refOfBytes(bytes);
    const newResult = canonical(result);
    artefacts.set('path-result', newResult);
    outputs = outputs.map((o) => (o.role === 'path-result' ? { role: o.role, ref: refOfBytes(newResult) } : o));
  }
  return { ...inputs, artefacts, manifest: reseal(inputs.manifest, { ...inputs.manifest.semantic, outputs }) };
}

/**
 * Re-forges a whole validate run from edited artefact values: every artefact
 * is re-encoded canonically and every reference (certificate → records,
 * result → certificate and records, manifest → outputs) is recomputed, so the
 * forgery is internally consistent and only the edited claim is wrong.
 */
export function forge(inputs: VerifyInputs, editFn: (a: Record<string, Record<string, unknown>>) => void): VerifyInputs {
  const parse = (bytes: Uint8Array): Record<string, unknown> => JSON.parse(Buffer.from(bytes).toString('utf8')) as Record<string, unknown>;
  const values: Record<string, Record<string, unknown>> = {};
  for (const [role, bytes] of inputs.artefacts) values[role] = parse(bytes);
  // Inputs of the validate run that a forgery may also change (M3-R1, M3-R2): specification, configuration, candidate.
  const inputRef = (role: string): CanonicalRef | RawRef | undefined => inputs.manifest.semantic.inputs.find((i) => i.role === role)?.ref;
  const candidateRef = inputRef('candidate');
  const candidateBytes = candidateRef === undefined ? undefined : inputs.candidates.get(candidateRef.sha256);
  values['spec'] = parse(inputs.spec.bytes);
  if (inputs.configuration !== null) values['configuration'] = parse(inputs.configuration);
  if (candidateBytes !== undefined) values['candidate'] = parse(candidateBytes);
  const before = { spec: JSON.stringify(values['spec']), configSpec: JSON.stringify(values['configuration']?.['spec']), candidate: JSON.stringify(values['candidate']) };
  editFn(values);

  let spec = inputs.spec;
  const specValue = values['spec'];
  if (JSON.stringify(specValue) !== before.spec) {
    const bytes = new TextEncoder().encode(`${JSON.stringify(specValue, null, 2)}
`);
    spec = { bytes, ref: { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength } };
    // The stored configuration repeats the specification: kept in step unless the forgery changed it itself.
    const config = values['configuration'];
    if (config !== undefined && JSON.stringify(config['spec']) === before.configSpec) config['spec'] = specValue;
  }
  let configuration = inputs.configuration;
  let configRef = inputs.manifest.semantic.configuration;
  if (values['configuration'] !== undefined) {
    configuration = canonical(values['configuration']);
    configRef = refOfBytes(configuration);
  }
  const candidates = new Map(inputs.candidates);
  let newCandidateRef: CanonicalRef | null = null;
  if (values['candidate'] !== undefined && JSON.stringify(values['candidate']) !== before.candidate) {
    const bytes = canonical(values['candidate']);
    newCandidateRef = refOfBytes(bytes);
    candidates.set(newCandidateRef.sha256, bytes);
  }

  const refs: Record<string, CanonicalRef> = {};
  const artefacts = new Map<string, Uint8Array>();
  const put = (role: string): void => {
    const v = values[role];
    if (v === undefined) return;
    const b = canonical(v);
    artefacts.set(role, b);
    refs[role] = refOfBytes(b);
  };
  for (const role of ['initial-state', 'transition-record', 'evaluation-record', 'final-state']) put(role);
  const cert = values['certificate'];
  if (cert !== undefined) {
    if (refs['initial-state'] !== undefined) cert['initialState'] = refs['initial-state'];
    if (refs['transition-record'] !== undefined) cert['transition'] = refs['transition-record'];
    if (refs['evaluation-record'] !== undefined) cert['evaluation'] = refs['evaluation-record'];
    if (cert['kind'] === 'witness' && refs['final-state'] !== undefined) cert['finalState'] = refs['final-state'];
    put('certificate');
  }
  const result = values['path-result'];
  if (result !== undefined) {
    result['certificate'] = refs['certificate'] ?? null;
    result['records'] = { initialState: refs['initial-state'] ?? null, transition: refs['transition-record'] ?? null, evaluation: refs['evaluation-record'] ?? null, finalState: refs['final-state'] ?? null };
    const bindings = result['bindings'] as Record<string, unknown>;
    bindings['spec'] = spec.ref;
    if (newCandidateRef !== null) bindings['candidate'] = newCandidateRef;
    put('path-result');
  }
  const outputs = inputs.manifest.semantic.outputs
    .filter((o) => refs[o.role] !== undefined)
    .map((o) => ({ role: o.role, ref: refs[o.role] as CanonicalRef }));
  for (const role of Object.keys(refs)) if (!outputs.some((o) => o.role === role)) outputs.push({ role, ref: refs[role] as CanonicalRef });
  const manifestInputs = inputs.manifest.semantic.inputs.map((i) =>
    i.role === 'validation-spec' ? { role: i.role, ref: spec.ref } : i.role === 'candidate' && newCandidateRef !== null ? { role: i.role, ref: newCandidateRef } : i,
  );
  const outcome = (result?.['engineLabel'] as PathRunManifest['semantic']['outcome'] | undefined) ?? inputs.manifest.semantic.outcome;
  return {
    ...inputs,
    artefacts,
    spec,
    configuration,
    candidates,
    manifest: reseal(inputs.manifest, { ...inputs.manifest.semantic, inputs: manifestInputs, configuration: configRef, semanticConfigDigest: configRef.sha256, outputs, outcome }),
  };
}

/** Runs a checker on inputs with the production worker, current components and build identity. */
export async function check(checker: Checker, inputs: VerifyInputs, overrides: Partial<VerifyPathInput> = {}): Promise<VerificationRecord> {
  const evaluator = workerFactory(10_000);
  try {
    return await checker({ ...inputs, evaluator, components: componentVersions(), build: await buildIdentity(), ...overrides });
  } finally {
    await evaluator.dispose();
  }
}

export { Scratch };
