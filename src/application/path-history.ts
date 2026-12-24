// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The history that a caller declared in a path specification, stored with
 * the context it is about (M4d, M5): the state after each declared operation,
 * an environment with one request for each, and the history over them. The
 * steps are taken one by one in their order. None is added, left out or
 * looked for, and nothing is executed.
 *
 * What is written here is a claim like any other. The history is stored only
 * after the context was rebuilt from the store, and whoever uses it verifies
 * it again. The engine is not reachable from this module.
 */
import {
  ABSTRACT_TRANSITION_CONTRACT_VERSION,
  ABSTRACT_TRANSITION_SCHEMA,
  ENVIRONMENT_DERIVATION_SCHEMA,
  INITIAL_SESSION,
  M1_ADAPTER_WRITER,
  M1_OVERLAY_ADAPTER_SCHEMA,
  M1_SUBJECT_KIND,
  OPERATION_CLAIM_CONTRACT_VERSION,
  OPERATION_CLAIM_SCHEMA,
  STATE_FRESHNESS_CONTRACT_VERSION,
  STATE_FRESHNESS_POLICY_SCHEMA,
  STATE_WRITE_SET_SCHEMA,
  TRANSITION_HISTORY_CONTRACT_VERSION,
  TRANSITION_HISTORY_SCHEMA,
  type CanonicalRef,
  type HistoryActor,
  type IngestConfig,
  type M1OverlayAdapterOutput,
  type PathSpec,
  type PathSpecStep,
  type SlotRef,
  type Snapshot,
  type StateOverlay,
  type VariableEnvironment,
  type WrittenDocument,
} from '../domain/index.js';
import { adaptM1Snapshot, applyEnvironmentStep, applyWriteSet, assessStateFreshness, classifyDocument, createVariableEnvironment, encodeM1SlotKey, encodeM1Subject, listRequests, m1ContentValue, readSubject, serializeVariableEnvironment, type EnvironmentSupport } from '../evidence/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { OPERATION_CATALOG_VERSION, inParameterDomain, operationEntry, parameterDomain, requiredParameters, slotKeyOf } from '../transitions/index.js';
import { profileOfThisBuild } from './classification-objects.js';
import { publishOverlayAncestry } from './overlay-ancestry.js';
import { fail, storeCanonical } from './path-common.js';
import { openSuppliedHistory, publishSuppliedHistory, type OpenedSuppliedHistory } from './supplied-history.js';

type Checked<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly { readonly code: string; readonly message: string }[] };
function valueOf<T>(stage: string, r: Checked<T>): T {
  return r.ok ? r.value : fail('input-error', stage, ...r.issues.slice(0, 20).map(({ code, message }) => ({ code, message })));
}

/** The one identity that an ARN names now. An ARN that names none, or an earlier one only, is refused. */
function identityOf(snapshot: Snapshot, arn: string, what: string): string {
  const found = snapshot.identities.filter((i) => i.arn === arn && i.existence === 'current');
  const [one] = found;
  return one === undefined || found.length > 1 ? fail('input-error', 'path', { code: 'unknown-principal', message: `the evidence does not show one current identity for ${what}` }) : one.identityId;
}

/** One declared operation as the documented catalog reads it: the position it changes and the value it writes there. */
interface Change {
  readonly step: Extract<PathSpecStep, { kind: 'operation' }>;
  readonly identityId: string;
  readonly slot: SlotRef;
  /** The policy that the call writes. */
  readonly document: WrittenDocument | null;
  /** Null: the position is emptied. */
  readonly value: { readonly parameter: string; readonly text: string } | null;
}
/** The policy document that a step writes, stored as it was given, in the form a snapshot has for a document. */
async function documentOf(store: ArtifactStore, step: Change['step'], text: string): Promise<WrittenDocument> {
  const bytes = new TextEncoder().encode(text);
  const read = classifyDocument(bytes);
  if (read.state === 'rejected') return fail('input-error', 'path', { code: 'policy-document', message: `step ${step.stepId}: the policy is not a JSON document within the bounds (${read.error.code})` });
  const [raw, canonical] = [await store.putRaw(bytes), await store.putCanonical(read.value)];
  if (!raw.ok || !canonical.ok) return fail('store-error', 'path', { code: 'store', message: 'the policy of a step cannot be stored' });
  return { state: 'document', document: { state: 'accepted', file: `${step.stepId}.json`, raw: raw.value, canonical: canonical.value, grammar: 'not-validated' } };
}
async function changeOf(store: ArtifactStore, snapshot: Snapshot, step: Change['step']): Promise<Change> {
  const refused = (code: string, message: string): never => fail('input-error', 'path', { code, message: `step ${step.stepId}: ${message}` });
  const entry = operationEntry(step.operation);
  if (entry === null) return refused('unsupported-operation', 'the operation is not one this version has a documented effect for');
  const names = [...new Set(requiredParameters(entry).identifying)].sort();
  const writes = entry.value !== null && !names.includes(entry.value.parameter) ? entry.value.parameter : null;
  if (Object.keys(step.parameters).sort().join() !== [...names, ...(writes === null ? [] : [writes])].sort().join()) return refused('parameters', `the parameters are exactly: ${[...names, ...(writes === null ? [] : [writes])].join(', ') || 'none'}`);
  for (const name of names) {
    const domain = parameterDomain(entry, name);
    if (domain === null || !inParameterDomain(domain, step.parameters[name] ?? '')) return refused('parameters', `${name} is not in its documented form`);
  }
  const document = writes === null ? null : await documentOf(store, step, step.parameters[writes] ?? '');
  const identityId = identityOf(snapshot, step.targetArn, `the target of step ${step.stepId}`);
  return {
    step,
    identityId,
    slot: { subjectKind: M1_SUBJECT_KIND, subject: encodeM1Subject(identityId), slotClass: entry.slotClass, slotKey: encodeM1SlotKey(slotKeyOf(entry, step.parameters)) },
    document,
    value: entry.value === null ? null : { parameter: entry.value.parameter, text: document === null ? (step.parameters[entry.value.parameter] ?? '') : m1ContentValue(document) },
  };
}

/** The freshness of the run, for records that have no class: the shortest age that the run allows any class. */
const freshnessPolicy = (c: IngestConfig): Record<string, unknown> => ({
  schema: STATE_FRESHNESS_POLICY_SCHEMA,
  contractVersion: STATE_FRESHNESS_CONTRACT_VERSION,
  policyVersion: c.freshness.policyVersion,
  asOf: c.analysisAsOf,
  defaultMaxAgeSeconds: Math.min(c.freshness.defaultMaxAgeSeconds, ...c.freshness.perClass.map((p) => p.maxAgeSeconds)),
  perSource: [],
  futureToleranceSeconds: 0,
});

const point = (o: StateOverlay) => ({ overlayDigest: o.overlayDigest, parent: o.parent, generation: o.generation });
const WRITTEN = { kind: 'fact' as const, fact: 'written-value' };

/** The state after each change, in order, with the write sets that give it. */
function changedStates(m1: M1OverlayAdapterOutput, changes: readonly Change[]): { readonly overlays: StateOverlay[]; readonly writeSets: Record<string, unknown>[] } {
  const overlays: StateOverlay[] = [m1.overlay];
  const writeSets: Record<string, unknown>[] = [];
  let before = m1.overlay;
  for (const c of changes) {
    const write = c.value === null ? { op: 'remove', slot: c.slot } : { op: 'put', slot: c.slot, value: c.value.text };
    const set = { schema: STATE_WRITE_SET_SCHEMA, base: before.overlayDigest, writeSetId: `ws-${c.step.stepId}`, writer: M1_ADAPTER_WRITER, authority: 'hypothetical', rationale: 'declared step of a supplied path', writes: [write] };
    before = valueOf('path', applyWriteSet(before, set));
    writeSets.push(set);
    overlays.push(before);
  }
  return { overlays, writeSets };
}

/** One request for each change, on the state before it; it declares the value the change writes. */
function environmentOf(historyId: string, support: EnvironmentSupport, changes: readonly Change[]): VariableEnvironment {
  const [seed] = support.overlays;
  if (seed === undefined) throw new Error('no state');
  let env = valueOf('path', createVariableEnvironment({ historyId, base: { stateDigest: support.state.stateDigest, observedDigest: support.state.observedDigest }, overlay: point(seed) }, support));
  changes.forEach((c, i) => {
    const declarations = c.value === null ? [] : [{ classification: 'D', subject: WRITTEN, name: 'written value', justification: { kind: 'declared-assumption', assumptionId: 'declared-path' }, value: { kind: 'value', value: c.value.text }, sharing: null }];
    env = valueOf('path', applyEnvironmentStep(env, { open: { label: c.step.stepId }, overlay: point(support.overlays[i] ?? seed), declarations, choices: [], conditions: [] }, support));
  });
  return env;
}

/** The claim about one change: the call, its documented effect and the state after it. */
function claimOf(c: Change, i: number, env: VariableEnvironment, support: EnvironmentSupport, writeSet: Record<string, unknown>): Record<string, unknown> {
  const request = valueOf('path', listRequests(env))[i]?.request ?? '';
  const variableId = c.value === null ? null : (valueOf('path', readSubject(env, support, { request, subject: WRITTEN })).variable?.variableId ?? '');
  const [before, after] = [support.overlays[i], support.overlays[i + 1]];
  if (before === undefined || after === undefined) throw new Error('no state');
  return {
    schema: OPERATION_CLAIM_SCHEMA,
    contractVersion: OPERATION_CLAIM_CONTRACT_VERSION,
    claimId: `c-${c.step.stepId}`,
    catalogVersion: OPERATION_CATALOG_VERSION,
    operation: c.step.operation,
    target: { identityId: c.identityId },
    parameters: c.document === null ? c.step.parameters : Object.fromEntries(Object.entries(c.step.parameters).filter(([name]) => name !== c.value?.parameter)),
    values: c.value === null ? {} : { [c.value.parameter]: variableId },
    transition: {
      schema: ABSTRACT_TRANSITION_SCHEMA,
      contractVersion: ABSTRACT_TRANSITION_CONTRACT_VERSION,
      transitionId: `t-${c.step.stepId}`,
      pre: { environmentDigest: env.environmentDigest, request, overlay: point(before) },
      effects: [c.value === null ? { effectId: 'e-1', kind: 'remove', target: c.slot } : { effectId: 'e-1', kind: 'set', target: c.slot, variableId }],
      writeSet,
      post: { overlayDigest: after.overlayDigest },
    },
  };
}

export interface DeclaredHistoryInput {
  readonly store: ArtifactStore;
  readonly runId: string;
  readonly spec: PathSpec;
  /** The snapshot of the ingest run, with the bundle and the configuration it was made from. */
  readonly m1: { readonly snapshot: Snapshot; readonly bundleBytes: Uint8Array; readonly config: IngestConfig };
}

/** Stores the declared history and everything it rests on, and opens it again with the context rebuilt from the store. */
export async function storeDeclaredHistory({ store, runId, spec, m1: source }: DeclaredHistoryInput): Promise<{ readonly history: OpenedSuppliedHistory; readonly documents: readonly WrittenDocument[] }> {
  const { snapshot } = source;
  const start = identityOf(snapshot, spec.start, 'the first principal');
  const changes: Change[] = [];
  for (const s of spec.steps) if (s.kind === 'operation') changes.push(await changeOf(store, snapshot, s));
  const output = valueOf('path', adaptM1Snapshot(source));
  const { overlays, writeSets } = changedStates(output, changes);
  const policy = freshnessPolicy(source.config);
  const support: EnvironmentSupport = { state: output.state, overlays, assessment: valueOf('path', assessStateFreshness(output.state, policy)) };
  const env = environmentOf(spec.historyId, support, changes);

  const { startSession } = spec;
  let actor: HistoryActor = { identityId: start, session: startSession === undefined ? null : INITIAL_SESSION };
  const steps = spec.steps.map((s) => {
    const at = { stepId: s.stepId, actor };
    if (s.kind === 'operation') {
      const i = changes.findIndex((c) => c.step === s);
      return { kind: 'operation', ...at, claim: claimOf(changes[i] as Change, i, env, support, writeSets[i] as Record<string, unknown>) };
    }
    if (s.kind === 'read-object') return { kind: 'read-object', ...at, objectArn: s.objectArn, encryption: s.encryption };
    const target = identityOf(snapshot, s.roleArn, `the role of step ${s.stepId}`);
    actor = { identityId: target, session: s.stepId };
    if (s.kind === 'launch-instance') return { kind: 'launch-instance', ...at, target: { identityId: target }, instanceProfile: s.instanceProfile, resources: s.resources };
    const { sessionName, sourceIdentity, sessionTags, transitiveTagKeys, sessionPolicy } = s;
    return { kind: 'assume-role', ...at, target: { identityId: target }, sessionName, sourceIdentity, sessionTags, transitiveTagKeys, sessionPolicy };
  });
  const history = {
    schema: TRANSITION_HISTORY_SCHEMA,
    contractVersion: TRANSITION_HISTORY_CONTRACT_VERSION,
    historyId: spec.historyId,
    pre: { environmentDigest: env.environmentDigest, overlayDigest: output.overlay.overlayDigest },
    initial: { identityId: start, ...(startSession === undefined ? {} : { session: startSession }) },
    steps,
  };

  const ancestry = await publishOverlayAncestry({ store, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output, runId }, writeSets, allowUnavailableDocuments: true });
  if (!ancestry.ok) return fail(ancestry.issues.some((i) => i.code === 'store') ? 'store-error' : 'input-error', 'path', ...ancestry.issues.slice(0, 20));
  const environment: CanonicalRef = await storeCanonical(store, JSON.parse(new TextDecoder().decode(valueOf('path', serializeVariableEnvironment(env)))) as unknown, null, 'environment');
  const derivation = await storeCanonical(
    store,
    {
      schema: ENVIRONMENT_DERIVATION_SCHEMA,
      environment: { ref: environment, environmentDigest: env.environmentDigest },
      parent: null,
      overlays: { ancestry: ancestry.value.ref, finalOverlay: await storeCanonical(store, ancestry.value.finalOverlay, null, 'final-overlay') },
      policy: await storeCanonical(store, policy, null, 'freshness-policy'),
    },
    null,
    'environment-derivation',
  );
  const published = await publishSuppliedHistory({ store, history, derivation, profile: profileOfThisBuild(), allowUnavailableDocuments: true });
  if (!published.ok) return fail(published.issue.code === 'store' ? 'store-error' : 'input-error', 'path', { code: published.issue.code, message: published.issue.message });
  const opened = await openSuppliedHistory({ store, suppliedHistory: published.value.ref });
  return opened.ok ? { history: opened.value, documents: changes.flatMap((c) => c.document ?? []) } : fail('input-error', 'path', { code: opened.issue.code, message: opened.issue.message });
}
