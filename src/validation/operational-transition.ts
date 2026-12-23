// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checking operation claims (M4a; FR14, FR37, MC6).
 *
 * A claim says that one operation of the operation catalog, on one identified
 * target, is a supplied abstract transition. This module checks the claim
 * against the documented effect of the operation and never makes one: it does
 * not propose, search, order or execute operations, and it holds no effect of
 * its own beyond the catalog.
 *
 * 1. The operation must be in the catalog; any other is `unsupported`.
 * 2. The target is bound by its complete M1 identity id to a subject of a
 *    validated M1 adapter output over the evidence state of the environment,
 *    of the entity type the operation acts on. A target that is not current,
 *    or has no unique id, does not establish which incarnation the call acts
 *    on, and neither does an owner M1 could not resolve: the outcome is
 *    `unknown`.
 * 3. The identified effects of the supplied transition must be exactly the
 *    documented effect: one effect, of the documented kind, on the slot the
 *    parameters name, reading the declared variable. An unidentified effect is
 *    kept and makes the outcome `unknown`; it never stands for the documented
 *    one.
 * 4. The abstract transition checker checks pre-state, values, write set,
 *    frame and post-state, unchanged.
 *
 * A `modelled` outcome says that the supplied change is the documented effect
 * applied to the pre-state. It never says that the call is authorized, would
 * succeed or is visible: those preconditions are listed, never discharged.
 * Pure: the claim, the environment and the support are not changed.
 * See docs/phase-08/m4a/OPERATIONAL_TRANSITION_MODEL.md.
 */
import {
  M1_SUBJECT_KIND,
  OPERATION_CLAIM_CONTRACT_VERSION,
  OPERATION_CLAIM_LIMITS,
  OPERATION_CLAIM_SCHEMA,
  OperationClaim,
  type M1OverlayAdapterOutput,
  type OperationClaimIssue,
  type OperationClaimIssueCode,
  type SlotRef,
  type SlotStatus,
  type StateOverlay,
  type VariableEnvironment,
} from '../domain/index.js';
import { checkAbstractTransition, encodeM1SlotKey, encodeM1Subject, isValidatedM1AdapterOutput, viewSlot, viewSlotAsOf, type EnvironmentSupport } from '../evidence/index.js';
import { canonicalBytes, decodeJson, type JsonLimits } from '../foundation/index.js';
import {
  OPERATION_CATALOG_VERSION,
  UNSUPPORTED_OPERATIONS,
  inParameterDomain,
  operationEntry,
  parameterDomain,
  requiredParameters,
  slotKeyOf,
  undischargedPreconditions,
  type OperationEntry,
  type OperationFamily,
  type OperationSource,
  type UndischargedPrecondition,
} from '../transitions/index.js';

export const OPERATION_INTERPRETER_VERSION = '0.2.0';

const L = OPERATION_CLAIM_LIMITS;

/** Why a claim does not establish a modelled change. */
export type OperationUnknownReason =
  /** The owner is an alias M1 could not resolve to an identity. */
  | 'identity-unresolved'
  /** The target incarnation is not current at the analysis time. */
  | 'identity-not-current'
  /** The target has no recorded unique id: a name may denote another incarnation. */
  | 'identity-without-unique-id'
  /** The supplied transition has an effect that is not identified. */
  | 'unknown-effect'
  /** A written value depends on a variable without a value at the request. */
  | 'value-undetermined';

interface Common {
  readonly claimId: string;
  readonly operation: string;
  readonly catalogVersion: typeof OPERATION_CATALOG_VERSION;
  readonly interpreterVersion: typeof OPERATION_INTERPRETER_VERSION;
}

interface Entried extends Common {
  readonly family: OperationFamily;
  readonly transitionId: string;
  /** The resolved status of the slot in the pre-state overlay. */
  readonly prior: SlotStatus;
  readonly undischarged: readonly UndischargedPrecondition[];
  readonly sources: readonly OperationSource[];
}

export type OperationOutcome =
  | (Entried & { readonly outcome: 'modelled'; readonly post: StateOverlay; readonly writes: number; readonly variablesRead: readonly string[]; readonly authority: 'hypothetical' })
  | (Entried & { readonly outcome: 'unknown'; readonly reasons: readonly OperationUnknownReason[]; readonly unidentified: readonly string[]; readonly undetermined: readonly string[] })
  | (Common & { readonly outcome: 'unsupported'; readonly reason: string });

export type OperationResult = { readonly ok: true; readonly value: OperationOutcome } | { readonly ok: false; readonly issues: readonly OperationClaimIssue[] };

export interface OperationContext {
  readonly environment: VariableEnvironment;
  readonly support: EnvironmentSupport;
  /** The M1 adapter output whose evidence state is the base of the environment. */
  readonly m1: M1OverlayAdapterOutput;
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

const issue = (code: OperationClaimIssueCode, pointer: string, message: string, transitionCode: string | null = null): OperationClaimIssue => ({ code, pointer: pointer.slice(0, 512), message: message.slice(0, 1024), transitionCode });
const refuse = (...issues: OperationClaimIssue[]): OperationResult => ({ ok: false, issues: issues.slice(0, L.maxIssues) });
const done = (outcome: OperationOutcome): OperationResult => ({ ok: true, value: deepFreeze(outcome) });
const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

function keyOf(value: unknown): string {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error('operation claim: a parsed value is not canonicalizable');
  return new TextDecoder().decode(b.value);
}

const sameKeys = (record: Readonly<Record<string, unknown>>, names: readonly string[]): boolean => {
  const keys = Object.keys(record).sort();
  const want = [...new Set(names)].sort();
  return keys.length === want.length && keys.every((k, i) => k === want[i]);
};

/** The entity type of a complete M1 identity id (`aws:<partition>:<account>:<region>:<type>:…`). */
const entityTypeOf = (identityId: string): string | undefined => identityId.split(':')[4];

/** Whether an M1 identity id records a unique id. */
function hasUniqueId(identityId: string): boolean {
  const i = identityId.lastIndexOf('#');
  return i >= 0 && i < identityId.length - 1 && identityId.slice(i + 1) !== 'unknown';
}

function checkParameters(entry: OperationEntry, claim: OperationClaim): OperationClaimIssue[] {
  const { identifying, values } = requiredParameters(entry);
  const out: OperationClaimIssue[] = [];
  if (!sameKeys(claim.parameters, identifying)) out.push(issue('parameter-invalid', '/parameters', `${entry.operation} takes exactly the parameters [${identifying.join(', ')}]`));
  for (const [name, value] of Object.entries(claim.parameters)) {
    const domain = parameterDomain(entry, name);
    if (domain !== null && !inParameterDomain(domain, value)) out.push(issue('parameter-invalid', `/parameters/${name}`, `${name} is outside its documented domain (${domain})`));
  }
  if (!sameKeys(claim.values, values)) out.push(issue('parameter-invalid', '/values', `${entry.operation} reads exactly the value variables [${values.join(', ')}]`));
  return out;
}

/**
 * Checks a supplied operation claim against the operation catalog, a
 * validated environment, its support and the M1 adapter output of its
 * evidence state.
 */
export function checkOperationClaim(value: unknown, context: OperationContext): OperationResult {
  // 1. Form and version.
  const field = (k: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[k] : undefined);
  const schema = field('schema');
  const family = OPERATION_CLAIM_SCHEMA.slice(0, OPERATION_CLAIM_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== OPERATION_CLAIM_SCHEMA && schema.startsWith(family)) return refuse(issue('unsupported-version', '/schema', `${schema.slice(0, 80)} is not supported (supported: ${OPERATION_CLAIM_SCHEMA})`));
  const contract = field('contractVersion');
  if (schema === OPERATION_CLAIM_SCHEMA && typeof contract === 'string' && contract !== OPERATION_CLAIM_CONTRACT_VERSION) return refuse(issue('unsupported-version', '/contractVersion', `contract version ${contract.slice(0, 80)} is not supported (supported: ${OPERATION_CLAIM_CONTRACT_VERSION})`));
  for (const k of ['parameters', 'values']) {
    const r = field(k);
    if (typeof r === 'object' && r !== null && !Array.isArray(r) && Object.keys(r).length > L.maxParameters) return refuse(issue('bounds', `/${k}`, `more than ${String(L.maxParameters)} entries`));
  }
  const parsed = OperationClaim.safeParse(value);
  if (!parsed.success) return refuse(...parsed.error.issues.map((i) => issue('malformed', pointerOf(i.path), i.message)));
  const claim = parsed.data;
  if (claim.catalogVersion !== OPERATION_CATALOG_VERSION) return refuse(issue('unsupported-version', '/catalogVersion', `catalog version ${claim.catalogVersion} is not supported (supported: ${OPERATION_CATALOG_VERSION})`));
  const common: Common = { claimId: claim.claimId, operation: claim.operation, catalogVersion: OPERATION_CATALOG_VERSION, interpreterVersion: OPERATION_INTERPRETER_VERSION };

  // 2. The catalog entry.
  const entry = operationEntry(claim.operation);
  if (entry === null) return done({ ...common, outcome: 'unsupported', reason: Object.hasOwn(UNSUPPORTED_OPERATIONS, claim.operation) ? (UNSUPPORTED_OPERATIONS[claim.operation] ?? '') : 'not in the operation catalog' });
  const parameters = checkParameters(entry, claim);
  if (parameters.length > 0) return refuse(...parameters);

  // 3. Support and identity.
  const { m1, environment, support } = context;
  if (!isValidatedM1AdapterOutput(m1)) return refuse(issue('unvalidated-support', '/context/m1', 'the M1 adapter output was not built or validated by its module'));
  if (m1.state.stateDigest !== support.state.stateDigest) return refuse(issue('unvalidated-support', '/context/m1', 'the M1 adapter output is not over the evidence state of the environment'));
  const subject = m1.subjects.find((s) => s.owner === claim.target.identityId);
  if (subject === undefined) return refuse(issue('identity-unbound', '/target/identityId', 'the target is not a subject of the M1 adapter output'));
  const identityReasons: OperationUnknownReason[] = [];
  if (subject.existence === 'unresolved') identityReasons.push('identity-unresolved');
  else {
    if (entityTypeOf(claim.target.identityId) !== entry.target) return refuse(issue('identity-type-mismatch', '/target/identityId', `${entry.operation} acts on a ${entry.target}`));
    if (subject.existence !== 'current') identityReasons.push('identity-not-current');
    if (!hasUniqueId(claim.target.identityId)) identityReasons.push('identity-without-unique-id');
  }

  // 4. The supplied transition, checked by the abstract checker.
  const checked = checkAbstractTransition(claim.transition, { environment, support });
  if (!checked.ok) return refuse(...checked.issues.map((i) => issue('transition-invalid', `/transition${i.pointer}`, i.message, i.code)));
  const t = claim.transition as { readonly transitionId: string; readonly effects: readonly Record<string, unknown>[]; readonly pre: { readonly overlay: { readonly overlayDigest: string } } };

  // 5. The documented effect, and the identified effects of the transition.
  const target: SlotRef = { subjectKind: M1_SUBJECT_KIND, subject: encodeM1Subject(claim.target.identityId), slotClass: entry.slotClass, slotKey: encodeM1SlotKey(slotKeyOf(entry, claim.parameters)) };
  const valueVariable = entry.value === null ? null : (claim.values[entry.value.parameter] ?? null);
  const expected = keyOf(entry.effect === 'set' ? { kind: 'set', target, variableId: valueVariable } : { kind: 'remove', target });
  const identified = t.effects.filter((e) => e['kind'] !== 'unidentified');
  const supplied = identified.map((e) => keyOf(e['kind'] === 'set' ? { kind: 'set', target: e['target'], variableId: e['variableId'] } : e['kind'] === 'remove' ? { kind: 'remove', target: e['target'] } : e));
  if (supplied.length !== 1 || supplied[0] !== expected) return refuse(issue('effect-mismatch', '/transition/effects', `the identified effects are not the documented effect of ${entry.operation}: one ${entry.effect} on the slot its parameters name${entry.effect === 'set' ? `, reading the variable of ${entry.value?.parameter ?? ''}` : ''}`));

  // 6. The pre-state of the slot, and the outcome.
  const pre = support.overlays.find((o) => o.overlayDigest === t.pre.overlay.overlayDigest);
  const priorView = pre === undefined ? null : viewSlot(pre, support.state, target);
  // What was observed counts only while it is fresh; without an assessment nothing observed is.
  const current = pre === undefined || support.assessment === null ? null : viewSlotAsOf(pre, support.state, support.assessment, target);
  if (priorView === null || !priorView.ok) return refuse(issue('transition-invalid', '/transition/pre', 'the slot of the documented effect cannot be read in the pre-state'));
  const prior = priorView.value.modelled?.status ?? (current?.ok === true ? current.value.resolved.status : 'unknown');
  const entried = { ...common, family: entry.family, transitionId: t.transitionId, prior, undischarged: undischargedPreconditions(entry, prior), sources: entry.sources };
  const o = checked.value;
  switch (o.outcome) {
    case 'unknown-effect':
      return done({ ...entried, outcome: 'unknown', reasons: [...identityReasons, 'unknown-effect'], unidentified: o.unidentified, undetermined: [] });
    case 'unsupported-effect':
      // Unreachable: an effect of another kind is never the documented effect (step 5).
      return refuse(issue('effect-mismatch', '/transition/effects', 'an effect of an unsupported kind'));
    case 'value-undetermined':
      return done({ ...entried, outcome: 'unknown', reasons: [...identityReasons, 'value-undetermined'], unidentified: [], undetermined: o.undetermined.map((u) => u.effectId) });
    case 'applied': {
      if (entry.value !== null) {
        // A put never removes: an absent value is not the documented effect.
        const written = viewSlot(o.post, support.state, target);
        if (!written.ok || written.value.modelled?.status !== 'present') return refuse(issue('value-mismatch', `/values/${entry.value.parameter}`, `${entry.operation} writes a content; the variable reads as absent`));
        const want = entry.value.equalsParameter === null ? null : claim.parameters[entry.value.equalsParameter];
        if (want !== null && written.value.modelled.value !== want) return refuse(issue('value-mismatch', `/values/${entry.value.parameter}`, `the written value is not the ${entry.value.equalsParameter ?? ''} of the request`));
      }
      if (identityReasons.length > 0) return done({ ...entried, outcome: 'unknown', reasons: identityReasons, unidentified: [], undetermined: [] });
      return done({ ...entried, outcome: 'modelled', post: o.post, writes: o.writes, variablesRead: o.variablesRead, authority: 'hypothetical' });
    }
  }
}

const JSON_LIMITS: JsonLimits = { maxBytes: L.maxSerializedBytes, maxDepth: 20, maxStringLength: 4096, maxMembers: 64, maxElements: 1024, maxNodes: 200_000, maxNumberLength: 64 };

/** Reads a serialized claim under the read bounds and checks it. */
export function readOperationClaim(bytes: Uint8Array, context: OperationContext): OperationResult {
  const d = decodeJson(bytes, JSON_LIMITS);
  if (!d.ok) return refuse(issue(d.error.category === 'out-of-bound' ? 'bounds' : 'decode', d.error.pointer ?? '', d.error.message));
  return checkOperationClaim(d.value, context);
}
