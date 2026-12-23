// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Abstract variable environments (M4a): the interpreter of the log
 * in `domain/variable-environment.ts`.
 *
 * One interpreter builds and reads: `applyEnvironmentStep` appends one step,
 * and `validateVariableEnvironment` replays every step of a stored log with
 * the same function and compares the result. Properties, covered by
 * test/evidence/variable-environment*.test.ts and entity-domain.test.ts:
 * - classification: U is the default; a missing justification is read as U;
 *   a justification must fit its class; a position of the modelled state is
 *   state (D), never a free variable;
 * - identity: a variable is the digest of its declaration and of the point of
 *   the history where it is introduced; names identify nothing;
 * - persistence: a choice made is read by every request for which its
 *   variable holds, in every descendant; choosing again needs a new variable
 *   that names the one it replaces;
 * - scopes: per request by default; shared only with a cited rule; monotone
 *   instances are ordered by their evolution, which is checked, never solved;
 * - uncertainty: what cannot be decided reads unknown, undetermined or not
 *   established; nothing turns one of them into a stronger statement;
 * - isolation: every step gives a new frozen environment; siblings share
 *   nothing that can change;
 * - support: steps and readings that need evidence get it from the caller,
 *   bound by digest; nothing is accepted on the word of the artifact.
 *
 * It says what was declared and whether it is consistent, never that it is
 * true. It assigns no effect or parameter to any operation.
 */
import {
  EnvironmentRoot,
  EnvironmentStep,
  VARIABLE_ENVIRONMENT_CONTRACT_VERSION,
  VARIABLE_ENVIRONMENT_LIMITS,
  VARIABLE_ENVIRONMENT_SCHEMA,
  VariableEnvironment,
  VariableSubject,
  type DomainMember,
  type EntityCoverage,
  type EvidenceState,
  type EvolutionStatus,
  type OverlayPoint,
  type RequestView,
  type StateFreshnessAssessment,
  type StateOverlay,
  type SubjectReading,
  type VariableDeclaration,
  type VariableDomain,
  type VariableEnvironmentIssue,
  type VariableEnvironmentIssueCode,
  type VariableView,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, decodeJson, type JsonLimits } from '../foundation/index.js';
import { assessEntityCoverage } from './entity-domain.js';
import { isValidatedStateOverlay } from './overlay.js';
import { isValidatedEvidenceState } from './state.js';
import { isComputedStateFreshness, viewSlotAsOf } from './state-freshness.js';

const L = VARIABLE_ENVIRONMENT_LIMITS;

export type VariableEnvironmentResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly VariableEnvironmentIssue[] };

/** What steps and readings may need: the evidence state, the overlays of the history and a freshness assessment of the state. */
export interface EnvironmentSupport {
  readonly state: EvidenceState;
  readonly overlays: readonly StateOverlay[];
  readonly assessment: StateFreshnessAssessment | null;
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

class Issues {
  readonly list: VariableEnvironmentIssue[] = [];
  private overflow = false;
  add(code: VariableEnvironmentIssueCode, pointer: string, message: string): void {
    if (this.list.length < L.maxIssues - 1) this.list.push({ code, pointer: pointer.slice(0, 512), message: message.slice(0, 1024) });
    else if (!this.overflow) {
      this.overflow = true;
      this.list.push({ code: 'bounds', pointer: '', message: `more than ${String(L.maxIssues - 1)} issues; the rest are not listed` });
    }
  }
}

const refuse = <T>(code: VariableEnvironmentIssueCode, pointer: string, message: string): VariableEnvironmentResult<T> => ({ ok: false, issues: [{ code, pointer, message }] });
const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

function schemaIssues(prefix: string, error: { readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[] }): VariableEnvironmentIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', prefix + pointerOf(i.path), i.message);
  return issues.list;
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(`variable environment: not canonicalizable: ${d.error}`);
  return d.value;
}

const keyOf = (value: unknown): string => {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(`variable environment: not canonicalizable: ${b.error}`);
  return new TextDecoder().decode(b.value);
};

// ---------------------------------------------------------------------------
// Derived content of one environment

interface Request {
  readonly id: string;
  readonly ordinal: number;
  readonly label: string;
  readonly step: number;
  readonly overlay: OverlayPoint;
}

interface Variable {
  readonly id: string;
  readonly declaration: VariableDeclaration;
  readonly subjectKey: string;
  readonly step: number;
  readonly request: Request;
  readonly digestBefore: string;
  readonly choice: DomainMember | null;
  /** Conditions by request id. */
  readonly conditions: ReadonlyMap<string, { readonly value: DomainMember; readonly assumptionId: string }>;
  readonly replacedBy: string | null;
}

interface Derived {
  /** d0 .. dn. */
  readonly digests: readonly string[];
  readonly overlay: OverlayPoint;
  readonly requests: readonly Request[];
  readonly variables: ReadonlyMap<string, Variable>;
  /** Variable ids by subject, in order of introduction. */
  readonly bySubject: ReadonlyMap<string, readonly string[]>;
  readonly conditionCount: number;
  readonly correspondenceTotal: number;
}

const DERIVED = new WeakMap<VariableEnvironment, Derived>();

/** Whether `value` is an environment built or validated by this module. */
export function isValidatedVariableEnvironment(value: unknown): value is VariableEnvironment {
  return typeof value === 'object' && value !== null && DERIVED.has(value as VariableEnvironment);
}

const rootDigest = (root: EnvironmentRoot): string => digestOf({ schema: VARIABLE_ENVIRONMENT_SCHEMA, contractVersion: VARIABLE_ENVIRONMENT_CONTRACT_VERSION, root });
const stepDigest = (previous: string, index: number, step: EnvironmentStep): string => digestOf({ schema: VARIABLE_ENVIRONMENT_SCHEMA, contractVersion: VARIABLE_ENVIRONMENT_CONTRACT_VERSION, previous, index, step });

// ---------------------------------------------------------------------------
// Support

function checkSupport(support: EnvironmentSupport, root: EnvironmentRoot): VariableEnvironmentResult<EnvironmentSupport> {
  if (!isValidatedEvidenceState((support as Partial<EnvironmentSupport> | null)?.state)) return refuse('unvalidated-support', '/support/state', 'the evidence state was not validated by the evidence-state module');
  const s = support.state;
  if (s.stateDigest !== root.base.stateDigest || s.observedDigest !== root.base.observedDigest) return refuse('history-mismatch', '/support/state', 'the evidence state is not the base of the history');
  if (!Array.isArray(support.overlays)) return refuse('malformed', '/support/overlays', 'expected a list of overlays');
  for (const [i, o] of support.overlays.entries()) {
    if (!isValidatedStateOverlay(o)) return refuse('unvalidated-support', `/support/overlays/${String(i)}`, 'not an overlay validated by the overlay module');
    if (o.base.stateDigest !== s.stateDigest) return refuse('history-mismatch', `/support/overlays/${String(i)}`, 'the overlay is not on the evidence state of the history');
  }
  const a = support.assessment;
  if (a !== null) {
    if (!isComputedStateFreshness(a)) return refuse('unvalidated-support', '/support/assessment', 'the assessment was not computed or checked by the freshness module');
    if (a.state.stateDigest !== s.stateDigest) return refuse('history-mismatch', '/support/assessment', 'the assessment is of another evidence state');
  }
  return { ok: true, value: support };
}

/**
 * Whether `support` is what the readings of a validated environment need: the
 * validated evidence state it is based on, every overlay it names, validated
 * and over that state (its digest fixes its parent and generation), and,
 * when there is one, an assessment computed for that
 * state. For a consumer that may read nothing from the environment.
 */
export function checkEnvironmentSupport(env: VariableEnvironment, support: EnvironmentSupport): VariableEnvironmentResult<EnvironmentSupport> {
  if (!isValidatedVariableEnvironment(env)) return refuse('unvalidated-environment', '', 'the environment was not built or validated by this module');
  const s = checkSupport(support, env.root);
  if (!s.ok) return s;
  const missing = [env.root.overlay, ...env.steps.map((x) => x.overlay)].find((p) => overlayIn(support, p.overlayDigest) === null);
  return missing === undefined ? s : refuse('support-missing', '/support/overlays', `overlay ${missing.overlayDigest} of the environment is not supplied`);
}

const overlayIn = (support: EnvironmentSupport, digest: string): StateOverlay | null => support.overlays.find((o) => o.overlayDigest === digest) ?? null;

/** The overlay object, when supplied, must sit where the point says. */
function pointMatches(support: EnvironmentSupport, point: OverlayPoint): boolean {
  const o = overlayIn(support, point.overlayDigest);
  return o === null || (o.parent === point.parent && o.generation === point.generation);
}

// ---------------------------------------------------------------------------
// Classes, scopes and holders

const ALLOWED: Readonly<Record<VariableDeclaration['classification'], readonly string[]>> = { D: ['evidence', 'declared-assumption', 'state'], A: ['attacker-choice'], V: ['environment'], U: ['blocker'] };

const classInEffect = (d: VariableDeclaration): VariableDeclaration['classification'] => (d.justification === null ? 'U' : d.classification);

function scopeInEffect(d: VariableDeclaration): 'per-request' | 'history-scoped' | 'monotone' | null {
  if (classInEffect(d) === 'U' || d.classification === 'A' || d.classification === 'U') return null;
  if (d.classification === 'D') return d.sharing === null ? 'per-request' : 'history-scoped';
  const s = d.scope;
  if (s === null || s.kind === 'per-request') return 'per-request';
  if (s.kind === 'history-scoped') return s.sharing === null ? 'per-request' : 'history-scoped';
  return 'monotone';
}

/** Whether the statement of `v` holds for request `r`. */
function holds(derived: Derived, v: Variable, r: Request): boolean {
  if (v.request.ordinal > r.ordinal) return false;
  if (v.request.id === r.id) {
    if (v.declaration.classification !== 'A' || v.replacedBy === null) return true;
    return (derived.variables.get(v.replacedBy)?.request.ordinal ?? Infinity) > r.ordinal;
  }
  switch (v.declaration.classification) {
    case 'A':
      return v.replacedBy === null || (derived.variables.get(v.replacedBy)?.request.ordinal ?? Infinity) > r.ordinal;
    case 'D':
    case 'V':
      return scopeInEffect(v.declaration) === 'history-scoped' || scopeInEffect(v.declaration) === 'monotone';
    case 'U':
      return false;
  }
}

/** The statement in force for a subject at a request, if any. */
function holder(derived: Derived, subjectKey: string, r: Request): Variable | null {
  const ids = derived.bySubject.get(subjectKey) ?? [];
  for (let i = ids.length - 1; i >= 0; i--) {
    const v = derived.variables.get(ids[i] ?? '');
    if (v !== undefined && holds(derived, v, r)) return v;
  }
  return null;
}

/** The request that holds the instance of `v` read at `r`. */
function instanceOf(v: Variable, r: Request): Request {
  return scopeInEffect(v.declaration) === 'monotone' ? r : v.request;
}

// ---------------------------------------------------------------------------
// Domains

type MemberCheck = { readonly ok: true } | { readonly ok: false; readonly code: 'out-of-domain' | 'domain-undetermined' | 'domain-unsupported' | 'support-missing' | 'history-mismatch'; readonly message: string };

const memberKey = (m: DomainMember): string => keyOf(m);

function coverageFor(domain: Extract<VariableDomain, { kind: 'entities' }>, request: Request, support: EnvironmentSupport): VariableEnvironmentResult<EntityCoverage> {
  const overlay = overlayIn(support, request.overlay.overlayDigest);
  if (overlay === null || support.assessment === null) return refuse('support-missing', '/support', 'an entity domain needs the overlay of its request and a freshness assessment');
  return { ok: true, value: assessEntityCoverage(domain, overlay, support.state, support.assessment) };
}

function checkMember(domain: VariableDomain, value: DomainMember, request: Request, support: EnvironmentSupport): MemberCheck {
  const listed = (members: readonly DomainMember[]): boolean => members.some((m) => memberKey(m) === memberKey(value));
  switch (domain.kind) {
    case 'unsupported':
      return { ok: false, code: 'domain-unsupported', message: `the domain cannot be represented: ${domain.reason}` };
    case 'finite':
      if (listed(domain.members)) return { ok: true };
      return domain.completeness === null ? { ok: false, code: 'domain-undetermined', message: 'the value is not listed, and the domain is not declared complete' } : { ok: false, code: 'out-of-domain', message: 'the value is not a member of a domain declared complete' };
    case 'open':
      return listed(domain.known) ? { ok: true } : { ok: false, code: 'domain-undetermined', message: 'the value is not a known member of an open domain' };
    case 'entities': {
      const c = coverageFor(domain, request, support);
      if (!c.ok) return { ok: false, code: 'support-missing', message: c.issues[0]?.message ?? '' };
      if (value.kind === 'value' && typeof value.value === 'string' && c.value.members.some((m) => m.entity === value.value)) return { ok: true };
      return c.value.status === 'structurally-supported' && domain.others === 'excluded'
        ? { ok: false, code: 'out-of-domain', message: 'the value is not an entity of a covered domain that excludes others' }
        : { ok: false, code: 'domain-undetermined', message: c.value.status === 'structurally-supported' ? 'the correspondence does not exclude entities it does not name' : `coverage not established: ${c.value.reasons.join(', ')}` };
    }
  }
}

function checkDomainShape(domain: VariableDomain, pointer: string, issues: Issues): number {
  const dup = (members: readonly DomainMember[]): void => {
    const seen = new Set<string>();
    for (const m of members) {
      const k = memberKey(m);
      if (seen.has(k)) issues.add('malformed', pointer, 'a member is listed twice');
      seen.add(k);
    }
  };
  if (domain.kind === 'finite') dup(domain.members);
  if (domain.kind === 'open') dup(domain.known);
  return domain.kind === 'entities' ? domain.correspondence.length : 0;
}

// ---------------------------------------------------------------------------
// Evolution

function comparable(m: DomainMember, over: 'number' | 'timestamp'): number | null {
  if (m.kind !== 'value') return null;
  if (over === 'number') return typeof m.value === 'number' ? m.value : null;
  if (typeof m.value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$/.test(m.value)) return null;
  const t = Date.parse(m.value);
  return Number.isNaN(t) ? null : t;
}

/** Pairs of comparable conditioned instances, in request order, that break the order. */
function violates(v: Variable, conditions: ReadonlyMap<string, { readonly value: DomainMember }>, requests: readonly Request[]): boolean {
  const d = v.declaration;
  if (d.classification !== 'V' || d.scope?.kind !== 'monotone' || d.scope.evolution.order === 'unsupported') return false;
  const { order, over } = d.scope.evolution;
  const seq = requests.flatMap((r) => {
    const c = conditions.get(r.id);
    const n = c === undefined ? null : comparable(c.value, over);
    return n === null ? [] : [n];
  });
  for (let i = 0; i < seq.length; i++)
    for (let j = i + 1; j < seq.length; j++) {
      const [a, b] = [seq[i] ?? 0, seq[j] ?? 0];
      if (order === 'non-decreasing' ? a > b : a < b) return true;
    }
  return false;
}

function evolutionOf(derived: Derived, v: Variable): EvolutionStatus | null {
  const d = v.declaration;
  if (d.classification !== 'V' || scopeInEffect(d) !== 'monotone' || d.scope?.kind !== 'monotone') return null;
  if (d.scope.evolution.order === 'unsupported') return { status: 'undetermined', reason: 'unsupported-order' };
  const instances = derived.requests.filter((r) => r.ordinal >= v.request.ordinal);
  if (instances.some((r) => !v.conditions.has(r.id))) return { status: 'undetermined', reason: 'instance-without-condition' };
  const over = d.scope.evolution.over;
  if (instances.some((r) => comparable(v.conditions.get(r.id)?.value ?? { kind: 'absent' }, over) === null)) return { status: 'undetermined', reason: 'not-comparable' };
  return { status: 'satisfied', reason: null };
}

// ---------------------------------------------------------------------------
// One step

function applyTo(derived: Derived, step: EnvironmentStep, support: EnvironmentSupport, at: string): VariableEnvironmentResult<Derived> {
  const issues = new Issues();
  const index = derived.digests.length;
  if (index > L.maxSteps) return refuse('bounds', at, `more than ${String(L.maxSteps)} steps`);
  const before = derived.digests[index - 1] ?? '';
  const cur = derived.overlay;
  const same = step.overlay.overlayDigest === cur.overlayDigest && step.overlay.parent === cur.parent && step.overlay.generation === cur.generation;
  const child = step.overlay.parent === cur.overlayDigest && step.overlay.generation === cur.generation + 1;
  if (!same && !child) issues.add('overlay-not-child', `${at}/overlay`, 'the overlay is neither that of the base environment nor a direct child of it');
  if (!pointMatches(support, step.overlay)) issues.add('history-mismatch', `${at}/overlay`, 'the supplied overlay has another parent or generation');

  const requests = [...derived.requests];
  if (step.open !== null) {
    if (requests.length >= L.maxRequests) issues.add('bounds', `${at}/open`, `more than ${String(L.maxRequests)} requests`);
    requests.push({ id: digestOf({ kind: 'request', environment: before, label: step.open.label }), ordinal: requests.length + 1, label: step.open.label, step: index, overlay: step.overlay });
  }
  const current = requests.at(-1) ?? null;
  if (current === null && (step.declarations.length > 0 || step.choices.length > 0 || step.conditions.length > 0)) return refuse('no-request', at, 'no request is open');

  const variables = new Map(derived.variables);
  const bySubject = new Map(derived.bySubject);
  const next: Derived = { digests: derived.digests, overlay: step.overlay, requests, variables, bySubject, conditionCount: derived.conditionCount, correspondenceTotal: derived.correspondenceTotal };
  let correspondence = derived.correspondenceTotal;
  const declaredHere = new Set<string>();

  for (const [i, d] of step.declarations.entries()) {
    const p = `${at}/declarations/${String(i)}`;
    if (current === null) break;
    const j = d.justification;
    if (j?.kind === 'transition-effect') issues.add('unsupported-justification', `${p}/justification`, 'no transition law exists: a transition effect cannot justify a declaration');
    else if (j !== null && !ALLOWED[d.classification].includes(j.kind)) issues.add('contradictory-classification', `${p}/justification`, `class ${d.classification} cannot be justified by ${j.kind}`);
    const isSlot = d.subject.kind === 'slot';
    if (d.classification === 'D' && (j?.kind === 'state') !== (d.value === null) && !(j === null && isSlot && d.value === null)) issues.add('malformed', `${p}/value`, 'a value is given exactly when the declaration is not a state reference');
    if (isSlot && (d.classification !== 'D' || (j !== null && j.kind !== 'state'))) issues.add('modelled-position', `${p}/subject`, 'a position of the modelled state is state: only D by state can be declared for it');
    if (!isSlot && j?.kind === 'state') issues.add('contradictory-classification', `${p}/justification`, 'only a slot can be read from the state');
    if (j?.kind === 'evidence') {
      const a = support.assessment;
      if (a === null) issues.add('support-missing', `${p}/justification`, 'evidence needs the freshness assessment it names');
      else if (a.assessmentDigest !== j.assessmentDigest) issues.add('assessment-mismatch', `${p}/justification/assessmentDigest`, 'the named assessment is not the supplied one');
      for (const [k, id] of j.records.entries()) {
        const rec = support.state.records.find((r) => r.recordId === id);
        if (rec === undefined) issues.add('record-unknown', `${p}/justification/records/${String(k)}`, `no record ${id} in the evidence state`);
        else if (rec.observation.status === 'unavailable') issues.add('record-unavailable', `${p}/justification/records/${String(k)}`, `record ${id} reports no value`);
      }
    }
    if (j?.kind === 'state' && d.subject.kind === 'slot') {
      const overlay = overlayIn(support, current.overlay.overlayDigest);
      if (overlay === null || support.assessment === null) issues.add('support-missing', `${p}/subject`, 'a state reference needs the overlay of its request and a freshness assessment');
      else {
        const s = viewSlotAsOf(overlay, support.state, support.assessment, d.subject.slot);
        if (!s.ok) issues.add('malformed', `${p}/subject/slot`, `not a slot of the overlay: ${s.issues[0]?.message ?? ''}`);
      }
    }
    if (d.classification === 'A' || d.classification === 'V') correspondence += checkDomainShape(d.domain, `${p}/domain`, issues);
    const subjectKey = keyOf(d.subject);
    if (declaredHere.has(subjectKey)) issues.add('conflicting-declaration', `${p}/subject`, 'two declarations of one subject in one step');
    declaredHere.add(subjectKey);
    const held = holder(derived, subjectKey, current);
    const replaces = d.classification === 'A' ? d.replaces : null;
    if (replaces !== null) {
      const old = derived.variables.get(replaces.variableId);
      if (old?.declaration.classification !== 'A' || old.subjectKey !== subjectKey || old.request.ordinal >= current.ordinal || old.replacedBy !== null) issues.add('invalid-replacement', `${p}/replaces`, 'only an earlier, unreplaced A variable of the same subject can be replaced, at a later request');
    }
    if (held !== null && !(replaces !== null && held.id === replaces.variableId)) {
      if (d.classification === 'A' && replaces === null && held.declaration.classification === 'A') issues.add('choice-in-force', `${p}/subject`, 'a choice variable holds for this subject: a new one must name the variable it replaces');
      else issues.add('conflicting-declaration', `${p}/subject`, 'a statement already holds for this subject at this request');
    }
    const id = digestOf({ kind: 'variable', environment: before, declaration: d });
    if (variables.has(id)) issues.add('conflicting-declaration', p, 'the same declaration is made twice at one point of the history');
    variables.set(id, { id, declaration: d, subjectKey, step: index, request: current, digestBefore: before, choice: null, conditions: new Map(), replacedBy: null });
    bySubject.set(subjectKey, [...(bySubject.get(subjectKey) ?? []), id]);
    if (replaces !== null) {
      const old = variables.get(replaces.variableId);
      if (old !== undefined && old.replacedBy === null) variables.set(old.id, { ...old, replacedBy: id });
    }
  }
  if (variables.size > L.maxVariables) issues.add('bounds', `${at}/declarations`, `more than ${String(L.maxVariables)} variables`);
  if (correspondence > L.maxCorrespondenceTotal) issues.add('bounds', `${at}/declarations`, `more than ${String(L.maxCorrespondenceTotal)} correspondence rows`);

  for (const [i, c] of step.choices.entries()) {
    const p = `${at}/choices/${String(i)}`;
    const v = derived.variables.has(c.variableId) ? variables.get(c.variableId) : undefined;
    if (v === undefined) {
      issues.add('unknown-variable', `${p}/variableId`, 'no such variable in the base environment');
      continue;
    }
    if (classInEffect(v.declaration) !== 'A' || v.declaration.classification !== 'A') {
      issues.add('not-a-choice', `${p}/variableId`, `the variable is read as ${classInEffect(v.declaration)}`);
      continue;
    }
    if (v.replacedBy !== null) issues.add('variable-replaced', `${p}/variableId`, 'the variable was replaced');
    else if (v.choice !== null) issues.add('already-chosen', `${p}/variableId`, 'a choice was made for this variable');
    else {
      const m = checkMember(v.declaration.domain, c.value, v.request, support);
      if (!m.ok) issues.add(m.code, `${p}/value`, m.message);
      else variables.set(v.id, { ...v, choice: c.value });
    }
  }

  let conditionCount = derived.conditionCount;
  for (const [i, c] of step.conditions.entries()) {
    const p = `${at}/conditions/${String(i)}`;
    const v = derived.variables.has(c.variableId) ? variables.get(c.variableId) : undefined;
    if (v === undefined) {
      issues.add('unknown-variable', `${p}/variableId`, 'no such variable in the base environment');
      continue;
    }
    if (classInEffect(v.declaration) !== 'V' || v.declaration.classification !== 'V') {
      issues.add('not-a-condition', `${p}/variableId`, `the variable is read as ${classInEffect(v.declaration)}`);
      continue;
    }
    const r = requests.find((x) => x.id === c.request);
    if (r === undefined) {
      issues.add('unknown-request', `${p}/request`, 'no such request in this environment');
      continue;
    }
    if (!holds(next, v, r) || instanceOf(v, r).id !== r.id) {
      issues.add('not-a-condition', `${p}/request`, 'the request holds no instance of this variable');
      continue;
    }
    if (v.conditions.has(r.id)) {
      issues.add('already-conditioned', `${p}/request`, 'this instance already has a condition');
      continue;
    }
    const m = checkMember(v.declaration.domain, c.value, v.request, support);
    if (!m.ok) {
      issues.add(m.code, `${p}/value`, m.message);
      continue;
    }
    const conditions = new Map(v.conditions).set(r.id, { value: c.value, assumptionId: c.assumptionId });
    if (violates(v, conditions, requests)) {
      issues.add('evolution-violated', `${p}/value`, 'the condition breaks the evolution order of the variable');
      continue;
    }
    variables.set(v.id, { ...v, conditions });
    conditionCount += 1;
  }
  if (conditionCount > L.maxConditions) issues.add('bounds', `${at}/conditions`, `more than ${String(L.maxConditions)} conditions`);

  if (issues.list.length > 0) return { ok: false, issues: issues.list };
  return { ok: true, value: { ...next, digests: [...derived.digests, stepDigest(before, index, step)], conditionCount, correspondenceTotal: correspondence } };
}

function seal(body: { readonly root: EnvironmentRoot; readonly steps: readonly EnvironmentStep[] }, derived: Derived): VariableEnvironment {
  const env: VariableEnvironment = deepFreeze({ schema: VARIABLE_ENVIRONMENT_SCHEMA, contractVersion: VARIABLE_ENVIRONMENT_CONTRACT_VERSION, root: body.root, steps: [...body.steps], environmentDigest: derived.digests.at(-1) ?? '' });
  for (const v of derived.variables.values()) deepFreeze(v);
  DERIVED.set(env, deepFreeze({ ...derived, requests: [...derived.requests] }));
  return env;
}

// ---------------------------------------------------------------------------
// Public construction

/** An environment with no step: the root of a history, bound to the supplied evidence state. */
export function createVariableEnvironment(root: unknown, support: EnvironmentSupport): VariableEnvironmentResult<VariableEnvironment> {
  const parsed = EnvironmentRoot.safeParse(root);
  if (!parsed.success) return { ok: false, issues: schemaIssues('/root', parsed.error) };
  const r = parsed.data;
  const s = checkSupport(support, r);
  if (!s.ok) return s;
  if (!pointMatches(support, r.overlay)) return refuse('history-mismatch', '/root/overlay', 'the supplied overlay has another parent or generation');
  const derived: Derived = { digests: [rootDigest(r)], overlay: r.overlay, requests: [], variables: new Map(), bySubject: new Map(), conditionCount: 0, correspondenceTotal: 0 };
  return { ok: true, value: seal({ root: r, steps: [] }, derived) };
}

/** The environment after one more step. The base is not changed; a refused step changes nothing. */
export function applyEnvironmentStep(env: VariableEnvironment, step: unknown, support: EnvironmentSupport): VariableEnvironmentResult<VariableEnvironment> {
  const derived = DERIVED.get(env);
  if (derived === undefined) return refuse('unvalidated-environment', '', 'the environment was not built or validated by this module');
  const parsed = EnvironmentStep.safeParse(step);
  if (!parsed.success) return { ok: false, issues: schemaIssues('/step', parsed.error) };
  const s = checkSupport(support, env.root);
  if (!s.ok) return s;
  const r = applyTo(derived, parsed.data, support, '/step');
  if (!r.ok) return r;
  return { ok: true, value: seal({ root: env.root, steps: [...env.steps, parsed.data] }, r.value) };
}

const field = (value: unknown, name: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[name] : undefined);

/**
 * A stored environment, accepted only when replaying its steps from its root
 * with this interpreter and the supplied support gives exactly its content.
 * A recomputed self-digest gives another identity, never legitimacy.
 */
export function validateVariableEnvironment(value: unknown, support: EnvironmentSupport): VariableEnvironmentResult<VariableEnvironment> {
  const schema = field(value, 'schema');
  const family = VARIABLE_ENVIRONMENT_SCHEMA.slice(0, VARIABLE_ENVIRONMENT_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== VARIABLE_ENVIRONMENT_SCHEMA && schema.startsWith(family)) return refuse('unsupported-version', '/schema', `${schema.slice(0, 80)} is not supported (supported: ${VARIABLE_ENVIRONMENT_SCHEMA})`);
  const contract = field(value, 'contractVersion');
  if (schema === VARIABLE_ENVIRONMENT_SCHEMA && typeof contract === 'string' && contract !== VARIABLE_ENVIRONMENT_CONTRACT_VERSION) return refuse('unsupported-version', '/contractVersion', `contract version ${contract.slice(0, 80)} is not supported (supported: ${VARIABLE_ENVIRONMENT_CONTRACT_VERSION})`);
  const steps = field(value, 'steps');
  if (Array.isArray(steps) && steps.length > L.maxSteps) return refuse('bounds', '/steps', `${String(steps.length)} steps; at most ${String(L.maxSteps)}`);
  const parsed = VariableEnvironment.safeParse(value);
  if (!parsed.success) return { ok: false, issues: schemaIssues('', parsed.error) };
  const e = parsed.data;
  const s = checkSupport(support, e.root);
  if (!s.ok) return s;
  if (!pointMatches(support, e.root.overlay)) return refuse('history-mismatch', '/root/overlay', 'the supplied overlay has another parent or generation');
  let derived: Derived = { digests: [rootDigest(e.root)], overlay: e.root.overlay, requests: [], variables: new Map(), bySubject: new Map(), conditionCount: 0, correspondenceTotal: 0 };
  for (const [i, step] of e.steps.entries()) {
    const r = applyTo(derived, step, support, `/steps/${String(i)}`);
    if (!r.ok) return r;
    derived = r.value;
  }
  if (derived.digests.at(-1) !== e.environmentDigest) return refuse('integrity-mismatch', '/environmentDigest', 'the digest is not the one the replayed history gives');
  return { ok: true, value: seal({ root: e.root, steps: e.steps }, derived) };
}

export function serializeVariableEnvironment(env: VariableEnvironment): VariableEnvironmentResult<Uint8Array> {
  if (!isValidatedVariableEnvironment(env)) return refuse('unvalidated-environment', '', 'the environment was not built or validated by this module');
  const b = canonicalBytes(env);
  if (!b.ok) return refuse('malformed', '', b.error);
  if (b.value.byteLength > L.maxSerializedBytes) return refuse('bounds', '', `${String(b.value.byteLength)} bytes; at most ${String(L.maxSerializedBytes)}`);
  return { ok: true, value: b.value };
}

const JSON_LIMITS: JsonLimits = { maxBytes: L.maxSerializedBytes, maxDepth: 32, maxStringLength: 4096, maxMembers: 64, maxElements: 4096, maxNodes: 2_000_000, maxNumberLength: 64 };

export function readVariableEnvironment(bytes: Uint8Array, support: EnvironmentSupport): VariableEnvironmentResult<VariableEnvironment> {
  const d = decodeJson(bytes, JSON_LIMITS);
  if (!d.ok) return refuse(d.error.category === 'out-of-bound' ? 'bounds' : 'decode', d.error.pointer ?? '', d.error.message);
  return validateVariableEnvironment(d.value, support);
}

// ---------------------------------------------------------------------------
// Reading

export function listRequests(env: VariableEnvironment): VariableEnvironmentResult<readonly RequestView[]> {
  const derived = DERIVED.get(env);
  if (derived === undefined) return refuse('unvalidated-environment', '', 'the environment was not built or validated by this module');
  return { ok: true, value: deepFreeze(derived.requests.map((r) => ({ request: r.id, ordinal: r.ordinal, label: r.label, step: r.step, overlay: r.overlay }))) };
}

function viewOf(derived: Derived, v: Variable, support: EnvironmentSupport): VariableEnvironmentResult<VariableView> {
  let coverage: EntityCoverage | null = null;
  const d = v.declaration;
  if ((d.classification === 'A' || d.classification === 'V') && d.domain.kind === 'entities') {
    const c = coverageFor(d.domain, v.request, support);
    if (!c.ok) return c;
    coverage = c.value;
  }
  const conditions = derived.requests.flatMap((r) => {
    const c = v.conditions.get(r.id);
    return c === undefined ? [] : [{ request: r.id, value: c.value, assumptionId: c.assumptionId }];
  });
  return {
    ok: true,
    value: {
      variableId: v.id,
      declaration: d,
      introducedAt: { step: v.step, request: v.request.id, digestBefore: v.digestBefore },
      classInEffect: classInEffect(d),
      readAs: d.justification === null ? 'missing-justification' : null,
      scopeInEffect: scopeInEffect(d),
      replacedBy: v.replacedBy,
      choice: v.choice,
      conditions,
      coverage,
      evolution: evolutionOf(derived, v),
    },
  };
}

function supported(env: VariableEnvironment, support: EnvironmentSupport): VariableEnvironmentResult<Derived> {
  const derived = DERIVED.get(env);
  if (derived === undefined) return refuse('unvalidated-environment', '', 'the environment was not built or validated by this module');
  const s = checkSupport(support, env.root);
  return s.ok ? { ok: true, value: derived } : s;
}

/** One variable as the interpreter reads it in this environment. */
export function viewVariable(env: VariableEnvironment, support: EnvironmentSupport, variableId: string): VariableEnvironmentResult<VariableView> {
  const d = supported(env, support);
  if (!d.ok) return d;
  const v = d.value.variables.get(variableId);
  if (v === undefined) return refuse('unknown-variable', '/variableId', 'no such variable in this environment');
  const view = viewOf(d.value, v, support);
  return view.ok ? { ok: true, value: deepFreeze(view.value) } : view;
}

/**
 * Whether another fresh record says something else of a key than a cited one.
 * What the cited records say is not compared with the declared value: the
 * subject is a fact of the caller, and how it follows from them is declared.
 */
function contradicted(state: EvidenceState, a: StateFreshnessAssessment, cited: readonly string[]): boolean {
  const said = new Map<string, Set<string>>();
  for (const x of state.records) {
    if (x.observation.status === 'unavailable' || a.records.find((y) => y.recordId === x.recordId)?.freshness !== 'fresh') continue;
    const key = keyOf(x.key);
    said.set(key, (said.get(key) ?? new Set()).add(keyOf(x.observation)));
  }
  return state.records.some((x) => cited.includes(x.recordId) && (said.get(keyOf(x.key))?.size ?? 0) > 1);
}

/** What is known of one subject at one request of this environment. */
export function readSubject(env: VariableEnvironment, support: EnvironmentSupport, query: { readonly request: string; readonly subject: unknown }): VariableEnvironmentResult<SubjectReading> {
  const d = supported(env, support);
  if (!d.ok) return d;
  const derived = d.value;
  const subject = VariableSubject.safeParse(query.subject);
  if (!subject.success) return { ok: false, issues: schemaIssues('/subject', subject.error) };
  const r = derived.requests.find((x) => x.id === query.request);
  if (r === undefined) return refuse('unknown-request', '/request', 'no such request in this environment');
  const v = holder(derived, keyOf(subject.data), r);
  const base = { request: r.id, subject: subject.data };
  const unknown = (reason: SubjectReading['unknownReason'], variable: VariableView | null): SubjectReading => ({ ...base, status: 'unknown', value: null, basis: null, unknownReason: reason, variable });
  if (v === null) return { ok: true, value: deepFreeze(unknown('not-declared', null)) };
  const view = viewOf(derived, v, support);
  if (!view.ok) return view;
  const decl = v.declaration;
  const read = (status: SubjectReading['status'], value: DomainMember | null, basis: SubjectReading['basis']): SubjectReading => ({ ...base, status, value, basis, unknownReason: null, variable: view.value });
  if (decl.justification === null) return { ok: true, value: deepFreeze(unknown('missing-justification', view.value)) };
  switch (decl.classification) {
    case 'U':
      return { ok: true, value: deepFreeze(unknown('declared-unknown', view.value)) };
    case 'A':
      return { ok: true, value: deepFreeze(v.choice === null ? read('choice-open', null, null) : read('chosen', v.choice, 'choice')) };
    case 'V': {
      const c = v.conditions.get(instanceOf(v, r).id);
      return { ok: true, value: deepFreeze(c === undefined ? read('environmental', null, null) : read('conditioned', c.value, 'condition')) };
    }
    case 'D': {
      const j = decl.justification;
      if (j.kind === 'declared-assumption') return { ok: true, value: deepFreeze(read('determined', decl.value, 'assumption')) };
      const a = support.assessment;
      if (a === null) return refuse('support-missing', '/support/assessment', 'reading evidence or state needs a freshness assessment');
      if (j.kind === 'evidence') {
        if (a.assessmentDigest !== j.assessmentDigest) return refuse('assessment-mismatch', '/support/assessment', 'the supplied assessment is not the one the declaration names');
        const fresh = j.records.every((id) => a.records.find((x) => x.recordId === id)?.freshness === 'fresh');
        if (!fresh) return { ok: true, value: deepFreeze(unknown('evidence-not-fresh', view.value)) };
        return { ok: true, value: deepFreeze(contradicted(support.state, a, j.records) ? unknown('evidence-in-conflict', view.value) : read('determined', decl.value, 'evidence')) };
      }
      if (decl.subject.kind !== 'slot') throw new Error('variable environment: a state reference without a slot passed validation');
      // The state at the request that asks: a later write of the history may have changed what a shared reference named.
      const overlay = overlayIn(support, r.overlay.overlayDigest);
      if (overlay === null) return refuse('support-missing', '/support/overlays', 'a state reference is read in the overlay of the request that asks, which is not supplied');
      const s = viewSlotAsOf(overlay, support.state, a, decl.subject.slot);
      if (!s.ok) return refuse('malformed', '/subject/slot', s.issues[0]?.message ?? 'not a slot of the overlay');
      const res = s.value.resolved;
      const basis = res.origin === 'modelled' ? 'hypothetical-state' : 'observed-state';
      if (res.status === 'present') return { ok: true, value: deepFreeze(read('determined', { kind: 'value', value: res.value }, basis)) };
      if (res.status === 'known-absent') return { ok: true, value: deepFreeze(read('determined', { kind: 'absent' }, basis)) };
      return { ok: true, value: deepFreeze(unknown('state-unknown', view.value)) };
    }
  }
}

/** What an environment leaves unresolved, counted. Nothing here resolves it. */
export interface UnresolvedSummary {
  readonly requests: number;
  readonly variables: number;
  /** Variables by the class they are read in: a declaration without a justification is read as U. */
  readonly classesInEffect: { readonly D: number; readonly A: number; readonly V: number; readonly U: number };
  readonly missingJustification: number;
  /** Choice variables, not replaced, without a choice. */
  readonly openChoices: number;
  /** Instances of V variables without a condition. */
  readonly unconditionedInstances: number;
  readonly undeterminedEvolutions: number;
  /** Entity domains whose coverage is not established. */
  readonly coverageNotEstablished: number;
  /** Subjects with a declaration that read `unknown` at the last request, by reason. */
  readonly unknownAtLastRequest: Readonly<Partial<Record<NonNullable<SubjectReading['unknownReason']>, number>>>;
}

/**
 * The unresolved information of an environment, with the support it was
 * validated with: what is unknown, open, unconditioned, undetermined or not
 * covered. Bounded by the variables times the requests.
 */
export function summarizeVariableEnvironment(env: VariableEnvironment, support: EnvironmentSupport): VariableEnvironmentResult<UnresolvedSummary> {
  const d = supported(env, support);
  if (!d.ok) return d;
  const derived = d.value;
  const classes = { D: 0, A: 0, V: 0, U: 0 };
  let missingJustification = 0;
  let openChoices = 0;
  let unconditionedInstances = 0;
  let undeterminedEvolutions = 0;
  let coverageNotEstablished = 0;
  for (const v of derived.variables.values()) {
    const decl = v.declaration;
    const cls = classInEffect(decl);
    classes[cls] += 1;
    if (decl.justification === null) missingJustification += 1;
    if (cls === 'A' && v.replacedBy === null && v.choice === null) openChoices += 1;
    if (cls === 'V') {
      const instances = scopeInEffect(decl) === 'monotone' ? derived.requests.filter((r) => r.ordinal >= v.request.ordinal) : [v.request];
      unconditionedInstances += instances.filter((r) => !v.conditions.has(r.id)).length;
      if (evolutionOf(derived, v)?.status === 'undetermined') undeterminedEvolutions += 1;
    }
    if ((decl.classification === 'A' || decl.classification === 'V') && decl.domain.kind === 'entities') {
      const c = coverageFor(decl.domain, v.request, support);
      if (!c.ok) return c;
      if (c.value.status !== 'structurally-supported') coverageNotEstablished += 1;
    }
  }
  const unknownAtLastRequest: Partial<Record<NonNullable<SubjectReading['unknownReason']>, number>> = {};
  const last = derived.requests.at(-1);
  if (last !== undefined) {
    for (const ids of derived.bySubject.values()) {
      const first = derived.variables.get(ids[0] ?? '');
      if (first === undefined) continue;
      const r = readSubject(env, support, { request: last.id, subject: first.declaration.subject });
      if (!r.ok) return r;
      const reason = r.value.unknownReason;
      if (r.value.status === 'unknown' && reason !== null) unknownAtLastRequest[reason] = (unknownAtLastRequest[reason] ?? 0) + 1;
    }
  }
  return {
    ok: true,
    value: deepFreeze({
      requests: derived.requests.length,
      variables: derived.variables.size,
      classesInEffect: classes,
      missingJustification,
      openChoices,
      unconditionedInstances,
      undeterminedEvolutions,
      coverageNotEstablished,
      unknownAtLastRequest,
    }),
  };
}
