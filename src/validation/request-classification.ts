// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Classification of one supplied request over every state of its context
 * (M4c; FR12, FR13, FR16, MC1, MC4).
 *
 * The request, the snapshot and the declared domains are the caller's. The
 * policies, their coverage and the context come from the resolver and the
 * context builder, as for one evaluation. Then:
 *
 * 1. every condition key gets its possible states: one state when evidence,
 *    a documented rule, a declared assumption or a catalogued choice fixes
 *    it; the declared domain when the caller gives one; every state, absence
 *    included, otherwise;
 * 2. the states are split into regions (`region-proof.ts`); a cell is one
 *    region of every key that is not fixed, and the cells cover every joint
 *    state;
 * 3. the evaluator is asked once for each cell, on the witness states of its
 *    regions, and `concludeRequest` weighs its answer with the coverage of
 *    the sources as it does for a concrete request;
 * 4. the answer holds for the whole cell only for conditions that are
 *    constant on it. A statement is *read* when each of its conditions is in
 *    a split key or on a fixed key. An Allow and an implicit denial need
 *    every statement read; an explicit denial needs a read statement that
 *    denies.
 *
 * `allowed-in-every-region` and `denied-in-every-region` need that decision on
 * every cell; `depends-on-context` needs both and no unknown cell; the rest is
 * `unknown`, with a reason for everything that was missing. When the cells
 * exceed the bound none is evaluated: a lower bound never gives a conclusion.
 *
 * A cell in which the request carries session tags, a source identity or a
 * provided context is not allowed: the call needs another permission, which
 * is not evaluated (`added-permissions.ts`). So does one in which a domain or
 * an environmental declaration leaves open that it is there. An Allow of a role assumption
 * rests on the listed assumption that nothing undeclared is passed.
 *
 * No request is made, changed or compared with another, and the result is a
 * claim to verify: see `application/request-classification.ts`.
 */
import {
  EVALUATION_CONTRACT_VERSION,
  REQUEST_CLASSIFICATION_LIMITS,
  REQUEST_CLASSIFICATION_SCHEMA,
  DeclaredKeyDomain,
  RequestClassification,
  type ClassificationCell,
  type ClassificationReason,
  type ClassificationStatus,
  type ConditionKeyProof,
  type ConditionRegionProof,
  type ContextEntry,
  type EvaluatorRun,
  type KeyState,
  type PossibleStates,
  type RequestConclusion,
  type ResolvedRequest,
  type Snapshot,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { CATALOG_VERSION, CREATED_NAME_ASSUMPTION, CREATED_NAME_SUBJECT, KEY_APPLICABILITY_VERSION, KEY_GRANTS_SUBJECT, OBJECT_OWNER_SUBJECT, REGISTRY_VERSION, launchedResource } from '../transitions/index.js';
import { UNDECLARED_ELEMENTS_ASSUMPTION, UNDECLARED_ELEMENTS_SUBJECT, isRoleAssumption, permissionFor } from './added-permissions.js';
import { extractAtoms, normalizeKey, readsAnotherForm, type Atom } from './atoms.js';
import { askedAs, buildEvaluatorCall } from './call.js';
import { CONCLUSION_RULES_VERSION, concludeRequest } from './conclusion.js';
import { CONTEXT_BUILDER_VERSION, contradiction, referencedConditionKeys, sayOneThing, varying } from './context.js';
import { prepareRequest } from './evaluate.js';
import { fragmentProfile, fragmentProfileDigest } from './fragment-profile.js';
import type { GroupSources } from './group-sources.js';
import { classSubject } from './network.js';
import { proveConditionRegions } from './region-proof.js';
import { RESOLVER_VERSION, digestOf } from './resolver.js';

export const REQUEST_CLASSIFIER_VERSION = '0.14.0';

export interface ClassifyRequestInput {
  /** A snapshot read from a verified run. */
  readonly snapshot: Snapshot;
  readonly spec: unknown;
  /** Values keys may take, declared by the caller under an assumption. */
  readonly domains: readonly unknown[];
  readonly store: ArtifactStore;
  readonly evaluator: Evaluator;
  /** The group policies of users (`prepareGroupSources`); without them those of a user are not known. */
  readonly groups?: GroupSources | undefined;
  /** The snapshot the group evidence was joined to, when `snapshot` is a projection of it: its RFC 8785 digest. */
  readonly base?: string;
  /**
   * Permissions the call needs beside its action that are asked in requests of
   * their own: the step of a history has them. A conclusion then says nothing
   * of them, and no verification of this request alone confirms it.
   */
  readonly apart?: readonly string[];
  /** A lower bound than the declared one. */
  readonly limits?: { readonly maxCells: number };
}
export type ClassifyRequestResult = { readonly ok: true; readonly value: RequestClassification } | { readonly ok: false; readonly issues: readonly string[] };

const L = REQUEST_CLASSIFICATION_LIMITS;
type Split = Extract<ConditionKeyProof, { status: 'split' }>;
type Assumption = RequestClassification['assumptions'][number];

class Reasons {
  private readonly list = new Map<string, ClassificationReason>();
  add(code: string, stage: ClassificationReason['stage'], subject: string, source: string): void {
    const clip = (s: string, n: number): string => s.slice(0, n);
    const r = { code: clip(code, 128), subject: clip(subject, 1024), source: clip(source, 1024), stage };
    this.list.set(JSON.stringify(r), r);
  }
  /** All of them, or a prefix that says it is one. */
  all(): ClassificationReason[] {
    const out = [...this.list.values()];
    if (out.length <= L.maxReasons) return out;
    return [...out.slice(0, L.maxReasons - 1), { code: 'reasons-truncated', subject: `${String(out.length)} reasons`, source: 'classifier', stage: 'budget' }];
  }
}

/** The one state of a key the context fixes, or null. */
function fixedStates(e: ContextEntry): PossibleStates | null {
  if (e.classification !== 'D' && e.classification !== 'A') return null;
  const about = { classification: e.classification, absent: false, empty: false } as const;
  if (e.value.state === 'known-absent') return { ...about, valued: 'single', absent: true, values: [] };
  if (e.value.state !== 'present') return null;
  if (typeof e.value.value === 'string') return { ...about, valued: 'single', values: [e.value.value] };
  return { ...about, valued: 'multi', empty: e.value.value.length === 0, values: [...new Set(e.value.value)] };
}

/** Places of statements, by policy; `all` when a whole policy is meant. */
class StatementSet {
  private readonly at = new Map<number, Set<number> | 'all'>();
  add(policy: number, pointer: string): void {
    const statement = /^\/Statement(?:\/(\d+))?/u.exec(pointer);
    const known = this.at.get(policy) ?? new Set<number>();
    if (statement === null || known === 'all') {
      this.at.set(policy, 'all');
      return;
    }
    this.at.set(policy, known.add(Number(statement[1] ?? 0)));
  }
  has(policy: number, statement: number): boolean {
    const s = this.at.get(policy);
    return s === 'all' || s?.has(statement) === true;
  }
  get empty(): boolean {
    return this.at.size === 0;
  }
}

/** The context entry of a key in a cell: the witness of its region, as a value the evaluation reads. */
function witnessEntry(e: ContextEntry, w: KeyState): ContextEntry {
  if (w.kind === 'absent') return { key: e.key, value: { state: 'known-absent' }, classification: 'D', justification: { kind: 'known-absent', refs: ['cell'], rule: 'witness of a region' } };
  return { key: e.key, value: { state: 'present', value: w.kind === 'value' ? w.value : w.values }, classification: 'D', justification: { kind: 'declared-assumption', assumptionId: 'cell-witness' } };
}

const BASIS = {
  'robust-explicit-deny': 'explicit-deny',
  'implicit-deny-complete-grant-sources': 'complete-grant-sources',
  'implicit-deny-complete-filter': 'complete-filter',
  'implicit-deny-required-resource-grant': 'required-resource-grant',
} as const;

/** The texts that atoms compare a key with; a pattern with a wildcard names none, and a date says only before or after. */
const writtenIn = (atoms: readonly Atom[]): string[] =>
  atoms.flatMap((a) =>
    a.family === 'date' || a.family === 'null' ? [] : a.values.filter((v) => a.family !== 'string' || a.base === 'StringEquals' || a.base === 'StringNotEquals' || !/[*?]/u.test(v)).map((v) => (a.family === 'numeric' ? String(Number(v)) : v)));

/** The decision of a cell from the conclusion on its witness. */
function decide(conclusion: RequestConclusion, resolved: ResolvedRequest, unread: StatementSet, reasons: Reasons): Omit<ClassificationCell, 'regions'> {
  const unknown = { decision: 'unknown', basis: null, decisive: [] } as const;
  const r = conclusion.result;
  if (r.kind === 'error') {
    reasons.add(`${r.stage}:${r.code}`, 'evaluation', r.message, 'conclusion');
    return { ...unknown, decisive: [] };
  }
  if (r.conclusion === 'UNKNOWN') {
    for (const b of conclusion.blockers) reasons.add(b.code, 'evaluation', b.message, b.evidence[0] ?? 'conclusion');
    return { ...unknown, decisive: [] };
  }
  const located = r.decisive.map((a) => ({ policy: resolved.policies.findIndex((p) => p.entryId === a.policyName && askedAs(p.policyClass) === a.policyClass), statement: a.statementIndex })).filter((d) => d.policy >= 0);
  if (r.denyBasis === 'robust-explicit-deny') {
    const read = located.filter((d) => !unread.has(d.policy, d.statement));
    if (read.length > 0) return { decision: 'deny', basis: 'explicit-deny', decisive: read };
  } else if (unread.empty) {
    return r.denyBasis === null ? { decision: 'allow', basis: null, decisive: located } : { decision: 'deny', basis: BASIS[r.denyBasis], decisive: located };
  }
  reasons.add('statement-not-read', 'evaluation', 'the decision rests on a statement whose conditions were not all read', 'conclusion');
  return { ...unknown, decisive: [] };
}

function statusOf(cells: readonly ClassificationCell[]): ClassificationStatus {
  const seen = new Set(cells.map((c) => c.decision));
  if (seen.size === 0 || seen.has('unknown')) return 'unknown';
  if (seen.size === 2) return 'depends-on-context';
  return seen.has('allow') ? 'allowed-in-every-region' : 'denied-in-every-region';
}

/** Declared assumptions, choices and environment variables the result rests on. */
function assumptionsOf(resolved: ResolvedRequest, referenced: ReadonlySet<string>): Assumption[] {
  const out: Assumption[] = [];
  if (launchedResource(resolved.facts?.resource.arn ?? '')?.created === true) out.push({ assumptionId: CREATED_NAME_ASSUMPTION, subject: CREATED_NAME_SUBJECT });
  const owner = resolved.facts?.resource.objectOwner;
  if (owner !== undefined) out.push({ assumptionId: owner.assumptionId, subject: OBJECT_OWNER_SUBJECT[owner.state] });
  const grants = resolved.facts?.resource.keyGrants;
  if (grants !== undefined) out.push({ assumptionId: grants.assumptionId, subject: KEY_GRANTS_SUBJECT });
  for (const c of resolved.coverage) for (const e of c.evidence) if (e.startsWith('assumption:')) out.push({ assumptionId: e.slice('assumption:'.length), subject: classSubject(c) });
  for (const e of resolved.context.entries) {
    if (!referenced.has(normalizeKey(e.key))) continue;
    if (e.justification.kind === 'declared-assumption') out.push({ assumptionId: e.justification.assumptionId, subject: `context key ${e.key}` });
    if (e.justification.kind === 'attacker-choice' || e.justification.kind === 'environment') out.push({ assumptionId: e.justification.variable, subject: `context key ${e.key}` });
  }
  return out;
}

/** Classifies one supplied request over every state of its context. */
export async function classifyRequest(input: ClassifyRequestInput): Promise<ClassifyRequestResult> {
  const maxCells = input.limits?.maxCells ?? L.maxCells;
  if (!Number.isInteger(maxCells) || maxCells < 1 || maxCells > L.maxCells) return { ok: false, issues: ['limits: maxCells outside its bounds'] };
  const domains = DeclaredKeyDomain.array().max(L.maxDomains).safeParse(input.domains);
  if (!domains.success) return { ok: false, issues: domains.error.issues.slice(0, 16).map((i) => `domains/${i.path.join('/')}: ${i.message}`) };
  const declared = new Map(domains.data.map((d) => [normalizeKey(d.key), d]));
  if (declared.size !== domains.data.length) return { ok: false, issues: ['domains: a key is declared twice'] };
  const snapshotDigest = canonicalDigest(input.snapshot);
  if (!snapshotDigest.ok) return { ok: false, issues: ['snapshot: no canonical form'] };
  if (input.groups !== undefined && input.groups.snapshotDigest !== (input.base ?? snapshotDigest.value)) return { ok: false, issues: ['groups: joined to another snapshot'] };
  const prepared = await prepareRequest({ snapshot: input.snapshot, spec: input.spec, store: input.store, groups: input.groups });
  if (prepared.kind === 'rejected') return { ok: false, issues: prepared.issues };

  const { resolved } = prepared;
  const reasons = new Reasons();
  const parts: { -readonly [K in 'fixed' | 'regions' | 'keys' | 'cellCount' | 'cells' | 'assumptions']: RequestClassification[K] } = { fixed: [], regions: null, keys: [], cellCount: null, cells: [], assumptions: assumptionsOf(resolved, new Set()) };
  let evaluator: string | null = null;
  const finish = (engineStatus: ClassificationStatus): ClassifyRequestResult => {
    const value = RequestClassification.parse({
      schema: REQUEST_CLASSIFICATION_SCHEMA,
      binding: { specDigest: resolved.specDigest, snapshotDigest: snapshotDigest.value, semanticConfigDigest: input.snapshot.semanticConfigDigest, profileDigest: fragmentProfileDigest(fragmentProfile()), domainsDigest: digestOf(domains.data), groupEvidenceDigest: input.groups?.evidenceDigest ?? null },
      versions: { classifier: REQUEST_CLASSIFIER_VERSION, resolver: RESOLVER_VERSION, contextBuilder: CONTEXT_BUILDER_VERSION, conclusionRules: CONCLUSION_RULES_VERSION, catalog: CATALOG_VERSION, registry: REGISTRY_VERSION, keyApplicability: KEY_APPLICABILITY_VERSION, evaluationContract: EVALUATION_CONTRACT_VERSION, evaluator },
      limits: { maxCells },
      policies: resolved.policies.slice(0, L.maxPolicies).map((p) => ({ entryId: p.entryId, policyClass: p.policyClass, level: p.level?.index ?? null, sha256: p.document.canonical.sha256 })),
      coverage: resolved.coverage.map((c) => ({ policyClass: c.policyClass, applicability: c.applicability, completeness: c.completeness })),
      ...parts,
      engineStatus,
      reasons: reasons.all(),
      authorization: 'not-established',
    });
    return { ok: true, value };
  };
  for (const c of resolved.coverage) if (c.applicability === 'unknown' || (c.applicability === 'applicable' && c.completeness !== 'complete')) reasons.add('source-not-complete', 'sources', c.policyClass, c.reasons[0] ?? c.applicabilityReason);
  if (prepared.kind === 'concluded') {
    const { result, blockers } = prepared.conclusion;
    if (result.kind === 'error') reasons.add(`${result.stage}:${result.code}`, 'input', result.message, 'resolver');
    for (const b of blockers) reasons.add(b.code, 'sources', b.message, b.evidence[0] ?? 'resolver');
    return finish('unknown');
  }
  if (resolved.policies.length > L.maxPolicies) {
    reasons.add('policy-budget', 'budget', `${String(resolved.policies.length)} policies`, `limit ${String(L.maxPolicies)}`);
    return finish('unknown');
  }

  // The possible states of every key a condition names.
  const documents = resolved.policies.map((p) => prepared.documents.get(p.entryId));
  const extractions = documents.map((d) => extractAtoms(d));
  const entries = new Map(resolved.context.entries.map((e) => [normalizeKey(e.key), e]));
  // Every one, also under an operator that is not read: an extraction names the block then, and not its keys.
  const referenced = new Set([...referencedConditionKeys(documents).values()].map(normalizeKey));
  parts.assumptions = assumptionsOf(resolved, referenced);
  // A domain says nothing of what another key about the same thing can be with each of its values. One that is certain is compared with it below.
  const user = prepared.resolution.facts?.principal.kind === 'iam-user';
  const open = [...referenced].filter((key) => declared.has(key) || entries.get(key)?.classification === 'V');
  for (const [key, d] of declared) {
    const other = open.includes(key) ? open.find((k) => sayOneThing(key, k, prepared.spec, user)) : undefined;
    if (other === undefined) continue;
    reasons.add('domain-against-evidence', 'context', d.key, `${other} is about the same thing, and varies too`);
    return finish('unknown');
  }
  const states = new Map<string, PossibleStates>();
  const fixed = new Map<string, PossibleStates>();
  for (const key of [...referenced].sort()) {
    const entry = entries.get(key);
    const one = entry === undefined ? null : fixedStates(entry);
    const domain = declared.get(key);
    if (one !== null) {
      states.set(key, one);
      fixed.set(key, one);
      continue;
    }
    if (domain !== undefined && entry?.value.state !== 'present-unknown-value') {
      const each = [...(domain.absent || domain.empty ? [[]] : []), ...domain.values.map((v) => [v])];
      const against = each.map((values) => contradiction(key, { none: values.length === 0, values, list: domain.valued === 'multi', domain: true }, prepared.resolution, prepared.spec)).find((x) => x !== null) ?? null;
      if (against !== null) {
        reasons.add('domain-against-evidence', 'context', domain.key, against);
        return finish('unknown');
      }
      states.set(key, { valued: domain.valued, classification: 'V', absent: domain.absent, empty: domain.empty, values: domain.values });
      parts.assumptions.push({ assumptionId: domain.assumptionId, subject: `values of context key ${domain.key}` });
      declared.delete(key);
      continue;
    }
    // Read as a set only when every operator that compares it is a set operator; a set may then also be empty.
    const compared = extractions.flatMap((e) => e.atoms.filter((a) => a.keyNormalized === key && a.family !== 'null'));
    const multi = compared.length > 0 && compared.every((a) => a.quantifier !== null);
    // Where a condition reads the key as something else, some of the states it would be split over cannot occur.
    const varies = entry?.classification !== 'V' ? null : readsAnotherForm(key, compared) ? 'limited' : varying(key, prepared.resolution, prepared.spec, writtenIn(compared), multi);
    states.set(key, { valued: multi ? 'multi' : 'single', classification: varies === null || varies === 'limited' ? 'U' : 'V', absent: varies === 'open' || (varies !== 'present' && entry?.value.state !== 'present-unknown-value'), empty: multi && varies !== 'present', values: 'any' });
  }
  for (const [key, d] of declared) if (referenced.has(key)) reasons.add('domain-for-determined-key', 'context', d.key, `assumption ${d.assumptionId}`);
  if ([...declared.keys()].some((k) => referenced.has(k))) return finish('unknown');
  parts.fixed = [...fixed].map(([key, s]) => ({ key, states: s }));

  const proof = proveConditionRegions({ policies: documents, states });
  if (!proof.ok) {
    reasons.add('regions-not-provable', 'regions', proof.reason, 'region proof');
    return finish('unknown');
  }
  const regions: ConditionRegionProof = proof.value;
  parts.regions = regions;

  // What was not read: conditions, and the conditions of keys that could not be split. A fixed key is constant anyway.
  const unread = new StatementSet();
  for (const u of regions.unread) {
    const what = extractions[u.policy]?.unsupported.find((x) => x.pointer === u.pointer);
    const key = what?.key ?? null;
    // A missing set operator has no meaning in any state, a known one included.
    if (key !== null && fixed.has(normalizeKey(key)) && what?.reason !== 'set-operator-missing') continue;
    unread.add(u.policy, u.pointer);
    reasons.add('condition-not-read', 'regions', u.pointer === '' ? 'the whole policy' : u.pointer, resolved.policies[u.policy]?.entryId ?? '');
  }
  const split: Split[] = [];
  for (const k of regions.keys) {
    // A set operator on a key with one value has no documented result, in the one state of the key as in any other.
    const constant = fixed.has(k.key) && !(k.status === 'unsplit' && k.reason === 'valuedness');
    if (constant) continue;
    if (k.status === 'split') {
      split.push(k);
      if (k.states.values === 'any' && extractions.some((e) => e.atoms.some((a) => a.keyNormalized === k.key && a.family !== 'string' && a.family !== 'null'))) parts.assumptions.push({ assumptionId: 'model-typed-values', subject: `values of context key ${k.key} are of the type of its operators` });
      continue;
    }
    for (const a of k.atoms) unread.add(a.policy, a.pointer);
    reasons.add('key-not-split', 'regions', k.key, k.reason);
  }
  parts.keys = split.map((k) => ({ key: k.key, classification: k.states.classification === 'D' ? 'U' : k.states.classification, regions: k.regions.length }));
  const cellCount = split.reduce((n, k) => Math.min(n * k.regions.length, Number.MAX_SAFE_INTEGER), 1);
  parts.cellCount = cellCount;
  if (cellCount > maxCells) {
    reasons.add('cell-budget', 'budget', `${String(cellCount)} cells`, `limit ${String(maxCells)}`);
    return finish('unknown');
  }

  // A key that no cell decides, and that by its declared domain may hold a value.
  const mayCarry = isRoleAssumption(prepared.spec.action) ? domains.data.filter((d) => d.values.length > 0 && permissionFor(d.key) !== null && input.apart?.includes(permissionFor(d.key) ?? '') !== true && !split.some((k) => k.key === normalizeKey(d.key))) : [];

  // One cell without a decision leaves the request unknown: after a call that got no reply in time the other cells are not asked, each for as long.
  let late = false;
  for (let n = 0; n < cellCount; n++) {
    const at: number[] = [];
    let rest = n;
    for (const k of [...split].reverse()) {
      at.unshift(rest % k.regions.length);
      rest = Math.floor(rest / k.regions.length);
    }
    if (late) {
      parts.cells.push({ regions: at, decision: 'unknown', basis: null, decisive: [] });
      continue;
    }
    const witness = new Map(split.map((k, i) => [k.key, k.regions[at[i] ?? 0]?.witness]));
    const cell: ResolvedRequest = {
      ...resolved,
      context: {
        entries: resolved.context.entries.map((e) => {
          const w = witness.get(normalizeKey(e.key));
          return w === undefined ? e : witnessEntry(e, w);
        }),
      },
    };
    const call = buildEvaluatorCall(cell, prepared.documents);
    const run: EvaluatorRun | null = call.ok ? await input.evaluator.evaluate(call.call) : null;
    late = run?.observation.kind === 'operational-error' && run.observation.code === 'timeout';
    if (run !== null) evaluator = `${run.evaluator.name}@${run.evaluator.version} ${run.adapter.name}@${run.adapter.version}`;
    const conclusion = concludeRequest({ ...(input.apart === undefined ? {} : { apart: input.apart }), resolved: cell, run, documents: prepared.documents, ...(call.ok ? {} : { preEvaluationError: { code: call.code, message: call.message } }) });
    const decided = decide(conclusion, resolved, unread, reasons);
    if (decided.decision === 'allow' && mayCarry.length > 0) {
      for (const d of mayCarry) reasons.add('additional-permission-not-modelled', 'evaluation', `the request may carry ${d.key} and then needs ${permissionFor(d.key) ?? ''} as well, which is not evaluated`, d.assumptionId);
      parts.cells.push({ regions: at, decision: 'unknown', basis: null, decisive: [] });
    } else parts.cells.push({ regions: at, ...decided });
  }
  if (isRoleAssumption(prepared.spec.action) && parts.cells.some((c) => c.decision === 'allow')) parts.assumptions.push({ assumptionId: UNDECLARED_ELEMENTS_ASSUMPTION, subject: UNDECLARED_ELEMENTS_SUBJECT });
  return finish(statusOf(parts.cells));
}
