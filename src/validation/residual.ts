// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the condition block of a statement leaves open for one request
 * context (M4b, MC1).
 *
 * A residual is about conditions only. It never says that a request is
 * allowed or denied: action, resource, principal, the other statements and
 * the other policies are not read, and `notEvaluated` says so. The effect is
 * repeated as written; whether an applicable or an inapplicable block is
 * favorable depends on it, and no consequence is drawn here.
 *
 * A block is the conjunction of its conditions:
 *
 * - `does-not-apply`: in every state the context leaves possible some
 *   condition that was read is false. One is enough, so this may stand beside
 *   conditions that could not be decided; they stay listed in `missing`;
 * - `undetermined`: not the above, and something is missing (an unsupported
 *   construct, a reached budget, a truncated extraction);
 * - `applies`: nothing is missing and every condition is true in every state;
 * - `depends`: nothing is missing and the states differ.
 *
 * A key the context does not give is unknown, never absent.
 */
import { canonicalDigest } from '../foundation/index.js';
import { DEFAULT_ATOM_LIMITS, extractAtoms, normalizeKey, type AtomLimits } from './atoms.js';
import { RESIDUAL_VERSION } from '../domain/index.js';
import { fragmentProfile, fragmentProfileDigest } from './fragment-profile.js';
import { withinWork } from './string-automata.js';
import { DEFAULT_PARTITION_LIMITS, partitionRequest, type KeyClassification, type KeyContext, type KeyPartition, type PartitionLimits } from './partitions.js';

export { RESIDUAL_VERSION };

export type Applicability = 'applies' | 'does-not-apply' | 'depends' | 'undetermined';
export type ConditionState = 'holds' | 'fails' | 'depends' | 'undetermined';

export interface ResidualCondition {
  readonly pointer: string;
  readonly key: string;
  readonly classification: KeyClassification;
  readonly state: ConditionState;
}

/** The conditions of one key taken together: they are read on the same states. */
export interface ResidualKey {
  readonly key: string;
  readonly classification: KeyClassification;
  readonly state: ConditionState;
}

export interface MissingInformation {
  readonly kind: 'unsupported' | 'budget' | 'truncated';
  readonly pointer: string;
  readonly key: string | null;
  readonly reason: string;
}

export interface StatementResidual {
  readonly version: typeof RESIDUAL_VERSION;
  readonly policyDigest: string;
  readonly profileDigest: string;
  readonly statement: number;
  readonly pointer: string;
  /** As written; null when it is neither `Allow` nor `Deny`. */
  readonly effect: 'Allow' | 'Deny' | null;
  readonly applicability: Applicability;
  readonly conditions: readonly ResidualCondition[];
  readonly keys: readonly ResidualKey[];
  /** Keys nothing is known of whose value decides a condition. */
  readonly unknownFacts: readonly string[];
  readonly completeness: 'complete' | 'incomplete';
  readonly missing: readonly MissingInformation[];
  readonly notEvaluated: readonly string[];
}

export type ResidualResult = { readonly ok: true; readonly residuals: readonly StatementResidual[] } | { readonly ok: false; readonly reason: 'malformed-policy' };

const NOT_EVALUATED: readonly string[] = Object.freeze(['principal', 'action', 'resource', 'other-statements', 'other-policies']);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** The state of a non-empty list of truth values, one for each possible state of a key. */
function stateOf(truths: readonly boolean[]): ConditionState {
  if (truths.every((t) => t)) return 'holds';
  return truths.some((t) => t) ? 'depends' : 'fails';
}

function readKey(k: KeyPartition): { readonly key: ResidualKey; readonly conditions: readonly ResidualCondition[]; readonly missing: readonly MissingInformation[] } {
  const about = { key: k.key, classification: k.classification };
  const undetermined = (missing: readonly MissingInformation[]) => ({ key: { ...about, state: 'undetermined' as const }, conditions: k.atoms.map((pointer) => ({ pointer, ...about, state: 'undetermined' as const })), missing });
  const at = k.atoms[0] ?? '';
  if (k.status === 'incomplete') return undetermined([{ kind: 'budget', pointer: at, key: k.key, reason: k.budget }]);
  if (k.status === 'unsupported') return undetermined(k.reasons.map((reason) => ({ kind: 'unsupported', pointer: at, key: k.key, reason })));
  if (k.regions.length === 0) return undetermined([{ kind: 'unsupported', pointer: at, key: k.key, reason: 'no-possible-state' }]);
  return {
    key: { ...about, state: stateOf(k.regions.map((r) => r.provenance.every((t) => t))) },
    conditions: k.atoms.map((pointer, i) => ({ pointer, ...about, state: stateOf(k.regions.map((r) => r.provenance[i] === true)) })),
    missing: [],
  };
}

/** The residual of every statement of a parsed policy, in order, for one request context by lowercased key. */
export function residualsOf(policy: unknown, context: Readonly<Record<string, KeyContext>>, limits: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits } = { atoms: DEFAULT_ATOM_LIMITS, partitions: DEFAULT_PARTITION_LIMITS }): ResidualResult {
  const digest = canonicalDigest(policy);
  if (!isObject(policy) || policy['Statement'] === undefined || !digest.ok) return { ok: false, reason: 'malformed-policy' };
  const raw = policy['Statement'];
  const statements: readonly unknown[] = Array.isArray(raw) ? raw : [raw];
  const extraction = extractAtoms(policy, limits.atoms);
  const profileDigest = fragmentProfileDigest(fragmentProfile(limits.atoms, limits.partitions));
  const residuals = withinWork(() => statements.map((st, i): StatementResidual => {
    const pointer = Array.isArray(raw) ? `/Statement/${String(i)}` : '/Statement';
    const written = isObject(st) ? st['Effect'] : undefined;
    const effect = written === 'Allow' || written === 'Deny' ? written : null;
    const missing: MissingInformation[] = extraction.unsupported.filter((u) => u.statement === i).map((u) => ({ kind: 'unsupported', pointer: u.pointer, key: u.key === null ? null : normalizeKey(u.key), reason: u.reason }));
    if (effect === null && missing.length === 0) missing.push({ kind: 'unsupported', pointer, key: null, reason: 'malformed' });
    // A block without keys states no condition; the pages do not say what it means.
    const condition = isObject(st) ? st['Condition'] : undefined;
    if (isObject(condition)) for (const [operator, block] of Object.entries(condition)) if (isObject(block) && Object.keys(block).length === 0) missing.push({ kind: 'unsupported', pointer: `${pointer}/Condition`, key: null, reason: `empty-block: ${operator}` });
    // The bound may have been reached in any statement: none of the policy is taken as fully read.
    if (extraction.truncated) missing.push({ kind: 'truncated', pointer, key: null, reason: 'extraction-truncated' });
    // Only what was read is partitioned: a false condition decides a conjunction whatever the others are.
    const partition = partitionRequest([{ ...extraction, atoms: extraction.atoms.filter((a) => a.statement === i), unsupported: [], truncated: false }], context, limits.partitions);
    const read = partition.keys.map(readKey);
    missing.push(...read.flatMap((r) => r.missing));
    const keys = read.map((r) => r.key);
    const applicability: Applicability = keys.some((k) => k.state === 'fails') ? 'does-not-apply' : missing.length > 0 ? 'undetermined' : keys.every((k) => k.state === 'holds') ? 'applies' : 'depends';
    return {
      version: RESIDUAL_VERSION,
      policyDigest: digest.value,
      profileDigest,
      statement: i,
      pointer,
      effect,
      applicability,
      conditions: read.flatMap((r) => r.conditions),
      keys,
      unknownFacts: keys.filter((k) => k.classification === 'U' && k.state === 'depends').map((k) => k.key),
      completeness: missing.length === 0 ? 'complete' : 'incomplete',
      missing,
      notEvaluated: NOT_EVALUATED,
    };
  }));
  return deepFreeze({ ok: true, residuals });
}
