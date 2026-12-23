// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The engine's proof of the regions of condition keys (M4c, MC4).
 *
 * The partitions of `partitions.ts` are written in the form an independent
 * verifier can rebuild: for every key a read condition tests, its possible
 * states, its conditions, and the regions. A key that could not be split is
 * listed with the reason, and a condition that was not read by its pointer.
 *
 * - The possible states are the caller's; they are copied into the proof.
 * - When a bound stopped the extraction of a policy, the whole policy is
 *   declared unread: a part of its conditions is not all of them.
 * - An operator without keys holds no atom, and is declared unread.
 *
 * A proof is evidence to verify, not a verified one: a consumer uses it only
 * through `verifyConditionRegions`.
 */
import { CONDITION_REGION_PROOF_SCHEMA, ConditionRegionProof, FRAGMENT_PROFILE_SCHEMA, type ConditionKeyProof, type ConditionPointer, type PossibleStates } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { DEFAULT_ATOM_LIMITS, extractAtoms, type AtomFamily, type AtomLimits } from './atoms.js';
import { pointOf, unionSets, type ValueSet } from './fragment-algebra.js';
import { fragmentProfile, fragmentProfileDigest } from './fragment-profile.js';
import { DEFAULT_PARTITION_LIMITS, partitionRequest, type KeyContext, type KeyPartition, type PartitionLimits } from './partitions.js';

export interface RegionProofInput {
  /** Parsed policies, in order. */
  readonly policies: readonly unknown[];
  /** The possible states of each key, by lowercased key; a key it does not hold may be anything. */
  readonly states: ReadonlyMap<string, PossibleStates>;
  readonly limits?: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits };
}
export type RegionProofResult = { readonly ok: true; readonly value: ConditionRegionProof } | { readonly ok: false; readonly reason: 'policies' | 'states' | 'proof-bounds' };

const ANYTHING: PossibleStates = Object.freeze({ valued: 'single', classification: 'U', absent: true, empty: false, values: 'any' });
type ComparedFamily = Exclude<AtomFamily, 'null'>;

/** The values a list names, for the operators of a key; null when one is not of their family. */
function valueSet(values: PossibleStates['values'], family: ComparedFamily): ValueSet | null {
  if (values === 'any') return { kind: 'all' };
  let set: ValueSet = { kind: 'none' };
  for (const v of values) {
    if (family === 'string') {
      set = unionSets(set, { kind: 'finite', values: [v] });
      continue;
    }
    const p = pointOf(family, v);
    if (p === null) return null;
    set = unionSets(set, { kind: 'intervals', family, parts: [[p, p]] });
  }
  return set;
}

/** One known state: absent, or present with the values listed. */
const isKnown = (s: PossibleStates): boolean => s.values !== 'any' && (s.absent ? s.values.length === 0 && !s.empty : s.valued === 'multi' ? s.empty === (s.values.length === 0) : s.values.length === 1 && !s.empty);

/** The context of the partition for the possible states of a key; null when a value is not of the family of its operators. */
function contextOf(s: PossibleStates, family: ComparedFamily): KeyContext | null {
  if (s.classification === 'D' && s.valued === 'multi' && s.values !== 'any') return { valued: 'multi', classification: 'D', state: s.absent ? { kind: 'absent' } : { kind: 'set', values: s.values } };
  const present = valueSet(s.values, family);
  if (present === null) return null;
  // A known single value is a domain of one: the regions are the same.
  const classification = s.classification === 'A' ? 'A' : 'V';
  return s.valued === 'multi' ? { valued: 'multi', classification, absent: s.absent, empty: s.empty, elements: present } : { classification, domain: { absent: s.absent, present } };
}

/** The operators whose block holds no key: the extraction finds nothing there. */
function emptyBlocks(policy: unknown): string[] {
  const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
  if (!isObject(policy)) return [];
  const raw = policy['Statement'];
  const statements: readonly unknown[] = Array.isArray(raw) ? raw : [raw];
  return statements.flatMap((s, i) => {
    const condition = isObject(s) && (s['Effect'] === 'Allow' || s['Effect'] === 'Deny') ? s['Condition'] : undefined;
    if (!isObject(condition)) return [];
    const at = Array.isArray(raw) ? `/Statement/${String(i)}` : '/Statement';
    return Object.entries(condition).flatMap(([op, block]) => (isObject(block) && Object.keys(block).length === 0 ? [`${at}/Condition/${op.replace(/~/g, '~0').replace(/\//g, '~1')}`] : []));
  });
}

function regionsOf(p: Extract<KeyPartition, { status: 'complete' }>, s: PossibleStates): Extract<ConditionKeyProof, { status: 'split' }>['regions'] {
  if (p.valued === 'single') return p.regions.map((r) => ({ presence: r.presence, truths: [...r.provenance], witness: r.witness }));
  // The only state of a known set is that set: values no condition tells apart are not dropped from it.
  const known = s.classification === 'D' && s.values !== 'any' ? s.values : null;
  return p.regions.map((r) => ({
    presence: r.presence === 'set' ? 'present' : r.presence,
    truths: [...r.provenance],
    witness: r.witness.kind === 'absent' ? { kind: 'absent' } : { kind: 'set', values: [...(known ?? r.witness.values)] },
  }));
}

/** The proof of the regions of every key the conditions of `policies` test. */
export function proveConditionRegions(input: RegionProofInput): RegionProofResult {
  const limits = input.limits ?? { atoms: DEFAULT_ATOM_LIMITS, partitions: DEFAULT_PARTITION_LIMITS };
  const policiesDigest = canonicalDigest(input.policies);
  if (!policiesDigest.ok) return { ok: false, reason: 'policies' };
  for (const s of input.states.values()) if (s.classification === 'D' && !isKnown(s)) return { ok: false, reason: 'states' };

  const unread: ConditionPointer[] = [];
  const extractions = input.policies.map((p, policy) => {
    const e = extractAtoms(p, limits.atoms);
    if (e.truncated) {
      unread.push({ policy, pointer: '' });
      return { ...e, atoms: [], unsupported: [], truncated: false };
    }
    for (const pointer of [...e.unsupported.map((u) => u.pointer), ...emptyBlocks(p)]) unread.push({ policy, pointer });
    // The unread conditions are declared above; a key is split for the ones that were read.
    return { ...e, unsupported: [] };
  });

  const located = extractions.flatMap((e, policy) => e.atoms.map((atom) => ({ policy, atom })));
  const context = Object.create(null) as Record<string, KeyContext>;
  const mistyped = new Set<string>();
  for (const [key, s] of input.states) {
    const family = located.find(({ atom }) => atom.keyNormalized === key && atom.family !== 'null')?.atom.family ?? 'string';
    const c = contextOf(s, family === 'null' ? 'string' : family);
    if (c === null) mistyped.add(key);
    else context[key] = c;
  }
  const keys = partitionRequest(extractions, context, limits.partitions).keys.map((k): ConditionKeyProof => {
    const about = { key: k.key, states: input.states.get(k.key) ?? ANYTHING, atoms: located.filter(({ atom }) => atom.keyNormalized === k.key).map(({ policy, atom }) => ({ policy, pointer: atom.pointer })) };
    if (mistyped.has(k.key)) return { ...about, status: 'unsplit', reason: 'value-not-of-family' };
    if (k.status === 'incomplete') return { ...about, status: 'unsplit', reason: k.budget };
    if (k.status === 'unsupported') return { ...about, status: 'unsplit', reason: k.reasons.join(' ') };
    return { ...about, status: 'split', regions: regionsOf(k, about.states) };
  });
  const proof = ConditionRegionProof.safeParse({ schema: CONDITION_REGION_PROOF_SCHEMA, profile: { schema: FRAGMENT_PROFILE_SCHEMA, digest: fragmentProfileDigest(fragmentProfile(limits.atoms, limits.partitions)) }, policiesDigest: policiesDigest.value, keys, unread });
  return proof.success ? { ok: true, value: proof.data } : { ok: false, reason: 'proof-bounds' };
}
