// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The constants that fix what atoms, fragments and partitions of conditions
 * mean, and the semantic profile that names them (M4b). Data only: the
 * engine computes with them, and a verifier states the profile it verifies
 * for without loading the engine. A change of any of them changes the digest
 * of the profile.
 */
import { canonicalDigest } from '../foundation/index.js';
import { FRAGMENT_PROFILE_SCHEMA } from './fragment-profile.js';

export const ATOM_EXTRACTION_VERSION = '0.8.0';
export const FRAGMENT_ALGEBRA_VERSION = '0.2.0';
export const PARTITION_VERSION = '0.5.0';
export const RESIDUAL_VERSION = '0.1.0';
export const ENVIRONMENT_PARTITION_VERSION = '0.3.0';

export interface AtomLimits {
  readonly maxStatements: number;
  readonly maxAtoms: number;
  readonly maxValuesPerAtom: number;
}
export const DEFAULT_ATOM_LIMITS: AtomLimits = Object.freeze({ maxStatements: 256, maxAtoms: 1024, maxValuesPerAtom: 256 });

export interface PartitionLimits {
  /** Atoms of one key: the cells are 2^n. */
  readonly maxAtomsPerKey: number;
  readonly maxRegionsPerKey: number;
  readonly maxKeys: number;
}
export const DEFAULT_PARTITION_LIMITS: PartitionLimits = Object.freeze({ maxAtomsPerKey: 12, maxRegionsPerKey: 256, maxKeys: 64 });

/** The largest automaton built by any operation of this version. */
export const AUTOMATON_STATE_BUDGET = 4096;
/** The states of all automata kept while one key is split: a bound on the work, since each automaton has its own. */
export const KEY_AUTOMATON_STATE_BUDGET = 8192;
/**
 * The work of all automata built while the keys of one request, or of one policy, are split: entries of their tables, and positions of patterns
 * looked at. The values of conditions have no other bound on their length.
 */
export const AUTOMATON_WORK_BUDGET = 32_000_000;
/** Cells of the value space of one multivalued key: the combinations are 2^n. */
export const MAX_ELEMENT_CELLS = 10;
/** Values of one known set. */
export const MAX_SET_SIZE = 256;

export type IntervalFamily = 'numeric' | 'date' | 'bool' | 'ip';
export const NUMERIC_SCALE = 10n ** 30n;
const NUM_MAX = 10n ** 31n * NUMERIC_SCALE;
/** The range of ECMAScript dates, in milliseconds. */
const DATE_MAX = 8_640_000_000_000_000n;
export const V6_BASE = 2n ** 32n;
/** The closed interval of every interval family. */
export const INTERVAL_DOMAIN: Readonly<Record<IntervalFamily, readonly [bigint, bigint]>> = Object.freeze({
  numeric: [-NUM_MAX, NUM_MAX],
  date: [-DATE_MAX, DATE_MAX],
  bool: [0n, 1n],
  ip: [0n, V6_BASE + 2n ** 128n - 1n],
});

/**
 * The semantic choices of the current versions, as identifiers. Each one is
 * stated in the public model; a change of any of them is a change of meaning.
 */
export const FRAGMENT_ASSUMPTIONS: readonly string[] = Object.freeze([
  'condition keys: ASCII letters compared without case; a key with any other letter unsupported',
  'absent-key: false, except negated operators (true) and IfExists (true)',
  'null: true means absent, false means present',
  'bool: values true and false only',
  'date: ISO 8601 only, compared in epoch milliseconds; epoch values, days not of the calendar and values finer than a millisecond unsupported',
  'ip: CIDR v4 and v6; an address without a prefix is one host',
  'numeric: decimals of at most 31 integer and 30 fractional digits, exact',
  'patterns: StringLike glob, * any sequence (empty included), ? one character, no escape, case sensitive; without wildcards an exact match',
  'arn patterns: six colon-delimited components matched separately, a wildcard never matches a colon; other component counts unsupported',
  `automata: at most 4096 states per construction, 8192 kept while one key is split and ${String(AUTOMATON_WORK_BUDGET)} units of work for the keys of a request or a policy; past any of them the key is incomplete`,
  'set operators: ForAnyValue some value (false on absent and empty), ForAllValues every value (true on absent and empty), negated operators per value',
  'multivalued keys: declared by the caller; absent, empty and sets of values distinct; at most 10 cells of values and 256 values of a known set',
  'unsupported: set operators with IfExists or on a key not declared multivalued, plain operators on a multivalued key, Null where the empty set is possible',
  'unsupported: IgnoreCase, Binary, policy variables',
]);

export interface FragmentProfile {
  readonly schema: typeof FRAGMENT_PROFILE_SCHEMA;
  readonly versions: { readonly atoms: string; readonly algebra: string; readonly partitions: string; readonly residual: string; readonly environmentPartition: string };
  /** The limits a caller sets. */
  readonly limits: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits };
  /** The limits no caller sets. */
  readonly budgets: { readonly automatonStates: number; readonly keyAutomatonStates: number; readonly elementCells: number; readonly setSize: number };
  /** Closed interval of every interval family, as decimal strings of the internal points. */
  readonly domains: Readonly<Record<IntervalFamily, readonly [string, string]>>;
  readonly numericScale: string;
  readonly assumptions: readonly string[];
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** The profile of the current versions under the given budgets. */
export function currentFragmentProfile(atoms: AtomLimits = DEFAULT_ATOM_LIMITS, partitions: PartitionLimits = DEFAULT_PARTITION_LIMITS): FragmentProfile {
  const domains = Object.fromEntries((Object.keys(INTERVAL_DOMAIN) as IntervalFamily[]).sort().map((f) => [f, [INTERVAL_DOMAIN[f][0].toString(), INTERVAL_DOMAIN[f][1].toString()]])) as Record<IntervalFamily, [string, string]>;
  return deepFreeze({
    schema: FRAGMENT_PROFILE_SCHEMA,
    versions: { atoms: ATOM_EXTRACTION_VERSION, algebra: FRAGMENT_ALGEBRA_VERSION, partitions: PARTITION_VERSION, residual: RESIDUAL_VERSION, environmentPartition: ENVIRONMENT_PARTITION_VERSION },
    limits: { atoms: { ...atoms }, partitions: { ...partitions } },
    budgets: { automatonStates: AUTOMATON_STATE_BUDGET, keyAutomatonStates: KEY_AUTOMATON_STATE_BUDGET, elementCells: MAX_ELEMENT_CELLS, setSize: MAX_SET_SIZE },
    domains,
    numericScale: NUMERIC_SCALE.toString(),
    assumptions: [...FRAGMENT_ASSUMPTIONS],
  });
}

/** The digest of the profile of the current versions under the default budgets. */
export function currentFragmentProfileDigest(): string {
  const d = canonicalDigest(currentFragmentProfile());
  if (!d.ok) throw new Error(`fragment profile not canonical: ${d.error}`);
  return d.value;
}
