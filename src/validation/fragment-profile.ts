// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The semantic profile of atoms, fragments and partitions (M4b).
 *
 * A profile names everything that changes what an extraction, a fragment or
 * a partition means: the versions of the three components, their budgets,
 * the domains of the interval families, the numeric scale and the semantic
 * assumptions. Its digest is the RFC 8785 SHA-256 of the profile; changing
 * any domain, budget, version or assumption changes the digest.
 *
 * Version 0.2 names more than 0.1 did: residuals, environment partitions and
 * the fixed budgets. A stored 0.1 profile is still read and checked under its
 * own schema; it is never converted and never current.
 *
 * The manifests and configurations of ingest and path runs do not name a
 * profile, because those runs compute nothing by fragments; a condition run
 * (`application/condition-run.ts`) names it in its manifest.
 * A profile that does not parse, or whose digest is not the one expected, is
 * `invalid`; nothing is computed under it.
 */
import { FRAGMENT_PROFILE_SCHEMA, FRAGMENT_PROFILE_SCHEMA_V1, FragmentProfileDocument, FragmentProfileDocumentV1 } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { ATOM_EXTRACTION_VERSION, DEFAULT_ATOM_LIMITS, type AtomLimits } from './atoms.js';
import { ENVIRONMENT_PARTITION_VERSION, RESIDUAL_VERSION } from './condition-versions.js';
import { DOMAIN, FRAGMENT_ALGEBRA_VERSION, type IntervalFamily } from './fragment-algebra.js';
import { MAX_ELEMENT_CELLS, MAX_SET_SIZE } from './multivalued.js';
import { DEFAULT_PARTITION_LIMITS, KEY_AUTOMATON_STATE_BUDGET, PARTITION_VERSION, type PartitionLimits } from './partitions.js';
import { AUTOMATON_STATE_BUDGET } from './string-automata.js';

export { FRAGMENT_PROFILE_SCHEMA };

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
  'automata: at most 4096 states per construction and 8192 kept while one key is split; past either the key is incomplete',
  'set operators: ForAnyValue some value (false on absent and empty), ForAllValues every value (true on absent and empty), negated operators per value',
  'multivalued keys: declared by the caller; absent, empty and sets of values distinct; at most 10 cells of values and 256 values of a known set',
  'unsupported: set operators with IfExists or on a key not declared multivalued, plain operators on a multivalued key, Null where the empty set is possible',
  'unsupported: IgnoreCase, Binary, policy variables, NotIpAddress without IfExists or set operator',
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

/** A stored profile of version 0.1. */
export type FragmentProfileV1 = Omit<FragmentProfile, 'schema' | 'versions' | 'budgets'> & { readonly schema: typeof FRAGMENT_PROFILE_SCHEMA_V1; readonly versions: Pick<FragmentProfile['versions'], 'atoms' | 'algebra' | 'partitions'> };
export type AnyFragmentProfile = FragmentProfile | FragmentProfileV1;

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** The profile of the current versions under the given budgets. */
export function fragmentProfile(atoms: AtomLimits = DEFAULT_ATOM_LIMITS, partitions: PartitionLimits = DEFAULT_PARTITION_LIMITS): FragmentProfile {
  const domains = Object.fromEntries((Object.keys(DOMAIN) as IntervalFamily[]).sort().map((f) => [f, [DOMAIN[f][0].toString(), DOMAIN[f][1].toString()]])) as Record<IntervalFamily, [string, string]>;
  return deepFreeze({
    schema: FRAGMENT_PROFILE_SCHEMA,
    versions: { atoms: ATOM_EXTRACTION_VERSION, algebra: FRAGMENT_ALGEBRA_VERSION, partitions: PARTITION_VERSION, residual: RESIDUAL_VERSION, environmentPartition: ENVIRONMENT_PARTITION_VERSION },
    limits: { atoms: { ...atoms }, partitions: { ...partitions } },
    budgets: { automatonStates: AUTOMATON_STATE_BUDGET, keyAutomatonStates: KEY_AUTOMATON_STATE_BUDGET, elementCells: MAX_ELEMENT_CELLS, setSize: MAX_SET_SIZE },
    domains,
    numericScale: (10n ** 30n).toString(),
    assumptions: [...FRAGMENT_ASSUMPTIONS],
  });
}

/** The digest of a profile. */
export function fragmentProfileDigest(profile: AnyFragmentProfile): string {
  const d = canonicalDigest(profile);
  if (!d.ok) throw new Error(`fragment profile not canonical: ${d.error}`);
  return d.value;
}

export type ProfileCheck =
  | { readonly status: 'valid'; readonly profile: AnyFragmentProfile; readonly digest: string }
  /** A profile of this family with a schema this version does not know: not malformed, not read. */
  | { readonly status: 'unsupported-version'; readonly schema: string }
  | { readonly status: 'invalid'; readonly reason: 'malformed' | 'digest-mismatch'; readonly digest: string | null };

/**
 * Checks a supplied profile against the digest it is expected to have. The
 * digest is recomputed from the profile; a declared digest is never trusted.
 * With null the profile is read and its digest returned, compared with none.
 */
export function checkFragmentProfile(value: unknown, expectedDigest: string | null): ProfileCheck {
  const schema = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['schema'] : undefined;
  const family = FRAGMENT_PROFILE_SCHEMA.slice(0, FRAGMENT_PROFILE_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema.startsWith(family) && schema !== FRAGMENT_PROFILE_SCHEMA && schema !== FRAGMENT_PROFILE_SCHEMA_V1) return deepFreeze({ status: 'unsupported-version', schema: schema.slice(0, 80) });
  const parsed = (schema === FRAGMENT_PROFILE_SCHEMA_V1 ? FragmentProfileDocumentV1 : FragmentProfileDocument).safeParse(value);
  if (!parsed.success) return deepFreeze({ status: 'invalid', reason: 'malformed', digest: null });
  const profile = deepFreeze(parsed.data as AnyFragmentProfile);
  const digest = fragmentProfileDigest(profile);
  return expectedDigest === null || digest === expectedDigest ? deepFreeze({ status: 'valid', profile, digest }) : deepFreeze({ status: 'invalid', reason: 'digest-mismatch', digest });
}

/** Whether a profile is the one of the current versions (same digest as `fragmentProfile` under its own budgets). */
export function isCurrentProfile(profile: AnyFragmentProfile): boolean {
  return fragmentProfileDigest(profile) === fragmentProfileDigest(fragmentProfile(profile.limits.atoms, profile.limits.partitions));
}
