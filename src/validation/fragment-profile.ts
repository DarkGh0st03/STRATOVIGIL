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
 * The profile is separate from every existing manifest and configuration:
 * nothing that exists records or checks it, and no existing digest changes.
 * A profile that does not parse, or whose digest is not the one expected, is
 * `invalid`; nothing is computed under it.
 */
import { FRAGMENT_PROFILE_SCHEMA, FragmentProfileDocument } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { ATOM_EXTRACTION_VERSION, DEFAULT_ATOM_LIMITS, type AtomLimits } from './atoms.js';
import { DOMAIN, FRAGMENT_ALGEBRA_VERSION, type IntervalFamily } from './fragment-algebra.js';
import { DEFAULT_PARTITION_LIMITS, PARTITION_VERSION, type PartitionLimits } from './partitions.js';

export { FRAGMENT_PROFILE_SCHEMA };

/**
 * The semantic choices of the current versions, as identifiers. Each one is
 * stated in the public model; a change of any of them is a change of meaning.
 */
export const FRAGMENT_ASSUMPTIONS: readonly string[] = Object.freeze([
  'absent-key: false, except negated operators (true) and IfExists (true)',
  'null: true means absent, false means present',
  'bool: values true and false only',
  'date: ISO 8601 only, compared in epoch milliseconds; epoch values unsupported',
  'ip: CIDR v4 and v6; an address without a prefix is one host',
  'numeric: decimals of at most 31 integer and 30 fractional digits, exact',
  'patterns: wildcards in Like and Arn operators unsupported; without wildcards an exact match',
  'unsupported: set operators, IgnoreCase, Binary, policy variables, NotIpAddress without IfExists',
]);

export interface FragmentProfile {
  readonly schema: typeof FRAGMENT_PROFILE_SCHEMA;
  readonly versions: { readonly atoms: string; readonly algebra: string; readonly partitions: string };
  readonly limits: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits };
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
export function fragmentProfile(atoms: AtomLimits = DEFAULT_ATOM_LIMITS, partitions: PartitionLimits = DEFAULT_PARTITION_LIMITS): FragmentProfile {
  const domains = Object.fromEntries((Object.keys(DOMAIN) as IntervalFamily[]).sort().map((f) => [f, [DOMAIN[f][0].toString(), DOMAIN[f][1].toString()]])) as Record<IntervalFamily, [string, string]>;
  return deepFreeze({
    schema: FRAGMENT_PROFILE_SCHEMA,
    versions: { atoms: ATOM_EXTRACTION_VERSION, algebra: FRAGMENT_ALGEBRA_VERSION, partitions: PARTITION_VERSION },
    limits: { atoms: { ...atoms }, partitions: { ...partitions } },
    domains,
    numericScale: (10n ** 30n).toString(),
    assumptions: [...FRAGMENT_ASSUMPTIONS],
  });
}

/** The digest of a profile. */
export function fragmentProfileDigest(profile: FragmentProfile): string {
  const d = canonicalDigest(profile);
  if (!d.ok) throw new Error(`fragment profile not canonical: ${d.error}`);
  return d.value;
}

export type ProfileCheck = { readonly status: 'valid'; readonly profile: FragmentProfile; readonly digest: string } | { readonly status: 'invalid'; readonly reason: 'malformed' | 'digest-mismatch'; readonly digest: string | null };

/**
 * Checks a supplied profile against the digest it is expected to have. The
 * digest is recomputed from the profile; a declared digest is never trusted.
 */
export function checkFragmentProfile(value: unknown, expectedDigest: string): ProfileCheck {
  const parsed = FragmentProfileDocument.safeParse(value);
  if (!parsed.success) return deepFreeze({ status: 'invalid', reason: 'malformed', digest: null });
  const profile = deepFreeze(parsed.data as FragmentProfile);
  const digest = fragmentProfileDigest(profile);
  return digest === expectedDigest ? deepFreeze({ status: 'valid', profile, digest }) : deepFreeze({ status: 'invalid', reason: 'digest-mismatch', digest });
}

/** Whether a profile is the one of the current versions (same digest as `fragmentProfile` under its own budgets). */
export function isCurrentProfile(profile: FragmentProfile): boolean {
  return fragmentProfileDigest(profile) === fragmentProfileDigest(fragmentProfile(profile.limits.atoms, profile.limits.partitions));
}
