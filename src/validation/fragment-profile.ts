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
 * `invalid`; nothing is computed under it. The profile of the current versions
 * and the constants it names are data of the domain (`condition-semantics.ts`).
 */
import { FRAGMENT_ASSUMPTIONS, FRAGMENT_PROFILE_SCHEMA, FRAGMENT_PROFILE_SCHEMA_V1, FragmentProfileDocument, FragmentProfileDocumentV1, currentFragmentProfile as fragmentProfile, type FragmentProfile } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';

export { FRAGMENT_ASSUMPTIONS, FRAGMENT_PROFILE_SCHEMA, fragmentProfile, type FragmentProfile };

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
