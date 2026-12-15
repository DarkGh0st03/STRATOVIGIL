// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Primitive schemas shared by the information model (M1a).
 *
 * Every artefact schema is a strict object: unknown members (including
 * `__proto__` and `constructor`) are rejected, never stripped. Fields are
 * required; "not applicable" and "unknown" are explicit values, so a missing
 * member is always an input error and never silently means empty or absent.
 * `z.record` is not used anywhere: name/value lists are arrays of pairs, so
 * no key is ever dropped or merged.
 */
import { z } from 'zod';

export const Sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, 'expected a lowercase SHA-256 hex digest');

/** Short identifiers chosen by fixture authors (observation, source, candidate ids). */
export const LocalId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, 'invalid identifier');

export const Partition = z.enum(['aws', 'aws-cn', 'aws-us-gov']);
export const AccountId = z.string().regex(/^[0-9]{12}$/, 'expected a 12-digit account id');
export const Region = z.string().regex(/^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]$/, 'invalid region');
export const OrganizationId = z.string().regex(/^o-[a-z0-9]{10,32}$/, 'invalid organization id');
export const RootId = z.string().regex(/^r-[0-9a-z]{4,32}$/, 'invalid root id');
export const OuId = z.string().regex(/^ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}$/, 'invalid OU id');
export const OrgPolicyId = z
  .string()
  .regex(/^p-[0-9a-zA-Z_]{8,128}$/, 'invalid Organizations policy id');
/** IAM unique ids (AIDA user, AROA role, ANPA/ANPA managed policy, ...). Shape only. */
export const IamUniqueId = z.string().regex(/^[A-Z0-9]{16,128}$/, 'invalid IAM unique id');

/**
 * ARN syntax only: `arn:partition:service:region:account:resource`. This
 * checks the shape needed for scoping, not service-specific resource grammar.
 */
export const Arn = z
  .string()
  .max(2048)
  .regex(
    /^arn:(aws|aws-cn|aws-us-gov):[a-z0-9-]{1,64}:([a-z0-9-]{0,32}):([0-9]{12}|aws|):[\x21-\x7e]{1,1900}$/,
    'malformed ARN',
  );

/** RFC 3339 UTC timestamp with seconds and optional milliseconds, e.g. 2026-12-01T00:00:00Z. */
export const Timestamp = z
  .string()
  .regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$/, 'expected an RFC 3339 UTC timestamp')
  .refine((text) => {
    const ms = Date.parse(text);
    if (Number.isNaN(ms)) return false;
    // Reject dates that Date.parse normalises (e.g. 2026-02-30).
    return new Date(ms).toISOString().slice(0, 19) === text.slice(0, 19);
  }, 'timestamp is not a valid calendar instant');

/** A time that may be unknown. Unknown is explicit and never treated as fresh. */
export const TimeOrUnknown = z.union([Timestamp, z.literal('unknown')]);

export const NameValue = z.strictObject({
  name: z.string().min(1).max(256),
  value: z.string().max(4096),
});

/** JSON scalar carried as evidence (attribute values). Containers are not allowed here. */
export const JsonScalar = z.union([z.string().max(65_536), z.number(), z.boolean(), z.null()]);

export type Sha256Hex = z.infer<typeof Sha256Hex>;
export type Timestamp = z.infer<typeof Timestamp>;
export type TimeOrUnknown = z.infer<typeof TimeOrUnknown>;
export type NameValue = z.infer<typeof NameValue>;
export type JsonScalar = z.infer<typeof JsonScalar>;
export type Partition = z.infer<typeof Partition>;
