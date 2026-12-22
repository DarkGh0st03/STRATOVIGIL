// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Binding of a condition result to the semantic profile it was computed
 * under (M4b; ST11, partial).
 *
 * A record names a result by its digest, the profile by schema and digest
 * and, for a partition of an environment, the environment binding. The check
 * recomputes every digest from what is supplied and lists what differs; a
 * digest in the record is only compared.
 *
 * Its outcomes are about identity, never about a policy: an unsupported
 * condition or an undetermined residual is a result, bound like any other. A
 * record holds no label, expectation or score. A condition run publishes one
 * (`application/condition-run.ts`).
 */
import { CONDITION_RESULT_BINDING_SCHEMA, ConditionResultBinding } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { checkFragmentProfile, isCurrentProfile } from './fragment-profile.js';

export { CONDITION_RESULT_BINDING_SCHEMA };

export interface BoundParts {
  /** The profile document the result was computed under, of any known version. */
  readonly profile: unknown;
  /** The result, as a canonicalizable value. */
  readonly result: unknown;
  /** The binding record of the environment, or null. */
  readonly environment: unknown;
}

export type BindingComponent = 'profile' | 'profile-schema' | 'result' | 'environment';

export type ConditionBindingCheck =
  /** `current`: the profile is the one of this version; otherwise the result compares only with results of its own profile. */
  | { readonly status: 'bound'; readonly current: boolean }
  | { readonly status: 'mismatch'; readonly components: readonly BindingComponent[] }
  | { readonly status: 'unsupported-version'; readonly of: 'record' | 'profile' }
  | { readonly status: 'malformed'; readonly of: 'record' | 'profile' | 'result' | 'environment' };

const digestOf = (value: unknown): string | null => {
  const d = canonicalDigest(value);
  return d.ok ? d.value : null;
};

/** The record of a result, or what is malformed. */
export function bindConditionResult(id: string, kind: ConditionResultBinding['kind'], parts: BoundParts): { readonly ok: true; readonly record: ConditionResultBinding } | { readonly ok: false; readonly of: 'record' | 'profile' | 'result' | 'environment' } {
  const profile = checkFragmentProfile(parts.profile, null);
  if (profile.status !== 'valid') return { ok: false, of: 'profile' };
  const resultDigest = digestOf(parts.result);
  if (resultDigest === null) return { ok: false, of: 'result' };
  const environmentDigest = parts.environment === null ? null : digestOf(parts.environment);
  if (parts.environment !== null && environmentDigest === null) return { ok: false, of: 'environment' };
  const record = ConditionResultBinding.safeParse({ schema: CONDITION_RESULT_BINDING_SCHEMA, resultId: id, kind, resultDigest, profile: { schema: profile.profile.schema, digest: profile.digest }, environmentDigest });
  return record.success ? { ok: true, record: Object.freeze(record.data) } : { ok: false, of: 'record' };
}

/** Checks a record against the parts it names. */
export function checkConditionBinding(record: unknown, parts: BoundParts): ConditionBindingCheck {
  const family = CONDITION_RESULT_BINDING_SCHEMA.slice(0, CONDITION_RESULT_BINDING_SCHEMA.lastIndexOf('/') + 1);
  const schema = typeof record === 'object' && record !== null ? (record as Record<string, unknown>)['schema'] : undefined;
  if (typeof schema === 'string' && schema.startsWith(family) && schema !== CONDITION_RESULT_BINDING_SCHEMA) return { status: 'unsupported-version', of: 'record' };
  const parsed = ConditionResultBinding.safeParse(record);
  if (!parsed.success) return { status: 'malformed', of: 'record' };
  const r = parsed.data;
  const profile = checkFragmentProfile(parts.profile, null);
  if (profile.status === 'unsupported-version') return { status: 'unsupported-version', of: 'profile' };
  if (profile.status !== 'valid') return { status: 'malformed', of: 'profile' };
  const resultDigest = digestOf(parts.result);
  if (resultDigest === null) return { status: 'malformed', of: 'result' };
  const environmentDigest = parts.environment === null ? null : digestOf(parts.environment);
  if (parts.environment !== null && environmentDigest === null) return { status: 'malformed', of: 'environment' };
  const components: BindingComponent[] = [];
  if (r.profile.digest !== profile.digest) components.push('profile');
  if (r.profile.schema !== profile.profile.schema) components.push('profile-schema');
  if (r.resultDigest !== resultDigest) components.push('result');
  if (r.environmentDigest !== environmentDigest) components.push('environment');
  return components.length > 0 ? { status: 'mismatch', components } : { status: 'bound', current: isCurrentProfile(profile.profile) };
}
