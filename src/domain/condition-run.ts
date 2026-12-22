// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Contracts of a condition run (M4b; ST11, partial): the run that computes
 * conditions by fragments over a verified environment, and the only one whose
 * manifest names a semantic profile. The manifests of `ingest`, `validate`
 * and `verify` are other schemas and are unchanged: those runs compute
 * nothing by fragments.
 *
 * The profile is in the semantic part, by schema and digest, and whole in the
 * configuration, so a change of any version, budget, domain or assumption is
 * a change of the semantic digest of the run. The outcome speaks of
 * completeness, never of authorization.
 */
import { z } from 'zod';
import { FRAGMENT_PROFILE_SCHEMA, FRAGMENT_PROFILE_SCHEMA_V1, FragmentProfileDocument, FragmentProfileDocumentV1 } from './fragment-profile.js';
import { NameValue, Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { RunExecution } from './run-execution.js';
import { VariableSubject } from './variable-environment.js';

export const CONDITION_RUN_MANIFEST_SCHEMA = 'stratovigil.condition-run-manifest/v0.1';
export const CONDITION_RUN_CONFIG_SCHEMA = 'stratovigil.condition-run-config/v0.1';
export const CONDITION_RESULT_SCHEMA = 'stratovigil.condition-result/v0.1';

/** Bounds of a condition run. */
export const CONDITION_RUN_LIMITS = Object.freeze({ maxPolicies: 64, maxKeys: 64 });

const ProfileName = z.strictObject({ schema: z.enum([FRAGMENT_PROFILE_SCHEMA_V1, FRAGMENT_PROFILE_SCHEMA]), digest: Sha256Hex });
const key = z.string().min(1).max(256);

export const ConditionRunConfiguration = z.strictObject({
  schema: z.literal(CONDITION_RUN_CONFIG_SCHEMA),
  /** The request of the environment the conditions are read at. */
  request: z.string().min(1).max(256),
  /** Which subject of the environment each condition key stands for: lowercased, sorted by key. */
  keys: z.array(z.union([z.strictObject({ key, valued: z.literal('single'), subject: VariableSubject }), z.strictObject({ key, valued: z.literal('multi') })])).max(CONDITION_RUN_LIMITS.maxKeys),
  allowUnavailableDocuments: z.boolean(),
  versions: z.array(NameValue),
  profile: z.union([FragmentProfileDocument, FragmentProfileDocumentV1]),
  profileDigest: Sha256Hex,
});

/** The stored result. Only what a reader needs to check a binding is described here; the rest is compared by bytes. */
export const ConditionResultDocument = z.strictObject({
  schema: z.literal(CONDITION_RESULT_SCHEMA),
  partition: z.looseObject({ binding: z.looseObject({ profileDigest: Sha256Hex }) }),
});

const output = <R extends string>(role: R) => z.strictObject({ role: z.literal(role), ref: CanonicalRef });

export const ConditionRunSemantic = z.strictObject({
  command: z.literal('conditions'),
  inputs: z.tuple([output('environment-derivation')], output('policy')),
  configuration: CanonicalRef,
  semanticConfigDigest: Sha256Hex,
  versions: z.array(NameValue),
  profile: ProfileName,
  outputs: z.tuple([output('semantic-profile'), output('condition-result'), output('result-binding')]),
  outcome: z.enum(['complete', 'incomplete']),
});

export const ConditionRunManifest = z.strictObject({
  schema: z.literal(CONDITION_RUN_MANIFEST_SCHEMA),
  semantic: ConditionRunSemantic,
  semanticDigest: Sha256Hex,
  execution: RunExecution,
});

export type ConditionRunConfiguration = z.infer<typeof ConditionRunConfiguration>;
export type ConditionRunSemantic = z.infer<typeof ConditionRunSemantic>;
export type ConditionRunManifest = z.infer<typeof ConditionRunManifest>;
