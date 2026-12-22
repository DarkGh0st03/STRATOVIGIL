// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The contract of the semantic profile of condition fragments (M4b): the
 * versions, budgets, interval domains, numeric scale and assumptions under
 * which atoms, fragments and partitions are computed. The profile and its
 * digest are produced in `validation/fragment-profile.ts`; this contract only
 * says which documents are profiles. Of the run manifests only that
 * of a condition run names one (`condition-run.ts`).
 */
import { z } from 'zod';

/** The first version, readable and never written any more. */
export const FRAGMENT_PROFILE_SCHEMA_V1 = 'stratovigil.fragment-profile/v0.1';
export const FRAGMENT_PROFILE_SCHEMA = 'stratovigil.fragment-profile/v0.2';
export const CONDITION_RESULT_BINDING_SCHEMA = 'stratovigil.condition-result-binding/v0.1';

const budget = z.number().int().min(1).max(1_000_000);
const version = z.string().min(1).max(32);
const sha256 = z.string().regex(/^[0-9a-f]{64}$/u);
const point = z.string().regex(/^-?(0|[1-9][0-9]*)$/u);
const interval = z.tuple([point, point]);
/** A profile document of version 0.1: every field required, nothing else allowed. */
export const FragmentProfileDocumentV1 = z.strictObject({
  schema: z.literal(FRAGMENT_PROFILE_SCHEMA_V1),
  versions: z.strictObject({ atoms: version, algebra: version, partitions: version }),
  limits: z.strictObject({
    atoms: z.strictObject({ maxStatements: budget, maxAtoms: budget, maxValuesPerAtom: budget }),
    partitions: z.strictObject({ maxAtomsPerKey: budget, maxRegionsPerKey: budget, maxKeys: budget }),
  }),
  domains: z.strictObject({ numeric: interval, date: interval, bool: interval, ip: interval }),
  numericScale: point,
  assumptions: z.array(z.string().min(1).max(256)).min(1).max(64),
});

/** Version 0.2 adds the versions of residuals and environment partitions, and the budgets that are not limits a caller sets. */
export const FragmentProfileDocument = FragmentProfileDocumentV1.extend({
  schema: z.literal(FRAGMENT_PROFILE_SCHEMA),
  versions: z.strictObject({ atoms: version, algebra: version, partitions: version, residual: version, environmentPartition: version }),
  budgets: z.strictObject({ automatonStates: budget, keyAutomatonStates: budget, elementCells: budget, setSize: budget }),
});

/** Which result was computed under which profile. No label, expectation or score. */
export const ConditionResultBinding = z.strictObject({
  schema: z.literal(CONDITION_RESULT_BINDING_SCHEMA),
  resultId: z.string().min(1).max(256),
  kind: z.enum(['partition', 'residual', 'environment-partition']),
  resultDigest: sha256,
  profile: z.strictObject({ schema: z.enum([FRAGMENT_PROFILE_SCHEMA_V1, FRAGMENT_PROFILE_SCHEMA]), digest: sha256 }),
  environmentDigest: z.union([sha256, z.null()]),
});
export type ConditionResultBinding = z.infer<typeof ConditionResultBinding>;
