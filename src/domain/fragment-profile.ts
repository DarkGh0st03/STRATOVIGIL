// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The contract of the semantic profile of condition fragments (M4b): the
 * versions, budgets, interval domains, numeric scale and assumptions under
 * which atoms, fragments and partitions are computed. The profile and its
 * digest are produced in `validation/fragment-profile.ts`; this contract only
 * says which documents are profiles. Separate from every existing manifest.
 */
import { z } from 'zod';

export const FRAGMENT_PROFILE_SCHEMA = 'stratovigil.fragment-profile/v0.1';

const budget = z.number().int().min(1).max(1_000_000);
const point = z.string().regex(/^-?(0|[1-9][0-9]*)$/u);
const interval = z.tuple([point, point]);
/** A profile document: every field required, nothing else allowed. */
export const FragmentProfileDocument = z.strictObject({
  schema: z.literal(FRAGMENT_PROFILE_SCHEMA),
  versions: z.strictObject({ atoms: z.string().min(1).max(32), algebra: z.string().min(1).max(32), partitions: z.string().min(1).max(32) }),
  limits: z.strictObject({
    atoms: z.strictObject({ maxStatements: budget, maxAtoms: budget, maxValuesPerAtom: budget }),
    partitions: z.strictObject({ maxAtomsPerKey: budget, maxRegionsPerKey: budget, maxKeys: budget }),
  }),
  domains: z.strictObject({ numeric: interval, date: interval, bool: interval, ip: interval }),
  numericScale: point,
  assumptions: z.array(z.string().min(1).max(256)).min(1).max(64),
});
