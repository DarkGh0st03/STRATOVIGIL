// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of one supplied request (M4c; MC8a): the engine makes
 * the claim, and what is returned is what `exposeClassification` verified
 * over the same inputs.
 */
import { classifyRequest, prepareGroupSources } from '../validation/index.js';
import { exposeClassification, type ExposeResult, type SuppliedRequestInput } from './request-exposure.js';

/** Classifies one supplied request and exposes what the verifier rebuilt. */
export async function classifySuppliedRequest(input: SuppliedRequestInput): Promise<ExposeResult> {
  const groups = input.groupEvidence === undefined ? undefined : prepareGroupSources(input.groupEvidence, input.snapshot);
  if (groups?.ok === false) return groups;
  const c = await classifyRequest({ ...input, groups: groups?.value });
  return c.ok ? exposeClassification(c.value, input) : c;
}
