// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of a supplied history (M4c; MC8a): the engine makes the
 * claim about a history that is verified now, and what is returned is what
 * the verifier rebuilt over the same inputs. Reads only.
 */
import { classifyHistory, prepareGroupSources } from '../validation/index.js';
import { contextOf, exposeOpened, openHistory, type ExposeHistoryResult, type SuppliedHistoryRequests } from './history-exposure.js';

/** Classifies the supplied requests of a stored, verified history and exposes what the verifier rebuilt. */
export async function classifySuppliedHistory(p: SuppliedHistoryRequests): Promise<ExposeHistoryResult> {
  const o = await openHistory(p);
  if (!o.ok) return o;
  const groups = p.groupEvidence === undefined ? undefined : prepareGroupSources(p.groupEvidence, o.value.snapshot);
  if (groups?.ok === false) return groups;
  const c = await classifyHistory({ ...contextOf(o.value), requests: p.requests, documents: p.documents, groups: groups?.value, store: p.store, evaluator: p.evaluator, ...(p.limits === undefined ? {} : { limits: p.limits }) });
  return c.ok ? exposeOpened(c.value, o.value, p) : c;
}
