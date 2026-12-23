// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of a supplied history (M4c; MC8a): the engine makes the
 * claim about a history that is verified now, and what is returned is what
 * the verifier rebuilt over the same inputs. Reads only.
 */
import { classifyHistory, prepareGroupSources, type ClassifyHistoryResult } from '../validation/index.js';
import { contextOf, exposeOpened, openHistory, type ExposeHistoryResult, type OpenedHistory, type SuppliedHistoryRequests } from './history-exposure.js';

/** The claim of the engine about an opened history; not an outcome. */
export async function classifyOpened(o: OpenedHistory, p: SuppliedHistoryRequests): Promise<ClassifyHistoryResult> {
  const groups = p.groupEvidence === undefined ? undefined : prepareGroupSources(p.groupEvidence, o.snapshot);
  if (groups?.ok === false) return groups;
  return classifyHistory({ ...contextOf(o), requests: p.requests, documents: p.documents, groups: groups?.value, store: p.store, evaluator: p.evaluator, ...(p.limits === undefined ? {} : { limits: p.limits }) });
}

/** Classifies the supplied requests of a stored, verified history and exposes what the verifier rebuilt. */
export async function classifySuppliedHistory(p: SuppliedHistoryRequests): Promise<ExposeHistoryResult> {
  const o = await openHistory(p);
  if (!o.ok) return o;
  const c = await classifyOpened(o.value, p);
  return c.ok ? exposeOpened(c.value, o.value, p) : c;
}
