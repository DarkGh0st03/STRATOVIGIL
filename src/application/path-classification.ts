// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of a declared candidate path of several steps (M4d): the
 * engine classifies the supplied history and binds the candidate to it, and
 * what is returned is what `path-exposure.ts` verified. The caller supplies
 * the candidate, the history and every request. Reads only.
 */
import { bindPath } from '../validation/index.js';
import { classifyOpened } from './history-classification.js';
import { openHistory } from './history-exposure.js';
import { exposeOpenedPath, type ExposePathResult, type SuppliedPath } from './path-exposure.js';

export async function classifySuppliedPath(p: SuppliedPath): Promise<ExposePathResult> {
  const o = await openHistory(p);
  if (!o.ok) return o;
  const { history, snapshot } = o.value;
  const bound = bindPath({ candidate: p.candidate, history: history.history, suppliedHistory: history.record.suppliedHistory, startOverlay: history.record.context.startOverlay, snapshot, requests: p.requests, documents: p.documents });
  if (!bound.ok) return bound;
  const c = await classifyOpened(o.value, p);
  return c.ok ? exposeOpenedPath(bound.value, c.value, o.value, p) : c;
}
