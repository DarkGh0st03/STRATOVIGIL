// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The JSON form of a report (M5; FR38, NFR03, ST11): the view, its digest and
 * the version of the renderer, in canonical form. It holds no time of its own
 * making, so equal inputs give equal bytes.
 */
import { z } from 'zod';
import { Sha256Hex } from './primitives.js';
import { ResultView } from './result-view.js';

export const REPORT_SCHEMA = 'stratovigil.report/v0.1';

export const Report = z.strictObject({
  schema: z.literal(REPORT_SCHEMA),
  renderer: z.string().max(32),
  /** RFC 8785 digest of `view`. */
  viewDigest: Sha256Hex,
  view: ResultView,
});
export type Report = z.infer<typeof Report>;
