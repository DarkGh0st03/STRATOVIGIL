// SPDX-License-Identifier: AGPL-3.0-or-later
/** The JSON form of a report (M5; FR38, ST11, SEC03): the view with its digest in canonical form, with what cannot be seen written as escapes. */
import { REPORT_SCHEMA, Report, type ResultView } from '../domain/index.js';
import { canonicalDigest, canonicalize, visibleJson } from '../foundation/index.js';

/** Version of every renderer of this module. It changes with what a report says or how it is written. */
export const REPORT_RENDERER_VERSION = '0.1.0';

export function renderJson(view: ResultView): Uint8Array {
  const digest = canonicalDigest(view);
  if (!digest.ok) throw new Error(digest.error);
  const json = canonicalize(Report.parse({ schema: REPORT_SCHEMA, renderer: REPORT_RENDERER_VERSION, viewDigest: digest.value, view }));
  if (!json.ok) throw new Error(json.error);
  return new TextEncoder().encode(visibleJson(json.value));
}
