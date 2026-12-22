// SPDX-License-Identifier: AGPL-3.0-or-later
/** Volatile metadata of a run (times, durations, resource use), outside every semantic digest. */
import { z } from 'zod';

export const RunExecution = z.strictObject({
  startedAt: z.string(),
  finishedAt: z.string(),
  durationMs: z.number().min(0),
  node: z.string(),
  platform: z.string(),
  peakRssBytes: z.number().int().min(0),
});

export type RunExecution = z.infer<typeof RunExecution>;
