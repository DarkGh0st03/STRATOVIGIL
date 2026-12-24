// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a confined command says it used (M7b; FR35): one last line on the error
 * stream of the process, only inside the profile, which the wrapper takes out
 * and puts in the confinement record. It is the word of the measured program,
 * counted by the kernel for the whole process with its threads.
 */
import { ReportedResources } from '../domain/index.js';

const PREFIX = 'stratovigil.resources/v0.1 ';
const LINE = new RegExp(`(?:^|\\n)${PREFIX.replaceAll('.', '\\.')}([^\\n]{1,512})\\n$`, 'u');

/** The line of a process that is about to end; null outside the profile. */
export function resourcesLine(environment: NodeJS.ProcessEnv, usage: Pick<NodeJS.ResourceUsage, 'userCPUTime' | 'systemCPUTime' | 'maxRSS'>): string | null {
  if ((environment['STRATOVIGIL_PROFILE'] ?? '') === '') return null;
  // Node gives the largest resident set in KiB.
  return `${PREFIX}${JSON.stringify({ userMicros: usage.userCPUTime, systemMicros: usage.systemCPUTime, maxRssBytes: usage.maxRSS * 1024 })}\n`;
}

/** The error stream without the line, and what the line said; null when there is none or it does not say it properly. */
export function takeResources(stderr: string): { readonly text: string; readonly resources: ReportedResources | null } {
  const found = LINE.exec(stderr);
  if (found === null) return { text: stderr, resources: null };
  const text = stderr.slice(0, found.index + (found[0].startsWith('\n') ? 1 : 0));
  let value: unknown;
  try {
    value = JSON.parse(found[1] ?? '');
  } catch {
    return { text, resources: null };
  }
  const parsed = ReportedResources.safeParse(typeof value === 'object' && value !== null ? { ...value, source: 'reported by the process' } : null);
  return { text, resources: parsed.success ? parsed.data : null };
}
