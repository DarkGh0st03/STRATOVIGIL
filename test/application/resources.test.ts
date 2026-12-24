// SPDX-License-Identifier: AGPL-3.0-or-later
/** What a confined command reports about what it used (M7b, FR35). */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { describe, expect, it } from 'vitest';
import { resourcesLine, takeResources } from '../../src/application/resources.js';
import { ROOT, requireBuild } from './m3-world.js';

const USAGE = { userCPUTime: 1200, systemCPUTime: 30, maxRSS: 2 };
const INSIDE = { STRATOVIGIL_PROFILE: 'p/v1' };
const LINE = resourcesLine(INSIDE, USAGE) ?? '';
const RESOURCES = { source: 'reported by the process', userMicros: 1200, systemMicros: 30, maxRssBytes: 2048 };

describe('the line of a process', () => {
  it('is written inside the profile only', () => {
    expect(LINE).toBe('stratovigil.resources/v0.1 {"userMicros":1200,"systemMicros":30,"maxRssBytes":2048}\n');
    for (const environment of [{}, { STRATOVIGIL_PROFILE: '' }, { STRATOVIGIL_IMAGE: 'x' }]) expect(resourcesLine(environment, USAGE)).toBeNull();
  });

  it('is taken out of the error stream, and nothing else is', () => {
    expect(takeResources(LINE)).toEqual({ text: '', resources: RESOURCES });
    expect(takeResources(`{"a":1}\n${LINE}`)).toEqual({ text: '{"a":1}\n', resources: RESOURCES });
    expect(takeResources(`${LINE}${LINE}`)).toEqual({ text: LINE, resources: RESOURCES });
    for (const text of ['', 'x\n', `${LINE}x\n`, `x${LINE}`, LINE.trimEnd(), LINE.replace('v0.1', 'v0x1'), LINE.replace('v0.1', 'v0.2')]) expect([text, takeResources(text)]).toEqual([text, { text, resources: null }]);
  });

  it('says nothing when it is not as it should be', () => {
    const with_ = (json: string): unknown => takeResources(`x\nstratovigil.resources/v0.1 ${json}\n`);
    for (const json of ['{', 'null', '1', '{}', '{"userMicros":1,"systemMicros":1}', '{"userMicros":-1,"systemMicros":1,"maxRssBytes":1}', '{"userMicros":1.5,"systemMicros":1,"maxRssBytes":1}', '{"userMicros":1,"systemMicros":1,"maxRssBytes":1,"more":1}']) expect([json, with_(json)]).toEqual([json, { text: 'x\n', resources: null }]);
  });

  it('comes last from the built program, whatever the command, and leaves its answer as it is', () => {
    requireBuild();
    const run = (args: readonly string[], environment: Readonly<Record<string, string>>): { status: number | null; stdout: string; stderr: string } => spawnSync(process.execPath, [path.join(ROOT, 'dist', 'application', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, STRATOVIGIL_PROFILE: '', ...environment } });
    for (const args of [['--version'], ['no-such-command']]) {
      const [outside, inside] = [run(args, {}), run(args, INSIDE)];
      const taken = takeResources(inside.stderr);
      expect([inside.status, inside.stdout, taken.text]).toEqual([outside.status, outside.stdout, outside.stderr]);
      expect(takeResources(outside.stderr).resources).toBeNull();
      expect(taken.resources?.maxRssBytes).toBeGreaterThan(20 * 2 ** 20);
      expect(taken.resources?.userMicros).toBeGreaterThan(1000);
    }
  });
});
