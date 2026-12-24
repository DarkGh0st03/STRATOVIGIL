// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A snapshot of some hundred roles is larger than any other stored artefact:
 * each command that reads one has to read what the store has accepted
 * (NFR03, SEC05). Two worlds of the other tests, with roles that take no part.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { classify } from '../../src/application/classify.js';
import { runCli } from '../../src/application/cli.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { ARTEFACT_JSON_LIMITS } from '../../src/domain/index.js';
import { MEMBER } from '../validation/world.js';
import { CALLER, TARGET, allow, doc, trusts } from '../verification/request-world.js';
import { SCRATCH, groupRun, options, printed, worldRun } from './classify-world.js';
import { expectedOutcomes, fixtureCopy, ingestAndValidate, requireBuild, summaryOf, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 240_000, hookTimeout: 240_000 });
beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  SCRATCH.dispose();
});

const ROLES = 720;
const numbered = (i: number): string => String(i).padStart(5, '0');
const largest = (workspace: string): number => Math.max(...readdirSync(path.join(workspace, 'objects'), { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => readFileSync(path.join(f.parentPath, f.name)).byteLength));
async function explained(workspace: string, run: string, verification: string): Promise<string> {
  const out: string[] = [];
  expect(await runCli(['explain', '--workspace', workspace, '--run', run, '--verification', verification], { out: (l) => out.push(l), error: (l) => out.push(l) })).toBe(0);
  return out.join('\n');
}

describe('a snapshot above the bound of the other artefacts', () => {
  it('is validated, verified and explained', async () => {
    const [arn, id] = ['arn:aws:iam::111111111111:role/t1-target', 'AROAT1TARGET00000001'];
    const fixture = fixtureCopy(SCRATCH, 't1a', {
      bundle: (b) => {
        const own = b.observations.filter((o) => JSON.stringify(o['subject']).includes(arn));
        for (let i = 0; i < ROLES; i += 1) {
          for (const o of own) {
            const copy = JSON.parse(JSON.stringify(o).replaceAll(arn, `${arn}-${numbered(i)}`).replaceAll('"t1-target"', `"t1-target-${numbered(i)}"`).replaceAll(id, `${id.slice(0, -5)}${numbered(i + 10)}`)) as Record<string, unknown>;
            b.observations.push({ ...copy, observationId: `${String(o['observationId'])}-${numbered(i)}` });
          }
        }
      },
    });
    const v = await ingestAndValidate(SCRATCH, fixture);
    const run = summaryOf(v.outcome);
    expect(largest(v.workspace)).toBeGreaterThan(ARTEFACT_JSON_LIMITS.maxBytes);
    expect(run.exposed).toEqual(expectedOutcomes().t1a.exposedBeforeVerification);
    const verified = summaryOf(await verifyRun({ workspace: v.workspace, run: run.runId, evaluatorFactory: workerFactory }));
    expect(verified.exposed).toEqual(expectedOutcomes().t1a.exposedAfterVerification);
    expect(await explained(v.workspace, run.runId, verified.runId)).toContain('VALIDATED');
  });

  it('is classified, stored, verified and explained; the adapter of group evidence names its own bound', async () => {
    const at = await worldRun({
      principals: [
        { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { ask: doc(allow()) }, boundary: null },
        { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
        ...Array.from({ length: ROLES }, (_, i) => ({ arn: `arn:aws:iam::${MEMBER}:role/unrelated-${numbered(i)}`, type: 'role' as const, trust: doc(trusts()), boundary: null })),
      ],
    });
    expect(largest(at.workspace)).toBeGreaterThan(ARTEFACT_JSON_LIMITS.maxBytes);
    const stored = printed(await classify(options(at, { output: 'run' })));
    expect(stored).toMatchObject({ outcome: 'VALIDATED', groupEvidence: false });
    const verified = printed(await verifyRun({ workspace: at.workspace, run: String(stored['runId']), evaluatorFactory: workerFactory }));
    expect(verified).toMatchObject({ verificationStatus: 'VERIFIED' });
    expect(await explained(at.workspace, String(stored['runId']), String(verified['runId']))).toContain('VALIDATED');
    const { request, groups } = await groupRun();
    expect(await classify(options(at, { request, groups }))).toMatchObject({ kind: 'input-error', stage: 'groups', issues: [{ code: 'm1-rejected', message: 'bounds: more than 1024 listings' }] });
  });
});
