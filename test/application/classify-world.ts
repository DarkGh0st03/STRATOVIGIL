// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic worlds as files and ingest runs for the classification commands:
 * each function writes below one scratch directory that the test disposes.
 */
import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { ClassifyOptions } from '../../src/application/classify.js';
import { ingest, type IngestOutcome } from '../../src/application/ingest.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { REQUEST_SPEC_SCHEMA } from '../../src/domain/index.js';
import { CONFIG } from '../evidence/group-world.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { MEMBER, buildWorld, type WorldSpec } from '../validation/world.js';
import { BOB, BOB_ID, groupWorld } from '../verification/group-request-world.js';
import { CALLER, TARGET, allow, doc, trusts } from '../verification/request-world.js';
import { Scratch, workerFactory } from './m3-world.js';

export const SCRATCH = new Scratch('classify');

export type Json = Record<string, unknown>;
export const saved = (name: string, value: unknown): string => {
  const file = SCRATCH.fresh(name);
  writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return file;
};
export const printed = (o: CommandOutcome | IngestOutcome): Json => {
  if (o.kind !== 'published') throw new Error(JSON.stringify(o));
  return JSON.parse(JSON.stringify(o.summary)) as Json;
};
export const request = (over: Json = {}): Json => ({
  schema: REQUEST_SPEC_SCHEMA,
  requestId: 'req-1',
  principalArn: CALLER,
  action: 'sts:AssumeRole',
  resourceArn: TARGET,
  resourceAccountId: MEMBER,
  sessionPolicy: { state: 'unknown' },
  network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
  declaredContext: [],
  ...over,
});

export async function ingested(fixture: string, config = path.join(fixture, 'ingest-config.json')): Promise<Pick<ClassifyOptions, 'workspace' | 'run'>> {
  const workspace = SCRATCH.fresh('ws');
  const r = printed(await ingest({ fixture, config, candidates: null, workspace }));
  return { workspace, run: r['runId'] as string };
}
/** The bundle, the configuration and the documents of a synthetic world as files. */
export function worldFixture(spec: Partial<WorldSpec>): string {
  const w = buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [
      { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { ask: doc(allow()) }, boundary: null },
      { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
    ],
    ...spec,
  });
  const dir = SCRATCH.fresh('fixture');
  mkdirSync(dir);
  for (const [name, content] of Object.entries(w.files)) writeFileSync(path.join(dir, name), content);
  writeFileSync(path.join(dir, 'bundle.json'), m1World(w.observations, w.files, w.config).bundleBytes);
  writeFileSync(path.join(dir, 'ingest-config.json'), JSON.stringify(w.config));
  return dir;
}
/** The same, ingested. */
export const worldRun = (spec: Partial<WorldSpec>): Promise<Pick<ClassifyOptions, 'workspace' | 'run'>> => ingested(worldFixture(spec));
export const options = (at: Pick<ClassifyOptions, 'workspace' | 'run'>, over: Partial<ClassifyOptions> = {}): ClassifyOptions => ({ ...at, request: saved('request.json', request()), domains: null, groups: null, output: 'summary', evaluatorFactory: workerFactory, ...over });

/** Every path below a directory with its content, so that any write shows. */
export function tree(dir: string): string {
  const h = createHash('sha256');
  const walk = (at: string): void => {
    for (const name of readdirSync(at).sort()) {
      const file = path.join(at, name);
      const info = lstatSync(file);
      h.update(`${path.relative(dir, file)} ${String(info.mtimeMs)}\n`);
      if (info.isDirectory()) walk(file);
      else h.update(readFileSync(file));
    }
  };
  walk(dir);
  return h.digest('hex');
}

/** An ingested world where a user asks, and the evidence of the one group that allows it, as files. */
export async function groupRun(): Promise<{ readonly at: Pick<ClassifyOptions, 'workspace' | 'run'>; readonly request: string; readonly groups: { readonly fixture: string; readonly config: string }; readonly config: Json }> {
  const at = await worldRun({
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
    ],
  });
  const w = groupWorld({ ops: { ask: doc(allow()) } });
  const fixture = SCRATCH.fresh('groups');
  mkdirSync(fixture);
  for (const [name, bytes] of w.documents) writeFileSync(path.join(fixture, name), bytes);
  writeFileSync(path.join(fixture, 'group-bundle.json'), JSON.stringify(w.bundle()));
  const config = { ...CONFIG, scope: { partition: 'aws', accountIds: [MEMBER] } };
  return { at, request: saved('request.json', request({ principalArn: BOB })), groups: { fixture, config: saved('group-config.json', config) }, config };
}
