// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A scenario set of invented paths as files, and a benchmark run of it with
 * an engine that runs the built product in this process. It has no labels.
 */
import { copyFileSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { runCli as RunCli } from '../../src/application/cli.js';
import { bench, check, protocol } from '../../src/application/benchmark/bench.js';
import { resourcesLine } from '../../src/application/resources.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { EVIDENCE_PROFILE_SCHEMA, SCENARIO_SCHEMA, SCENARIO_SET_SCHEMA, type EvidenceProfile, type ScenarioFile } from '../../src/domain/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH, printed, type Json } from '../application/classify-world.js';
import { ROOT } from '../application/m3-world.js';
import { DISTRIBUTION, FakeRuntime, IMAGE, type Started } from '../confinement/fake-runtime.js';

export const digest = (v: unknown): string => {
  const d = canonicalDigest(v);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
export const readJson = (file: string): Json => JSON.parse(readFileSync(file, 'utf8')) as Json;
export const writeJson = (file: string, value: unknown): void => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(value));
};

export interface Draft {
  readonly id: string;
  /** Directory with `bundle.json`, `ingest-config.json` and the documents. */
  readonly fixture: string;
  readonly groups: { readonly fixture: string; readonly config: string } | null;
  readonly paths: Readonly<Record<string, unknown>>;
  readonly profile: Pick<EvidenceProfile, 'acquisition' | 'deliberate'>;
}

/** Writes the set as its author would freeze it. */
export function freeze(drafts: readonly Draft[]): string {
  const root = SCRATCH.fresh('scenarios');
  const scenarios = [...drafts].sort((a, b) => (a.id < b.id ? -1 : 1)).map(({ id, fixture, groups, paths, profile }) => {
    const dir = path.join(root, id);
    const entry = (name: string): ScenarioFile => {
      const bytes = readFileSync(path.join(dir, name));
      return { name, sha256: sha256Hex(bytes), size: bytes.byteLength };
    };
    const place = (from: string, name: string): ScenarioFile => {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      copyFileSync(from, path.join(dir, name));
      return entry(name);
    };
    const all = (from: string, to: string): ScenarioFile[] => readdirSync(from).filter((n) => n !== 'ingest-config.json').sort().map((n) => place(path.join(from, n), `${to}/${n}`));
    const frozen = { schema: EVIDENCE_PROFILE_SCHEMA, scenarioId: id, ...profile };
    writeJson(path.join(dir, 'evidence-profile.json'), frozen);
    const scenario = {
      schema: SCENARIO_SCHEMA,
      scenarioId: id,
      family: 'assume-role',
      variant: 'invented',
      origin: 'synthetic',
      evidence: { files: all(fixture, 'evidence'), config: place(path.join(fixture, 'ingest-config.json'), 'ingest-config.json') },
      groups: groups === null ? null : { files: all(groups.fixture, 'groups'), config: place(groups.config, 'group-config.json') },
      paths: Object.entries(paths).sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, spec]) => {
        writeJson(path.join(dir, name), spec);
        return entry(name);
      }),
      evidenceProfileDigest: digest(frozen),
    };
    writeJson(path.join(dir, 'scenario.json'), scenario);
    return { scenarioId: id, scenarioDigest: digest(scenario), evidenceProfileDigest: digest(frozen) };
  });
  writeJson(path.join(root, 'set.json'), { schema: SCENARIO_SET_SCHEMA, setId: 'invented', scenarios });
  return root;
}

/** Runs the product command of the container on the host directories behind its mounts. */
export async function builtProduct(): Promise<FakeRuntime['behaviour']> {
  const { runCli } = (await import(pathToFileURL(path.join(ROOT, 'dist', 'application', 'cli.js')).href)) as { runCli: typeof RunCli };
  return async ({ mounts, argv }: Started) => {
    const local = argv.slice(1).map((arg) => {
      const mount = [...mounts].find(([target]) => arg === target || arg.startsWith(`${target}/`));
      return mount === undefined ? arg : path.join(mount[1], arg.slice(mount[0].length));
    });
    const text = { stdout: '', stderr: '' };
    const code = await runCli(local, { out: (l) => { text.stdout += `${l}\n`; }, error: (l) => { text.stderr += `${l}\n`; } });
    // As the process of the container ends.
    text.stderr += resourcesLine({ STRATOVIGIL_PROFILE: 'p' }, { userCPUTime: 1, systemCPUTime: 1, maxRSS: 1 }) ?? '';
    return { code, ...text };
  };
}

export interface Bench {
  readonly image: string;
  readonly protocol: string;
  readonly scenarios: string;
  readonly results: string;
  readonly sealed: string;
  readonly records: string;
}
export function imageFile(over: Json = {}): string {
  const file = SCRATCH.fresh('image.json');
  writeJson(file, { image: IMAGE, distribution: DISTRIBUTION, contentSha256: '4'.repeat(64), ...over });
  return file;
}
/** The protocol of a set, and the places of a run that has not begun. */
export async function prepared(scenarios: string, repetitions = 3): Promise<Bench> {
  const [image, output] = [imageFile(), SCRATCH.fresh('protocol.json')];
  const { scenarioSetDigest } = printed(await check({ scenarios })) as { scenarioSetDigest: string };
  printed(await protocol({ image, scenarioSetDigest, id: 'invented', repetitions, output }));
  return { image, protocol: output, scenarios, results: SCRATCH.fresh('results'), sealed: SCRATCH.fresh('sealed.json'), records: SCRATCH.fresh('records') };
}
export function benched(at: Bench, behaviour: FakeRuntime['behaviour'], runtime = new FakeRuntime()): Promise<CommandOutcome> {
  runtime.behaviour = behaviour;
  return bench(at, { runtime, distribution: DISTRIBUTION, progress: () => undefined });
}
