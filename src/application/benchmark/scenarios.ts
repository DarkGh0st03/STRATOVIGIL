// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Reads a frozen scenario set from a directory (M7b, MC8b): `set.json`, and
 * for every scenario a directory with its id as name. Every file has to be
 * the one its scenario names, and there is none that nobody names. A field
 * that is named like a label refuses the set, wherever it is, and so does a
 * name of a scenario or of a file with a word for a result.
 *
 * Layout of a scenario: `scenario.json`, `evidence-profile.json`, the
 * evidence bundle below `evidence/`, the group evidence below `groups/`, and
 * the configurations and paths elsewhere in it.
 */
import path from 'node:path';
import { FsInputReader } from '../../adapters/index.js';
import { ARTEFACT_JSON_LIMITS, EvidenceProfile, MAX_STORED_OBJECT_BYTES, PathSpec, SPEC_JSON_LIMITS, Scenario, ScenarioSet, labelFieldIn, tellingNameIn, type ScenarioFile } from '../../domain/index.js';
import { canonicalDigest, sha256Hex, type JsonLimits } from '../../foundation/index.js';
import { MAX_INPUT_BYTES, MAX_INPUT_FILES, digestOfList, filesBelow, type StagedInput } from '../confinement/staging.js';
import { decodeOrFail, readOrFail } from '../group-input.js';
import { fail } from '../path-common.js';

const SET_FILE = 'set.json';
const SCENARIO_FILE = 'scenario.json';
const PROFILE_FILE = 'evidence-profile.json';
const EVIDENCE = 'evidence/';
const GROUPS = 'groups/';

export interface LoadedScenario {
  readonly scenario: Scenario;
  readonly profile: EvidenceProfile;
  readonly paths: readonly { readonly name: string; readonly spec: PathSpec }[];
  /** What the commands are given: places on this host. */
  readonly files: {
    readonly evidence: string;
    readonly config: string;
    readonly groups: { readonly fixture: string; readonly config: string } | null;
    readonly path: (name: string) => string;
  };
}
export interface LoadedScenarios {
  readonly set: ScenarioSet;
  readonly setDigest: string;
  /** In the order of the set. */
  readonly scenarios: readonly LoadedScenario[];
}

type Contract<T> = { readonly safeParse: (v: unknown) => { readonly success: true; readonly data: T } | { readonly success: false; readonly error: { readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly code: string }[] } } };

export const digestOrFail = (value: unknown, stage: string): string => {
  const d = canonicalDigest(value);
  return d.ok ? d.value : fail('input-error', stage, { code: 'not-canonical', message: d.error });
};

/** The value of a document of the benchmark, which has no field named like a label. */
export function documentOf<T>(bytes: Uint8Array, contract: Contract<T>, stage: string, limits: JsonLimits = ARTEFACT_JSON_LIMITS): T {
  const value = decodeOrFail(stage, bytes, limits);
  const place = labelFieldIn(value);
  if (place !== null) return fail('input-error', stage, { code: 'label-field', message: `a field named like a label is refused: ${place.slice(0, 256)}` });
  const parsed = contract.safeParse(value);
  return parsed.success ? parsed.data : fail('input-error', stage, ...parsed.error.issues.slice(0, 20).map((i) => ({ code: 'malformed', message: `${i.path.map(String).join('/').slice(0, 256)}: ${i.code}` })));
}

export async function loadScenarios(directory: string): Promise<LoadedScenarios> {
  let reader: FsInputReader;
  let present: readonly { readonly name: string }[];
  try {
    reader = await FsInputReader.open(directory);
    present = await filesBelow(directory, { files: MAX_INPUT_FILES, bytes: MAX_INPUT_BYTES });
  } catch (error) {
    return fail('input-error', 'scenarios', { code: 'scenario-directory', message: error instanceof Error ? error.message : String(error) });
  }
  const named = new Set([SET_FILE]);
  const read = (name: string): Promise<Uint8Array> => {
    named.add(name);
    return readOrFail('scenarios', reader.read(name, MAX_STORED_OBJECT_BYTES));
  };
  const set = documentOf(await read(SET_FILE), ScenarioSet, 'scenario-set');

  const scenarios: LoadedScenario[] = [];
  for (const entry of set.scenarios) {
    const { scenarioId } = entry;
    const other = (code: string, message: string): never => fail('input-error', 'scenarios', { code, message: `${scenarioId}: ${message}` });
    // The id is the name of a directory, on every system.
    if (scenarioId.includes(':')) return other('scenario-id', 'the id cannot be the name of a directory');
    const at = (name: string): string => `${scenarioId}/${name}`;
    const scenario = documentOf(await read(at(SCENARIO_FILE)), Scenario, 'scenario');
    const telling = tellingNameIn(scenario);
    if (telling !== null) return other('telling-name', `a name says what the result should be: ${telling.slice(0, 256)}`);
    const profile = documentOf(await read(at(PROFILE_FILE)), EvidenceProfile, 'evidence-profile');
    const profileDigest = digestOrFail(profile, 'evidence-profile');
    if (scenario.scenarioId !== scenarioId || digestOrFail(scenario, 'scenario') !== entry.scenarioDigest) return other('other-scenario', 'the scenario is not the one of the set');
    if (profile.scenarioId !== scenarioId || profileDigest !== entry.evidenceProfileDigest || profileDigest !== scenario.evidenceProfileDigest) return other('other-profile', 'the evidence profile is not the one of the set and of the scenario');
    if (scenario.evidence.files.some((f) => !f.name.startsWith(EVIDENCE)) || scenario.groups?.files.some((f) => !f.name.startsWith(GROUPS)) === true) return other('layout', 'a file of the evidence is outside its directory');
    const single = [scenario.evidence.config, ...(scenario.groups === null ? [] : [scenario.groups.config]), ...scenario.paths];
    if (single.some((f) => f.name.startsWith(EVIDENCE) || f.name.startsWith(GROUPS))) return other('layout', 'a configuration or a path is inside the evidence');
    const bytesOf = async (f: ScenarioFile): Promise<Uint8Array> => {
      const bytes = await read(at(f.name));
      return bytes.byteLength === f.size && sha256Hex(bytes) === f.sha256 ? bytes : other('other-file', `${f.name} is not the file of the scenario`);
    };
    for (const f of [...scenario.evidence.files, scenario.evidence.config, ...(scenario.groups === null ? [] : [...scenario.groups.files, scenario.groups.config])]) await bytesOf(f);
    const paths = [];
    for (const f of scenario.paths) paths.push({ name: f.name, spec: documentOf(await bytesOf(f), PathSpec, 'path', SPEC_JSON_LIMITS) });
    const place = (name: string): string => path.join(directory, scenarioId, ...name.split('/'));
    scenarios.push({
      scenario,
      profile,
      paths,
      files: { evidence: place(EVIDENCE.slice(0, -1)), config: place(scenario.evidence.config.name), groups: scenario.groups === null ? null : { fixture: place(GROUPS.slice(0, -1)), config: place(scenario.groups.config.name) }, path: place },
    });
  }
  const stray = present.find((f) => !named.has(f.name));
  if (stray !== undefined) return fail('input-error', 'scenarios', { code: 'stray-file', message: `no scenario names ${stray.name.slice(0, 256)}` });
  return { set, setDigest: digestOrFail(set, 'scenario-set'), scenarios };
}

const below = (files: readonly ScenarioFile[], directory: string): string => digestOfList(files.map((f) => ({ name: f.name.slice(directory.length), sha256: f.sha256 })));

/** What the record of a confined command has to name for the evidence, the group evidence and a path of a scenario. */
export const ingestInputs = ({ evidence }: Scenario): StagedInput[] => [
  { role: 'fixture', sha256: below(evidence.files, EVIDENCE) },
  { role: 'config', sha256: evidence.config.sha256 },
];
export const pathInputs = ({ groups, paths }: Scenario, name: string): StagedInput[] => [
  ...paths.filter((f) => f.name === name).map((f) => ({ role: 'path', sha256: f.sha256 })),
  ...(groups === null ? [] : [{ role: 'group-fixture', sha256: below(groups.files, GROUPS) }, { role: 'group-config', sha256: groups.config.sha256 }]),
];
