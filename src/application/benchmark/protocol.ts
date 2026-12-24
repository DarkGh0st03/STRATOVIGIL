// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The protocol of a benchmark (M7b, FR29): made from the scenario set, the
 * image and the build that are there. Whoever uses one makes it again and
 * compares, so a protocol is never trusted for what it says about this build.
 */
import { readOperatorFile } from '../../adapters/index.js';
import { ISOLATED_STEP_BASELINE_VERSION, RELEVANCE_VERSION, sameValue } from '../../benchmark/index.js';
import { ARTEFACT_JSON_LIMITS, BENCHMARK_COMMANDS, BENCHMARK_PROTOCOL_SCHEMA, BenchmarkImage, BenchmarkProtocol, currentFragmentProfileDigest } from '../../domain/index.js';
import { METRICS_VERSION } from '../../scoring/index.js';
import { analysisVersions } from '../analysis-run.js';
import { buildIdentity, classificationBuildIdentity } from '../build-info.js';
import { classificationCheckVersions } from '../classification-record-binding.js';
import { DEFAULT_LIMITS, PROFILE_VERSION, digestOf } from '../confinement/profile.js';
import { decodeOrFail, readOrFail } from '../group-input.js';
import { fail } from '../path-common.js';
import { documentOf } from './scenarios.js';

/** What this build has besides the image: the same wherever the build runs. */
export async function partsOfBuild(): Promise<Pick<BenchmarkProtocol, 'builds' | 'fragmentProfileDigest' | 'versions' | 'metricsVersion' | 'confinement'>> {
  const shared = new Set(analysisVersions().map((v) => v.name));
  return {
    builds: { wrapper: await buildIdentity(), classification: await classificationBuildIdentity() },
    fragmentProfileDigest: currentFragmentProfileDigest(),
    versions: [...analysisVersions(), ...classificationCheckVersions().filter((v) => !shared.has(v.name)), { name: 'isolated-step-baseline', value: ISOLATED_STEP_BASELINE_VERSION }, { name: 'evidence-relevance', value: RELEVANCE_VERSION }],
    metricsVersion: METRICS_VERSION,
    confinement: BENCHMARK_COMMANDS.map((command) => ({ command, profileSha256: digestOf({ version: PROFILE_VERSION, command, limits: { ...DEFAULT_LIMITS } }) })),
  };
}

/** The image as its build described it. */
export async function readImage(file: string): Promise<BenchmarkImage> {
  const value = decodeOrFail('image', await readOrFail('image', readOperatorFile(file, ARTEFACT_JSON_LIMITS.maxBytes)), ARTEFACT_JSON_LIMITS) as { readonly image?: unknown; readonly distribution?: unknown; readonly contentSha256?: unknown } | null;
  const parsed = BenchmarkImage.safeParse({ id: value?.image, distribution: value?.distribution, contentSha256: value?.contentSha256 });
  return parsed.success ? parsed.data : fail('input-error', 'image', { code: 'malformed', message: 'not the description of an image' });
}

export async function protocolOf(p: { readonly protocolId: string; readonly scenarioSetDigest: string; readonly image: BenchmarkImage; readonly repetitions: number }): Promise<BenchmarkProtocol> {
  const parsed = BenchmarkProtocol.safeParse({
    schema: BENCHMARK_PROTOCOL_SCHEMA,
    ...p,
    ...(await partsOfBuild()),
    arms: ['sv', 'b1'],
    provisionalLabels: 'listed-not-counted',
    measurements: 'wall-time-processor-time-peak-memory-output-bytes',
  });
  return parsed.success ? parsed.data : fail('input-error', 'protocol', ...parsed.error.issues.slice(0, 20).map((i) => ({ code: 'malformed', message: `${i.path.map(String).join('/')}: ${i.code}` })));
}

export const readProtocol = async (file: string): Promise<BenchmarkProtocol> => documentOf(await readOrFail('protocol', readOperatorFile(file, ARTEFACT_JSON_LIMITS.maxBytes)), BenchmarkProtocol, 'protocol');

/** Refuses a protocol that differs from what is there, and names every field. */
export function requireSame(protocol: BenchmarkProtocol, now: Partial<BenchmarkProtocol>): void {
  const other = (Object.keys(now) as (keyof BenchmarkProtocol)[]).filter((field) => !sameValue(protocol[field], now[field]));
  if (other.length > 0) fail('input-error', 'protocol', ...other.map((field) => ({ code: 'other-protocol', message: `${field} is not the one of the protocol` })));
}
