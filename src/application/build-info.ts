// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Build identity bound into every verification record (M3.3, M3-R4):
 * product, verifier version, lockfile digest, evaluator package integrity and
 * `distributionSha256`, a digest over the compiled trusted computing base of
 * the verification and exposure pipeline. A record made by another build is
 * not reused (`inspect` treats it as PENDING).
 *
 * Scope of `distributionSha256`: every compiled module reachable through
 * relative static or dynamic imports from the entry modules of `verify`,
 * `inspect` and the build identity itself, plus the evaluator worker (loaded
 * by URL, not by import) and its own imports. In this build that is the
 * application modules of those commands (verify, inspect, build-info,
 * path-common, workspace, and integrity and semantic-config for the
 * transitive check of the ingest run), verification, transitions, evidence,
 * domain, foundation, the graph modules that integrity check uses, and
 * adapters (store, worker adapter, evaluator mapping). Validation (the
 * engine) and the CLI dispatcher are not reachable from those entries and are
 * outside the scope; type-only modules (ports) compile to nothing imported. Third-party packages (zod, the
 * evaluator) are bound by the lockfile digest and the evaluator's lockfile
 * integrity, not by hashing installed bytes; the Node runtime is not bound.
 * There is no signature or attestation: the identity detects a change, it
 * does not authenticate a build.
 */
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { BuildIdentity } from '../domain/index.js';
import { PRODUCT_NAME, PRODUCT_VERSION, sha256Hex } from '../foundation/index.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, HISTORY_VERIFIER_VERSION, REQUEST_VERIFIER_VERSION, VERIFIER_VERSION } from '../verification/index.js';
import { fail } from './path-common.js';
import { packageRoot } from './workspace.js';

/** Entry modules of the verification and exposure pipeline, relative to `dist`. */
export const TCB_ENTRY_MODULES: readonly string[] = Object.freeze([
  'application/verify.js',
  'application/inspect.js',
  'application/build-info.js',
  'adapters/iam-evaluator/worker.js',
]);

/**
 * Entry modules of the verification of stored supplied histories (M4c),
 * relative to `dist`. Kept apart: the identity of the path pipeline does not
 * depend on them. The engine is not reachable from them.
 */
export const HISTORY_TCB_ENTRY_MODULES: readonly string[] = Object.freeze(['application/supplied-history.js', 'application/build-info.js']);

/**
 * Entry modules of the verification of stored classifications (M4c),
 * relative to `dist`. The engine is not reachable from them: the claim is an
 * input, and a stored outcome is what the verifiers obtain again.
 */
export const CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES: readonly string[] = Object.freeze(['application/classification-use.js', 'application/verify-classification-run.js', 'application/build-info.js', 'adapters/iam-evaluator/worker.js']);

/** Upper bound on the number of modules of the closure (a guard, not a policy). */
const MAX_TCB_MODULES = 1_000;

const SPECIFIERS = [/\b(?:import|export)\s[^;]*?\bfrom\s*['"]([^'"]+)['"]/gs, /\bimport\s*['"]([^'"]+)['"]/g, /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g];

function relativeSpecifiers(source: string): string[] {
  const out: string[] = [];
  for (const re of SPECIFIERS) for (const m of source.matchAll(re)) if (m[1] !== undefined && (m[1].startsWith('./') || m[1].startsWith('../'))) out.push(m[1]);
  return out;
}

/**
 * The compiled modules of the trusted computing base, as paths relative to
 * `dist` (POSIX separators, sorted): the closure of the entry modules under
 * relative imports. Null when an entry or an imported module is missing or
 * the closure leaves `dist`.
 */
export async function trustedModules(root: string = packageRoot(), entries: readonly string[] = TCB_ENTRY_MODULES): Promise<string[] | null> {
  const dist = path.join(root, 'dist');
  const seen = new Set<string>();
  const queue = [...entries];
  while (queue.length > 0) {
    const rel = queue.pop();
    if (rel === undefined || seen.has(rel)) continue;
    if (seen.size >= MAX_TCB_MODULES) return null;
    seen.add(rel);
    let source: string;
    try {
      source = await readFile(path.join(dist, ...rel.split('/')), 'utf8');
    } catch {
      return null;
    }
    for (const spec of relativeSpecifiers(source)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(rel), spec));
      if (target.startsWith('../') || !target.endsWith('.js')) return null;
      if (!seen.has(target)) queue.push(target);
    }
  }
  return [...seen].sort();
}

async function identityOf(root: string, entries: readonly string[], verifierVersion: string): Promise<BuildIdentity> {
  let lock: Buffer;
  try {
    lock = await readFile(path.join(root, 'package-lock.json'));
  } catch {
    return fail('store-error', 'build-identity', { code: 'no-lockfile', message: 'package-lock.json not readable' });
  }
  const parsed = JSON.parse(lock.toString('utf8')) as { packages?: Record<string, { integrity?: unknown }> };
  const integrity = parsed.packages?.['node_modules/@actsecurity/iam-simulate']?.integrity;
  if (typeof integrity !== 'string') return fail('store-error', 'build-identity', { code: 'no-evaluator-integrity', message: 'evaluator package integrity not in the lockfile' });
  const modules = await trustedModules(root, entries);
  if (modules === null) return fail('store-error', 'build-identity', { code: 'no-build', message: 'compiled trusted modules missing or outside dist: run `npm run build`' });
  const lines: string[] = [];
  for (const rel of modules) lines.push(`dist/${rel}\u0000${sha256Hex(await readFile(path.join(root, 'dist', ...rel.split('/'))))}\n`);
  return {
    product: `${PRODUCT_NAME}@${PRODUCT_VERSION}`,
    verifierVersion,
    lockfileSha256: sha256Hex(lock),
    evaluatorIntegrity: integrity,
    distributionSha256: sha256Hex(new TextEncoder().encode(lines.join(''))),
  };
}

/** Build identity of the path pipeline (`verify`, `inspect`). */
export function buildIdentity(root: string = packageRoot()): Promise<BuildIdentity> {
  return identityOf(root, TCB_ENTRY_MODULES, VERIFIER_VERSION);
}

/** Build identity of the verification of stored supplied histories. */
export function historyBuildIdentity(root: string = packageRoot()): Promise<BuildIdentity> {
  return identityOf(root, HISTORY_TCB_ENTRY_MODULES, HISTORY_VERIFIER_VERSION);
}

/** Build identity of the verification of stored classifications: the versions are those of the request and of the history verifier. The engine is outside it; its version is in the claim. */
export function classificationBuildIdentity(root: string = packageRoot()): Promise<BuildIdentity> {
  return identityOf(root, CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES, `${REQUEST_VERIFIER_VERSION}/${HISTORY_CLASSIFICATION_VERIFIER_VERSION}`);
}
