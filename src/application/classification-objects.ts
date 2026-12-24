// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the publication and the use of stored classifications share (M4c;
 * MC4): the objects in canonical form, the reasons of a refusal and the
 * report that belongs to an outcome. The engine is not imported.
 */
import { CLASSIFICATION_RUN_LIMITS, FRAGMENT_PROFILE_SCHEMA, SNAPSHOT_JSON_LIMITS, currentFragmentProfileDigest, type CanonicalRef, type SemanticProfileName, type Snapshot, type UncertaintyReport } from '../domain/index.js';
import { canonicalBytes, decodeJson, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import type { ExposedHistoryClassification } from './history-exposure.js';
import type { ExposedClassification } from './request-exposure.js';
import { historyUncertainty, requestUncertainty } from './uncertainty.js';

export type ClassificationRunIssueCode =
  | 'invalid-request'
  | 'limit'
  | 'store'
  /** An object is missing, is not the referenced one, or is not in canonical form. */
  | 'object'
  | 'malformed-manifest'
  | 'manifest-version'
  /** The manifest is about other inputs, another profile or another build than the consumer's. */
  | 'other-inputs'
  | 'other-profile'
  | 'other-build'
  /** The inputs or the claim cannot be classified or verified at all. */
  | 'not-classified'
  /** The verification, the report or the outcome is not the one obtained now. */
  | 'not-reproduced';
export interface ClassificationRunIssue {
  readonly code: ClassificationRunIssueCode;
  readonly message: string;
}
export type ClassificationRunResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issue: ClassificationRunIssue };

class RunFailure extends Error {
  readonly issue: ClassificationRunIssue;
  constructor(code: ClassificationRunIssueCode, message: string) {
    super(message);
    this.issue = Object.freeze({ code, message: message.slice(0, 1024) });
  }
}
export const fail = (code: ClassificationRunIssueCode, message: string): never => {
  throw new RunFailure(code, message);
};
export async function typed<T>(work: () => Promise<T>): Promise<ClassificationRunResult<T>> {
  try {
    return { ok: true, value: await work() };
  } catch (caught) {
    if (caught instanceof RunFailure) return { ok: false, issue: caught.issue };
    throw caught;
  }
}

// ---------------------------------------------------------------------------
// Canonical objects

export interface Held {
  readonly ref: CanonicalRef;
  /** A private copy, decoded from the bytes the reference names. */
  readonly value: unknown;
}
export const sameRef = (a: CanonicalRef, b: CanonicalRef): boolean => a.sha256 === b.sha256 && a.size === b.size;

function decoded(bytes: Uint8Array, maxBytes: number, what: string): unknown {
  const d = decodeJson(bytes, { ...SNAPSHOT_JSON_LIMITS, maxBytes });
  return d.ok ? d.value : fail(d.error.category === 'out-of-bound' ? 'limit' : 'object', `the ${what} does not decode: ${d.error.message}`);
}
export function held(value: unknown, what: string): Held {
  const b = canonicalBytes(value);
  if (!b.ok) return fail('invalid-request', `the ${what} has no canonical form: ${b.error}`);
  return { ref: { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength }, value: decoded(b.value, CLASSIFICATION_RUN_LIMITS.maxObjectBytes, what) };
}
export async function read(store: ArtifactStore, ref: CanonicalRef, what: string, maxBytes: number = CLASSIFICATION_RUN_LIMITS.maxObjectBytes): Promise<unknown> {
  if (ref.size > maxBytes) return fail('limit', `the ${what} exceeds ${String(maxBytes)} bytes`);
  const r = await store.read(ref);
  if (!r.ok) return fail('object', `the ${what}: ${r.error.message}`);
  const bytes = Uint8Array.from(r.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) return fail('object', `the ${what} is not the referenced object`);
  const value = decoded(bytes, maxBytes, what);
  const canonical = canonicalBytes(value);
  return canonical.ok && sha256Hex(canonical.value) === ref.sha256 ? value : fail('object', `the ${what} is not in canonical form`);
}
export async function put(store: ArtifactStore, h: Held, what: string): Promise<CanonicalRef> {
  const r = await store.putCanonical(h.value);
  if (!r.ok) return fail('store', `the ${what} could not be stored: ${r.error.message}`);
  return sameRef(r.value, h.ref) ? h.ref : fail('store', `the store answered with another reference for the ${what}`);
}

interface Parser<T> {
  safeParse(value: unknown): { readonly success: true; readonly data: T } | { readonly success: false; readonly error: { readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[] } };
}
export function parsed<T>(schema: Parser<T>, value: unknown, code: ClassificationRunIssueCode, what: string): T {
  const r = schema.safeParse(value);
  if (r.success) return r.data;
  const first = r.error.issues[0];
  return fail(code, `the ${what} does not follow its contract: ${first === undefined ? '' : `${first.path.map(String).join('/')}: ${first.message}`}`);
}
export const list = (value: unknown, what: string): readonly unknown[] => (Array.isArray(value) ? (value as readonly unknown[]) : fail('invalid-request', `the ${what} is not a list`));
export const profileOfThisBuild = (): SemanticProfileName => ({ schema: FRAGMENT_PROFILE_SCHEMA, digest: currentFragmentProfileDigest() });

export type Exposed = { readonly scope: 'request'; readonly exposed: ExposedClassification } | { readonly scope: 'history'; readonly exposed: ExposedHistoryClassification };
export const reportOf = (e: Exposed, snapshot: Snapshot): UncertaintyReport => (e.scope === 'request' ? requestUncertainty(e.exposed, snapshot) : historyUncertainty(e.exposed, snapshot));
