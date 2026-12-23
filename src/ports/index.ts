// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Ports the core depends on (M1b). Implementations live in adapters.
 */
import type { AnyRunManifest, ArtifactRef, CanonicalRef, EvaluatorCall, EvaluatorRun, RawRef } from '../domain/index.js';

export type StoreErrorCode =
  | 'invalid-ref'
  | 'missing'
  | 'integrity-mismatch'
  | 'size-mismatch'
  | 'too-large'
  | 'not-regular-file'
  | 'path-escape'
  | 'not-canonical'
  | 'invalid-manifest'
  | 'output-bound'
  | 'io';

export interface StoreError {
  readonly code: StoreErrorCode;
  readonly message: string;
}

export type StoreResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: StoreError };

export interface PublishedRun {
  readonly runId: string;
  /** An ingest run (RunManifest) or a path run of `validate` or `verify` (PathRunManifest). */
  readonly manifest: AnyRunManifest;
}

/**
 * Content-addressed artefact store.
 *
 * - Objects are immutable and named by the SHA-256 of their bytes; raw and
 *   canonical objects live in separate namespaces.
 * - Every read verifies size and digest; a mismatch is an error, never a
 *   silent repair. Integrity is not authentication.
 * - A published object is never overwritten. Writing bytes that already exist
 *   succeeds only if the stored bytes are intact.
 * - A run manifest is published last, after every object it references has
 *   been verified; a run without a published manifest does not exist.
 */
export interface ArtifactStore {
  putRaw(bytes: Uint8Array): Promise<StoreResult<RawRef>>;
  /** Canonicalises `value` (RFC 8785) and stores the canonical bytes. */
  putCanonical(value: unknown): Promise<StoreResult<CanonicalRef>>;
  read(ref: ArtifactRef): Promise<StoreResult<Uint8Array>>;
  verify(ref: ArtifactRef): Promise<StoreResult<true>>;
  publishRun(manifest: AnyRunManifest): Promise<StoreResult<PublishedRun>>;
  /** Reads and fully verifies a published run (manifest digest, semantic digest, every reference). */
  readRun(runId: string): Promise<StoreResult<PublishedRun>>;
  listRuns(): Promise<StoreResult<readonly string[]>>;
  /** Removes temporary files created by this instance only. */
  dispose(): Promise<void>;
}

export type InputReadResult =
  | { readonly state: 'read'; readonly bytes: Uint8Array }
  | { readonly state: 'over-bound'; readonly size: number }
  | { readonly state: 'refused'; readonly reason: string }
  | { readonly state: 'missing' }
  | { readonly state: 'unreadable'; readonly message: string };

/** Bounded, confined reader of files inside one input directory. */
export interface InputReader {
  read(relativePath: string, maxBytes: number): Promise<InputReadResult>;
}

/**
 * Evaluator port (M2b, TB2). One concrete Strict evaluation of a fully
 * specified request. Implementations validate the call and the evaluator's
 * answer, enforce bounds and deadlines, and never throw for evaluation or
 * operational failures: those are observations (`invalid-input`,
 * `unsupported`, `evaluator-error`, `operational-error`), never decisions.
 * The answer is a raw evaluator observation, not a request conclusion.
 */
export interface Evaluator {
  evaluate(call: EvaluatorCall): Promise<EvaluatorRun>;
  /** Terminates any worker and releases resources; later calls return `operational-error: disposed`. */
  dispose(): Promise<void>;
}
