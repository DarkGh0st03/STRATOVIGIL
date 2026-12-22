// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic M1 worlds for the M1 → overlay adapter tests (M4a): a
 * fixture bundle as exact bytes, its digest-bound reference, and the snapshot
 * M1 normalizes from it. Only synthetic evidence; no IAM semantics are
 * modelled here or by the adapter.
 */
import { BUNDLE_LIMITS, type IngestConfig, type M1AdapterIssue, type M1OverlayAdapterOutput, type RawRef, type Snapshot } from '../../src/domain/index.js';
import { adaptM1Snapshot, normalize, validateBundle, type AdapterResult } from '../../src/evidence/index.js';
import { decodeJson, sha256Hex } from '../../src/foundation/index.js';
import { A1, SOURCES, T0, bundle, config, dispositions, obs, roleOwner, roleSubject } from './helpers.js';

export const POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';
export const POLICY_B = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}]}';
export const DUPLICATE_KEY = '{"Version":"2012-10-17","Version":"2008-10-17","Statement":[]}';
export const OLD = 'AROAOLDOLDOLDOLDOLD1';
export const NEW = 'AROANEWNEWNEWNEWNEW1';

export interface World {
  readonly snapshot: Snapshot;
  readonly bundleBytes: Uint8Array;
  readonly config: IngestConfig;
  readonly documents: ReadonlyMap<string, Uint8Array>;
}

const enc = (c: string | Uint8Array): Uint8Array => (typeof c === 'string' ? new TextEncoder().encode(c) : c);

/** A world from observations: bundle bytes, their reference and the M1 snapshot of them. */
export function world(observations: Record<string, unknown>[], files: Record<string, string | Uint8Array> = {}, cfg: IngestConfig = config(), sources: unknown[] = SOURCES, semanticConfigDigest = 'c'.repeat(64)): World {
  const bundleBytes = new TextEncoder().encode(JSON.stringify({ ...bundle(observations), sources }));
  const bundleRaw: RawRef = { kind: 'raw', sha256: sha256Hex(bundleBytes), size: bundleBytes.byteLength };
  const decoded = decodeJson(bundleBytes, BUNDLE_LIMITS);
  if (!decoded.ok) throw new Error(decoded.error.message);
  const validated = validateBundle(decoded.value);
  if (!validated.ok) throw new Error(`invalid bundle: ${JSON.stringify(validated.issues.slice(0, 3))}`);
  const snapshot = normalize({ validated: validated.value, bundleRaw, config: cfg, semanticConfigDigest, documents: dispositions(files) });
  return { snapshot, bundleBytes, config: cfg, documents: new Map(Object.entries(files).map(([f, c]) => [f, enc(c)] as const)) };
}

export function adapted(w: World): M1OverlayAdapterOutput {
  const r = adaptM1Snapshot(w);
  if (!r.ok) throw new Error(`adapter rejected: ${JSON.stringify(r.issues.slice(0, 3))}`);
  return r.value;
}

export function issuesOf<T>(r: AdapterResult<T>): readonly M1AdapterIssue[] {
  if (r.ok) throw new Error('expected a rejection');
  return r.issues;
}

/** A deep, mutable copy of a snapshot, to tamper with. */
export const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

// Observation builders (synthetic).
export const roleObs = (name = 'app', uniqueId = 'AROAEXAMPLEEXAMPLE01', at = T0): Record<string, unknown> => obs({ subject: roleSubject(name), at, content: { uniqueId, name, path: '/' } });
export const inlineSlot = (name: string, owner = roleOwner('app')): Record<string, unknown> => ({ kind: 'policy-slot', owner, slotClass: 'identity-inline', slotKey: { by: 'name', name } });
export const inlineListing = (owner = roleOwner('app')): Record<string, unknown> => ({ kind: 'slot-listing', owner, slotClass: 'identity-inline' });
export const listingContent = (items: string[], truncated: boolean | 'unknown' = false, partialResults: boolean | 'unknown' = false): Record<string, unknown> => ({
  pagination: { pagesFetched: 1, truncated },
  filters: [],
  partialResults,
  items: items.map((name) => ({ by: 'name', name })),
});
export const docSlot = (id: string, name: string, file: string, extra: Partial<Parameters<typeof obs>[0]> = {}): Record<string, unknown> =>
  obs({ id, subject: inlineSlot(name), content: { documentFile: file, attachedPolicy: null }, ...extra });

/** The M1 identity id of the role `app` in account A1 with a unique id. */
export const roleId = (uniqueId = 'AROAEXAMPLEEXAMPLE01', name = 'app'): string => `aws:aws:${A1}:-:role:arn:aws:iam::${A1}:role/${name}#${uniqueId}`;
