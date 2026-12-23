// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The synthetic history world in a store: its evidence ingested as a run, the
 * overlay history of its three write sets published, its environment and its
 * freshness policy stored with a derivation manifest. The histories are those
 * written by hand in `history-world.ts`. Nothing is executed.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ingest } from '../../src/application/ingest.js';
import { publishOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { publishSuppliedHistory, verifySuppliedHistory } from '../../src/application/supplied-history.js';
import { ENVIRONMENT_DERIVATION_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, type BuildIdentity, type CanonicalRef, type VariableEnvironment } from '../../src/domain/index.js';
import { serializeVariableEnvironment } from '../../src/evidence/index.js';
import { canonicalBytes, sha256Hex } from '../../src/foundation/index.js';
import { fragmentProfile, fragmentProfileDigest, recordTransitionHistory } from '../../src/validation/index.js';
import { got } from '../evidence/environment-world.js';
import { policyDoc } from '../evidence/freshness-world.js';
import { M1, M1_EVIDENCE } from '../validation/operation-world.js';
import { CTX, HENV, WRITE_SETS } from '../validation/history-world.js';
import { withStore } from './ancestry-world.js';

export const PROFILE = { schema: fragmentProfile().schema, digest: fragmentProfileDigest(fragmentProfile()) };
/** A synthetic build identity: the tests of the real one are in `build-info.test.ts`. */
export const BUILD: BuildIdentity = { product: 'stratovigil@test', verifierVersion: '0.3.0', lockfileSha256: 'a'.repeat(64), evaluatorIntegrity: 'sha512-test', distributionSha256: 'b'.repeat(64) };

export const rawOf = (value: unknown): { ref: CanonicalRef; bytes: Uint8Array } => {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(b.error);
  return { ref: { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength }, bytes: b.value };
};

export async function storeIn(ws: string, value: unknown): Promise<CanonicalRef> {
  return withStore(ws, async (s) => {
    const r = await s.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
}

export interface StoredHistoryWorld {
  readonly ws: string;
  /** The ingest run of the evidence. */
  readonly runId: string;
  readonly ancestry: CanonicalRef;
  readonly finalOverlay: CanonicalRef;
  readonly derivation: CanonicalRef;
  /** Stores another environment over the same overlay history and its derivation manifest. */
  readonly derive: (env: VariableEnvironment) => Promise<CanonicalRef>;
}

/** Ingests the evidence of the history world into `dir` and stores everything the environment is derived from. */
export async function storedHistoryWorld(dir: string): Promise<StoredHistoryWorld> {
  const [ws, fixture] = [path.join(dir, 'ws'), path.join(dir, 'fx')];
  mkdirSync(fixture, { recursive: true });
  writeFileSync(path.join(fixture, 'bundle.json'), M1_EVIDENCE.bundleBytes);
  for (const [file, bytes] of M1_EVIDENCE.documents) writeFileSync(path.join(fixture, file), bytes);
  writeFileSync(path.join(fixture, 'ingest-config.json'), JSON.stringify(M1_EVIDENCE.config));
  const outcome = await ingest({ fixture, config: path.join(fixture, 'ingest-config.json'), workspace: ws, candidates: null });
  if (outcome.kind !== 'published') throw new Error(JSON.stringify(outcome).slice(0, 400));
  const { runId } = outcome.summary as { runId: string };
  const h = await withStore(ws, (store) => publishOverlayAncestry({ store, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: M1, runId }, writeSets: WRITE_SETS }));
  if (!h.ok) throw new Error(JSON.stringify(h.issues));
  const finalOverlay = await storeIn(ws, h.value.finalOverlay);
  const policy = await storeIn(ws, policyDoc({ defaultMaxAgeSeconds: 365 * 86_400 }));
  const derive = async (env: VariableEnvironment): Promise<CanonicalRef> => {
    const ref = await storeIn(ws, JSON.parse(new TextDecoder().decode(got(serializeVariableEnvironment(env)))) as unknown);
    return storeIn(ws, { schema: ENVIRONMENT_DERIVATION_SCHEMA, environment: { ref, environmentDigest: env.environmentDigest }, parent: null, overlays: { ancestry: h.value.ref, finalOverlay }, policy });
  };
  return { ws, runId, ancestry: h.value.ref, finalOverlay, derivation: await derive(HENV), derive };
}

/** A supplied history in the store, and the record of its verification. */
export interface StoredHistory {
  readonly suppliedHistory: CanonicalRef;
  readonly verification: CanonicalRef;
}
export const storeHistory = (w: StoredHistoryWorld, history: Record<string, unknown>, profile = PROFILE): Promise<StoredHistory> =>
  withStore(w.ws, async (store) => {
    const p = await publishSuppliedHistory({ store, history, derivation: w.derivation, profile });
    if (!p.ok) throw new Error(JSON.stringify(p));
    const v = await verifySuppliedHistory({ store, suppliedHistory: p.value.ref, record: recordTransitionHistory(history, CTX), build: BUILD });
    if (!v.ok) throw new Error(JSON.stringify(v));
    return { suppliedHistory: p.value.ref, verification: v.value.ref };
  });
