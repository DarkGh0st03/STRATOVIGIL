// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Generic part of overlay ancestry (M4a): the checked read of an ancestry
 * manifest and the replay of write sets over an overlay. Pure: no store, no
 * adapter, no authorization semantics. How a seed overlay is verified is the
 * concern of the application module that calls this one.
 *
 * Replay means applying again. A step reads a write-set document, applies it
 * with `applyWriteSet`, the one interpreter of write sets, to the overlay
 * reconstructed so far, and compares the result with the digests the manifest
 * claims. The layers of a later overlay are never used to recreate a write
 * set.
 */
import {
  AncestrySeed,
  OVERLAY_ANCESTRY_LIMITS,
  OVERLAY_ANCESTRY_SCHEMA,
  OverlayAncestryManifest,
  STATE_OVERLAY_LIMITS,
  STATE_OVERLAY_SCHEMA,
  STATE_WRITE_SET_SCHEMA,
  StateWriteSet,
  type AncestryStep,
  type EvidenceState,
  type StateOverlay,
} from '../domain/index.js';
import { canonicalBytes, decodeJson, type JsonLimits } from '../foundation/index.js';
import { STATE_OVERLAY_READ_LIMITS, applyWriteSet, readStateOverlay, validateStateOverlay } from './overlay.js';

/** Version of the ancestry rules implemented here. */
export const OVERLAY_ANCESTRY_VERSION = '0.1.0';

export const OVERLAY_REPLAY_LIMITS = Object.freeze({
  /** One canonical write set: the bound of a decoded overlay document. */
  maxWriteSetBytes: STATE_OVERLAY_LIMITS.maxSerializedBytes,
  /**
   * Bound on the sum of the canonical sizes of the overlays one replay builds
   * (`replayCost`). Applying a write set canonicalizes the whole overlay
   * again, so the work grows with that sum, not with the size of the last
   * overlay. The sum is not a measure of time, memory or all serialization
   * work: each overlay is canonicalized more than once, and write sets are
   * decoded besides. This bound is stricter than the overlay contract, which
   * allows 1024 overlays of 8 MiB: it holds a history of 1024 overlays of
   * 1 MiB on average. A longer or larger valid history is refused with an
   * explicit `bounds` result, before any step.
   */
  maxReplayBytes: 1024 * 1024 * 1024,
});

export type ReplayStatus = 'inconsistent' | 'unsupported' | 'bounds';

export const OVERLAY_REPLAY_ISSUE_CODES = [
  'manifest-mismatch',
  'manifest-version',
  'seed-version',
  'write-set-mismatch',
  'write-set-version',
  'write-set-rejected',
  'parent-mismatch',
  'child-mismatch',
  'final-invalid',
  'final-version',
  'final-mismatch',
  'limit',
] as const;

export type ReplayIssueCode = (typeof OVERLAY_REPLAY_ISSUE_CODES)[number];

export type ReplayResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly status: ReplayStatus; readonly code: ReplayIssueCode; readonly message: string };

const no = (status: ReplayStatus, code: ReplayIssueCode, message: string): { readonly ok: false; readonly status: ReplayStatus; readonly code: ReplayIssueCode; readonly message: string } => ({ ok: false, status, code, message });

const MANIFEST_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: OVERLAY_ANCESTRY_LIMITS.maxManifestBytes,
  maxDepth: OVERLAY_ANCESTRY_LIMITS.maxManifestDepth,
  maxStringLength: 1024,
  maxMembers: 16,
  maxElements: Math.max(OVERLAY_ANCESTRY_LIMITS.maxSteps, OVERLAY_ANCESTRY_LIMITS.maxSelectedDocuments),
  maxNodes: 100_000,
  maxNumberLength: 32,
});

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function isCanonical(value: unknown, bytes: Uint8Array): boolean {
  const c = canonicalBytes(value);
  return c.ok && sameBytes(c.value, bytes);
}

const field = (value: unknown, name: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[name] : undefined);

/** Whether `schema` is another version of the contract named by `supported` (`name/vX.Y`). */
const otherVersion = (schema: unknown, supported: string): schema is string => typeof schema === 'string' && schema !== supported && schema.startsWith(supported.slice(0, supported.lastIndexOf('/') + 1));

const SEED_CONTRACTS: readonly string[] = AncestrySeed.options.map((o) => o.shape.contract.value);

/**
 * Reads a stored ancestry manifest: bounded, of the supported schema and
 * seed contract, in canonical form, with as many steps as the generation it
 * claims. An unsupported version is told apart from a defect; no version is
 * inferred from the rest of the document.
 */
export function readOverlayAncestry(bytes: Uint8Array): ReplayResult<OverlayAncestryManifest> {
  const decoded = decodeJson(bytes, MANIFEST_READ_LIMITS);
  if (!decoded.ok) return decoded.error.category === 'out-of-bound' ? no('bounds', 'limit', `the ancestry manifest exceeds its bounds: ${decoded.error.message}`) : no('inconsistent', 'manifest-mismatch', `the ancestry manifest does not decode: ${decoded.error.message}`);
  const schema = field(decoded.value, 'schema');
  if (otherVersion(schema, OVERLAY_ANCESTRY_SCHEMA)) return no('unsupported', 'manifest-version', `ancestry manifest ${schema.slice(0, 80)} is not supported (supported: ${OVERLAY_ANCESTRY_SCHEMA})`);
  const contract = field(field(decoded.value, 'seed'), 'contract');
  if (schema === OVERLAY_ANCESTRY_SCHEMA && typeof contract === 'string' && !SEED_CONTRACTS.includes(contract)) return no('unsupported', 'seed-version', `seed contract ${contract.slice(0, 80)} is not supported (supported: ${SEED_CONTRACTS.join(', ')})`);
  const parsed = OverlayAncestryManifest.safeParse(decoded.value);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const at = first === undefined ? '' : `${first.path.map(String).join('/')}: ${first.message}`;
    return first?.code === 'too_big' ? no('bounds', 'limit', `the ancestry manifest exceeds its bounds at ${at}`) : no('inconsistent', 'manifest-mismatch', `the ancestry manifest does not match its schema at ${at}`);
  }
  const m = parsed.data;
  if (!isCanonical(m, bytes)) return no('inconsistent', 'manifest-mismatch', 'the ancestry manifest is not in canonical form');
  if (m.final.generation !== m.steps.length) return no('inconsistent', 'manifest-mismatch', `the manifest claims generation ${String(m.final.generation)} and names ${String(m.steps.length)} steps`);
  const files = m.seed.lineage.anchor === 'ingest-run' ? (m.seed.lineage.documentSelection ?? []) : [];
  for (let i = 1; i < files.length; i += 1) if (!((files[i - 1] ?? '') < (files[i] ?? ''))) return no('inconsistent', 'manifest-mismatch', 'the document selection of the seed is not sorted and unique');
  return { ok: true, value: m };
}

/**
 * Upper bound of the sum of the canonical sizes of the overlays a replay
 * builds. The overlay after step i has at most the bytes of the seed and of
 * the first i write sets: a layer is its write set without `schema` and
 * `base` (118 canonical bytes), and what the overlay gains besides (one comma
 * per layer after the first, the parent digest in place of `null`, the digits
 * of the generation) is less than that at every step. Computed from sizes
 * alone, so the same history always has the same cost. It bounds sizes, not
 * time or memory.
 */
export function replayCost(seedOverlayBytes: number, writeSetBytes: readonly number[]): number {
  let size = seedOverlayBytes;
  let cost = 0;
  for (const w of writeSetBytes) {
    size += w;
    cost += size;
  }
  return cost;
}

/** Applies a canonical write-set document to `parent`, an overlay validated by the overlay module. */
export function applyWriteSetBytes(parent: StateOverlay, bytes: Uint8Array): ReplayResult<StateOverlay> {
  const decoded = decodeJson(bytes, STATE_OVERLAY_READ_LIMITS);
  if (!decoded.ok) return decoded.error.category === 'out-of-bound' ? no('bounds', 'limit', `the write set exceeds its bounds: ${decoded.error.message}`) : no('inconsistent', 'write-set-mismatch', `the write set does not decode: ${decoded.error.message}`);
  if (!isCanonical(decoded.value, bytes)) return no('inconsistent', 'write-set-mismatch', 'the write set is not in canonical form');
  const schema = field(decoded.value, 'schema');
  if (otherVersion(schema, STATE_WRITE_SET_SCHEMA)) return no('unsupported', 'write-set-version', `write set ${schema.slice(0, 80)} is not supported (supported: ${STATE_WRITE_SET_SCHEMA})`);
  const base = StateWriteSet.shape.base.safeParse(field(decoded.value, 'base'));
  if (base.success && base.data !== parent.overlayDigest) return no('inconsistent', 'parent-mismatch', `the write set was prepared against overlay ${base.data}, not against ${parent.overlayDigest}`);
  const applied = applyWriteSet(parent, decoded.value);
  if (applied.ok) return applied;
  const first = applied.issues[0];
  const bounds = applied.issues.some((i) => i.code === 'bounds' || i.code === 'generation-limit');
  return no(bounds ? 'bounds' : 'inconsistent', bounds ? 'limit' : 'write-set-rejected', `the write set does not apply: ${first === undefined ? '' : `${first.code} at ${first.pointer || '/'}: ${first.message}`}`);
}

/**
 * Replays one step: the claimed parent is the overlay reconstructed so far,
 * the write set names it as its base, and applying the write set gives the
 * claimed child, laid over the same evidence state, one generation later.
 */
export function replayStep(parent: StateOverlay, step: AncestryStep, bytes: Uint8Array): ReplayResult<StateOverlay> {
  if (step.parent !== parent.overlayDigest) return no('inconsistent', 'parent-mismatch', `the step claims parent ${step.parent}; the overlay reconstructed so far is ${parent.overlayDigest}`);
  const applied = applyWriteSetBytes(parent, bytes);
  if (!applied.ok) return applied;
  const child = applied.value;
  if (child.overlayDigest !== step.child) return no('inconsistent', 'child-mismatch', `the step claims child ${step.child}; the write set gives ${child.overlayDigest}`);
  // applyWriteSet sets these fields from the parent; the claimed digest only says which child was expected. Checked so that a change of applyWriteSet does not go unnoticed.
  if (child.parent !== parent.overlayDigest || child.generation !== parent.generation + 1 || child.base.stateDigest !== parent.base.stateDigest || child.base.observedDigest !== parent.base.observedDigest) {
    return no('inconsistent', 'child-mismatch', 'the reconstructed overlay does not follow from its parent');
  }
  return applied;
}

/** A supplied final overlay (serialized bytes or an in-memory value), validated against the verified evidence state. */
export function readFinalOverlay(candidate: unknown, state: EvidenceState): ReplayResult<StateOverlay> {
  let value: unknown = candidate;
  if (candidate instanceof Uint8Array) {
    const decoded = decodeJson(candidate, STATE_OVERLAY_READ_LIMITS);
    if (!decoded.ok) return decoded.error.category === 'out-of-bound' ? no('bounds', 'limit', `the final overlay exceeds its bounds: ${decoded.error.message}`) : no('inconsistent', 'final-invalid', `the final overlay does not decode: ${decoded.error.message}`);
    value = decoded.value;
  }
  const schema = field(value, 'schema');
  if (otherVersion(schema, STATE_OVERLAY_SCHEMA)) return no('unsupported', 'final-version', `overlay ${schema.slice(0, 80)} is not supported (supported: ${STATE_OVERLAY_SCHEMA})`);
  const checked = candidate instanceof Uint8Array ? readStateOverlay(candidate, state) : validateStateOverlay(value, state);
  if (checked.ok) return checked;
  const first = checked.issues[0];
  const bounds = checked.issues.some((i) => i.code === 'bounds');
  return no(bounds ? 'bounds' : 'inconsistent', bounds ? 'limit' : 'final-invalid', `the final overlay is not a valid overlay of the evidence state: ${first === undefined ? '' : `${first.code} at ${first.pointer || '/'}: ${first.message}`}`);
}
