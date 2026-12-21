// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Immutable state overlays (M4a, second increment): pure construction,
 * write-set application, slot view, bounded listing, canonical serialization
 * and checked read of the contracts in `domain/state-overlay.ts`, laid over
 * a validated evidence state (`state.ts`).
 *
 * Properties, each covered by test/evidence/state-overlay*.test.ts:
 * - base preserved: an overlay names its evidence state by digest and never
 *   changes it; observed content is read from the base on every view;
 * - deterministic: overlay, digest and bytes depend only on the content (the
 *   order of bindings, listings, scope lists and writes inside a write set
 *   is canonicalized; the order of write sets is content);
 * - immutable and isolated: every returned overlay and view is deeply frozen
 *   and shares nothing mutable with its input; two write sets applied to one
 *   overlay give independent branches and leave the parent unchanged;
 * - atomic: a write set with any issue is rejected as a whole, with every
 *   issue found (bounded); it must name the exact overlay digest as base;
 * - framed: a write set changes only the modelled content of the slots it
 *   names; every other slot view, the observed content and the listing
 *   completeness stay as they were;
 * - singleton: a singleton class has one slot position per owner;
 * - bounded: listings are sorted by slot key and paged with an exclusive
 *   cursor, at most `maxPage` entries per page;
 * - separated: modelled content has authority `hypothetical`; writers cannot
 *   be sources of the base; a view always shows the observed content apart;
 * - validated boundary: operations accept only an overlay returned by this
 *   module (create, apply, read or validate), recorded by identity in a
 *   module-private registry, and only a base validated by `state.ts`.
 *
 * Validation establishes internal consistency against the given base only.
 * It does not establish ancestry (`parent` is not resolved) and does not
 * authenticate writers, sources or evidence.
 *
 * No authorization semantics, operation, transition effect or path.
 */
import {
  STATE_OVERLAY_CONTRACT_VERSION,
  STATE_OVERLAY_LIMITS,
  STATE_OVERLAY_SCHEMA,
  ListingQuery,
  SlotClassQuery,
  SlotRef,
  StateOverlay,
  StateOverlaySeed,
  StateWriteSet,
  type EvidenceState,
  type ListingDeclaration,
  type ListingView,
  type OverlayBase,
  type OverlayIssue,
  type OverlayIssueCode,
  type OverlayLayer,
  type OverlayScope,
  type OverlaySlotKey,
  type SlotBinding,
  type SlotClassDeclaration,
  type SlotClassView,
  type SlotOwner,
  type SlotStatus,
  type SlotView,
  type SlotWrite,
  type StateOverlayBody,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, type JsonLimits } from '../foundation/index.js';
import { isValidatedEvidenceState, viewKey } from './state.js';

/** Version of the overlay rules implemented here (construction, write sets, views, listings). */
export const STATE_OVERLAY_VERSION = '0.1.0';

export type OverlayResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly OverlayIssue[] };

const L = STATE_OVERLAY_LIMITS;

/** Bounds of a decoded overlay document (checked before any schema validation). */
export const STATE_OVERLAY_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: L.maxSerializedBytes,
  maxDepth: L.maxDepth,
  maxStringLength: L.maxTextLength,
  maxMembers: 32,
  maxElements: L.maxBindings,
  maxNodes: 1_000_000,
  maxNumberLength: 64,
});

// ---------------------------------------------------------------------------
// Helpers (same conventions as state.ts)

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

interface Owned {
  readonly subjectKind: string;
  readonly subject: string;
}

/** Owner identity. Subjects are printable ASCII and ids have no NUL, so the separator cannot occur inside a component. */
const ownerOf = (o: Owned): string => `${o.subjectKind}\u0000${o.subject}`;
/** Sort text of a slot key within its owner and class: the empty string for the singleton position. */
const keyText = (k: OverlaySlotKey): string => (k.by === 'singleton' ? '' : k.name);
const classOf = (o: Owned, slotClass: string): string => `${ownerOf(o)}\u0000${slotClass}`;
const slotOf = (s: SlotRef): string => `${classOf(s, s.slotClass)}\u0000${s.slotKey.by}\u0000${keyText(s.slotKey)}`;
const copySlot = (s: SlotRef): SlotRef => ({ subjectKind: s.subjectKind, subject: s.subject, slotClass: s.slotClass, slotKey: s.slotKey.by === 'singleton' ? { by: 'singleton' } : { by: 'name', name: s.slotKey.name } });

class NotCanonical extends Error {}

function canonicalText(value: unknown): string {
  const c = canonicalize(value);
  if (!c.ok) throw new NotCanonical(c.error);
  return c.value;
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new NotCanonical(d.error);
  return d.value;
}

function structured<T>(operation: () => OverlayResult<T>): OverlayResult<T> {
  try {
    return operation();
  } catch (caught) {
    if (caught instanceof NotCanonical) return fail([{ code: 'malformed', pointer: '', message: `not canonicalizable (RFC 8785): ${caught.message}`.slice(0, L.maxTextLength) }]);
    throw caught;
  }
}

/** Overlays validated by this module, by object identity (deeply frozen, so they cannot change after the check). */
const VALIDATED = new WeakSet<object>();

const issue = (code: OverlayIssueCode, message: string, pointer = ''): readonly OverlayIssue[] => Object.freeze([Object.freeze({ code, pointer, message })]);

const UNVALIDATED = issue('unvalidated-state', 'the overlay was not validated by this module (createStateOverlay, applyWriteSet, readStateOverlay or validateStateOverlay); validate it first');
const UNVALIDATED_BASE = issue('unvalidated-base', 'the base was not validated by the evidence-state module; validate it first', '/base');

/** Whether `value` is an overlay validated by this module (identity check, constant time). */
export function isValidatedStateOverlay(value: unknown): value is StateOverlay {
  return typeof value === 'object' && value !== null && VALIDATED.has(value);
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

class Issues {
  readonly list: OverlayIssue[] = [];
  private overflow = false;
  add(code: OverlayIssueCode, pointer: string, message: string): void {
    if (this.list.length < L.maxIssues - 1) this.list.push({ code, pointer: pointer.slice(0, 512), message: message.slice(0, L.maxTextLength) });
    else if (!this.overflow) {
      this.overflow = true;
      this.list.push({ code: 'bounds', pointer: '', message: `more than ${String(L.maxIssues - 1)} issues; the rest are not listed` });
    }
  }
  get empty(): boolean {
    return this.list.length === 0;
  }
}

const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

interface SchemaError {
  readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[];
}

function schemaIssues(error: SchemaError, prefix = ''): OverlayIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', prefix + pointerOf(i.path), i.message);
  return issues.list;
}

const fail = <T>(issues: readonly OverlayIssue[]): OverlayResult<T> => ({ ok: false, issues });

interface Located<T> {
  readonly item: T;
  readonly at: string;
}

const located = <T>(list: readonly T[], at: string): Located<T>[] => list.map((item, i) => ({ item, at: `${at}/${String(i)}` }));

// ---------------------------------------------------------------------------
// Assembly: invariants, canonical order

interface OverlayDraft {
  readonly base: OverlayBase;
  readonly scope: OverlayScope;
  readonly bindings: readonly Located<SlotBinding>[];
  readonly listings: readonly Located<ListingDeclaration>[];
  readonly parent: string | null;
  readonly generation: number;
  readonly layers: readonly Located<OverlayLayer>[];
}

function sortedUnique(list: readonly string[], at: string, what: string, issues: Issues): string[] {
  const seen = new Set<string>();
  list.forEach((x, i) => {
    if (seen.has(x)) issues.add('duplicate-id', `${at}/${String(i)}`, `${what} ${x} is listed twice`);
    seen.add(x);
  });
  return [...seen].sort(byText);
}

/** Checks a slot against the declared classes: declared class, its subject kind and its cardinality. */
function checkSlot(slot: SlotRef, at: string, classes: ReadonlyMap<string, SlotClassDeclaration>, issues: Issues): void {
  const c = classes.get(slot.slotClass);
  if (c === undefined) {
    issues.add('out-of-scope-slot-class', `${at}/slotClass`, `slot class ${slot.slotClass} is not declared in the overlay scope`);
    return;
  }
  if (slot.subjectKind !== c.subjectKind) issues.add('out-of-scope-subject-kind', `${at}/subjectKind`, `slot class ${c.slotClass} belongs to subject kind ${c.subjectKind}, not ${slot.subjectKind}`);
  if (c.cardinality === 'singleton' && slot.slotKey.by !== 'singleton') issues.add('singleton-violation', `${at}/slotKey`, `slot class ${c.slotClass} is a singleton: its only slot key is { by: "singleton" }`);
  if (c.cardinality === 'multi' && slot.slotKey.by !== 'name') issues.add('singleton-violation', `${at}/slotKey`, `slot class ${c.slotClass} has named slots; the singleton key is not one of them`);
}

/**
 * Checks every invariant of a body and returns it in canonical order, or the
 * issues found. With `base`, also the invariants that need the evidence
 * state: base digests, subject kinds, writer separation and listing basis.
 */
function assemble(draft: OverlayDraft, base: EvidenceState | null): OverlayResult<StateOverlayBody> {
  // Against another evidence state, the base-dependent checks would be meaningless: report the mismatch alone.
  if (base !== null && (draft.base.stateDigest !== base.stateDigest || draft.base.observedDigest !== base.observedDigest)) return fail(issue('base-mismatch', 'the overlay names another evidence state than the given base', '/base'));
  const issues = new Issues();

  const classes = new Map<string, SlotClassDeclaration>();
  draft.scope.slotClasses.forEach((c, i) => {
    const at = `/scope/slotClasses/${String(i)}`;
    if (classes.has(c.slotClass)) issues.add('duplicate-id', `${at}/slotClass`, `slot class ${c.slotClass} is declared twice`);
    classes.set(c.slotClass, { slotClass: c.slotClass, subjectKind: c.subjectKind, cardinality: c.cardinality });
    if (base !== null && !base.scope.subjectKinds.includes(c.subjectKind)) issues.add('out-of-scope-subject-kind', `${at}/subjectKind`, `subject kind ${c.subjectKind} is not declared in the base scope`);
  });
  const writers = sortedUnique(draft.scope.writers, '/scope/writers', 'writer', issues);
  if (base !== null) for (const w of writers) if (base.scope.sources.includes(w)) issues.add('writer-is-source', '/scope/writers', `${w} is a source of the base; modelled content cannot come from an evidence source`);
  const scope: OverlayScope = { overlayId: draft.scope.overlayId, slotClasses: [...classes.values()].sort((a, b) => byText(a.slotClass, b.slotClass)), writers };

  // Bindings: one per slot and per key, same owner.
  const bindings = new Map<string, SlotBinding>();
  const boundKeys = new Set<string>();
  for (const { item: b, at } of draft.bindings) {
    checkSlot(b.slot, `${at}/slot`, classes, issues);
    if (b.key.subjectKind !== b.slot.subjectKind || b.key.subject !== b.slot.subject) issues.add('binding-mismatch', `${at}/key`, 'a slot is bound to a key of another owner');
    const id = slotOf(b.slot);
    const keyId = `${b.key.subjectKind}\u0000${b.key.subject}\u0000${b.key.attribute}`;
    if (bindings.has(id)) issues.add('duplicate-id', `${at}/slot`, 'the slot is bound twice');
    if (boundKeys.has(keyId)) issues.add('duplicate-id', `${at}/key`, 'the key is bound to two slots');
    bindings.set(id, { slot: copySlot(b.slot), key: { subjectKind: b.key.subjectKind, subject: b.key.subject, attribute: b.key.attribute } });
    boundKeys.add(keyId);
  }

  // Listings: multi classes only, one per owner and class, basis of observed records of the same owner.
  const records = base === null ? null : new Map(base.records.map((r) => [r.recordId, r] as const));
  const listings = new Map<string, ListingDeclaration>();
  for (const { item: l, at } of draft.listings) {
    const c = classes.get(l.slotClass);
    if (c === undefined) issues.add('out-of-scope-slot-class', `${at}/slotClass`, `slot class ${l.slotClass} is not declared in the overlay scope`);
    else {
      if (c.cardinality === 'singleton') issues.add('singleton-violation', `${at}/slotClass`, `slot class ${c.slotClass} is a singleton: it has one position and takes no listing`);
      if (l.owner.subjectKind !== c.subjectKind) issues.add('out-of-scope-subject-kind', `${at}/owner/subjectKind`, `slot class ${c.slotClass} belongs to subject kind ${c.subjectKind}, not ${l.owner.subjectKind}`);
    }
    const id = classOf(l.owner, l.slotClass);
    if (listings.has(id)) issues.add('duplicate-id', at, 'the listing of this owner and class is declared twice');
    const basis = sortedUnique(l.basis, `${at}/basis`, 'basis record', issues);
    if (l.completeness === 'complete' && basis.length === 0) issues.add('unknown-basis', `${at}/basis`, 'a complete listing must cite at least one observed record of the base');
    if (records !== null) {
      for (const b of basis) {
        const r = records.get(b);
        if (r === undefined) issues.add('unknown-basis', `${at}/basis`, `basis ${b} is not an observed record of the base`);
        else if (r.observation.status === 'unavailable') issues.add('unknown-basis', `${at}/basis`, `basis ${b} is an unavailable record; missing data cannot support a listing`);
        else if (ownerOf(r.key) !== ownerOf(l.owner)) issues.add('unknown-basis', `${at}/basis`, `basis ${b} is about another owner`);
      }
    }
    listings.set(id, { owner: { subjectKind: l.owner.subjectKind, subject: l.owner.subject }, slotClass: l.slotClass, completeness: l.completeness, basis });
  }

  // Layers: unique write-set ids, declared writers, one write per slot in a write set, bounded total.
  const writeSetIds = new Set<string>();
  const declaredWriters = new Set(writers);
  let total = 0;
  const layers: OverlayLayer[] = [];
  for (const { item: layer, at } of draft.layers) {
    if (writeSetIds.has(layer.writeSetId)) issues.add('duplicate-id', `${at}/writeSetId`, `write set ${layer.writeSetId} is applied twice`);
    writeSetIds.add(layer.writeSetId);
    if (!declaredWriters.has(layer.writer)) issues.add('out-of-scope-writer', `${at}/writer`, `writer ${layer.writer} is not declared in the overlay scope`);
    const written = new Set<string>();
    const writes: SlotWrite[] = [];
    layer.writes.forEach((w, i) => {
      const wat = `${at}/writes/${String(i)}`;
      checkSlot(w.slot, `${wat}/slot`, classes, issues);
      const id = slotOf(w.slot);
      if (written.has(id)) issues.add('conflicting-write', `${wat}/slot`, 'the write set writes this slot more than once');
      written.add(id);
      writes.push(w.op === 'put' ? { op: 'put', slot: copySlot(w.slot), value: w.value } : { op: 'remove', slot: copySlot(w.slot) });
    });
    total += layer.writes.length;
    layers.push({ writeSetId: layer.writeSetId, writer: layer.writer, authority: layer.authority, rationale: layer.rationale, writes: writes.sort((a, b) => byText(slotOf(a.slot), slotOf(b.slot))) });
  }
  if (total > L.maxWrites) issues.add('bounds', '/writes', `more than ${String(L.maxWrites)} writes over all write sets`);
  if (layers.length > L.maxGeneration) issues.add('generation-limit', '', `more than ${String(L.maxGeneration)} write sets`);

  if (!issues.empty) return fail(issues.list);
  return {
    ok: true,
    value: {
      schema: STATE_OVERLAY_SCHEMA,
      contractVersion: STATE_OVERLAY_CONTRACT_VERSION,
      base: { stateDigest: draft.base.stateDigest, observedDigest: draft.base.observedDigest },
      scope,
      bindings: [...bindings.entries()].sort(([a], [b]) => byText(a, b)).map(([, b]) => b),
      listings: [...listings.entries()].sort(([a], [b]) => byText(a, b)).map(([, l]) => l),
      parent: draft.parent,
      generation: draft.generation,
      layers,
    },
  };
}

/** Adds the digest, checks the output bound, freezes the result and records it as validated. */
function complete(body: StateOverlayBody): OverlayResult<StateOverlay> {
  const overlay: StateOverlay = { ...body, overlayDigest: digestOf(body) };
  const bytes = canonicalBytes(overlay);
  if (!bytes.ok) throw new NotCanonical(bytes.error);
  if (bytes.value.length > L.maxSerializedBytes) return fail([{ code: 'bounds', pointer: '', message: `the overlay exceeds ${String(L.maxSerializedBytes)} canonical bytes` }]);
  deepFreeze(overlay);
  VALIDATED.add(overlay);
  return { ok: true, value: overlay };
}

function draftOf(o: Pick<StateOverlayBody, 'base' | 'scope' | 'bindings' | 'listings'>, prefix: string): Pick<OverlayDraft, 'base' | 'scope' | 'bindings' | 'listings'> {
  return { base: o.base, scope: o.scope, bindings: located(o.bindings, `${prefix}/bindings`), listings: located(o.listings, `${prefix}/listings`) };
}

// ---------------------------------------------------------------------------
// Public operations

/** Builds a seed overlay (generation 0, no parent, no write set) over a validated evidence state. */
export function createStateOverlay(base: EvidenceState, seed: unknown): OverlayResult<StateOverlay> {
  if (!isValidatedEvidenceState(base)) return fail(UNVALIDATED_BASE);
  return structured(() => {
    const parsed = StateOverlaySeed.safeParse(seed);
    if (!parsed.success) return fail(schemaIssues(parsed.error));
    const body = assemble({ ...draftOf(parsed.data, ''), parent: null, generation: 0, layers: [] }, base);
    return body.ok ? complete(body.value) : body;
  });
}

/**
 * Derives a new overlay from `overlay` and a write-set document. The write
 * set is applied entirely or not at all; `overlay` is never changed. It must
 * name `overlay.overlayDigest` as its base (`base-mismatch` otherwise), so a
 * write set prepared on one branch cannot be applied to another.
 */
export function applyWriteSet(overlay: StateOverlay, writeSet: unknown): OverlayResult<StateOverlay> {
  if (!isValidatedStateOverlay(overlay)) return fail(UNVALIDATED);
  return structured(() => {
    const parsed = StateWriteSet.safeParse(writeSet);
    if (!parsed.success) return fail(schemaIssues(parsed.error));
    const w = parsed.data;
    const issues = new Issues();
    if (w.base !== overlay.overlayDigest) issues.add('base-mismatch', '/base', 'the write set was not prepared against this overlay');
    if (overlay.generation >= L.maxGeneration) issues.add('generation-limit', '', `the overlay is at generation ${String(L.maxGeneration)}`);
    if (overlay.layers.some((l) => l.writeSetId === w.writeSetId)) issues.add('write-set-exists', '/writeSetId', `write set ${w.writeSetId} is already applied`);
    if (!issues.empty) return fail(issues.list);
    const layer: OverlayLayer = { writeSetId: w.writeSetId, writer: w.writer, authority: w.authority, rationale: w.rationale, writes: w.writes };
    const body = assemble({ ...draftOf(overlay, 'base:'), parent: overlay.overlayDigest, generation: overlay.generation + 1, layers: [...located(overlay.layers, 'base:/layers'), { item: layer, at: '' }] }, null);
    return body.ok ? complete(body.value) : body;
  });
}

// ---------------------------------------------------------------------------
// Views

interface OverlayIndex {
  readonly classes: ReadonlyMap<string, SlotClassDeclaration>;
  readonly bindings: ReadonlyMap<string, SlotBinding>;
  readonly listings: ReadonlyMap<string, ListingDeclaration>;
  /** Last write of each slot, with the generation (1-based) of its write set. */
  readonly modelled: ReadonlyMap<string, { readonly write: SlotWrite; readonly writeSetId: string; readonly generation: number }>;
  /** Slots of each owner and class that are bound or written, by sort key. */
  readonly members: ReadonlyMap<string, ReadonlyMap<string, SlotRef>>;
}

/** Indexes of a validated overlay; overlays are frozen, so the index is computed once. */
const INDEX = new WeakMap<StateOverlay, OverlayIndex>();

function indexOf(o: StateOverlay): OverlayIndex {
  const cached = INDEX.get(o);
  if (cached !== undefined) return cached;
  const members = new Map<string, Map<string, SlotRef>>();
  const member = (s: SlotRef): void => {
    const c = classOf(s, s.slotClass);
    const m = members.get(c) ?? new Map<string, SlotRef>();
    members.set(c, m);
    m.set(keyText(s.slotKey), s);
  };
  const modelled = new Map<string, { write: SlotWrite; writeSetId: string; generation: number }>();
  o.layers.forEach((layer, i) => {
    for (const w of layer.writes) {
      modelled.set(slotOf(w.slot), { write: w, writeSetId: layer.writeSetId, generation: i + 1 });
      member(w.slot);
    }
  });
  for (const b of o.bindings) member(b.slot);
  const index: OverlayIndex = {
    classes: new Map(o.scope.slotClasses.map((c) => [c.slotClass, c] as const)),
    bindings: new Map(o.bindings.map((b) => [slotOf(b.slot), b] as const)),
    listings: new Map(o.listings.map((l) => [classOf(l.owner, l.slotClass), l] as const)),
    modelled,
    members,
  };
  INDEX.set(o, index);
  return index;
}

/** The evidence-state key a slot is bound to, or null. For a validated overlay; used inside this module directory only. */
export const boundKeyOf = (overlay: StateOverlay, slot: SlotRef): SlotBinding['key'] | null => indexOf(overlay).bindings.get(slotOf(slot))?.key ?? null;

/**
 * What the overlay declares of the slots of one owner and class. The only
 * derivation of completeness: every view, with and without time, reads it.
 * Writes are not an input.
 */
function declarationOf(index: OverlayIndex, owner: Owned, cls: Pick<SlotClassDeclaration, 'slotClass' | 'cardinality'>): SlotClassView['declared'] {
  if (cls.cardinality === 'singleton') return { completeness: 'complete', origin: 'singleton', basis: [] };
  const listing = index.listings.get(classOf(owner, cls.slotClass));
  return listing === undefined ? { completeness: 'incomplete', origin: 'undeclared', basis: [] } : { completeness: listing.completeness, origin: 'declared', basis: [...listing.basis] };
}

/** `declarationOf` for the owner and class of a slot view. For a validated overlay; used inside this module directory only. */
export const slotDeclarationOf = (overlay: StateOverlay, { slot, cardinality }: Pick<SlotView, 'slot' | 'cardinality'>): SlotClassView['declared'] => declarationOf(indexOf(overlay), slot, { slotClass: slot.slotClass, cardinality });

/** The checks shared by views: a validated overlay and its own validated base. */
function guard(overlay: StateOverlay, base: EvidenceState): readonly OverlayIssue[] | null {
  if (!isValidatedStateOverlay(overlay)) return UNVALIDATED;
  if (!isValidatedEvidenceState(base)) return UNVALIDATED_BASE;
  if (base.stateDigest !== overlay.base.stateDigest) return issue('base-mismatch', 'the evidence state is not the base of this overlay', '/base');
  return null;
}

function slotView(base: EvidenceState, index: OverlayIndex, slot: SlotRef): SlotView {
  const id = slotOf(slot);
  const cls = index.classes.get(slot.slotClass);
  const cardinality = cls?.cardinality ?? 'multi';
  const binding = index.bindings.get(id);
  let observed: SlotView['observed'];
  if (binding !== undefined) {
    const v = viewKey(base, binding.key);
    if (!v.ok) throw new Error('state overlay: the view of a bound key failed on a validated base');
    const status: SlotStatus = v.value.status === 'observed' ? (v.value.value?.status === 'present' ? 'present' : 'known-absent') : v.value.status === 'conflicting' ? 'conflicting' : 'unknown';
    observed = { status, origin: 'binding', value: v.value.value, records: [...v.value.records], truncated: v.value.truncated };
  } else if (cardinality === 'multi' && declarationOf(index, slot, { slotClass: slot.slotClass, cardinality }).completeness === 'complete') {
    observed = { status: 'known-absent', origin: 'listing', value: null, records: [], truncated: false };
  } else {
    observed = { status: 'unknown', origin: 'none', value: null, records: [], truncated: false };
  }
  const m = index.modelled.get(id);
  const modelled: SlotView['modelled'] =
    m === undefined ? null : { status: m.write.op === 'put' ? 'present' : 'known-absent', value: m.write.op === 'put' ? m.write.value : null, authority: 'hypothetical', writeSetId: m.writeSetId, generation: m.generation };
  const resolved: SlotView['resolved'] =
    modelled !== null
      ? { status: modelled.status, value: modelled.value, origin: 'modelled' }
      : { status: observed.status, value: observed.value?.status === 'present' ? observed.value.value : null, origin: observed.origin === 'none' ? 'none' : 'observed' };
  return { slot: copySlot(slot), cardinality, observed, modelled, resolved };
}

/** The view of one slot: observed content from the base, modelled content from the write sets, and the resolved content. */
export function viewSlot(overlay: StateOverlay, base: EvidenceState, slot: unknown): OverlayResult<SlotView> {
  const refused = guard(overlay, base);
  if (refused !== null) return fail(refused);
  return structured(() => {
    const parsed = SlotRef.safeParse(slot);
    if (!parsed.success) return fail(schemaIssues(parsed.error, '/slot'));
    const index = indexOf(overlay);
    const issues = new Issues();
    checkSlot(parsed.data, '/slot', index.classes, issues);
    if (!issues.empty) return fail(issues.list);
    return { ok: true, value: deepFreeze(slotView(base, index, parsed.data)) };
  });
}

/** The declared class of a query about one owner, or why there is none. */
function queriedClass(index: OverlayIndex, owner: SlotOwner, slotClass: string): OverlayResult<SlotClassDeclaration> {
  const cls = index.classes.get(slotClass);
  if (cls === undefined) return fail(issue('out-of-scope-slot-class', `slot class ${slotClass} is not declared in the overlay scope`, '/query/slotClass'));
  if (cls.subjectKind !== owner.subjectKind) return fail(issue('out-of-scope-subject-kind', `slot class ${cls.slotClass} belongs to subject kind ${cls.subjectKind}`, '/query/owner/subjectKind'));
  return { ok: true, value: cls };
}

/**
 * Whether the slots of an owner and class are all known positions (`closed`)
 * or others may exist (`open`), and why. Read from the class and listing
 * declarations alone: no number of known slots, no write and no removal, not
 * even of every known slot, closes an open class or opens a closed one. A
 * closed singleton class has a known position, not known content.
 */
export function viewSlotClass(overlay: StateOverlay, base: EvidenceState, query: unknown): OverlayResult<SlotClassView> {
  const refused = guard(overlay, base);
  if (refused !== null) return fail(refused);
  return structured(() => {
    const parsed = SlotClassQuery.safeParse(query);
    if (!parsed.success) return fail(schemaIssues(parsed.error, '/query'));
    const { owner, slotClass } = parsed.data;
    const index = indexOf(overlay);
    const cls = queriedClass(index, owner, slotClass);
    if (!cls.ok) return cls;
    const { cardinality } = cls.value;
    const declared = declarationOf(index, owner, cls.value);
    const knowledge = declared.completeness === 'complete' ? 'closed' : 'open';
    const reason = declared.origin === 'singleton' ? 'singleton' : declared.origin === 'undeclared' ? 'listing-undeclared' : knowledge === 'closed' ? 'listing-complete' : 'listing-incomplete';
    return { ok: true, value: deepFreeze({ owner, slotClass, cardinality, knowledge, reason, declared }) };
  });
}

/**
 * One page of the slots of an owner and class: the bound and written slots,
 * sorted by slot key, after the exclusive cursor, at most `limit` entries.
 * The listing completeness is observed (declared from the base) and never
 * changed by writes.
 */
export function listSlots(overlay: StateOverlay, base: EvidenceState, query: unknown): OverlayResult<ListingView> {
  const refused = guard(overlay, base);
  if (refused !== null) return fail(refused);
  return structured(() => {
    const parsed = ListingQuery.safeParse(query);
    if (!parsed.success) return fail(schemaIssues(parsed.error, '/query'));
    const q = parsed.data;
    const index = indexOf(overlay);
    const queried = queriedClass(index, q.owner, q.slotClass);
    if (!queried.ok) return queried;
    const cls = queried.value;
    const owner = { subjectKind: q.owner.subjectKind, subject: q.owner.subject };
    const singleton: SlotRef = { ...owner, slotClass: cls.slotClass, slotKey: { by: 'singleton' } };
    const known = index.members.get(classOf(owner, cls.slotClass));
    const all: [string, SlotRef][] = cls.cardinality === 'singleton' ? [['', singleton]] : [...(known ?? new Map<string, SlotRef>()).entries()].sort(([a], [b]) => byText(a, b));
    const after = q.after;
    const rest = after === null ? all : all.filter(([k]) => byText(k, after) > 0);
    const page = rest.slice(0, q.limit);
    const declared = declarationOf(index, owner, cls);
    const last = page.at(-1);
    return {
      ok: true,
      value: deepFreeze({
        owner,
        slotClass: cls.slotClass,
        cardinality: cls.cardinality,
        completeness: declared.completeness,
        completenessOrigin: declared.origin,
        basis: declared.basis,
        total: all.length,
        entries: page.map(([, s]) => slotView(base, index, s)),
        nextAfter: rest.length > page.length && last !== undefined ? last[0] : null,
      }),
    };
  });
}

// ---------------------------------------------------------------------------
// Serialization and checked read

/** RFC 8785 canonical bytes of an overlay validated by this module. */
export function serializeStateOverlay(overlay: StateOverlay): OverlayResult<Uint8Array> {
  if (!isValidatedStateOverlay(overlay)) return fail(UNVALIDATED);
  return structured(() => {
    const bytes = canonicalBytes(overlay);
    if (!bytes.ok) throw new NotCanonical(bytes.error);
    return { ok: true, value: bytes.value };
  });
}

/**
 * Reads a serialized overlay under the read bounds, against its validated
 * base. Every invariant is checked and the digest recomputed: a stored order
 * or digest that disagrees with the content is an integrity error. Internal
 * consistency only (see the module comment).
 */
export function readStateOverlay(bytes: Uint8Array, base: EvidenceState): OverlayResult<StateOverlay> {
  if (!isValidatedEvidenceState(base)) return fail(UNVALIDATED_BASE);
  const decoded = decodeJson(bytes, STATE_OVERLAY_READ_LIMITS);
  if (!decoded.ok) return fail([{ code: decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', pointer: decoded.error.pointer ?? '', message: decoded.error.message }]);
  return structured(() => check(decoded.value, base));
}

/**
 * Checks an in-memory value as `readStateOverlay` checks bytes, against its
 * validated base. Returns `value` itself if it is already validated by this
 * module and laid over `base`, otherwise a new deeply frozen overlay; `value`
 * is never changed or frozen.
 */
export function validateStateOverlay(value: unknown, base: EvidenceState): OverlayResult<StateOverlay> {
  if (!isValidatedEvidenceState(base)) return fail(UNVALIDATED_BASE);
  if (isValidatedStateOverlay(value)) return value.base.stateDigest === base.stateDigest ? { ok: true, value } : fail(issue('base-mismatch', 'the evidence state is not the base of this overlay', '/base'));
  return structured(() => check(value, base));
}

function check(value: unknown, base: EvidenceState): OverlayResult<StateOverlay> {
  const parsed = StateOverlay.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const s = parsed.data;
  if (s.generation !== s.layers.length) return fail(issue('integrity-mismatch', `generation ${String(s.generation)} does not match ${String(s.layers.length)} layers`, '/generation'));
  if ((s.parent === null) !== (s.generation === 0)) return fail(issue('integrity-mismatch', 'a seed overlay (generation 0) has no parent, and only a seed overlay has none', '/parent'));
  const body = assemble({ ...draftOf(s, ''), parent: s.parent, generation: s.generation, layers: located(s.layers, '/layers') }, base);
  if (!body.ok) return body;
  const expected = complete(body.value);
  if (!expected.ok) return expected;
  const mismatch = (['scope', 'bindings', 'listings', 'layers', 'overlayDigest'] as const).filter((f) => canonicalText(expected.value[f]) !== canonicalText(s[f]));
  if (mismatch.length > 0) return fail(issue('integrity-mismatch', `stored ${mismatch.join(', ')} do not match the content (recomputed)`, `/${mismatch[0] ?? ''}`));
  return expected;
}
