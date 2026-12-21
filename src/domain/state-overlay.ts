// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned state-overlay contracts (M4a, second increment).
 *
 * An overlay is a hypothetical, immutable state laid over one validated
 * evidence state (the base, `evidence-state.ts`), which it never changes. It
 * gives generic slots (an owner, a declared slot class and a slot key) an
 * observed content, taken from the base, and a modelled content, written by
 * ordered write sets. Nothing here interprets a slot, a class or a value: no
 * authorization semantics, operation, transition effect or path.
 *
 * The contracts keep apart:
 *
 * - observed content: what the base evidence state says about the key bound
 *   to a slot, or the completeness of a listing declared from observed
 *   records of the base. It is read from the base, never copied or changed;
 * - modelled content: what a declared writer wrote in a write set. It has
 *   authority `hypothetical`, is never an observation, and never changes the
 *   base, its observed digest or the completeness of a listing.
 *
 * Slot classes have a declared cardinality. A `singleton` class has exactly
 * one slot position per owner, with the key `{ by: "singleton" }`; a `multi`
 * class has named slots `{ by: "name", name }`. Any other combination is a
 * `singleton-violation`.
 *
 * A digest identifies content; it does not authenticate a writer or a source.
 */
import { z } from 'zod';
import { Proposition, ReviewAnnotation, StateKey, StateScalar } from './evidence-state.js';
import { LocalId, Sha256Hex } from './primitives.js';

export const STATE_OVERLAY_CONTRACT_VERSION = '0.1.0';
export const STATE_OVERLAY_SCHEMA = 'stratovigil.state-overlay/v0.1';
export const STATE_OVERLAY_SEED_SCHEMA = 'stratovigil.state-overlay-seed/v0.1';
export const STATE_WRITE_SET_SCHEMA = 'stratovigil.state-write-set/v0.1';

/** Input and output bounds. Exceeding any of them is an explicit `bounds` issue, never a truncated overlay. */
export const STATE_OVERLAY_LIMITS = Object.freeze({
  maxSlotClasses: 64,
  maxWriters: 64,
  maxBindings: 4096,
  maxListings: 1024,
  maxBasis: 64,
  maxWritesPerSet: 256,
  /** Writes summed over every write set of one overlay. */
  maxWrites: 4096,
  /** Write sets of one overlay (its generation). */
  maxGeneration: 1024,
  maxIssues: 64,
  /** Entries of one listing page. */
  maxPage: 256,
  maxViewRecords: 256,
  maxTextLength: 1024,
  /** Canonical size of one serialized overlay and of one decoded input document. */
  maxSerializedBytes: 8 * 1024 * 1024,
  maxDepth: 16,
});

const L = STATE_OVERLAY_LIMITS;

const Subject = StateKey.shape.subject;
const Text = ReviewAnnotation.shape.rationale;

/** Slot key within its class: a name (multi class) or the single position of a singleton class. */
export const OverlaySlotKey = z.discriminatedUnion('by', [z.strictObject({ by: z.literal('name'), name: LocalId }), z.strictObject({ by: z.literal('singleton') })]);

/** The owner of slots: a subject of a declared subject kind, as in an evidence-state key. */
export const SlotOwner = z.strictObject({ subjectKind: LocalId, subject: Subject });

/** An identified slot. Opaque: nothing interprets the owner, the class or the key. */
export const SlotRef = z.strictObject({ subjectKind: LocalId, subject: Subject, slotClass: LocalId, slotKey: OverlaySlotKey });

export const SlotCardinality = z.enum(['singleton', 'multi']);

export const SlotClassDeclaration = z.strictObject({ slotClass: LocalId, subjectKind: LocalId, cardinality: SlotCardinality });

/** Declared scope of an overlay: its slot classes (sorted by class, unique) and writers (sorted, unique). */
export const OverlayScope = z.strictObject({
  overlayId: LocalId,
  slotClasses: z.array(SlotClassDeclaration).min(1).max(L.maxSlotClasses),
  writers: z.array(LocalId).min(1).max(L.maxWriters),
});

/** The observed content of `slot` is the base view of `key`, which has the same owner. */
export const SlotBinding = z.strictObject({ slot: SlotRef, key: StateKey });

/**
 * Completeness of the slot listing of one owner and multi class. `complete`
 * must cite observed records of the base about the same owner; the overlay
 * checks the citation, not the meaning of the records. An owner and class
 * without declaration is incomplete.
 */
export const ListingDeclaration = z.strictObject({
  owner: SlotOwner,
  slotClass: LocalId,
  completeness: z.enum(['complete', 'incomplete']),
  /** Observed record ids of the base (sorted, unique). */
  basis: z.array(LocalId).max(L.maxBasis),
});

export const PutWrite = z.strictObject({ op: z.literal('put'), slot: SlotRef, value: StateScalar });
/** Removal of an identified slot: modelled known-absent, also when the previous content was unknown. */
export const RemoveWrite = z.strictObject({ op: z.literal('remove'), slot: SlotRef });
export const SlotWrite = z.discriminatedUnion('op', [PutWrite, RemoveWrite]);

/** One applied write set, as stored in an overlay (writes in canonical slot order). */
export const OverlayLayer = z.strictObject({
  writeSetId: LocalId,
  writer: LocalId,
  authority: z.literal('hypothetical'),
  rationale: Text,
  writes: z.array(SlotWrite).min(1).max(L.maxWritesPerSet),
});

/** A write set: modelled writes of one writer, applied entirely or not at all against an exact overlay. */
export const StateWriteSet = z.strictObject({
  schema: z.literal(STATE_WRITE_SET_SCHEMA),
  /** The overlay digest the write set was prepared against; any other base is rejected. */
  base: Sha256Hex,
  ...OverlayLayer.shape,
});

export const OverlayBase = z.strictObject({ stateDigest: Sha256Hex, observedDigest: Sha256Hex });

/** Content covered by the overlay digest. */
export const StateOverlayBody = z.strictObject({
  schema: z.literal(STATE_OVERLAY_SCHEMA),
  contractVersion: z.literal(STATE_OVERLAY_CONTRACT_VERSION),
  /** The evidence state the overlay is laid over; never changed by it. */
  base: OverlayBase,
  scope: OverlayScope,
  bindings: z.array(SlotBinding).max(L.maxBindings),
  listings: z.array(ListingDeclaration).max(L.maxListings),
  /** Digest of the overlay this one was derived from; null for a seed overlay. */
  parent: z.union([Sha256Hex, z.null()]),
  /** Number of layers. */
  generation: z.number().int().min(0).max(L.maxGeneration),
  /** Applied write sets, in application order (the order is content). */
  layers: z.array(OverlayLayer).max(L.maxGeneration),
});

export const StateOverlay = z.strictObject({
  ...StateOverlayBody.shape,
  /** Derived: digest of the body; also the identity of the overlay. */
  overlayDigest: Sha256Hex,
});

export const StateOverlaySeed = z.strictObject({
  schema: z.literal(STATE_OVERLAY_SEED_SCHEMA),
  /** Must name the evidence state the overlay is created on. */
  base: OverlayBase,
  scope: OverlayScope,
  bindings: z.array(SlotBinding).max(L.maxBindings),
  listings: z.array(ListingDeclaration).max(L.maxListings),
});

/** A listing page request: one owner and class, after an exclusive cursor, at most `limit` entries. */
export const ListingQuery = z.strictObject({
  owner: SlotOwner,
  slotClass: LocalId,
  /** Exclusive cursor: the `nextAfter` of the previous page, or null for the first page. */
  after: z.union([z.string().max(512), z.null()]),
  limit: z.number().int().min(1).max(L.maxPage),
});

export const OVERLAY_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'duplicate-id',
  'base-mismatch',
  'unvalidated-state',
  'unvalidated-base',
  'out-of-scope-subject-kind',
  'out-of-scope-slot-class',
  'out-of-scope-writer',
  'writer-is-source',
  'binding-mismatch',
  'unknown-basis',
  'singleton-violation',
  'conflicting-write',
  'write-set-exists',
  'generation-limit',
  'integrity-mismatch',
] as const;

export const OverlayIssue = z.strictObject({
  code: z.enum(OVERLAY_ISSUE_CODES),
  /** JSON Pointer of the offending value in the input document. */
  pointer: z.string().max(512),
  message: Text,
});

/** Content status of a slot, as in the snapshot PolicySlot vocabulary, plus `conflicting`. */
export const SlotStatus = z.enum(['present', 'known-absent', 'unknown', 'conflicting']);

/**
 * Read view of one slot. `observed` comes from the base only; `modelled`
 * from the last write set that wrote the slot; `resolved` is the content of
 * the hypothetical state, with its origin. Observed content is always shown,
 * also when a write models another content.
 */
export const SlotView = z.strictObject({
  slot: SlotRef,
  cardinality: SlotCardinality,
  observed: z.strictObject({
    status: SlotStatus,
    /** `binding`: the bound key; `listing`: unbound slot of a complete listing; `none`: no observed information. */
    origin: z.enum(['binding', 'listing', 'none']),
    value: z.union([Proposition, z.null()]),
    /** Present/absent records of the bound key (sorted), at most maxViewRecords. */
    records: z.array(LocalId).max(L.maxViewRecords),
    truncated: z.boolean(),
  }),
  modelled: z.union([
    z.strictObject({ status: z.enum(['present', 'known-absent']), value: z.union([StateScalar, z.null()]), authority: z.literal('hypothetical'), writeSetId: LocalId, generation: z.number().int().min(1) }),
    z.null(),
  ]),
  resolved: z.strictObject({ status: SlotStatus, value: z.union([StateScalar, z.null()]), origin: z.enum(['observed', 'modelled', 'none']) }),
});

/** One page of the slots of an owner and class: bound and written slots, sorted by key, bounded. */
export const ListingView = z.strictObject({
  owner: SlotOwner,
  slotClass: LocalId,
  cardinality: SlotCardinality,
  /** Observed completeness; writes never change it. A singleton class has one position and is complete. */
  completeness: z.enum(['complete', 'incomplete']),
  completenessOrigin: z.enum(['declared', 'singleton', 'undeclared']),
  basis: z.array(LocalId).max(L.maxBasis),
  /** Number of listed slots over all pages. */
  total: z.number().int().min(0),
  entries: z.array(SlotView).max(L.maxPage),
  /** Cursor of the next page, or null when this page is the last. */
  nextAfter: z.union([z.string(), z.null()]),
});

/** One owner and class. */
export const SlotClassQuery = z.strictObject({ owner: SlotOwner, slotClass: LocalId });

/**
 * Whether every slot of an owner and class is a known position.
 *
 * - `closed`: a slot that is neither bound nor written is absent. For a
 *   singleton class the one position is known; its content can be unknown.
 * - `open`: there may be slots that nobody identified. An unbound and
 *   unwritten slot is unknown.
 *
 * A property of the represented class under its declaration. It does not say
 * that every real-world identity or value behind the class is known.
 */
export const ClassKnowledge = z.enum(['closed', 'open']);

/** Why, before time: the class has one position, or what the listing of the owner and class declares. */
export const ClassKnowledgeReason = z.enum(['singleton', 'listing-complete', 'listing-incomplete', 'listing-undeclared']);

/**
 * What is known of the slots of one owner and class. Derived from the class
 * and listing declarations, never stored. It does not depend on the known
 * slots, their number, their content or any write.
 */
export const SlotClassView = z.strictObject({
  owner: SlotOwner,
  slotClass: LocalId,
  cardinality: SlotCardinality,
  knowledge: ClassKnowledge,
  reason: ClassKnowledgeReason,
  /** The declaration, as `listSlots` gives it. */
  declared: z.strictObject({ completeness: ListingView.shape.completeness, origin: ListingView.shape.completenessOrigin, basis: ListingView.shape.basis }),
});

export type OverlaySlotKey = z.infer<typeof OverlaySlotKey>;
export type SlotOwner = z.infer<typeof SlotOwner>;
export type SlotRef = z.infer<typeof SlotRef>;
export type SlotCardinality = z.infer<typeof SlotCardinality>;
export type SlotClassDeclaration = z.infer<typeof SlotClassDeclaration>;
export type OverlayScope = z.infer<typeof OverlayScope>;
export type SlotBinding = z.infer<typeof SlotBinding>;
export type ListingDeclaration = z.infer<typeof ListingDeclaration>;
export type SlotWrite = z.infer<typeof SlotWrite>;
export type OverlayLayer = z.infer<typeof OverlayLayer>;
export type StateWriteSet = z.infer<typeof StateWriteSet>;
export type OverlayBase = z.infer<typeof OverlayBase>;
export type StateOverlayBody = z.infer<typeof StateOverlayBody>;
export type StateOverlay = z.infer<typeof StateOverlay>;
export type StateOverlaySeed = z.infer<typeof StateOverlaySeed>;
export type ListingQuery = z.infer<typeof ListingQuery>;
export type OverlayIssueCode = (typeof OVERLAY_ISSUE_CODES)[number];
export type OverlayIssue = z.infer<typeof OverlayIssue>;
export type SlotStatus = z.infer<typeof SlotStatus>;
export type SlotView = z.infer<typeof SlotView>;
export type ListingView = z.infer<typeof ListingView>;
export type SlotClassQuery = z.infer<typeof SlotClassQuery>;
export type ClassKnowledge = z.infer<typeof ClassKnowledge>;
export type ClassKnowledgeReason = z.infer<typeof ClassKnowledgeReason>;
export type SlotClassView = z.infer<typeof SlotClassView>;
