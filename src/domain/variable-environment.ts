// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Abstract variable environments (M4a): for one abstract history of
 * a hypothetical state, which facts of its requests are determined (D), can
 * be chosen (A), belong to the surroundings (V) or are unknown (U); what was
 * chosen; and for which requests each statement holds.
 *
 * An environment is a log: a root bound to an evidence state and an overlay,
 * and an ordered list of steps. Identities, classes in effect and views are
 * derived from the log by one interpreter (`evidence/variable-environment.ts`),
 * on construction and on reading alike. It records what was declared and
 * whether the declarations are consistent. It never says that a declaration
 * is true, and it assigns no effect or parameter to any operation.
 */
import { z } from 'zod';
import { ContextClassification } from './evaluation.js';
import { StateScalar } from './evidence-state.js';
import { LocalId, Sha256Hex } from './primitives.js';
import { OverlaySlotKey, SlotOwner, SlotRef } from './state-overlay.js';

export const VARIABLE_ENVIRONMENT_SCHEMA = 'stratovigil.variable-environment/v0.1';
export const VARIABLE_ENVIRONMENT_CONTRACT_VERSION = '0.1.0';

/** Bounds of one environment and of one answer. */
export const VARIABLE_ENVIRONMENT_LIMITS = Object.freeze({
  maxSteps: 1024,
  maxRequests: 256,
  maxVariables: 1024,
  /** Declarations, choices and conditions in one step, each. */
  maxPerStep: 64,
  maxConditions: 4096,
  /** Listed members of one domain. */
  maxMembers: 256,
  /** Correspondence rows of one domain, and of one environment. */
  maxCorrespondence: 1024,
  maxCorrespondenceTotal: 4096,
  /** Records cited by one justification. */
  maxRefs: 64,
  maxSerializedBytes: 8 * 1024 * 1024,
  maxIssues: 64,
  maxTextLength: 512,
  maxOverlayGeneration: 1_000_000,
});

const L = VARIABLE_ENVIRONMENT_LIMITS;
const Text = z.string().min(1).max(L.maxTextLength);
/** A cited rule: its origin in a catalog is outside this contract. */
const Rule = LocalId;

/** The overlay of a history point, with its place in the overlay chain. */
export const OverlayPoint = z.strictObject({
  overlayDigest: Sha256Hex,
  parent: z.union([Sha256Hex, z.null()]),
  generation: z.number().int().min(0).max(L.maxOverlayGeneration),
});

/** The history an environment belongs to: its evidence state and the overlay it starts from. */
export const EnvironmentRoot = z.strictObject({
  historyId: LocalId,
  base: z.strictObject({ stateDigest: Sha256Hex, observedDigest: Sha256Hex }),
  overlay: OverlayPoint,
});

/** A known member of a domain: a present scalar or the explicit absence. "Unknown" is not a member. */
export const DomainMember = z.discriminatedUnion('kind', [z.strictObject({ kind: z.literal('value'), value: StateScalar }), z.strictObject({ kind: z.literal('absent') })]);

/** What a declaration is about: an external fact with an opaque name, or a slot of the modelled state. */
export const VariableSubject = z.discriminatedUnion('kind', [z.strictObject({ kind: z.literal('fact'), fact: LocalId }), z.strictObject({ kind: z.literal('slot'), slot: SlotRef })]);

/** Justification of a declaration. The names are those of `ContextJustification`; `state` is new. */
export const DeclarationJustification = z.discriminatedUnion('kind', [
  /** Observed records of the evidence state, judged by a freshness assessment. That the value follows from them is declared, not verified. */
  z.strictObject({ kind: z.literal('evidence'), records: z.array(LocalId).min(1).max(L.maxRefs), assessmentDigest: Sha256Hex }),
  z.strictObject({ kind: z.literal('declared-assumption'), assumptionId: LocalId }),
  /** The content of the slot subject, read in the overlay of the request that asks. */
  z.strictObject({ kind: z.literal('state') }),
  z.strictObject({ kind: z.literal('attacker-choice'), rule: Rule }),
  z.strictObject({ kind: z.literal('environment'), rule: Rule }),
  z.strictObject({ kind: z.literal('blocker'), reason: Text }),
  /** No transition law exists yet: refused as unsupported. */
  z.strictObject({ kind: z.literal('transition-effect'), effect: Text }),
]);

/** A row of an entity correspondence: the entity one slot position stands for. */
export const CorrespondenceRow = z.strictObject({
  position: OverlaySlotKey,
  entity: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('entity'), id: Text }),
    /** The content of the slot is the entity. */
    z.strictObject({ kind: z.literal('content') }),
    z.strictObject({ kind: z.literal('unidentified') }),
  ]),
});

/** The values of a variable. */
export const VariableDomain = z.discriminatedUnion('kind', [
  /** These members; with `completeness`, these and no other, as declared. */
  z.strictObject({ kind: z.literal('finite'), members: z.array(DomainMember).max(L.maxMembers), completeness: z.union([z.strictObject({ assumptionId: LocalId }), z.null()]) }),
  /** Some known members, possibly none. */
  z.strictObject({ kind: z.literal('open'), known: z.array(DomainMember).max(L.maxMembers) }),
  /** Values this contract cannot represent. */
  z.strictObject({ kind: z.literal('unsupported'), reason: Text }),
  /** The entities a slot class stands for. */
  z.strictObject({
    kind: z.literal('entities'),
    owner: SlotOwner,
    slotClass: LocalId,
    /** The state, overlay and assessment the correspondence was made for. */
    binding: z.strictObject({ stateDigest: Sha256Hex, overlayDigest: Sha256Hex, assessmentDigest: Sha256Hex }),
    correspondence: z.array(CorrespondenceRow).max(L.maxCorrespondence),
    justification: z.union([z.strictObject({ assumptionId: LocalId }), z.null()]),
    /** Whether the correspondence excludes every entity that no row names. */
    others: z.enum(['excluded', 'not-excluded']),
  }),
]);

/** Sharing of one statement by later requests: needs a cited rule. */
const Sharing = z.strictObject({ rule: Rule });

export const EvolutionOrder = z.enum(['non-decreasing', 'non-increasing', 'unsupported']);

export const VariableScope = z.union([
  z.null(),
  z.strictObject({ kind: z.literal('per-request') }),
  /** One instance shared from its request on; without a sharing rule it is read as per-request. */
  z.strictObject({ kind: z.literal('history-scoped'), sharing: z.union([Sharing, z.null()]) }),
  /** One instance for each request from its own on, ordered by the evolution. */
  z.strictObject({ kind: z.literal('monotone'), evolution: z.strictObject({ order: EvolutionOrder, over: z.enum(['number', 'timestamp']) }) }),
]);

const declarationCommon = {
  subject: VariableSubject,
  /** For readers: it identifies nothing and can repeat. */
  name: Text,
  /** Null: kept as written and read as U. */
  justification: z.union([DeclarationJustification, z.null()]),
};

/** One statement about one subject at the current request. */
export const VariableDeclaration = z.discriminatedUnion('classification', [
  /** `value` null exactly for a state reference. `sharing` null: for its request only. */
  z.strictObject({ classification: z.literal('D'), ...declarationCommon, value: z.union([DomainMember, z.null()]), sharing: z.union([Sharing, z.null()]) }),
  z.strictObject({ classification: z.literal('A'), ...declarationCommon, domain: VariableDomain, replaces: z.union([z.strictObject({ variableId: Sha256Hex, rule: Rule }), z.null()]) }),
  z.strictObject({ classification: z.literal('V'), ...declarationCommon, domain: VariableDomain, scope: VariableScope }),
  z.strictObject({ classification: z.literal('U'), ...declarationCommon, reason: Text }),
]);

/** A choice made: a value for an A variable that exists in the base environment. */
export const VariableChoice = z.strictObject({ variableId: Sha256Hex, value: DomainMember });

/** The condition that one instance of a V variable has a value: it restricts the histories spoken of. It is not a choice. */
export const VariableCondition = z.strictObject({ variableId: Sha256Hex, request: Sha256Hex, value: DomainMember, assumptionId: LocalId });

export const EnvironmentStep = z.strictObject({
  /** Opens the next request, which becomes the current one. */
  open: z.union([z.strictObject({ label: Text }), z.null()]),
  /** The overlay of the base environment, or a direct child of it. */
  overlay: OverlayPoint,
  declarations: z.array(VariableDeclaration).max(L.maxPerStep),
  choices: z.array(VariableChoice).max(L.maxPerStep),
  conditions: z.array(VariableCondition).max(L.maxPerStep),
});

export const VariableEnvironmentBody = z.strictObject({
  schema: z.literal(VARIABLE_ENVIRONMENT_SCHEMA),
  contractVersion: z.literal(VARIABLE_ENVIRONMENT_CONTRACT_VERSION),
  root: EnvironmentRoot,
  steps: z.array(EnvironmentStep).max(L.maxSteps),
});

/** The log. `environmentDigest` is the last digest of the chain (`d0 = H(root)`, `dn = H(d(n-1), n, step n)`). */
export const VariableEnvironment = z.strictObject({ ...VariableEnvironmentBody.shape, environmentDigest: Sha256Hex });

/** What `evidence/variable-environment.ts` needs to replay or read an environment. */
export interface EnvironmentSupportShape {
  readonly state: unknown;
  readonly overlays: readonly unknown[];
  readonly assessment: unknown;
}

export const VARIABLE_ENVIRONMENT_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  /** An environment that this module did not build or validate. */
  'unvalidated-environment',
  /** A support object that is not a validated state, overlay or computed assessment. */
  'unvalidated-support',
  /** Support needed by a step or a reading is not supplied. */
  'support-missing',
  /** The root, a step or a support object belongs to another state or history. */
  'history-mismatch',
  /** The overlay of a step is neither the overlay of the base nor a direct child of it. */
  'overlay-not-child',
  'no-request',
  'unknown-request',
  'unknown-variable',
  'record-unknown',
  'record-unavailable',
  'assessment-mismatch',
  'conflicting-declaration',
  'contradictory-classification',
  'unsupported-justification',
  'modelled-position',
  'not-a-choice',
  'variable-replaced',
  'already-chosen',
  'choice-in-force',
  'invalid-replacement',
  'out-of-domain',
  'domain-undetermined',
  'domain-unsupported',
  'not-a-condition',
  'already-conditioned',
  'evolution-violated',
  'integrity-mismatch',
] as const;

export const VariableEnvironmentIssue = z.strictObject({ code: z.enum(VARIABLE_ENVIRONMENT_ISSUE_CODES), pointer: z.string().max(512), message: z.string().max(1024) });

// ---------------------------------------------------------------------------
// Views

/** Why an entity domain does not have supported coverage. */
export const CoverageReason = z.enum([
  'binding-mismatch',
  'class-not-declared',
  'class-open',
  'position-without-row',
  'row-without-position',
  'duplicate-row',
  'unidentified-position',
  'content-not-known',
  'duplicate-entity',
  'correspondence-not-justified',
  'too-many-positions',
]);

export const EntityCoverage = z.strictObject({
  status: z.enum(['structurally-supported', 'not-established']),
  /** Condition 2: the class is closed at the analysis time. */
  positionComplete: z.boolean(),
  /** Conditions 3 to 6. */
  valueComplete: z.boolean(),
  reasons: z.array(CoverageReason),
  /** Entities whose position holds a present content, with whether that content comes from a hypothetical write. */
  members: z.array(z.strictObject({ entity: z.string(), position: OverlaySlotKey, hypothetical: z.boolean() })).max(L.maxCorrespondence),
  others: z.enum(['excluded', 'not-excluded']),
  /** Always false: the correspondence is declared, not verified. */
  correspondenceVerified: z.literal(false),
});

export const ReadStatus = z.enum(['determined', 'choice-open', 'chosen', 'environmental', 'conditioned', 'unknown']);
export const ReadBasis = z.enum(['evidence', 'assumption', 'observed-state', 'hypothetical-state', 'choice', 'condition']);
export const UnknownReading = z.enum(['not-declared', 'declared-unknown', 'missing-justification', 'evidence-not-fresh', 'evidence-in-conflict', 'state-unknown']);

export const EvolutionStatus = z.strictObject({
  status: z.enum(['satisfied', 'undetermined']),
  reason: z.union([z.enum(['unsupported-order', 'instance-without-condition', 'not-comparable']), z.null()]),
});

/** One declaration as the interpreter reads it in one environment. */
export const VariableView = z.strictObject({
  variableId: Sha256Hex,
  /** The declaration as written. */
  declaration: VariableDeclaration,
  introducedAt: z.strictObject({ step: z.number().int().min(1), request: Sha256Hex, digestBefore: Sha256Hex }),
  classInEffect: ContextClassification,
  /** Why the class in effect differs from the declared one, or null. */
  readAs: z.union([z.enum(['missing-justification']), z.null()]),
  scopeInEffect: z.union([z.enum(['per-request', 'history-scoped', 'monotone']), z.null()]),
  replacedBy: z.union([Sha256Hex, z.null()]),
  choice: z.union([DomainMember, z.null()]),
  conditions: z.array(z.strictObject({ request: Sha256Hex, value: DomainMember, assumptionId: LocalId })).max(L.maxRequests),
  coverage: z.union([EntityCoverage, z.null()]),
  evolution: z.union([EvolutionStatus, z.null()]),
});

/** A fact or slot at one request. */
export const SubjectReading = z.strictObject({
  request: Sha256Hex,
  subject: VariableSubject,
  status: ReadStatus,
  value: z.union([DomainMember, z.null()]),
  basis: z.union([ReadBasis, z.null()]),
  unknownReason: z.union([UnknownReading, z.null()]),
  /** The declaration in force for this request and subject, or null. */
  variable: z.union([VariableView, z.null()]),
});

export const RequestView = z.strictObject({ request: Sha256Hex, ordinal: z.number().int().min(1), label: Text, step: z.number().int().min(1), overlay: OverlayPoint });

export type OverlayPoint = z.infer<typeof OverlayPoint>;
export type EnvironmentRoot = z.infer<typeof EnvironmentRoot>;
export type DomainMember = z.infer<typeof DomainMember>;
export type VariableSubject = z.infer<typeof VariableSubject>;
export type DeclarationJustification = z.infer<typeof DeclarationJustification>;
export type CorrespondenceRow = z.infer<typeof CorrespondenceRow>;
export type VariableDomain = z.infer<typeof VariableDomain>;
export type VariableScope = z.infer<typeof VariableScope>;
export type VariableDeclaration = z.infer<typeof VariableDeclaration>;
export type VariableChoice = z.infer<typeof VariableChoice>;
export type VariableCondition = z.infer<typeof VariableCondition>;
export type EnvironmentStep = z.infer<typeof EnvironmentStep>;
export type VariableEnvironmentBody = z.infer<typeof VariableEnvironmentBody>;
export type VariableEnvironment = z.infer<typeof VariableEnvironment>;
export type VariableEnvironmentIssueCode = (typeof VARIABLE_ENVIRONMENT_ISSUE_CODES)[number];
export type VariableEnvironmentIssue = z.infer<typeof VariableEnvironmentIssue>;
export type CoverageReason = z.infer<typeof CoverageReason>;
export type EntityCoverage = z.infer<typeof EntityCoverage>;
export type EvolutionStatus = z.infer<typeof EvolutionStatus>;
export type VariableView = z.infer<typeof VariableView>;
export type SubjectReading = z.infer<typeof SubjectReading>;
export type RequestView = z.infer<typeof RequestView>;
