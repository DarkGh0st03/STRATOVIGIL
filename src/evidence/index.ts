// SPDX-License-Identifier: AGPL-3.0-or-later
export { validateBundle, type InputIssue, type ParsedContent, type ValidatedBundle, type ValidatedObservation, type ValidationResult } from './validate.js';
export { classifyDocument, type DocumentClassification } from './documents.js';
export { normalize, aliasOfTarget, targetKey, type NormalizeInput } from './normalize.js';
export { IdentityRegistry, aliasKey, identityIdOf, type AliasKind, type IdentityDraftInput, type RegistryIdentity, type Resolved } from './identities.js';
export { applicabilityOf, currentListingCompleteness, currentSlotStatus } from './applicability.js';
export { EXPOSURE_RULE_VERSION, exposureRecord } from './exposure.js';
export { NORMALIZER_VERSION, acquisitionStatus, freshness, quality } from './rules.js';
export { expectedOperation, parseIamArn, validateGroupBundle, type GroupParsedContent, type GroupValidationResult, type ValidatedGroupBundle, type ValidatedGroupObservation } from './group-validate.js';
export { GROUP_COMPONENT, GROUP_EVIDENCE_VERSION, groupConfigDigest, normalizeGroupEvidence, type GroupNormalizeInput } from './group-normalize.js';
export { ACCESS_REVIEW_LIMITATIONS, accessReviewSummary } from './group-summary.js';
export {
  EVIDENCE_STATE_READ_LIMITS,
  EVIDENCE_STATE_VERSION,
  applyStateUpdate,
  createEvidenceState,
  isValidatedEvidenceState,
  readEvidenceState,
  serializeEvidenceState,
  validateEvidenceState,
  viewKey,
  type StateResult,
} from './state.js';
export {
  STATE_OVERLAY_READ_LIMITS,
  STATE_OVERLAY_VERSION,
  applyWriteSet,
  createStateOverlay,
  isValidatedStateOverlay,
  listSlots,
  readStateOverlay,
  serializeStateOverlay,
  validateStateOverlay,
  viewSlot,
  viewSlotClass,
  type OverlayResult,
} from './overlay.js';
export {
  OVERLAY_ANCESTRY_VERSION,
  OVERLAY_REPLAY_ISSUE_CODES,
  OVERLAY_REPLAY_LIMITS,
  applyWriteSetBytes,
  readFinalOverlay,
  readOverlayAncestry,
  replayCost,
  replayStep,
  type ReplayIssueCode,
  type ReplayResult,
  type ReplayStatus,
} from './overlay-ancestry.js';
export {
  M1_ADAPTER_READ_LIMITS,
  M1_ADAPTER_VERSION,
  adaptM1Snapshot,
  checkDocument,
  contentValue as m1ContentValue,
  encodeM1SlotKey,
  encodeM1Subject,
  inspectM1Slot,
  isValidatedM1AdapterOutput,
  m1ListingOf,
  readM1AdapterOutput,
  serializeM1AdapterOutput,
  validateM1AdapterOutput,
  type AdapterResult,
  type M1AdapterInput,
  type M1SlotInspection,
} from './m1-adapter.js';
export {
  GROUP_ADAPTER_READ_LIMITS,
  GROUP_ADAPTER_VERSION,
  adaptGroupEvidence,
  adaptGroupEvidenceOver,
  encodeGroupSlotKey,
  groupMembershipContradictionsOf,
  groupSlotsOf,
  isValidatedGroupAdapterOutput,
  readGroupAdapterOutput,
  serializeGroupAdapterOutput,
  validateGroupAdapterOutput,
  type GroupAdapterInput,
  type GroupAdapterOverInput,
  type GroupAdapterResult,
  type GroupEvidenceInput,
  type GroupMembershipContradiction,
} from './group-adapter.js';
export { bindGroupMembershipEvidence, viewGroupMembership, viewGroupMembershipAsOf, viewGroupMembershipAt, type GroupMembershipEvidence } from './group-membership.js';
export { GROUP_APPLICABILITY_VERSION, assessGroupPolicyApplicability, type GroupApplicability, type IncompletenessReason, type MembershipEvidence, type MembershipFinding, type MembershipFindingReason, type PolicyApplicability, type PolicyApplicabilityStatus, type PolicyClass, type PolicyInventory, type UserGroupApplicability } from './group-applicability.js';
export {
  STATE_FRESHNESS_ASSESSMENT_READ_LIMITS,
  STATE_FRESHNESS_POLICY_READ_LIMITS,
  STATE_FRESHNESS_VERSION,
  assessStateFreshness,
  createStateFreshnessPolicy,
  isComputedStateFreshness,
  listSlotsAsOf,
  readStateFreshness,
  readStateFreshnessPolicy,
  serializeStateFreshness,
  validateStateFreshness,
  viewKeyAsOf,
  viewSlotAsOf,
  viewSlotClassAsOf,
  type IdentifiedFreshnessPolicy,
  type StateFreshnessResult,
} from './state-freshness.js';
export { assessAdapterFreshness, type AdapterFreshness } from './adapter-freshness.js';
export { applyEnvironmentStep, checkEnvironmentSupport, createVariableEnvironment, isValidatedVariableEnvironment, listRequests, readSubject, readVariableEnvironment, serializeVariableEnvironment, summarizeVariableEnvironment, validateVariableEnvironment, viewVariable, type EnvironmentSupport, type UnresolvedSummary, type VariableEnvironmentResult } from './variable-environment.js';
export { assessEntityCoverage, groupMembershipDomain } from './entity-domain.js';
export { checkAbstractTransition, readAbstractTransition, type TransitionContext, type TransitionOutcome, type TransitionResult } from './abstract-transition.js';
export { bindGroupEvidenceSupply, type BoundGroupEvidence, type GroupEvidenceSupply, type GroupSupplyResult } from './group-supply.js';
