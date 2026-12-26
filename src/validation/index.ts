// SPDX-License-Identifier: AGPL-3.0-or-later
export {
  RCP_FULL_AWS_ACCESS_DIGEST,
  RCP_FULL_AWS_ACCESS_DOCUMENT,
  RESOLVER_VERSION,
  digestOf,
  parsePrincipalArn,
  resolvePolicies,
  resourceTypeOf,
  type AccountFacts,
  type OrgLevel,
  type PolicyResolution,
} from './resolver.js';
export { NETWORK_ATTRIBUTES } from './network.js';
export { CONTEXT_BUILDER_VERSION, NETWORK_KEYS, buildRequestContext, referencedConditionKeys, type BuiltContext, type ContextInput } from './context.js';
export { assembleResolvedRequest } from './resolved.js';
export { buildEvaluatorCall, type CallResult } from './call.js';
export { CONCLUSION_RULES_VERSION, concludeRequest, notPrincipalOpen, p2Affected } from './conclusion.js';
export { evaluateRequest, prepareRequest, type EvaluateRequestInput, type EvaluationOutcome, type PreparedRequest } from './evaluate.js';
export { PATH_ENGINE_VERSION, canonicalRefOf, validatePath, type PathArtefacts, type PathBindings, type ValidatePathInput } from './path-engine.js';
export { OPERATION_INTERPRETER_VERSION, checkOperationClaim, readOperationClaim, type OperationContext, type OperationOutcome, type OperationResult, type OperationUnknownReason } from './operational-transition.js';
export { TRANSITION_HISTORY_CHECKER_VERSION, checkTransitionHistory, readTransitionHistory, type ConstraintViolation, type HistoryOutcome, type HistoryPrincipal, type HistoryResult, type HistoryStepSummary, type HistoryUnknownReason } from './transition-history.js';
export { TRANSITION_RECORD_VERSION, recordTransitionHistory } from './transition-record.js';
export { ATOM_EXTRACTION_VERSION, DEFAULT_ATOM_LIMITS, MULTIVALUED_KEYS, extractAtoms, isCidr, normalizeKey, parseIpv6, parseIsoDate, type Atom, type AtomExtraction, type AtomFamily, type AtomLimits, type UnsupportedConstruct, type UnsupportedReason } from './atoms.js';
export { ARN_DOMAIN, AUTOMATON_STATE_BUDGET, AutomatonBudgetExceeded, AUTOMATON_WORK_BUDGET, accepts, complementAutomaton, constantAutomaton, finiteAutomaton, globAutomaton, hasWildcard, isEmptyAutomaton, isUniversalAutomaton, productAutomaton, shortestAccepted, withinWork, type Dfa } from './string-automata.js';
export { DOMAIN, EVERYTHING, FRAGMENT_ALGEBRA_VERSION, FamilyMismatch, NOTHING, cidrInterval, complement, complementSet, contains, elementSet, equivalent, fragmentOf, includes, intersect, intersectSets, isEmpty, isEmptySet, pointOf, scaledDecimal, setContains, union, unionSets, witness, type Fragment, type Interval, type IntervalFamily, type RequestValue, type ValueSet } from './fragment-algebra.js';
export { DEFAULT_PARTITION_LIMITS, KEY_AUTOMATON_STATE_BUDGET, PARTITION_VERSION, partitionRequest, regionOf, type KeyClassification, type KeyContext, type MultiKeyContext, type SingleKeyContext, type KeyPartition, type PartitionLimits, type Region, type RequestPartition } from './partitions.js';
export { FRAGMENT_ASSUMPTIONS, FRAGMENT_PROFILE_SCHEMA, checkFragmentProfile, fragmentProfile, fragmentProfileDigest, isCurrentProfile, type AnyFragmentProfile, type FragmentProfile, type FragmentProfileV1, type ProfileCheck } from './fragment-profile.js';
export { MAX_ELEMENT_CELLS, MAX_SET_SIZE, setRegionOf, type SetRegion, type SetValue } from './multivalued.js';
export { RESIDUAL_VERSION, residualsOf, type Applicability, type ConditionState, type MissingInformation, type ResidualCondition, type ResidualKey, type ResidualResult, type StatementResidual } from './residual.js';
export { ENVIRONMENT_PARTITION_VERSION, EVIDENCE_CORRESPONDENCE, partitionEnvironment, reuseEnvironmentPartition, type ContextReading, type EnvironmentPartition, type EnvironmentPartitionInput, type EnvironmentPartitionIssue, type EnvironmentPartitionIssueCode, type EnvironmentPartitionResult, type KeyMapping, type PartitionBinding, type UnknownContextReason } from './environment-partition.js';
export { CONDITION_RESULT_BINDING_SCHEMA, bindConditionResult, checkConditionBinding, type BindingComponent, type BoundParts, type ConditionBindingCheck } from './condition-binding.js';
export { proveConditionRegions, type RegionProofInput, type RegionProofResult } from './region-proof.js';
export { REQUEST_CLASSIFIER_VERSION, classifyRequest, type ClassifyRequestInput, type ClassifyRequestResult } from './request-classification.js';
export { FOR_A_RESOURCE, HISTORY_CLASSIFIER_VERSION, LAUNCH_KEYS, OF_AN_INSTANCE, OF_A_CALLING_SERVICE, SaidBefore, TimeSoFar, apartFrom, classifyHistory, inBoth, ofOtherCredentials, regionOfStep, sentElsewhere, unlikeChange, unlikeDecrypt, unlikeInstance, unlikeLaunch, type ClassifyHistoryInput, type ClassifyHistoryResult } from './history-classification.js';
export { serviceTrustOpen } from './service-trust.js';
export { GroupSources, prepareGroupSources, type GroupPoliciesOfUser, type GroupPolicyFound } from './group-sources.js';
export { projectPosition, type PositionCaller, type PositionState, type PositionStateInput } from './position-state.js';
export { bindPath, type BindPathInput, type BindPathResult } from './path-binding.js';
