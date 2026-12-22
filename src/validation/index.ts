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
export { CONTEXT_BUILDER_VERSION, NETWORK_KEYS, buildRequestContext, referencedConditionKeys, type BuiltContext, type ContextInput } from './context.js';
export { assembleResolvedRequest } from './resolved.js';
export { buildEvaluatorCall, type CallResult } from './call.js';
export { CONCLUSION_RULES_VERSION, concludeRequest, p2Affected } from './conclusion.js';
export { evaluateRequest, type EvaluateRequestInput, type EvaluationOutcome } from './evaluate.js';
export { PATH_ENGINE_VERSION, canonicalRefOf, validatePath, type PathArtefacts, type PathBindings, type ValidatePathInput } from './path-engine.js';
export { OPERATION_INTERPRETER_VERSION, checkOperationClaim, readOperationClaim, type OperationContext, type OperationOutcome, type OperationResult, type OperationUnknownReason } from './operational-transition.js';
export { TRANSITION_HISTORY_CHECKER_VERSION, checkTransitionHistory, readTransitionHistory, type ConstraintViolation, type HistoryOutcome, type HistoryPrincipal, type HistoryResult, type HistoryStepSummary, type HistoryUnknownReason } from './transition-history.js';
export { TRANSITION_RECORD_VERSION, recordTransitionHistory } from './transition-record.js';
